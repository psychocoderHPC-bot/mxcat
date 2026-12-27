// SPDX-FileCopyrightText: 2026 mxcat contributors
// SPDX-License-Identifier: MPL-2.0

//! Non-feature-gated listener metadata guard.
//!
//! The binding marker and rollback anchor are nonsecret files under the
//! config directory. Even builds without `totp-v1` and local-signaling paths
//! must inspect them and persisted vault artifacts before accepting a
//! listener, so a missing policy record or a downgrade cannot bypass a
//! persisted TOTP binding.

use std::collections::BTreeSet;
use std::fs::{self, File};
use std::io::Read;
use std::path::{Path, PathBuf};

use nix::fcntl::{Flock, FlockArg};
use serde::Deserialize;

use super::{TOTP_VAULT_SCHEMA_VERSION, TotpRuntimeError};
use crate::store::{ProfilePaths, validate_private_dir, validate_private_file};

const ANCHOR_DIR: &str = "totp-anchors";
const MARKER_SCHEMA_VERSION: u32 = 1;
const BACKEND_MARKER_SCHEMA_VERSION: u32 = 1;
const BACKEND_KEYRING: &str = "keyring";
const VAULT_DIR: &str = "totp";
const VAULT_KEY_ARTIFACT: &str = "vault-key";
const TOTP_DATA_ARTIFACT: &str = "totp";
const VAULT_LOCK_FILE: &str = "totp.lock";
const MAX_METADATA_BYTES: u64 = 1024 * 1024;
const MAX_VAULT_ARTIFACT_BYTES: u64 = 16 * 1024 * 1024;
const AEAD_ALGORITHM: &str = "xchacha20poly1305";
const KDF_ALGORITHM: &str = "argon2id";
const ARGON2_VERSION: u32 = 0x13;
const ARGON2_SALT_LEN: usize = 16;
const XNONCE_LEN: usize = 24;
const VAULT_KEY_LEN: usize = 32;
const AEAD_TAG_LEN: usize = 16;
const ARGON2_MIN_M_COST_KIB: u32 = 19 * 1024;
const ARGON2_MAX_M_COST_KIB: u32 = 262_144;
const ARGON2_MIN_T_COST: u32 = 2;
const ARGON2_MAX_T_COST: u32 = 16;
const ARGON2_MIN_P_COST: u32 = 1;
const ARGON2_MAX_P_COST: u32 = 16;

/// Result of validating listener metadata before policy mutation or acceptance.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct ListenerMetadataGuard {
    /// Any persisted TOTP vault, anchor, binding marker or backend marker exists.
    pub(crate) initialized: bool,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct AnchorFileMetadata {
    schema_version: u32,
    installation_id: String,
    data_generation: u64,
    wrapped_generation: u64,
    proof: DataEnvelopeMetadata,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct BindingMarker {
    schema_version: u32,
    services: Vec<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct BackendMarker {
    schema_version: u32,
    backend: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct StoreMarkerMetadata {
    schema_version: u32,
    artifact: String,
    generation: u64,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct DataEnvelopeMetadata {
    schema_version: u32,
    namespace: String,
    generation: u64,
    aead: String,
    nonce: String,
    ciphertext: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Argon2ParamsMetadata {
    m_cost_kib: u32,
    t_cost: u32,
    p_cost: u32,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct WrappedKeyMetadata {
    schema_version: u32,
    generation: u64,
    kdf: String,
    kdf_version: u32,
    kdf_params: Argon2ParamsMetadata,
    salt: String,
    aead: String,
    nonce: String,
    ciphertext: String,
}

#[derive(Debug, Default)]
struct VaultInspection {
    wrapped_key_generation: Option<u64>,
    data_generation: Option<u64>,
    any_artifact: bool,
}

fn anchor_root(paths: &ProfilePaths) -> &Path {
    paths
        .config_path
        .parent()
        .unwrap_or(paths.state_root.as_path())
}

fn anchor_path(paths: &ProfilePaths) -> PathBuf {
    anchor_root(paths)
        .join(ANCHOR_DIR)
        .join(format!("{}.anchor", paths.profile))
}

fn marker_path(anchor_path: &Path) -> PathBuf {
    anchor_path.with_extension("bindings")
}

fn backend_marker_path(anchor_path: &Path) -> PathBuf {
    anchor_path.with_extension("backend")
}

fn open_private_file(path: &Path) -> Result<Option<File>, TotpRuntimeError> {
    #[cfg(unix)]
    {
        use nix::errno::Errno;
        use nix::fcntl::{OFlag, open};
        use nix::sys::stat::Mode;
        let flags = OFlag::O_RDONLY | OFlag::O_CLOEXEC | OFlag::O_NOFOLLOW | OFlag::O_NONBLOCK;
        let fd = match open(path, flags, Mode::empty()) {
            Ok(fd) => fd,
            Err(Errno::ENOENT) => {
                return match fs::symlink_metadata(path) {
                    Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
                    _ => Err(TotpRuntimeError::Storage),
                };
            }
            Err(_) => return Err(TotpRuntimeError::Storage),
        };
        let file = File::from(fd);
        let meta = file.metadata().map_err(|_| TotpRuntimeError::Storage)?;
        validate_private_file(&meta).map_err(|_| TotpRuntimeError::Storage)?;
        Ok(Some(file))
    }
    #[cfg(not(unix))]
    {
        let meta = match fs::symlink_metadata(path) {
            Ok(meta) => meta,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(_) => return Err(TotpRuntimeError::Storage),
        };
        validate_private_file(&meta).map_err(|_| TotpRuntimeError::Storage)?;
        let file = File::open(path).map_err(|_| TotpRuntimeError::Storage)?;
        let opened_meta = file.metadata().map_err(|_| TotpRuntimeError::Storage)?;
        validate_private_file(&opened_meta).map_err(|_| TotpRuntimeError::Storage)?;
        Ok(Some(file))
    }
}

fn read_private_file_limited_with<F>(
    path: &Path,
    max_bytes: u64,
    after_validate: F,
) -> Result<Option<Vec<u8>>, TotpRuntimeError>
where
    F: FnOnce(),
{
    let Some(file) = open_private_file(path)? else {
        return Ok(None);
    };
    let meta = file.metadata().map_err(|_| TotpRuntimeError::Storage)?;
    if meta.len() > max_bytes {
        return Err(TotpRuntimeError::Storage);
    }
    after_validate();
    let mut bytes = Vec::new();
    // Bound the read even if the file grows after the metadata check.
    let mut limited = (&file).take(max_bytes + 1);
    limited
        .read_to_end(&mut bytes)
        .map_err(|_| TotpRuntimeError::Storage)?;
    if bytes.len() as u64 > max_bytes {
        return Err(TotpRuntimeError::Storage);
    }
    Ok(Some(bytes))
}

fn read_private_file_limited(
    path: &Path,
    max_bytes: u64,
) -> Result<Option<Vec<u8>>, TotpRuntimeError> {
    read_private_file_limited_with(path, max_bytes, || {})
}

fn read_private_file(path: &Path) -> Result<Option<Vec<u8>>, TotpRuntimeError> {
    read_private_file_limited(path, MAX_METADATA_BYTES)
}

fn path_exists(path: &Path) -> Result<bool, TotpRuntimeError> {
    match fs::symlink_metadata(path) {
        Ok(_) => Ok(true),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(_) => Err(TotpRuntimeError::Storage),
    }
}

/// Validate canonical padded standard Base64 and return the decoded length.
fn validate_base64_standard(input: &str) -> Option<usize> {
    let bytes = input.as_bytes();
    if !bytes.len().is_multiple_of(4) {
        return None;
    }
    if bytes.is_empty() {
        return Some(0);
    }
    let value = |byte: u8| -> Option<u8> {
        match byte {
            b'A'..=b'Z' => Some(byte - b'A'),
            b'a'..=b'z' => Some(byte - b'a' + 26),
            b'0'..=b'9' => Some(byte - b'0' + 52),
            b'+' => Some(62),
            b'/' => Some(63),
            _ => None,
        }
    };
    let mut decoded_len = 0usize;
    let chunk_count = bytes.len() / 4;
    for (index, chunk) in bytes.as_chunks::<4>().0.iter().enumerate() {
        let last = index + 1 == chunk_count;
        let _first = value(chunk[0])?;
        let second = value(chunk[1])?;
        if chunk[2] == b'=' {
            if !last || chunk[3] != b'=' || second & 0x0f != 0 {
                return None;
            }
            decoded_len += 1;
        } else {
            let third = value(chunk[2])?;
            if chunk[3] == b'=' {
                if !last || third & 0x03 != 0 {
                    return None;
                }
                decoded_len += 2;
            } else {
                let _fourth = value(chunk[3])?;
                decoded_len += 3;
            }
        }
    }
    Some(decoded_len)
}

fn validate_encoded_len(
    value: &str,
    exact: Option<usize>,
    min: usize,
) -> Result<(), TotpRuntimeError> {
    let len = validate_base64_standard(value).ok_or(TotpRuntimeError::Storage)?;
    if exact.is_some_and(|expected| len != expected) || len < min {
        return Err(TotpRuntimeError::Storage);
    }
    Ok(())
}

pub(super) fn validate_data_envelope_nonce_ciphertext(
    nonce: &str,
    ciphertext: &str,
) -> Result<(), TotpRuntimeError> {
    validate_encoded_len(nonce, Some(XNONCE_LEN), XNONCE_LEN)?;
    validate_encoded_len(ciphertext, None, AEAD_TAG_LEN)?;
    Ok(())
}

fn validate_data_envelope(
    envelope: &DataEnvelopeMetadata,
    artifact: &str,
) -> Result<(), TotpRuntimeError> {
    if envelope.schema_version != TOTP_VAULT_SCHEMA_VERSION {
        return Err(TotpRuntimeError::Incompatible);
    }
    if envelope.namespace != artifact || envelope.generation == 0 {
        return Err(TotpRuntimeError::Incompatible);
    }
    if envelope.aead != AEAD_ALGORITHM {
        return Err(TotpRuntimeError::Incompatible);
    }
    validate_data_envelope_nonce_ciphertext(&envelope.nonce, &envelope.ciphertext)
}

fn validate_wrapped_key_envelope(envelope: &WrappedKeyMetadata) -> Result<(), TotpRuntimeError> {
    if envelope.schema_version != TOTP_VAULT_SCHEMA_VERSION {
        return Err(TotpRuntimeError::Incompatible);
    }
    if envelope.generation == 0 {
        return Err(TotpRuntimeError::Storage);
    }
    if envelope.kdf != KDF_ALGORITHM || envelope.kdf_version != ARGON2_VERSION {
        return Err(TotpRuntimeError::Incompatible);
    }
    let params = &envelope.kdf_params;
    if params.m_cost_kib < ARGON2_MIN_M_COST_KIB
        || params.m_cost_kib > ARGON2_MAX_M_COST_KIB
        || params.t_cost < ARGON2_MIN_T_COST
        || params.t_cost > ARGON2_MAX_T_COST
        || params.p_cost < ARGON2_MIN_P_COST
        || params.p_cost > ARGON2_MAX_P_COST
        || params.m_cost_kib < params.p_cost.saturating_mul(8)
    {
        return Err(TotpRuntimeError::Storage);
    }
    if envelope.aead != AEAD_ALGORITHM {
        return Err(TotpRuntimeError::Incompatible);
    }
    validate_encoded_len(&envelope.salt, Some(ARGON2_SALT_LEN), ARGON2_SALT_LEN)?;
    validate_encoded_len(&envelope.nonce, Some(XNONCE_LEN), XNONCE_LEN)?;
    validate_encoded_len(
        &envelope.ciphertext,
        Some(VAULT_KEY_LEN + AEAD_TAG_LEN),
        VAULT_KEY_LEN + AEAD_TAG_LEN,
    )?;
    Ok(())
}

fn parse_envelope_generation(
    bytes: &[u8],
    artifact: &str,
    is_data: bool,
) -> Result<u64, TotpRuntimeError> {
    if is_data {
        let envelope: DataEnvelopeMetadata =
            serde_json::from_slice(bytes).map_err(|_| TotpRuntimeError::Storage)?;
        validate_data_envelope(&envelope, artifact)?;
        Ok(envelope.generation)
    } else {
        let envelope: WrappedKeyMetadata =
            serde_json::from_slice(bytes).map_err(|_| TotpRuntimeError::Storage)?;
        validate_wrapped_key_envelope(&envelope)?;
        Ok(envelope.generation)
    }
}

fn inspect_vault_artifact(
    root: &Path,
    artifact: &str,
    is_data: bool,
) -> Result<Option<u64>, TotpRuntimeError> {
    let current_path = root.join(format!("{artifact}.vault"));
    let backup_path = root.join(format!("{artifact}.vault.bak"));
    let marker_path = root.join(format!("{artifact}.vault.meta"));
    let Some(marker_bytes) = read_private_file_limited(&marker_path, MAX_VAULT_ARTIFACT_BYTES)?
    else {
        if path_exists(&current_path)? || path_exists(&backup_path)? {
            return Err(TotpRuntimeError::Storage);
        }
        return Ok(None);
    };
    if !path_exists(&current_path)? {
        return Err(TotpRuntimeError::Storage);
    }
    let marker: StoreMarkerMetadata =
        serde_json::from_slice(&marker_bytes).map_err(|_| TotpRuntimeError::Storage)?;
    if marker.schema_version != TOTP_VAULT_SCHEMA_VERSION {
        return Err(TotpRuntimeError::Incompatible);
    }
    if marker.artifact != artifact || marker.generation == 0 {
        return Err(TotpRuntimeError::Storage);
    }
    let current_bytes = read_private_file_limited(&current_path, MAX_VAULT_ARTIFACT_BYTES)?
        .ok_or(TotpRuntimeError::Storage)?;
    let current_generation = parse_envelope_generation(&current_bytes, artifact, is_data)?;
    if current_generation < marker.generation {
        return Err(TotpRuntimeError::Rollback);
    }
    if current_generation > marker.generation {
        return Err(TotpRuntimeError::Storage);
    }
    if let Some(backup_bytes) = read_private_file_limited(&backup_path, MAX_VAULT_ARTIFACT_BYTES)? {
        if !is_data {
            // VaultStore rejects any retained wrapped-key backup; a backup
            // envelope would still unwrap with a superseded passphrase.
            return Err(TotpRuntimeError::Storage);
        }
        let backup_generation = parse_envelope_generation(&backup_bytes, artifact, is_data)?;
        if backup_generation > marker.generation {
            return Err(TotpRuntimeError::Storage);
        }
    }
    Ok(Some(marker.generation))
}

fn is_vault_temp_file_name(name: &str) -> bool {
    let Some(rest) = name
        .strip_prefix(".tmp-bak-")
        .or_else(|| name.strip_prefix(".tmp-"))
    else {
        return false;
    };
    let Some((pid, suffix)) = rest.split_once('-') else {
        return false;
    };
    // VaultStore::atomic_write_impl names temporaries with the decimal
    // process id and an 11-character unpadded base64url suffix for 8 random
    // bytes. Keep the match tighter than a bare `.tmp-*` prefix so unrelated
    // entries still fail closed.
    pid.parse::<u32>()
        .map(|value| value.to_string())
        .ok()
        .as_deref()
        == Some(pid)
        && suffix.len() == 11
        && suffix
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
}

fn inspect_vault_root(paths: &ProfilePaths) -> Result<VaultInspection, TotpRuntimeError> {
    let root = paths.profile_state_dir.join(VAULT_DIR);
    match fs::symlink_metadata(&root) {
        Ok(_) => validate_private_dir(&root).map_err(|_| TotpRuntimeError::Storage)?,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            return Ok(VaultInspection::default());
        }
        Err(_) => return Err(TotpRuntimeError::Storage),
    }
    let mut stale_temps = Vec::new();
    for entry in fs::read_dir(&root).map_err(|_| TotpRuntimeError::Storage)? {
        let entry = entry.map_err(|_| TotpRuntimeError::Storage)?;
        let name = entry
            .file_name()
            .into_string()
            .map_err(|_| TotpRuntimeError::Storage)?;
        match name.as_str() {
            VAULT_LOCK_FILE => {
                let meta =
                    fs::symlink_metadata(entry.path()).map_err(|_| TotpRuntimeError::Storage)?;
                validate_private_file(&meta).map_err(|_| TotpRuntimeError::Storage)?;
            }
            "vault-key.vault"
            | "vault-key.vault.bak"
            | "vault-key.vault.meta"
            | "totp.vault"
            | "totp.vault.bak"
            | "totp.vault.meta" => {}
            _ if is_vault_temp_file_name(&name) => {
                let path = entry.path();
                let meta = fs::symlink_metadata(&path).map_err(|_| TotpRuntimeError::Storage)?;
                validate_private_file(&meta).map_err(|_| TotpRuntimeError::Storage)?;
                stale_temps.push(path);
            }
            _ => return Err(TotpRuntimeError::Storage),
        }
    }
    let wrapped_key_generation = inspect_vault_artifact(&root, VAULT_KEY_ARTIFACT, false)?;
    let data_generation = inspect_vault_artifact(&root, TOTP_DATA_ARTIFACT, true)?;
    // Remove recognized stale temporaries only after artifact validation, so
    // an inconsistent vault keeps any leftover for recovery. The exclusive
    // profile lock is held by the caller.
    for path in stale_temps {
        match fs::remove_file(&path) {
            Ok(()) => {}
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(_) => return Err(TotpRuntimeError::Storage),
        }
    }
    let any_artifact = wrapped_key_generation.is_some() || data_generation.is_some();
    Ok(VaultInspection {
        wrapped_key_generation,
        data_generation,
        any_artifact,
    })
}

fn load_anchor_metadata(path: &Path) -> Result<Option<AnchorFileMetadata>, TotpRuntimeError> {
    let Some(bytes) = read_private_file(path)? else {
        return Ok(None);
    };
    let anchor: AnchorFileMetadata =
        serde_json::from_slice(&bytes).map_err(|_| TotpRuntimeError::Storage)?;
    if anchor.schema_version != TOTP_VAULT_SCHEMA_VERSION {
        return Err(TotpRuntimeError::Incompatible);
    }
    if anchor.data_generation == 0
        || anchor.installation_id.len() != 32
        || mxcat_core::TotpInstallationId::new(&anchor.installation_id).is_err()
    {
        return Err(TotpRuntimeError::Storage);
    }
    if anchor.proof.schema_version != TOTP_VAULT_SCHEMA_VERSION {
        return Err(TotpRuntimeError::Incompatible);
    }
    if anchor.proof.namespace != "anchor" || anchor.proof.generation != anchor.data_generation {
        return Err(TotpRuntimeError::Storage);
    }
    if anchor.proof.aead != AEAD_ALGORITHM {
        return Err(TotpRuntimeError::Incompatible);
    }
    validate_data_envelope_nonce_ciphertext(&anchor.proof.nonce, &anchor.proof.ciphertext)?;
    Ok(Some(anchor))
}

fn load_binding_marker(path: &Path) -> Result<Option<BindingMarker>, TotpRuntimeError> {
    let Some(bytes) = read_private_file(path)? else {
        return Ok(None);
    };
    let marker: BindingMarker =
        serde_json::from_slice(&bytes).map_err(|_| TotpRuntimeError::Storage)?;
    if marker.schema_version != MARKER_SCHEMA_VERSION {
        return Err(TotpRuntimeError::Incompatible);
    }
    let mut seen = BTreeSet::new();
    for service in &marker.services {
        mxcat_core::ServiceName::new(service).map_err(|_| TotpRuntimeError::Storage)?;
        if !seen.insert(service.as_str()) {
            return Err(TotpRuntimeError::Storage);
        }
    }
    Ok(Some(marker))
}

fn load_backend_marker(path: &Path) -> Result<Option<BackendMarker>, TotpRuntimeError> {
    let Some(bytes) = read_private_file(path)? else {
        return Ok(None);
    };
    let marker: BackendMarker =
        serde_json::from_slice(&bytes).map_err(|_| TotpRuntimeError::Storage)?;
    if marker.schema_version != BACKEND_MARKER_SCHEMA_VERSION || marker.backend != BACKEND_KEYRING {
        return Err(TotpRuntimeError::Incompatible);
    }
    Ok(Some(marker))
}

fn acquire_guard_lock(root: &Path) -> Result<Option<Flock<File>>, TotpRuntimeError> {
    match fs::symlink_metadata(root) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.is_dir() {
                return Err(TotpRuntimeError::Storage);
            }
            validate_private_dir(root).map_err(|_| TotpRuntimeError::Storage)?;
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(_) => return Err(TotpRuntimeError::Storage),
    }
    let path = root.join(VAULT_LOCK_FILE);
    let file = open_guard_lock_file(&path)?;
    Flock::lock(file, FlockArg::LockExclusive)
        .map(Some)
        .map_err(|_| TotpRuntimeError::Storage)
}

fn open_guard_lock_file(path: &Path) -> Result<File, TotpRuntimeError> {
    #[cfg(unix)]
    {
        use nix::fcntl::{OFlag, open};
        use nix::sys::stat::Mode;
        let flags = OFlag::O_RDWR
            | OFlag::O_CREAT
            | OFlag::O_CLOEXEC
            | OFlag::O_NOFOLLOW
            | OFlag::O_NONBLOCK;
        let fd = open(path, flags, Mode::from_bits_truncate(0o600))
            .map_err(|_| TotpRuntimeError::Storage)?;
        let file = File::from(fd);
        let meta = file.metadata().map_err(|_| TotpRuntimeError::Storage)?;
        validate_private_file(&meta).map_err(|_| TotpRuntimeError::Storage)?;
        Ok(file)
    }
    #[cfg(not(unix))]
    {
        let mut options = std::fs::OpenOptions::new();
        options.read(true).write(true).create(true);
        let file = options.open(path).map_err(|_| TotpRuntimeError::Storage)?;
        let meta = file.metadata().map_err(|_| TotpRuntimeError::Storage)?;
        validate_private_file(&meta).map_err(|_| TotpRuntimeError::Storage)?;
        Ok(file)
    }
}

fn validate_guard_metadata(
    service: &str,
    marker: Option<BindingMarker>,
    anchor: Option<AnchorFileMetadata>,
    backend: Option<BackendMarker>,
    vault: VaultInspection,
) -> Result<ListenerMetadataGuard, TotpRuntimeError> {
    // A passphrase vault crash after publishing the wrapped key but before
    // writing the empty binding marker has no data or anchor to protect. The
    // manager heals it on unlock, so the guard accepts the same empty state.
    let initialized_empty = marker
        .as_ref()
        .is_none_or(|marker| marker.services.is_empty())
        && anchor.is_none()
        && backend.is_none()
        && vault.wrapped_key_generation.is_some()
        && vault.data_generation.is_none()
        && vault.any_artifact;
    if marker.is_some() != anchor.is_some() && !initialized_empty {
        return Err(TotpRuntimeError::Incompatible);
    }
    if backend.is_some() && vault.wrapped_key_generation.is_some() {
        return Err(TotpRuntimeError::Incompatible);
    }
    let metadata_present = marker.is_some() && anchor.is_some();
    if !initialized_empty && vault.any_artifact != metadata_present {
        return Err(TotpRuntimeError::Incompatible);
    }
    if let Some(data_generation) = vault.data_generation {
        let anchor = anchor.as_ref().ok_or(TotpRuntimeError::Incompatible)?;
        if anchor.data_generation > data_generation {
            return Err(TotpRuntimeError::Rollback);
        }
        if anchor.data_generation != data_generation {
            return Err(TotpRuntimeError::Incompatible);
        }
        match (vault.wrapped_key_generation, anchor.wrapped_generation) {
            (Some(generation), anchor_generation)
                if generation > 0 && generation == anchor_generation => {}
            (None, 0) => {}
            _ => return Err(TotpRuntimeError::Incompatible),
        }
    } else if metadata_present || (vault.any_artifact && !initialized_empty) {
        return Err(TotpRuntimeError::Incompatible);
    }
    if let Some(marker) = &marker
        && marker.services.iter().any(|item| item == service)
    {
        return Err(TotpRuntimeError::Incompatible);
    }
    Ok(ListenerMetadataGuard {
        initialized: marker.is_some()
            || anchor.is_some()
            || backend.is_some()
            || vault.any_artifact,
    })
}

/// Validate the external TOTP marker/anchor/backend metadata and persisted
/// vault artifacts for one service.
///
/// A marker naming the service, unreadable or inconsistent metadata, vault
/// artifacts without their marker/anchor, or a marker/anchor without vault
/// data fails closed. The sole exception is the recoverable empty passphrase
/// vault crash state with only a wrapped key and no binding marker. Callers
/// must run this before writing a `device-v1` policy record or accepting a
/// local listener. All metadata is read from one snapshot under the exclusive
/// profile lock when the vault root exists.
pub(crate) fn guard_listener_metadata(
    paths: &ProfilePaths,
    service: &str,
) -> Result<ListenerMetadataGuard, TotpRuntimeError> {
    mxcat_core::ServiceName::new(service).map_err(|_| TotpRuntimeError::InvalidRequest)?;
    let anchor_path = anchor_path(paths);
    let root = paths.profile_state_dir.join(VAULT_DIR);
    for _ in 0..4 {
        if let Some(_lock) = acquire_guard_lock(&root)? {
            let marker = load_binding_marker(&marker_path(&anchor_path))?;
            let anchor = load_anchor_metadata(&anchor_path)?;
            let backend = load_backend_marker(&backend_marker_path(&anchor_path))?;
            let vault = inspect_vault_root(paths)?;
            return validate_guard_metadata(service, marker, anchor, backend, vault);
        }
        let marker = load_binding_marker(&marker_path(&anchor_path))?;
        let anchor = load_anchor_metadata(&anchor_path)?;
        let backend = load_backend_marker(&backend_marker_path(&anchor_path))?;
        if path_exists(&root)? {
            continue;
        }
        return validate_guard_metadata(
            service,
            marker,
            anchor,
            backend,
            VaultInspection::default(),
        );
    }
    Err(TotpRuntimeError::Storage)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn marker(services: &[&str]) -> BindingMarker {
        BindingMarker {
            schema_version: MARKER_SCHEMA_VERSION,
            services: services
                .iter()
                .map(|service| (*service).to_owned())
                .collect(),
        }
    }

    fn fresh_vault() -> VaultInspection {
        VaultInspection {
            wrapped_key_generation: Some(1),
            data_generation: None,
            any_artifact: true,
        }
    }

    #[test]
    fn fresh_passphrase_vault_passes_guard_while_partial_states_fail_closed() {
        let guard = validate_guard_metadata("svc", Some(marker(&[])), None, None, fresh_vault())
            .expect("fresh initialized passphrase vault");
        assert!(guard.initialized);

        // A missing binding marker is accepted only for the recoverable fresh
        // passphrase vault crash state with a wrapped key and no data.
        let guard = validate_guard_metadata("svc", None, None, None, fresh_vault())
            .expect("recoverable fresh passphrase vault crash state");
        assert!(guard.initialized);
        assert!(matches!(
            validate_guard_metadata("svc", Some(marker(&["svc"])), None, None, fresh_vault()),
            Err(TotpRuntimeError::Incompatible)
        ));

        // A data artifact without metadata, or metadata without data, fails.
        let data_vault = VaultInspection {
            wrapped_key_generation: Some(1),
            data_generation: Some(1),
            any_artifact: true,
        };
        assert!(matches!(
            validate_guard_metadata("svc", None, None, None, data_vault),
            Err(TotpRuntimeError::Incompatible)
        ));
        let data_vault = VaultInspection {
            wrapped_key_generation: Some(1),
            data_generation: Some(1),
            any_artifact: true,
        };
        assert!(matches!(
            validate_guard_metadata("svc", Some(marker(&[])), None, None, data_vault),
            Err(TotpRuntimeError::Incompatible)
        ));
        let anchor = || AnchorFileMetadata {
            schema_version: TOTP_VAULT_SCHEMA_VERSION,
            installation_id: "0123456789abcdef0123456789abcdef".to_owned(),
            data_generation: 1,
            wrapped_generation: 1,
            proof: DataEnvelopeMetadata {
                schema_version: TOTP_VAULT_SCHEMA_VERSION,
                namespace: TOTP_DATA_ARTIFACT.to_owned(),
                generation: 1,
                aead: AEAD_ALGORITHM.to_owned(),
                nonce: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA".to_owned(),
                ciphertext: "AAAA".to_owned(),
            },
        };
        let empty_vault = VaultInspection::default();
        assert!(matches!(
            validate_guard_metadata("svc", Some(marker(&[])), Some(anchor()), None, empty_vault),
            Err(TotpRuntimeError::Incompatible)
        ));
        // An anchor without its binding marker fails even with a fresh vault.
        assert!(matches!(
            validate_guard_metadata("svc", None, Some(anchor()), None, fresh_vault()),
            Err(TotpRuntimeError::Incompatible)
        ));

        // The initialized-empty marker cannot be combined with a keyring
        // backend marker, whether or not the binding marker is present.
        let backend = || BackendMarker {
            schema_version: BACKEND_MARKER_SCHEMA_VERSION,
            backend: BACKEND_KEYRING.to_owned(),
        };
        assert!(matches!(
            validate_guard_metadata(
                "svc",
                Some(marker(&[])),
                None,
                Some(backend()),
                fresh_vault()
            ),
            Err(TotpRuntimeError::Incompatible)
        ));
        assert!(matches!(
            validate_guard_metadata("svc", None, None, Some(backend()), fresh_vault()),
            Err(TotpRuntimeError::Incompatible)
        ));
    }

    #[test]
    fn guard_accepts_fresh_passphrase_vault_crash_without_binding_marker() {
        use std::fs;
        use std::path::{Path, PathBuf};
        use std::sync::atomic::{AtomicU64, Ordering};

        use crate::store::ProfilePaths;

        static NEXT_DIR: AtomicU64 = AtomicU64::new(0);
        let dir_id = NEXT_DIR.fetch_add(1, Ordering::Relaxed);
        let base = std::env::temp_dir().join(format!(
            "mxcat-guard-fresh-crash-{}-{dir_id}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&base);
        let paths = ProfilePaths {
            profile: "default".to_owned(),
            config_path: base.join("config/mxcat/config.toml"),
            state_root: base.join("state/mxcat"),
            profile_state_dir: base.join("state/mxcat/default"),
            runtime_base: base.join("runtime"),
            runtime_root: base.join("runtime/mxcat"),
            runtime_dir: base.join("runtime/mxcat/default"),
            socket_path: base.join("runtime/mxcat/default/daemon.sock"),
            lock_path: base.join("runtime/mxcat/default/daemon.lock"),
        };
        let root = paths.profile_state_dir.join(VAULT_DIR);
        #[cfg(unix)]
        fn set_mode(path: &Path, mode: u32) {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(path, fs::Permissions::from_mode(mode)).expect("chmod");
        }
        #[cfg(not(unix))]
        fn set_mode(_path: &Path, _mode: u32) {}
        for dir in [
            base.as_path(),
            paths.state_root.as_path(),
            paths.profile_state_dir.as_path(),
            root.as_path(),
        ] {
            fs::create_dir_all(dir).expect("create dir");
            set_mode(dir, 0o700);
        }
        let write_private = |path: &Path, bytes: &[u8]| {
            fs::write(path, bytes).expect("write file");
            set_mode(path, 0o600);
        };
        struct Cleanup(PathBuf);
        impl Drop for Cleanup {
            fn drop(&mut self) {
                let _ = fs::remove_dir_all(&self.0);
            }
        }
        let _cleanup = Cleanup(base.clone());

        write_private(&root.join(VAULT_LOCK_FILE), b"");
        write_private(
            &root.join("vault-key.vault.meta"),
            &serde_json::to_vec(&serde_json::json!({
                "schema_version": TOTP_VAULT_SCHEMA_VERSION,
                "artifact": VAULT_KEY_ARTIFACT,
                "generation": 1
            }))
            .expect("wrapped key marker JSON"),
        );
        let salt = data_encoding::BASE64.encode(&[0u8; ARGON2_SALT_LEN]);
        let nonce = data_encoding::BASE64.encode(&[0u8; XNONCE_LEN]);
        let ciphertext = data_encoding::BASE64.encode(&[0u8; VAULT_KEY_LEN + AEAD_TAG_LEN]);
        write_private(
            &root.join("vault-key.vault"),
            &serde_json::to_vec(&serde_json::json!({
                "schema_version": TOTP_VAULT_SCHEMA_VERSION,
                "generation": 1,
                "kdf": KDF_ALGORITHM,
                "kdf_version": ARGON2_VERSION,
                "kdf_params": {
                    "m_cost_kib": ARGON2_MIN_M_COST_KIB,
                    "t_cost": ARGON2_MIN_T_COST,
                    "p_cost": ARGON2_MIN_P_COST
                },
                "salt": salt,
                "aead": AEAD_ALGORITHM,
                "nonce": nonce,
                "ciphertext": ciphertext
            }))
            .expect("wrapped key JSON"),
        );

        let guard = guard_listener_metadata(&paths, "svc")
            .expect("fresh passphrase vault crash state must be accepted");
        assert!(guard.initialized);
        let config_root = paths.config_path.parent().expect("config root");
        assert!(
            !config_root
                .join(ANCHOR_DIR)
                .join(format!("{}.bindings", paths.profile))
                .exists(),
            "guard must not create the binding marker"
        );
    }

    #[test]
    fn guard_cleans_stale_vault_temporaries_and_rejects_unrelated_entries() {
        use std::fs;
        use std::path::{Path, PathBuf};
        use std::sync::atomic::{AtomicU64, Ordering};

        use crate::store::{ProfilePaths, validate_private_file};

        static NEXT_DIR: AtomicU64 = AtomicU64::new(0);
        let dir_id = NEXT_DIR.fetch_add(1, Ordering::Relaxed);
        let base = std::env::temp_dir().join(format!(
            "mxcat-guard-stale-temp-{}-{dir_id}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&base);
        let paths = ProfilePaths {
            profile: "default".to_owned(),
            config_path: base.join("config/mxcat/config.toml"),
            state_root: base.join("state/mxcat"),
            profile_state_dir: base.join("state/mxcat/default"),
            runtime_base: base.join("runtime"),
            runtime_root: base.join("runtime/mxcat"),
            runtime_dir: base.join("runtime/mxcat/default"),
            socket_path: base.join("runtime/mxcat/default/daemon.sock"),
            lock_path: base.join("runtime/mxcat/default/daemon.lock"),
        };
        let root = paths.profile_state_dir.join(VAULT_DIR);
        #[cfg(unix)]
        fn set_mode(path: &Path, mode: u32) {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(path, fs::Permissions::from_mode(mode)).expect("chmod");
        }
        #[cfg(not(unix))]
        fn set_mode(_path: &Path, _mode: u32) {}
        for dir in [
            base.as_path(),
            paths.state_root.as_path(),
            paths.profile_state_dir.as_path(),
            root.as_path(),
        ] {
            fs::create_dir_all(dir).expect("create dir");
            set_mode(dir, 0o700);
        }
        let write_private = |path: &Path, bytes: &[u8]| {
            fs::write(path, bytes).expect("write file");
            set_mode(path, 0o600);
        };
        struct Cleanup(PathBuf);
        impl Drop for Cleanup {
            fn drop(&mut self) {
                let _ = fs::remove_dir_all(&self.0);
            }
        }
        let _cleanup = Cleanup(base.clone());

        let pid = std::process::id();
        let stale = [
            root.join(format!(".tmp-{pid}-AAAAAAAAAAA")),
            root.join(format!(".tmp-bak-{pid}-abcDEF012_A")),
        ];
        for path in &stale {
            write_private(path, b"stale temp");
        }
        let guard = guard_listener_metadata(&paths, "svc").expect("stale temporaries are cleaned");
        assert!(!guard.initialized);
        for path in &stale {
            assert!(
                !path.exists(),
                "stale vault temporary must be removed: {}",
                path.display()
            );
        }

        let bad_names = [
            "unrelated".to_owned(),
            format!(".tmp-{pid}-AAAAAAAAAAAA"),
            ".tmp-notapid-AAAAAAAAAAA".to_owned(),
            format!(".tmp-{pid}-AAAAAAAAAA!"),
            format!(".tmp-{pid}"),
        ];
        for name in bad_names {
            let path = root.join(&name);
            write_private(&path, b"unrelated");
            assert_eq!(
                guard_listener_metadata(&paths, "svc").unwrap_err(),
                TotpRuntimeError::Storage,
                "unrelated vault entry must fail closed: {name}"
            );
            fs::remove_file(&path).expect("remove unrelated");
        }

        #[cfg(unix)]
        {
            let broad = root.join(format!(".tmp-{pid}-BBBBBBBBBBB"));
            write_private(&broad, b"stale temp");
            set_mode(&broad, 0o644);
            assert_eq!(
                guard_listener_metadata(&paths, "svc").unwrap_err(),
                TotpRuntimeError::Storage,
                "stale temporary with unsafe permissions must fail closed"
            );
            fs::remove_file(&broad).expect("remove broad temp");
        }

        guard_listener_metadata(&paths, "svc").expect("baseline restored");
        let lock_meta = fs::symlink_metadata(root.join(VAULT_LOCK_FILE)).expect("lock metadata");
        validate_private_file(&lock_meta).expect("lock stays private");
    }

    #[cfg(unix)]
    #[test]
    fn guard_private_read_and_lock_reject_descriptor_races() {
        use std::fs;
        use std::os::unix::fs::{PermissionsExt, symlink};
        use std::path::{Path, PathBuf};

        use nix::sys::stat::Mode;
        use nix::unistd::mkfifo;

        let base =
            std::env::temp_dir().join(format!("mxcat-guard-descriptor-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(&base).expect("create base");
        struct Cleanup(PathBuf);
        impl Drop for Cleanup {
            fn drop(&mut self) {
                let _ = fs::remove_dir_all(&self.0);
            }
        }
        let _cleanup = Cleanup(base.clone());
        fs::set_permissions(&base, fs::Permissions::from_mode(0o700)).expect("base mode");
        let write_private = |path: &Path, bytes: &[u8]| {
            fs::write(path, bytes).expect("write file");
            fs::set_permissions(path, fs::Permissions::from_mode(0o600)).expect("file mode");
        };

        let file = base.join("probe");
        let target = base.join("target");
        write_private(&file, b"original");
        write_private(&target, b"swapped");

        let link = base.join("link");
        symlink(&file, &link).expect("symlink");
        assert_eq!(
            read_private_file(&link).unwrap_err(),
            TotpRuntimeError::Storage
        );
        let fifo = base.join("fifo");
        mkfifo(&fifo, Mode::from_bits_truncate(0o600)).expect("fifo");
        assert_eq!(
            read_private_file(&fifo).unwrap_err(),
            TotpRuntimeError::Storage
        );

        let swapped = read_private_file_limited_with(&file, 64, || {
            fs::remove_file(&file).expect("remove original");
            symlink(&target, &file).expect("swap symlink");
        })
        .expect("descriptor read stays valid")
        .expect("present");
        assert_eq!(swapped, b"original");
        assert_eq!(
            read_private_file(&file).unwrap_err(),
            TotpRuntimeError::Storage
        );
        fs::remove_file(&file).expect("remove symlink");
        write_private(&file, b"original");

        let fifo_swapped = read_private_file_limited_with(&file, 64, || {
            fs::remove_file(&file).expect("remove original");
            mkfifo(&file, Mode::from_bits_truncate(0o600)).expect("swap fifo");
        })
        .expect("descriptor read stays valid")
        .expect("present");
        assert_eq!(fifo_swapped, b"original");
        assert_eq!(
            read_private_file(&file).unwrap_err(),
            TotpRuntimeError::Storage
        );
        fs::remove_file(&file).expect("remove fifo");
        write_private(&file, b"1234");

        let growth = read_private_file_limited_with(&file, 4, || {
            use std::io::Write;
            let mut handle = fs::OpenOptions::new()
                .append(true)
                .open(&file)
                .expect("append handle");
            handle
                .write_all(&vec![b'x'; 1024 * 1024])
                .expect("grow file");
        });
        assert_eq!(growth.unwrap_err(), TotpRuntimeError::Storage);

        let root = base.join("vault-root");
        fs::create_dir_all(&root).expect("root");
        fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).expect("root mode");
        let victim = root.join("victim");
        symlink(&victim, root.join(VAULT_LOCK_FILE)).expect("dangling lock symlink");
        assert_eq!(
            acquire_guard_lock(&root).unwrap_err(),
            TotpRuntimeError::Storage
        );
        assert!(
            !victim.exists(),
            "dangling lock symlink must not create target"
        );
    }
}
