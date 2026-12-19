// SPDX-FileCopyrightText: 2026 mxcat contributors
// SPDX-License-Identifier: MPL-2.0

//! Feature-gated runtime TOTP vault, policy and verification implementation.

use std::collections::BTreeSet;
use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use mxcat_core::{
    self as core, DeviceId, FactorGeneration, PolicyGeneration, ServiceName, TotpAuthorizer,
    TotpBinding, TotpFactorName, TotpInstallationId, TotpListenerPolicy,
};
use mxcat_totp::{
    FailureWindow, KeyNamespace, PassphraseVault, RateState, ReplayState, RotationMetadata,
    TotpSeed, VaultBackend, VaultError, VaultStore, select_vault_backend, validate_wall_time,
};
use nix::fcntl::{Flock, FlockArg};
use secrecy::SecretString;
use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, Zeroizing};

use super::{
    ENROLLMENT_MAX_INVALID_CONFIRMATIONS, ENROLLMENT_PENDING_TTL_MS, FactorVerification,
    ListenerTotpResolution, TOTP_POLICY_SCHEMA_VERSION, TOTP_VAULT_SCHEMA_VERSION, TotpBindingInfo,
    TotpEnrollmentStarted, TotpListSummary, TotpProfileSummary, TotpRotateOutcome,
    TotpRuntimeError,
};
use crate::store::{
    ProfilePaths, SecretText, ServicePolicyState, atomic_write_private, validate_private_file,
};

const SEED_BYTES: usize = 20;
const MAX_STATE_BYTES: u64 = 1024 * 1024;
const MAX_PENDING_ENROLLMENTS: usize = 8;
const ANCHOR_FILE: &str = "rollback.anchor";
const LOCK_FILE: &str = "totp.lock";
const MAX_RATE_ENTRIES: usize = 1024;
const MAX_REPLAY_ENTRIES: usize = 1024;

/// Runtime TOTP service owning sealed vault key material and pending
/// enrollment seeds in memory.
pub struct TotpService {
    inner: Mutex<TotpInner>,
}

impl fmt::Debug for TotpService {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TotpService").finish_non_exhaustive()
    }
}

struct TotpInner {
    root: PathBuf,
    key: Option<UnlockedKey>,
    pending: std::collections::BTreeMap<String, PendingEntry>,
}

enum UnlockedKey {
    Passphrase(PassphraseVault),
    Keyring(mxcat_totp::KeyringVault),
}

impl UnlockedKey {
    fn seal_data(
        &self,
        namespace: KeyNamespace,
        generation: u64,
        plaintext: &[u8],
    ) -> Result<mxcat_totp::DataEnvelope, VaultError> {
        match self {
            Self::Passphrase(vault) => vault.seal_data(namespace, generation, plaintext),
            Self::Keyring(vault) => vault.seal_data(namespace, generation, plaintext),
        }
    }

    fn open_data(
        &self,
        envelope: &mxcat_totp::DataEnvelope,
    ) -> Result<Zeroizing<Vec<u8>>, VaultError> {
        match self {
            Self::Passphrase(vault) => vault.open_data(envelope),
            Self::Keyring(vault) => vault.open_data(envelope),
        }
    }
}

enum PendingKind {
    NewProfile {
        name: String,
        issuer: String,
        account: String,
    },
    Rotate {
        name: String,
        issuer: String,
        account: String,
        recovery: bool,
    },
}

struct PendingEntry {
    nonce: String,
    connection_id: u64,
    kind: PendingKind,
    seed: Zeroizing<[u8; SEED_BYTES]>,
    started_ms: u64,
    invalid_confirmations: u32,
}

impl PendingEntry {
    fn name(&self) -> &str {
        match &self.kind {
            PendingKind::NewProfile { name, .. } | PendingKind::Rotate { name, .. } => name,
        }
    }

    fn issuer(&self) -> &str {
        match &self.kind {
            PendingKind::NewProfile { issuer, .. } | PendingKind::Rotate { issuer, .. } => issuer,
        }
    }

    fn account(&self) -> &str {
        match &self.kind {
            PendingKind::NewProfile { account, .. } | PendingKind::Rotate { account, .. } => {
                account
            }
        }
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct VaultData {
    schema_version: u32,
    installation_id: String,
    factors: Vec<FactorRecord>,
    bindings: Vec<BindingRecord>,
    replay: Vec<ReplayRecord>,
    rate: Vec<RateRecord>,
}

impl VaultData {
    fn empty() -> Self {
        Self {
            schema_version: TOTP_VAULT_SCHEMA_VERSION,
            installation_id: String::new(),
            factors: Vec::new(),
            bindings: Vec::new(),
            replay: Vec::new(),
            rate: Vec::new(),
        }
    }

    fn validate(&self) -> Result<(), TotpRuntimeError> {
        if self.schema_version != TOTP_VAULT_SCHEMA_VERSION {
            return Err(TotpRuntimeError::Incompatible);
        }
        let populated = !self.factors.is_empty() || !self.bindings.is_empty();
        if populated && self.installation_id.is_empty() {
            return Err(TotpRuntimeError::Storage);
        }
        if !self.installation_id.is_empty() {
            if self.installation_id.len() != 32
                || !self
                    .installation_id
                    .bytes()
                    .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
            {
                return Err(TotpRuntimeError::Storage);
            }
            core::TotpInstallationId::new(&self.installation_id)
                .map_err(|_| TotpRuntimeError::Storage)?;
        }

        let mut factor_names = BTreeSet::new();
        for factor in &self.factors {
            TotpFactorName::new(&factor.name).map_err(|_| TotpRuntimeError::Storage)?;
            if !factor_names.insert(factor.name.as_str()) {
                return Err(TotpRuntimeError::Storage);
            }
            if factor.generation == 0 {
                return Err(TotpRuntimeError::Storage);
            }
            decode_seed_hex(&factor.seed_hex).map_err(|_| TotpRuntimeError::Storage)?;
        }

        let mut services = BTreeSet::new();
        for binding in &self.bindings {
            if binding.schema_version != TOTP_POLICY_SCHEMA_VERSION {
                return Err(TotpRuntimeError::Incompatible);
            }
            ServiceName::new(&binding.service).map_err(|_| TotpRuntimeError::Storage)?;
            TotpFactorName::new(&binding.factor).map_err(|_| TotpRuntimeError::Storage)?;
            if !services.insert(binding.service.as_str()) {
                return Err(TotpRuntimeError::Storage);
            }
            let factor = self
                .factor(&binding.factor)
                .ok_or(TotpRuntimeError::Storage)?;
            if binding.factor_generation != factor.generation || binding.policy_generation == 0 {
                return Err(TotpRuntimeError::Storage);
            }
        }

        if self.replay.len() > MAX_REPLAY_ENTRIES {
            return Err(TotpRuntimeError::Storage);
        }
        let mut replay_factors = BTreeSet::new();
        for record in &self.replay {
            TotpFactorName::new(&record.factor).map_err(|_| TotpRuntimeError::Storage)?;
            if !replay_factors.insert(record.factor.as_str()) {
                return Err(TotpRuntimeError::Storage);
            }
            let factor = self
                .factor(&record.factor)
                .ok_or(TotpRuntimeError::Storage)?;
            record
                .state
                .validate()
                .map_err(|_| TotpRuntimeError::Storage)?;
            if record.state.generation != factor.generation {
                return Err(TotpRuntimeError::Storage);
            }
        }

        if self.rate.len() > MAX_RATE_ENTRIES {
            return Err(TotpRuntimeError::Storage);
        }
        let mut rate_keys = BTreeSet::new();
        for record in &self.rate {
            TotpFactorName::new(&record.factor).map_err(|_| TotpRuntimeError::Storage)?;
            let factor = self
                .factor(&record.factor)
                .ok_or(TotpRuntimeError::Storage)?;
            if record.generation != factor.generation {
                return Err(TotpRuntimeError::Storage);
            }
            if let Some(peer) = &record.peer
                && (peer.is_empty()
                    || peer.len() > 255
                    || peer.chars().any(|c| c.is_control() || c.is_whitespace()))
            {
                return Err(TotpRuntimeError::Storage);
            }
            record
                .state
                .validate()
                .map_err(|_| TotpRuntimeError::Storage)?;
            if !rate_keys.insert((record.factor.as_str(), record.peer.as_deref())) {
                return Err(TotpRuntimeError::Storage);
            }
        }
        Ok(())
    }

    fn factor(&self, name: &str) -> Option<&FactorRecord> {
        self.factors.iter().find(|factor| factor.name == name)
    }

    fn factor_mut(&mut self, name: &str) -> Option<&mut FactorRecord> {
        self.factors.iter_mut().find(|factor| factor.name == name)
    }

    fn binding_for_service(&self, service: &str) -> Option<&BindingRecord> {
        self.bindings
            .iter()
            .find(|binding| binding.service == service)
    }

    fn bound_services(&self, factor: &str) -> Vec<String> {
        self.bindings
            .iter()
            .filter(|binding| binding.factor == factor)
            .map(|binding| binding.service.clone())
            .collect()
    }

    fn replay_for(&self, factor: &str, generation: u64) -> Result<ReplayState, TotpRuntimeError> {
        match self.replay.iter().find(|record| record.factor == factor) {
            None => ReplayState::new(generation).map_err(|_| TotpRuntimeError::Storage),
            Some(record) => {
                record
                    .state
                    .validate()
                    .map_err(|_| TotpRuntimeError::Storage)?;
                if record.state.generation != generation {
                    return Err(TotpRuntimeError::Incompatible);
                }
                Ok(record.state.clone())
            }
        }
    }

    fn set_replay(&mut self, factor: &str, state: ReplayState) {
        self.replay.retain(|record| record.factor != factor);
        self.replay.push(ReplayRecord {
            factor: factor.to_owned(),
            state,
        });
    }

    fn rate_entry(
        &self,
        factor: &str,
        generation: u64,
        peer: Option<&str>,
    ) -> Result<Option<RateState>, TotpRuntimeError> {
        match self.rate.iter().find(|record| {
            record.factor == factor
                && record.generation == generation
                && record.peer.as_deref() == peer
        }) {
            None => Ok(None),
            Some(record) => {
                record
                    .state
                    .validate()
                    .map_err(|_| TotpRuntimeError::Storage)?;
                Ok(Some(record.state.clone()))
            }
        }
    }

    fn rate_entry_mut(
        &mut self,
        factor: &str,
        generation: u64,
        peer: Option<&str>,
        now_secs: u64,
    ) -> Result<&mut RateState, TotpRuntimeError> {
        if let Some(index) = self.rate.iter().position(|record| {
            record.factor == factor
                && record.generation == generation
                && record.peer.as_deref() == peer
        }) {
            return Ok(&mut self.rate[index].state);
        }
        if self.rate.len() >= MAX_RATE_ENTRIES {
            return Err(TotpRuntimeError::RateLimited);
        }
        self.rate.push(RateRecord {
            factor: factor.to_owned(),
            generation,
            peer: peer.map(str::to_owned),
            state: RateState::new(),
        });
        let last = self.rate.len() - 1;
        let state = &mut self.rate[last].state;
        state.last_seen_secs = now_secs;
        Ok(state)
    }

    fn remove_factor_state(&mut self, factor: &str) {
        self.replay.retain(|record| record.factor != factor);
        self.rate.retain(|record| record.factor != factor);
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct FactorRecord {
    name: String,
    generation: u64,
    seed_hex: String,
}

impl Drop for FactorRecord {
    fn drop(&mut self) {
        self.seed_hex.zeroize();
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct BindingRecord {
    schema_version: u32,
    service: String,
    factor: String,
    factor_generation: u64,
    policy_generation: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ReplayRecord {
    factor: String,
    state: ReplayState,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct RateRecord {
    factor: String,
    generation: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    peer: Option<String>,
    state: RateState,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Anchor {
    schema_version: u32,
    installation_id: String,
    data_generation: u64,
    wrapped_generation: u64,
}

fn map_vault(error: VaultError) -> TotpRuntimeError {
    match error {
        VaultError::RollbackDetected => TotpRuntimeError::Rollback,
        VaultError::NamespaceMismatch
        | VaultError::UnsupportedSchemaVersion(_)
        | VaultError::UnsupportedKdfAlgorithm
        | VaultError::UnsupportedKdfVersion
        | VaultError::UnsupportedAead
        | VaultError::NonMonotonicGeneration => TotpRuntimeError::Incompatible,
        VaultError::InvalidPassphrase => TotpRuntimeError::InvalidRequest,
        VaultError::AuthenticationFailed => TotpRuntimeError::Storage,
        _ => TotpRuntimeError::Storage,
    }
}

fn random_bytes<const N: usize>() -> Result<[u8; N], TotpRuntimeError> {
    let mut bytes = [0u8; N];
    getrandom::fill(&mut bytes).map_err(|_| TotpRuntimeError::Storage)?;
    Ok(bytes)
}

fn random_hex_16() -> Result<String, TotpRuntimeError> {
    Ok(hex::encode(random_bytes::<16>()?))
}

fn decode_seed_hex(value: &str) -> Result<Zeroizing<[u8; SEED_BYTES]>, TotpRuntimeError> {
    if value.len() != SEED_BYTES * 2 {
        return Err(TotpRuntimeError::Storage);
    }
    let mut bytes = Zeroizing::new([0u8; SEED_BYTES]);
    hex::decode_to_slice(value, &mut bytes[..]).map_err(|_| TotpRuntimeError::Storage)?;
    Ok(bytes)
}

fn anchor_path(root: &Path) -> PathBuf {
    root.join(ANCHOR_FILE)
}

fn lock_path(root: &Path) -> PathBuf {
    root.join(LOCK_FILE)
}

fn read_private_file(path: &Path) -> Result<Option<Vec<u8>>, TotpRuntimeError> {
    let meta = match fs::symlink_metadata(path) {
        Ok(meta) => meta,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(_) => return Err(TotpRuntimeError::Storage),
    };
    validate_private_file(&meta).map_err(|_| TotpRuntimeError::Storage)?;
    if meta.len() > MAX_STATE_BYTES {
        return Err(TotpRuntimeError::Storage);
    }
    Ok(Some(fs::read(path).map_err(|_| TotpRuntimeError::Storage)?))
}

fn load_anchor(root: &Path) -> Result<Option<Anchor>, TotpRuntimeError> {
    let Some(bytes) = read_private_file(&anchor_path(root))? else {
        return Ok(None);
    };
    let anchor: Anchor = serde_json::from_slice(&bytes).map_err(|_| TotpRuntimeError::Storage)?;
    if anchor.schema_version != TOTP_VAULT_SCHEMA_VERSION {
        return Err(TotpRuntimeError::Incompatible);
    }
    if anchor.data_generation > 0 && anchor.installation_id.is_empty() {
        return Err(TotpRuntimeError::Storage);
    }
    Ok(Some(anchor))
}

fn save_anchor(root: &Path, anchor: &Anchor) -> Result<(), TotpRuntimeError> {
    let bytes = serde_json::to_vec(anchor).map_err(|_| TotpRuntimeError::Storage)?;
    atomic_write_private(&anchor_path(root), &bytes).map_err(|_| TotpRuntimeError::Storage)
}

fn acquire_lock(root: &Path) -> Result<Flock<File>, TotpRuntimeError> {
    let _ = VaultStore::open(root).map_err(map_vault)?;
    let path = lock_path(root);
    let mut options = OpenOptions::new();
    options.read(true).write(true).create(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let file = options.open(&path).map_err(|_| TotpRuntimeError::Storage)?;
    let meta = fs::symlink_metadata(&path).map_err(|_| TotpRuntimeError::Storage)?;
    validate_private_file(&meta).map_err(|_| TotpRuntimeError::Storage)?;
    Flock::lock(file, FlockArg::LockExclusive).map_err(|_| TotpRuntimeError::Storage)
}

fn load_data_locked(
    root: &Path,
    key: &UnlockedKey,
    vault: &VaultStore,
    anchor: Option<&Anchor>,
) -> Result<(VaultData, u64), TotpRuntimeError> {
    let stored = vault.load_data(KeyNamespace::Totp).map_err(map_vault)?;
    let declared_wrapped = vault
        .load_wrapped_key()
        .map_err(map_vault)?
        .map(|wrapped| wrapped.marker.generation);
    match stored {
        None => {
            if let Some(anchor) = anchor
                && anchor.data_generation > 0
            {
                return Err(TotpRuntimeError::Rollback);
            }
            if declared_wrapped.is_some() && matches!(key, UnlockedKey::Keyring(_)) {
                return Err(TotpRuntimeError::Incompatible);
            }
            Ok((VaultData::empty(), 0))
        }
        Some(stored) => {
            let anchor = anchor.ok_or(TotpRuntimeError::Rollback)?;
            if anchor.data_generation > stored.marker.generation {
                return Err(TotpRuntimeError::Rollback);
            }
            if anchor.data_generation != stored.marker.generation
                || anchor.data_generation != stored.envelope.generation
            {
                return Err(TotpRuntimeError::Incompatible);
            }
            match (&key, declared_wrapped) {
                (UnlockedKey::Passphrase(_), Some(generation)) => {
                    if anchor.wrapped_generation != generation || generation == 0 {
                        return Err(TotpRuntimeError::Rollback);
                    }
                }
                (UnlockedKey::Keyring(_), None) => {
                    if anchor.wrapped_generation != 0 {
                        return Err(TotpRuntimeError::Incompatible);
                    }
                }
                _ => return Err(TotpRuntimeError::Incompatible),
            }
            let plaintext = key.open_data(&stored.envelope).map_err(map_vault)?;
            let data: VaultData =
                serde_json::from_slice(&plaintext).map_err(|_| TotpRuntimeError::Storage)?;
            data.validate()?;
            if data.installation_id != anchor.installation_id {
                return Err(TotpRuntimeError::Rollback);
            }
            let _ = root;
            Ok((data, stored.marker.generation))
        }
    }
}

fn commit_data_locked(
    root: &Path,
    key: &UnlockedKey,
    vault: &VaultStore,
    current_generation: u64,
    data: &mut VaultData,
) -> Result<u64, TotpRuntimeError> {
    if data.installation_id.is_empty() && !data.factors.is_empty() {
        data.installation_id = random_hex_16()?;
    }
    data.validate()?;
    let next_generation = current_generation
        .checked_add(1)
        .ok_or(TotpRuntimeError::Storage)?;
    let plaintext =
        Zeroizing::new(serde_json::to_vec(data).map_err(|_| TotpRuntimeError::Storage)?);
    let envelope = key
        .seal_data(KeyNamespace::Totp, next_generation, &plaintext)
        .map_err(map_vault)?;
    vault.store_data_atomic(&envelope).map_err(map_vault)?;
    let wrapped_generation = vault
        .load_wrapped_key()
        .map_err(map_vault)?
        .map(|wrapped| wrapped.marker.generation)
        .unwrap_or(0);
    let anchor = Anchor {
        schema_version: TOTP_VAULT_SCHEMA_VERSION,
        installation_id: data.installation_id.clone(),
        data_generation: next_generation,
        wrapped_generation,
    };
    save_anchor(root, &anchor)?;
    Ok(next_generation)
}

impl TotpService {
    /// Create a service rooted at the profile TOTP state directory.
    pub fn new(paths: ProfilePaths) -> Self {
        Self {
            inner: Mutex::new(TotpInner {
                root: paths.profile_state_dir.join("totp"),
                key: None,
                pending: std::collections::BTreeMap::new(),
            }),
        }
    }

    /// Whether the vault currently holds unlocked key material.
    pub fn is_unlocked(&self) -> bool {
        self.inner
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .key
            .is_some()
    }

    /// Lock the vault, drop key material and discard pending enrollment seeds.
    pub fn lock(&self) {
        let mut inner = self
            .inner
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        inner.key = None;
        inner.pending.clear();
    }

    fn chosen_backend() -> VaultBackend {
        select_vault_backend()
    }

    /// Unlock the TOTP vault with a passphrase or create it when absent.
    ///
    /// The keyring backend is selected only when the OS Secret Service probe
    /// succeeds; otherwise the Argon2id passphrase vault is required. There is
    /// no default password.
    pub fn unlock(&self, passphrase: &str) -> Result<(), TotpRuntimeError> {
        if passphrase.is_empty() {
            return Err(TotpRuntimeError::InvalidRequest);
        }
        let mut inner = self
            .inner
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let root = inner.root.clone();
        let vault = VaultStore::open(&root).map_err(map_vault)?;
        let key = match Self::chosen_backend() {
            VaultBackend::SecretService => {
                if vault.load_wrapped_key().map_err(map_vault)?.is_some() {
                    return Err(TotpRuntimeError::Incompatible);
                }
                UnlockedKey::Keyring(mxcat_totp::KeyringVault::open_or_create().map_err(map_vault)?)
            }
            VaultBackend::PassphraseRequired => {
                let secret = SecretString::from(passphrase.to_owned());
                let stored = vault.load_wrapped_key().map_err(map_vault)?;
                let passphrase_vault = match stored {
                    Some(stored) => {
                        PassphraseVault::unlock(&secret, &stored.wrapped).map_err(map_vault)?
                    }
                    None => {
                        let created = PassphraseVault::create(&secret).map_err(map_vault)?;
                        vault
                            .store_wrapped_key_atomic(created.wrapped())
                            .map_err(map_vault)?;
                        created
                    }
                };
                UnlockedKey::Passphrase(passphrase_vault)
            }
        };
        {
            let _lock = acquire_lock(&root)?;
            let anchor = load_anchor(&root)?;
            let _ = load_data_locked(&root, &key, &vault, anchor.as_ref())?;
        }
        inner.key = Some(key);
        Ok(())
    }

    /// Re-establish local administrative authority with OS keyring or vault
    /// passphrase reauthentication.
    pub fn reauthenticate(&self, passphrase: Option<&SecretText>) -> Result<(), TotpRuntimeError> {
        let mut inner = self
            .inner
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let root = inner.root.clone();
        let vault = VaultStore::open(&root).map_err(map_vault)?;
        match Self::chosen_backend() {
            VaultBackend::SecretService => {
                let key = mxcat_totp::KeyringVault::open_or_create().map_err(map_vault)?;
                inner.key = Some(UnlockedKey::Keyring(key));
                Ok(())
            }
            VaultBackend::PassphraseRequired => {
                let Some(passphrase) = passphrase else {
                    return Err(TotpRuntimeError::AdminAuthRequired);
                };
                if passphrase.is_empty() || passphrase.expose().len() > 1024 {
                    return Err(TotpRuntimeError::AdminAuthRequired);
                }
                let stored = vault
                    .load_wrapped_key()
                    .map_err(|_| TotpRuntimeError::AdminAuthRequired)?
                    .ok_or(TotpRuntimeError::AdminAuthRequired)?;
                let secret = SecretString::from(passphrase.expose().to_owned());
                let unlocked = PassphraseVault::unlock(&secret, &stored.wrapped)
                    .map_err(|_| TotpRuntimeError::AdminAuthRequired)?;
                inner.key = Some(UnlockedKey::Passphrase(unlocked));
                Ok(())
            }
        }
    }

    fn purge_pending(inner: &mut TotpInner, now_mono_ms: u64) {
        inner.pending.retain(|_, entry| {
            now_mono_ms.saturating_sub(entry.started_ms) < ENROLLMENT_PENDING_TTL_MS
        });
    }

    fn transact<R>(
        &self,
        now_mono_ms: u64,
        f: impl FnOnce(
            &mut TotpInner,
            &mut VaultData,
            u64,
            &UnlockedKey,
        ) -> Result<(R, bool), TotpRuntimeError>,
    ) -> Result<R, TotpRuntimeError> {
        let mut inner = self
            .inner
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        Self::purge_pending(&mut inner, now_mono_ms);
        let key = inner.key.take().ok_or(TotpRuntimeError::Locked)?;
        let root = inner.root.clone();
        let outcome = (|| -> Result<R, TotpRuntimeError> {
            let vault = VaultStore::open(&root).map_err(map_vault)?;
            let _lock = acquire_lock(&root)?;
            let anchor = load_anchor(&root)?;
            let (mut data, current_generation) =
                load_data_locked(&root, &key, &vault, anchor.as_ref())?;
            let (result, dirty) = f(&mut inner, &mut data, current_generation, &key)?;
            if dirty {
                commit_data_locked(&root, &key, &vault, current_generation, &mut data)?;
            }
            Ok(result)
        })();
        inner.key = Some(key);
        outcome
    }

    fn read_data<R>(
        &self,
        now_mono_ms: u64,
        f: impl FnOnce(&VaultData) -> R,
    ) -> Result<R, TotpRuntimeError> {
        self.transact(now_mono_ms, |_inner, data, _generation, _key| {
            Ok((f(data), false))
        })
    }

    /// Non-secret store state summary for list/capability output.
    pub fn list(&self, policies: &ServicePolicyState, now_mono_ms: u64) -> TotpListSummary {
        let backend = match Self::chosen_backend() {
            VaultBackend::SecretService => "keyring",
            VaultBackend::PassphraseRequired => "passphrase",
        }
        .to_owned();
        let mut bindings = Vec::new();
        for policy in &policies.policies {
            if policy.is_totp() {
                bindings.push(TotpBindingInfo {
                    service: policy.service.clone(),
                    factor: None,
                    installation_id: None,
                    factor_generation: None,
                    policy_generation: None,
                    state: "blocked".to_owned(),
                });
            }
        }
        let locked = {
            let inner = self
                .inner
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            if inner.key.is_some() {
                None
            } else {
                let root = inner.root.clone();
                let state = match VaultStore::open(&root) {
                    Err(_) => {
                        return TotpListSummary {
                            vault_state: "corrupt".to_owned(),
                            backend,
                            installation_id: None,
                            profiles: Vec::new(),
                            bindings,
                        };
                    }
                    Ok(vault) => match vault.load_data(KeyNamespace::Totp) {
                        Err(VaultError::RollbackDetected) => "rollback",
                        Err(_) => "corrupt",
                        Ok(Some(_)) => "locked",
                        Ok(None) => {
                            if vault.load_wrapped_key().ok().flatten().is_some() {
                                "locked"
                            } else {
                                "uninitialized"
                            }
                        }
                    },
                };
                Some(state)
            }
        };
        if let Some(state) = locked {
            for binding in &mut bindings {
                binding.state = state.to_owned();
            }
            return TotpListSummary {
                vault_state: state.to_owned(),
                backend,
                installation_id: None,
                profiles: Vec::new(),
                bindings,
            };
        }
        match self.read_data(now_mono_ms, |data| {
            let mut profiles = Vec::new();
            for factor in &data.factors {
                profiles.push(TotpProfileSummary {
                    name: factor.name.clone(),
                    generation: factor.generation,
                    bound_services: data.bound_services(&factor.name),
                    state: "active".to_owned(),
                });
            }
            let mut unlocked_bindings = Vec::new();
            for binding in &data.bindings {
                let factor = data.factor(&binding.factor);
                let state = if factor
                    .is_some_and(|factor| factor.generation == binding.factor_generation)
                {
                    "bound"
                } else {
                    "invalid"
                };
                unlocked_bindings.push(TotpBindingInfo {
                    service: binding.service.clone(),
                    factor: Some(binding.factor.clone()),
                    installation_id: Some(data.installation_id.clone()),
                    factor_generation: Some(binding.factor_generation),
                    policy_generation: Some(binding.policy_generation),
                    state: state.to_owned(),
                });
            }
            let vault_state = if data.factors.is_empty() && data.bindings.is_empty() {
                "uninitialized"
            } else {
                "unlocked"
            };
            TotpListSummary {
                vault_state: vault_state.to_owned(),
                backend: String::new(),
                installation_id: (!data.installation_id.is_empty())
                    .then(|| data.installation_id.clone()),
                profiles,
                bindings: unlocked_bindings,
            }
        }) {
            Ok(mut summary) => {
                summary.backend = backend;
                summary
            }
            Err(TotpRuntimeError::Rollback) => TotpListSummary {
                vault_state: "rollback".to_owned(),
                backend,
                installation_id: None,
                profiles: Vec::new(),
                bindings,
            },
            Err(_) => TotpListSummary {
                vault_state: "corrupt".to_owned(),
                backend,
                installation_id: None,
                profiles: Vec::new(),
                bindings,
            },
        }
    }

    fn start_pending(
        &self,
        kind: PendingKind,
        connection_id: u64,
        now_mono_ms: u64,
    ) -> Result<TotpEnrollmentStarted, TotpRuntimeError> {
        let name = match &kind {
            PendingKind::NewProfile { name, .. } | PendingKind::Rotate { name, .. } => name.clone(),
        };
        // Require an unlocked, readable vault before creating a pending seed.
        self.read_data(now_mono_ms, |data| {
            if matches!(&kind, PendingKind::Rotate { .. }) && data.factor(&name).is_none() {
                return Err(TotpRuntimeError::NotFound);
            }
            if matches!(&kind, PendingKind::NewProfile { .. }) && data.factor(&name).is_some() {
                return Err(TotpRuntimeError::AlreadyExists);
            }
            Ok(())
        })??;
        let mut inner = self
            .inner
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        Self::purge_pending(&mut inner, now_mono_ms);
        if inner.pending.len() >= MAX_PENDING_ENROLLMENTS
            || inner.pending.values().any(|entry| entry.name() == name)
        {
            return Err(TotpRuntimeError::InvalidRequest);
        }
        let seed = Zeroizing::new(random_bytes::<SEED_BYTES>()?);
        let enrollment_id = random_hex_16()?;
        let nonce = random_hex_16()?;
        inner.pending.insert(
            enrollment_id.clone(),
            PendingEntry {
                nonce: nonce.clone(),
                connection_id,
                kind,
                seed,
                started_ms: now_mono_ms,
                invalid_confirmations: 0,
            },
        );
        Ok(TotpEnrollmentStarted {
            enrollment_id,
            nonce,
            name,
            expires_in_ms: ENROLLMENT_PENDING_TTL_MS,
        })
    }

    /// Begin a new random profile enrollment. The seed stays in memory only.
    pub fn init_begin(
        &self,
        name: &str,
        issuer: Option<&str>,
        account: Option<&str>,
        connection_id: u64,
        now_mono_ms: u64,
    ) -> Result<TotpEnrollmentStarted, TotpRuntimeError> {
        let name = super::validate_factor_name(name)?;
        let issuer = issuer.unwrap_or(mxcat_totp::DEFAULT_ISSUER).to_owned();
        let account = account.unwrap_or(&name).to_owned();
        super::validate_label(&issuer, 128)?;
        super::validate_label(&account, 256)?;
        self.start_pending(
            PendingKind::NewProfile {
                name,
                issuer,
                account,
            },
            connection_id,
            now_mono_ms,
        )
    }

    /// Render the pending enrollment QR as redacted secret text for the same
    /// owning IPC connection and nonce only.
    pub fn enrollment_qr(
        &self,
        enrollment_id: &str,
        nonce: &str,
        connection_id: u64,
        now_mono_ms: u64,
    ) -> Result<SecretText, TotpRuntimeError> {
        super::validate_hex_id(enrollment_id)?;
        super::validate_hex_id(nonce)?;
        let mut inner = self
            .inner
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        Self::purge_pending(&mut inner, now_mono_ms);
        let entry = inner
            .pending
            .get(enrollment_id)
            .ok_or(TotpRuntimeError::EnrollmentFailed)?;
        if entry.connection_id != connection_id || entry.nonce != nonce {
            return Err(TotpRuntimeError::AdminAuthRequired);
        }
        let seed = TotpSeed::from_bytes(*entry.seed);
        let qr = seed
            .enrollment_terminal_qr(entry.issuer(), entry.account())
            .map_err(|_| TotpRuntimeError::Storage)?;
        Ok(SecretText::new(qr.as_str().to_owned()))
    }

    /// Cancel a pending enrollment/rotation flow.
    pub fn init_cancel(
        &self,
        enrollment_id: &str,
        nonce: &str,
        connection_id: u64,
    ) -> Result<(), TotpRuntimeError> {
        super::validate_hex_id(enrollment_id)?;
        super::validate_hex_id(nonce)?;
        let mut inner = self
            .inner
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let Some(entry) = inner.pending.get(enrollment_id) else {
            return Err(TotpRuntimeError::NotFound);
        };
        if entry.connection_id != connection_id || entry.nonce != nonce {
            return Err(TotpRuntimeError::AdminAuthRequired);
        }
        inner.pending.remove(enrollment_id);
        Ok(())
    }

    /// Confirm a pending new profile.
    pub fn init_confirm(
        &self,
        enrollment_id: &str,
        nonce: &str,
        connection_id: u64,
        code: &SecretText,
        now_unix_secs: u64,
        now_mono_ms: u64,
    ) -> Result<TotpProfileSummary, TotpRuntimeError> {
        super::validate_hex_id(enrollment_id)?;
        super::validate_hex_id(nonce)?;
        super::validate_code_secret(code)?;
        super::validate_wall_time(now_unix_secs)?;
        let result = self.transact(now_mono_ms, |inner, data, _generation, _key| {
            let Some(entry) = inner.pending.get(enrollment_id) else {
                return Err(TotpRuntimeError::EnrollmentFailed);
            };
            if entry.connection_id != connection_id || entry.nonce != nonce {
                return Err(TotpRuntimeError::AdminAuthRequired);
            }
            let name = entry.name().to_owned();
            let seed = Zeroizing::new(*entry.seed);
            let step = match verify_seed_step(&seed, code.expose(), now_unix_secs) {
                Ok(step) => step,
                Err(_) => {
                    let discard = if let Some(entry) = inner.pending.get_mut(enrollment_id) {
                        entry.invalid_confirmations = entry.invalid_confirmations.saturating_add(1);
                        entry.invalid_confirmations >= ENROLLMENT_MAX_INVALID_CONFIRMATIONS
                    } else {
                        true
                    };
                    if discard {
                        inner.pending.remove(enrollment_id);
                    }
                    return Ok((Err(TotpRuntimeError::Denied), false));
                }
            };
            let PendingKind::NewProfile { .. } = &inner.pending[enrollment_id].kind else {
                return Err(TotpRuntimeError::InvalidRequest);
            };
            if data.factor(&name).is_some() {
                return Err(TotpRuntimeError::AlreadyExists);
            }
            if data.installation_id.is_empty() {
                data.installation_id = random_hex_16()?;
            }
            data.factors.push(FactorRecord {
                name: name.clone(),
                generation: 1,
                seed_hex: hex::encode(*seed),
            });
            let replay = ReplayState {
                schema_version: TOTP_POLICY_SCHEMA_VERSION,
                generation: 1,
                high_water_step: Some(step),
            };
            data.set_replay(&name, replay);
            Ok((
                Ok(TotpProfileSummary {
                    name,
                    generation: 1,
                    bound_services: Vec::new(),
                    state: "active".to_owned(),
                }),
                true,
            ))
        })?;
        if result.is_ok() {
            let mut inner = self
                .inner
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            inner.pending.remove(enrollment_id);
        }
        result
    }

    /// Stage a rotation or loss-of-authenticator recovery.
    #[allow(clippy::too_many_arguments)]
    pub fn rotate_begin(
        &self,
        name: &str,
        issuer: Option<&str>,
        account: Option<&str>,
        recovery: bool,
        reauth: Option<&SecretText>,
        connection_id: u64,
        now_mono_ms: u64,
    ) -> Result<TotpEnrollmentStarted, TotpRuntimeError> {
        let name = super::validate_factor_name(name)?;
        let issuer = issuer.unwrap_or(mxcat_totp::DEFAULT_ISSUER).to_owned();
        let account = account.unwrap_or(&name).to_owned();
        super::validate_label(&issuer, 128)?;
        super::validate_label(&account, 256)?;
        self.reauthenticate(reauth)?;
        self.start_pending(
            PendingKind::Rotate {
                name,
                issuer,
                account,
                recovery,
            },
            connection_id,
            now_mono_ms,
        )
    }

    /// Confirm a staged rotation; atomically switches seed and generation and
    /// updates every bound service's policy generation.
    pub fn rotate_confirm(
        &self,
        enrollment_id: &str,
        nonce: &str,
        connection_id: u64,
        code: &SecretText,
        now_unix_secs: u64,
        now_mono_ms: u64,
    ) -> Result<TotpRotateOutcome, TotpRuntimeError> {
        super::validate_hex_id(enrollment_id)?;
        super::validate_hex_id(nonce)?;
        super::validate_code_secret(code)?;
        super::validate_wall_time(now_unix_secs)?;
        let result = self.transact(now_mono_ms, |inner, data, _generation, _key| {
            let Some(entry) = inner.pending.get(enrollment_id) else {
                return Err(TotpRuntimeError::EnrollmentFailed);
            };
            if entry.connection_id != connection_id || entry.nonce != nonce {
                return Err(TotpRuntimeError::AdminAuthRequired);
            }
            let name = entry.name().to_owned();
            let seed = Zeroizing::new(*entry.seed);
            let step = match verify_seed_step(&seed, code.expose(), now_unix_secs) {
                Ok(step) => step,
                Err(_) => {
                    let discard = if let Some(entry) = inner.pending.get_mut(enrollment_id) {
                        entry.invalid_confirmations = entry.invalid_confirmations.saturating_add(1);
                        entry.invalid_confirmations >= ENROLLMENT_MAX_INVALID_CONFIRMATIONS
                    } else {
                        true
                    };
                    if discard {
                        inner.pending.remove(enrollment_id);
                    }
                    return Ok((Err(TotpRuntimeError::Denied), false));
                }
            };
            let recovery = match &inner.pending[enrollment_id].kind {
                PendingKind::Rotate { recovery, .. } => *recovery,
                _ => return Err(TotpRuntimeError::InvalidRequest),
            };
            tracing::debug!(recovery, "TOTP rotation confirmed");
            let current_generation = data
                .factor(&name)
                .ok_or(TotpRuntimeError::NotFound)?
                .generation;
            let next_generation = current_generation
                .checked_add(1)
                .ok_or(TotpRuntimeError::Incompatible)?;
            let mut invalidated = Vec::new();
            for binding in data
                .bindings
                .iter_mut()
                .filter(|binding| binding.factor == name)
            {
                binding.factor_generation = next_generation;
                binding.policy_generation = binding
                    .policy_generation
                    .checked_add(1)
                    .ok_or(TotpRuntimeError::Incompatible)?;
                invalidated.push(binding.service.clone());
            }
            let factor = data.factor_mut(&name).ok_or(TotpRuntimeError::NotFound)?;
            factor.generation = next_generation;
            factor.seed_hex.zeroize();
            factor.seed_hex = hex::encode(*seed);
            data.remove_factor_state(&name);
            let replay = ReplayState {
                schema_version: TOTP_POLICY_SCHEMA_VERSION,
                generation: next_generation,
                high_water_step: Some(step),
            };
            data.set_replay(&name, replay);
            let _rotation = {
                let mut metadata = RotationMetadata::new();
                while metadata.generation.get() < next_generation {
                    let _ = metadata.rotate();
                }
                metadata
            };
            Ok((
                Ok(TotpRotateOutcome {
                    name,
                    generation: next_generation,
                    invalidated_services: invalidated,
                }),
                true,
            ))
        })?;
        if result.is_ok() {
            let mut inner = self
                .inner
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            inner.pending.remove(enrollment_id);
        }
        result
    }

    /// Local verification test under shared durable replay and rate controls.
    pub fn verify_local(
        &self,
        name: &str,
        code: &SecretText,
        now_unix_secs: u64,
        now_rate_secs: u64,
        now_mono_ms: u64,
    ) -> Result<(), TotpRuntimeError> {
        let name = super::validate_factor_name(name)?;
        super::validate_code_secret(code)?;
        super::validate_wall_time(now_unix_secs)?;
        let result: Result<(), TotpRuntimeError> =
            self.transact(now_mono_ms, |_inner, data, _gen, _key| {
                let factor = data.factor(&name).ok_or(TotpRuntimeError::NotFound)?;
                let generation = factor.generation;
                match verify_factor_in_data(
                    data,
                    &name,
                    generation,
                    "local-admin",
                    code.expose(),
                    now_unix_secs,
                    now_rate_secs,
                )? {
                    FactorVerification::Approved { .. } => Ok((Ok(()), true)),
                    FactorVerification::Rejected => Ok((Err(TotpRuntimeError::Denied), true)),
                    FactorVerification::RateLimited => {
                        Ok((Err(TotpRuntimeError::RateLimited), false))
                    }
                    FactorVerification::Unavailable => Err(TotpRuntimeError::Storage),
                }
            })?;
        result
    }

    /// Remove an unbound profile after verifying its current code.
    pub fn remove(
        &self,
        name: &str,
        code: &SecretText,
        confirmed: bool,
        now_unix_secs: u64,
        now_rate_secs: u64,
        now_mono_ms: u64,
    ) -> Result<(), TotpRuntimeError> {
        let name = super::validate_factor_name(name)?;
        super::validate_code_secret(code)?;
        if !confirmed {
            return Err(TotpRuntimeError::InvalidRequest);
        }
        super::validate_wall_time(now_unix_secs)?;
        let result: Result<(), TotpRuntimeError> =
            self.transact(now_mono_ms, |_inner, data, _gen, _key| {
                if data.bindings.iter().any(|binding| binding.factor == name) {
                    return Err(TotpRuntimeError::Bound);
                }
                let generation = data
                    .factor(&name)
                    .ok_or(TotpRuntimeError::NotFound)?
                    .generation;
                match verify_factor_in_data(
                    data,
                    &name,
                    generation,
                    "local-admin",
                    code.expose(),
                    now_unix_secs,
                    now_rate_secs,
                )? {
                    FactorVerification::Approved { .. } => {
                        data.factors.retain(|factor| factor.name != name);
                        data.remove_factor_state(&name);
                        Ok((Ok(()), true))
                    }
                    FactorVerification::Rejected => Ok((Err(TotpRuntimeError::Denied), true)),
                    FactorVerification::RateLimited => {
                        Ok((Err(TotpRuntimeError::RateLimited), false))
                    }
                    FactorVerification::Unavailable => Err(TotpRuntimeError::Storage),
                }
            })?;
        result
    }

    /// Resolve sticky listener policy for one service, persisting a newly
    /// created binding before advertisement.
    pub(crate) fn resolve_listener(
        &self,
        service: &ServiceName,
        requested_factor: Option<&str>,
        existing_required_method: Option<&str>,
        now_mono_ms: u64,
    ) -> Result<ListenerTotpResolution, TotpRuntimeError> {
        service
            .validate()
            .map_err(|_| TotpRuntimeError::InvalidRequest)?;
        if let Some(method) = existing_required_method
            && method != core::AuthorizationMethod::DEVICE_V1_ID
            && method != core::TOTP_AUTH_METHOD
        {
            return Err(TotpRuntimeError::InvalidRequest);
        }
        let requested = requested_factor
            .map(super::validate_factor_name)
            .transpose()?;
        if existing_required_method == Some(core::TOTP_AUTH_METHOD) {
            return self.transact(now_mono_ms, |_inner, data, _gen, _key| {
                let binding = data
                    .binding_for_service(service.as_str())
                    .ok_or(TotpRuntimeError::SecretMissing)?
                    .clone();
                if let Some(requested) = &requested
                    && requested != &binding.factor
                {
                    return Ok((Err(TotpRuntimeError::Denied), false));
                }
                let factor = data
                    .factor(&binding.factor)
                    .ok_or(TotpRuntimeError::SecretMissing)?;
                if factor.generation != binding.factor_generation {
                    return Err(TotpRuntimeError::SecretMissing);
                }
                let core_binding = core_binding(data, &binding)?;
                Ok((
                    Ok(ListenerTotpResolution::UseExisting(
                        core_binding,
                        binding.policy_generation,
                    )),
                    false,
                ))
            })?;
        }
        if let Some(requested) = requested {
            return self.transact(now_mono_ms, |_inner, data, _gen, _key| {
                if data.binding_for_service(service.as_str()).is_some() {
                    return Err(TotpRuntimeError::Incompatible);
                }
                let factor = data.factor(&requested).ok_or(TotpRuntimeError::NotFound)?;
                if data.installation_id.is_empty() {
                    return Err(TotpRuntimeError::SecretMissing);
                }
                let generation = factor.generation;
                let binding_record = BindingRecord {
                    schema_version: TOTP_POLICY_SCHEMA_VERSION,
                    service: service.as_str().to_owned(),
                    factor: requested.clone(),
                    factor_generation: generation,
                    policy_generation: 1,
                };
                let core_binding = core_binding(data, &binding_record)?;
                data.bindings.push(binding_record);
                Ok((Ok(ListenerTotpResolution::Create(core_binding, 1)), true))
            })?;
        }
        self.read_data(now_mono_ms, |data| {
            if data.binding_for_service(service.as_str()).is_some() {
                Err(TotpRuntimeError::Incompatible)
            } else {
                Ok(ListenerTotpResolution::DeviceOnly)
            }
        })?
    }

    /// Explicit administrative binding or replacement on a stopped service.
    pub fn bind_factor(
        &self,
        service: &ServiceName,
        factor: &str,
        reauth: Option<&SecretText>,
        now_mono_ms: u64,
    ) -> Result<(TotpBinding, u64), TotpRuntimeError> {
        service
            .validate()
            .map_err(|_| TotpRuntimeError::InvalidRequest)?;
        let factor = super::validate_factor_name(factor)?;
        self.reauthenticate(reauth)?;
        self.transact(now_mono_ms, |_inner, data, _gen, _key| {
            let factor_record = data.factor(&factor).ok_or(TotpRuntimeError::NotFound)?;
            let generation = factor_record.generation;
            let policy_generation = match data.binding_for_service(service.as_str()) {
                Some(binding) => binding
                    .policy_generation
                    .checked_add(1)
                    .ok_or(TotpRuntimeError::Incompatible)?,
                None => 1,
            };
            let binding_record = BindingRecord {
                schema_version: TOTP_POLICY_SCHEMA_VERSION,
                service: service.as_str().to_owned(),
                factor: factor.clone(),
                factor_generation: generation,
                policy_generation,
            };
            let core_binding = core_binding(data, &binding_record)?;
            data.bindings
                .retain(|binding| binding.service != service.as_str());
            data.bindings.push(binding_record);
            Ok((Ok((core_binding, policy_generation)), true))
        })?
    }

    /// Explicit administrative unbind on a stopped service.
    pub fn unbind_service(
        &self,
        service: &ServiceName,
        reauth: Option<&SecretText>,
        confirmed: bool,
        now_mono_ms: u64,
    ) -> Result<(), TotpRuntimeError> {
        service
            .validate()
            .map_err(|_| TotpRuntimeError::InvalidRequest)?;
        if !confirmed {
            return Err(TotpRuntimeError::InvalidRequest);
        }
        self.reauthenticate(reauth)?;
        self.transact(now_mono_ms, |_inner, data, _gen, _key| {
            let before = data.bindings.len();
            data.bindings
                .retain(|binding| binding.service != service.as_str());
            if before == data.bindings.len() {
                return Err(TotpRuntimeError::NotFound);
            }
            Ok((Ok(()), true))
        })?
    }

    /// Return services bound to the named factor.
    pub(crate) fn bound_services(
        &self,
        factor: &str,
        now_mono_ms: u64,
    ) -> Result<Vec<String>, TotpRuntimeError> {
        let factor = super::validate_factor_name(factor)?;
        self.read_data(now_mono_ms, |data| Ok(data.bound_services(&factor)))?
    }

    /// Verify a binding is still backed by the current unlocked secret.
    pub(crate) fn check_binding(
        &self,
        binding: &TotpBinding,
        now_mono_ms: u64,
    ) -> Result<(), TotpRuntimeError> {
        binding
            .validate()
            .map_err(|_| TotpRuntimeError::Incompatible)?;
        self.read_data(now_mono_ms, |data| {
            if data.installation_id != binding.installation().as_str() {
                return Err(TotpRuntimeError::Incompatible);
            }
            let factor = data
                .factor(binding.factor().as_str())
                .ok_or(TotpRuntimeError::SecretMissing)?;
            if factor.generation != binding.factor_generation().get() {
                return Err(TotpRuntimeError::SecretMissing);
            }
            Ok(())
        })?
    }

    /// Durable verification and consumption for the handshake verifier.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn verify_and_consume(
        &self,
        factor: &str,
        generation: u64,
        peer: &str,
        code: &str,
        now_unix_secs: u64,
        now_rate_secs: u64,
        now_mono_ms: u64,
    ) -> FactorVerification {
        if super::validate_wall_time(now_unix_secs).is_err() {
            return FactorVerification::Unavailable;
        }
        let outcome = self.transact(now_mono_ms, |_inner, data, _gen, _key| {
            let Some(record) = data.factor(factor) else {
                return Ok((FactorVerification::Unavailable, false));
            };
            if record.generation != generation {
                return Ok((FactorVerification::Unavailable, false));
            }
            match verify_factor_in_data(
                data,
                factor,
                generation,
                peer,
                code,
                now_unix_secs,
                now_rate_secs,
            ) {
                Ok(FactorVerification::Approved { step }) => {
                    Ok((FactorVerification::Approved { step }, true))
                }
                Ok(FactorVerification::Rejected) => Ok((FactorVerification::Rejected, true)),
                Ok(FactorVerification::RateLimited) => Ok((FactorVerification::RateLimited, false)),
                Ok(FactorVerification::Unavailable) => Ok((FactorVerification::Unavailable, false)),
                Err(TotpRuntimeError::RateLimited) => Ok((FactorVerification::RateLimited, false)),
                Err(_) => Ok((FactorVerification::Unavailable, false)),
            }
        });
        outcome.unwrap_or(FactorVerification::Unavailable)
    }

    /// Create a core listener policy and authorizer for one bound service.
    pub(crate) fn authorizer_for(
        &self,
        service: &ServiceName,
        existing: Option<TotpAuthorizer>,
        approved_peers: impl IntoIterator<Item = DeviceId>,
        now_mono_ms: u64,
    ) -> Result<TotpAuthorizer, TotpRuntimeError> {
        let binding = self.transact(now_mono_ms, |_inner, data, _gen, _key| {
            let record = data
                .binding_for_service(service.as_str())
                .ok_or(TotpRuntimeError::SecretMissing)?
                .clone();
            let factor = data
                .factor(&record.factor)
                .ok_or(TotpRuntimeError::SecretMissing)?;
            if factor.generation != record.factor_generation {
                return Err(TotpRuntimeError::SecretMissing);
            }
            Ok((core_binding(data, &record)?, false))
        })?;
        let peers: Vec<DeviceId> = approved_peers.into_iter().collect();
        let policy = TotpListenerPolicy::new(binding)
            .map_err(|_| TotpRuntimeError::Incompatible)?
            .with_approved_peers(peers.clone());
        if let Some(mut authorizer) = existing
            && authorizer.policy_binding() == policy.binding()
        {
            // Keep local approval synchronized with current trust state.
            for peer in &peers {
                authorizer.approve_peer(peer.clone());
            }
            return Ok(authorizer);
        }
        TotpAuthorizer::new(policy).map_err(|_| TotpRuntimeError::Incompatible)
    }
}

fn core_binding(
    data: &VaultData,
    binding: &BindingRecord,
) -> Result<TotpBinding, TotpRuntimeError> {
    if binding.schema_version != TOTP_POLICY_SCHEMA_VERSION {
        return Err(TotpRuntimeError::Incompatible);
    }
    if data.installation_id.is_empty() {
        return Err(TotpRuntimeError::SecretMissing);
    }
    let service = ServiceName::new(&binding.service).map_err(|_| TotpRuntimeError::Storage)?;
    let factor = TotpFactorName::new(&binding.factor).map_err(|_| TotpRuntimeError::Storage)?;
    let installation =
        TotpInstallationId::new(&data.installation_id).map_err(|_| TotpRuntimeError::Storage)?;
    let factor_generation =
        FactorGeneration::new(binding.factor_generation).map_err(|_| TotpRuntimeError::Storage)?;
    let policy_generation =
        PolicyGeneration::new(binding.policy_generation).map_err(|_| TotpRuntimeError::Storage)?;
    TotpBinding::new(
        service,
        factor,
        installation,
        factor_generation,
        policy_generation,
    )
    .map_err(|_| TotpRuntimeError::Storage)
}

fn verify_seed_step(
    seed: &[u8; SEED_BYTES],
    code: &str,
    now_unix_secs: u64,
) -> Result<u64, TotpRuntimeError> {
    validate_wall_time(now_unix_secs).map_err(|_| TotpRuntimeError::Denied)?;
    let seed = TotpSeed::from_bytes(*seed);
    seed.verify_str(code, now_unix_secs)
        .map(|verified| verified.step())
        .map_err(|_| TotpRuntimeError::Denied)
}

fn rate_check(
    data: &VaultData,
    factor: &str,
    generation: u64,
    peer: &str,
    now_secs: u64,
) -> Result<(), TotpRuntimeError> {
    let mut factor_state = data
        .rate_entry(factor, generation, None)?
        .unwrap_or_default();
    factor_state.session_attempts = 0;
    factor_state.peer_factor_failures = FailureWindow::default();
    factor_state
        .check(now_secs)
        .map_err(|_| TotpRuntimeError::RateLimited)?;
    let mut peer_state = data
        .rate_entry(factor, generation, Some(peer))?
        .unwrap_or_default();
    peer_state.session_attempts = 0;
    peer_state.factor_failures = FailureWindow::default();
    peer_state
        .check(now_secs)
        .map_err(|_| TotpRuntimeError::RateLimited)?;
    Ok(())
}

fn record_rate_failure(
    data: &mut VaultData,
    factor: &str,
    generation: u64,
    peer: &str,
    now_secs: u64,
) -> Result<(), TotpRuntimeError> {
    {
        let state = data.rate_entry_mut(factor, generation, None, now_secs)?;
        state.session_attempts = 0;
        state.peer_factor_failures = FailureWindow::default();
        let _ = state.record_failure(now_secs);
        state.peer_factor_failures = FailureWindow::default();
    }
    {
        let state = data.rate_entry_mut(factor, generation, Some(peer), now_secs)?;
        state.session_attempts = 0;
        state.factor_failures = FailureWindow::default();
        let _ = state.record_failure(now_secs);
        state.factor_failures = FailureWindow::default();
    }
    Ok(())
}

fn record_rate_success(
    data: &mut VaultData,
    factor: &str,
    generation: u64,
    peer: &str,
    now_secs: u64,
) {
    if let Ok(state) = data.rate_entry_mut(factor, generation, None, now_secs) {
        state.session_attempts = 0;
        state.peer_factor_failures = FailureWindow::default();
        state.record_success(now_secs);
    }
    if let Ok(state) = data.rate_entry_mut(factor, generation, Some(peer), now_secs) {
        // Clear only this peer's counter; factor-wide failures remain.
        state.peer_factor_failures = FailureWindow::default();
        state.factor_failures = FailureWindow::default();
        state.cooldown_until_secs = None;
        state.record_success(now_secs);
    }
}

fn verify_factor_in_data(
    data: &mut VaultData,
    factor: &str,
    generation: u64,
    peer: &str,
    code: &str,
    now_unix_secs: u64,
    now_rate_secs: u64,
) -> Result<FactorVerification, TotpRuntimeError> {
    if validate_wall_time(now_unix_secs).is_err() {
        return Ok(FactorVerification::Unavailable);
    }
    if rate_check(data, factor, generation, peer, now_rate_secs).is_err() {
        return Ok(FactorVerification::RateLimited);
    }
    let seed = {
        let record = data.factor(factor).ok_or(TotpRuntimeError::SecretMissing)?;
        if record.generation != generation {
            return Ok(FactorVerification::Unavailable);
        }
        decode_seed_hex(&record.seed_hex)?
    };
    let step = match verify_seed_step(&seed, code, now_unix_secs) {
        Ok(step) => step,
        Err(_) => {
            record_rate_failure(data, factor, generation, peer, now_rate_secs)?;
            return Ok(FactorVerification::Rejected);
        }
    };
    let base = data.replay_for(factor, generation)?;
    let acceptance = match base.check_and_accept(generation, step) {
        Ok(acceptance) => acceptance,
        Err(_) => {
            record_rate_failure(data, factor, generation, peer, now_rate_secs)?;
            return Ok(FactorVerification::Rejected);
        }
    };
    data.set_replay(factor, acceptance.state);
    record_rate_success(data, factor, generation, peer, now_rate_secs);
    Ok(FactorVerification::Approved { step })
}

#[cfg(test)]
#[path = "tests.rs"]
mod tests;
