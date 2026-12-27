// SPDX-FileCopyrightText: 2026 mxcat contributors
// SPDX-License-Identifier: MPL-2.0

//! Feature-gated runtime TOTP vault, policy and verification implementation.

use std::collections::BTreeSet;
use std::fmt;
use std::fs::{self, File};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use mxcat_core::{
    self as core, DeviceId, FactorGeneration, PolicyGeneration, ServiceName, TotpAuthorizer,
    TotpBinding, TotpFactorName, TotpInstallationId, TotpListenerPolicy,
};
use mxcat_totp::{
    AeadAlgorithm, DataEnvelope, FailureWindow, KeyNamespace, PassphraseVault, RateState,
    ReplayState, RotationMetadata, TotpSeed, VaultBackend, VaultError, VaultStore,
    validate_wall_time,
};
use nix::fcntl::{Flock, FlockArg};
use secrecy::SecretString;
use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, Zeroizing};

use super::{
    BindingSnapshot, ENROLLMENT_MAX_INVALID_CONFIRMATIONS, ENROLLMENT_PENDING_TTL_MS,
    FactorVerification, ListenerTotpResolution, TOTP_POLICY_SCHEMA_VERSION,
    TOTP_VAULT_SCHEMA_VERSION, TotpBindingInfo, TotpEnrollmentStarted, TotpListSummary,
    TotpProfileSummary, TotpRotateOutcome, TotpRuntimeError,
};
use crate::store::{
    ProfilePaths, SecretText, ServicePolicyState, StoreError, atomic_write_private,
    ensure_private_dir, validate_private_file,
};

const SEED_BYTES: usize = 20;
const MAX_STATE_BYTES: u64 = 1024 * 1024;
const MAX_PENDING_ENROLLMENTS: usize = 8;
const ANCHOR_DIR: &str = "totp-anchors";
const MARKER_SCHEMA_VERSION: u32 = 1;
const BACKEND_MARKER_SCHEMA_VERSION: u32 = 1;
const BACKEND_KEYRING: &str = "keyring";
const LOCK_FILE: &str = "totp.lock";
const ROTATION_RECOVERY_WARNING: &str = "Loss-of-authenticator recovery bypasses current-code verification after local reauthentication. Revoke the old authenticator entry and scan the new QR only in a trusted terminal.";
const MAX_RATE_ENTRIES: usize = 1024;
const MAX_REPLAY_ENTRIES: usize = 1024;

/// Runtime TOTP service owning sealed vault key material and pending
/// enrollment seeds in memory.
pub struct TotpService {
    inner: Mutex<TotpInner>,
    #[cfg(test)]
    list_unlocked_hook: Mutex<Option<ListUnlockedHook>>,
}

#[cfg(test)]
type ListUnlockedHook = Box<dyn FnOnce() + Send + 'static>;

impl fmt::Debug for TotpService {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TotpService").finish_non_exhaustive()
    }
}

trait KeyringBackend: Send + Sync {
    fn selected(&self) -> VaultBackend;
    fn open_or_create(
        &self,
        service: &str,
        account: &str,
    ) -> Result<mxcat_totp::KeyringVault, VaultError>;
    fn open_existing(
        &self,
        service: &str,
        account: &str,
    ) -> Result<mxcat_totp::KeyringVault, VaultError>;
}

struct SystemKeyringBackend;

impl KeyringBackend for SystemKeyringBackend {
    fn selected(&self) -> VaultBackend {
        mxcat_totp::select_vault_backend()
    }

    fn open_or_create(
        &self,
        service: &str,
        account: &str,
    ) -> Result<mxcat_totp::KeyringVault, VaultError> {
        mxcat_totp::KeyringVault::open_or_create_scoped(service, account)
    }

    fn open_existing(
        &self,
        service: &str,
        account: &str,
    ) -> Result<mxcat_totp::KeyringVault, VaultError> {
        mxcat_totp::KeyringVault::open_existing_scoped(service, account)
    }
}

struct TotpInner {
    root: PathBuf,
    anchor_path: PathBuf,
    keyring_service: String,
    keyring_account: String,
    backend: Arc<dyn KeyringBackend>,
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
    staged_generation: Option<u64>,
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
    #[serde(default, skip_serializing_if = "Option::is_none")]
    rate_domain: Option<String>,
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
            rate_domain: None,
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
            if record.local_admin && record.peer.is_some() {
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
            let subject = record.subject().map_err(|_| TotpRuntimeError::Storage)?;
            if !rate_keys.insert((record.factor.as_str(), subject)) {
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
        subject: &RateSubject,
    ) -> Result<Option<RateState>, TotpRuntimeError> {
        match self.rate.iter().find(|record| {
            record.factor == factor
                && record.generation == generation
                && record.matches_subject(subject)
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
        subject: &RateSubject,
        now_secs: u64,
    ) -> Result<&mut RateState, TotpRuntimeError> {
        if let Some(index) = self.rate.iter().position(|record| {
            record.factor == factor
                && record.generation == generation
                && record.matches_subject(subject)
        }) {
            return Ok(&mut self.rate[index].state);
        }
        if self.rate.len() >= MAX_RATE_ENTRIES {
            return Err(TotpRuntimeError::RateLimited);
        }
        let (local_admin, peer) = match subject {
            RateSubject::Factor => (false, None),
            RateSubject::LocalAdmin => (true, None),
            RateSubject::Peer(peer) => (false, Some(peer.clone())),
        };
        self.rate.push(RateRecord {
            factor: factor.to_owned(),
            generation,
            local_admin,
            peer,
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

fn is_false(value: &bool) -> bool {
    !*value
}

/// Typed durable rate-limit subject. Local administrative verification is a
/// distinct key space from remote DeviceId peers so a printable peer name
/// cannot collide with local verification state.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
enum RateSubject {
    Factor,
    LocalAdmin,
    Peer(String),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct RateRecord {
    factor: String,
    generation: u64,
    #[serde(default, skip_serializing_if = "is_false")]
    local_admin: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    peer: Option<String>,
    state: RateState,
}

impl RateRecord {
    fn subject(&self) -> Result<RateSubject, TotpRuntimeError> {
        match (self.local_admin, self.peer.as_deref()) {
            (true, None) => Ok(RateSubject::LocalAdmin),
            (true, Some(_)) => Err(TotpRuntimeError::Storage),
            (false, None) => Ok(RateSubject::Factor),
            (false, Some(peer)) => Ok(RateSubject::Peer(peer.to_owned())),
        }
    }

    fn matches_subject(&self, subject: &RateSubject) -> bool {
        match subject {
            RateSubject::Factor => !self.local_admin && self.peer.is_none(),
            RateSubject::LocalAdmin => self.local_admin && self.peer.is_none(),
            RateSubject::Peer(peer) => {
                !self.local_admin && self.peer.as_deref() == Some(peer.as_str())
            }
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Anchor {
    schema_version: u32,
    installation_id: String,
    data_generation: u64,
    wrapped_generation: u64,
}

/// Anchor file carrying plaintext generation metadata (needed while the vault
/// is locked to detect a restored state tree) and a vault-key authenticated
/// proof envelope over the full anchor record. The proof is verified whenever
/// the vault is unlocked; a forged or mismatched proof fails closed.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct AnchorFile {
    schema_version: u32,
    installation_id: String,
    data_generation: u64,
    wrapped_generation: u64,
    proof: DataEnvelope,
}

fn marker_path(anchor_path: &Path) -> PathBuf {
    anchor_path.with_extension("bindings")
}

fn backend_marker_path(anchor_path: &Path) -> PathBuf {
    anchor_path.with_extension("backend")
}

/// Nonsecret marker listing services that may have a TOTP binding.
///
/// It is written fail-closed before a binding commit and synchronized from the
/// committed vault data; locked listener resolution uses it so a missing or
/// failed policy update can never advertise `device-v1` for a bound service.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct BindingMarker {
    schema_version: u32,
    services: Vec<String>,
}

/// Nonsecret marker recording that the TOTP vault backend was initialized by
/// the OS keyring even before any encrypted data envelope or anchor exists.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct BackendMarker {
    schema_version: u32,
    backend: String,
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

#[cfg(test)]
pub(crate) mod test_hooks {
    use std::cell::Cell;

    thread_local! {
        static FAIL_ANCHOR_WRITE_COMMITTED: Cell<usize> = const { Cell::new(0) };
    }

    pub(crate) fn fail_next_anchor_write_committed(count: usize) {
        FAIL_ANCHOR_WRITE_COMMITTED.with(|value| value.set(count));
    }

    pub(crate) fn after_anchor_write(
        result: Result<(), super::StoreError>,
    ) -> Result<(), super::StoreError> {
        if result.is_ok() {
            let remaining = FAIL_ANCHOR_WRITE_COMMITTED.with(Cell::get);
            if remaining > 0 {
                FAIL_ANCHOR_WRITE_COMMITTED.with(|value| value.set(remaining - 1));
                return Err(super::StoreError::CommittedAfterSyncFailure(
                    "injected post-rename sync and rollback failure".into(),
                ));
            }
        }
        result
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

fn lock_path(root: &Path) -> PathBuf {
    root.join(LOCK_FILE)
}

fn rate_clock_domain() -> String {
    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        if let Ok(value) = fs::read_to_string("/proc/sys/kernel/random/boot_id") {
            let value = value.trim();
            if !value.is_empty() {
                return value.to_owned();
            }
        }
    }
    "portable".to_owned()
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

fn read_private_file(path: &Path) -> Result<Option<Vec<u8>>, TotpRuntimeError> {
    read_private_file_limited_with(path, MAX_STATE_BYTES, || {})
}

fn validate_anchor_fields(anchor: &Anchor) -> Result<(), TotpRuntimeError> {
    if anchor.schema_version != TOTP_VAULT_SCHEMA_VERSION {
        return Err(TotpRuntimeError::Incompatible);
    }
    if anchor.data_generation == 0 {
        return Err(TotpRuntimeError::Storage);
    }
    if anchor.installation_id.is_empty() || anchor.installation_id.len() != 32 {
        return Err(TotpRuntimeError::Storage);
    }
    core::TotpInstallationId::new(&anchor.installation_id)
        .map_err(|_| TotpRuntimeError::Storage)?;
    Ok(())
}

fn parse_anchor_file(bytes: &[u8]) -> Result<(Anchor, AnchorFile), TotpRuntimeError> {
    let file: AnchorFile = serde_json::from_slice(bytes).map_err(|_| TotpRuntimeError::Storage)?;
    let anchor = Anchor {
        schema_version: file.schema_version,
        installation_id: file.installation_id.clone(),
        data_generation: file.data_generation,
        wrapped_generation: file.wrapped_generation,
    };
    validate_anchor_fields(&anchor)?;
    if file.proof.schema_version != TOTP_VAULT_SCHEMA_VERSION {
        return Err(TotpRuntimeError::Incompatible);
    }
    if file.proof.namespace != KeyNamespace::Anchor
        || file.proof.generation != anchor.data_generation
    {
        return Err(TotpRuntimeError::Storage);
    }
    if !matches!(file.proof.aead, AeadAlgorithm::XChaCha20Poly1305) {
        return Err(TotpRuntimeError::Incompatible);
    }
    super::guard::validate_data_envelope_nonce_ciphertext(
        &file.proof.nonce,
        &file.proof.ciphertext,
    )?;
    Ok((anchor, file))
}

/// Read only the plaintext generation metadata of an anchor while the vault is
/// locked. The keyed proof is not verified here; it is verified on unlock.
fn load_anchor_metadata(anchor_path: &Path) -> Result<Option<Anchor>, TotpRuntimeError> {
    let Some(bytes) = read_private_file(anchor_path)? else {
        return Ok(None);
    };
    let (anchor, _) = parse_anchor_file(&bytes)?;
    Ok(Some(anchor))
}

/// Read and authenticate the anchor with the unlocked vault key.
fn load_anchor_verified(
    anchor_path: &Path,
    key: &UnlockedKey,
) -> Result<Option<Anchor>, TotpRuntimeError> {
    let Some(bytes) = read_private_file(anchor_path)? else {
        return Ok(None);
    };
    let (metadata, file) = parse_anchor_file(&bytes)?;
    let plaintext = key
        .open_data(&file.proof)
        .map_err(|_| TotpRuntimeError::Storage)?;
    let proven: Anchor =
        serde_json::from_slice(&plaintext).map_err(|_| TotpRuntimeError::Storage)?;
    validate_anchor_fields(&proven)?;
    if proven != metadata {
        return Err(TotpRuntimeError::Storage);
    }
    Ok(Some(proven))
}

fn save_anchor(
    anchor_path: &Path,
    key: &UnlockedKey,
    anchor: &Anchor,
) -> Result<(), TotpRuntimeError> {
    validate_anchor_fields(anchor)?;
    if let Some(parent) = anchor_path.parent() {
        ensure_private_dir(parent).map_err(|_| TotpRuntimeError::Storage)?;
    }
    let plaintext =
        Zeroizing::new(serde_json::to_vec(anchor).map_err(|_| TotpRuntimeError::Storage)?);
    let proof = key
        .seal_data(KeyNamespace::Anchor, anchor.data_generation, &plaintext)
        .map_err(map_vault)?;
    let file = AnchorFile {
        schema_version: anchor.schema_version,
        installation_id: anchor.installation_id.clone(),
        data_generation: anchor.data_generation,
        wrapped_generation: anchor.wrapped_generation,
        proof,
    };
    let bytes = serde_json::to_vec(&file).map_err(|_| TotpRuntimeError::Storage)?;
    let write_result = atomic_write_private(anchor_path, &bytes);
    #[cfg(test)]
    let write_result = test_hooks::after_anchor_write(write_result);
    match write_result {
        Ok(()) | Err(StoreError::CommittedAfterSyncFailure(_)) => Ok(()),
        Err(_) => Err(TotpRuntimeError::Storage),
    }
}

fn load_binding_marker(anchor_path: &Path) -> Result<Option<BindingMarker>, TotpRuntimeError> {
    let Some(bytes) = read_private_file(&marker_path(anchor_path))? else {
        return Ok(None);
    };
    let marker: BindingMarker =
        serde_json::from_slice(&bytes).map_err(|_| TotpRuntimeError::Storage)?;
    if marker.schema_version != MARKER_SCHEMA_VERSION {
        return Err(TotpRuntimeError::Incompatible);
    }
    let mut seen = BTreeSet::new();
    for service in &marker.services {
        ServiceName::new(service).map_err(|_| TotpRuntimeError::Storage)?;
        if !seen.insert(service.as_str()) {
            return Err(TotpRuntimeError::Storage);
        }
    }
    Ok(Some(marker))
}

fn load_backend_marker(anchor_path: &Path) -> Result<Option<BackendMarker>, TotpRuntimeError> {
    let Some(bytes) = read_private_file(&backend_marker_path(anchor_path))? else {
        return Ok(None);
    };
    let marker: BackendMarker =
        serde_json::from_slice(&bytes).map_err(|_| TotpRuntimeError::Storage)?;
    if marker.schema_version != BACKEND_MARKER_SCHEMA_VERSION || marker.backend != BACKEND_KEYRING {
        return Err(TotpRuntimeError::Incompatible);
    }
    Ok(Some(marker))
}

fn write_keyring_backend_marker(anchor_path: &Path) -> Result<(), TotpRuntimeError> {
    if let Some(parent) = anchor_path.parent() {
        ensure_private_dir(parent).map_err(|_| TotpRuntimeError::Storage)?;
    }
    let marker = BackendMarker {
        schema_version: BACKEND_MARKER_SCHEMA_VERSION,
        backend: BACKEND_KEYRING.to_owned(),
    };
    let bytes = serde_json::to_vec(&marker).map_err(|_| TotpRuntimeError::Storage)?;
    atomic_write_private(&backend_marker_path(anchor_path), &bytes)
        .map_err(|_| TotpRuntimeError::Storage)
}

fn write_binding_marker(
    anchor_path: &Path,
    marker: &BindingMarker,
) -> Result<(), TotpRuntimeError> {
    if let Some(parent) = anchor_path.parent() {
        ensure_private_dir(parent).map_err(|_| TotpRuntimeError::Storage)?;
    }
    let bytes = serde_json::to_vec(marker).map_err(|_| TotpRuntimeError::Storage)?;
    atomic_write_private(&marker_path(anchor_path), &bytes).map_err(|_| TotpRuntimeError::Storage)
}

fn sync_parent_directory(parent: &Path) -> Result<(), TotpRuntimeError> {
    #[cfg(unix)]
    {
        let dir = File::open(parent).map_err(|_| TotpRuntimeError::Storage)?;
        dir.sync_all().map_err(|_| TotpRuntimeError::Storage)?;
    }
    #[cfg(not(unix))]
    {
        let _ = parent;
    }
    Ok(())
}

fn restore_binding_marker_with<F>(
    anchor_path: &Path,
    previous: Option<&[u8]>,
    sync_parent: &mut F,
) -> Result<(), TotpRuntimeError>
where
    F: FnMut(&Path) -> Result<(), TotpRuntimeError>,
{
    match previous {
        Some(bytes) => {
            if let Some(parent) = anchor_path.parent() {
                ensure_private_dir(parent).map_err(|_| TotpRuntimeError::Storage)?;
            }
            atomic_write_private(&marker_path(anchor_path), bytes)
                .map_err(|_| TotpRuntimeError::Storage)
        }
        None => {
            let path = marker_path(anchor_path);
            match fs::remove_file(&path) {
                Ok(()) => {
                    let parent = anchor_path.parent().ok_or(TotpRuntimeError::Storage)?;
                    sync_parent(parent)
                }
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
                Err(_) => Err(TotpRuntimeError::Storage),
            }
        }
    }
}

fn restore_binding_marker(
    anchor_path: &Path,
    previous: Option<&[u8]>,
) -> Result<(), TotpRuntimeError> {
    let mut sync_parent = sync_parent_directory;
    restore_binding_marker_with(anchor_path, previous, &mut sync_parent)
}

fn marker_from_data(data: &VaultData) -> BindingMarker {
    let mut services: Vec<String> = data
        .bindings
        .iter()
        .map(|binding| binding.service.clone())
        .collect();
    services.sort();
    services.dedup();
    BindingMarker {
        schema_version: MARKER_SCHEMA_VERSION,
        services,
    }
}

fn selected_backend_label(backend: VaultBackend) -> &'static str {
    match backend {
        VaultBackend::SecretService => "keyring",
        VaultBackend::PassphraseRequired => "passphrase",
    }
}

/// Derive the backend label from persisted artifacts. The live OS keyring
/// probe is only consulted when no persisted TOTP state exists. A keyring
/// backend marker identifies keyring vaults; a wrapped-key envelope identifies
/// passphrase vaults; both or an initialized state without either fails closed
/// as unavailable/inconsistent instead of misreporting the live probe.
fn persisted_backend_label(
    anchor_path: &Path,
    root: &Path,
) -> Result<Option<&'static str>, TotpRuntimeError> {
    let backend_marker = load_backend_marker(anchor_path)?;
    let marker = load_binding_marker(anchor_path)?;
    let anchor = load_anchor_metadata(anchor_path)?;
    let vault = VaultStore::open(root).map_err(map_vault)?;
    let wrapped = vault.load_wrapped_key().map_err(map_vault)?;
    match (backend_marker, wrapped) {
        (Some(_), Some(_)) => Err(TotpRuntimeError::Incompatible),
        (Some(_), None) => Ok(Some("keyring")),
        (None, Some(_)) => Ok(Some("passphrase")),
        (None, None) => {
            if marker.is_some() || anchor.is_some() {
                Err(TotpRuntimeError::Incompatible)
            } else {
                Ok(None)
            }
        }
    }
}

fn open_lock_file(path: &Path) -> Result<File, TotpRuntimeError> {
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

fn acquire_lock(root: &Path) -> Result<Flock<File>, TotpRuntimeError> {
    let _ = VaultStore::open(root).map_err(map_vault)?;
    let path = lock_path(root);
    let file = open_lock_file(&path)?;
    Flock::lock(file, FlockArg::LockExclusive).map_err(|_| TotpRuntimeError::Storage)
}

fn load_data_locked(
    _root: &Path,
    key: &UnlockedKey,
    vault: &VaultStore,
    anchor_path: &Path,
) -> Result<(VaultData, u64), TotpRuntimeError> {
    let anchor = load_anchor_verified(anchor_path, key)?;
    let marker = load_binding_marker(anchor_path)?;
    let stored = vault.load_data(KeyNamespace::Totp).map_err(map_vault)?;
    let declared_wrapped = vault
        .load_wrapped_key()
        .map_err(map_vault)?
        .map(|wrapped| wrapped.marker.generation);
    match stored {
        None => {
            if anchor.is_some() {
                // Any persisted anchor means data existed; a missing data
                // artifact is a rollback/inconsistency and never triggers a
                // permissive empty state.
                return Err(TotpRuntimeError::Rollback);
            }
            if declared_wrapped.is_some() && matches!(key, UnlockedKey::Keyring(_)) {
                return Err(TotpRuntimeError::Incompatible);
            }
            match &marker {
                None => {
                    if declared_wrapped.is_some() && matches!(key, UnlockedKey::Passphrase(_)) {
                        // Legacy pre-marker empty passphrase vaults, and a
                        // crash after publishing the wrapped key before the
                        // empty marker, have no data or anchor to protect.
                        // The passphrase key is already verified and the
                        // profile lock is held, so heal the empty marker.
                        write_binding_marker(
                            anchor_path,
                            &BindingMarker {
                                schema_version: MARKER_SCHEMA_VERSION,
                                services: Vec::new(),
                            },
                        )?;
                    }
                }
                Some(marker) => {
                    if !marker.services.is_empty() {
                        return Err(TotpRuntimeError::Rollback);
                    }
                    if declared_wrapped.is_none() || !matches!(key, UnlockedKey::Passphrase(_)) {
                        return Err(TotpRuntimeError::Incompatible);
                    }
                }
            }
            Ok((VaultData::empty(), 0))
        }
        Some(stored) => {
            // Any stale, missing, forged or mismatched anchor fails closed.
            // There is no automatic one-generation rollback recovery.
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
                        return Err(TotpRuntimeError::Incompatible);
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
            let marker = marker.ok_or(TotpRuntimeError::Incompatible)?;
            let mut expected: Vec<String> = data
                .bindings
                .iter()
                .map(|binding| binding.service.clone())
                .collect();
            expected.sort();
            expected.dedup();
            if marker.services != expected {
                return Err(TotpRuntimeError::Incompatible);
            }
            Ok((data, stored.marker.generation))
        }
    }
}

fn commit_data_locked(
    anchor_path: &Path,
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
    let wrapped_generation = vault
        .load_wrapped_key()
        .map_err(map_vault)?
        .map(|wrapped| wrapped.marker.generation)
        .unwrap_or(0);
    let previous_marker = read_private_file(&marker_path(anchor_path))?;
    let marker = marker_from_data(data);
    let marker_bytes = serde_json::to_vec(&marker).map_err(|_| TotpRuntimeError::Storage)?;
    let marker_changed = previous_marker.as_deref() != Some(marker_bytes.as_slice());
    if marker_changed {
        if let Some(parent) = anchor_path.parent() {
            ensure_private_dir(parent).map_err(|_| TotpRuntimeError::Storage)?;
        }
        atomic_write_private(&marker_path(anchor_path), &marker_bytes)
            .map_err(|_| TotpRuntimeError::Storage)?;
    }
    if let Err(error) = vault.store_data_atomic(&envelope) {
        if marker_changed {
            let _ = restore_binding_marker(anchor_path, previous_marker.as_deref());
        }
        return Err(map_vault(error));
    }
    let anchor = Anchor {
        schema_version: TOTP_VAULT_SCHEMA_VERSION,
        installation_id: data.installation_id.clone(),
        data_generation: next_generation,
        wrapped_generation,
    };
    if let Err(error) = save_anchor(anchor_path, key, &anchor) {
        if let Err(rollback_error) =
            vault.rollback_data_generation(KeyNamespace::Totp, next_generation)
        {
            tracing::error!(
                error = ?rollback_error,
                generation = next_generation,
                "failed to roll back TOTP data after anchor write failure"
            );
        }
        if marker_changed {
            let _ = restore_binding_marker(anchor_path, previous_marker.as_deref());
        }
        return Err(error);
    }
    Ok(next_generation)
}

impl TotpService {
    /// Create a service rooted at the profile TOTP state directory.
    pub fn new(paths: ProfilePaths) -> Self {
        Self::with_backend(paths, Arc::new(SystemKeyringBackend))
    }

    fn with_backend(paths: ProfilePaths, backend: Arc<dyn KeyringBackend>) -> Self {
        // The rollback anchor and nonsecret binding marker live outside the
        // backed-up profile state tree under the config directory so restoring
        // `$XDG_STATE_HOME/mxcat/<profile>` cannot restore them together with
        // the vault.
        let anchor_root = paths
            .config_path
            .parent()
            .unwrap_or(paths.state_root.as_path());
        let anchor_path = anchor_root
            .join(ANCHOR_DIR)
            .join(format!("{}.anchor", paths.profile));
        let (keyring_service, keyring_account) =
            mxcat_totp::scoped_keyring_identity(&paths.profile, &paths.profile_state_dir);
        Self {
            inner: Mutex::new(TotpInner {
                root: paths.profile_state_dir.join("totp"),
                anchor_path,
                keyring_service,
                keyring_account,
                backend,
                key: None,
                pending: std::collections::BTreeMap::new(),
            }),
            #[cfg(test)]
            list_unlocked_hook: Mutex::new(None),
        }
    }

    #[cfg(test)]
    fn new_with_backend(paths: ProfilePaths, backend: Arc<dyn KeyringBackend>) -> Self {
        Self::with_backend(paths, backend)
    }

    #[cfg(test)]
    fn set_list_unlocked_hook(&self, hook: impl FnOnce() + Send + 'static) {
        *self
            .list_unlocked_hook
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(Box::new(hook));
    }

    #[cfg(test)]
    fn run_list_unlocked_hook(&self) {
        let hook = self
            .list_unlocked_hook
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .take();
        if let Some(hook) = hook {
            hook();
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

    /// Unlock the TOTP vault with a passphrase or create it when absent.
    ///
    /// Metadata is inspected under the file lock before any key material is
    /// created. An existing keyring-backed vault refuses passphrase fallback
    /// and an existing passphrase-backed vault refuses keyring takeover;
    /// neither path writes or overwrites stored artifacts.
    pub fn unlock(&self, passphrase: &str) -> Result<(), TotpRuntimeError> {
        if passphrase.is_empty() {
            return Err(TotpRuntimeError::InvalidRequest);
        }
        let mut inner = self
            .inner
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let root = inner.root.clone();
        let anchor_path = inner.anchor_path.clone();
        let keyring_service = inner.keyring_service.clone();
        let keyring_account = inner.keyring_account.clone();
        let backend = Arc::clone(&inner.backend);
        let vault = VaultStore::open(&root).map_err(map_vault)?;
        let _lock = acquire_lock(&root)?;
        let wrapped = vault.load_wrapped_key().map_err(map_vault)?;
        let stored = vault.load_data(KeyNamespace::Totp).map_err(map_vault)?;
        let anchor = load_anchor_metadata(&anchor_path)?;
        let binding_marker = load_binding_marker(&anchor_path)?;
        let backend_marker = load_backend_marker(&anchor_path)?;
        let initialized = wrapped.is_some()
            || stored.is_some()
            || anchor.is_some()
            || binding_marker.is_some()
            || backend_marker.is_some();
        if backend_marker.is_some() && wrapped.is_some() {
            return Err(TotpRuntimeError::Incompatible);
        }
        let mut persist_keyring_marker = false;
        let key = match (backend.selected(), wrapped.as_ref()) {
            (VaultBackend::SecretService, Some(_)) => {
                return Err(TotpRuntimeError::Incompatible);
            }
            (VaultBackend::PassphraseRequired, Some(stored_wrapped)) => {
                let secret = SecretString::from(passphrase.to_owned());
                UnlockedKey::Passphrase(
                    PassphraseVault::unlock(&secret, &stored_wrapped.wrapped).map_err(map_vault)?,
                )
            }
            (VaultBackend::PassphraseRequired, None) => {
                if initialized {
                    return Err(TotpRuntimeError::Incompatible);
                }
                // Publish the wrapped key before load_data_locked persists the
                // initialized-empty binding marker: a crash between the two
                // leaves a recoverable empty passphrase vault, never a
                // marker-only partial state.
                let secret = SecretString::from(passphrase.to_owned());
                let created = PassphraseVault::create(&secret).map_err(map_vault)?;
                vault
                    .store_wrapped_key_atomic(created.wrapped())
                    .map_err(map_vault)?;
                UnlockedKey::Passphrase(created)
            }
            (VaultBackend::SecretService, None) => {
                let key = if initialized {
                    if anchor
                        .as_ref()
                        .is_some_and(|anchor| anchor.wrapped_generation != 0)
                    {
                        return Err(TotpRuntimeError::Incompatible);
                    }
                    UnlockedKey::Keyring(
                        backend
                            .open_existing(&keyring_service, &keyring_account)
                            .map_err(|err| match err {
                                VaultError::KeyringUnavailable
                                | VaultError::KeyringKeyInvalid
                                | VaultError::AuthenticationFailed => {
                                    TotpRuntimeError::Incompatible
                                }
                                other => map_vault(other),
                            })?,
                    )
                } else {
                    UnlockedKey::Keyring(
                        backend
                            .open_or_create(&keyring_service, &keyring_account)
                            .map_err(map_vault)?,
                    )
                };
                persist_keyring_marker = backend_marker.is_none();
                key
            }
        };
        let _ = load_data_locked(&root, &key, &vault, &anchor_path)?;
        if persist_keyring_marker {
            write_keyring_backend_marker(&anchor_path)?;
        }
        inner.key = Some(key);
        Ok(())
    }

    /// Re-establish local administrative authority with OS keyring or vault
    /// passphrase reauthentication without creating or changing key material.
    pub fn reauthenticate(&self, passphrase: Option<&SecretText>) -> Result<(), TotpRuntimeError> {
        self.reauthenticate_with_mode(passphrase, false)
    }

    /// Re-establish administrative authority for a mutating local
    /// administration operation (bind/unbind/recovery).
    ///
    /// A bare keyring read is possession-only and cannot prove OS user
    /// presence, so the keyring backend is disabled for these operations with
    /// an explicit error. Passphrase-backed vaults require the correct
    /// non-empty vault passphrase.
    pub fn reauthenticate_admin(
        &self,
        passphrase: Option<&SecretText>,
    ) -> Result<(), TotpRuntimeError> {
        self.reauthenticate_with_mode(passphrase, true)
    }

    fn reauthenticate_with_mode(
        &self,
        passphrase: Option<&SecretText>,
        admin_mutation: bool,
    ) -> Result<(), TotpRuntimeError> {
        let mut inner = self
            .inner
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let root = inner.root.clone();
        let anchor_path = inner.anchor_path.clone();
        let keyring_service = inner.keyring_service.clone();
        let keyring_account = inner.keyring_account.clone();
        let backend = Arc::clone(&inner.backend);
        let vault = VaultStore::open(&root).map_err(map_vault)?;
        let _lock = acquire_lock(&root)?;
        let wrapped = vault.load_wrapped_key().map_err(map_vault)?;
        let stored = vault.load_data(KeyNamespace::Totp).map_err(map_vault)?;
        let anchor = load_anchor_metadata(&anchor_path)?;
        let binding_marker = load_binding_marker(&anchor_path)?;
        let backend_marker = load_backend_marker(&anchor_path)?;
        let initialized = wrapped.is_some()
            || stored.is_some()
            || anchor.is_some()
            || binding_marker.is_some()
            || backend_marker.is_some();
        if !initialized {
            return Err(TotpRuntimeError::AdminAuthRequired);
        }
        if backend_marker.is_some() && wrapped.is_some() {
            return Err(TotpRuntimeError::Incompatible);
        }
        let mut persist_keyring_marker = false;
        let key = match (backend.selected(), wrapped.as_ref()) {
            (VaultBackend::SecretService, Some(_)) => {
                return Err(TotpRuntimeError::Incompatible);
            }
            (VaultBackend::PassphraseRequired, Some(stored_wrapped)) => {
                let Some(passphrase) = passphrase else {
                    return Err(TotpRuntimeError::AdminAuthRequired);
                };
                if passphrase.is_empty() || passphrase.expose().len() > 1024 {
                    return Err(TotpRuntimeError::AdminAuthRequired);
                }
                let secret = SecretString::from(passphrase.expose().to_owned());
                let unlocked = PassphraseVault::unlock(&secret, &stored_wrapped.wrapped)
                    .map_err(|_| TotpRuntimeError::AdminAuthRequired)?;
                UnlockedKey::Passphrase(unlocked)
            }
            (VaultBackend::PassphraseRequired, None) => {
                return Err(TotpRuntimeError::AdminAuthRequired);
            }
            (VaultBackend::SecretService, None) => {
                if admin_mutation {
                    // No OS user-presence prompt is available through this
                    // keyring backend; fail closed instead of accepting a bare
                    // keyring read as administrative reauthentication.
                    return Err(TotpRuntimeError::AdminReauthUnsupported);
                }
                if anchor
                    .as_ref()
                    .is_some_and(|anchor| anchor.wrapped_generation != 0)
                {
                    return Err(TotpRuntimeError::Incompatible);
                }
                let key = UnlockedKey::Keyring(
                    backend
                        .open_existing(&keyring_service, &keyring_account)
                        .map_err(|_| TotpRuntimeError::AdminAuthRequired)?,
                );
                persist_keyring_marker = backend_marker.is_none();
                key
            }
        };
        load_data_locked(&root, &key, &vault, &anchor_path)
            .map_err(|_| TotpRuntimeError::AdminAuthRequired)?;
        if persist_keyring_marker {
            write_keyring_backend_marker(&anchor_path)?;
        }
        inner.key = Some(key);
        Ok(())
    }

    fn purge_pending(inner: &mut TotpInner, now_mono_ms: u64) {
        inner.pending.retain(|_, entry| {
            now_mono_ms.saturating_sub(entry.started_ms) < ENROLLMENT_PENDING_TTL_MS
        });
    }

    /// Number of pending enrollment seeds currently held in memory.
    pub fn pending_count(&self) -> usize {
        self.inner
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .pending
            .len()
    }

    /// Drop expired pending enrollment seeds. Called by the background timer
    /// as well as on TOTP operations.
    pub fn purge_expired(&self, now_mono_ms: u64) {
        let mut inner = self
            .inner
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        Self::purge_pending(&mut inner, now_mono_ms);
    }

    /// Drop pending enrollment seeds started by a closed IPC connection.
    pub fn purge_connection(&self, connection_id: u64) {
        let mut inner = self
            .inner
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        inner
            .pending
            .retain(|_, entry| entry.connection_id != connection_id);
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
        let anchor_path = inner.anchor_path.clone();
        let outcome = (|| -> Result<R, TotpRuntimeError> {
            let vault = VaultStore::open(&root).map_err(map_vault)?;
            let _lock = acquire_lock(&root)?;
            let previous_marker = read_private_file(&marker_path(&anchor_path))?;
            let result = (|| -> Result<R, TotpRuntimeError> {
                let (mut data, current_generation) =
                    load_data_locked(&root, &key, &vault, &anchor_path)?;
                let domain = rate_clock_domain();
                let mut normalized = false;
                match data.rate_domain.as_deref() {
                    Some(stored) if stored != domain => {
                        if !data.rate.is_empty() {
                            tracing::warn!(
                                "TOTP rate clock domain changed; resetting volatile rate windows"
                            );
                        }
                        data.rate.clear();
                        data.rate_domain = Some(domain.clone());
                        normalized = true;
                    }
                    None if !data.rate.is_empty() => {
                        tracing::warn!(
                            "TOTP rate state used a legacy clock domain; resetting rate windows"
                        );
                        data.rate.clear();
                        data.rate_domain = Some(domain.clone());
                        normalized = true;
                    }
                    _ => {}
                }
                let (result, dirty) = f(&mut inner, &mut data, current_generation, &key)?;
                if dirty && data.rate_domain.is_none() {
                    data.rate_domain = Some(domain);
                    normalized = true;
                }
                if dirty || normalized {
                    commit_data_locked(&anchor_path, &key, &vault, current_generation, &mut data)?;
                }
                Ok(result)
            })();
            if result.is_err() {
                // Restore the marker only inside the exclusive profile lock and
                // only when this failed transaction actually changed it. A
                // snapshot captured outside the lock could erase another
                // writer's committed marker entry.
                let marker_file = marker_path(&anchor_path);
                match read_private_file(&marker_file) {
                    Ok(current) if current.as_deref() != previous_marker.as_deref() => {
                        if let Err(error) =
                            restore_binding_marker(&anchor_path, previous_marker.as_deref())
                        {
                            tracing::error!(
                                %error,
                                "failed to restore TOTP binding marker after failed transaction"
                            );
                        }
                    }
                    Ok(_) => {}
                    Err(error) => {
                        tracing::error!(
                            %error,
                            "failed to verify TOTP binding marker during transaction rollback"
                        );
                        if let Err(restore_error) =
                            restore_binding_marker(&anchor_path, previous_marker.as_deref())
                        {
                            tracing::error!(
                                %restore_error,
                                "failed to restore TOTP binding marker after marker read failure"
                            );
                        }
                    }
                }
            }
            result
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
        let (backend, locked) = {
            let inner = self
                .inner
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            let unlocked_backend = match &inner.key {
                Some(UnlockedKey::Passphrase(_)) => Some("passphrase"),
                Some(UnlockedKey::Keyring(_)) => Some("keyring"),
                None => None,
            };
            if let Some(label) = unlocked_backend {
                (label.to_owned(), None)
            } else {
                let root = inner.root.clone();
                let anchor_path = inner.anchor_path.clone();
                let backend_impl = Arc::clone(&inner.backend);
                // Hold the inner mutex before taking totp.lock to preserve the
                // unlock/transact lock order (inner -> totp.lock), then snapshot
                // all locked metadata and vault artifacts under that lock.
                let lock = match acquire_lock(&root) {
                    Ok(lock) => lock,
                    Err(_) => {
                        let backend = match persisted_backend_label(&anchor_path, &root) {
                            Ok(Some(label)) => label.to_owned(),
                            Ok(None) => selected_backend_label(backend_impl.selected()).to_owned(),
                            Err(_) => "unavailable".to_owned(),
                        };
                        return TotpListSummary {
                            vault_state: "corrupt".to_owned(),
                            backend,
                            installation_id: None,
                            profiles: Vec::new(),
                            bindings,
                            clock_jump_warning: None,
                        };
                    }
                };
                // Recheck the in-memory key state while holding the profile
                // lock so a concurrent unlock cannot leave a stale snapshot.
                match &inner.key {
                    Some(UnlockedKey::Passphrase(_)) => {
                        drop(lock);
                        ("passphrase".to_owned(), None)
                    }
                    Some(UnlockedKey::Keyring(_)) => {
                        drop(lock);
                        ("keyring".to_owned(), None)
                    }
                    None => {
                        let backend = match persisted_backend_label(&anchor_path, &root) {
                            Ok(Some(label)) => label.to_owned(),
                            Ok(None) => selected_backend_label(backend_impl.selected()).to_owned(),
                            Err(_) => "unavailable".to_owned(),
                        };
                        let anchor = load_anchor_metadata(&anchor_path);
                        let state = match VaultStore::open(&root) {
                            Err(_) => {
                                return TotpListSummary {
                                    vault_state: "corrupt".to_owned(),
                                    backend,
                                    installation_id: None,
                                    profiles: Vec::new(),
                                    bindings,
                                    clock_jump_warning: None,
                                };
                            }
                            Ok(vault) => match vault.load_data(KeyNamespace::Totp) {
                                Err(VaultError::RollbackDetected) => "rollback",
                                Err(_) => "corrupt",
                                Ok(Some(stored)) => match anchor {
                                    Ok(Some(anchor))
                                        if anchor.data_generation > stored.marker.generation =>
                                    {
                                        "rollback"
                                    }
                                    Ok(Some(anchor))
                                        if anchor.data_generation != stored.marker.generation
                                            || anchor.data_generation
                                                != stored.envelope.generation =>
                                    {
                                        "corrupt"
                                    }
                                    Ok(Some(_)) => "locked",
                                    Ok(None) => "rollback",
                                    Err(TotpRuntimeError::Rollback) => "rollback",
                                    Err(_) => "corrupt",
                                },
                                Ok(None) => match anchor {
                                    Ok(Some(anchor)) if anchor.data_generation > 0 => "rollback",
                                    Ok(None) => {
                                        if vault.load_wrapped_key().ok().flatten().is_some() {
                                            "locked"
                                        } else {
                                            "uninitialized"
                                        }
                                    }
                                    Err(TotpRuntimeError::Rollback) => "rollback",
                                    Err(_) | Ok(Some(_)) => "corrupt",
                                },
                            },
                        };
                        (backend, Some(state))
                    }
                }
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
                clock_jump_warning: None,
            };
        }
        #[cfg(test)]
        self.run_list_unlocked_hook();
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
                clock_jump_warning: None,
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
                clock_jump_warning: None,
            },
            Err(TotpRuntimeError::Locked) => {
                for binding in &mut bindings {
                    binding.state = "locked".to_owned();
                }
                TotpListSummary {
                    vault_state: "locked".to_owned(),
                    backend,
                    installation_id: None,
                    profiles: Vec::new(),
                    bindings,
                    clock_jump_warning: None,
                }
            }
            Err(_) => TotpListSummary {
                vault_state: "corrupt".to_owned(),
                backend,
                installation_id: None,
                profiles: Vec::new(),
                bindings,
                clock_jump_warning: None,
            },
        }
    }

    fn pending_slot_available(
        inner: &mut TotpInner,
        name: &str,
        now_mono_ms: u64,
    ) -> Result<(), TotpRuntimeError> {
        Self::purge_pending(inner, now_mono_ms);
        if inner.pending.len() >= MAX_PENDING_ENROLLMENTS
            || inner.pending.values().any(|entry| entry.name() == name)
        {
            return Err(TotpRuntimeError::InvalidRequest);
        }
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    fn insert_pending_entry(
        inner: &mut TotpInner,
        kind: PendingKind,
        connection_id: u64,
        now_mono_ms: u64,
        warning: Option<String>,
        seed: Zeroizing<[u8; SEED_BYTES]>,
        enrollment_id: String,
        nonce: String,
        staged_generation: Option<u64>,
    ) -> TotpEnrollmentStarted {
        let name = match &kind {
            PendingKind::NewProfile { name, .. } | PendingKind::Rotate { name, .. } => name.clone(),
        };
        inner.pending.insert(
            enrollment_id.clone(),
            PendingEntry {
                nonce: nonce.clone(),
                connection_id,
                kind,
                seed,
                staged_generation,
                started_ms: now_mono_ms,
                invalid_confirmations: 0,
            },
        );
        TotpEnrollmentStarted {
            enrollment_id,
            nonce,
            name,
            expires_in_ms: ENROLLMENT_PENDING_TTL_MS,
            warning,
        }
    }

    fn start_pending(
        &self,
        kind: PendingKind,
        connection_id: u64,
        now_mono_ms: u64,
        warning: Option<String>,
    ) -> Result<TotpEnrollmentStarted, TotpRuntimeError> {
        let name = match &kind {
            PendingKind::NewProfile { name, .. } | PendingKind::Rotate { name, .. } => name.clone(),
        };
        let seed = Zeroizing::new(random_bytes::<SEED_BYTES>()?);
        let enrollment_id = random_hex_16()?;
        let nonce = random_hex_16()?;
        let pending_id = enrollment_id.clone();
        // Validate factor state and stage the pending seed in one exclusive
        // transaction under the inner lock so lock()/purge_connection() cannot
        // run between validation and insertion and leave a stale seed behind.
        // A rotation is bound to the factor generation observed when staged, so
        // a stale pending seed can never apply to a newer generation.
        let outcome = self.transact(now_mono_ms, |inner, data, _generation, _key| {
            let staged_generation = match &kind {
                PendingKind::Rotate { .. } => data
                    .factor(&name)
                    .map(|factor| Some(factor.generation))
                    .ok_or(TotpRuntimeError::NotFound)?,
                PendingKind::NewProfile { .. } => {
                    if data.factor(&name).is_some() {
                        return Err(TotpRuntimeError::AlreadyExists);
                    }
                    None
                }
            };
            Self::pending_slot_available(inner, &name, now_mono_ms)?;
            Ok((
                Self::insert_pending_entry(
                    inner,
                    kind,
                    connection_id,
                    now_mono_ms,
                    warning,
                    seed,
                    pending_id,
                    nonce,
                    staged_generation,
                ),
                false,
            ))
        });
        if outcome.is_err() {
            // A failed transaction commit never exposes the staged seed, so
            // discard the orphaned pending entry instead of leaving it
            // confirmable in memory.
            let mut inner = self
                .inner
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            inner.pending.remove(&enrollment_id);
        }
        outcome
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
            None,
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
    ///
    /// Normal rotation requires a current authenticator code, consumed under
    /// the shared replay and rate policy. Recovery requires explicit
    /// confirmation and local reauthentication and refuses a current-code
    /// argument.
    #[allow(clippy::too_many_arguments)]
    pub fn rotate_begin(
        &self,
        name: &str,
        issuer: Option<&str>,
        account: Option<&str>,
        current_code: Option<&SecretText>,
        recovery: bool,
        confirm_recovery: bool,
        reauth: Option<&SecretText>,
        connection_id: u64,
        now_unix_secs: u64,
        now_rate_secs: u64,
        now_mono_ms: u64,
    ) -> Result<TotpEnrollmentStarted, TotpRuntimeError> {
        let name = super::validate_factor_name(name)?;
        let issuer = issuer.unwrap_or(mxcat_totp::DEFAULT_ISSUER).to_owned();
        let account = account.unwrap_or(&name).to_owned();
        super::validate_label(&issuer, 128)?;
        super::validate_label(&account, 256)?;
        if recovery {
            if current_code.is_some() || !confirm_recovery {
                return Err(TotpRuntimeError::InvalidRequest);
            }
        } else {
            if confirm_recovery {
                return Err(TotpRuntimeError::InvalidRequest);
            }
            let Some(code) = current_code else {
                return Err(TotpRuntimeError::InvalidRequest);
            };
            super::validate_code_secret(code)?;
            super::validate_wall_time(now_unix_secs)?;
        }
        if recovery {
            self.reauthenticate_admin(reauth)?;
        } else {
            self.reauthenticate(reauth)?;
        }
        let warning = recovery.then(|| ROTATION_RECOVERY_WARNING.to_owned());
        if recovery {
            tracing::warn!(
                factor = %name,
                "explicit local TOTP recovery started without current-code verification"
            );
        }
        let seed = Zeroizing::new(random_bytes::<SEED_BYTES>()?);
        let enrollment_id = random_hex_16()?;
        let nonce = random_hex_16()?;
        let pending_name = name.clone();
        let kind = PendingKind::Rotate {
            name,
            issuer,
            account,
            recovery,
        };
        // Verify the current code and stage the pending seed in one exclusive
        // transaction. The staged generation is the factor generation observed
        // in the same locked vault state; a concurrent confirm cannot slip
        // between verification and staging and rebind stale authorization.
        let outcome: Result<Result<TotpEnrollmentStarted, TotpRuntimeError>, TotpRuntimeError> =
            self.transact(now_mono_ms, |inner, data, _generation, _key| {
                Self::pending_slot_available(inner, &pending_name, now_mono_ms)?;
                let factor = data
                    .factor(&pending_name)
                    .ok_or(TotpRuntimeError::NotFound)?;
                let staged_generation = Some(factor.generation);
                if let Some(code) = current_code
                    && !recovery
                {
                    let generation = staged_generation.ok_or(TotpRuntimeError::InvalidRequest)?;
                    match verify_factor_in_data(
                        data,
                        &pending_name,
                        generation,
                        &RateSubject::LocalAdmin,
                        code.expose(),
                        now_unix_secs,
                        now_rate_secs,
                    )? {
                        (FactorVerification::Approved { .. }, dirty) => {
                            let started = Self::insert_pending_entry(
                                inner,
                                kind,
                                connection_id,
                                now_mono_ms,
                                warning.clone(),
                                seed,
                                enrollment_id.clone(),
                                nonce,
                                staged_generation,
                            );
                            Ok((Ok(started), dirty))
                        }
                        (FactorVerification::Rejected, dirty) => {
                            Ok((Err(TotpRuntimeError::Denied), dirty))
                        }
                        (FactorVerification::RateLimited, dirty) => {
                            Ok((Err(TotpRuntimeError::RateLimited), dirty))
                        }
                        (FactorVerification::Unavailable, _) => Err(TotpRuntimeError::Storage),
                    }
                } else if recovery {
                    let started = Self::insert_pending_entry(
                        inner,
                        kind,
                        connection_id,
                        now_mono_ms,
                        warning.clone(),
                        seed,
                        enrollment_id.clone(),
                        nonce,
                        staged_generation,
                    );
                    Ok((Ok(started), false))
                } else {
                    Ok((Err(TotpRuntimeError::InvalidRequest), false))
                }
            });
        if outcome.is_err() {
            // A failed transaction commit never exposes the staged seed, so
            // discard the orphaned pending entry instead of leaving it
            // confirmable in memory.
            let mut inner = self
                .inner
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            inner.pending.remove(&enrollment_id);
        }
        outcome?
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
        self.transact(now_mono_ms, |inner, data, _generation, _key| {
            let Some(entry) = inner.pending.get(enrollment_id) else {
                return Err(TotpRuntimeError::EnrollmentFailed);
            };
            if entry.connection_id != connection_id || entry.nonce != nonce {
                return Err(TotpRuntimeError::AdminAuthRequired);
            }
            let name = entry.name().to_owned();
            let seed = Zeroizing::new(*entry.seed);
            let staged_generation = entry
                .staged_generation
                .ok_or(TotpRuntimeError::InvalidRequest)?;
            let recovery = match &entry.kind {
                PendingKind::Rotate { recovery, .. } => *recovery,
                _ => return Err(TotpRuntimeError::InvalidRequest),
            };
            let current_generation = match data.factor(&name) {
                Some(factor) if factor.generation == staged_generation => factor.generation,
                _ => {
                    inner.pending.remove(enrollment_id);
                    return Err(TotpRuntimeError::EnrollmentFailed);
                }
            };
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
            tracing::debug!(recovery, "TOTP rotation confirmed");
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
            // Consume the single-use pending seed while the transaction lock is
            // still held, so a concurrent confirm cannot apply it twice.
            inner.pending.remove(enrollment_id);
            Ok((
                Ok(TotpRotateOutcome {
                    name,
                    generation: next_generation,
                    invalidated_services: invalidated,
                }),
                true,
            ))
        })?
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
                    &RateSubject::LocalAdmin,
                    code.expose(),
                    now_unix_secs,
                    now_rate_secs,
                )? {
                    (FactorVerification::Approved { .. }, _) => Ok((Ok(()), true)),
                    (FactorVerification::Rejected, _) => Ok((Err(TotpRuntimeError::Denied), true)),
                    (FactorVerification::RateLimited, dirty) => {
                        Ok((Err(TotpRuntimeError::RateLimited), dirty))
                    }
                    (FactorVerification::Unavailable, _) => Err(TotpRuntimeError::Storage),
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
                    &RateSubject::LocalAdmin,
                    code.expose(),
                    now_unix_secs,
                    now_rate_secs,
                )? {
                    (FactorVerification::Approved { .. }, _) => {
                        data.factors.retain(|factor| factor.name != name);
                        data.remove_factor_state(&name);
                        Ok((Ok(()), true))
                    }
                    (FactorVerification::Rejected, _) => Ok((Err(TotpRuntimeError::Denied), true)),
                    (FactorVerification::RateLimited, dirty) => {
                        Ok((Err(TotpRuntimeError::RateLimited), dirty))
                    }
                    (FactorVerification::Unavailable, _) => Err(TotpRuntimeError::Storage),
                }
            })?;
        result
    }

    fn write_pending_binding_marker(
        anchor_path: &Path,
        service: &str,
    ) -> Result<(), TotpRuntimeError> {
        let mut marker = load_binding_marker(anchor_path)?.unwrap_or(BindingMarker {
            schema_version: MARKER_SCHEMA_VERSION,
            services: Vec::new(),
        });
        if !marker.services.iter().any(|item| item == service) {
            marker.services.push(service.to_owned());
            marker.services.sort();
            marker.services.dedup();
            write_binding_marker(anchor_path, &marker)?;
        }
        Ok(())
    }

    /// Resolve listener policy while the vault is locked using only metadata.
    ///
    /// A bound service, missing/inconsistent marker, stale anchor generation or
    /// missing policy fails closed; `device-v1` is never advertised on a guess.
    fn resolve_locked_listener(
        root: &Path,
        anchor_path: &Path,
        service: &str,
        existing_required_method: Option<&str>,
    ) -> Result<ListenerTotpResolution, TotpRuntimeError> {
        // Read and validate every metadata artifact under one exclusive profile
        // lock. acquire_lock creates the private vault root/lock when absent so
        // concurrent first initialization is serialized against this snapshot.
        let vault = VaultStore::open(root).map_err(map_vault)?;
        let _lock = acquire_lock(root)?;
        let marker = load_binding_marker(anchor_path)?;
        if marker
            .as_ref()
            .is_some_and(|marker| marker.services.iter().any(|item| item == service))
        {
            return Err(TotpRuntimeError::Locked);
        }
        let stored = vault.load_data(KeyNamespace::Totp).map_err(map_vault)?;
        let wrapped = vault
            .load_wrapped_key()
            .map_err(map_vault)?
            .map(|wrapped| wrapped.marker.generation);
        let anchor = load_anchor_metadata(anchor_path)?;
        let backend_marker = load_backend_marker(anchor_path)?;
        if backend_marker.is_some() && wrapped.is_some() {
            return Err(TotpRuntimeError::Incompatible);
        }
        if stored.is_none() {
            if anchor.is_some() {
                return Err(TotpRuntimeError::Rollback);
            }
            match (&marker, wrapped.is_some()) {
                (Some(marker), true) if marker.services.is_empty() => {}
                (Some(_), true) => return Err(TotpRuntimeError::Rollback),
                (Some(_), false) => return Err(TotpRuntimeError::Incompatible),
                (None, true) => {
                    // A passphrase vault with a wrapped key but without its
                    // initialized-empty or binding marker is a deleted-marker
                    // partial state.
                    return Err(TotpRuntimeError::Incompatible);
                }
                (None, false) => {}
            }
            if existing_required_method.is_none() && wrapped.is_some() {
                // An initialized locked vault must not advertise device-v1 when
                // its stored policy is missing.
                return Err(TotpRuntimeError::Locked);
            }
            return match existing_required_method {
                Some(method) if method == core::AuthorizationMethod::DEVICE_V1_ID => {
                    Ok(ListenerTotpResolution::DeviceOnly)
                }
                Some(_) => Err(TotpRuntimeError::Locked),
                None => Ok(ListenerTotpResolution::DeviceOnly),
            };
        }
        let stored = stored.ok_or(TotpRuntimeError::Storage)?;
        let anchor = anchor.ok_or(TotpRuntimeError::Rollback)?;
        if anchor.data_generation > stored.marker.generation {
            return Err(TotpRuntimeError::Rollback);
        }
        if anchor.data_generation != stored.marker.generation
            || anchor.data_generation != stored.envelope.generation
        {
            return Err(TotpRuntimeError::Incompatible);
        }
        match (wrapped, anchor.wrapped_generation) {
            (Some(generation), anchor_generation)
                if generation > 0 && generation == anchor_generation => {}
            (None, 0) => {}
            _ => return Err(TotpRuntimeError::Incompatible),
        }
        let marker = marker.ok_or(TotpRuntimeError::Incompatible)?;
        if marker.services.iter().any(|item| item == service) {
            return Err(TotpRuntimeError::Locked);
        }
        match existing_required_method {
            Some(method) if method == core::AuthorizationMethod::DEVICE_V1_ID => {
                Ok(ListenerTotpResolution::DeviceOnly)
            }
            Some(_) => Err(TotpRuntimeError::Locked),
            None => Err(TotpRuntimeError::Locked),
        }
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
            return self.transact(now_mono_ms, |inner, data, _gen, _key| {
                let marker = load_binding_marker(&inner.anchor_path)?;
                if marker.as_ref().is_none_or(|marker| {
                    !marker.services.iter().any(|item| item == service.as_str())
                }) {
                    return Err(TotpRuntimeError::Incompatible);
                }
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
            if !self.is_unlocked() {
                return Err(TotpRuntimeError::Locked);
            }
            return self.transact(now_mono_ms, |inner, data, _gen, _key| {
                let marker = load_binding_marker(&inner.anchor_path)?;
                if data.binding_for_service(service.as_str()).is_some() {
                    return Err(TotpRuntimeError::Incompatible);
                }
                if marker.as_ref().is_some_and(|marker| {
                    marker.services.iter().any(|item| item == service.as_str())
                }) {
                    return Err(TotpRuntimeError::Incompatible);
                }
                let mut expected: Vec<String> = data
                    .bindings
                    .iter()
                    .map(|binding| binding.service.clone())
                    .collect();
                expected.sort();
                expected.dedup();
                match &marker {
                    Some(marker) if marker.services != expected => {
                        return Err(TotpRuntimeError::Incompatible);
                    }
                    None if !expected.is_empty() => {
                        return Err(TotpRuntimeError::Incompatible);
                    }
                    _ => {}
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
                Self::write_pending_binding_marker(&inner.anchor_path, service.as_str())?;
                data.bindings.push(binding_record);
                Ok((Ok(ListenerTotpResolution::Create(core_binding, 1)), true))
            })?;
        }
        let (unlocked, root, anchor_path) = {
            let inner = self
                .inner
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            (
                inner.key.is_some(),
                inner.root.clone(),
                inner.anchor_path.clone(),
            )
        };
        if !unlocked {
            return Self::resolve_locked_listener(
                &root,
                &anchor_path,
                service.as_str(),
                existing_required_method,
            );
        }
        self.transact(now_mono_ms, |inner, data, _gen, _key| {
            let marker = load_binding_marker(&inner.anchor_path)?;
            if data.binding_for_service(service.as_str()).is_some() {
                return Err(TotpRuntimeError::Incompatible);
            }
            if marker
                .as_ref()
                .is_some_and(|marker| marker.services.iter().any(|item| item == service.as_str()))
            {
                return Err(TotpRuntimeError::Incompatible);
            }
            let mut expected: Vec<String> = data
                .bindings
                .iter()
                .map(|binding| binding.service.clone())
                .collect();
            expected.sort();
            expected.dedup();
            match &marker {
                Some(marker) if marker.services != expected => {
                    return Err(TotpRuntimeError::Incompatible);
                }
                None if !expected.is_empty() => {
                    return Err(TotpRuntimeError::Incompatible);
                }
                _ => {}
            }
            Ok((Ok(ListenerTotpResolution::DeviceOnly), false))
        })?
    }

    /// Capture the current binding record for transactional rollback.
    pub(crate) fn binding_snapshot(
        &self,
        service: &ServiceName,
        now_mono_ms: u64,
    ) -> Result<Option<BindingSnapshot>, TotpRuntimeError> {
        service
            .validate()
            .map_err(|_| TotpRuntimeError::InvalidRequest)?;
        self.read_data(now_mono_ms, |data| {
            data.binding_for_service(service.as_str())
                .map(|binding| BindingSnapshot {
                    factor: binding.factor.clone(),
                    factor_generation: binding.factor_generation,
                    policy_generation: binding.policy_generation,
                })
        })
    }

    /// Restore a binding record after a failed policy transaction.
    pub(crate) fn restore_service_binding(
        &self,
        service: &ServiceName,
        previous: Option<BindingSnapshot>,
        now_mono_ms: u64,
    ) -> Result<(), TotpRuntimeError> {
        service
            .validate()
            .map_err(|_| TotpRuntimeError::InvalidRequest)?;
        self.transact(now_mono_ms, |_inner, data, _gen, _key| {
            data.bindings
                .retain(|binding| binding.service != service.as_str());
            if let Some(previous) = previous {
                let record = BindingRecord {
                    schema_version: TOTP_POLICY_SCHEMA_VERSION,
                    service: service.as_str().to_owned(),
                    factor: previous.factor,
                    factor_generation: previous.factor_generation,
                    policy_generation: previous.policy_generation,
                };
                let _ = core_binding(data, &record)?;
                data.bindings.push(record);
            }
            Ok((Ok(()), true))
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
        self.reauthenticate_admin(reauth)?;
        self.transact(now_mono_ms, |inner, data, _gen, _key| {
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
            Self::write_pending_binding_marker(&inner.anchor_path, service.as_str())?;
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
        self.reauthenticate_admin(reauth)?;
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
            let record = data
                .binding_for_service(binding.service().as_str())
                .ok_or(TotpRuntimeError::Incompatible)?;
            if record.factor != binding.factor().as_str() {
                return Err(TotpRuntimeError::Incompatible);
            }
            if record.factor_generation != binding.factor_generation().get() {
                return Err(TotpRuntimeError::SecretMissing);
            }
            let factor = data
                .factor(binding.factor().as_str())
                .ok_or(TotpRuntimeError::SecretMissing)?;
            if factor.generation != binding.factor_generation().get() {
                return Err(TotpRuntimeError::SecretMissing);
            }
            if record.policy_generation != binding.policy_generation().get() {
                return Err(TotpRuntimeError::Incompatible);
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
            let subject = RateSubject::Peer(peer.to_owned());
            match verify_factor_in_data(
                data,
                factor,
                generation,
                &subject,
                code,
                now_unix_secs,
                now_rate_secs,
            ) {
                Ok((verification, dirty)) => Ok((verification, dirty)),
                Err(TotpRuntimeError::RateLimited) => Ok((FactorVerification::RateLimited, false)),
                Err(_) => Ok((FactorVerification::Unavailable, false)),
            }
        });
        outcome.unwrap_or(FactorVerification::Unavailable)
    }

    /// Create a core listener policy and authorizer for one bound service.
    #[cfg_attr(not(test), allow(dead_code))]
    pub(crate) fn authorizer_for(
        &self,
        service: &ServiceName,
        mut existing: Option<TotpAuthorizer>,
        approved_peers: impl IntoIterator<Item = (DeviceId, String)>,
        now_mono_ms: u64,
    ) -> Result<TotpAuthorizer, TotpRuntimeError> {
        if let Err(error) =
            self.authorizer_for_existing(service, &mut existing, approved_peers, now_mono_ms)
        {
            if let Some(authorizer) = existing.as_mut() {
                authorizer.invalidate_all();
            }
            return Err(error);
        }
        existing.ok_or(TotpRuntimeError::Incompatible)
    }

    /// Update an existing authorizer slot in place, preserving it on failure.
    ///
    /// The previous authorizer is retained unchanged until a replacement has
    /// been validated and constructed, so an unrelated session's pending
    /// attempt or issued capability is not dropped by a denied begin.
    pub(crate) fn authorizer_for_existing(
        &self,
        service: &ServiceName,
        existing: &mut Option<TotpAuthorizer>,
        approved_peers: impl IntoIterator<Item = (DeviceId, String)>,
        now_mono_ms: u64,
    ) -> Result<(), TotpRuntimeError> {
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
        let peers: Vec<(DeviceId, String)> = approved_peers.into_iter().collect();
        let policy = TotpListenerPolicy::new(binding)
            .map_err(|_| TotpRuntimeError::Incompatible)?
            .with_approved_peers(peers);
        let same_binding = existing
            .as_ref()
            .is_some_and(|authorizer| authorizer.policy_binding() == policy.binding());
        if same_binding
            && existing
                .as_ref()
                .is_some_and(|authorizer| authorizer.policy() == &policy)
        {
            return Ok(());
        }
        let replacement =
            TotpAuthorizer::new(policy).map_err(|_| TotpRuntimeError::Incompatible)?;
        if let Some(authorizer) = existing.as_mut() {
            // Binding or approval policy changed: fail closed by dropping every
            // pending attempt and invalidating issued capabilities before
            // rebuilding.
            authorizer.invalidate_all();
        }
        *existing = Some(replacement);
        Ok(())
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
    subject: &RateSubject,
    now_secs: u64,
) -> Result<(), TotpRuntimeError> {
    let mut factor_state = data
        .rate_entry(factor, generation, &RateSubject::Factor)?
        .unwrap_or_default();
    factor_state.session_attempts = 0;
    factor_state.peer_factor_failures = FailureWindow::default();
    factor_state
        .check(now_secs)
        .map_err(|_| TotpRuntimeError::RateLimited)?;
    let mut subject_state = data
        .rate_entry(factor, generation, subject)?
        .unwrap_or_default();
    subject_state.session_attempts = 0;
    subject_state.factor_failures = FailureWindow::default();
    subject_state
        .check(now_secs)
        .map_err(|_| TotpRuntimeError::RateLimited)?;
    Ok(())
}

/// Record one failed verification attempt and report whether the attempt
/// crossed a durable peer/factor or factor failure threshold (and activated
/// the cooldown). Threshold crossings are propagated immediately by callers.
fn record_rate_failure(
    data: &mut VaultData,
    factor: &str,
    generation: u64,
    subject: &RateSubject,
    now_secs: u64,
) -> Result<bool, TotpRuntimeError> {
    let mut threshold = false;
    {
        let state = data.rate_entry_mut(factor, generation, &RateSubject::Factor, now_secs)?;
        state.session_attempts = 0;
        state.peer_factor_failures = FailureWindow::default();
        if state.record_failure(now_secs).is_err() {
            threshold = true;
        }
        state.peer_factor_failures = FailureWindow::default();
    }
    {
        let state = data.rate_entry_mut(factor, generation, subject, now_secs)?;
        state.session_attempts = 0;
        state.factor_failures = FailureWindow::default();
        if state.record_failure(now_secs).is_err() {
            threshold = true;
        }
        state.factor_failures = FailureWindow::default();
    }
    Ok(threshold)
}

fn record_rate_success(
    data: &mut VaultData,
    factor: &str,
    generation: u64,
    subject: &RateSubject,
    now_secs: u64,
) {
    if let Ok(state) = data.rate_entry_mut(factor, generation, &RateSubject::Factor, now_secs) {
        state.session_attempts = 0;
        state.peer_factor_failures = FailureWindow::default();
        state.record_success(now_secs);
    }
    if let Ok(state) = data.rate_entry_mut(factor, generation, subject, now_secs) {
        // Clear only this subject's counter; factor-wide failures remain.
        state.peer_factor_failures = FailureWindow::default();
        state.factor_failures = FailureWindow::default();
        state.cooldown_until_secs = None;
        state.record_success(now_secs);
    }
}

fn reset_rate_on_clock_rollback(data: &mut VaultData, now_rate_secs: u64) -> bool {
    if data
        .rate
        .iter()
        .any(|record| record.state.clock_origin_rolled_back(now_rate_secs))
    {
        tracing::warn!(
            now_rate_secs,
            "TOTP persisted rate clock is ahead of the current rate clock; resetting rate windows"
        );
        data.rate.clear();
        true
    } else {
        false
    }
}

/// Verify one code against the unlocked vault and record replay/rate state.
/// Returns the verification outcome and whether the transaction mutated
/// durable state and therefore must commit (including a threshold-crossing
/// failure whose cooldown must persist).
fn verify_factor_in_data(
    data: &mut VaultData,
    factor: &str,
    generation: u64,
    subject: &RateSubject,
    code: &str,
    now_unix_secs: u64,
    now_rate_secs: u64,
) -> Result<(FactorVerification, bool), TotpRuntimeError> {
    if validate_wall_time(now_unix_secs).is_err() {
        return Ok((FactorVerification::Unavailable, false));
    }
    let rate_reset = reset_rate_on_clock_rollback(data, now_rate_secs);
    if rate_check(data, factor, generation, subject, now_rate_secs).is_err() {
        return Ok((FactorVerification::RateLimited, rate_reset));
    }
    let seed = {
        let record = data.factor(factor).ok_or(TotpRuntimeError::SecretMissing)?;
        if record.generation != generation {
            return Ok((FactorVerification::Unavailable, rate_reset));
        }
        decode_seed_hex(&record.seed_hex)?
    };
    let step = match verify_seed_step(&seed, code, now_unix_secs) {
        Ok(step) => step,
        Err(_) => {
            let threshold = record_rate_failure(data, factor, generation, subject, now_rate_secs)?;
            let outcome = if threshold {
                FactorVerification::RateLimited
            } else {
                FactorVerification::Rejected
            };
            return Ok((outcome, true));
        }
    };
    let base = data.replay_for(factor, generation)?;
    let acceptance = match base.check_and_accept(generation, step) {
        Ok(acceptance) => acceptance,
        Err(_) => {
            let threshold = record_rate_failure(data, factor, generation, subject, now_rate_secs)?;
            let outcome = if threshold {
                FactorVerification::RateLimited
            } else {
                FactorVerification::Rejected
            };
            return Ok((outcome, true));
        }
    };
    data.set_replay(factor, acceptance.state);
    record_rate_success(data, factor, generation, subject, now_rate_secs);
    Ok((FactorVerification::Approved { step }, true))
}

#[cfg(test)]
#[path = "tests.rs"]
mod tests;
