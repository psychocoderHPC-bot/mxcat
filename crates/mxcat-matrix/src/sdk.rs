// SPDX-FileCopyrightText: 2026 mxcat contributors
// SPDX-License-Identifier: MPL-2.0

//! Production `matrix-sdk` 0.21.0 adapter behind the non-default `sdk`
//! feature.
//!
//! The SDK is constructed with defaults disabled and only
//! `e2e-encryption`, `sqlite`, `rustls-aws-lc-rs` and
//! `experimental-send-custom-to-device` enabled by the workspace manifest.
//! `automatic-room-key-forwarding` is not enabled. Plaintext or room-based
//! fallback is never used.
//!
//! ## Privacy and integration limitations
//!
//! - The sync filter is a data-minimization control, not a server permission
//!   boundary. SDK sync processing stores/processes a response before the
//!   adapter's post-sync fail-closed check; event cache, share-history,
//!   automatic backup and room enumeration APIs are disabled by configuration.
//!   A deterministic local SDK harness test verifies that matrix-sdk 0.21
//!   completes state-store writes before to-device callbacks, so the post-sync
//!   guard cannot prevent automatic persistence of a hostile response. Use a
//!   dedicated Matrix account without personal rooms for strict isolation. A
//!   hostile server ignoring the filter can still have content stored by the
//!   SDK; the adapter poisons its [`PrivacyGuard`] and refuses further sync,
//!   and the caller must discard the store.
//! - Linux Secret Service is not available without an approved dependency;
//!   the SDK sqlite key is random and stored in a passphrase-backed encrypted
//!   file store. Unattended startup requires securely provisioning the
//!   passphrase at process start.
//! - The SDK owns HTTP transaction IDs and transport retries. The adapter
//!   preserves logical event IDs across application retries and never
//!   broadcasts or widens recipients on failure.

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, OpenOptions};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tokio::sync::Mutex as AsyncMutex;

use matrix_sdk::authentication::oauth::registration::{
    ApplicationType, ClientMetadata, Localized, OAuthGrantType,
};
use matrix_sdk::authentication::oauth::{
    ClientRegistrationData, DeviceCodeLogin, DeviceCodeLoginError, OAuthSession,
};
use matrix_sdk::config::SyncSettings;
use matrix_sdk::deserialized_responses::{AlgorithmInfo, EncryptionInfo, VerificationState};
use matrix_sdk::encryption::verification::{
    SasState, SasVerification, Verification, VerificationRequest, VerificationRequestState,
};
use matrix_sdk::encryption::{BackupDownloadStrategy, EncryptionSettings};
use matrix_sdk::reqwest;
use matrix_sdk::ruma::api::client::device::get_device;
use matrix_sdk::ruma::api::client::discovery::get_authorization_server_metadata;
use matrix_sdk::ruma::api::client::filter::FilterDefinition;
use matrix_sdk::ruma::api::client::sync::sync_events;
use matrix_sdk::ruma::api::client::voip::get_turn_server_info;
use matrix_sdk::ruma::events::key::verification::VerificationMethod;
use matrix_sdk::ruma::events::key::verification::cancel::CancelCode;
use matrix_sdk::ruma::events::{AnyToDeviceEventContent, ToDeviceEventType};
use matrix_sdk::ruma::presence::PresenceState;
use matrix_sdk::ruma::serde::Raw;
use matrix_sdk::ruma::to_device::DeviceIdOrAllDevices;
use matrix_sdk::ruma::{OwnedDeviceId, OwnedUserId, UserId as RumaUserId};
use matrix_sdk::store::RoomLoadSettings;
use matrix_sdk::utils::UrlOrQuery;
use matrix_sdk::{Client, ToDeviceMessage};
use serde_json::Value;
use thiserror::Error;

use crate::adapter::MatrixAdapter;
use crate::event_namespace::{EVENT_TYPE_ENROLLMENT, EVENT_TYPE_SIGNAL};
use crate::identity::{
    self, AuthMetadata, Credentials, DeviceDirectory, DeviceDisplayName, DeviceId, DeviceKey,
    DeviceUpdate, IdentityError, ResolvedHomeserver, ServerName, UserId, WhoAmI,
};
use crate::privacy::{AllowedSyncSummary, PrivacyGuard, PrivacyViolation, SyncSettingsPlan};
use crate::secure_store::{
    EncryptedFileStore, PassphraseKeyProvider, PostRenameSyncPolicy, SecretString, SecureStore,
    StoreError, atomic_replace_private_file_with_policy, ensure_private_directory,
    harden_private_tree, validate_private_tree,
};
use crate::signaling::{
    EncryptionAlgorithm, EncryptionMetadata, EnrollmentEnvelope, EventFamily,
    IncomingTransportEvent, ProtocolEnvelope, RejectReason, SendOutcome, SignalingError,
    SignalingService, encode_enrollment_payload, encode_protocol_payload,
};
use crate::turn::{TurnError, TurnServerWire};
use crate::verification::{
    CancelKind, SasEmoji, SasSymbols, VerificationPhase, VerificationSnapshot,
};

/// SDK adapter errors. Messages avoid token material.
#[derive(Debug, Error)]
pub enum SdkError {
    #[error(transparent)]
    Identity(#[from] IdentityError),
    #[error("homeserver request failed")]
    Http,
    #[error("matrix network operation failed")]
    Network,
    #[error("homeserver response exceeded size limit")]
    ResponseTooLarge,
    #[error("matrix authentication is required")]
    AuthenticationRequired,
    #[error("matrix client API error (status {0})")]
    HttpApi(u16),
    #[error("matrix-sdk client build failed: {0}")]
    Build(String),
    #[error("matrix-sdk operation failed: {0}")]
    Sdk(String),
    #[error("state directory error: {0}")]
    Store(#[from] StoreError),
    #[error("login was denied")]
    LoginDenied,
    #[error("device code expired")]
    LoginExpired,
    #[error("OAuth device-code login unsupported: {0}")]
    LoginUnsupported(String),
    #[error("login failed")]
    LoginFailed,
    #[error("account or device mismatch; session cancelled")]
    AccountMismatch,
    #[error("matrix device display name was not applied")]
    DeviceDisplayNameUnverified,
    #[error("no active Matrix session")]
    NotLoggedIn,
    #[error("stored credentials belong to a different Matrix homeserver")]
    HomeserverMismatch,
    #[error("matrix client authentication is already active; use a fresh client")]
    SessionAlreadyRestored,
    #[error("session credentials are malformed")]
    MalformedSession,
    #[error("stored session contains room content; refusing to continue")]
    PrivacyRoomContentInStore,
    #[error(
        "privacy policy violation poisoned the SDK store; discard the profile state and log in with a fresh store"
    )]
    PrivacyPoisonedStore,
    #[error(
        "privacy policy violation ({violation}) could not be persisted; refusing further sync and live operations: {source}"
    )]
    PrivacyPersistence {
        violation: PrivacyViolation,
        #[source]
        source: StoreError,
    },
    #[error("privacy violation: {0}")]
    Privacy(PrivacyViolation),
    #[error("refresh failed: {0}")]
    RefreshFailed(String),
    #[error("terminal refresh failure; login required")]
    RefreshTerminal,
    #[error("session restore failed after OAuth token refresh: {source}")]
    RestoreAfterRefresh {
        refreshed: Box<Credentials>,
        #[source]
        source: Box<SdkError>,
    },
    #[error("browser PKCE login expanded without PKCE support")]
    BrowserPkceUnsupported,
    #[error("device-code login prompt failed validation")]
    InvalidDeviceCodePrompt,
    #[error("unsupported login method: {0}")]
    UnsupportedLogin(String),
    #[error("verification request failed")]
    Verification,
    #[error("cannot verify the current device itself")]
    VerificationOwnDevice,
    #[error("target device is not known to the current Matrix session")]
    VerificationTargetUnknown,
    #[error("verification is not supported: {0}")]
    VerificationUnsupported(String),
    #[error("verification was denied: {0}")]
    VerificationDenied(String),
    #[error("message encoding failed")]
    Encoding,
    #[error(transparent)]
    Signaling(#[from] SignalingError),
}

impl SdkError {
    /// Returns credentials rotated by a successful OAuth refresh when a later
    /// restore step failed and the caller must still persist the rotation.
    #[must_use]
    pub fn refreshed_credentials(&self) -> Option<&Credentials> {
        match self {
            Self::RestoreAfterRefresh { refreshed, .. } => Some(refreshed),
            _ => None,
        }
    }

    /// Splits this error into the underlying failure and any rotated
    /// credentials that must be persisted despite the failure.
    #[must_use]
    pub fn into_restore_parts(self) -> (Self, Option<Credentials>) {
        match self {
            Self::RestoreAfterRefresh { refreshed, source } => (*source, Some(*refreshed)),
            other => (other, None),
        }
    }
}

fn homeserver_matches(stored: &str, configured: &str) -> bool {
    match (
        identity::normalize_homeserver_base_url(stored),
        identity::normalize_homeserver_base_url(configured),
    ) {
        (Ok(stored), Ok(configured)) => stored == configured,
        _ => false,
    }
}

fn same_credentials_identity(left: &Credentials, right: &Credentials) -> bool {
    left.user_id == right.user_id
        && left.device_id == right.device_id
        && homeserver_matches(&left.homeserver, &right.homeserver)
}

fn map_sdk_error(error: matrix_sdk::Error) -> SdkError {
    // Avoid rendering payload/token-bearing values; use typed categories.
    match error {
        matrix_sdk::Error::AuthenticationRequired => SdkError::AuthenticationRequired,
        matrix_sdk::Error::Http(http) => map_http_error(*http),
        matrix_sdk::Error::InsufficientData => SdkError::Sdk("insufficient local data".to_owned()),
        _ => SdkError::Sdk("sdk error".to_owned()),
    }
}

fn map_http_error(error: matrix_sdk::HttpError) -> SdkError {
    match error.as_client_api_error() {
        Some(api) => {
            let status = api.status_code.as_u16();
            if matches!(status, 401 | 403) {
                SdkError::AuthenticationRequired
            } else {
                SdkError::HttpApi(status)
            }
        }
        None => SdkError::Network,
    }
}

fn map_device_code_error(error: DeviceCodeLoginError) -> SdkError {
    match error {
        DeviceCodeLoginError::AccessDenied => SdkError::LoginDenied,
        DeviceCodeLoginError::ExpiredToken => SdkError::LoginExpired,
        DeviceCodeLoginError::NoDeviceAuthorizationEndpoint => {
            SdkError::LoginUnsupported("server does not support device authorization".into())
        }
        DeviceCodeLoginError::NotRegistered => SdkError::LoginFailed,
        _ => SdkError::LoginFailed,
    }
}

/// Marker file persisted in the private SDK state directory after a privacy
/// policy violation. Its presence poisons the store until the profile state is
/// explicitly discarded and recreated.
pub const PRIVACY_POISON_MARKER: &str = "privacy-poisoned";

fn privacy_poison_marker_path(state_dir: &Path) -> PathBuf {
    state_dir.join(PRIVACY_POISON_MARKER)
}

/// Proves the private state directory can create a private regular file before
/// opening the SDK store. A state directory that cannot persist a future
/// privacy-poison marker must fail closed at start rather than risk reopening a
/// poisoned store.
fn ensure_poison_marker_writable(state_dir: &Path) -> Result<(), SdkError> {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|duration| duration.as_nanos())
        .unwrap_or(0);
    let probe = state_dir.join(format!(
        ".{PRIVACY_POISON_MARKER}.probe-{}-{nanos}",
        std::process::id()
    ));
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let file = options.open(&probe).map_err(StoreError::from)?;
    drop(file);
    fs::remove_file(&probe).map_err(StoreError::from)?;
    Ok(())
}

/// Returns whether a persisted privacy-poison marker is present in
/// `state_dir`. Missing marker is the only unpoisoned result; symlinks,
/// non-regular entries, permission errors and other metadata failures fail
/// closed as poisoned.
#[must_use]
pub fn store_is_poisoned(state_dir: &Path) -> bool {
    match fs::symlink_metadata(privacy_poison_marker_path(state_dir)) {
        Ok(_) => true,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => false,
        Err(_) => true,
    }
}

/// Persists the privacy-poison marker with private permissions. The state
/// directory must already be a private directory owned by this user. The
/// shared atomic helper fsyncs the temp file, renames it and fsyncs the parent
/// directory; a directory fsync failure is returned fail-closed while the
/// marker remains visible for reopen checks.
pub fn mark_store_poisoned(state_dir: &Path) -> Result<(), SdkError> {
    ensure_private_directory(state_dir)?;
    let target = privacy_poison_marker_path(state_dir);
    atomic_replace_private_file_with_policy(
        state_dir,
        &target,
        b"privacy-poisoned\n",
        PostRenameSyncPolicy::KeepCommitted,
    )
    .map_err(SdkError::Store)
}

/// Converts a stored-room-content detection into the typed refusal while
/// persisting the poison marker fail-closed.
fn stored_room_content_failure(state_dir: &Path) -> SdkError {
    match mark_store_poisoned(state_dir) {
        Ok(()) => SdkError::PrivacyRoomContentInStore,
        Err(SdkError::Store(source)) => SdkError::PrivacyPersistence {
            violation: PrivacyViolation::RoomContent,
            source,
        },
        Err(other) => other,
    }
}

/// Maximum pending device-list update users accumulated by the stream wrapper.
const MAX_PENDING_DEVICE_UPDATES: usize = 1024;

#[derive(Debug, Default)]
struct DeviceUpdateTally {
    changed_users: usize,
}

impl DeviceUpdateTally {
    fn record_changed_users(&mut self, users: usize) {
        self.changed_users = self
            .changed_users
            .saturating_add(users)
            .min(MAX_PENDING_DEVICE_UPDATES);
    }

    fn take_changed_users(&mut self) -> usize {
        std::mem::take(&mut self.changed_users)
    }
}

fn allowed_sync_summary_from_counts(
    next_batch_present: bool,
    to_device_event_count: usize,
    device_list_changed_count: usize,
    device_list_left_count: usize,
) -> AllowedSyncSummary {
    AllowedSyncSummary {
        next_batch_present,
        to_device_event_count,
        to_device_event_types: Vec::new(),
        device_list_changed_count,
        // matrix-sdk 0.21 drops deleted devices from `DeviceUpdates` and does
        // not expose sync `device_lists.left`, so these counts alone cannot
        // prove that no approved device was removed. Always require explicit
        // fail-closed revalidation of locally approved/pinned devices against
        // the current SDK device directory.
        device_list_left_count,
        has_otk_counts: false,
        trust_revalidation_required: true,
    }
}

/// Configuration for the SDK client. The passphrase is redacted in Debug.
#[derive(Clone)]
pub struct SdkConfig {
    pub server_name: ServerName,
    pub state_dir: PathBuf,
    passphrase: SecretString,
    homeserver_override: Option<ResolvedHomeserver>,
}

impl std::fmt::Debug for SdkConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SdkConfig")
            .field("server_name", &self.server_name)
            .field("state_dir", &self.state_dir)
            .field("passphrase", &self.passphrase)
            .field(
                "homeserver_override",
                &self
                    .homeserver_override
                    .as_ref()
                    .map(ResolvedHomeserver::base_url),
            )
            .finish()
    }
}

impl SdkConfig {
    /// Creates a configuration. An empty passphrase is rejected.
    pub fn new(
        server_name: ServerName,
        state_dir: impl Into<PathBuf>,
        passphrase: &str,
    ) -> Result<Self, SdkError> {
        if passphrase.is_empty() {
            return Err(SdkError::Store(StoreError::EmptyPassphrase));
        }
        Ok(Self {
            server_name,
            state_dir: state_dir.into(),
            passphrase: SecretString::new(passphrase.to_owned()),
            homeserver_override: None,
        })
    }

    /// Sets a validated explicit HTTPS homeserver base-URL override.
    ///
    /// The override skips the well-known lookup, must use HTTPS without
    /// credentials/query/fragment, and must stay within the Matrix server-name
    /// domain. All credentials are then sent only to this approved base URL.
    pub fn with_homeserver_override(mut self, base_url: &str) -> Result<Self, SdkError> {
        let resolved = identity::resolve_explicit_homeserver(&self.server_name, base_url)
            .map_err(SdkError::Identity)?;
        self.homeserver_override = Some(resolved);
        Ok(self)
    }

    /// The validated explicit homeserver override, when configured.
    #[must_use]
    pub fn homeserver_override(&self) -> Option<&ResolvedHomeserver> {
        self.homeserver_override.as_ref()
    }
}

/// Selects the effective homeserver for a configuration.
///
/// An explicit validated override is returned without any network or well-known
/// request. Otherwise the default well-known resolution is used.
pub async fn resolve_config_homeserver(config: &SdkConfig) -> Result<ResolvedHomeserver, SdkError> {
    if let Some(override_url) = &config.homeserver_override {
        if override_url.server_name() != &config.server_name {
            return Err(SdkError::Identity(IdentityError::HomeserverServerMismatch));
        }
        // Revalidate because `ResolvedHomeserver` supports deserialization.
        return identity::resolve_explicit_homeserver(&config.server_name, override_url.base_url())
            .map_err(SdkError::Identity);
    }
    resolve_homeserver(&config.server_name).await
}

/// Builds the exact classic sync filter for the privacy policy from the
/// canonical validated plan JSON.
#[must_use]
pub fn ruma_privacy_filter() -> sync_events::v3::Filter {
    let definition: FilterDefinition = serde_json::from_str(crate::privacy::PRIVACY_FILTER_JSON)
        .expect("canonical privacy filter JSON is a valid SDK filter definition");
    definition.into()
}

/// Validates a sync plan and derives the SDK filter directly from its
/// validated JSON so the serialized wire filter matches the canonical plan.
pub fn privacy_filter_for_plan(
    plan: &SyncSettingsPlan,
) -> Result<sync_events::v3::Filter, SdkError> {
    validate_sync_plan_for_request(plan)?;
    let definition: FilterDefinition = serde_json::from_str(&plan.filter_json)
        .map_err(|_| SdkError::Privacy(PrivacyViolation::MalformedResponse))?;
    Ok(definition.into())
}

/// Validates that a sync plan carries the exact canonical privacy filter and
/// cannot request full state or unfiltered rooms.
pub fn validate_sync_plan_for_request(plan: &SyncSettingsPlan) -> Result<(), SdkError> {
    plan.validate()
        .map_err(|_| SdkError::Privacy(PrivacyViolation::RoomContent))?;
    if plan.filter_json != crate::privacy::PRIVACY_FILTER_JSON {
        return Err(SdkError::Privacy(PrivacyViolation::RoomContent));
    }
    Ok(())
}

/// Builds filtered classic sync settings. Always includes the filter.
pub fn filtered_sync_settings(plan: &SyncSettingsPlan) -> Result<SyncSettings, SdkError> {
    let filter = privacy_filter_for_plan(plan)?;
    let mut settings = SyncSettings::new()
        .filter(filter)
        .full_state(false)
        .ignore_timeout_on_first_sync(plan.ignore_timeout_on_first_sync)
        .throttle_sync_loop(plan.throttle_sync_loop)
        .set_presence(PresenceState::Offline);
    if let Some(timeout_ms) = plan.timeout_ms {
        settings = settings.timeout(Duration::from_millis(timeout_ms));
    }
    Ok(settings)
}

/// Maximum accepted `/.well-known/matrix/client` response body size.
const MAX_WELL_KNOWN_RESPONSE_BYTES: usize = 16 * 1024;

async fn read_bounded_well_known_body(mut response: reqwest::Response) -> Result<String, SdkError> {
    if let Some(content_length) = response.headers().get(reqwest::header::CONTENT_LENGTH) {
        let content_length = content_length
            .to_str()
            .map_err(|_| SdkError::Http)?
            .trim()
            .parse::<u64>()
            .map_err(|_| SdkError::Http)?;
        if content_length > MAX_WELL_KNOWN_RESPONSE_BYTES as u64 {
            return Err(SdkError::ResponseTooLarge);
        }
    }
    let mut body = Vec::new();
    while let Some(chunk) = response.chunk().await.map_err(|_| SdkError::Http)? {
        if body.len().saturating_add(chunk.len()) > MAX_WELL_KNOWN_RESPONSE_BYTES {
            return Err(SdkError::ResponseTooLarge);
        }
        body.extend_from_slice(&chunk);
    }
    String::from_utf8(body).map_err(|_| SdkError::Identity(IdentityError::MalformedJson))
}

/// Resolves the homeserver through the authenticated well-known endpoint.
pub async fn resolve_homeserver(server: &ServerName) -> Result<ResolvedHomeserver, SdkError> {
    let http = reqwest::Client::builder()
        .https_only(true)
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(10))
        .build()
        .map_err(|_| SdkError::Http)?;
    let url = identity::well_known_url(server);
    let response = http.get(&url).send().await.map_err(|_| SdkError::Http)?;
    if !response.status().is_success() {
        return Err(SdkError::Http);
    }
    let body = read_bounded_well_known_body(response).await?;
    identity::parse_well_known(server, &body).map_err(SdkError::Identity)
}

fn client_registration_data(
    grants: Vec<OAuthGrantType>,
) -> Result<ClientRegistrationData, SdkError> {
    let client_uri = reqwest::Url::parse("https://github.com/psychocoderHPC-bot/mxcat")
        .map_err(|_| SdkError::Encoding)?;
    let localized: Localized<reqwest::Url> = Localized::new(
        client_uri,
        Vec::<(
            matrix_sdk::authentication::oauth::registration::language_tags::LanguageTag,
            reqwest::Url,
        )>::new(),
    );
    let metadata = ClientMetadata::new(ApplicationType::Native, grants, localized);
    let raw = Raw::new(&metadata).map_err(|_| SdkError::Encoding)?;
    Ok(ClientRegistrationData::new(raw))
}

/// Opens the passphrase-backed encrypted store used for credentials and the
/// random SQLite store key. Fails closed when the passphrase is wrong.
pub fn open_secure_store(
    config: &SdkConfig,
) -> Result<EncryptedFileStore<PassphraseKeyProvider>, SdkError> {
    let provider = PassphraseKeyProvider::new(config.passphrase.expose())?;
    Ok(EncryptedFileStore::open(
        config.state_dir.join("secure"),
        provider,
    )?)
}

/// One device key record fetched from the SDK crypto store.
#[derive(Clone)]
pub struct FetchedDevice {
    pub device_id: DeviceId,
    pub label: Option<String>,
    pub key: Option<DeviceKey>,
    pub verified: bool,
    /// Whether the device key is cross-signed by its owner. This can be true
    /// before our own user identity is trusted, so it only enables starting
    /// SAS verification and never grants mxcat access.
    pub cross_signed_by_owner: bool,
}

/// Computes the directory `(verified, cross_signed_by_owner)` pair from
/// cross-signing state only.
///
/// `matrix-sdk` marks the account's own device as `LocalTrust::Verified` when
/// the account is created, so `Device::is_verified()` is true for an own
/// device even before account cross-signing. Local self-trust is not
/// account-wide verification and must never grant mxcat's `verified` flag.
fn device_trust(verified_with_cross_signing: bool, cross_signed_by_owner: bool) -> (bool, bool) {
    let verified = verified_with_cross_signing && cross_signed_by_owner;
    (verified, cross_signed_by_owner)
}

fn apply_device_directory_refresh(
    directory: &mut DeviceDirectory,
    fetched: &[FetchedDevice],
) -> Vec<DeviceUpdate> {
    let before_ids: Vec<DeviceId> = directory
        .list()
        .into_iter()
        .map(|summary| summary.device_id)
        .collect();
    let mut seen = BTreeSet::new();
    let mut updates = Vec::with_capacity(fetched.len());
    for device in fetched {
        seen.insert(device.device_id.clone());
        if directory
            .get(&device.device_id)
            .is_some_and(|record| record.session_revoked)
        {
            continue;
        }
        updates.push(directory.update_device(
            device.device_id.clone(),
            device.label.clone(),
            device.key.clone(),
            device.verified,
            device.cross_signed_by_owner,
        ));
    }
    for device_id in before_ids {
        if seen.contains(&device_id) {
            continue;
        }
        if directory
            .get(&device_id)
            .is_some_and(|record| record.session_revoked)
        {
            continue;
        }
        if let Ok(update) = directory.revoke_matrix_session(&device_id) {
            updates.push(update);
        }
    }
    updates
}

fn apply_adapter_device_directory_refresh(
    adapter: &mut MatrixAdapter,
    mut updates: Vec<DeviceUpdate>,
) -> Vec<DeviceUpdate> {
    let initial_len = updates.len();
    for index in 0..initial_len {
        let update = updates[index].clone();
        if update.cancels_attempts()
            && let Some(device_id) = update.device_id.clone()
        {
            let (_, revoked_devices) = adapter
                .enrollment
                .remove_approver_with_revocations(&mut adapter.directory, &device_id);
            for revoked_device in revoked_devices {
                if let Some(existing) = updates
                    .iter_mut()
                    .find(|candidate| candidate.device_id.as_ref() == Some(&revoked_device))
                {
                    existing.approval_removed = true;
                } else {
                    updates.push(DeviceUpdate {
                        device_id: Some(revoked_device),
                        approval_removed: true,
                        ..DeviceUpdate::default()
                    });
                }
            }
        }
    }
    let epoch = adapter.directory.epoch();
    for update in &mut updates {
        update.epoch = epoch;
    }
    for update in &updates {
        let _ = adapter.enrollment.handle_device_update(update);
    }
    updates
}

/// Logged-in account confirmation from `whoami`.
#[derive(Clone)]
pub struct SdkSessionInfo {
    pub whoami: WhoAmI,
    pub credentials: Credentials,
}

fn single_device_recipients(
    recipient_user: &UserId,
    recipient_device: &DeviceId,
) -> Result<BTreeMap<OwnedUserId, Vec<DeviceIdOrAllDevices>>, SdkError> {
    if crate::signaling::is_wildcard_device_id(recipient_device.as_str()) {
        return Err(SignalingError::WildcardRecipient.into());
    }
    let user = RumaUserId::parse(recipient_user.as_str()).map_err(|_| SdkError::Encoding)?;
    let device = OwnedDeviceId::from(recipient_device.as_str());
    Ok(BTreeMap::from([(
        user.to_owned(),
        vec![DeviceIdOrAllDevices::DeviceId(device)],
    )]))
}

#[derive(Clone)]
enum RefreshAttemptOutcome {
    Success(SdkSessionInfo),
    Failure(RefreshClass),
    Invalidated,
}

fn store_poisoned(state_dir: &Path, privacy_poisoned: &AtomicBool) -> bool {
    privacy_poisoned.load(Ordering::SeqCst) || store_is_poisoned(state_dir)
}

fn ensure_store_not_poisoned(
    state_dir: &Path,
    privacy_poisoned: &AtomicBool,
) -> Result<(), SdkError> {
    if store_poisoned(state_dir, privacy_poisoned) {
        Err(SdkError::PrivacyPoisonedStore)
    } else {
        Ok(())
    }
}

/// SDK adapter for one client/session.
pub struct SdkMatrix {
    client: Client,
    homeserver: ResolvedHomeserver,
    state_dir: PathBuf,
    device_update_tally: Arc<Mutex<DeviceUpdateTally>>,
    privacy_poisoned: Arc<AtomicBool>,
    oauth_restore_attempted: AtomicBool,
    refresh_lock: Arc<AsyncMutex<()>>,
    sync_lock: Arc<AsyncMutex<()>>,
    refresh_generation: Arc<AtomicU64>,
    refresh_outcome: Arc<Mutex<Option<(u64, RefreshAttemptOutcome)>>>,
}

impl SdkMatrix {
    /// Builds a client with the encrypted sqlite store and minimal privacy
    /// settings. This does not start sync.
    pub async fn connect(config: &SdkConfig) -> Result<Self, SdkError> {
        let homeserver = resolve_config_homeserver(config).await?;
        ensure_private_directory(&config.state_dir)?;
        if store_is_poisoned(&config.state_dir) {
            return Err(SdkError::PrivacyPoisonedStore);
        }
        ensure_poison_marker_writable(&config.state_dir)?;
        let store_path = config.state_dir.join("matrix-sdk-store");
        if let Ok(meta) = std::fs::symlink_metadata(&store_path)
            && (meta.file_type().is_symlink() || !meta.is_dir())
        {
            return Err(SdkError::Store(StoreError::Symlink));
        }
        ensure_private_directory(&store_path)?;
        validate_private_tree(&store_path)?;
        let secure_store = open_secure_store(config)?;
        let store_key = match secure_store.load("sdk-store-key")? {
            Some(bytes) if bytes.len() == 32 => bytes,
            Some(_) => return Err(SdkError::Store(StoreError::Corrupt)),
            None => {
                let mut key = [0u8; 32];
                getrandom::fill(&mut key).map_err(|_| SdkError::Store(StoreError::Randomness))?;
                secure_store.save("sdk-store-key", &key)?;
                key.to_vec()
            }
        };
        let store_key_hex = hex::encode(store_key);
        let client = Client::builder()
            .homeserver_url(homeserver.base_url())
            .sqlite_store(&store_path, Some(&store_key_hex))
            .with_encryption_settings(EncryptionSettings {
                auto_enable_cross_signing: false,
                backup_download_strategy: BackupDownloadStrategy::Manual,
                auto_enable_backups: false,
            })
            .with_enable_share_history_on_invite(false)
            .with_event_cache(false)
            .with_enable_automatic_back_pagination(false)
            .disable_well_known_lookup(true)
            .build()
            .await
            .map_err(|err| SdkError::Build(err.to_string().chars().take(120).collect()))?;
        let effective = client.homeserver();
        if !homeserver_matches(effective.as_str(), homeserver.base_url()) {
            return Err(SdkError::Build(
                "SDK client homeserver does not match the approved base URL".into(),
            ));
        }
        harden_private_tree(&store_path)?;
        Ok(Self {
            client,
            homeserver,
            state_dir: config.state_dir.clone(),
            device_update_tally: Arc::new(Mutex::new(DeviceUpdateTally::default())),
            privacy_poisoned: Arc::new(AtomicBool::new(false)),
            oauth_restore_attempted: AtomicBool::new(false),
            refresh_lock: Arc::new(AsyncMutex::new(())),
            sync_lock: Arc::new(AsyncMutex::new(())),
            refresh_generation: Arc::new(AtomicU64::new(0)),
            refresh_outcome: Arc::new(Mutex::new(None)),
        })
    }

    /// Whether this live SDK store is poisoned in memory or on disk.
    #[must_use]
    pub fn is_store_poisoned(&self) -> bool {
        store_poisoned(&self.state_dir, &self.privacy_poisoned)
    }

    fn ensure_not_poisoned(&self) -> Result<(), SdkError> {
        ensure_store_not_poisoned(&self.state_dir, &self.privacy_poisoned)
    }

    fn record_refresh_outcome(&self, outcome: RefreshAttemptOutcome) -> u64 {
        let version = self.refresh_generation.fetch_add(1, Ordering::SeqCst) + 1;
        *self
            .refresh_outcome
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some((version, outcome));
        version
    }

    fn cached_refresh_outcome(&self, version: u64) -> Option<RefreshAttemptOutcome> {
        self.refresh_outcome
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .as_ref()
            .and_then(|(recorded, outcome)| (*recorded == version).then(|| outcome.clone()))
    }

    /// Marks this live client poisoned in memory and persists a privacy-poison
    /// marker in its private state directory so a restart cannot re-enable sync
    /// or restore/login. The in-memory poison is set even if persistence fails.
    pub fn mark_store_poisoned(&self) -> Result<(), SdkError> {
        self.privacy_poisoned.store(true, Ordering::SeqCst);
        mark_store_poisoned(&self.state_dir)
    }

    fn fail_privacy(&self, violation: PrivacyViolation) -> SdkError {
        self.privacy_poisoned.store(true, Ordering::SeqCst);
        match mark_store_poisoned(&self.state_dir) {
            Ok(()) => SdkError::Privacy(violation),
            Err(SdkError::Store(source)) => SdkError::PrivacyPersistence { violation, source },
            Err(other) => other,
        }
    }

    fn fail_stored_room_content(&self) -> SdkError {
        self.privacy_poisoned.store(true, Ordering::SeqCst);
        stored_room_content_failure(&self.state_dir)
    }

    /// Resolved homeserver.
    #[must_use]
    pub fn homeserver(&self) -> &ResolvedHomeserver {
        &self.homeserver
    }

    /// Fetches `GET /_matrix/client/v1/auth_metadata` through the SDK.
    pub async fn auth_metadata(&self) -> Result<AuthMetadata, SdkError> {
        self.ensure_not_poisoned()?;
        let response = self
            .client
            .send(get_authorization_server_metadata::v1::Request::new())
            .await
            .map_err(map_http_error)?;
        let json = response.metadata.json();
        AuthMetadata::parse(json.get()).map_err(SdkError::Identity)
    }

    /// Starts OAuth device-code login. Only verification URI/user code are
    /// exposed for display; the internal device code stays inside the SDK.
    pub async fn start_device_code_login(
        &self,
        expected_user: Option<UserId>,
    ) -> Result<SdkDeviceCodeLogin, SdkError> {
        self.ensure_not_poisoned()?;
        let registration = client_registration_data(vec![OAuthGrantType::DeviceCode])?;
        let inner = self
            .client
            .oauth()
            .login_with_device_code(None, Some(registration), None)
            .await
            .map_err(map_device_code_error)?;
        identity::validate_device_code_prompt(
            inner.verification_uri().as_str(),
            inner.verification_uri_complete().map(|uri| uri.as_str()),
            inner.user_code(),
        )
        .map_err(|_| SdkError::InvalidDeviceCodePrompt)?;
        Ok(SdkDeviceCodeLogin {
            inner,
            client: self.client.clone(),
            expected_user,
            homeserver: self.homeserver.base_url().to_owned(),
            state_dir: self.state_dir.clone(),
            privacy_poisoned: Arc::clone(&self.privacy_poisoned),
        })
    }

    /// Starts OAuth browser authorization-code login with PKCE as the
    /// supported fallback when device-code is unavailable.
    pub async fn start_browser_pkce_login(
        &self,
        redirect_uri: &str,
        expected_user: Option<UserId>,
        device_id: Option<OwnedDeviceId>,
    ) -> Result<SdkBrowserPkceLogin, SdkError> {
        self.ensure_not_poisoned()?;
        let redirect = reqwest::Url::parse(redirect_uri).map_err(|_| SdkError::Encoding)?;
        let registration = client_registration_data(vec![OAuthGrantType::AuthorizationCode {
            redirect_uris: vec![redirect.clone()],
        }])?;
        let builder =
            self.client
                .oauth()
                .login(redirect, device_id.clone(), Some(registration), None);
        let data = builder
            .build()
            .await
            .map_err(|_| SdkError::BrowserPkceUnsupported)?;
        Ok(SdkBrowserPkceLogin {
            client: self.client.clone(),
            url: data.url.to_string(),
            state: data.state,
            expected_user,
            expected_device: device_id,
            homeserver: self.homeserver.base_url().to_owned(),
            state_dir: self.state_dir.clone(),
            privacy_poisoned: Arc::clone(&self.privacy_poisoned),
        })
    }

    /// Confirms `whoami` against the SDK session and expected values. A
    /// mismatch cancels the session on the server.
    pub async fn confirm_identity(
        &self,
        expected_user: Option<&UserId>,
        expected_device: Option<&DeviceId>,
    ) -> Result<WhoAmI, SdkError> {
        self.ensure_not_poisoned()?;
        let whoami = self.whoami().await?;
        let meta = self.client.session_meta().ok_or(SdkError::NotLoggedIn)?;
        let device_matches = whoami.device_id.as_ref().is_some_and(|device| {
            device.as_str() == meta.device_id.as_str()
                && expected_device.is_none_or(|expected| expected.as_str() == device.as_str())
        });
        let meta_user = UserId::parse(meta.user_id.as_str()).map_err(SdkError::Identity)?;
        let user_matches = whoami.user_id == meta_user
            && expected_user.is_none_or(|expected| *expected == meta_user);
        if !device_matches || !user_matches || whoami.is_guest {
            let _ = self.client.logout().await;
            return Err(SdkError::AccountMismatch);
        }
        Ok(whoami)
    }

    /// Queries `whoami`.
    pub async fn whoami(&self) -> Result<WhoAmI, SdkError> {
        self.ensure_not_poisoned()?;
        let response = self.client.whoami().await.map_err(map_http_error)?;
        let user_id = UserId::parse(response.user_id.as_str()).map_err(SdkError::Identity)?;
        let device_id = response
            .device_id
            .as_ref()
            .map(|device| DeviceId::parse(device.as_str()))
            .transpose()
            .map_err(SdkError::Identity)?;
        Ok(WhoAmI {
            user_id,
            device_id,
            is_guest: response.is_guest,
        })
    }

    /// Extracts persisted credentials from the current OAuth session.
    pub fn session_credentials(&self, now_ms: u64) -> Result<Credentials, SdkError> {
        self.ensure_not_poisoned()?;
        let session = self
            .client
            .oauth()
            .full_session()
            .ok_or(SdkError::NotLoggedIn)?;
        let meta = &session.user.meta;
        let tokens = &session.user.tokens;
        let session_json =
            serde_json::to_string(&session).map_err(|_| SdkError::MalformedSession)?;
        Ok(Credentials {
            user_id: UserId::parse(meta.user_id.as_str()).map_err(SdkError::Identity)?,
            device_id: DeviceId::parse(meta.device_id.as_str()).map_err(SdkError::Identity)?,
            homeserver: self.homeserver.base_url().to_owned(),
            access_token: tokens.access_token.clone(),
            refresh_token: tokens.refresh_token.clone(),
            oauth_session_json: Some(session_json),
            saved_at_ms: now_ms,
        })
    }

    /// Sets this session's own device display name through the authenticated
    /// Matrix client API (`PUT /_matrix/client/v3/devices/{deviceId}`) and
    /// verifies the stored value with `GET /_matrix/client/v3/devices/{deviceId}`.
    ///
    /// Only the currently confirmed own device may be renamed. The SDK login
    /// APIs support no initial device display name for OAuth device-code or
    /// browser PKCE flows, so the production login path calls this after
    /// `whoami` confirmed the newly created device.
    pub async fn set_own_device_display_name(
        &self,
        device_id: &DeviceId,
        display_name: &DeviceDisplayName,
    ) -> Result<(), SdkError> {
        self.ensure_not_poisoned()?;
        let current = self.client.device_id().ok_or(SdkError::NotLoggedIn)?;
        if current.as_str() != device_id.as_str() {
            return Err(SdkError::AccountMismatch);
        }
        let owned = OwnedDeviceId::from(device_id.as_str());
        self.client
            .rename_device(&owned, display_name.as_str())
            .await
            .map_err(map_http_error)?;
        let response = self
            .client
            .send(get_device::v3::Request::new(owned))
            .await
            .map_err(map_http_error)?;
        if response.device.display_name.as_deref() != Some(display_name.as_str()) {
            return Err(SdkError::DeviceDisplayNameUnverified);
        }
        Ok(())
    }

    /// Restores an OAuth session from credentials and refuses to continue if
    /// the store already contains room content.
    ///
    /// Returns `Ok(Some(refreshed))` when restore-time access-token rejection
    /// required an OAuth refresh, so the caller can persist and install the
    /// rotated credentials under its credential lock.
    pub async fn restore_oauth_session(
        &self,
        credentials: &Credentials,
        now_ms: u64,
    ) -> Result<Option<Credentials>, SdkError> {
        self.ensure_not_poisoned()?;
        if !homeserver_matches(&credentials.homeserver, self.homeserver.base_url()) {
            return Err(SdkError::HomeserverMismatch);
        }
        if self.oauth_restore_attempted.load(Ordering::SeqCst)
            || self.client.session_meta().is_some()
            || self.client.oauth().client_id().is_some()
        {
            return Err(SdkError::SessionAlreadyRestored);
        }
        let session_json = credentials
            .oauth_session_json
            .as_deref()
            .ok_or(SdkError::MalformedSession)?;
        let session: OAuthSession =
            serde_json::from_str(session_json).map_err(|_| SdkError::MalformedSession)?;
        let session_user = UserId::parse(session.user.meta.user_id.as_str())
            .map_err(|_| SdkError::AccountMismatch)?;
        if session_user != credentials.user_id
            || session.user.meta.device_id.as_str() != credentials.device_id.as_str()
        {
            let _ = self.client.logout().await;
            return Err(SdkError::AccountMismatch);
        }
        if self.oauth_restore_attempted.swap(true, Ordering::SeqCst) {
            return Err(SdkError::SessionAlreadyRestored);
        }
        if let Err(error) = self
            .client
            .oauth()
            .restore_session(session, RoomLoadSettings::All)
            .await
        {
            return Err(map_sdk_error(error));
        }
        if !self.client.rooms().is_empty() {
            let _ = self.client.logout().await;
            return Err(self.fail_stored_room_content());
        }
        let mut refreshed_credentials = None;
        let mut restore_refresh_guard = None;
        let whoami = match self.whoami().await {
            Ok(whoami) => whoami,
            Err(SdkError::AuthenticationRequired) => {
                // An access token whose modeled lifetime elapsed may be
                // rejected by the homeserver while the OAuth refresh token is
                // still valid. Attempt refresh before treating restore as a
                // terminal login failure; transient refresh errors stay
                // transient so stored credentials are not deleted.
                let refresh_guard = self.refresh_lock.lock().await;
                let refreshed_whoami = match self.client.oauth().refresh_access_token().await {
                    Ok(()) => {
                        // Capture the rotated credentials immediately: every
                        // later step can fail transiently, and losing the new
                        // refresh token would permanently invalidate the
                        // stored session.
                        let updated = match self.session_credentials(now_ms) {
                            Ok(updated) => updated,
                            Err(error) => {
                                self.record_refresh_outcome(RefreshAttemptOutcome::Invalidated);
                                return Err(error);
                            }
                        };
                        if !same_credentials_identity(&updated, credentials) {
                            self.record_refresh_outcome(RefreshAttemptOutcome::Invalidated);
                            let _ = self.client.logout().await;
                            return Err(SdkError::AccountMismatch);
                        }
                        refreshed_credentials = Some(updated);
                        match self.whoami().await {
                            Ok(whoami) => whoami,
                            Err(error) => {
                                self.record_refresh_outcome(RefreshAttemptOutcome::Invalidated);
                                return Err(SdkError::RestoreAfterRefresh {
                                    refreshed: Box::new(
                                        refreshed_credentials
                                            .take()
                                            .expect("refreshed credentials captured"),
                                    ),
                                    source: Box::new(error),
                                });
                            }
                        }
                    }
                    Err(error) => {
                        let class = classify_refresh_error(&error);
                        self.record_refresh_outcome(RefreshAttemptOutcome::Failure(class.clone()));
                        return Err(match class {
                            RefreshClass::Terminal(_) => SdkError::RefreshTerminal,
                            RefreshClass::Transient(_) => SdkError::Network,
                        });
                    }
                };
                // Keep the refresh lock held through final identity
                // validation, logout, and the return path so a concurrent
                // refresh cannot rotate the session concurrently and return
                // already-consumed credentials.
                restore_refresh_guard = Some(refresh_guard);
                refreshed_whoami
            }
            Err(error) => return Err(error),
        };
        let Some(meta) = self.client.session_meta() else {
            let _ = self.client.logout().await;
            if refreshed_credentials.is_some() {
                self.record_refresh_outcome(RefreshAttemptOutcome::Invalidated);
            }
            return Err(SdkError::NotLoggedIn);
        };
        let meta_user =
            UserId::parse(meta.user_id.as_str()).map_err(|_| SdkError::AccountMismatch)?;
        let session_identity_matches = meta_user == credentials.user_id
            && meta.device_id.as_str() == credentials.device_id.as_str()
            && meta_user == whoami.user_id
            && whoami
                .device_id
                .as_ref()
                .is_some_and(|device| device.as_str() == meta.device_id.as_str());
        if whoami.user_id != credentials.user_id
            || whoami.device_id.as_ref() != Some(&credentials.device_id)
            || whoami.is_guest
            || !session_identity_matches
        {
            let _ = self.client.logout().await;
            if refreshed_credentials.is_some() {
                self.record_refresh_outcome(RefreshAttemptOutcome::Invalidated);
            }
            return Err(SdkError::AccountMismatch);
        }
        let outcome = if let Some(updated) = refreshed_credentials {
            self.record_refresh_outcome(RefreshAttemptOutcome::Success(SdkSessionInfo {
                whoami: whoami.clone(),
                credentials: updated.clone(),
            }));
            Ok(Some(updated))
        } else {
            Ok(None)
        };
        drop(restore_refresh_guard);
        outcome
    }

    /// Refreshes the OAuth access token while holding the per-client refresh
    /// lock across token rotation, credential capture, and `whoami`. Waiters
    /// that arrive during another cycle reuse the freshly rotated session
    /// instead of consuming its refresh token again.
    pub async fn refresh_oauth_session_async(
        &self,
        now_ms: u64,
    ) -> Result<Result<SdkSessionInfo, RefreshClass>, SdkError> {
        self.ensure_not_poisoned()?;
        let observed_generation = self.refresh_generation.load(Ordering::SeqCst);
        let _refresh_guard = self.refresh_lock.lock().await;
        let current_generation = self.refresh_generation.load(Ordering::SeqCst);
        if current_generation != observed_generation {
            match self.cached_refresh_outcome(current_generation) {
                Some(RefreshAttemptOutcome::Success(info)) => return Ok(Ok(info)),
                Some(RefreshAttemptOutcome::Failure(class)) => return Ok(Err(class)),
                Some(RefreshAttemptOutcome::Invalidated) | None => {}
            }
            let credentials = self.session_credentials(now_ms)?;
            let whoami = match self.whoami().await {
                Ok(whoami) => whoami,
                Err(error) => {
                    return Err(SdkError::RestoreAfterRefresh {
                        refreshed: Box::new(credentials),
                        source: Box::new(error),
                    });
                }
            };
            return Ok(Ok(SdkSessionInfo {
                whoami,
                credentials,
            }));
        }
        match self.client.oauth().refresh_access_token().await {
            Ok(()) => match self.session_credentials(now_ms) {
                Ok(credentials) => match self.whoami().await {
                    Ok(whoami) => {
                        let info = SdkSessionInfo {
                            whoami,
                            credentials,
                        };
                        self.record_refresh_outcome(RefreshAttemptOutcome::Success(info.clone()));
                        Ok(Ok(info))
                    }
                    Err(error) => {
                        // The refresh token was already rotated and
                        // consumed. Surface the new credentials with the
                        // confirmation failure so the caller can persist
                        // them instead of dropping the only valid refresh
                        // token.
                        self.record_refresh_outcome(RefreshAttemptOutcome::Invalidated);
                        Err(SdkError::RestoreAfterRefresh {
                            refreshed: Box::new(credentials),
                            source: Box::new(error),
                        })
                    }
                },
                Err(error) => {
                    self.record_refresh_outcome(RefreshAttemptOutcome::Invalidated);
                    Err(error)
                }
            },
            Err(error) => {
                let class = classify_refresh_error(&error);
                self.record_refresh_outcome(RefreshAttemptOutcome::Failure(class.clone()));
                Ok(Err(class))
            }
        }
    }

    /// Sends one SDK-encrypted custom to-device event to exactly one explicit
    /// recipient device. Never uses a wildcard or broadcast.
    pub async fn send_encrypted_custom(
        &self,
        event_type: &str,
        recipient_user: &UserId,
        recipient_device: &DeviceId,
        payload: &[u8],
    ) -> Result<crate::signaling::SendFailureMap, SdkError> {
        self.ensure_not_poisoned()?;
        if payload.len() > crate::signaling::MAX_CONTROL_PAYLOAD {
            return Err(SdkError::Encoding);
        }
        let own_device = self.client.device_id().ok_or(SdkError::NotLoggedIn)?;
        if own_device.as_str() == recipient_device.as_str() {
            return Err(SignalingError::LocalRecipient.into());
        }
        let recipients = single_device_recipients(recipient_user, recipient_device)?;
        let value: Value = serde_json::from_slice(payload).map_err(|_| SdkError::Encoding)?;
        let content: Raw<AnyToDeviceEventContent> = Raw::new(&value)
            .map_err(|_| SdkError::Encoding)?
            .cast_unchecked();
        let failures = self
            .client
            .send_encrypted_to_device(&ToDeviceEventType::from(event_type), recipients, content)
            .await
            .map_err(map_sdk_error)?;
        let mut converted = BTreeMap::new();
        for (user_id, devices) in failures {
            converted.insert(
                user_id.to_string(),
                devices.into_iter().map(|d| d.to_string()).collect(),
            );
        }
        Ok(crate::signaling::SendFailureMap::new(converted))
    }

    /// Sends a protocol envelope through the policy checks and SDK encrypted
    /// to-device send. Uses one explicit recipient and reports failed
    /// recipients without retry or broadcast.
    pub async fn send_protocol_via_sdk(
        &self,
        service: &mut SignalingService,
        directory: &DeviceDirectory,
        envelope: &ProtocolEnvelope,
        now_ms: u64,
    ) -> Result<SendOutcome, SdkError> {
        self.ensure_not_poisoned()?;
        let recipient = envelope.to.clone();
        let bytes =
            encode_protocol_payload(envelope, &recipient, now_ms).map_err(SignalingError::from)?;
        let request = service.prepare_send(directory, &recipient, EventFamily::Protocol, &bytes)?;
        let failures = self
            .send_encrypted_custom(
                &request.event_type,
                &request.recipient_user,
                &request.recipient_device,
                &request.payload,
            )
            .await?;
        Ok(SignalingService::interpret_send_result(failures)?)
    }

    /// Sends an enrollment-family envelope through the same explicit
    /// single-recipient encrypted path.
    pub async fn send_enrollment_via_sdk(
        &self,
        service: &mut SignalingService,
        directory: &DeviceDirectory,
        envelope: &EnrollmentEnvelope,
        now_ms: u64,
    ) -> Result<SendOutcome, SdkError> {
        self.ensure_not_poisoned()?;
        let recipient = DeviceId::parse(envelope.to.as_str())
            .map_err(|_| SignalingError::Reject(RejectReason::MalformedPayload))?;
        let bytes = encode_enrollment_payload(envelope, &recipient, now_ms)
            .map_err(SignalingError::from)?;
        let request =
            service.prepare_send(directory, &recipient, EventFamily::Enrollment, &bytes)?;
        let failures = self
            .send_encrypted_custom(
                &request.event_type,
                &request.recipient_user,
                &request.recipient_device,
                &request.payload,
            )
            .await?;
        Ok(SignalingService::interpret_send_result(failures)?)
    }

    /// Subscribes to the custom to-device event families before starting the
    /// first sync. The stream drops the handler when dropped.
    pub fn subscribe_signaling(&self) -> matrix_sdk::stream::BoxStream<'static, ToDeviceMessage> {
        use matrix_sdk::stream::StreamExt;
        self.client
            .subscribe_to_custom_to_device_messages(vec![
                ToDeviceEventType::from(EVENT_TYPE_SIGNAL),
                ToDeviceEventType::from(EVENT_TYPE_ENROLLMENT),
            ])
            .boxed()
    }

    /// Subscribes to crypto device-list update notifications before the first
    /// sync. Each item signals that pinned device trust must be refreshed.
    pub async fn subscribe_device_updates(
        &self,
    ) -> Result<matrix_sdk::stream::BoxStream<'static, ()>, SdkError> {
        self.ensure_not_poisoned()?;
        use matrix_sdk::stream::StreamExt;
        let stream = self
            .client
            .encryption()
            .devices_stream()
            .await
            .map_err(map_sdk_error)?;
        let tally = Arc::clone(&self.device_update_tally);
        Ok(stream
            .map(move |updates| {
                let users: BTreeSet<_> = updates
                    .new
                    .keys()
                    .chain(updates.changed.keys())
                    .cloned()
                    .collect();
                if !users.is_empty() {
                    let mut tally = tally
                        .lock()
                        .unwrap_or_else(|poisoned| poisoned.into_inner());
                    tally.record_changed_users(users.len());
                }
            })
            .boxed())
    }

    /// Runs one filtered classic sync using the exact provided privacy plan
    /// and fails closed on room, presence or account-data content.
    ///
    /// The plan is revalidated here; a plan with a non-canonical filter or
    /// `full_state` is refused before any HTTP request is issued.
    pub async fn sync_once_with_plan(
        &self,
        plan: &SyncSettingsPlan,
    ) -> Result<AllowedSyncSummary, SdkError> {
        let _sync_guard = self.sync_lock.lock().await;
        self.ensure_not_poisoned()?;
        let settings = filtered_sync_settings(plan)?;
        let response = self
            .client
            .sync_once(settings)
            .await
            .map_err(map_sdk_error)?;
        if self.is_store_poisoned() {
            return Err(SdkError::PrivacyPoisonedStore);
        }
        let room_notifications_present = response.rooms.joined.values().any(|room| {
            room.unread_notifications.notification_count > 0
                || room.unread_notifications.highlight_count > 0
        });
        if !response.rooms.is_empty()
            || !response.notifications.is_empty()
            || room_notifications_present
            || !self.client.rooms().is_empty()
        {
            return Err(self.fail_privacy(PrivacyViolation::RoomContent));
        }
        if !response.presence.is_empty() {
            return Err(self.fail_privacy(PrivacyViolation::PresenceContent));
        }
        if !response.account_data.is_empty() {
            return Err(self.fail_privacy(PrivacyViolation::AccountDataContent));
        }
        if self.is_store_poisoned() {
            return Err(SdkError::PrivacyPoisonedStore);
        }
        let changed = self
            .device_update_tally
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .take_changed_users();
        Ok(allowed_sync_summary_from_counts(
            !response.next_batch.is_empty(),
            response.to_device.len(),
            changed,
            0,
        ))
    }

    /// Runs one filtered classic sync and poisons `guard` on policy violation.
    ///
    /// This compatibility entry point always uses the canonical privacy plan.
    pub async fn sync_once_filtered(
        &self,
        guard: &mut PrivacyGuard,
    ) -> Result<AllowedSyncSummary, SdkError> {
        if guard.is_poisoned() {
            return Err(SdkError::Privacy(PrivacyViolation::Poisoned));
        }
        let plan = SyncSettingsPlan::filtered();
        match self.sync_once_with_plan(&plan).await {
            Ok(summary) => Ok(summary),
            Err(SdkError::Privacy(violation)) => {
                let violation = guard.record_violation(violation);
                Err(SdkError::Privacy(violation))
            }
            Err(
                error @ SdkError::PrivacyPersistence {
                    violation,
                    source: _,
                },
            ) => {
                let _ = guard.record_violation(violation);
                Err(error)
            }
            Err(other) => Err(other),
        }
    }

    /// Fetches refreshed device keys without mutating the pinned directory.
    pub async fn fetch_device_directory(
        &self,
        own_user: &UserId,
    ) -> Result<Vec<FetchedDevice>, SdkError> {
        self.ensure_not_poisoned()?;
        let user = RumaUserId::parse(own_user.as_str())
            .map_err(|_| SdkError::Identity(IdentityError::InvalidUserId))?;
        let _ = self
            .client
            .encryption()
            .request_user_identity(&user)
            .await
            .map_err(map_sdk_error)?;
        let devices = self
            .client
            .encryption()
            .get_user_devices(&user)
            .await
            .map_err(map_sdk_error)?;
        let mut fetched = Vec::new();
        for device in devices.devices() {
            let device_id =
                DeviceId::parse(device.device_id().as_str()).map_err(SdkError::Identity)?;
            let label = device.display_name().map(ToOwned::to_owned);
            let key = device
                .curve25519_key()
                .map(|key| key.to_base64())
                .and_then(|key| DeviceKey::parse(&key).ok());
            let cross_signed_by_owner = device.is_cross_signed_by_owner();
            // Deliberately ignore `device.is_verified()` here: it includes SDK
            // local self-trust, which is true for the account's own device
            // before cross-signing. Require actual cross-signing trust plus
            // the owner signature.
            let (verified, cross_signed_by_owner) = device_trust(
                device.is_verified_with_cross_signing(),
                cross_signed_by_owner,
            );
            fetched.push(FetchedDevice {
                device_id,
                label,
                key,
                verified,
                cross_signed_by_owner,
            });
        }
        Ok(fetched)
    }

    /// Fetches refreshed device keys and applies them to the pinned directory.
    /// Devices missing from the fetched directory have their sessions revoked.
    pub async fn refresh_device_directory(
        &self,
        own_user: &UserId,
        directory: &mut DeviceDirectory,
    ) -> Result<Vec<DeviceUpdate>, SdkError> {
        let fetched = self.fetch_device_directory(own_user).await?;
        Ok(apply_device_directory_refresh(directory, &fetched))
    }

    /// Refreshes device keys directly into the adapter directory, removes
    /// approver authority, revokes derived grants and cancels enrollment
    /// attempts for devices whose key, verification or session changed.
    pub async fn refresh_adapter_device_directory(
        &self,
        adapter: &mut MatrixAdapter,
    ) -> Result<Vec<DeviceUpdate>, SdkError> {
        let updates = self
            .refresh_device_directory(&adapter.own_user, &mut adapter.directory)
            .await?;
        Ok(apply_adapter_device_directory_refresh(adapter, updates))
    }

    /// Requests SAS verification with an existing verified client device.
    pub async fn request_device_sas_verification(
        &self,
        user: &UserId,
        device_id: &DeviceId,
    ) -> Result<VerificationRequest, SdkError> {
        self.ensure_not_poisoned()?;
        let user = RumaUserId::parse(user.as_str())
            .map_err(|_| SdkError::Identity(IdentityError::InvalidUserId))?;
        if let Some(own) = self.client.device_id()
            && own.as_str() == device_id.as_str()
        {
            return Err(SdkError::VerificationOwnDevice);
        }
        let device = OwnedDeviceId::from(device_id.as_str());
        let device = self
            .client
            .encryption()
            .get_device(&user, &device)
            .await
            .map_err(|_| SdkError::Sdk("crypto store error".into()))?
            .ok_or(SdkError::VerificationTargetUnknown)?;
        device
            .request_verification_with_methods(vec![VerificationMethod::SasV1])
            .await
            .map_err(map_sdk_error)
    }

    /// Starts a device SAS verification flow and returns its controllable
    /// handle. Uses the existing SDK client owned by this adapter.
    pub async fn start_device_sas_verification(
        &self,
        user: &UserId,
        device_id: &DeviceId,
    ) -> Result<SdkVerification, SdkError> {
        let request = self
            .request_device_sas_verification(user, device_id)
            .await?;
        Ok(SdkVerification::new(request, device_id.as_str().to_owned()))
    }

    /// Requests SAS verification of the account's own user identity (needed to
    /// bootstrap cross-signing with an existing verified client).
    pub async fn request_user_sas_verification(
        &self,
        user: &UserId,
    ) -> Result<VerificationRequest, SdkError> {
        self.ensure_not_poisoned()?;
        let user = RumaUserId::parse(user.as_str())
            .map_err(|_| SdkError::Identity(IdentityError::InvalidUserId))?;
        let identity = self
            .client
            .encryption()
            .request_user_identity(&user)
            .await
            .map_err(map_sdk_error)?
            .ok_or(SdkError::Verification)?;
        identity
            .request_verification_with_methods(vec![VerificationMethod::SasV1])
            .await
            .map_err(|_| SdkError::Verification)
    }

    /// Authenticated `GET /_matrix/client/v3/voip/turnServer` through the SDK.
    ///
    /// Authentication rejection is preserved as a typed error so the runtime
    /// can refresh the live OAuth session once before failing closed.
    pub async fn fetch_turn_server(&self) -> Result<TurnServerWire, TurnError> {
        self.ensure_not_poisoned()
            .map_err(|error| TurnError::Fetch(error.to_string()))?;
        let response = self
            .client
            .send(get_turn_server_info::v3::Request::new())
            .await
            .map_err(|http| match map_http_error(http) {
                SdkError::AuthenticationRequired => TurnError::AuthenticationRequired,
                SdkError::HttpApi(status) => {
                    TurnError::Fetch(format!("turn server request failed (status {status})"))
                }
                _ => TurnError::Fetch("turn server request failed".into()),
            })?;
        Ok(TurnServerWire {
            username: response.username,
            password: response.password,
            uris: response.uris,
            ttl: response.ttl.as_secs(),
        })
    }

    /// Logs out/revokes the Matrix session.
    pub async fn logout(&self) -> Result<(), SdkError> {
        self.ensure_not_poisoned()?;
        self.client.logout().await.map_err(map_sdk_error)
    }
}

fn terminal_failure_snapshot(flow_id: String, reason: &str) -> VerificationSnapshot {
    VerificationSnapshot {
        flow_id,
        phase: VerificationPhase::Cancelled,
        symbols: None,
        cancel_kind: Some(CancelKind::Other),
        reason: Some(reason.to_owned()),
    }
}

/// Decides whether an explicit confirmation must be sent. A `Confirmed` or
/// `Done` SDK state without a locally delivered confirmation is not success:
/// matrix-sdk mutates verification state before network delivery, so a failed
/// send can leave that state without ever sending the MAC to the peer.
fn confirmation_action(state: &SasState, own_confirmation_sent: bool) -> Result<bool, SdkError> {
    if own_confirmation_sent {
        return Ok(false);
    }
    match state {
        SasState::KeysExchanged { .. } => Ok(true),
        SasState::Confirmed | SasState::Done { .. } => Err(SdkError::VerificationDenied(
            "SAS confirmation was not delivered; cancel and retry verification".into(),
        )),
        _ => Err(SdkError::VerificationUnsupported(
            "SAS symbols are not ready for confirmation".into(),
        )),
    }
}

/// Checks whether the caller may send SAS confirmation without mutating the
/// flow on premature or conflicting attempts. Only a previous confirmation
/// delivery failure is sticky; rejecting an early `confirm` must leave the
/// active handshake able to continue to `KeysExchanged`.
fn confirmation_decision(
    state: Option<&SasState>,
    own_confirmation_sent: bool,
    terminal_failure: &mut Option<String>,
) -> Result<bool, SdkError> {
    if let Some(reason) = terminal_failure.as_deref() {
        return Err(SdkError::VerificationDenied(reason.to_owned()));
    }
    if own_confirmation_sent {
        return Ok(false);
    }
    let state = state.ok_or_else(|| {
        SdkError::VerificationUnsupported("SAS symbols are not ready for confirmation".into())
    })?;
    confirmation_action(state, own_confirmation_sent)
}

fn apply_confirmation_result(
    result: Result<(), SdkError>,
    own_confirmation_sent: &mut bool,
    terminal_failure: &mut Option<String>,
) -> Result<(), SdkError> {
    match result {
        Ok(()) => {
            *own_confirmation_sent = true;
            Ok(())
        }
        Err(error) => {
            if terminal_failure.is_none() {
                *terminal_failure = Some("SAS confirmation could not be delivered".to_owned());
            }
            *own_confirmation_sent = false;
            Err(error)
        }
    }
}

/// Controllable SAS verification flow owned by the live SDK adapter.
///
/// Protocol handshake steps (`start_sas` and SAS `accept`) are advanced by
/// [`Self::poll`]. Confirmation is deliberately separate in [`Self::confirm`]
/// so callers can never confirm symbols without an explicit user decision.
#[derive(Debug, Clone)]
pub struct SdkVerification {
    request: VerificationRequest,
    sas: Option<SasVerification>,
    target_device: String,
    started_sas: bool,
    accepted_sas: bool,
    own_confirmation_sent: bool,
    terminal_failure: Option<String>,
}

impl SdkVerification {
    /// Wraps a freshly requested device verification flow.
    pub fn new(request: VerificationRequest, target_device: String) -> Self {
        Self {
            request,
            sas: None,
            target_device,
            started_sas: false,
            accepted_sas: false,
            own_confirmation_sent: false,
            terminal_failure: None,
        }
    }

    fn mark_terminal_failure(&mut self, reason: &str) {
        if self.terminal_failure.is_none() {
            self.terminal_failure = Some(reason.to_owned());
        }
        self.accepted_sas = false;
        self.own_confirmation_sent = false;
    }

    /// Matrix verification flow identifier.
    #[must_use]
    pub fn flow_id(&self) -> String {
        self.request.flow_id().to_owned()
    }

    /// Target Matrix device identifier.
    #[must_use]
    pub fn target_device(&self) -> &str {
        &self.target_device
    }

    fn refresh_sas(&mut self) {
        if self.sas.is_some() {
            return;
        }
        if let VerificationRequestState::Transitioned { verification } = self.request.state()
            && let Verification::SasV1(sas) = verification
        {
            self.sas = Some(sas);
        }
    }

    fn snapshot_inner(&self) -> VerificationSnapshot {
        let flow_id = self.flow_id();
        if let Some(reason) = &self.terminal_failure {
            return terminal_failure_snapshot(flow_id, reason);
        }
        match self.request.state() {
            VerificationRequestState::Done => {
                if self.own_confirmation_sent {
                    done_snapshot(flow_id)
                } else {
                    terminal_failure_snapshot(
                        flow_id,
                        "SAS confirmation was not delivered; cancel and retry verification",
                    )
                }
            }
            VerificationRequestState::Cancelled(info) => cancelled_snapshot(flow_id, &info),
            _ => {
                if let Some(sas) = &self.sas {
                    if !self.own_confirmation_sent
                        && matches!(sas.state(), SasState::Confirmed | SasState::Done { .. })
                    {
                        return terminal_failure_snapshot(
                            flow_id,
                            "SAS confirmation was not delivered; cancel and retry verification",
                        );
                    }
                    return sas_snapshot(flow_id, &sas.state());
                }
                match self.request.state() {
                    VerificationRequestState::Created { .. }
                    | VerificationRequestState::Requested { .. } => requested_snapshot(flow_id),
                    VerificationRequestState::Ready { .. }
                    | VerificationRequestState::Transitioned { .. } => accepted_snapshot(flow_id),
                    VerificationRequestState::Done => done_snapshot(flow_id),
                    VerificationRequestState::Cancelled(info) => cancelled_snapshot(flow_id, &info),
                }
            }
        }
    }

    /// Current state snapshot without performing network I/O.
    pub fn snapshot(&mut self) -> VerificationSnapshot {
        self.refresh_sas();
        self.snapshot_inner()
    }

    /// Observes the request and advances protocol-level SAS handshake steps.
    ///
    /// This may send `m.key.verification.start` or accept an incoming SAS
    /// method. It never confirms matching symbols; that requires an explicit
    /// [`Self::confirm`] call.
    pub async fn poll(&mut self) -> Result<VerificationSnapshot, SdkError> {
        if self.terminal_failure.is_some() {
            return Ok(self.snapshot_inner());
        }
        self.refresh_sas();
        match self.request.state() {
            VerificationRequestState::Ready { their_methods, .. } if !self.started_sas => {
                if !their_methods.contains(&VerificationMethod::SasV1) {
                    let reason = "the other device does not support SAS verification";
                    self.mark_terminal_failure(reason);
                    return Err(SdkError::VerificationUnsupported(reason.to_owned()));
                }
                match self.request.start_sas().await {
                    Ok(Some(sas)) => {
                        self.started_sas = true;
                        self.sas = Some(sas);
                    }
                    Ok(None) => {
                        // The request was not ready when start_sas ran, or a
                        // concurrent state transition raced it. Keep
                        // `started_sas` false so the next poll retries rather
                        // than stalling in the accepted state forever.
                    }
                    Err(error) => {
                        self.started_sas = true;
                        self.mark_terminal_failure("SAS verification start could not be delivered");
                        return Err(map_sdk_error(error));
                    }
                }
            }
            VerificationRequestState::Transitioned { verification } => {
                if self.sas.is_none()
                    && let Verification::SasV1(sas) = verification
                {
                    self.sas = Some(sas);
                }
            }
            _ => {}
        }
        if let Some(sas) = self.sas.clone()
            && matches!(sas.state(), SasState::Started { .. })
            && !self.accepted_sas
        {
            if let Err(error) = sas.accept().await {
                self.mark_terminal_failure("SAS verification accept could not be delivered");
                return Err(map_sdk_error(error));
            }
            self.accepted_sas = true;
        }
        Ok(self.snapshot())
    }

    /// Confirms matching SAS symbols after an explicit human decision.
    ///
    /// Refuses to confirm unless the SAS state is exactly `KeysExchanged`.
    pub async fn confirm(&mut self) -> Result<VerificationSnapshot, SdkError> {
        self.refresh_sas();
        let sas = self.sas.clone();
        let state = sas.as_ref().map(|sas| sas.state());
        let should_send = confirmation_decision(
            state.as_ref(),
            self.own_confirmation_sent,
            &mut self.terminal_failure,
        )?;
        if !should_send {
            return Ok(self.snapshot());
        }
        let sas = sas.ok_or_else(|| {
            SdkError::VerificationUnsupported("SAS symbols are not ready for confirmation".into())
        })?;
        let send_result = sas.confirm().await.map_err(map_sdk_error);
        apply_confirmation_result(
            send_result,
            &mut self.own_confirmation_sent,
            &mut self.terminal_failure,
        )?;
        Ok(self.snapshot())
    }

    /// Reports mismatched SAS symbols and cancels the flow.
    pub async fn mismatch(&mut self) -> Result<VerificationSnapshot, SdkError> {
        self.refresh_sas();
        let result = if let Some(sas) = self.sas.clone() {
            sas.mismatch().await.map_err(map_sdk_error)
        } else {
            self.request.cancel().await.map_err(map_sdk_error)
        };
        if let Err(error) = result {
            self.mark_terminal_failure("SAS mismatch cancellation could not be delivered");
            return Err(error);
        }
        Ok(self.snapshot())
    }

    /// Cancels the flow (timeout, local Ctrl+C or client disconnect).
    pub async fn cancel(&mut self) -> Result<(), SdkError> {
        self.refresh_sas();
        let result = if let Some(sas) = self.sas.clone() {
            sas.cancel().await.map_err(map_sdk_error)
        } else {
            self.request.cancel().await.map_err(map_sdk_error)
        };
        if let Err(error) = result {
            self.mark_terminal_failure("SAS cancellation could not be delivered");
            return Err(error);
        }
        Ok(())
    }
}

fn requested_snapshot(flow_id: String) -> VerificationSnapshot {
    VerificationSnapshot {
        flow_id,
        phase: VerificationPhase::Requested,
        symbols: None,
        cancel_kind: None,
        reason: None,
    }
}

fn accepted_snapshot(flow_id: String) -> VerificationSnapshot {
    VerificationSnapshot {
        flow_id,
        phase: VerificationPhase::Accepted,
        symbols: None,
        cancel_kind: None,
        reason: None,
    }
}

fn done_snapshot(flow_id: String) -> VerificationSnapshot {
    VerificationSnapshot {
        flow_id,
        phase: VerificationPhase::Done,
        symbols: None,
        cancel_kind: None,
        reason: None,
    }
}

const MAX_CANCEL_REASON_CHARS: usize = 200;

fn sanitize_cancel_reason(reason: &str) -> String {
    let mut sanitized = String::new();
    let mut char_count = 0usize;
    let mut pending_space = false;
    for ch in reason.chars() {
        if ch.is_control() || ch.is_whitespace() {
            pending_space = !sanitized.is_empty();
            continue;
        }
        if pending_space {
            if char_count >= MAX_CANCEL_REASON_CHARS {
                break;
            }
            sanitized.push(' ');
            char_count += 1;
            pending_space = false;
        }
        if char_count >= MAX_CANCEL_REASON_CHARS {
            break;
        }
        sanitized.push(ch);
        char_count += 1;
    }
    sanitized
}

fn cancelled_snapshot(
    flow_id: String,
    info: &matrix_sdk::encryption::verification::CancelInfo,
) -> VerificationSnapshot {
    let cancel_kind = cancel_kind_from_code(info.cancel_code(), info.cancelled_by_us());
    VerificationSnapshot {
        flow_id,
        phase: VerificationPhase::Cancelled,
        symbols: None,
        cancel_kind: Some(cancel_kind),
        reason: Some(sanitize_cancel_reason(info.reason())),
    }
}

fn cancel_kind_from_code(code: &CancelCode, cancelled_by_us: bool) -> CancelKind {
    match code {
        CancelCode::MismatchedSas | CancelCode::KeyMismatch | CancelCode::MismatchedCommitment => {
            CancelKind::Mismatch
        }
        CancelCode::Timeout => CancelKind::Timeout,
        CancelCode::UnknownMethod => CancelKind::Unsupported,
        CancelCode::User => {
            if cancelled_by_us {
                CancelKind::User
            } else {
                CancelKind::Denied
            }
        }
        CancelCode::Accepted
        | CancelCode::UserMismatch
        | CancelCode::UnexpectedMessage
        | CancelCode::InvalidMessage
        | CancelCode::UnknownTransaction => CancelKind::Denied,
        _ => CancelKind::Other,
    }
}

fn sas_snapshot(flow_id: String, state: &SasState) -> VerificationSnapshot {
    match state {
        SasState::Created { .. } | SasState::Started { .. } | SasState::Accepted { .. } => {
            accepted_snapshot(flow_id)
        }
        SasState::KeysExchanged { emojis, decimals } => {
            let emoji_symbols = emojis
                .as_ref()
                .map(|list| {
                    list.emojis
                        .iter()
                        .map(|emoji| SasEmoji {
                            symbol: emoji.symbol.to_owned(),
                            description: emoji.description.to_owned(),
                        })
                        .collect::<Vec<_>>()
                })
                .unwrap_or_default();
            let symbols = SasSymbols {
                emojis: emoji_symbols,
                decimals: [decimals.0, decimals.1, decimals.2],
            };
            VerificationSnapshot {
                flow_id,
                phase: VerificationPhase::Prompt,
                symbols: Some(symbols),
                cancel_kind: None,
                reason: None,
            }
        }
        SasState::Confirmed => VerificationSnapshot {
            flow_id,
            phase: VerificationPhase::Confirmed,
            symbols: None,
            cancel_kind: None,
            reason: None,
        },
        SasState::Done { .. } => done_snapshot(flow_id),
        SasState::Cancelled(info) => cancelled_snapshot(flow_id, info),
    }
}

/// Refresh failure classification for the credential manager.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RefreshClass {
    Terminal(String),
    Transient(String),
}

fn classify_refresh_error(error: &matrix_sdk::RefreshTokenError) -> RefreshClass {
    use matrix_sdk::RefreshTokenError;
    use matrix_sdk::authentication::oauth::OAuthError;
    use matrix_sdk::authentication::oauth::error::{BasicErrorResponseType, RequestTokenError};
    match error {
        RefreshTokenError::RefreshTokenRequired => {
            RefreshClass::Terminal("missing refresh token".into())
        }
        RefreshTokenError::MatrixAuth(http) => {
            if http
                .as_client_api_error()
                .is_some_and(|api| matches!(api.status_code.as_u16(), 401 | 403))
            {
                RefreshClass::Terminal("matrix auth rejected".into())
            } else {
                RefreshClass::Transient("matrix auth refresh failed".into())
            }
        }
        RefreshTokenError::OAuth(oauth_error) => match &**oauth_error {
            OAuthError::NotRegistered => {
                RefreshClass::Terminal("oauth client not registered".into())
            }
            OAuthError::NotAuthenticated => {
                RefreshClass::Terminal("oauth client not authenticated".into())
            }
            OAuthError::RefreshToken(RequestTokenError::ServerResponse(response)) => {
                match response.error() {
                    BasicErrorResponseType::InvalidGrant => {
                        RefreshClass::Terminal("oauth grant revoked".into())
                    }
                    BasicErrorResponseType::InvalidClient => {
                        RefreshClass::Terminal("oauth client rejected".into())
                    }
                    BasicErrorResponseType::UnauthorizedClient => {
                        RefreshClass::Terminal("oauth client unauthorized for grant".into())
                    }
                    BasicErrorResponseType::UnsupportedGrantType => {
                        RefreshClass::Terminal("oauth grant type unsupported".into())
                    }
                    BasicErrorResponseType::InvalidScope => {
                        RefreshClass::Terminal("oauth scope rejected".into())
                    }
                    _ => RefreshClass::Transient("oauth refresh failed".into()),
                }
            }
            _ => RefreshClass::Transient("oauth refresh failed".into()),
        },
    }
}

/// Validates a freshly authenticated OAuth session and builds credentials.
/// Any error after the SDK installed the session triggers a best-effort logout
/// so a server-side session is never leaked on local validation failures.
async fn complete_oauth_login(
    client: &Client,
    expected_user: Option<&UserId>,
    expected_device: Option<&str>,
    homeserver: &str,
    state_dir: &Path,
    privacy_poisoned: &AtomicBool,
) -> Result<SdkSessionInfo, SdkError> {
    let result = async {
        ensure_store_not_poisoned(state_dir, privacy_poisoned)?;
        let meta = client.session_meta().ok_or(SdkError::NotLoggedIn)?;
        let whoami = client.whoami().await.map_err(map_http_error)?;
        let whoami_user = UserId::parse(whoami.user_id.as_str()).map_err(SdkError::Identity)?;
        let meta_user = UserId::parse(meta.user_id.as_str()).map_err(SdkError::Identity)?;
        let whoami_device = whoami.device_id.as_ref().map(|d| d.as_str());
        let meta_device = meta.device_id.as_str();
        let expected_ok = expected_user.is_none_or(|expected| *expected == whoami_user);
        if whoami_user != meta_user
            || whoami_device != Some(meta_device)
            || expected_device.is_some_and(|expected| meta_device != expected)
            || !expected_ok
            || whoami.is_guest
        {
            return Err(SdkError::AccountMismatch);
        }
        if !client.rooms().is_empty() {
            return Err(stored_room_content_failure(state_dir));
        }
        let session = client.oauth().full_session().ok_or(SdkError::NotLoggedIn)?;
        let session_user =
            UserId::parse(session.user.meta.user_id.as_str()).map_err(SdkError::Identity)?;
        if session_user != whoami_user
            || whoami_device != Some(session.user.meta.device_id.as_str())
        {
            return Err(SdkError::AccountMismatch);
        }
        let session_json =
            serde_json::to_string(&session).map_err(|_| SdkError::MalformedSession)?;
        let whoami = WhoAmI {
            user_id: whoami_user,
            device_id: whoami_device
                .map(DeviceId::parse)
                .transpose()
                .map_err(SdkError::Identity)?,
            is_guest: whoami.is_guest,
        };
        let credentials = Credentials {
            user_id: whoami.user_id.clone(),
            device_id: whoami.device_id.clone().ok_or(SdkError::AccountMismatch)?,
            homeserver: homeserver.to_owned(),
            access_token: session.user.tokens.access_token.clone(),
            refresh_token: session.user.tokens.refresh_token.clone(),
            oauth_session_json: Some(session_json),
            saved_at_ms: 0,
        };
        ensure_store_not_poisoned(state_dir, privacy_poisoned)?;
        Ok(SdkSessionInfo {
            whoami,
            credentials,
        })
    }
    .await;
    if result.is_err() {
        best_effort_logout(client).await;
    }
    result
}

fn login_installed_tokens(
    before: Option<&matrix_sdk::SessionTokens>,
    after: Option<&matrix_sdk::SessionTokens>,
) -> bool {
    after.is_some() && after != before
}

async fn best_effort_logout(client: &Client) {
    // Revoke every OAuth token the session still holds, then always attempt the
    // Matrix logout endpoint. SDK `Client::logout()` alone does not guarantee
    // refresh-token revocation or Matrix server-session deletion.
    let _ = revoke_oauth_token_direct(client).await;
    let _ = client
        .send(matrix_sdk::ruma::api::client::session::logout::v3::Request::new())
        .await;
}

async fn revoke_oauth_token_direct(client: &Client) -> bool {
    let oauth = client.oauth();
    let Some(client_id) = oauth.client_id() else {
        return false;
    };
    let Some(tokens) = client.session_tokens() else {
        return false;
    };
    let Ok(metadata) = oauth.server_metadata().await else {
        return false;
    };
    let allow_http = client.homeserver().scheme() == "http";
    let Ok(http) = reqwest::Client::builder()
        .https_only(!allow_http)
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(10))
        .build()
    else {
        return false;
    };
    let mut revoked = true;
    let mut tokens_to_revoke = vec![(tokens.access_token.as_str(), "access_token")];
    if let Some(refresh_token) = tokens.refresh_token.as_deref() {
        tokens_to_revoke.push((refresh_token, "refresh_token"));
    }
    for (token, token_type_hint) in tokens_to_revoke {
        let Ok(mut encoded) = reqwest::Url::parse("https://placeholder.invalid/") else {
            revoked = false;
            continue;
        };
        {
            let mut query = encoded.query_pairs_mut();
            query.append_pair("token", token);
            query.append_pair("token_type_hint", token_type_hint);
            query.append_pair("client_id", client_id.as_str());
        }
        let body = encoded.query().unwrap_or_default().to_owned();
        let success = matches!(
            http.post(metadata.revocation_endpoint.as_str())
                .header(reqwest::header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(body)
                .send()
                .await,
            Ok(response) if response.status().is_success()
        );
        revoked &= success;
    }
    revoked
}

/// Device-code login handle exposing only user-safe verification fields.
pub struct SdkDeviceCodeLogin {
    inner: DeviceCodeLogin,
    client: Client,
    expected_user: Option<UserId>,
    homeserver: String,
    state_dir: PathBuf,
    privacy_poisoned: Arc<AtomicBool>,
}

impl SdkDeviceCodeLogin {
    /// Verification URL to display.
    #[must_use]
    pub fn verification_uri(&self) -> String {
        self.inner.verification_uri().as_str().to_owned()
    }

    /// Optional complete verification URL.
    #[must_use]
    pub fn verification_uri_complete(&self) -> Option<String> {
        self.inner
            .verification_uri_complete()
            .map(|url| url.as_str().to_owned())
    }

    /// Human user code to display. Never the internal device code.
    #[must_use]
    pub fn user_code(&self) -> String {
        self.inner.user_code().to_owned()
    }

    /// Requested device ID for the new session.
    #[must_use]
    pub fn device_id(&self) -> String {
        self.inner.device_id().as_str().to_owned()
    }

    /// Device-code lifetime in milliseconds.
    #[must_use]
    pub fn expires_in_ms(&self) -> u64 {
        u64::try_from(self.inner.expires_in().as_millis()).unwrap_or(u64::MAX)
    }

    /// Waits for device authorization and confirms the resulting account and
    /// device through `whoami`. Every post-auth failure performs a best-effort
    /// logout so no server session is leaked.
    pub async fn finish(self) -> Result<SdkSessionInfo, SdkError> {
        ensure_store_not_poisoned(&self.state_dir, &self.privacy_poisoned)?;
        let expected_device = self.inner.device_id().as_str().to_owned();
        let tokens_before = self.client.session_tokens();
        if let Err(error) = self.inner.finish().await {
            if login_installed_tokens(
                tokens_before.as_ref(),
                self.client.session_tokens().as_ref(),
            ) {
                best_effort_logout(&self.client).await;
            }
            return Err(map_device_code_error(error));
        }
        complete_oauth_login(
            &self.client,
            self.expected_user.as_ref(),
            Some(&expected_device),
            &self.homeserver,
            &self.state_dir,
            &self.privacy_poisoned,
        )
        .await
    }
}

/// Browser PKCE login handle. The authorization URL is intended to be opened
/// in the browser and includes the OAuth `state` query parameter; Debug output
/// removes that parameter and redacts the internal CSRF state field.
pub struct SdkBrowserPkceLogin {
    client: Client,
    url: String,
    state: matrix_sdk::authentication::oauth::CsrfToken,
    expected_user: Option<UserId>,
    expected_device: Option<OwnedDeviceId>,
    homeserver: String,
    state_dir: PathBuf,
    privacy_poisoned: Arc<AtomicBool>,
}

fn redacted_authorization_url_for_debug(url: &str) -> String {
    let Ok(mut parsed) = reqwest::Url::parse(url) else {
        return "<invalid-url>".to_owned();
    };
    let retained: Vec<(String, String)> = parsed
        .query_pairs()
        .filter(|(key, _)| key != "state")
        .map(|(key, value)| (key.into_owned(), value.into_owned()))
        .collect();
    parsed.set_query(None);
    if !retained.is_empty() {
        let mut query = parsed.query_pairs_mut();
        for (key, value) in retained {
            query.append_pair(&key, &value);
        }
    }
    parsed.set_fragment(None);
    parsed.to_string()
}

impl std::fmt::Debug for SdkBrowserPkceLogin {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SdkBrowserPkceLogin")
            .field("url", &redacted_authorization_url_for_debug(&self.url))
            .field("state", &"<redacted>")
            .finish()
    }
}

impl SdkBrowserPkceLogin {
    /// Authorization URL to open in a browser.
    #[must_use]
    pub fn url(&self) -> &str {
        &self.url
    }

    /// Aborts the pending browser login.
    pub async fn abort(self) {
        self.client.oauth().abort_login(&self.state).await;
    }

    /// Completes browser login from the redirected URL/query and confirms the
    /// account/device through `whoami`. Every post-auth failure performs a
    /// best-effort logout so no server session is leaked.
    pub async fn finish(self, redirected: &str) -> Result<SdkSessionInfo, SdkError> {
        ensure_store_not_poisoned(&self.state_dir, &self.privacy_poisoned)?;
        let url = reqwest::Url::parse(redirected).map_err(|_| SdkError::Encoding)?;
        let tokens_before = self.client.session_tokens();
        if self
            .client
            .oauth()
            .finish_login(UrlOrQuery::from(url))
            .await
            .is_err()
        {
            if login_installed_tokens(
                tokens_before.as_ref(),
                self.client.session_tokens().as_ref(),
            ) {
                best_effort_logout(&self.client).await;
            }
            return Err(SdkError::LoginFailed);
        }
        let expected_device = self.expected_device.as_ref().map(|device| device.as_str());
        complete_oauth_login(
            &self.client,
            self.expected_user.as_ref(),
            expected_device,
            &self.homeserver,
            &self.state_dir,
            &self.privacy_poisoned,
        )
        .await
    }
}

/// Maps an SDK custom to-device message to the transport-neutral incoming
/// event, extracting cryptographically attested encryption metadata. Cleartext
/// or missing metadata is preserved as `None` so the signaling layer rejects
/// it.
pub fn map_to_device_message(
    message: ToDeviceMessage,
    own_device: &DeviceId,
) -> Result<IncomingTransportEvent, RejectReason> {
    mxcat_protocol::reject_duplicate_json_keys(message.raw.json().get().as_bytes())
        .map_err(|_| RejectReason::MalformedPayload)?;
    let value: Value = message
        .raw
        .deserialize_as_unchecked::<Value>()
        .map_err(|_| RejectReason::MalformedPayload)?;
    let event_type = value
        .get("type")
        .and_then(Value::as_str)
        .ok_or(RejectReason::MalformedPayload)?
        .to_owned();
    let raw_sender_claimed = value
        .get("sender")
        .and_then(Value::as_str)
        .map(ToOwned::to_owned);
    let content = value.get("content").ok_or(RejectReason::MalformedPayload)?;
    let payload = serde_json::to_vec(content).map_err(|_| RejectReason::MalformedPayload)?;
    if payload.len() > crate::signaling::MAX_CONTROL_PAYLOAD {
        return Err(RejectReason::PayloadTooLarge);
    }
    let encryption = match message.encryption_info {
        None => None,
        Some(info) => Some(map_encryption_info(&info)?),
    };
    Ok(IncomingTransportEvent {
        event_type,
        recipient_device_id: own_device.clone(),
        payload,
        encryption,
        raw_sender_claimed,
    })
}

fn map_encryption_info(info: &EncryptionInfo) -> Result<EncryptionMetadata, RejectReason> {
    let sender_user_id =
        UserId::parse(info.sender.as_str()).map_err(|_| RejectReason::UnknownSenderAccount)?;
    let sender_device_id = info
        .sender_device
        .as_ref()
        .ok_or(RejectReason::MissingEncryption)
        .and_then(|device| {
            DeviceId::parse(device.as_str()).map_err(|_| RejectReason::MissingEncryption)
        })?;
    let (algorithm, sender_key) = match &info.algorithm_info {
        AlgorithmInfo::OlmV1Curve25519AesSha2 {
            curve25519_public_key_base64,
        } => (
            EncryptionAlgorithm::OlmV1Curve25519AesSha2,
            DeviceKey::parse(curve25519_public_key_base64)
                .map_err(|_| RejectReason::MissingEncryption)?,
        ),
        _ => (
            EncryptionAlgorithm::Other("unsupported".into()),
            DeviceKey::parse("unsupported").map_err(|_| RejectReason::MissingEncryption)?,
        ),
    };
    Ok(EncryptionMetadata {
        algorithm,
        sender_user_id,
        sender_device_id,
        sender_key,
        verified: info.verification_state == VerificationState::Verified,
        forwarded: info.forwarder.is_some(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::event_namespace::EVENT_TYPE_SIGNAL;
    use matrix_sdk::authentication::matrix::MatrixSession;
    use matrix_sdk::event_handler::EventHandlerHandle;
    use matrix_sdk::ruma::OwnedUserId;
    use matrix_sdk::ruma::api::client::filter::FilterDefinition;
    use matrix_sdk::ruma::events::AnyToDeviceEvent;
    use matrix_sdk::store::{StateStoreDataKey, StateStoreDataValue};
    use matrix_sdk::stream::StreamExt;
    use matrix_sdk::{SessionMeta, SessionTokens};
    use std::io::Write;

    #[test]
    fn encrypted_custom_recipients_reject_wildcards_and_use_device_id() {
        let user = UserId::parse("@alice:example.org").unwrap();
        for wildcard in ["*", "AllDevices", "allDevices", "ALLDEVICES"] {
            let device = DeviceId::parse(wildcard).unwrap();
            let error = single_device_recipients(&user, &device)
                .expect_err("wildcard recipient must be rejected");
            assert!(
                matches!(
                    error,
                    SdkError::Signaling(SignalingError::WildcardRecipient)
                ),
                "unexpected error for {wildcard:?}: {error:?}"
            );
        }
        let device = DeviceId::parse("PEERDEV").unwrap();
        let recipients = single_device_recipients(&user, &device).unwrap();
        assert_eq!(
            recipients,
            BTreeMap::from([(
                RumaUserId::parse("@alice:example.org").unwrap().to_owned(),
                vec![DeviceIdOrAllDevices::DeviceId(OwnedDeviceId::from(
                    "PEERDEV"
                ))],
            )])
        );
    }

    #[test]
    fn device_trust_ignores_local_self_trust_and_requires_cross_signing() {
        // matrix-sdk marks the account's own device LocalTrust::Verified before
        // cross-signing, so Device::is_verified() is true for the own device
        // while both cross-signing flags are false. It must stay unverified.
        assert_eq!(device_trust(false, false), (false, false));
        // Owner-cross-signed device before our own identity trusts the owner:
        // remains unverified for access, but stays eligible as a SAS target.
        assert_eq!(device_trust(false, true), (false, true));
        // After the owner cross-signed the device and our own identity is
        // verified, the device becomes verified.
        assert_eq!(device_trust(true, true), (true, true));
        // Never report verified without the owner signature.
        assert_eq!(device_trust(true, false), (false, false));
    }

    #[test]
    fn refresh_error_classification_uses_typed_invalid_grant_only() {
        use matrix_sdk::RefreshTokenError;
        use matrix_sdk::authentication::oauth::OAuthError;
        use matrix_sdk::authentication::oauth::error::{
            BasicErrorResponseType, RequestTokenError, StandardErrorResponse,
        };

        let marker = "transient upstream text mentioning invalid_grant and cancelled";
        let transient_response = RefreshTokenError::OAuth(Arc::new(OAuthError::RefreshToken(
            RequestTokenError::ServerResponse(StandardErrorResponse::new(
                BasicErrorResponseType::InvalidRequest,
                Some(marker.to_owned()),
                None,
            )),
        )));
        assert!(
            matches!(
                classify_refresh_error(&transient_response),
                RefreshClass::Transient(_)
            ),
            "free-text markers in a transient server description must not be terminal"
        );

        let other = RefreshTokenError::OAuth(Arc::new(OAuthError::RefreshToken(
            RequestTokenError::Other(marker.to_owned()),
        )));
        assert!(matches!(
            classify_refresh_error(&other),
            RefreshClass::Transient(_)
        ));

        let terminal = RefreshTokenError::OAuth(Arc::new(OAuthError::RefreshToken(
            RequestTokenError::ServerResponse(StandardErrorResponse::new(
                BasicErrorResponseType::InvalidGrant,
                Some("temporary-looking description".to_owned()),
                None,
            )),
        )));
        assert!(matches!(
            classify_refresh_error(&terminal),
            RefreshClass::Terminal(_)
        ));

        for error_type in [
            BasicErrorResponseType::InvalidClient,
            BasicErrorResponseType::UnauthorizedClient,
            BasicErrorResponseType::UnsupportedGrantType,
            BasicErrorResponseType::InvalidScope,
        ] {
            let nonretryable = RefreshTokenError::OAuth(Arc::new(OAuthError::RefreshToken(
                RequestTokenError::ServerResponse(StandardErrorResponse::new(
                    error_type.clone(),
                    Some("permanent OAuth failure".to_owned()),
                    None,
                )),
            )));
            assert!(
                matches!(
                    classify_refresh_error(&nonretryable),
                    RefreshClass::Terminal(_)
                ),
                "{error_type:?} must be terminal"
            );
        }
        for oauth_error in [OAuthError::NotAuthenticated, OAuthError::NotRegistered] {
            let nonretryable = RefreshTokenError::OAuth(Arc::new(oauth_error));
            assert!(
                matches!(
                    classify_refresh_error(&nonretryable),
                    RefreshClass::Terminal(_)
                ),
                "non-authenticated/not-registered OAuth error must be terminal"
            );
        }
    }

    #[test]
    fn verification_cancel_codes_map_to_bounded_categories() {
        assert_eq!(
            cancel_kind_from_code(&CancelCode::Timeout, false),
            CancelKind::Timeout
        );
        assert_eq!(
            cancel_kind_from_code(&CancelCode::MismatchedSas, false),
            CancelKind::Mismatch
        );
        assert_eq!(
            cancel_kind_from_code(&CancelCode::KeyMismatch, false),
            CancelKind::Mismatch
        );
        assert_eq!(
            cancel_kind_from_code(&CancelCode::User, false),
            CancelKind::Denied
        );
        assert_eq!(
            cancel_kind_from_code(&CancelCode::User, true),
            CancelKind::User
        );
        assert_eq!(
            cancel_kind_from_code(&CancelCode::UnknownMethod, false),
            CancelKind::Unsupported
        );
        let symbols = SasSymbols {
            emojis: (0..7)
                .map(|_| SasEmoji {
                    symbol: "x".into(),
                    description: "x".into(),
                })
                .collect(),
            decimals: [1, 2, 3],
        };
        assert!(symbols.is_valid());
        let invalid = SasSymbols {
            emojis: vec![SasEmoji {
                symbol: "x".into(),
                description: "x".into(),
            }],
            decimals: [1, 2, 3],
        };
        assert!(!invalid.is_valid());
    }

    #[test]
    fn cancel_reason_sanitizes_control_and_ansi_characters() {
        let raw = "\x1b[31mred\x1b[0m\r\nsecond\0line\u{7f}tail";
        let sanitized = sanitize_cancel_reason(raw);
        assert!(
            !sanitized.chars().any(char::is_control),
            "sanitized reason still contains control characters: {sanitized:?}"
        );
        assert!(!sanitized.contains('\u{1b}'));
        assert!(!sanitized.contains('\0'));
        assert!(!sanitized.contains('\r'));
        assert!(!sanitized.contains('\n'));
        assert_eq!(sanitized, "[31mred [0m second line tail");
    }

    #[test]
    fn cancel_reason_truncates_to_bounded_length() {
        let raw = format!("prefix\n{}", "A".repeat(20_000));
        let sanitized = sanitize_cancel_reason(&raw);
        assert_eq!(sanitized.chars().count(), MAX_CANCEL_REASON_CHARS);
        assert!(sanitized.starts_with("prefix A"));
        assert!(!sanitized.chars().any(char::is_control));
        assert!(sanitized.len() <= MAX_CANCEL_REASON_CHARS * 4);
    }

    #[test]
    fn sdk_privacy_filter_excludes_rooms_presence_and_account_data() {
        let filter = ruma_privacy_filter();
        let serialized = serde_json::to_string(&filter).unwrap();
        let inner: String = serde_json::from_str(&serialized).unwrap();
        assert_eq!(
            inner,
            crate::privacy::PRIVACY_FILTER_JSON,
            "canonical plan JSON must exactly equal the serialized SDK wire filter"
        );
        let value: Value = serde_json::from_str(&inner).unwrap();
        assert_eq!(
            value,
            serde_json::json!({
                "room": {"rooms": []},
                "presence": {"types": []},
                "account_data": {"types": []}
            })
        );
        match filter {
            sync_events::v3::Filter::FilterDefinition(definition) => {
                assert_eq!(definition.room.rooms, Some(Vec::new()));
                assert!(!definition.room.include_leave);
                assert_eq!(definition.presence.types, Some(Vec::new()));
                assert_eq!(definition.account_data.types, Some(Vec::new()));
            }
            _ => panic!("expected filter definition"),
        }
        let plan = SyncSettingsPlan::filtered();
        validate_sync_plan_for_request(&plan).unwrap();
        let plan_filter = privacy_filter_for_plan(&plan).unwrap();
        let plan_wire: String =
            serde_json::from_str(&serde_json::to_string(&plan_filter).unwrap()).unwrap();
        assert_eq!(plan_wire, crate::privacy::PRIVACY_FILTER_JSON);
        let settings = filtered_sync_settings(&plan).unwrap();
        let debug = format!("{settings:?}");
        assert!(debug.contains("filter"));
        let mut bad = SyncSettingsPlan::filtered();
        bad.full_state = true;
        assert!(filtered_sync_settings(&bad).is_err());

        let mut altered = SyncSettingsPlan::filtered();
        altered.filter_json =
            r#"{"room":{"rooms":["!room:example.org"],"include_leave":false},"presence":{"types":[]},"account_data":{"types":[]}}"#
                .to_owned();
        assert!(matches!(
            validate_sync_plan_for_request(&altered),
            Err(SdkError::Privacy(PrivacyViolation::RoomContent))
        ));
        assert!(filtered_sync_settings(&altered).is_err());

        let mut reserialized = SyncSettingsPlan::filtered();
        reserialized.filter_json =
            r#"{"presence":{"types":[]},"room":{"rooms":[],"include_leave":false},"account_data":{"types":[]}}"#.to_owned();
        assert!(matches!(
            validate_sync_plan_for_request(&reserialized),
            Err(SdkError::Privacy(PrivacyViolation::RoomContent))
        ));
        let _: FilterDefinition = FilterDefinition::default();
    }

    fn sdk_message(encrypted: bool) -> ToDeviceMessage {
        let event = serde_json::json!({
            "type": EVENT_TYPE_SIGNAL,
            "sender": "@forged:example.org",
            "content": {"v": 1, "kind": "discover", "id": "0123456789abcdef0123456789abcdef", "to": "LOCAL", "sent_ms": 1000, "ttl_ms": 30000}
        });
        let raw: Raw<AnyToDeviceEvent> =
            Raw::from_json(serde_json::value::to_raw_value(&event).unwrap());
        let sender: OwnedUserId = "@alice:example.org".parse().unwrap();
        let encryption_info = encrypted.then(|| EncryptionInfo {
            sender: sender.clone(),
            sender_device: Some(OwnedDeviceId::from("PEER")),
            forwarder: None,
            algorithm_info: AlgorithmInfo::OlmV1Curve25519AesSha2 {
                curve25519_public_key_base64: "peer-curve-key".into(),
            },
            verification_state: VerificationState::Verified,
        });
        ToDeviceMessage {
            raw,
            encryption_info,
        }
    }

    #[test]
    fn sdk_to_device_mapping_keeps_attested_metadata_and_rejects_cleartext_downstream() {
        let own = DeviceId::parse("LOCAL").unwrap();
        let mapped = map_to_device_message(sdk_message(true), &own).unwrap();
        assert_eq!(mapped.event_type, EVENT_TYPE_SIGNAL);
        assert_eq!(mapped.recipient_device_id, own);
        assert_eq!(
            mapped.raw_sender_claimed.as_deref(),
            Some("@forged:example.org")
        );
        let metadata = mapped.encryption.as_ref().unwrap();
        assert_eq!(metadata.sender_user_id.as_str(), "@alice:example.org");
        assert_eq!(metadata.sender_device_id.as_str(), "PEER");
        assert_eq!(metadata.sender_key.as_str(), "peer-curve-key");
        assert!(metadata.verified);
        assert!(!metadata.forwarded);
        assert_eq!(
            metadata.algorithm,
            EncryptionAlgorithm::OlmV1Curve25519AesSha2
        );
        let decoded: Value = serde_json::from_slice(&mapped.payload).unwrap();
        assert_eq!(decoded["kind"], "discover");

        let cleartext = map_to_device_message(sdk_message(false), &own).unwrap();
        assert!(cleartext.encryption.is_none());
        let mut service = crate::signaling::SignalingService::new(
            UserId::parse("@alice:example.org").unwrap(),
            own.clone(),
        );
        let directory = DeviceDirectory::new();
        assert_eq!(
            service.receive_protocol(&directory, cleartext, 1_000),
            Err(RejectReason::Cleartext)
        );
    }

    #[test]
    fn sdk_to_device_mapping_rejects_duplicate_json_keys_in_content() {
        let raw_json = format!(
            r#"{{"type":"{EVENT_TYPE_SIGNAL}","sender":"@alice:example.org","content":{{"v":1,"v":2,"kind":"discover"}}}}"#
        );
        let raw: Raw<AnyToDeviceEvent> = Raw::from_json_string(raw_json).expect("raw event json");
        let message = ToDeviceMessage {
            raw,
            encryption_info: None,
        };
        let own = DeviceId::parse("LOCAL").unwrap();
        assert!(matches!(
            map_to_device_message(message, &own),
            Err(RejectReason::MalformedPayload)
        ));
    }

    #[tokio::test]
    async fn sdk_config_explicit_homeserver_override_validates_and_skips_well_known() {
        let server = ServerName::parse("example.org").unwrap();
        let dir = std::env::temp_dir().join(format!(
            "mxcat-sdk-config-test-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let config = SdkConfig::new(server.clone(), &dir, "integration-passphrase").unwrap();
        assert!(config.homeserver_override().is_none());
        let config = config
            .with_homeserver_override("https://matrix.example.org:8448/base/")
            .unwrap();
        assert_eq!(
            config.homeserver_override().unwrap().base_url(),
            "https://matrix.example.org:8448/base"
        );
        assert_eq!(
            config.homeserver_override().unwrap().authority(),
            "matrix.example.org:8448"
        );
        let debug = format!("{config:?}");
        assert!(!debug.contains("integration-passphrase"));
        assert!(debug.contains("https://matrix.example.org:8448/base"));
        // No well-known or network request is performed for an explicit override.
        let resolved = resolve_config_homeserver(&config).await.unwrap();
        assert_eq!(resolved.base_url(), "https://matrix.example.org:8448/base");
        assert_eq!(resolved.authority(), "matrix.example.org:8448");

        // Cleartext, malformed and wrong-host overrides are rejected.
        let base = SdkConfig::new(server.clone(), &dir, "integration-passphrase").unwrap();
        for bad in [
            "http://matrix.example.org",
            "https://user:pass@matrix.example.org",
            "https://matrix.example.org/?x=1",
            "https://matrix.example.org/#frag",
            "https://evil.example.com",
            "https://notexample.org",
            "https://example.org.evil.com",
        ] {
            assert!(
                base.clone().with_homeserver_override(bad).is_err(),
                "{bad} must be rejected"
            );
        }

        // Explicit default HTTPS port is normalized away and matches the SDK
        // client URL, which drops `:443`.
        let default_port_config = SdkConfig::new(
            server.clone(),
            dir.join("explicit-default-port"),
            "integration-passphrase",
        )
        .unwrap()
        .with_homeserver_override("https://matrix.example.org:443/")
        .unwrap();
        assert_eq!(
            default_port_config
                .homeserver_override()
                .unwrap()
                .base_url(),
            "https://matrix.example.org"
        );
        assert_eq!(
            default_port_config
                .homeserver_override()
                .unwrap()
                .authority(),
            "matrix.example.org"
        );
        let sdk = SdkMatrix::connect(&default_port_config)
            .await
            .expect("explicit :443 override must match the SDK-normalized homeserver");
        assert_eq!(sdk.homeserver().base_url(), "https://matrix.example.org");
        drop(sdk);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn sdk_secure_store_creates_encrypted_random_key_and_redacts_config() {
        let dir = std::env::temp_dir().join(format!(
            "mxcat-sdk-store-test-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let server = ServerName::parse("example.org").unwrap();
        let config = SdkConfig::new(server, &dir, "integration-passphrase").unwrap();
        assert!(!format!("{config:?}").contains("integration-passphrase"));
        let store = open_secure_store(&config).unwrap();
        store.save("sdk-store-key", &[7u8; 32]).unwrap();
        let on_disk = std::fs::read(dir.join("secure/sdk-store-key.enc")).unwrap();
        assert!(!on_disk.windows(32).any(|window| window == [7u8; 32]));
        let wrong = SdkConfig::new(
            ServerName::parse("example.org").unwrap(),
            &dir,
            "wrong-passphrase",
        )
        .unwrap();
        let wrong_store = open_secure_store(&wrong).unwrap();
        assert!(matches!(
            wrong_store.load("sdk-store-key"),
            Err(StoreError::Corrupt)
        ));
        harden_private_tree(&dir).unwrap();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn production_summary_uses_device_update_counts() {
        let mut tally = DeviceUpdateTally::default();
        tally.record_changed_users(2);
        tally.record_changed_users(1);
        let changed = tally.take_changed_users();
        assert_eq!(changed, 3);
        assert_eq!(tally.take_changed_users(), 0);
        let summary = allowed_sync_summary_from_counts(true, 4, changed, 0);
        assert!(summary.next_batch_present);
        assert_eq!(summary.to_device_event_count, 4);
        assert_eq!(summary.device_list_changed_count, 3);
        assert_eq!(summary.device_list_left_count, 0);
        assert!(
            summary.trust_revalidation_required,
            "production sync summary must request fail-closed device revalidation"
        );
        // The tally is bounded so a stuck stream cannot grow memory without limit.
        let mut bounded = DeviceUpdateTally::default();
        for _ in 0..(MAX_PENDING_DEVICE_UPDATES + 10) {
            bounded.record_changed_users(1);
        }
        assert_eq!(bounded.take_changed_users(), MAX_PENDING_DEVICE_UPDATES);
    }

    async fn connect_offline(state_dir: &Path) -> Result<SdkMatrix, SdkError> {
        let server = ServerName::parse("example.org").unwrap();
        let config = SdkConfig::new(server, state_dir, "integration-passphrase")
            .unwrap()
            .with_homeserver_override("https://matrix.example.org")
            .unwrap();
        SdkMatrix::connect(&config).await
    }

    #[tokio::test]
    async fn poisoned_store_persists_and_blocks_reconnect_and_restore_until_fresh_store() {
        let base = std::env::temp_dir().join(format!(
            "mxcat-sdk-poison-test-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        ensure_private_directory(&base).unwrap();
        let poisoned_dir = base.join("poisoned");
        let sdk = connect_offline(&poisoned_dir).await.expect("connect clean");
        assert!(!sdk.is_store_poisoned());
        sdk.mark_store_poisoned().expect("persist poison marker");
        assert!(sdk.is_store_poisoned());
        assert!(store_is_poisoned(&poisoned_dir));
        // The marker is a private regular file in the state directory.
        let marker = poisoned_dir.join(PRIVACY_POISON_MARKER);
        let meta = std::fs::symlink_metadata(&marker).unwrap();
        assert!(meta.is_file());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(meta.permissions().mode() & 0o777, 0o600);
        }

        let credentials = Credentials {
            user_id: UserId::parse("@alice:example.org").unwrap(),
            device_id: DeviceId::parse("DEV").unwrap(),
            homeserver: "https://matrix.example.org".to_owned(),
            access_token: "token".to_owned(),
            refresh_token: None,
            oauth_session_json: Some("{}".to_owned()),
            saved_at_ms: 1,
        };
        // A live client can be poisoned after connect; restore must still refuse.
        let live_sdk = connect_offline(&base.join("live"))
            .await
            .expect("live clean");
        mark_store_poisoned(&base.join("live")).expect("poison live marker");
        let error = live_sdk
            .restore_oauth_session(&credentials, 1)
            .await
            .expect_err("poisoned live store must refuse restore");
        assert!(matches!(error, SdkError::PrivacyPoisonedStore));

        // Reconnect (a daemon restart or login) refuses the same poisoned store.
        let error = connect_offline(&poisoned_dir)
            .await
            .err()
            .expect("poisoned store reconnect must fail");
        assert!(matches!(error, SdkError::PrivacyPoisonedStore));

        // Explicit fresh store path: a new state directory has no marker and connects.
        let fresh_dir = base.join("fresh");
        assert!(!store_is_poisoned(&fresh_dir));
        let fresh = connect_offline(&fresh_dir)
            .await
            .expect("fresh store connects");
        assert!(!fresh.is_store_poisoned());
        assert!(fresh.restore_oauth_session(&credentials, 1).await.is_err());
        drop(fresh);
        drop(sdk);
        drop(live_sdk);
        let _ = std::fs::remove_dir_all(&base);
    }

    #[tokio::test]
    async fn poison_marker_write_failure_fails_closed_and_blocks_reopen() {
        let base = std::env::temp_dir().join(format!(
            "mxcat-sdk-poison-failure-test-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        ensure_private_directory(&base).unwrap();

        // Path collision: the marker path is a directory, so persistence fails.
        let collision = base.join("collision");
        let sdk = connect_offline(&collision).await.expect("clean connect");
        fs::create_dir(privacy_poison_marker_path(&collision)).unwrap();
        assert!(sdk.mark_store_poisoned().is_err());
        let error = sdk.fail_privacy(PrivacyViolation::RoomContent);
        assert!(matches!(
            error,
            SdkError::PrivacyPersistence {
                violation: PrivacyViolation::RoomContent,
                ..
            }
        ));
        assert!(sdk.is_store_poisoned(), "in-memory poison must persist");
        assert!(store_is_poisoned(&collision));
        drop(sdk);
        let error = connect_offline(&collision)
            .await
            .err()
            .expect("collided marker path must block reopen");
        assert!(matches!(error, SdkError::PrivacyPoisonedStore));

        // Read-only state directory: a fresh state that cannot persist a poison
        // marker must not silently reopen after a violation.
        let readonly = base.join("readonly");
        let sdk = connect_offline(&readonly).await.expect("clean connect");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&readonly, fs::Permissions::from_mode(0o500)).unwrap();
        }
        let error = sdk.fail_privacy(PrivacyViolation::PresenceContent);
        if !privacy_poison_marker_path(&readonly).exists() {
            assert!(matches!(
                error,
                SdkError::PrivacyPersistence {
                    violation: PrivacyViolation::PresenceContent,
                    ..
                }
            ));
        }
        assert!(sdk.is_store_poisoned());
        drop(sdk);
        let reopen = connect_offline(&readonly).await;
        assert!(
            reopen.is_err(),
            "a state that failed to persist poison must fail closed on restart"
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(&readonly, fs::Permissions::from_mode(0o700));
        }
        let _ = fs::remove_dir_all(&base);
    }

    #[tokio::test]
    async fn connect_rejects_loose_store_root_symlinks_and_planted_entries() {
        let base = std::env::temp_dir().join(format!(
            "mxcat-sdk-store-safety-test-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        ensure_private_directory(&base).unwrap();

        // Existing loose state directory is refused, not repaired.
        let loose_state = base.join("loose-state");
        fs::create_dir(&loose_state).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&loose_state, fs::Permissions::from_mode(0o755)).unwrap();
        }
        let error = connect_offline(&loose_state)
            .await
            .err()
            .expect("loose state root must fail");
        assert!(matches!(
            error,
            SdkError::Store(StoreError::UnsafePermissions)
        ));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                fs::symlink_metadata(&loose_state)
                    .unwrap()
                    .permissions()
                    .mode()
                    & 0o777,
                0o755
            );
        }

        // Existing loose SQLite store directory is refused, not repaired.
        let loose_store_state = base.join("loose-store-state");
        ensure_private_directory(&loose_store_state).unwrap();
        let loose_store = loose_store_state.join("matrix-sdk-store");
        fs::create_dir(&loose_store).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&loose_store, fs::Permissions::from_mode(0o755)).unwrap();
        }
        let error = connect_offline(&loose_store_state)
            .await
            .err()
            .expect("loose SDK store root must fail");
        assert!(matches!(
            error,
            SdkError::Store(StoreError::UnsafePermissions)
        ));

        // Planted symlink inside the SDK store is refused before SDK build.
        let planted_state = base.join("planted-state");
        ensure_private_directory(&planted_state).unwrap();
        let store_path = planted_state.join("matrix-sdk-store");
        ensure_private_directory(&store_path).unwrap();
        let outside = base.join("outside-target");
        fs::write(&outside, b"outside-data").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&outside, fs::Permissions::from_mode(0o600)).unwrap();
            std::os::unix::fs::symlink(&outside, store_path.join("planted-link")).unwrap();
        }
        let error = connect_offline(&planted_state)
            .await
            .err()
            .expect("planted symlink must fail");
        assert!(matches!(error, SdkError::Store(StoreError::Symlink)));
        assert_eq!(fs::read(&outside).unwrap(), b"outside-data");
        fs::remove_file(store_path.join("planted-link")).unwrap();

        // Planted loose regular file is also refused before SDK build.
        let planted_file = store_path.join("planted.db");
        fs::write(&planted_file, b"planted").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&planted_file, fs::Permissions::from_mode(0o644)).unwrap();
        }
        let error = connect_offline(&planted_state)
            .await
            .err()
            .expect("planted loose file must fail");
        assert!(matches!(
            error,
            SdkError::Store(StoreError::UnsafePermissions)
        ));
        let _ = fs::remove_dir_all(&base);
    }

    #[tokio::test]
    async fn poison_marker_fsyncs_parent_and_keeps_marker_on_sync_failure() {
        let base = std::env::temp_dir().join(format!(
            "mxcat-sdk-marker-durability-test-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        ensure_private_directory(&base).unwrap();

        // Persistent post-rename directory fsync failure returns fail-closed
        // error while leaving the marker visible for reopen checks.
        let failed = base.join("failed-sync");
        ensure_private_directory(&failed).unwrap();
        crate::secure_store::test_hooks::fail_next_dir_syncs(1_000);
        let error = mark_store_poisoned(&failed).expect_err("directory fsync failure must fail");
        crate::secure_store::test_hooks::fail_next_dir_syncs(0);
        assert!(matches!(
            error,
            SdkError::Store(StoreError::CommittedAfterSyncFailure(_))
        ));
        assert!(store_is_poisoned(&failed));
        let marker = failed.join(PRIVACY_POISON_MARKER);
        let meta = fs::symlink_metadata(&marker).unwrap();
        assert!(meta.is_file());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(meta.permissions().mode() & 0o777, 0o600);
        }
        assert!(matches!(
            connect_offline(&failed).await,
            Err(SdkError::PrivacyPoisonedStore)
        ));

        // One-shot failure is retried; the parent directory was synced after
        // rename and reopen refuses the poisoned store.
        let synced = base.join("synced");
        ensure_private_directory(&synced).unwrap();
        crate::secure_store::test_hooks::fail_next_dir_syncs(1);
        mark_store_poisoned(&synced).expect("retry makes marker durable");
        assert!(crate::secure_store::test_hooks::dir_sync_calls() >= 2);
        crate::secure_store::test_hooks::fail_next_dir_syncs(0);
        assert!(store_is_poisoned(&synced));
        assert!(matches!(
            connect_offline(&synced).await,
            Err(SdkError::PrivacyPoisonedStore)
        ));
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn stored_room_content_failure_helper_persists_marker_for_login_paths() {
        let base = std::env::temp_dir().join(format!(
            "mxcat-sdk-login-room-helper-test-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        ensure_private_directory(&base).unwrap();

        let ok_dir = base.join("ok");
        ensure_private_directory(&ok_dir).unwrap();
        let error = stored_room_content_failure(&ok_dir);
        assert!(matches!(error, SdkError::PrivacyRoomContentInStore));
        assert!(store_is_poisoned(&ok_dir));
        assert!(ok_dir.join(PRIVACY_POISON_MARKER).is_file());

        // Marker write failure fails closed with PrivacyPersistence instead of
        // returning the plain room-content error.
        let blocked = base.join("blocked");
        ensure_private_directory(&blocked).unwrap();
        fs::create_dir(privacy_poison_marker_path(&blocked)).unwrap();
        let error = stored_room_content_failure(&blocked);
        assert!(matches!(
            error,
            SdkError::PrivacyPersistence {
                violation: PrivacyViolation::RoomContent,
                ..
            }
        ));
        assert!(store_is_poisoned(&blocked));
        let _ = fs::remove_dir_all(&base);
    }

    #[tokio::test]
    async fn stored_room_state_without_marker_poisons_on_restore() {
        let LocalSdkHarness { sdk, server, temp } =
            local_sdk_harness(sync_response_with_event("batch-hostile", true)).await;
        let sync_error = sdk
            .sync_once_with_plan(&SyncSettingsPlan::filtered())
            .await
            .expect_err("hostile room must poison during sync");
        assert!(matches!(
            sync_error,
            SdkError::Privacy(PrivacyViolation::RoomContent)
        ));
        let state_dir = temp.0.clone();
        // Simulate a crash before fail_privacy wrote the marker: room state
        // persists in SQLite but no poison marker exists.
        fs::remove_file(privacy_poison_marker_path(&state_dir)).unwrap();
        assert!(!store_is_poisoned(&state_dir));
        drop(sdk);

        // Reopen the same SQLite store with a fresh client and restore OAuth.
        let store_path = state_dir.join("matrix-sdk-store");
        let client = Client::builder()
            .homeserver_url(format!("http://{}", server.addr))
            .request_config(matrix_sdk::config::RequestConfig::new().disable_retry())
            .sqlite_store(&store_path, Some("test-fixture-store-key"))
            .with_encryption_settings(EncryptionSettings {
                auto_enable_cross_signing: false,
                backup_download_strategy: BackupDownloadStrategy::Manual,
                auto_enable_backups: false,
            })
            .with_enable_share_history_on_invite(false)
            .with_event_cache(false)
            .with_enable_automatic_back_pagination(false)
            .disable_well_known_lookup(true)
            .build()
            .await
            .expect("reopen seeded SQLite store");
        let homeserver = identity::resolve_explicit_homeserver(
            &ServerName::parse("example.org").unwrap(),
            "https://matrix.example.org",
        )
        .unwrap();
        let reopened = SdkMatrix {
            client,
            homeserver,
            state_dir: state_dir.clone(),
            device_update_tally: Arc::new(Mutex::new(DeviceUpdateTally::default())),
            privacy_poisoned: Arc::new(AtomicBool::new(false)),
            oauth_restore_attempted: AtomicBool::new(false),
            refresh_lock: Arc::new(AsyncMutex::new(())),
            sync_lock: Arc::new(AsyncMutex::new(())),
            refresh_generation: Arc::new(AtomicU64::new(0)),
            refresh_outcome: Arc::new(Mutex::new(None)),
        };
        let credentials = oauth_credentials("test-fixture-access-token", None);
        let error = reopened
            .restore_oauth_session(&credentials, 1)
            .await
            .expect_err("stored room content must fail restore");
        assert!(matches!(error, SdkError::PrivacyRoomContentInStore));
        assert!(store_is_poisoned(&state_dir));
        assert!(reopened.is_store_poisoned());
        drop(reopened);
        drop(server);
        let error = connect_offline(&state_dir)
            .await
            .err()
            .expect("poisoned store must reject reconnect");
        assert!(matches!(error, SdkError::PrivacyPoisonedStore));
        drop(temp);
    }

    #[tokio::test]
    async fn sdk_restore_accepts_oauth_session_with_mixed_case_server_name() {
        let server = ScriptedMockServer::start(vec![(
            200,
            r#"{"user_id":"@alice:Example.ORG","device_id":"LOCAL","is_guest":false}"#.to_owned(),
        )]);
        let (sdk, _temp) = fresh_local_sdk(server.addr).await;
        let mut credentials = oauth_credentials("test-fixture-access-token", None);
        credentials.oauth_session_json = Some(oauth_session_json_with_identity(
            "@alice:Example.ORG",
            "LOCAL",
            "test-fixture-access-token",
            None,
        ));
        sdk.restore_oauth_session(&credentials, 1)
            .await
            .expect("canonical identities with mixed-case server names must restore");
        assert!(sdk.client.session_meta().is_some());
        assert!(sdk.client.session_tokens().is_some());
    }

    fn oauth_session_json(access_token: &str, refresh_token: Option<&str>) -> String {
        oauth_session_json_with_identity("@alice:example.org", "LOCAL", access_token, refresh_token)
    }

    fn oauth_session_json_with_identity(
        user_id: &str,
        device_id: &str,
        access_token: &str,
        refresh_token: Option<&str>,
    ) -> String {
        use matrix_sdk::authentication::oauth::{ClientId, UserSession};
        let session = OAuthSession {
            client_id: ClientId::new("test-fixture-client".to_owned()),
            user: UserSession {
                meta: SessionMeta {
                    user_id: user_id.parse().expect("test user id"),
                    device_id: OwnedDeviceId::from(device_id),
                },
                tokens: SessionTokens {
                    access_token: access_token.to_owned(),
                    refresh_token: refresh_token.map(str::to_owned),
                },
            },
        };
        serde_json::to_string(&session).expect("serialize test OAuth session")
    }

    fn oauth_credentials(access_token: &str, refresh_token: Option<&str>) -> Credentials {
        Credentials {
            user_id: UserId::parse("@alice:example.org").unwrap(),
            device_id: DeviceId::parse("LOCAL").unwrap(),
            homeserver: "https://matrix.example.org".to_owned(),
            access_token: access_token.to_owned(),
            refresh_token: refresh_token.map(str::to_owned),
            oauth_session_json: Some(oauth_session_json(access_token, refresh_token)),
            saved_at_ms: 1,
        }
    }

    async fn fresh_local_sdk(server_addr: std::net::SocketAddr) -> (SdkMatrix, SdkTestDir) {
        let state_dir = std::env::temp_dir().join(format!(
            "mxcat-sdk-restore-test-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        ensure_private_directory(&state_dir).expect("create test state dir");
        let store_path = state_dir.join("matrix-sdk-store");
        ensure_private_directory(&store_path).expect("create test sqlite store dir");
        let client = Client::builder()
            .homeserver_url(format!("http://{server_addr}"))
            .request_config(matrix_sdk::config::RequestConfig::new().disable_retry())
            .sqlite_store(&store_path, Some("test-fixture-store-key"))
            .with_encryption_settings(EncryptionSettings {
                auto_enable_cross_signing: false,
                backup_download_strategy: BackupDownloadStrategy::Manual,
                auto_enable_backups: false,
            })
            .with_enable_share_history_on_invite(false)
            .with_event_cache(false)
            .with_enable_automatic_back_pagination(false)
            .disable_well_known_lookup(true)
            .build()
            .await
            .expect("build fresh local test client");
        let homeserver = identity::resolve_explicit_homeserver(
            &ServerName::parse("example.org").expect("test server name"),
            "https://matrix.example.org",
        )
        .expect("resolve test homeserver");
        let sdk = SdkMatrix {
            client,
            homeserver,
            state_dir: state_dir.clone(),
            device_update_tally: Arc::new(Mutex::new(DeviceUpdateTally::default())),
            privacy_poisoned: Arc::new(AtomicBool::new(false)),
            oauth_restore_attempted: AtomicBool::new(false),
            refresh_lock: Arc::new(AsyncMutex::new(())),
            sync_lock: Arc::new(AsyncMutex::new(())),
            refresh_generation: Arc::new(AtomicU64::new(0)),
            refresh_outcome: Arc::new(Mutex::new(None)),
        };
        (sdk, SdkTestDir(state_dir))
    }

    #[derive(Clone, Debug)]
    struct ObservedSdkState {
        persisted_sync_token: Option<String>,
        stored_room_ids: Vec<String>,
        stored_room_name_json: Option<String>,
    }

    #[derive(Clone, Debug)]
    struct MockRequest {
        method: String,
        path: String,
        headers: String,
        body: String,
    }

    struct MockHomeserver {
        addr: std::net::SocketAddr,
        stop: Arc<AtomicBool>,
        handle: Option<std::thread::JoinHandle<()>>,
        requests: Arc<Mutex<Vec<MockRequest>>>,
    }

    impl MockHomeserver {
        fn start_with_ignored_device_name_update(sync_body: Value, ignore_update: bool) -> Self {
            let listener =
                std::net::TcpListener::bind("127.0.0.1:0").expect("bind local mock homeserver");
            listener
                .set_nonblocking(true)
                .expect("make mock listener nonblocking");
            let addr = listener.local_addr().expect("local mock address");
            let body = sync_body.to_string();
            let stop = Arc::new(AtomicBool::new(false));
            let thread_stop = Arc::clone(&stop);
            let requests = Arc::new(Mutex::new(Vec::new()));
            let thread_requests = Arc::clone(&requests);
            let display_name = Arc::new(Mutex::new(None::<String>));
            let thread_display_name = Arc::clone(&display_name);
            let handle = std::thread::spawn(move || {
                while !thread_stop.load(Ordering::SeqCst) {
                    match listener.accept() {
                        Ok((stream, _)) => serve_mock_request(
                            stream,
                            &body,
                            &thread_requests,
                            &thread_display_name,
                            ignore_update,
                        ),
                        Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                            std::thread::sleep(Duration::from_millis(2));
                        }
                        Err(_) => break,
                    }
                }
            });
            Self {
                addr,
                stop,
                handle: Some(handle),
                requests,
            }
        }

        fn requests(&self) -> Vec<MockRequest> {
            self.requests.lock().unwrap().clone()
        }
    }

    impl Drop for MockHomeserver {
        fn drop(&mut self) {
            self.stop.store(true, Ordering::SeqCst);
            if let Some(handle) = self.handle.take() {
                let _ = handle.join();
            }
        }
    }

    fn serve_mock_request(
        mut stream: std::net::TcpStream,
        sync_body: &str,
        requests: &Mutex<Vec<MockRequest>>,
        display_name: &Mutex<Option<String>>,
        ignore_display_name_update: bool,
    ) {
        use std::io::Read;

        let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
        let mut request = Vec::new();
        let mut buffer = [0u8; 4096];
        let header_end = loop {
            match stream.read(&mut buffer) {
                Ok(0) => return,
                Ok(read) => {
                    request.extend_from_slice(&buffer[..read]);
                    if let Some(position) =
                        request.windows(4).position(|window| window == b"\r\n\r\n")
                    {
                        break position + 4;
                    }
                    if request.len() > 64 * 1024 {
                        return;
                    }
                }
                Err(_) => return,
            }
        };
        let headers = String::from_utf8_lossy(&request[..header_end]).into_owned();
        let first_line = headers.lines().next().unwrap_or("");
        let method = first_line.split_whitespace().next().unwrap_or("");
        let path = first_line.split_whitespace().nth(1).unwrap_or("/");
        let path = path.split('?').next().unwrap_or("/");
        let content_length = headers
            .lines()
            .find_map(|line| {
                let (name, value) = line.split_once(':')?;
                name.eq_ignore_ascii_case("content-length")
                    .then(|| value.trim().parse::<usize>().ok())
                    .flatten()
            })
            .unwrap_or(0);
        while request.len() < header_end + content_length {
            match stream.read(&mut buffer) {
                Ok(0) | Err(_) => break,
                Ok(read) => request.extend_from_slice(&buffer[..read]),
            }
        }
        let request_body = String::from_utf8_lossy(
            &request[header_end..request.len().min(header_end + content_length)],
        )
        .into_owned();
        requests.lock().unwrap().push(MockRequest {
            method: method.to_owned(),
            path: path.to_owned(),
            headers: headers.clone(),
            body: request_body.clone(),
        });
        let body = if path.ends_with("/sync") {
            sync_body.to_owned()
        } else if path.ends_with("/versions") {
            r#"{"versions":["v1.11"],"unstable_features":{}}"#.to_owned()
        } else if path.ends_with("/keys/upload") {
            r#"{"one_time_key_counts":{}}"#.to_owned()
        } else if path.ends_with("/keys/query") {
            r#"{"device_keys":{},"failures":{}}"#.to_owned()
        } else if path.ends_with("/keys/claim") {
            r#"{"one_time_keys":{},"failures":{}}"#.to_owned()
        } else if path.ends_with("/whoami") {
            r#"{"user_id":"@alice:example.org","device_id":"LOCAL","is_guest":false}"#.to_owned()
        } else if method == "PUT" && path.contains("/devices/") {
            if !ignore_display_name_update
                && let Ok(value) = serde_json::from_str::<Value>(&request_body)
                && let Some(name) = value.get("display_name").and_then(Value::as_str)
            {
                *display_name.lock().unwrap() = Some(name.to_owned());
            }
            "{}".to_owned()
        } else if method == "GET" && path.contains("/devices/") {
            let device_id = path.rsplit('/').next().unwrap_or("LOCAL");
            let name = display_name.lock().unwrap().clone();
            serde_json::json!({
                "device_id": device_id,
                "display_name": name,
                "last_seen_ip": null,
                "last_seen_ts": null
            })
            .to_string()
        } else {
            "{}".to_owned()
        };
        let response = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            body.len(),
            body
        );
        let _ = stream.write_all(response.as_bytes());
        let _ = stream.flush();
    }

    struct SdkTestDir(PathBuf);

    impl Drop for SdkTestDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    struct ConcurrentPoisonSyncServer {
        addr: std::net::SocketAddr,
        stop: Arc<AtomicBool>,
        handle: Option<std::thread::JoinHandle<()>>,
        sync_requests: Arc<std::sync::atomic::AtomicUsize>,
    }

    impl ConcurrentPoisonSyncServer {
        fn start() -> Self {
            let listener = std::net::TcpListener::bind("127.0.0.1:0")
                .expect("bind concurrent poison sync mock");
            listener
                .set_nonblocking(true)
                .expect("make concurrent poison sync listener nonblocking");
            let addr = listener
                .local_addr()
                .expect("concurrent poison sync address");
            let stop = Arc::new(AtomicBool::new(false));
            let thread_stop = Arc::clone(&stop);
            let sync_requests = Arc::new(std::sync::atomic::AtomicUsize::new(0));
            let thread_sync_requests = Arc::clone(&sync_requests);
            let sync_arrived = Arc::new((Mutex::new(()), std::sync::Condvar::new()));
            let handle = std::thread::spawn(move || {
                while !thread_stop.load(Ordering::SeqCst) {
                    match listener.accept() {
                        Ok((stream, _)) => {
                            let sync_requests = Arc::clone(&thread_sync_requests);
                            let sync_arrived = Arc::clone(&sync_arrived);
                            std::thread::spawn(move || {
                                serve_concurrent_poison_sync_request(
                                    stream,
                                    &sync_requests,
                                    &sync_arrived,
                                );
                            });
                        }
                        Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                            std::thread::sleep(Duration::from_millis(2));
                        }
                        Err(_) => break,
                    }
                }
            });
            Self {
                addr,
                stop,
                handle: Some(handle),
                sync_requests,
            }
        }

        fn sync_requests(&self) -> usize {
            self.sync_requests.load(Ordering::SeqCst)
        }
    }

    impl Drop for ConcurrentPoisonSyncServer {
        fn drop(&mut self) {
            self.stop.store(true, Ordering::SeqCst);
            if let Some(handle) = self.handle.take() {
                let _ = handle.join();
            }
        }
    }

    fn serve_concurrent_poison_sync_request(
        mut stream: std::net::TcpStream,
        sync_requests: &std::sync::atomic::AtomicUsize,
        sync_arrived: &(Mutex<()>, std::sync::Condvar),
    ) {
        use std::io::Read;
        let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
        let mut request = Vec::new();
        let mut buffer = [0u8; 4096];
        let header_end = loop {
            match stream.read(&mut buffer) {
                Ok(0) => return,
                Ok(read) => {
                    request.extend_from_slice(&buffer[..read]);
                    if let Some(position) =
                        request.windows(4).position(|window| window == b"\r\n\r\n")
                    {
                        break position + 4;
                    }
                    if request.len() > 64 * 1024 {
                        return;
                    }
                }
                Err(_) => return,
            }
        };
        let headers = String::from_utf8_lossy(&request[..header_end]).into_owned();
        let first_line = headers.lines().next().unwrap_or("");
        let path = first_line.split_whitespace().nth(1).unwrap_or("/");
        let path = path.split('?').next().unwrap_or("/");
        let content_length = headers
            .lines()
            .find_map(|line| {
                let (name, value) = line.split_once(':')?;
                name.eq_ignore_ascii_case("content-length")
                    .then(|| value.trim().parse::<usize>().ok())
                    .flatten()
            })
            .unwrap_or(0);
        while request.len() < header_end + content_length {
            match stream.read(&mut buffer) {
                Ok(0) | Err(_) => break,
                Ok(read) => request.extend_from_slice(&buffer[..read]),
            }
        }
        let body = if path.ends_with("/sync") {
            let sequence = sync_requests.fetch_add(1, Ordering::SeqCst) + 1;
            if sequence == 1 {
                let (lock, condvar) = sync_arrived;
                let mut guard = lock.lock().unwrap();
                let deadline = std::time::Instant::now() + Duration::from_millis(200);
                while sync_requests.load(Ordering::SeqCst) < 2 {
                    let now = std::time::Instant::now();
                    if now >= deadline {
                        break;
                    }
                    let (next, timeout) = condvar.wait_timeout(guard, deadline - now).unwrap();
                    guard = next;
                    if timeout.timed_out() {
                        break;
                    }
                }
                drop(guard);
                r#"{"next_batch":"batch-poison","rooms":{"join":{},"invite":{},"leave":{},"knock":{}},"presence":{"events":[{"type":"m.presence","sender":"@alice:example.org","content":{"presence":"online"}}]},"account_data":{"events":[]},"to_device":{"events":[]},"device_lists":{"changed":[],"left":[]},"device_one_time_keys_count":{},"device_unused_fallback_key_types":[]}"#
            } else {
                let (lock, condvar) = sync_arrived;
                {
                    let _guard = lock.lock().unwrap();
                    condvar.notify_all();
                }
                std::thread::sleep(Duration::from_millis(75));
                r#"{"next_batch":"batch-clean","rooms":{"join":{},"invite":{},"leave":{},"knock":{}},"presence":{"events":[]},"account_data":{"events":[]},"to_device":{"events":[]},"device_lists":{"changed":[],"left":[]},"device_one_time_keys_count":{},"device_unused_fallback_key_types":[]}"#
            }
        } else if path.ends_with("/versions") {
            r#"{"versions":["v1.11"],"unstable_features":{}}"#
        } else if path.ends_with("/whoami") {
            r#"{"user_id":"@alice:example.org","device_id":"LOCAL","is_guest":false}"#
        } else if path.ends_with("/keys/upload") {
            r#"{"one_time_key_counts":{}}"#
        } else if path.ends_with("/keys/query") {
            r#"{"device_keys":{},"failures":{}}"#
        } else if path.ends_with("/keys/claim") {
            r#"{"one_time_keys":{},"failures":{}}"#
        } else {
            "{}"
        };
        let response = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            body.len(),
            body
        );
        let _ = stream.write_all(response.as_bytes());
        let _ = stream.flush();
    }

    struct LocalSdkHarness {
        sdk: SdkMatrix,
        server: MockHomeserver,
        temp: SdkTestDir,
    }

    fn sync_response_with_event(next_batch: &str, hostile_room: bool) -> Value {
        let rooms = if hostile_room {
            serde_json::json!({
                "join": {
                    "!room:example.org": {
                        "summary": {},
                        "state": {
                            "events": [{
                                "type": "m.room.name",
                                "state_key": "",
                                "sender": "@alice:example.org",
                                "event_id": "$name:example.org",
                                "origin_server_ts": 1,
                                "content": {"name": "LEAK"}
                            }]
                        },
                        "timeline": {"events": [], "limited": false, "prev_batch": "prev"},
                        "ephemeral": {"events": []},
                        "account_data": {"events": []},
                        "unread_notifications": {"highlight_count": 0, "notification_count": 0}
                    }
                },
                "invite": {},
                "leave": {},
                "knock": {}
            })
        } else {
            serde_json::json!({"join": {}, "invite": {}, "leave": {}, "knock": {}})
        };
        serde_json::json!({
            "next_batch": next_batch,
            "rooms": rooms,
            "presence": {"events": []},
            "account_data": {"events": []},
            "to_device": {
                "events": [{
                    "type": EVENT_TYPE_SIGNAL,
                    "sender": "@alice:example.org",
                    "content": {"v": 1, "kind": "discover"}
                }]
            },
            "device_lists": {"changed": [], "left": []},
            "device_one_time_keys_count": {},
            "device_unused_fallback_key_types": []
        })
    }

    async fn local_sdk_harness(sync_response: Value) -> LocalSdkHarness {
        local_sdk_harness_with_options(sync_response, false).await
    }

    async fn local_sdk_harness_with_options(
        sync_response: Value,
        ignore_device_name_update: bool,
    ) -> LocalSdkHarness {
        let server = MockHomeserver::start_with_ignored_device_name_update(
            sync_response,
            ignore_device_name_update,
        );
        let state_dir = std::env::temp_dir().join(format!(
            "mxcat-sdk-order-test-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        ensure_private_directory(&state_dir).expect("create test state dir");
        let store_path = state_dir.join("matrix-sdk-store");
        ensure_private_directory(&store_path).expect("create test sqlite store dir");
        let client = Client::builder()
            .homeserver_url(format!("http://{}", server.addr))
            .sqlite_store(&store_path, Some("test-fixture-store-key"))
            .with_encryption_settings(EncryptionSettings {
                auto_enable_cross_signing: false,
                backup_download_strategy: BackupDownloadStrategy::Manual,
                auto_enable_backups: false,
            })
            .with_enable_share_history_on_invite(false)
            .with_event_cache(false)
            .with_enable_automatic_back_pagination(false)
            .disable_well_known_lookup(true)
            .build()
            .await
            .expect("build local test client");
        let session = MatrixSession {
            meta: SessionMeta {
                user_id: "@alice:example.org".parse().expect("test user id"),
                device_id: OwnedDeviceId::from("LOCAL"),
            },
            tokens: SessionTokens {
                access_token: "test-fixture-token".to_owned(),
                refresh_token: None,
            },
        };
        client
            .restore_session(session)
            .await
            .expect("restore local test session");
        let homeserver = identity::resolve_explicit_homeserver(
            &ServerName::parse("example.org").expect("test server name"),
            "https://matrix.example.org",
        )
        .expect("resolve test homeserver");
        let sdk = SdkMatrix {
            client,
            homeserver,
            state_dir: state_dir.clone(),
            device_update_tally: Arc::new(Mutex::new(DeviceUpdateTally::default())),
            privacy_poisoned: Arc::new(AtomicBool::new(false)),
            oauth_restore_attempted: AtomicBool::new(false),
            refresh_lock: Arc::new(AsyncMutex::new(())),
            sync_lock: Arc::new(AsyncMutex::new(())),
            refresh_generation: Arc::new(AtomicU64::new(0)),
            refresh_outcome: Arc::new(Mutex::new(None)),
        };
        LocalSdkHarness {
            sdk,
            server,
            temp: SdkTestDir(state_dir),
        }
    }

    fn observe_to_device_callbacks(
        client: &Client,
    ) -> (Arc<Mutex<Option<ObservedSdkState>>>, EventHandlerHandle) {
        let observed = Arc::new(Mutex::new(None));
        let callback_client = client.clone();
        let callback_observed = Arc::clone(&observed);
        let handle = client.add_event_handler(move |raw: Raw<AnyToDeviceEvent>| {
            let client = callback_client.clone();
            let observed = Arc::clone(&callback_observed);
            async move {
                let Ok(Some(event_type)) = raw.get_field::<ToDeviceEventType>("type") else {
                    return;
                };
                if event_type != ToDeviceEventType::from(EVENT_TYPE_SIGNAL) {
                    return;
                }
                let persisted_sync_token = client
                    .state_store()
                    .get_kv_data(StateStoreDataKey::SyncToken)
                    .await
                    .ok()
                    .flatten()
                    .and_then(StateStoreDataValue::into_sync_token);
                let stored_room_ids = client
                    .state_store()
                    .get_room_infos(&RoomLoadSettings::All)
                    .await
                    .map(|infos| {
                        infos
                            .iter()
                            .map(|info| info.room_id().to_string())
                            .collect::<Vec<_>>()
                    })
                    .unwrap_or_default();
                let stored_room_name_json = client
                    .state_store()
                    .get_state_event(
                        matrix_sdk::ruma::room_id!("!room:example.org"),
                        matrix_sdk::ruma::events::StateEventType::RoomName,
                        "",
                    )
                    .await
                    .ok()
                    .flatten()
                    .map(|raw| serde_json::to_string(&raw).unwrap_or_default());
                *observed
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(ObservedSdkState {
                    persisted_sync_token,
                    stored_room_ids,
                    stored_room_name_json,
                });
            }
        });
        (observed, handle)
    }

    #[tokio::test]
    async fn sdk_store_persistence_completes_before_callbacks() {
        let harness = local_sdk_harness(sync_response_with_event("batch-clean", false)).await;
        let (observed, _observer) = observe_to_device_callbacks(&harness.sdk.client);
        let mut events = harness.sdk.subscribe_signaling();
        let summary = harness
            .sdk
            .sync_once_with_plan(&SyncSettingsPlan::filtered())
            .await
            .expect("clean filtered sync succeeds");
        assert!(summary.next_batch_present);
        assert_eq!(summary.to_device_event_count, 1);
        let observed = observed
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .as_ref()
            .cloned()
            .expect("to-device callback ran");
        assert_eq!(
            observed.persisted_sync_token.as_deref(),
            Some("batch-clean"),
            "the state store must persist the sync token before callbacks"
        );
        assert!(observed.stored_room_ids.is_empty());
        assert!(observed.stored_room_name_json.is_none());
        let message = events.next().await.expect("subscribed signal delivered");
        let mapped =
            map_to_device_message(message, &DeviceId::parse("LOCAL").expect("test device id"))
                .expect("mapped signal message");
        assert_eq!(mapped.event_type, EVENT_TYPE_SIGNAL);
        assert!(!harness.sdk.is_store_poisoned());
    }

    #[tokio::test]
    async fn sdk_sync_once_filtered_rejects_poisoned_guard_before_http() {
        let harness =
            local_sdk_harness(sync_response_with_event("batch-poisoned-guard", false)).await;
        let mut guard = PrivacyGuard::new();
        let violation = guard.record_violation(PrivacyViolation::RoomContent);
        assert_eq!(violation, PrivacyViolation::RoomContent);
        let error = harness
            .sdk
            .sync_once_filtered(&mut guard)
            .await
            .expect_err("poisoned privacy guard must reject sync");
        assert!(matches!(
            error,
            SdkError::Privacy(PrivacyViolation::Poisoned)
        ));
        let sync_count = harness
            .server
            .requests()
            .iter()
            .filter(|request| request.path.ends_with("/sync"))
            .count();
        assert_eq!(
            sync_count, 0,
            "poisoned guard must fail before any HTTP sync request"
        );
    }

    #[tokio::test]
    async fn sdk_persists_hostile_room_before_callbacks_and_guard_poisons_after() {
        let harness = local_sdk_harness(sync_response_with_event("batch-hostile", true)).await;
        let (observed, _observer) = observe_to_device_callbacks(&harness.sdk.client);
        let mut events = harness.sdk.subscribe_signaling();
        let error = harness
            .sdk
            .sync_once_with_plan(&SyncSettingsPlan::filtered())
            .await
            .expect_err("room content must be rejected");
        assert!(matches!(
            error,
            SdkError::Privacy(PrivacyViolation::RoomContent)
        ));
        let observed = observed
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .as_ref()
            .cloned()
            .expect("to-device callback ran before the post-sync guard");
        assert_eq!(
            observed.persisted_sync_token.as_deref(),
            Some("batch-hostile"),
            "the state store must persist the sync token before callbacks"
        );
        assert!(
            observed
                .stored_room_ids
                .iter()
                .any(|id| id == "!room:example.org"),
            "SDK state storage persisted room metadata before the callback"
        );
        let room_name = observed
            .stored_room_name_json
            .expect("SDK state storage persisted the room name state event");
        assert!(
            room_name.contains("LEAK"),
            "expected persisted room state event to contain the room name: {room_name}"
        );
        assert!(harness.sdk.is_store_poisoned());
        assert!(store_is_poisoned(&harness.temp.0));
        let message = events
            .next()
            .await
            .expect("to-device event was delivered before the post-sync guard");
        let mapped =
            map_to_device_message(message, &DeviceId::parse("LOCAL").expect("test device id"))
                .expect("mapped signal message");
        assert_eq!(mapped.event_type, EVENT_TYPE_SIGNAL);
    }

    #[tokio::test]
    async fn sdk_rejects_invite_leave_knock_and_notification_sync_shapes() {
        let cases = [
            (
                "invite",
                serde_json::json!({
                    "join": {},
                    "invite": {"!invite:example.org": {"invite_state": {"events": []}}},
                    "leave": {},
                    "knock": {}
                }),
            ),
            (
                "leave",
                serde_json::json!({
                    "join": {},
                    "invite": {},
                    "leave": {"!leave:example.org": {}},
                    "knock": {}
                }),
            ),
            (
                "knock",
                serde_json::json!({
                    "join": {},
                    "invite": {},
                    "leave": {},
                    "knock": {"!knock:example.org": {"knock_state": {"events": []}}}
                }),
            ),
            (
                "notifications",
                serde_json::json!({
                    "join": {
                        "!room:example.org": {
                            "unread_notifications": {
                                "notification_count": 1,
                                "highlight_count": 1
                            },
                            "unread_thread_notifications": {
                                "$thread:example.org": {"notification_count": 1}
                            }
                        }
                    },
                    "invite": {},
                    "leave": {},
                    "knock": {}
                }),
            ),
        ];
        for (name, rooms) in cases {
            let mut body = sync_response_with_event(&format!("batch-{name}"), false);
            body["rooms"] = rooms;
            let harness = local_sdk_harness(body).await;
            let error = harness
                .sdk
                .sync_once_with_plan(&SyncSettingsPlan::filtered())
                .await
                .expect_err("room response shape must be rejected");
            assert!(
                matches!(error, SdkError::Privacy(PrivacyViolation::RoomContent)),
                "{name}: unexpected error {error:?}"
            );
            assert!(
                harness.sdk.is_store_poisoned(),
                "{name}: store must be poisoned"
            );
            assert!(
                store_is_poisoned(&harness.temp.0),
                "{name}: marker must persist"
            );
        }
    }

    #[tokio::test]
    async fn sdk_concurrent_sync_never_returns_ok_after_privacy_poison() {
        let server = ConcurrentPoisonSyncServer::start();
        let (sdk, _temp) = fresh_local_sdk(server.addr).await;
        let session = MatrixSession {
            meta: SessionMeta {
                user_id: "@alice:example.org".parse().expect("test user id"),
                device_id: OwnedDeviceId::from("LOCAL"),
            },
            tokens: SessionTokens {
                access_token: "test-fixture-token".to_owned(),
                refresh_token: None,
            },
        };
        sdk.client
            .restore_session(session)
            .await
            .expect("restore local test session");
        let plan = SyncSettingsPlan::filtered();
        let (first, second) = tokio::join!(
            sdk.sync_once_with_plan(&plan),
            sdk.sync_once_with_plan(&plan),
        );
        let mut saw_poisoned = false;
        for (name, result) in [("first", first), ("second", second)] {
            match result {
                Err(SdkError::PrivacyPoisonedStore) => saw_poisoned = true,
                Err(SdkError::Privacy(PrivacyViolation::PresenceContent))
                | Err(SdkError::Privacy(PrivacyViolation::AccountDataContent))
                | Err(SdkError::Privacy(PrivacyViolation::RoomContent)) => {}
                Err(other) => panic!("{name}: unexpected sync error {other:?}"),
                Ok(_) => panic!("{name}: clean concurrent sync must not return Ok after poison"),
            }
        }
        assert!(
            saw_poisoned,
            "one concurrent sync must observe PrivacyPoisonedStore"
        );
        assert!(sdk.is_store_poisoned());
        assert!(server.sync_requests() >= 1);
    }

    #[tokio::test]
    async fn sdk_sets_and_verifies_own_device_display_name_through_authenticated_api() {
        let harness = local_sdk_harness(sync_response_with_event("batch-rename", false)).await;
        let own = DeviceId::parse("LOCAL").unwrap();
        let other = DeviceId::parse("OTHER").unwrap();
        let name = DeviceDisplayName::parse("mxcat@laptop").unwrap();

        // Only the confirmed own device may be renamed; wrong device sends no request.
        assert!(matches!(
            harness.sdk.set_own_device_display_name(&other, &name).await,
            Err(SdkError::AccountMismatch)
        ));
        assert!(
            harness
                .server
                .requests()
                .into_iter()
                .all(|request| !request.path.contains("/devices/"))
        );

        harness
            .sdk
            .set_own_device_display_name(&own, &name)
            .await
            .expect("rename own device");
        let requests: Vec<_> = harness
            .server
            .requests()
            .into_iter()
            .filter(|request| request.path.contains("/devices/"))
            .collect();
        assert_eq!(requests.len(), 2, "requests: {requests:?}");
        assert_eq!(requests[0].method, "PUT");
        assert_eq!(requests[0].path, "/_matrix/client/v3/devices/LOCAL");
        assert!(
            requests[0]
                .headers
                .to_ascii_lowercase()
                .contains("authorization: bearer test-fixture-token")
        );
        let body: Value = serde_json::from_str(&requests[0].body).unwrap();
        assert_eq!(body, serde_json::json!({"display_name": "mxcat@laptop"}));
        assert_eq!(requests[1].method, "GET");
        assert_eq!(requests[1].path, "/_matrix/client/v3/devices/LOCAL");
    }

    #[tokio::test]
    async fn sdk_rejects_device_display_name_when_readback_does_not_match() {
        let harness =
            local_sdk_harness_with_options(sync_response_with_event("batch-stale", false), true)
                .await;
        let own = DeviceId::parse("LOCAL").unwrap();
        let name = DeviceDisplayName::parse("mxcat@laptop").unwrap();
        let error = harness
            .sdk
            .set_own_device_display_name(&own, &name)
            .await
            .expect_err("stale server display name must fail verification");
        assert!(matches!(error, SdkError::DeviceDisplayNameUnverified));
        let requests: Vec<_> = harness
            .server
            .requests()
            .into_iter()
            .filter(|request| request.path.contains("/devices/"))
            .collect();
        assert_eq!(requests.len(), 2, "requests: {requests:?}");
        assert_eq!(requests[0].method, "PUT");
        assert_eq!(requests[1].method, "GET");
    }

    #[tokio::test]
    async fn poisoned_marked_store_blocks_live_operations_without_http() {
        let harness = local_sdk_harness(sync_response_with_event("batch-poison-live", false)).await;
        harness
            .sdk
            .mark_store_poisoned()
            .expect("mark store poisoned");
        let before = harness.server.requests().len();
        let own = DeviceId::parse("LOCAL").unwrap();
        let other = DeviceId::parse("OTHER").unwrap();
        let user = UserId::parse("@alice:example.org").unwrap();
        let name = DeviceDisplayName::parse("mxcat@laptop").unwrap();
        let plan = SyncSettingsPlan::filtered();

        assert!(matches!(
            harness.sdk.whoami().await,
            Err(SdkError::PrivacyPoisonedStore)
        ));
        assert!(matches!(
            harness.sdk.auth_metadata().await,
            Err(SdkError::PrivacyPoisonedStore)
        ));
        assert!(matches!(
            harness.sdk.confirm_identity(Some(&user), Some(&own)).await,
            Err(SdkError::PrivacyPoisonedStore)
        ));
        assert!(matches!(
            harness.sdk.session_credentials(1),
            Err(SdkError::PrivacyPoisonedStore)
        ));
        assert!(matches!(
            harness.sdk.set_own_device_display_name(&own, &name).await,
            Err(SdkError::PrivacyPoisonedStore)
        ));
        assert!(matches!(
            harness
                .sdk
                .send_encrypted_custom(EVENT_TYPE_SIGNAL, &user, &other, b"{}")
                .await,
            Err(SdkError::PrivacyPoisonedStore)
        ));
        assert!(matches!(
            harness.sdk.fetch_device_directory(&user).await,
            Err(SdkError::PrivacyPoisonedStore)
        ));
        assert!(matches!(
            harness
                .sdk
                .request_device_sas_verification(&user, &other)
                .await,
            Err(SdkError::PrivacyPoisonedStore)
        ));
        assert!(matches!(
            harness.sdk.request_user_sas_verification(&user).await,
            Err(SdkError::PrivacyPoisonedStore)
        ));
        assert!(matches!(
            harness.sdk.refresh_oauth_session_async(2).await,
            Err(SdkError::PrivacyPoisonedStore)
        ));
        assert!(matches!(
            harness.sdk.sync_once_with_plan(&plan).await,
            Err(SdkError::PrivacyPoisonedStore)
        ));
        assert!(matches!(
            harness.sdk.fetch_turn_server().await,
            Err(TurnError::Fetch(_))
        ));
        assert!(matches!(
            harness.sdk.logout().await,
            Err(SdkError::PrivacyPoisonedStore)
        ));
        assert!(matches!(
            harness.sdk.subscribe_device_updates().await,
            Err(SdkError::PrivacyPoisonedStore)
        ));
        assert!(matches!(
            harness.sdk.start_device_code_login(None).await,
            Err(SdkError::PrivacyPoisonedStore)
        ));
        assert!(matches!(
            harness
                .sdk
                .start_browser_pkce_login("https://app.example.org/callback", None, None)
                .await,
            Err(SdkError::PrivacyPoisonedStore)
        ));
        assert_eq!(
            harness.server.requests().len(),
            before,
            "poisoned live methods must issue no HTTP requests"
        );
    }

    #[tokio::test]
    async fn poisoned_login_handles_refuse_finish_without_http() {
        let server = ScriptedMockServer::start(Vec::new());
        let (device_sdk, _device_temp) = fresh_local_sdk(server.addr).await;
        let device_login = device_sdk
            .start_device_code_login(None)
            .await
            .expect("device-code login starts");
        device_sdk
            .mark_store_poisoned()
            .expect("persist poison marker");
        let before = server.requests().len();
        let error = match device_login.finish().await {
            Err(error) => error,
            Ok(_) => panic!("poisoned device-code login finish must fail"),
        };
        assert!(matches!(error, SdkError::PrivacyPoisonedStore));
        assert_eq!(
            server.requests().len(),
            before,
            "poisoned device-code login finish must issue no HTTP requests"
        );

        let (browser_sdk, _browser_temp) = fresh_local_sdk(server.addr).await;
        let browser_login = browser_sdk
            .start_browser_pkce_login("https://app.example.org/callback", None, None)
            .await
            .expect("browser PKCE login starts");
        let auth_url = reqwest::Url::parse(browser_login.url()).expect("authorization URL");
        let state = auth_url
            .query_pairs()
            .find_map(|(key, value)| (key == "state").then(|| value.into_owned()))
            .expect("state query parameter");
        browser_sdk
            .mark_store_poisoned()
            .expect("persist poison marker");
        let before = server.requests().len();
        let redirect =
            format!("https://app.example.org/callback?code=test-fixture-auth-code&state={state}");
        let error = match browser_login.finish(&redirect).await {
            Err(error) => error,
            Ok(_) => panic!("poisoned browser login finish must fail"),
        };
        assert!(matches!(error, SdkError::PrivacyPoisonedStore));
        assert_eq!(
            server.requests().len(),
            before,
            "poisoned browser login finish must issue no HTTP requests"
        );
    }

    #[tokio::test]
    async fn sync_privacy_violation_poisons_live_operations() {
        let harness = local_sdk_harness(sync_response_with_event("batch-poison-sync", true)).await;
        let error = harness
            .sdk
            .sync_once_with_plan(&SyncSettingsPlan::filtered())
            .await
            .expect_err("hostile room must poison during sync");
        assert!(matches!(
            error,
            SdkError::Privacy(PrivacyViolation::RoomContent)
        ));
        let before = harness.server.requests().len();
        let user = UserId::parse("@alice:example.org").unwrap();
        let other = DeviceId::parse("OTHER").unwrap();
        let own = DeviceId::parse("LOCAL").unwrap();
        let name = DeviceDisplayName::parse("mxcat@laptop").unwrap();

        assert!(matches!(
            harness
                .sdk
                .send_encrypted_custom(EVENT_TYPE_SIGNAL, &user, &other, b"{}")
                .await,
            Err(SdkError::PrivacyPoisonedStore)
        ));
        assert!(matches!(
            harness.sdk.fetch_device_directory(&user).await,
            Err(SdkError::PrivacyPoisonedStore)
        ));
        assert!(matches!(
            harness.sdk.fetch_turn_server().await,
            Err(TurnError::Fetch(_))
        ));
        assert!(matches!(
            harness.sdk.set_own_device_display_name(&own, &name).await,
            Err(SdkError::PrivacyPoisonedStore)
        ));
        assert_eq!(
            harness.server.requests().len(),
            before,
            "sync-poisoned live methods must issue no HTTP requests"
        );
    }

    #[tokio::test]
    async fn sdk_device_display_name_requires_a_logged_in_session() {
        let base = std::env::temp_dir().join(format!(
            "mxcat-sdk-rename-login-test-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        ensure_private_directory(&base).unwrap();
        let sdk = connect_offline(&base).await.expect("offline connect");
        let own = DeviceId::parse("LOCAL").unwrap();
        let name = DeviceDisplayName::parse("mxcat@laptop").unwrap();
        let error = sdk
            .set_own_device_display_name(&own, &name)
            .await
            .expect_err("unauthenticated client must not rename");
        assert!(matches!(error, SdkError::NotLoggedIn));
        drop(sdk);
        let _ = fs::remove_dir_all(&base);
    }

    #[tokio::test]
    async fn sdk_browser_prompt_debug_redacts_state() {
        let base = std::env::temp_dir().join(format!(
            "mxcat-sdk-pkce-debug-test-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        ensure_private_directory(&base).unwrap();
        let sdk = connect_offline(&base).await.expect("offline connect");
        let secret_state = "test-fixture-pkce-csrf-state-secret";
        let login = SdkBrowserPkceLogin {
            client: sdk.client.clone(),
            url: format!(
                "https://matrix.example.org/oauth/authorize?response_type=code\
                 &client_id=mxcat&redirect_uri=https%3A%2F%2Fapp.example.org%2Fcallback\
                 &state={secret_state}&code_challenge=test-fixture-challenge\
                 &code_challenge_method=S256"
            ),
            state: matrix_sdk::authentication::oauth::CsrfToken::new(secret_state.to_owned()),
            expected_user: None,
            expected_device: None,
            homeserver: sdk.homeserver.base_url().to_owned(),
            state_dir: base.clone(),
            privacy_poisoned: Arc::clone(&sdk.privacy_poisoned),
        };
        let debug = format!("{login:?}");
        assert!(debug.contains("SdkBrowserPkceLogin"));
        assert!(debug.contains("https://matrix.example.org/oauth/authorize?"));
        assert!(debug.contains("client_id=mxcat"));
        assert!(debug.contains("code_challenge_method=S256"));
        assert!(debug.contains("<redacted>"));
        assert!(!debug.contains("state="));
        assert!(!debug.contains(secret_state));
        drop(sdk);
        let _ = fs::remove_dir_all(&base);
    }

    struct ScriptedMockServer {
        addr: std::net::SocketAddr,
        stop: Arc<AtomicBool>,
        handle: Option<std::thread::JoinHandle<()>>,
        requests: Arc<Mutex<Vec<MockRequest>>>,
    }

    impl ScriptedMockServer {
        fn start(whoami: Vec<(u16, String)>) -> Self {
            Self::start_with_scripts(whoami, Vec::new(), Vec::new())
        }

        fn start_with_scripts(
            whoami: Vec<(u16, String)>,
            sync: Vec<(u16, String)>,
            turn: Vec<(u16, String)>,
        ) -> Self {
            Self::start_with_scripts_and_revoke(whoami, sync, turn, 200)
        }

        fn start_with_scripts_and_revoke(
            whoami: Vec<(u16, String)>,
            sync: Vec<(u16, String)>,
            turn: Vec<(u16, String)>,
            revoke_status: u16,
        ) -> Self {
            Self::start_with_scripts_and_device_response(whoami, sync, turn, revoke_status, None)
        }

        fn start_with_device_response(device_response: String) -> Self {
            Self::start_with_scripts_and_device_response(
                Vec::new(),
                Vec::new(),
                Vec::new(),
                200,
                Some(device_response),
            )
        }

        fn start_with_scripts_and_revoke_script(
            whoami: Vec<(u16, String)>,
            sync: Vec<(u16, String)>,
            turn: Vec<(u16, String)>,
            revoke_statuses: Vec<u16>,
        ) -> Self {
            Self::start_with_scripts_and_revoke_script_and_device_response(
                whoami,
                sync,
                turn,
                revoke_statuses,
                None,
            )
        }

        fn start_with_scripts_and_device_response(
            whoami: Vec<(u16, String)>,
            sync: Vec<(u16, String)>,
            turn: Vec<(u16, String)>,
            revoke_status: u16,
            device_response: Option<String>,
        ) -> Self {
            Self::start_with_scripts_and_revoke_script_and_device_response(
                whoami,
                sync,
                turn,
                vec![revoke_status],
                device_response,
            )
        }

        fn start_with_scripts_and_revoke_script_and_device_response(
            whoami: Vec<(u16, String)>,
            sync: Vec<(u16, String)>,
            turn: Vec<(u16, String)>,
            revoke_statuses: Vec<u16>,
            device_response: Option<String>,
        ) -> Self {
            let listener =
                std::net::TcpListener::bind("127.0.0.1:0").expect("bind scripted mock homeserver");
            listener
                .set_nonblocking(true)
                .expect("make scripted mock listener nonblocking");
            let addr = listener.local_addr().expect("scripted mock address");
            let stop = Arc::new(AtomicBool::new(false));
            let thread_stop = Arc::clone(&stop);
            let requests = Arc::new(Mutex::new(Vec::new()));
            let thread_requests = Arc::clone(&requests);
            let thread_whoami = Arc::new(Mutex::new(
                whoami
                    .into_iter()
                    .collect::<std::collections::VecDeque<_>>(),
            ));
            let thread_sync = Arc::new(Mutex::new(
                sync.into_iter().collect::<std::collections::VecDeque<_>>(),
            ));
            let thread_turn = Arc::new(Mutex::new(
                turn.into_iter().collect::<std::collections::VecDeque<_>>(),
            ));
            let revoke_statuses = if revoke_statuses.is_empty() {
                vec![200]
            } else {
                revoke_statuses
            };
            let thread_revoke = Arc::new(Mutex::new(
                revoke_statuses
                    .into_iter()
                    .collect::<std::collections::VecDeque<_>>(),
            ));
            let thread_device_response = Arc::new(device_response);
            let handle = std::thread::spawn(move || {
                while !thread_stop.load(Ordering::SeqCst) {
                    match listener.accept() {
                        Ok((stream, _)) => serve_scripted_mock_request(
                            stream,
                            addr,
                            &thread_requests,
                            &thread_whoami,
                            &thread_sync,
                            &thread_turn,
                            &thread_revoke,
                            thread_device_response.as_deref(),
                        ),
                        Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                            std::thread::sleep(Duration::from_millis(2));
                        }
                        Err(_) => break,
                    }
                }
            });
            Self {
                addr,
                stop,
                handle: Some(handle),
                requests,
            }
        }

        fn requests(&self) -> Vec<MockRequest> {
            self.requests.lock().unwrap().clone()
        }
    }

    impl Drop for ScriptedMockServer {
        fn drop(&mut self) {
            self.stop.store(true, Ordering::SeqCst);
            if let Some(handle) = self.handle.take() {
                let _ = handle.join();
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn serve_scripted_mock_request(
        mut stream: std::net::TcpStream,
        addr: std::net::SocketAddr,
        requests: &Mutex<Vec<MockRequest>>,
        whoami: &Mutex<std::collections::VecDeque<(u16, String)>>,
        sync: &Mutex<std::collections::VecDeque<(u16, String)>>,
        turn: &Mutex<std::collections::VecDeque<(u16, String)>>,
        revoke_statuses: &Mutex<std::collections::VecDeque<u16>>,
        device_response: Option<&str>,
    ) {
        use std::io::Read;
        let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
        let mut request = Vec::new();
        let mut buffer = [0u8; 4096];
        let header_end = loop {
            match stream.read(&mut buffer) {
                Ok(0) => return,
                Ok(read) => {
                    request.extend_from_slice(&buffer[..read]);
                    if let Some(position) =
                        request.windows(4).position(|window| window == b"\r\n\r\n")
                    {
                        break position + 4;
                    }
                    if request.len() > 64 * 1024 {
                        return;
                    }
                }
                Err(_) => return,
            }
        };
        let headers = String::from_utf8_lossy(&request[..header_end]).into_owned();
        let first_line = headers.lines().next().unwrap_or("");
        let method = first_line.split_whitespace().next().unwrap_or("");
        let path = first_line.split_whitespace().nth(1).unwrap_or("/");
        let path = path.split('?').next().unwrap_or("/");
        let content_length = headers
            .lines()
            .find_map(|line| {
                let (name, value) = line.split_once(':')?;
                name.eq_ignore_ascii_case("content-length")
                    .then(|| value.trim().parse::<usize>().ok())
                    .flatten()
            })
            .unwrap_or(0);
        while request.len() < header_end + content_length {
            match stream.read(&mut buffer) {
                Ok(0) | Err(_) => break,
                Ok(read) => request.extend_from_slice(&buffer[..read]),
            }
        }
        let request_body = String::from_utf8_lossy(
            &request[header_end..request.len().min(header_end + content_length)],
        )
        .into_owned();
        requests.lock().unwrap().push(MockRequest {
            method: method.to_owned(),
            path: path.to_owned(),
            headers: headers.clone(),
            body: request_body,
        });
        let base = format!("http://{addr}");
        let (status, body) = if path.ends_with("/versions") {
            (
                200,
                r#"{"versions":["v1.11"],"unstable_features":{}}"#.to_owned(),
            )
        } else if path.ends_with("/whoami") {
            whoami.lock().unwrap().pop_front().unwrap_or((
                200,
                r#"{"user_id":"@alice:example.org","device_id":"LOCAL","is_guest":false}"#
                    .to_owned(),
            ))
        } else if path.ends_with("/sync") {
            sync.lock()
                .unwrap()
                .pop_front()
                .unwrap_or((200, "{}".to_owned()))
        } else if path.ends_with("/voip/turnServer") {
            turn.lock().unwrap().pop_front().unwrap_or((
                401,
                r#"{"errcode":"M_UNKNOWN_TOKEN","error":"expired"}"#.to_owned(),
            ))
        } else if path.ends_with("/keys/upload") {
            (200, r#"{"one_time_key_counts":{}}"#.to_owned())
        } else if path.ends_with("/keys/query") {
            (200, r#"{"device_keys":{},"failures":{}}"#.to_owned())
        } else if path.ends_with("/keys/claim") {
            (200, r#"{"one_time_keys":{},"failures":{}}"#.to_owned())
        } else if path.ends_with("/auth_metadata") {
            let metadata = serde_json::json!({
                "issuer": base,
                "authorization_endpoint": format!("{base}/oauth/authorize"),
                "token_endpoint": format!("{base}/oauth/token"),
                "device_authorization_endpoint": format!("{base}/oauth/device"),
                "registration_endpoint": format!("{base}/oauth/register"),
                "revocation_endpoint": format!("{base}/oauth/revoke"),
                "response_types_supported": ["code"],
                "response_modes_supported": ["query", "fragment"],
                "grant_types_supported": [
                    "authorization_code",
                    "refresh_token",
                    "urn:ietf:params:oauth:grant-type:device_code"
                ],
                "code_challenge_methods_supported": ["S256"]
            });
            (200, metadata.to_string())
        } else if method == "POST" && path.ends_with("/oauth/register") {
            (200, r#"{"client_id":"test-fixture-client"}"#.to_owned())
        } else if method == "POST" && path.ends_with("/oauth/device") {
            (
                200,
                device_response.map_or_else(
                    || {
                        r#"{"device_code":"test-fixture-device-code","user_code":"TESTCODE","verification_uri":"https://auth.example.org/verify","expires_in":600,"interval":1}"#
                            .to_owned()
                    },
                    str::to_owned,
                ),
            )
        } else if method == "POST" && path.ends_with("/oauth/revoke") {
            let revoke_status = {
                let mut queued = revoke_statuses.lock().unwrap();
                if queued.len() > 1 {
                    queued.pop_front().unwrap_or(200)
                } else {
                    queued.front().copied().unwrap_or(200)
                }
            };
            let body = if revoke_status == 200 {
                "{}".to_owned()
            } else {
                r#"{"error":"temporarily_unavailable"}"#.to_owned()
            };
            (revoke_status, body)
        } else if method == "POST" && path.ends_with("/oauth/token") {
            (
                200,
                r#"{"access_token":"test-fixture-new-access","token_type":"Bearer","expires_in":3600,"refresh_token":"test-fixture-new-refresh"}"#
                    .to_owned(),
            )
        } else {
            (200, "{}".to_owned())
        };
        let reason = match status {
            200 => "OK",
            401 => "Unauthorized",
            503 => "Service Unavailable",
            _ => "Error",
        };
        let response = format!(
            "HTTP/1.1 {status} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            body.len(),
            body
        );
        let _ = stream.write_all(response.as_bytes());
        let _ = stream.flush();
    }

    #[tokio::test]
    async fn sdk_device_code_rejects_unsafe_verification_prompt_fields() {
        let cases = [
            (
                "javascript verification_uri",
                serde_json::json!("javascript:alert(1)"),
                None,
                serde_json::json!("TESTCODE"),
            ),
            (
                "http verification_uri",
                serde_json::json!("http://auth.example.org/verify"),
                None,
                serde_json::json!("TESTCODE"),
            ),
            (
                "userinfo verification_uri",
                serde_json::json!("https://user:pass@auth.example.org/verify"),
                None,
                serde_json::json!("TESTCODE"),
            ),
            (
                "javascript verification_uri_complete",
                serde_json::json!("https://auth.example.org/verify"),
                Some(serde_json::json!("javascript:alert(1)")),
                serde_json::json!("TESTCODE"),
            ),
            (
                "userinfo verification_uri_complete",
                serde_json::json!("https://auth.example.org/verify"),
                Some(serde_json::json!(
                    "https://user:pass@auth.example.org/verify?user_code=TESTCODE"
                )),
                serde_json::json!("TESTCODE"),
            ),
            (
                "control characters in user_code",
                serde_json::json!("https://auth.example.org/verify"),
                None,
                serde_json::json!("TE\u{1b}[31mSTCODE"),
            ),
        ];
        for (name, verification_uri, verification_uri_complete, user_code) in cases {
            let mut response = serde_json::json!({
                "device_code": "test-fixture-device-code",
                "user_code": user_code,
                "verification_uri": verification_uri,
                "expires_in": 600,
                "interval": 1
            });
            if let Some(complete) = verification_uri_complete {
                response["verification_uri_complete"] = complete;
            }
            let server = ScriptedMockServer::start_with_device_response(response.to_string());
            let (sdk, _temp) = fresh_local_sdk(server.addr).await;
            let error = match sdk.start_device_code_login(None).await {
                Ok(_) => panic!("{name}: unsafe device-code prompt must not be exposed"),
                Err(error) => error,
            };
            assert!(
                matches!(error, SdkError::InvalidDeviceCodePrompt),
                "{name}: unexpected error {error:?}"
            );
        }
    }

    #[tokio::test]
    async fn sdk_device_code_finish_logs_out_when_post_auth_whoami_fails() {
        let server = ScriptedMockServer::start(vec![
            (
                200,
                r#"{"user_id":"@alice:example.org","device_id":"LOCAL","is_guest":false}"#
                    .to_owned(),
            ),
            (
                503,
                r#"{"errcode":"M_UNKNOWN","error":"temporarily unavailable"}"#.to_owned(),
            ),
        ]);
        let (sdk, _temp) = fresh_local_sdk(server.addr).await;
        let login = sdk
            .start_device_code_login(None)
            .await
            .expect("device code login starts");
        let error = match login.finish().await {
            Ok(_) => panic!("post-auth whoami failure must fail login"),
            Err(error) => error,
        };
        assert!(
            matches!(error, SdkError::HttpApi(503)),
            "unexpected error: {error:?}"
        );
        let requests = server.requests();
        assert!(
            requests
                .iter()
                .any(|request| request.path.ends_with("/oauth/token")),
            "token grant must have been attempted: {requests:?}"
        );
        let whoami_count = requests
            .iter()
            .filter(|request| request.path.ends_with("/whoami"))
            .count();
        assert!(
            whoami_count >= 2,
            "SDK load_session and post-auth validation must both call whoami: {requests:?}"
        );
        let logout_requests: Vec<_> = requests
            .iter()
            .filter(|request| {
                request.path.ends_with("/oauth/revoke") || request.path.ends_with("/logout")
            })
            .collect();
        assert_eq!(
            logout_requests.len(),
            3,
            "post-auth failure must revoke access+refresh tokens and attempt Matrix logout: {requests:?}"
        );
        assert!(
            logout_requests.iter().any(|request| {
                request.path.ends_with("/oauth/revoke")
                    && request.body.contains("test-fixture-new-refresh")
            }),
            "refresh token must also be revoked: {requests:?}"
        );
        assert!(
            logout_requests
                .iter()
                .any(|request| request.path.ends_with("/logout")),
            "Matrix logout must still be attempted: {requests:?}"
        );
        let logout = logout_requests[0];
        assert!(
            logout
                .headers
                .to_ascii_lowercase()
                .contains("authorization: bearer test-fixture-new-access")
                || logout.body.contains("test-fixture-new-access"),
            "logout must revoke the granted access token: {logout:?}"
        );
    }

    #[tokio::test]
    async fn sdk_device_load_session_whoami_failure_logs_out_after_token_exchange() {
        let server = ScriptedMockServer::start(vec![(
            503,
            r#"{"errcode":"M_UNKNOWN","error":"temporarily unavailable"}"#.to_owned(),
        )]);
        let (sdk, _temp) = fresh_local_sdk(server.addr).await;
        let login = sdk
            .start_device_code_login(None)
            .await
            .expect("device code login starts");
        let error = match login.finish().await {
            Ok(_) => panic!("load_session whoami failure must fail login"),
            Err(error) => error,
        };
        assert!(
            matches!(error, SdkError::LoginFailed),
            "unexpected error: {error:?}"
        );
        let requests = server.requests();
        assert!(
            requests
                .iter()
                .any(|request| request.path.ends_with("/oauth/token")),
            "token exchange must occur before load_session: {requests:?}"
        );
        assert_eq!(
            requests
                .iter()
                .filter(|request| request.path.ends_with("/whoami"))
                .count(),
            1,
            "failure must occur inside SDK load_session: {requests:?}"
        );
        let revokes: Vec<_> = requests
            .iter()
            .filter(|request| request.path.ends_with("/oauth/revoke"))
            .collect();
        assert_eq!(
            revokes.len(),
            2,
            "post-exchange finish failure must revoke access and refresh tokens: {requests:?}"
        );
        assert!(
            revokes
                .iter()
                .any(|request| request.body.contains("test-fixture-new-access"))
        );
        assert!(
            revokes
                .iter()
                .any(|request| request.body.contains("test-fixture-new-refresh"))
        );
        assert!(
            requests
                .iter()
                .any(|request| request.path.ends_with("/logout")),
            "Matrix logout fallback must still be attempted: {requests:?}"
        );
    }

    #[tokio::test]
    async fn sdk_failed_logout_revokes_all_tokens_and_still_attempts_matrix_logout() {
        let server = ScriptedMockServer::start_with_scripts_and_revoke_script(
            vec![(
                200,
                r#"{"user_id":"@alice:example.org","device_id":"LOCAL","is_guest":false}"#
                    .to_owned(),
            )],
            Vec::new(),
            Vec::new(),
            vec![503, 200, 200],
        );
        let (sdk, _temp) = fresh_local_sdk(server.addr).await;
        let credentials = oauth_credentials(
            "test-fixture-access-token",
            Some("test-fixture-refresh-token"),
        );
        sdk.restore_oauth_session(&credentials, 1)
            .await
            .expect("restore succeeds");
        best_effort_logout(&sdk.client).await;
        let requests = server.requests();
        let revokes: Vec<_> = requests
            .iter()
            .filter(|request| request.path.ends_with("/oauth/revoke"))
            .collect();
        assert_eq!(
            revokes.len(),
            2,
            "direct access and refresh revocation expected after failed client.logout: {requests:?}"
        );
        assert!(
            revokes.iter().any(|request| {
                request.body.contains("token=test-fixture-access-token")
                    && request.body.contains("token_type_hint=access_token")
            }),
            "access token must be revoked directly: {revokes:?}"
        );
        assert!(
            revokes.iter().any(|request| {
                request.body.contains("token=test-fixture-refresh-token")
                    && request.body.contains("token_type_hint=refresh_token")
            }),
            "refresh token must be revoked directly: {revokes:?}"
        );
        assert!(
            requests
                .iter()
                .any(|request| request.path.ends_with("/logout")),
            "Matrix logout fallback must still be attempted: {requests:?}"
        );
    }

    #[tokio::test]
    async fn sdk_browser_load_session_whoami_failure_revokes_then_falls_back_to_logout() {
        let server = ScriptedMockServer::start_with_scripts_and_revoke(
            vec![(
                503,
                r#"{"errcode":"M_UNKNOWN","error":"temporarily unavailable"}"#.to_owned(),
            )],
            Vec::new(),
            Vec::new(),
            503,
        );
        let (sdk, _temp) = fresh_local_sdk(server.addr).await;
        let login = sdk
            .start_browser_pkce_login("https://app.example.org/callback", None, None)
            .await
            .expect("browser PKCE login starts");
        let auth_url = reqwest::Url::parse(login.url()).expect("authorization URL");
        let state = auth_url
            .query_pairs()
            .find_map(|(key, value)| (key == "state").then(|| value.into_owned()))
            .expect("state query parameter");
        let redirect =
            format!("https://app.example.org/callback?code=test-fixture-auth-code&state={state}");
        let error = match login.finish(&redirect).await {
            Ok(_) => panic!("load_session whoami failure must fail login"),
            Err(error) => error,
        };
        assert!(
            matches!(error, SdkError::LoginFailed),
            "unexpected error: {error:?}"
        );
        let requests = server.requests();
        assert!(
            requests
                .iter()
                .any(|request| request.path.ends_with("/oauth/token")),
            "authorization code exchange must occur before load_session: {requests:?}"
        );
        assert_eq!(
            requests
                .iter()
                .filter(|request| request.path.ends_with("/whoami"))
                .count(),
            1,
            "failure must occur inside SDK load_session: {requests:?}"
        );
        let revoke_index = requests
            .iter()
            .position(|request| request.path.ends_with("/oauth/revoke"))
            .expect("failed revocation attempt");
        let logout_index = requests
            .iter()
            .position(|request| request.path.ends_with("/logout"))
            .expect("Matrix logout fallback");
        assert!(
            revoke_index < logout_index,
            "Matrix logout must follow failed revocation: {requests:?}"
        );
        assert!(
            requests[revoke_index]
                .body
                .contains("test-fixture-new-access")
        );
        assert!(
            requests[logout_index]
                .headers
                .to_ascii_lowercase()
                .contains("authorization: bearer test-fixture-new-access"),
            "fallback logout must be authenticated with the granted token: {}",
            requests[logout_index].headers
        );
    }

    #[tokio::test]
    async fn sdk_browser_pkce_mismatched_device_returns_account_mismatch_and_logs_out() {
        let server = ScriptedMockServer::start(vec![
            (
                200,
                r#"{"user_id":"@alice:example.org","device_id":"DEVICE2","is_guest":false}"#
                    .to_owned(),
            ),
            (
                200,
                r#"{"user_id":"@alice:example.org","device_id":"DEVICE2","is_guest":false}"#
                    .to_owned(),
            ),
        ]);
        let (sdk, _temp) = fresh_local_sdk(server.addr).await;
        let login = sdk
            .start_browser_pkce_login(
                "https://app.example.org/callback",
                None,
                Some(OwnedDeviceId::from("DEVICE1")),
            )
            .await
            .expect("browser PKCE login starts");
        let auth_url = reqwest::Url::parse(login.url()).expect("authorization URL");
        let state = auth_url
            .query_pairs()
            .find_map(|(key, value)| (key == "state").then(|| value.into_owned()))
            .expect("state query parameter");
        let redirect =
            format!("https://app.example.org/callback?code=test-fixture-auth-code&state={state}");
        let error = match login.finish(&redirect).await {
            Ok(_) => panic!("mismatched device must fail login"),
            Err(error) => error,
        };
        assert!(
            matches!(error, SdkError::AccountMismatch),
            "unexpected error: {error:?}"
        );
        let requests = server.requests();
        assert!(
            requests
                .iter()
                .any(|request| request.path.ends_with("/oauth/token")),
            "authorization code exchange must be attempted: {requests:?}"
        );
        let logout_requests: Vec<_> = requests
            .iter()
            .filter(|request| {
                request.path.ends_with("/oauth/revoke") || request.path.ends_with("/logout")
            })
            .collect();
        assert_eq!(
            logout_requests.len(),
            3,
            "device mismatch must revoke access+refresh tokens and attempt Matrix logout: {requests:?}"
        );
        assert!(
            logout_requests.iter().any(|request| {
                request.path.ends_with("/oauth/revoke")
                    && request.body.contains("test-fixture-new-refresh")
            }),
            "refresh token must also be revoked: {requests:?}"
        );
        assert!(
            logout_requests
                .iter()
                .any(|request| request.path.ends_with("/logout")),
            "Matrix logout must still be attempted: {requests:?}"
        );
        let logout = logout_requests[0];
        assert!(
            logout
                .headers
                .to_ascii_lowercase()
                .contains("authorization: bearer test-fixture-new-access")
                || logout.body.contains("test-fixture-new-access"),
            "logout must revoke the granted access token: {logout:?}"
        );
    }

    #[tokio::test]
    async fn sdk_browser_invalid_state_does_not_logout_before_token_exchange() {
        let server = ScriptedMockServer::start(Vec::new());
        let (sdk, _temp) = fresh_local_sdk(server.addr).await;
        let login = sdk
            .start_browser_pkce_login("https://app.example.org/callback", None, None)
            .await
            .expect("browser PKCE login starts");
        let error = match login
            .finish("https://app.example.org/callback?code=test-fixture-code&state=wrong-state")
            .await
        {
            Ok(_) => panic!("invalid state must fail"),
            Err(error) => error,
        };
        assert!(matches!(error, SdkError::LoginFailed));
        let requests = server.requests();
        assert!(
            !requests.iter().any(|request| {
                request.path.ends_with("/oauth/token")
                    || request.path.ends_with("/oauth/revoke")
                    || request.path.ends_with("/logout")
            }),
            "pre-exchange failure must not attempt token or logout: {requests:?}"
        );
    }

    #[tokio::test]
    async fn sdk_restore_rejects_oauth_session_identity_mismatch_and_logs_out() {
        let server = ScriptedMockServer::start(vec![(
            200,
            r#"{"user_id":"@alice:example.org","device_id":"LOCAL","is_guest":false}"#.to_owned(),
        )]);
        let (sdk, _temp) = fresh_local_sdk(server.addr).await;
        let mut credentials = oauth_credentials(
            "test-fixture-access-token",
            Some("test-fixture-refresh-token"),
        );
        credentials.oauth_session_json = Some(oauth_session_json_with_identity(
            "@alice:example.org",
            "LOCAL-B",
            "test-fixture-access-token",
            Some("test-fixture-refresh-token"),
        ));
        let error = sdk
            .restore_oauth_session(&credentials, 1)
            .await
            .expect_err("OAuth session metadata for another device must be rejected");
        assert!(
            matches!(error, SdkError::AccountMismatch),
            "unexpected error: {error:?}"
        );
        assert!(
            sdk.client.session_meta().is_none(),
            "mismatched OAuth session metadata must not be restored"
        );
        assert!(
            sdk.client.session_tokens().is_none(),
            "mismatched OAuth session must not install tokens"
        );
        assert!(
            server.requests().is_empty(),
            "mismatched OAuth session metadata must be rejected before any HTTP request"
        );
    }

    #[tokio::test]
    async fn sdk_restore_rejects_mismatched_homeserver_before_any_request() {
        // The configured server would reject the access token (401), forcing
        // a refresh if the credentials were sent to the wrong homeserver.
        let server = ScriptedMockServer::start(vec![
            (
                401,
                r#"{"errcode":"M_UNKNOWN_TOKEN","error":"expired"}"#.to_owned(),
            ),
            (
                401,
                r#"{"errcode":"M_UNKNOWN_TOKEN","error":"expired"}"#.to_owned(),
            ),
        ]);
        for refresh in [None, Some("test-fixture-refresh-token")] {
            let (sdk, _temp) = fresh_local_sdk(server.addr).await;
            let mut credentials = oauth_credentials("test-fixture-access-token", refresh);
            credentials.homeserver = "https://other.example.org".to_owned();
            let error = sdk
                .restore_oauth_session(&credentials, 1)
                .await
                .expect_err("mismatched homeserver credentials must be rejected");
            assert!(matches!(error, SdkError::HomeserverMismatch));
            assert!(
                server.requests().is_empty(),
                "no token or request may reach the configured homeserver for mismatched credentials"
            );
        }
        // Equivalent normalized form (case, default port, trailing slash) is accepted.
        let accept_server = MockHomeserver::start_with_ignored_device_name_update(
            sync_response_with_event("batch-mismatch", false),
            false,
        );
        let (sdk, _temp) = fresh_local_sdk(accept_server.addr).await;
        let mut credentials = oauth_credentials("test-fixture-access-token", None);
        credentials.homeserver = "https://MATRIX.EXAMPLE.ORG:443/".to_owned();
        sdk.restore_oauth_session(&credentials, 1)
            .await
            .expect("normalized homeserver match is accepted");
        let requests = accept_server.requests();
        assert!(!requests.is_empty());
        assert!(requests.iter().all(|request| {
            request
                .headers
                .to_ascii_lowercase()
                .contains("authorization: bearer test-fixture-access-token")
        }));
    }

    struct RotatingRefreshState {
        valid_refresh: String,
        token_exchanges: usize,
        delay_refresh_whoami: bool,
        fail_first_exchange: bool,
    }

    struct RotatingRefreshServer {
        addr: std::net::SocketAddr,
        stop: Arc<AtomicBool>,
        handle: Option<std::thread::JoinHandle<()>>,
        state: Arc<Mutex<RotatingRefreshState>>,
        first_refresh_whoami: Arc<tokio::sync::Notify>,
        first_failure_started: Arc<tokio::sync::Notify>,
        first_failure_release: Arc<(Mutex<bool>, std::sync::Condvar)>,
    }

    impl RotatingRefreshServer {
        fn start() -> Self {
            Self::start_inner(false)
        }

        fn start_with_first_exchange_failure() -> Self {
            Self::start_inner(true)
        }

        fn start_inner(fail_first_exchange: bool) -> Self {
            let listener = std::net::TcpListener::bind("127.0.0.1:0")
                .expect("bind rotating refresh mock server");
            listener
                .set_nonblocking(true)
                .expect("make rotating refresh listener nonblocking");
            let addr = listener.local_addr().expect("rotating refresh address");
            let stop = Arc::new(AtomicBool::new(false));
            let state = Arc::new(Mutex::new(RotatingRefreshState {
                valid_refresh: "test-fixture-old-refresh".to_owned(),
                token_exchanges: 0,
                delay_refresh_whoami: false,
                fail_first_exchange,
            }));
            let cond = Arc::new(std::sync::Condvar::new());
            let first_refresh_whoami = Arc::new(tokio::sync::Notify::new());
            let first_failure_started = Arc::new(tokio::sync::Notify::new());
            let first_failure_release = Arc::new((Mutex::new(false), std::sync::Condvar::new()));
            let thread_stop = Arc::clone(&stop);
            let thread_state = Arc::clone(&state);
            let thread_cond = Arc::clone(&cond);
            let thread_notify = Arc::clone(&first_refresh_whoami);
            let thread_failure_started = Arc::clone(&first_failure_started);
            let thread_failure_release = Arc::clone(&first_failure_release);
            let handle = std::thread::spawn(move || {
                while !thread_stop.load(Ordering::SeqCst) {
                    match listener.accept() {
                        Ok((stream, _)) => {
                            let state = Arc::clone(&thread_state);
                            let cond = Arc::clone(&thread_cond);
                            let notify = Arc::clone(&thread_notify);
                            let failure_started = Arc::clone(&thread_failure_started);
                            let failure_release = Arc::clone(&thread_failure_release);
                            std::thread::spawn(move || {
                                serve_rotating_refresh_request(
                                    stream,
                                    addr,
                                    &state,
                                    &cond,
                                    &notify,
                                    &failure_started,
                                    &failure_release,
                                );
                            });
                        }
                        Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                            std::thread::sleep(Duration::from_millis(2));
                        }
                        Err(_) => break,
                    }
                }
            });
            Self {
                addr,
                stop,
                handle: Some(handle),
                state,
                first_refresh_whoami,
                first_failure_started,
                first_failure_release,
            }
        }

        fn valid_refresh_token(&self) -> String {
            self.state.lock().unwrap().valid_refresh.clone()
        }

        fn token_exchanges(&self) -> usize {
            self.state.lock().unwrap().token_exchanges
        }

        async fn wait_first_failure_exchange_started(&self) {
            self.first_failure_started.notified().await;
        }

        fn release_first_failure_exchange(&self) {
            let (released, cond) = &*self.first_failure_release;
            *released.lock().unwrap() = true;
            cond.notify_all();
        }
    }

    impl Drop for RotatingRefreshServer {
        fn drop(&mut self) {
            let (released, cond) = &*self.first_failure_release;
            *released.lock().unwrap() = true;
            cond.notify_all();
            self.stop.store(true, Ordering::SeqCst);
            if let Some(handle) = self.handle.take() {
                let _ = handle.join();
            }
        }
    }

    fn serve_rotating_refresh_request(
        mut stream: std::net::TcpStream,
        addr: std::net::SocketAddr,
        state: &Mutex<RotatingRefreshState>,
        cond: &std::sync::Condvar,
        first_refresh_whoami: &tokio::sync::Notify,
        first_failure_started: &tokio::sync::Notify,
        first_failure_release: &(Mutex<bool>, std::sync::Condvar),
    ) {
        use std::io::Read;
        let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
        let mut request = Vec::new();
        let mut buffer = [0u8; 4096];
        let header_end = loop {
            match stream.read(&mut buffer) {
                Ok(0) => return,
                Ok(read) => {
                    request.extend_from_slice(&buffer[..read]);
                    if let Some(position) =
                        request.windows(4).position(|window| window == b"\r\n\r\n")
                    {
                        break position + 4;
                    }
                    if request.len() > 64 * 1024 {
                        return;
                    }
                }
                Err(_) => return,
            }
        };
        let headers = String::from_utf8_lossy(&request[..header_end]).into_owned();
        let first_line = headers.lines().next().unwrap_or("");
        let method = first_line.split_whitespace().next().unwrap_or("");
        let path = first_line.split_whitespace().nth(1).unwrap_or("/");
        let path = path.split('?').next().unwrap_or("/");
        let content_length = headers
            .lines()
            .find_map(|line| {
                let (name, value) = line.split_once(':')?;
                name.eq_ignore_ascii_case("content-length")
                    .then(|| value.trim().parse::<usize>().ok())
                    .flatten()
            })
            .unwrap_or(0);
        while request.len() < header_end + content_length {
            match stream.read(&mut buffer) {
                Ok(0) | Err(_) => break,
                Ok(read) => request.extend_from_slice(&buffer[..read]),
            }
        }
        let request_body = String::from_utf8_lossy(
            &request[header_end..request.len().min(header_end + content_length)],
        )
        .into_owned();
        let base = format!("http://{addr}");
        let (status, body) = if path.ends_with("/versions") {
            (
                200,
                r#"{"versions":["v1.11"],"unstable_features":{}}"#.to_owned(),
            )
        } else if path.ends_with("/whoami") {
            let authorization = headers
                .lines()
                .find_map(|line| {
                    let (name, value) = line.split_once(':')?;
                    name.eq_ignore_ascii_case("authorization")
                        .then(|| value.trim().to_ascii_lowercase())
                })
                .unwrap_or_default();
            let first_rotated_access = authorization
                .strip_prefix("bearer ")
                .is_some_and(|token| token == "test-fixture-access-1");
            if first_rotated_access {
                let mut guard = state.lock().unwrap();
                if guard.delay_refresh_whoami {
                    guard.delay_refresh_whoami = false;
                    first_refresh_whoami.notify_one();
                    let deadline = std::time::Instant::now() + Duration::from_millis(300);
                    while guard.token_exchanges < 2 {
                        let remaining =
                            deadline.saturating_duration_since(std::time::Instant::now());
                        if remaining.is_zero() {
                            break;
                        }
                        let (next, _) = cond.wait_timeout(guard, remaining).unwrap();
                        guard = next;
                    }
                }
            }
            (
                200,
                r#"{"user_id":"@alice:example.org","device_id":"LOCAL","is_guest":false}"#
                    .to_owned(),
            )
        } else if path.ends_with("/keys/upload") {
            (200, r#"{"one_time_key_counts":{}}"#.to_owned())
        } else if path.ends_with("/keys/query") {
            (200, r#"{"device_keys":{},"failures":{}}"#.to_owned())
        } else if path.ends_with("/keys/claim") {
            (200, r#"{"one_time_keys":{},"failures":{}}"#.to_owned())
        } else if path.ends_with("/auth_metadata") {
            let metadata = serde_json::json!({
                "issuer": base,
                "authorization_endpoint": format!("{base}/oauth/authorize"),
                "token_endpoint": format!("{base}/oauth/token"),
                "device_authorization_endpoint": format!("{base}/oauth/device"),
                "registration_endpoint": format!("{base}/oauth/register"),
                "revocation_endpoint": format!("{base}/oauth/revoke"),
                "response_types_supported": ["code"],
                "response_modes_supported": ["query", "fragment"],
                "grant_types_supported": ["authorization_code", "refresh_token"],
                "code_challenge_methods_supported": ["S256"]
            });
            (200, metadata.to_string())
        } else if method == "POST" && path.ends_with("/oauth/token") {
            let refresh_token = request_body
                .split('&')
                .find_map(|pair| pair.strip_prefix("refresh_token="))
                .unwrap_or("");
            let mut guard = state.lock().unwrap();
            if refresh_token != guard.valid_refresh {
                (400, r#"{"error":"invalid_grant"}"#.to_owned())
            } else {
                guard.token_exchanges += 1;
                let generation = guard.token_exchanges;
                let access_token = format!("test-fixture-access-{generation}");
                let refresh_token = format!("test-fixture-refresh-{generation}");
                guard.valid_refresh = refresh_token.clone();
                let fail_exchange = generation == 1 && guard.fail_first_exchange;
                if fail_exchange {
                    guard.fail_first_exchange = false;
                } else if generation == 1 {
                    guard.delay_refresh_whoami = true;
                }
                cond.notify_all();
                drop(guard);
                if fail_exchange {
                    first_failure_started.notify_one();
                    let (released, release_cond) = first_failure_release;
                    let mut released = released.lock().unwrap();
                    while !*released {
                        released = release_cond.wait(released).unwrap();
                    }
                    (503, r#"{"error":"temporarily_unavailable"}"#.to_owned())
                } else {
                    (
                        200,
                        serde_json::json!({
                            "access_token": access_token,
                            "token_type": "Bearer",
                            "expires_in": 3600,
                            "refresh_token": refresh_token
                        })
                        .to_string(),
                    )
                }
            }
        } else {
            (200, "{}".to_owned())
        };
        let reason = match status {
            200 => "OK",
            400 => "Bad Request",
            401 => "Unauthorized",
            503 => "Service Unavailable",
            _ => "Error",
        };
        let response = format!(
            "HTTP/1.1 {status} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            body.len(),
            body
        );
        let _ = stream.write_all(response.as_bytes());
        let _ = stream.flush();
    }

    #[tokio::test]
    async fn sdk_double_restore_returns_typed_error_without_panicking() {
        let server = MockHomeserver::start_with_ignored_device_name_update(
            sync_response_with_event("batch-double-restore", false),
            false,
        );
        let (sdk, _temp) = fresh_local_sdk(server.addr).await;
        let credentials = oauth_credentials("test-fixture-access-token", None);
        sdk.restore_oauth_session(&credentials, 1)
            .await
            .expect("first restore succeeds");
        let error = sdk
            .restore_oauth_session(&credentials, 2)
            .await
            .expect_err("second restore on the same client must not panic");
        assert!(matches!(error, SdkError::SessionAlreadyRestored));
        assert_eq!(
            server
                .requests()
                .iter()
                .filter(|request| request.path.ends_with("/whoami"))
                .count(),
            1
        );

        // Starting an OAuth login registers/auth data without a session; a
        // later restore on that client must return the typed error instead of
        // letting matrix-sdk panic on already-set auth data.
        let oauth_server = ScriptedMockServer::start(Vec::new());
        let (device_sdk, _device_temp) = fresh_local_sdk(oauth_server.addr).await;
        let login = device_sdk
            .start_device_code_login(None)
            .await
            .expect("device-code login starts");
        assert!(device_sdk.client.oauth().client_id().is_some());
        assert!(device_sdk.client.session_meta().is_none());
        drop(login);
        let error = device_sdk
            .restore_oauth_session(&oauth_credentials("test-fixture-access-token", None), 3)
            .await
            .expect_err("restore after OAuth registration must not panic");
        assert!(matches!(error, SdkError::SessionAlreadyRestored));
        assert_eq!(
            oauth_server
                .requests()
                .iter()
                .filter(|request| request.path.ends_with("/whoami"))
                .count(),
            0
        );

        let (browser_sdk, _browser_temp) = fresh_local_sdk(oauth_server.addr).await;
        let login = browser_sdk
            .start_browser_pkce_login("https://app.example.org/callback", None, None)
            .await
            .expect("browser PKCE login starts");
        assert!(browser_sdk.client.oauth().client_id().is_some());
        assert!(browser_sdk.client.session_meta().is_none());
        drop(login);
        let error = browser_sdk
            .restore_oauth_session(&oauth_credentials("test-fixture-access-token", None), 4)
            .await
            .expect_err("restore after browser PKCE registration must not panic");
        assert!(matches!(error, SdkError::SessionAlreadyRestored));
        assert_eq!(
            oauth_server
                .requests()
                .iter()
                .filter(|request| request.path.ends_with("/whoami"))
                .count(),
            0
        );
    }

    #[tokio::test]
    async fn sdk_concurrent_refresh_keeps_returned_refresh_token_fresh() {
        let server = RotatingRefreshServer::start();
        let (sdk, _temp) = fresh_local_sdk(server.addr).await;
        let credentials =
            oauth_credentials("test-fixture-old-access", Some("test-fixture-old-refresh"));
        sdk.restore_oauth_session(&credentials, 1)
            .await
            .expect("restore succeeds");
        let barrier = tokio::sync::Barrier::new(2);
        let first_refresh_whoami = &server.first_refresh_whoami;
        let (first, second) = tokio::join!(
            async {
                barrier.wait().await;
                sdk.refresh_oauth_session_async(2).await
            },
            async {
                barrier.wait().await;
                first_refresh_whoami.notified().await;
                sdk.refresh_oauth_session_async(3).await
            },
        );
        let first = first
            .expect("first refresh call")
            .expect("first refresh succeeds");
        let second = second
            .expect("second refresh call")
            .expect("second refresh succeeds");
        let current_refresh = server.valid_refresh_token();
        assert_ne!(current_refresh.as_str(), "test-fixture-old-refresh");
        assert_eq!(
            first.credentials.refresh_token.as_deref(),
            Some(current_refresh.as_str()),
            "first concurrent refresh returned a consumed refresh token"
        );
        assert_eq!(
            second.credentials.refresh_token.as_deref(),
            Some(current_refresh.as_str()),
            "second concurrent refresh returned a consumed refresh token"
        );
        assert_eq!(
            server.token_exchanges(),
            1,
            "concurrent refresh waiters should share one token exchange"
        );
    }

    #[tokio::test]
    async fn sdk_concurrent_refresh_failure_is_shared_without_second_exchange() {
        let server = RotatingRefreshServer::start_with_first_exchange_failure();
        let (sdk, _temp) = fresh_local_sdk(server.addr).await;
        let credentials =
            oauth_credentials("test-fixture-old-access", Some("test-fixture-old-refresh"));
        sdk.restore_oauth_session(&credentials, 1)
            .await
            .expect("restore succeeds");
        let barrier = tokio::sync::Barrier::new(2);
        let first = async {
            barrier.wait().await;
            sdk.refresh_oauth_session_async(2).await
        };
        let second = async {
            barrier.wait().await;
            sdk.refresh_oauth_session_async(3).await
        };
        let releaser = async {
            server.wait_first_failure_exchange_started().await;
            tokio::time::sleep(Duration::from_millis(50)).await;
            server.release_first_failure_exchange();
        };
        let (first, second, ()) = tokio::join!(first, second, releaser);
        let first = match first.expect("first refresh call outer result") {
            Err(error) => error,
            Ok(_) => panic!("first refresh must fail transiently"),
        };
        let second = match second.expect("second refresh call outer result") {
            Err(error) => error,
            Ok(_) => panic!("second refresh must fail transiently"),
        };
        assert_eq!(
            first, second,
            "concurrent waiters must receive the same cached refresh failure"
        );
        assert!(
            matches!(first, RefreshClass::Transient(_)),
            "unexpected refresh failure class: {first:?}"
        );
        assert_eq!(
            server.token_exchanges(),
            1,
            "concurrent waiter must not re-exchange the rotated refresh token"
        );
        assert_ne!(
            server.valid_refresh_token().as_str(),
            "test-fixture-old-refresh"
        );
    }

    #[tokio::test]
    async fn sdk_restore_refresh_failure_surfaces_rotated_credentials_for_retry() {
        let server = ScriptedMockServer::start(vec![
            (
                401,
                r#"{"errcode":"M_UNKNOWN_TOKEN","error":"expired"}"#.to_owned(),
            ),
            (
                503,
                r#"{"errcode":"M_UNKNOWN","error":"transient"}"#.to_owned(),
            ),
            (
                200,
                r#"{"user_id":"@alice:example.org","device_id":"LOCAL","is_guest":false}"#
                    .to_owned(),
            ),
        ]);
        let (sdk, _temp) = fresh_local_sdk(server.addr).await;
        let credentials =
            oauth_credentials("test-fixture-old-access", Some("test-fixture-old-refresh"));
        let error = match sdk.restore_oauth_session(&credentials, 1).await {
            Ok(outcome) => panic!(
                "transient second whoami failure must fail restore, got {outcome:?}; requests: {:?}",
                server.requests()
            ),
            Err(error) => error,
        };
        let SdkError::RestoreAfterRefresh { refreshed, source } = error else {
            panic!(
                "expected RestoreAfterRefresh, got different error: {error:?}; requests: {:?}",
                server.requests()
            );
        };
        assert!(matches!(&*source, SdkError::HttpApi(503)));
        assert_eq!(refreshed.access_token, "test-fixture-new-access");
        assert_eq!(
            refreshed.refresh_token.as_deref(),
            Some("test-fixture-new-refresh")
        );
        assert!(refreshed.oauth_session_json.is_some());
        let requests = server.requests();
        assert!(
            requests
                .iter()
                .filter(|request| request.path.ends_with("/whoami"))
                .count()
                == 2,
            "refresh must retry whoami once before surfacing error"
        );
        assert!(
            requests
                .iter()
                .any(|request| request.path.ends_with("/oauth/token")
                    && request.body.contains("test-fixture-old-refresh")),
            "expected refresh token exchange on mock homeserver"
        );
        let whoami_auth: Vec<_> = requests
            .iter()
            .filter(|request| request.path.ends_with("/whoami"))
            .map(|request| request.headers.to_ascii_lowercase())
            .collect();
        assert!(whoami_auth[0].contains("authorization: bearer test-fixture-old-access"));
        assert!(whoami_auth[1].contains("authorization: bearer test-fixture-new-access"));

        // The surfaced credentials are usable on retry with a fresh client.
        let (sdk2, _temp2) = fresh_local_sdk(server.addr).await;
        sdk2.restore_oauth_session(&refreshed, 2)
            .await
            .expect("rotated credentials restore on retry");
        let retry_whoami = server
            .requests()
            .into_iter()
            .filter(|request| request.path.ends_with("/whoami"))
            .nth(2)
            .expect("retry whoami request");
        assert!(
            retry_whoami
                .headers
                .to_ascii_lowercase()
                .contains("authorization: bearer test-fixture-new-access")
        );
    }

    #[tokio::test]
    async fn sdk_refresh_propagates_whoami_guest_status() {
        let server = ScriptedMockServer::start(vec![
            (
                200,
                r#"{"user_id":"@alice:example.org","device_id":"LOCAL","is_guest":false}"#
                    .to_owned(),
            ),
            (
                200,
                r#"{"user_id":"@alice:example.org","device_id":"LOCAL","is_guest":true}"#
                    .to_owned(),
            ),
        ]);
        let (sdk, _temp) = fresh_local_sdk(server.addr).await;
        let credentials =
            oauth_credentials("test-fixture-old-access", Some("test-fixture-old-refresh"));
        sdk.restore_oauth_session(&credentials, 1)
            .await
            .expect("restore succeeds");
        let refreshed = sdk
            .refresh_oauth_session_async(2)
            .await
            .expect("refresh call")
            .expect("refresh succeeds");
        assert!(
            refreshed.whoami.is_guest,
            "post-refresh whoami guest status must propagate to the caller"
        );
        assert_eq!(refreshed.whoami.user_id.as_str(), "@alice:example.org");
        assert_eq!(
            refreshed.credentials.access_token,
            "test-fixture-new-access"
        );
        let requests = server.requests();
        let whoami: Vec<_> = requests
            .iter()
            .filter(|request| request.path.ends_with("/whoami"))
            .collect();
        assert_eq!(whoami.len(), 2, "restore and refresh each confirm whoami");
        assert!(
            whoami[1]
                .headers
                .to_ascii_lowercase()
                .contains("authorization: bearer test-fixture-new-access")
        );
        assert!(
            requests
                .iter()
                .any(|request| request.path.ends_with("/oauth/token")
                    && request.body.contains("test-fixture-old-refresh"))
        );
    }

    #[tokio::test]
    async fn sdk_refresh_confirmation_failure_surfaces_rotated_credentials() {
        let server = ScriptedMockServer::start(vec![
            (
                200,
                r#"{"user_id":"@alice:example.org","device_id":"LOCAL","is_guest":false}"#
                    .to_owned(),
            ),
            (
                503,
                r#"{"errcode":"M_UNKNOWN","error":"transient"}"#.to_owned(),
            ),
        ]);
        let (sdk, _temp) = fresh_local_sdk(server.addr).await;
        let credentials =
            oauth_credentials("test-fixture-old-access", Some("test-fixture-old-refresh"));
        sdk.restore_oauth_session(&credentials, 1)
            .await
            .expect("restore succeeds");
        let error = match sdk.refresh_oauth_session_async(2).await {
            Ok(Ok(_)) => panic!("post-refresh whoami failure must fail refresh"),
            Ok(Err(class)) => panic!("unexpected refresh class: {class:?}"),
            Err(error) => error,
        };
        let SdkError::RestoreAfterRefresh { refreshed, source } = error else {
            panic!("expected RestoreAfterRefresh, got different error: {error:?}");
        };
        assert!(matches!(&*source, SdkError::HttpApi(503)));
        assert_eq!(refreshed.access_token, "test-fixture-new-access");
        assert_eq!(
            refreshed.refresh_token.as_deref(),
            Some("test-fixture-new-refresh")
        );
        assert!(refreshed.oauth_session_json.is_some());
        let requests = server.requests();
        assert!(
            requests
                .iter()
                .any(|request| request.path.ends_with("/oauth/token")
                    && request.body.contains("test-fixture-old-refresh")),
            "expected refresh token exchange on mock homeserver"
        );
        let whoami: Vec<_> = requests
            .iter()
            .filter(|request| request.path.ends_with("/whoami"))
            .collect();
        assert_eq!(whoami.len(), 2);
        assert!(
            whoami[1]
                .headers
                .to_ascii_lowercase()
                .contains("authorization: bearer test-fixture-new-access")
        );
    }

    #[tokio::test]
    async fn sdk_sync_and_turn_auth_rejection_surface_and_succeed_after_refresh() {
        let sync_ok = sync_response_with_event("batch-auth-retry", false).to_string();
        let turn_ok = r#"{"username":"turn-user","password":"turn-secret","uris":["turn:relay.example.org:3478?transport=udp"],"ttl":60}"#.to_owned();
        let unknown = r#"{"errcode":"M_UNKNOWN_TOKEN","error":"expired"}"#.to_owned();
        let whoami_ok =
            r#"{"user_id":"@alice:example.org","device_id":"LOCAL","is_guest":false}"#.to_owned();
        let server = ScriptedMockServer::start_with_scripts(
            vec![(200, whoami_ok.clone()), (200, whoami_ok)],
            vec![(401, unknown.clone()), (200, sync_ok)],
            vec![(401, unknown), (200, turn_ok)],
        );
        let (sdk, _temp) = fresh_local_sdk(server.addr).await;
        let credentials =
            oauth_credentials("test-fixture-old-access", Some("test-fixture-old-refresh"));
        sdk.restore_oauth_session(&credentials, 1)
            .await
            .expect("restore succeeds");
        let plan = SyncSettingsPlan::filtered();
        let sync_error = sdk
            .sync_once_with_plan(&plan)
            .await
            .expect_err("rejected sync token must surface AuthenticationRequired");
        assert!(matches!(sync_error, SdkError::AuthenticationRequired));
        let turn_error = sdk
            .fetch_turn_server()
            .await
            .expect_err("rejected TURN token must surface AuthenticationRequired");
        assert!(matches!(turn_error, TurnError::AuthenticationRequired));

        let refreshed = sdk
            .refresh_oauth_session_async(2)
            .await
            .expect("refresh call")
            .expect("refresh succeeds");
        assert_eq!(
            refreshed.credentials.access_token,
            "test-fixture-new-access"
        );

        let summary = sdk
            .sync_once_with_plan(&plan)
            .await
            .expect("sync succeeds after refresh");
        assert!(summary.next_batch_present);
        let wire = sdk
            .fetch_turn_server()
            .await
            .expect("TURN fetch succeeds after refresh");
        assert_eq!(wire.username, "turn-user");
        let requests = server.requests();
        let syncs: Vec<_> = requests
            .iter()
            .filter(|request| request.path.ends_with("/sync"))
            .collect();
        assert_eq!(syncs.len(), 2, "sync should be retried exactly once");
        assert!(
            syncs[0]
                .headers
                .to_ascii_lowercase()
                .contains("authorization: bearer test-fixture-old-access")
        );
        assert!(
            syncs[1]
                .headers
                .to_ascii_lowercase()
                .contains("authorization: bearer test-fixture-new-access")
        );
        let turns: Vec<_> = requests
            .iter()
            .filter(|request| request.path.ends_with("/voip/turnServer"))
            .collect();
        assert_eq!(turns.len(), 2, "TURN should be retried exactly once");
        assert!(
            turns[0]
                .headers
                .to_ascii_lowercase()
                .contains("authorization: bearer test-fixture-old-access")
        );
        assert!(
            turns[1]
                .headers
                .to_ascii_lowercase()
                .contains("authorization: bearer test-fixture-new-access")
        );
    }

    #[test]
    fn sdk_sas_to_device_send_failure_after_keys_exchange_is_terminal_not_done() {
        let keys_exchanged = SasState::KeysExchanged {
            emojis: None,
            decimals: (1, 2, 3),
        };
        assert!(
            confirmation_action(&keys_exchanged, false).unwrap(),
            "keys exchanged requires explicit confirmation send"
        );
        assert!(
            !confirmation_action(&keys_exchanged, true).unwrap(),
            "already delivered confirmation is idempotent"
        );
        for state in [
            SasState::Confirmed,
            SasState::Done {
                verified_devices: Vec::new(),
                verified_identities: Vec::new(),
            },
        ] {
            let error = confirmation_action(&state, false)
                .expect_err("confirmed/done without local delivery must not succeed");
            assert!(matches!(error, SdkError::VerificationDenied(_)));
        }

        // Simulate the SDK mutating to Confirmed before a to-device send
        // failure after keys exchange: the local flow becomes terminal
        // Cancelled, never Done.
        let mut own_confirmation_sent = false;
        let mut terminal_failure = None;
        let send_error = apply_confirmation_result(
            Err(SdkError::Network),
            &mut own_confirmation_sent,
            &mut terminal_failure,
        )
        .expect_err("to-device send failure must surface");
        assert!(matches!(send_error, SdkError::Network));
        assert!(!own_confirmation_sent);
        let reason = terminal_failure.expect("send failure marks terminal state");
        let snapshot = terminal_failure_snapshot("flow-id".to_owned(), &reason);
        assert_eq!(snapshot.phase, VerificationPhase::Cancelled);
        assert_ne!(snapshot.phase, VerificationPhase::Done);
        assert!(
            confirmation_action(&SasState::Confirmed, false).is_err(),
            "subsequent confirm must not treat Confirmed as success"
        );
    }

    #[test]
    fn sdk_sas_premature_or_conflicting_confirm_does_not_poison_flow() {
        let mut terminal_failure = None;
        let error = confirmation_decision(Some(&SasState::Confirmed), false, &mut terminal_failure)
            .expect_err("conflicting confirm must fail");
        assert!(matches!(error, SdkError::VerificationDenied(_)));
        assert!(
            terminal_failure.is_none(),
            "conflicting confirm without delivery failure must not poison the flow"
        );

        let error = confirmation_decision(None, false, &mut terminal_failure)
            .expect_err("premature confirm before SAS exists must fail");
        assert!(matches!(error, SdkError::VerificationUnsupported(_)));
        assert!(
            terminal_failure.is_none(),
            "premature confirm must not poison the flow"
        );

        let keys_exchanged = SasState::KeysExchanged {
            emojis: None,
            decimals: (1, 2, 3),
        };
        assert!(
            confirmation_decision(Some(&keys_exchanged), false, &mut terminal_failure)
                .expect("keys exchange still allows confirmation")
        );
        assert!(terminal_failure.is_none());

        terminal_failure = Some("SAS confirmation could not be delivered".to_owned());
        let error = confirmation_decision(Some(&keys_exchanged), false, &mut terminal_failure)
            .expect_err("existing delivery failure stays terminal");
        assert!(matches!(error, SdkError::VerificationDenied(_)));
    }

    #[test]
    fn directory_refresh_revokes_devices_missing_from_fetch() {
        let mut directory = DeviceDirectory::new();
        let stale = DeviceId::parse("STALE").unwrap();
        let stale_key = DeviceKey::parse("stale-key").unwrap();
        let fresh = DeviceId::parse("FRESH").unwrap();
        let fresh_key = DeviceKey::parse("fresh-key").unwrap();
        directory.update_device(stale.clone(), None, Some(stale_key.clone()), false, false);
        directory.mark_verified(&stale, &stale_key, true).unwrap();
        directory.trust_device(&stale, &stale_key, 1).unwrap();
        assert!(directory.is_approved_with_key(&stale, &stale_key));

        let updates = apply_device_directory_refresh(
            &mut directory,
            &[FetchedDevice {
                device_id: fresh.clone(),
                label: Some("Fresh".into()),
                key: Some(fresh_key.clone()),
                verified: true,
                cross_signed_by_owner: true,
            }],
        );
        assert!(
            updates
                .iter()
                .any(|update| update.device_id.as_ref() == Some(&stale) && update.session_revoked),
            "missing device must yield a revocation update: {updates:?}"
        );
        let record = directory.get(&stale).unwrap();
        assert!(record.session_revoked);
        assert!(!directory.is_approved_with_key(&stale, &stale_key));
        assert!(directory.is_verified_with_key(&fresh, &fresh_key));
        assert!(directory.get(&fresh).unwrap().cross_signed_by_owner);
    }

    #[test]
    fn adapter_directory_refresh_removes_approver_and_revokes_derived_grants() {
        for admin_first in [true, false] {
            let user = UserId::parse("@alice:example.org").unwrap();
            let local = DeviceId::parse("LOCAL").unwrap();
            let admin = DeviceId::parse("ADMIN").unwrap();
            let old_admin_key = DeviceKey::parse("admin-key-old").unwrap();
            let new_admin_key = DeviceKey::parse("admin-key-new").unwrap();
            let peer = DeviceId::parse("PEER").unwrap();
            let peer_key = DeviceKey::parse("peer-key").unwrap();
            let mut adapter = MatrixAdapter::new(
                user,
                local,
                5,
                crate::adapter::EnrollmentConfig::default(),
                Box::new(crate::OsRandom),
            );
            for (id, key) in [(&admin, &old_admin_key), (&peer, &peer_key)] {
                adapter.update_device(id.clone(), None, Some(key.clone()), false, false);
                adapter.directory.mark_verified(id, key, true).unwrap();
            }
            adapter.trust_device(&admin, &old_admin_key, 1).unwrap();
            adapter
                .enrollment
                .add_approver(&adapter.directory, &admin)
                .unwrap();
            adapter
                .directory
                .apply_delegated_grant(
                    &peer,
                    &peer_key,
                    admin.clone(),
                    crate::identity::RequestId::from_bytes([3u8; 16]),
                    2,
                )
                .unwrap();
            assert!(adapter.directory.is_approved_with_key(&peer, &peer_key));
            assert_eq!(adapter.enrollment.list_approvers().len(), 1);

            let admin_fetch = FetchedDevice {
                device_id: admin.clone(),
                label: None,
                key: Some(new_admin_key.clone()),
                verified: true,
                cross_signed_by_owner: false,
            };
            let peer_fetch = FetchedDevice {
                device_id: peer.clone(),
                label: None,
                key: Some(peer_key.clone()),
                verified: true,
                cross_signed_by_owner: false,
            };
            let fetched = if admin_first {
                [admin_fetch, peer_fetch]
            } else {
                [peer_fetch, admin_fetch]
            };
            let updates = apply_device_directory_refresh(&mut adapter.directory, &fetched);
            assert!(
                updates
                    .iter()
                    .any(|update| update.device_id.as_ref() == Some(&admin) && update.key_changed)
            );
            let updates = apply_adapter_device_directory_refresh(&mut adapter, updates);
            assert!(adapter.enrollment.list_approvers().is_empty());
            assert!(!adapter.directory.is_approved_with_key(&peer, &peer_key));
            assert!(
                !adapter
                    .directory
                    .is_approved_with_key(&admin, &new_admin_key)
            );
            assert!(
                updates
                    .iter()
                    .any(|update| update.device_id.as_ref() == Some(&admin) && update.key_changed),
                "admin key change must remain reported for admin_first={admin_first}: {updates:?}"
            );
            let peer_update = updates
                .iter()
                .find(|update| update.device_id.as_ref() == Some(&peer))
                .unwrap_or_else(|| {
                    panic!("peer update missing for admin_first={admin_first}: {updates:?}")
                });
            assert!(
                peer_update.approval_removed,
                "peer must report revoked delegated approval for admin_first={admin_first}: {updates:?}"
            );
            assert!(
                peer_update.cancels_attempts(),
                "peer update must cancel attempts for admin_first={admin_first}: {updates:?}"
            );
            assert!(
                updates
                    .iter()
                    .all(|update| update.epoch == adapter.directory.epoch()),
                "all updates must carry the final epoch for admin_first={admin_first}: {updates:?}"
            );
        }
    }
    fn serve_http_once(response: Vec<u8>) -> std::net::SocketAddr {
        let listener =
            std::net::TcpListener::bind("127.0.0.1:0").expect("bind one-shot test server");
        let addr = listener.local_addr().expect("one-shot address");
        std::thread::spawn(move || {
            if let Ok((mut stream, _)) = listener.accept() {
                use std::io::Read;
                let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
                let mut request = [0u8; 1024];
                let _ = stream.read(&mut request);
                let _ = stream.write_all(&response);
                let _ = stream.flush();
            }
        });
        addr
    }

    #[tokio::test]
    async fn resolve_homeserver_bounds_well_known_response_size() {
        let host = ServerName::parse("example.org").unwrap();
        let json = r#"{"m.homeserver":{"base_url":"https://matrix.example.org"}}"#;
        assert_eq!(
            identity::parse_well_known(&host, json).unwrap().base_url(),
            "https://matrix.example.org"
        );

        let oversized_length = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            MAX_WELL_KNOWN_RESPONSE_BYTES + 1
        );
        let addr = serve_http_once(oversized_length.into_bytes());
        let response = reqwest::Client::new()
            .get(format!("http://{addr}/.well-known/matrix/client"))
            .send()
            .await
            .expect("response headers");
        assert!(matches!(
            read_bounded_well_known_body(response).await,
            Err(SdkError::ResponseTooLarge)
        ));

        let mut header =
            b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nConnection: close\r\n\r\n"
                .to_vec();
        header.extend(vec![b'a'; MAX_WELL_KNOWN_RESPONSE_BYTES + 1]);
        let addr = serve_http_once(header);
        let response = reqwest::Client::new()
            .get(format!("http://{addr}/.well-known/matrix/client"))
            .send()
            .await
            .expect("streaming response");
        assert!(matches!(
            read_bounded_well_known_body(response).await,
            Err(SdkError::ResponseTooLarge)
        ));
    }
}
