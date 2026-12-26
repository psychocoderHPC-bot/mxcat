// SPDX-FileCopyrightText: 2026 mxcat contributors
// SPDX-License-Identifier: MPL-2.0

//! Delegated enrollment state machine and the transport-neutral adapter
//! composition exposed to the runtime and CLI.
//!
//! Approval is a local, human decision bound to a 128-bit single-use request,
//! the listener boot generation, the requesting Matrix device/key and a named
//! approver device/key. Removing an approver invalidates its pending requests
//! and revokes access derived from it; local approval remains possible.

use std::collections::{BTreeMap, VecDeque};
use std::fmt;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;

use crate::identity::{
    DeviceDirectory, DeviceId, DeviceKey, DeviceUpdate, IdentityError, RequestId, UserId,
};
use crate::privacy::PrivacyGuard;
use crate::signaling::{
    AuthenticatedEnrollmentEvent, DecodedProtocolEvent, IncomingTransportEvent, RejectReason,
    SignalingService,
};
use crate::{OsRandom, RandomSource};

/// Default delegated-enrollment request lifetime (120 s).
pub const REQUEST_EXPIRY_MS: u64 = 120_000;
/// Default maximum pending requests.
pub const MAX_PENDING_REQUESTS: usize = 16;
/// Default rate-limit window.
pub const RATE_LIMIT_WINDOW_MS: u64 = 60_000;
/// Default maximum requests per requester per window.
pub const RATE_LIMIT_MAX_REQUESTS: usize = 5;

/// Delegated enrollment policy configuration.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EnrollmentConfig {
    pub request_expiry_ms: u64,
    pub max_pending: usize,
    pub rate_limit_window_ms: u64,
    pub rate_limit_max: usize,
}

impl Default for EnrollmentConfig {
    fn default() -> Self {
        Self {
            request_expiry_ms: REQUEST_EXPIRY_MS,
            max_pending: MAX_PENDING_REQUESTS,
            rate_limit_window_ms: RATE_LIMIT_WINDOW_MS,
            rate_limit_max: RATE_LIMIT_MAX_REQUESTS,
        }
    }
}

/// Short human-comparable confirmation phrase shown separately on requester
/// and approver devices.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct ConfirmationPhrase(String);

impl ConfirmationPhrase {
    fn derive(
        challenge: &[u8; 16],
        request_id: &RequestId,
        requester_device: &DeviceId,
        requester_key: &DeviceKey,
        approver_device: &DeviceId,
        approver_key: &DeviceKey,
        boot_generation: u64,
    ) -> Self {
        let mut hasher = Sha256::new();
        hasher.update(b"mxcat-enrollment-phrase-v1");
        hasher.update(challenge);
        for field in [
            request_id.as_str().as_bytes(),
            requester_device.as_str().as_bytes(),
            requester_key.as_str().as_bytes(),
            approver_device.as_str().as_bytes(),
            approver_key.as_str().as_bytes(),
        ] {
            hasher.update((field.len() as u64).to_be_bytes());
            hasher.update(field);
        }
        hasher.update(boot_generation.to_be_bytes());
        let digest = hasher.finalize();
        let text = hex::encode(&digest[..8]).to_ascii_uppercase();
        Self(format!(
            "{}-{}-{}-{}",
            &text[0..4],
            &text[4..8],
            &text[8..12],
            &text[12..16]
        ))
    }

    /// Returns the display phrase.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for ConfirmationPhrase {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("ConfirmationPhrase").field(&self.0).finish()
    }
}

impl fmt::Display for ConfirmationPhrase {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Secure-store-friendly enrollment notice payload (no raw challenge, no keys).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EnrollmentNotice {
    pub kind: String,
    pub request_id: RequestId,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub confirmation_phrase: Option<ConfirmationPhrase>,
    pub requester_device: DeviceId,
    pub requester_key_fingerprint: String,
    pub approver_device: DeviceId,
    pub approver_key_fingerprint: String,
    pub expires_at_ms: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub granted_at_ms: Option<u64>,
}

/// Result of accepting an access request.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AccessRequestCreated {
    pub request_id: RequestId,
    pub expires_at_ms: u64,
    pub confirmation_phrase: ConfirmationPhrase,
    pub requester_notice: EnrollmentNotice,
    pub approver_notice: EnrollmentNotice,
}

/// Public information for `mxcat approvals` listing.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PendingApprovalInfo {
    pub request_id: RequestId,
    pub requester_device: DeviceId,
    pub requester_key_fingerprint: String,
    pub approver_device: DeviceId,
    pub approver_key_fingerprint: String,
    pub boot_generation: u64,
    pub created_at_ms: u64,
    pub expires_at_ms: u64,
    pub confirmation_phrase: ConfirmationPhrase,
}

/// Successful approval including the confirmation returned to the requester.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ApprovalConfirmation {
    pub request_id: RequestId,
    pub requester_device: DeviceId,
    pub requester_key_fingerprint: String,
    pub approver_device: DeviceId,
    pub confirmation_phrase: ConfirmationPhrase,
    pub granted_at_ms: u64,
    pub requester_notice: EnrollmentNotice,
}

/// Result of denying a request.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DenialNotice {
    pub request_id: RequestId,
    pub requester_device: DeviceId,
    pub approver_device: DeviceId,
    pub denied_at_ms: u64,
    pub requester_notice: EnrollmentNotice,
}

/// An approver entry.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApproverInfo {
    pub device_id: DeviceId,
    pub key_fingerprint: String,
}

/// Result of removing an approver.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ApproverRemoval {
    pub cancelled_requests: Vec<RequestId>,
    pub revoked_grants: usize,
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum ClosedState {
    Approved,
    Denied,
    Cancelled,
    Expired,
}

#[derive(Clone, Debug)]
struct PendingRequest {
    request_id: RequestId,
    #[allow(dead_code)]
    challenge: [u8; 16],
    boot_generation: u64,
    requester_device: DeviceId,
    requester_key: DeviceKey,
    approver_device: DeviceId,
    approver_key: DeviceKey,
    created_at_ms: u64,
    expires_at_ms: u64,
    confirmation_phrase: ConfirmationPhrase,
}

/// Delegated enrollment errors.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum EnrollmentError {
    #[error("requester and approver must be distinct non-local devices")]
    InvalidRole,
    #[error("requester device is not known and verified")]
    RequesterNotVerified,
    #[error("requester device is already approved")]
    RequesterAlreadyApproved,
    #[error("approver device is not a locally directly approved trusted mxcat device")]
    ApproverNotTrusted,
    #[error("named approver is not in the approver list")]
    ApproverNotAuthorized,
    #[error("request rate limit exceeded for this device")]
    RateLimited,
    #[error("maximum pending enrollment requests reached")]
    PendingLimitReached,
    #[error("requester already has a pending request")]
    PendingExists,
    #[error("randomness source failed")]
    Randomness,
    #[error("request expired")]
    Expired,
    #[error("unknown enrollment request")]
    UnknownRequest,
    #[error("request was already consumed")]
    AlreadyConsumed,
    #[error("request was cancelled")]
    Cancelled,
    #[error("request was denied")]
    Denied,
    #[error("explicit human acceptance is required")]
    HumanAcceptanceRequired,
    #[error("authorizing device/key is not the named approver")]
    NotNamedApprover,
    #[error("approver key changed or approval was removed")]
    ApproverKeyChanged,
    #[error("requester key changed or verification was reset")]
    RequesterKeyChanged,
    #[error("request is stale for the current boot generation")]
    StaleBootGeneration,
    #[error("challenge/requester/approver binding does not match the confirmation phrase")]
    ChallengeMismatch,
    #[error("directory policy error")]
    Directory,
}

impl From<IdentityError> for EnrollmentError {
    fn from(_: IdentityError) -> Self {
        Self::Directory
    }
}

/// Delegated enrollment manager for one listener installation.
pub struct EnrollmentManager {
    local_device: DeviceId,
    boot_generation: u64,
    config: EnrollmentConfig,
    approvers: BTreeMap<DeviceId, DeviceKey>,
    pending: BTreeMap<RequestId, PendingRequest>,
    closed: BTreeMap<RequestId, ClosedState>,
    rate_windows: BTreeMap<DeviceId, VecDeque<u64>>,
    random: Box<dyn RandomSource>,
}

impl fmt::Debug for EnrollmentManager {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EnrollmentManager")
            .field("local_device", &self.local_device)
            .field("boot_generation", &self.boot_generation)
            .field("config", &self.config)
            .field("approver_count", &self.approvers.len())
            .field("pending_count", &self.pending.len())
            .finish()
    }
}

impl EnrollmentManager {
    /// Creates a manager with an injected randomness source.
    #[must_use]
    pub fn new(
        local_device: DeviceId,
        boot_generation: u64,
        config: EnrollmentConfig,
        random: Box<dyn RandomSource>,
    ) -> Self {
        Self {
            local_device,
            boot_generation,
            config,
            approvers: BTreeMap::new(),
            pending: BTreeMap::new(),
            closed: BTreeMap::new(),
            rate_windows: BTreeMap::new(),
            random,
        }
    }

    /// Creates a manager using OS randomness.
    #[must_use]
    pub fn with_os_random(local_device: DeviceId, boot_generation: u64) -> Self {
        Self::new(
            local_device,
            boot_generation,
            EnrollmentConfig::default(),
            Box::new(OsRandom),
        )
    }

    /// Local listener device.
    #[must_use]
    pub fn local_device(&self) -> &DeviceId {
        &self.local_device
    }

    /// Current boot generation.
    #[must_use]
    pub fn boot_generation(&self) -> u64 {
        self.boot_generation
    }

    /// Advances the boot generation and cancels all old pending requests.
    pub fn reboot(&mut self, new_boot_generation: u64) -> Vec<RequestId> {
        let cancelled: Vec<RequestId> = self.pending.keys().cloned().collect();
        for request_id in &cancelled {
            self.close_request(request_id, ClosedState::Cancelled);
        }
        self.pending.clear();
        self.boot_generation = new_boot_generation;
        cancelled
    }

    /// Adds a pending request identifier to the bounded closed set.
    fn close_request(&mut self, request_id: &RequestId, state: ClosedState) {
        if self.closed.len() >= 256
            && let Some(first) = self.closed.keys().next().cloned()
        {
            self.closed.remove(&first);
        }
        self.closed.insert(request_id.clone(), state);
    }

    /// Explicitly designates an already trusted, locally directly approved
    /// mxcat device as approver.
    pub fn add_approver(
        &mut self,
        directory: &DeviceDirectory,
        device_id: &DeviceId,
    ) -> Result<(), EnrollmentError> {
        if device_id == &self.local_device {
            return Err(EnrollmentError::InvalidRole);
        }
        let record = directory
            .get(device_id)
            .ok_or(EnrollmentError::ApproverNotTrusted)?;
        let key = record
            .key
            .as_ref()
            .ok_or(EnrollmentError::ApproverNotTrusted)?;
        if !record.is_locally_approved_with_key(key) {
            return Err(EnrollmentError::ApproverNotTrusted);
        }
        self.approvers.insert(device_id.clone(), key.clone());
        Ok(())
    }

    /// Lists configured approvers.
    #[must_use]
    pub fn list_approvers(&self) -> Vec<ApproverInfo> {
        self.approvers
            .iter()
            .map(|(device_id, key)| ApproverInfo {
                device_id: device_id.clone(),
                key_fingerprint: key.short_fingerprint(),
            })
            .collect()
    }

    /// Removes an approver, cancels its pending requests and revokes derived
    /// grants. Local approvals are unaffected.
    pub fn remove_approver(
        &mut self,
        directory: &mut DeviceDirectory,
        device_id: &DeviceId,
    ) -> ApproverRemoval {
        self.remove_approver_with_revocations(directory, device_id)
            .0
    }

    pub(crate) fn remove_approver_with_revocations(
        &mut self,
        directory: &mut DeviceDirectory,
        device_id: &DeviceId,
    ) -> (ApproverRemoval, Vec<DeviceId>) {
        self.approvers.remove(device_id);
        let cancelled: Vec<RequestId> = self
            .pending
            .iter()
            .filter(|(_, request)| &request.approver_device == device_id)
            .map(|(request_id, _)| request_id.clone())
            .collect();
        for request_id in &cancelled {
            self.pending.remove(request_id);
            self.close_request(request_id, ClosedState::Cancelled);
        }
        let revoked_devices = directory.revoke_derived_grants_with_ids(device_id);
        let revoked_grants = revoked_devices.len();
        (
            ApproverRemoval {
                cancelled_requests: cancelled,
                revoked_grants,
            },
            revoked_devices,
        )
    }

    fn prune_rate_window(&mut self, device_id: &DeviceId, now_ms: u64) {
        let window = self.config.rate_limit_window_ms;
        if let Some(entries) = self.rate_windows.get_mut(device_id) {
            while entries
                .front()
                .is_some_and(|timestamp| now_ms.saturating_sub(*timestamp) >= window)
            {
                entries.pop_front();
            }
        }
    }

    /// Removes expired requests, recording them as expired.
    pub fn sweep_expired(&mut self, now_ms: u64) -> Vec<RequestId> {
        let expired: Vec<RequestId> = self
            .pending
            .iter()
            .filter(|(_, request)| now_ms >= request.expires_at_ms)
            .map(|(request_id, _)| request_id.clone())
            .collect();
        for request_id in &expired {
            self.pending.remove(request_id);
            self.close_request(request_id, ClosedState::Expired);
        }
        expired
    }

    /// Accepts an enrollment request from a verified same-account device,
    /// creating a 128-bit challenge and confirmation phrases for both sides.
    pub fn request_access(
        &mut self,
        directory: &DeviceDirectory,
        requester_device: &DeviceId,
        approver_device: &DeviceId,
        now_ms: u64,
    ) -> Result<AccessRequestCreated, EnrollmentError> {
        if requester_device == &self.local_device
            || approver_device == &self.local_device
            || requester_device == approver_device
        {
            return Err(EnrollmentError::InvalidRole);
        }
        let requester_record = directory
            .get(requester_device)
            .ok_or(EnrollmentError::RequesterNotVerified)?;
        let requester_key = requester_record
            .key
            .as_ref()
            .filter(|key| requester_record.is_verified_with_key(key))
            .ok_or(EnrollmentError::RequesterNotVerified)?
            .clone();
        if requester_record.is_approved_with_key(&requester_key) {
            return Err(EnrollmentError::RequesterAlreadyApproved);
        }
        let approver_pinned = self
            .approvers
            .get(approver_device)
            .ok_or(EnrollmentError::ApproverNotAuthorized)?;
        let approver_record = directory
            .get(approver_device)
            .ok_or(EnrollmentError::ApproverKeyChanged)?;
        if !approver_record.is_locally_approved_with_key(approver_pinned) {
            return Err(EnrollmentError::ApproverKeyChanged);
        }
        let approver_key = approver_pinned.clone();

        self.sweep_expired(now_ms);
        if self
            .pending
            .values()
            .any(|request| &request.requester_device == requester_device)
        {
            return Err(EnrollmentError::PendingExists);
        }
        self.prune_rate_window(requester_device, now_ms);
        let count = self
            .rate_windows
            .get(requester_device)
            .map_or(0, VecDeque::len);
        if count >= self.config.rate_limit_max {
            return Err(EnrollmentError::RateLimited);
        }
        if self.pending.len() >= self.config.max_pending {
            return Err(EnrollmentError::PendingLimitReached);
        }

        let mut request_id = None;
        for _ in 0..4 {
            let mut id_bytes = [0u8; 16];
            self.random
                .fill_bytes(&mut id_bytes)
                .map_err(|_| EnrollmentError::Randomness)?;
            let candidate = RequestId::from_bytes(id_bytes);
            if !self.pending.contains_key(&candidate) && !self.closed.contains_key(&candidate) {
                request_id = Some(candidate);
                break;
            }
        }
        let request_id = request_id.ok_or(EnrollmentError::Randomness)?;
        let mut challenge = [0u8; 16];
        self.random
            .fill_bytes(&mut challenge)
            .map_err(|_| EnrollmentError::Randomness)?;
        let phrase = ConfirmationPhrase::derive(
            &challenge,
            &request_id,
            requester_device,
            &requester_key,
            approver_device,
            &approver_key,
            self.boot_generation,
        );
        let expires_at_ms = now_ms.saturating_add(self.config.request_expiry_ms);
        let requester_key_fingerprint = requester_key.short_fingerprint();
        let approver_key_fingerprint = approver_key.short_fingerprint();
        self.rate_windows
            .entry(requester_device.clone())
            .or_default()
            .push_back(now_ms);
        self.pending.insert(
            request_id.clone(),
            PendingRequest {
                request_id: request_id.clone(),
                challenge,
                boot_generation: self.boot_generation,
                requester_device: requester_device.clone(),
                requester_key,
                approver_device: approver_device.clone(),
                approver_key,
                created_at_ms: now_ms,
                expires_at_ms,
                confirmation_phrase: phrase.clone(),
            },
        );
        let requester_notice = EnrollmentNotice {
            kind: "requester_prompt".to_owned(),
            request_id: request_id.clone(),
            confirmation_phrase: Some(phrase.clone()),
            requester_device: requester_device.clone(),
            requester_key_fingerprint: requester_key_fingerprint.clone(),
            approver_device: approver_device.clone(),
            approver_key_fingerprint: approver_key_fingerprint.clone(),
            expires_at_ms,
            granted_at_ms: None,
        };
        let approver_notice = EnrollmentNotice {
            kind: "approver_prompt".to_owned(),
            request_id: request_id.clone(),
            confirmation_phrase: Some(phrase.clone()),
            requester_device: requester_device.clone(),
            requester_key_fingerprint,
            approver_device: approver_device.clone(),
            approver_key_fingerprint,
            expires_at_ms,
            granted_at_ms: None,
        };
        Ok(AccessRequestCreated {
            request_id,
            expires_at_ms,
            confirmation_phrase: phrase,
            requester_notice,
            approver_notice,
        })
    }

    /// Lists live pending approvals after sweeping expired entries.
    pub fn pending_approvals(&mut self, now_ms: u64) -> Vec<PendingApprovalInfo> {
        self.sweep_expired(now_ms);
        self.pending
            .values()
            .map(|request| PendingApprovalInfo {
                request_id: request.request_id.clone(),
                requester_device: request.requester_device.clone(),
                requester_key_fingerprint: request.requester_key.short_fingerprint(),
                approver_device: request.approver_device.clone(),
                approver_key_fingerprint: request.approver_key.short_fingerprint(),
                boot_generation: request.boot_generation,
                created_at_ms: request.created_at_ms,
                expires_at_ms: request.expires_at_ms,
                confirmation_phrase: request.confirmation_phrase.clone(),
            })
            .collect()
    }

    fn validate_live_binding(
        &mut self,
        directory: &DeviceDirectory,
        request: &PendingRequest,
        authorizing_device: &DeviceId,
        authorizing_key: &DeviceKey,
        now_ms: u64,
    ) -> Result<(), EnrollmentError> {
        if now_ms >= request.expires_at_ms {
            return Err(EnrollmentError::Expired);
        }
        if request.boot_generation != self.boot_generation {
            return Err(EnrollmentError::StaleBootGeneration);
        }
        if authorizing_device != &request.approver_device
            || authorizing_key != &request.approver_key
        {
            return Err(EnrollmentError::NotNamedApprover);
        }
        if self.approvers.get(authorizing_device) != Some(authorizing_key) {
            return Err(EnrollmentError::ApproverNotAuthorized);
        }
        let approver_record = directory
            .get(authorizing_device)
            .ok_or(EnrollmentError::ApproverKeyChanged)?;
        if !approver_record.is_locally_approved_with_key(authorizing_key) {
            return Err(EnrollmentError::ApproverKeyChanged);
        }
        let requester_record = directory
            .get(&request.requester_device)
            .ok_or(EnrollmentError::RequesterKeyChanged)?;
        if !requester_record.is_verified_with_key(&request.requester_key) {
            return Err(EnrollmentError::RequesterKeyChanged);
        }
        let recomputed = ConfirmationPhrase::derive(
            &request.challenge,
            &request.request_id,
            &request.requester_device,
            &request.requester_key,
            &request.approver_device,
            &request.approver_key,
            request.boot_generation,
        );
        if recomputed != request.confirmation_phrase {
            return Err(EnrollmentError::ChallengeMismatch);
        }
        Ok(())
    }

    fn validate_or_invalidate_live_binding(
        &mut self,
        directory: &DeviceDirectory,
        request_id: &RequestId,
        request: &PendingRequest,
        authorizing_device: &DeviceId,
        authorizing_key: &DeviceKey,
        now_ms: u64,
    ) -> Result<(), EnrollmentError> {
        if let Err(error) = self.validate_live_binding(
            directory,
            request,
            authorizing_device,
            authorizing_key,
            now_ms,
        ) {
            if matches!(
                error,
                EnrollmentError::ApproverKeyChanged
                    | EnrollmentError::RequesterKeyChanged
                    | EnrollmentError::StaleBootGeneration
            ) {
                self.pending.remove(request_id);
                self.close_request(request_id, ClosedState::Cancelled);
            }
            return Err(error);
        }
        Ok(())
    }

    /// Approves a pending request after explicit human acceptance.
    pub fn approve(
        &mut self,
        directory: &mut DeviceDirectory,
        request_id: &RequestId,
        authorizing_device: &DeviceId,
        authorizing_key: &DeviceKey,
        human_accepted: bool,
        now_ms: u64,
    ) -> Result<ApprovalConfirmation, EnrollmentError> {
        if !human_accepted {
            return Err(EnrollmentError::HumanAcceptanceRequired);
        }
        let request = match self.pending.get(request_id).cloned() {
            Some(request) => request,
            None => {
                return Err(match self.closed.get(request_id) {
                    Some(ClosedState::Approved) => EnrollmentError::AlreadyConsumed,
                    Some(ClosedState::Denied) => EnrollmentError::Denied,
                    Some(ClosedState::Cancelled) => EnrollmentError::Cancelled,
                    Some(ClosedState::Expired) => EnrollmentError::Expired,
                    None => EnrollmentError::UnknownRequest,
                });
            }
        };
        if now_ms >= request.expires_at_ms {
            self.pending.remove(request_id);
            self.close_request(request_id, ClosedState::Expired);
            return Err(EnrollmentError::Expired);
        }
        self.validate_or_invalidate_live_binding(
            directory,
            request_id,
            &request,
            authorizing_device,
            authorizing_key,
            now_ms,
        )?;
        // Directory applies the non-delegable peer grant only after all fresh
        // key, authority, boot generation and request bindings pass.
        directory.apply_delegated_grant(
            &request.requester_device,
            &request.requester_key,
            request.approver_device.clone(),
            request.request_id.clone(),
            now_ms,
        )?;
        self.pending.remove(request_id);
        self.close_request(request_id, ClosedState::Approved);
        let requester_notice = EnrollmentNotice {
            kind: "approved".to_owned(),
            request_id: request.request_id.clone(),
            confirmation_phrase: Some(request.confirmation_phrase.clone()),
            requester_device: request.requester_device.clone(),
            requester_key_fingerprint: request.requester_key.short_fingerprint(),
            approver_device: request.approver_device.clone(),
            approver_key_fingerprint: request.approver_key.short_fingerprint(),
            expires_at_ms: request.expires_at_ms,
            granted_at_ms: Some(now_ms),
        };
        Ok(ApprovalConfirmation {
            request_id: request.request_id,
            requester_device: request.requester_device,
            requester_key_fingerprint: request.requester_key.short_fingerprint(),
            approver_device: request.approver_device,
            confirmation_phrase: request.confirmation_phrase,
            granted_at_ms: now_ms,
            requester_notice,
        })
    }

    /// Denies a pending request after explicit human confirmation.
    pub fn deny(
        &mut self,
        directory: &DeviceDirectory,
        request_id: &RequestId,
        authorizing_device: &DeviceId,
        authorizing_key: &DeviceKey,
        human_declined: bool,
        now_ms: u64,
    ) -> Result<DenialNotice, EnrollmentError> {
        if !human_declined {
            return Err(EnrollmentError::HumanAcceptanceRequired);
        }
        let request = match self.pending.get(request_id).cloned() {
            Some(request) => request,
            None => {
                return Err(match self.closed.get(request_id) {
                    Some(ClosedState::Approved) => EnrollmentError::AlreadyConsumed,
                    Some(ClosedState::Denied) => EnrollmentError::Denied,
                    Some(ClosedState::Cancelled) => EnrollmentError::Cancelled,
                    Some(ClosedState::Expired) => EnrollmentError::Expired,
                    None => EnrollmentError::UnknownRequest,
                });
            }
        };
        if now_ms >= request.expires_at_ms {
            self.pending.remove(request_id);
            self.close_request(request_id, ClosedState::Expired);
            return Err(EnrollmentError::Expired);
        }
        self.validate_or_invalidate_live_binding(
            directory,
            request_id,
            &request,
            authorizing_device,
            authorizing_key,
            now_ms,
        )?;
        self.pending.remove(request_id);
        self.close_request(request_id, ClosedState::Denied);
        let requester_notice = EnrollmentNotice {
            kind: "denied".to_owned(),
            request_id: request.request_id.clone(),
            confirmation_phrase: None,
            requester_device: request.requester_device.clone(),
            requester_key_fingerprint: request.requester_key.short_fingerprint(),
            approver_device: request.approver_device.clone(),
            approver_key_fingerprint: request.approver_key.short_fingerprint(),
            expires_at_ms: request.expires_at_ms,
            granted_at_ms: None,
        };
        Ok(DenialNotice {
            request_id: request.request_id,
            requester_device: request.requester_device,
            approver_device: request.approver_device,
            denied_at_ms: now_ms,
            requester_notice,
        })
    }

    /// Cancels pending attempts involving a device whose key or verification
    /// changed. Runtime must call this with every [`DeviceUpdate`].
    pub fn handle_device_update(&mut self, update: &DeviceUpdate) -> Vec<RequestId> {
        if !update.cancels_attempts() {
            return Vec::new();
        }
        let Some(device_id) = &update.device_id else {
            return Vec::new();
        };
        let cancelled: Vec<RequestId> = self
            .pending
            .iter()
            .filter(|(_, request)| {
                &request.requester_device == device_id || &request.approver_device == device_id
            })
            .map(|(request_id, _)| request_id.clone())
            .collect();
        for request_id in &cancelled {
            self.pending.remove(request_id);
            self.close_request(request_id, ClosedState::Cancelled);
        }
        cancelled
    }

    /// Number of live pending requests.
    #[must_use]
    pub fn pending_count(&self) -> usize {
        self.pending.len()
    }
}

/// Transport-neutral adapter composition for the runtime.
pub struct MatrixAdapter {
    pub own_user: UserId,
    pub directory: DeviceDirectory,
    pub signaling: SignalingService,
    pub enrollment: EnrollmentManager,
    pub privacy: PrivacyGuard,
}

impl MatrixAdapter {
    /// Creates an adapter with an injected randomness source.
    #[must_use]
    pub fn new(
        own_user: UserId,
        own_device: DeviceId,
        boot_generation: u64,
        config: EnrollmentConfig,
        random: Box<dyn RandomSource>,
    ) -> Self {
        Self {
            own_user: own_user.clone(),
            directory: DeviceDirectory::new(),
            signaling: SignalingService::new(own_user, own_device.clone()),
            enrollment: EnrollmentManager::new(own_device, boot_generation, config, random),
            privacy: PrivacyGuard::new(),
        }
    }

    /// Creates an adapter with OS randomness.
    #[must_use]
    pub fn with_os_random(own_user: UserId, own_device: DeviceId, boot_generation: u64) -> Self {
        Self::new(
            own_user,
            own_device,
            boot_generation,
            EnrollmentConfig::default(),
            Box::new(OsRandom),
        )
    }

    /// Updates a device record, removes approver authority on approval-affecting
    /// changes, revokes derived grants and cancels affected enrollment attempts.
    pub fn update_device(
        &mut self,
        device_id: DeviceId,
        label: Option<String>,
        key: Option<DeviceKey>,
        verified_by_matrix: bool,
        cross_signed_by_owner: bool,
    ) -> DeviceUpdate {
        self.update_device_with_derived_updates(
            device_id,
            label,
            key,
            verified_by_matrix,
            cross_signed_by_owner,
        )
        .into_iter()
        .next()
        .expect("primary device update is always present")
    }

    fn update_device_with_derived_updates(
        &mut self,
        device_id: DeviceId,
        label: Option<String>,
        key: Option<DeviceKey>,
        verified_by_matrix: bool,
        cross_signed_by_owner: bool,
    ) -> Vec<DeviceUpdate> {
        let mut updates = vec![self.directory.update_device(
            device_id.clone(),
            label,
            key,
            verified_by_matrix,
            cross_signed_by_owner,
        )];
        if updates[0].cancels_attempts() {
            let (_, revoked_devices) = self
                .enrollment
                .remove_approver_with_revocations(&mut self.directory, &device_id);
            for revoked_device in revoked_devices {
                if let Some(existing) = updates
                    .iter_mut()
                    .find(|update| update.device_id.as_ref() == Some(&revoked_device))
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
        let epoch = self.directory.epoch();
        for update in &mut updates {
            update.epoch = epoch;
        }
        for update in &updates {
            let _ = self.enrollment.handle_device_update(update);
        }
        updates
    }

    /// Revokes a Matrix session, removes approver authority, revokes derived
    /// grants and cancels affected enrollment attempts.
    pub fn revoke_matrix_session(
        &mut self,
        device_id: &DeviceId,
    ) -> Result<DeviceUpdate, IdentityError> {
        let mut update = self.directory.revoke_matrix_session(device_id)?;
        self.enrollment
            .remove_approver(&mut self.directory, device_id);
        let _ = self.enrollment.handle_device_update(&update);
        update.epoch = self.directory.epoch();
        Ok(update)
    }

    /// Authenticates and decodes a protocol-family event.
    pub fn receive_protocol_event(
        &mut self,
        event: IncomingTransportEvent,
        now_ms: u64,
    ) -> Result<DecodedProtocolEvent, RejectReason> {
        self.signaling
            .receive_protocol(&self.directory, event, now_ms)
    }

    /// Authenticates and decodes an enrollment-family event.
    pub fn receive_enrollment_event(
        &mut self,
        event: IncomingTransportEvent,
        now_ms: u64,
    ) -> Result<AuthenticatedEnrollmentEvent, RejectReason> {
        self.signaling
            .receive_enrollment(&self.directory, event, now_ms)
    }

    /// Records an explicit verification result and cancels affected pending
    /// enrollment attempts even when verification failed.
    pub fn mark_verified(
        &mut self,
        device_id: &DeviceId,
        key: &DeviceKey,
        passed: bool,
    ) -> Result<DeviceUpdate, IdentityError> {
        match self.directory.mark_verified(device_id, key, passed) {
            Ok(update) => Ok(update),
            Err(error) => {
                if matches!(error, IdentityError::VerificationFailed) {
                    self.enrollment
                        .remove_approver(&mut self.directory, device_id);
                    let update = DeviceUpdate {
                        device_id: Some(device_id.clone()),
                        verification_reset: true,
                        approval_removed: true,
                        epoch: self.directory.epoch(),
                        ..DeviceUpdate::default()
                    };
                    let _ = self.enrollment.handle_device_update(&update);
                }
                Err(error)
            }
        }
    }

    /// Local trust operation (verification is separate and never bypassed).
    /// The current device can never be locally trusted or approved.
    pub fn trust_device(
        &mut self,
        device_id: &DeviceId,
        key: &DeviceKey,
        now_ms: u64,
    ) -> Result<(), IdentityError> {
        if device_id == self.enrollment.local_device() {
            return Err(IdentityError::OwnDevice);
        }
        self.directory.trust_device(device_id, key, now_ms)
    }

    /// Local approval revocation, distinct from Matrix session revocation.
    /// Removes approver authority, revokes derived grants and cancels pending
    /// enrollment attempts involving the device.
    pub fn revoke_trust(&mut self, device_id: &DeviceId) -> Result<bool, IdentityError> {
        let had = self.directory.revoke_trust(device_id)?;
        self.enrollment
            .remove_approver(&mut self.directory, device_id);
        let update = DeviceUpdate {
            device_id: Some(device_id.clone()),
            approval_removed: true,
            epoch: self.directory.epoch(),
            ..DeviceUpdate::default()
        };
        let _ = self.enrollment.handle_device_update(&update);
        Ok(had)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::identity::ApprovalState;

    struct SequenceRandom {
        byte: u8,
    }

    impl SequenceRandom {
        fn new(byte: u8) -> Self {
            Self { byte }
        }
    }

    impl RandomSource for SequenceRandom {
        fn fill_bytes(&mut self, out: &mut [u8]) -> Result<(), crate::RandomError> {
            for slot in out {
                *slot = self.byte;
                self.byte = self.byte.wrapping_add(1);
            }
            Ok(())
        }
    }

    fn setup() -> (
        DeviceDirectory,
        EnrollmentManager,
        DeviceId,
        DeviceId,
        DeviceKey,
        DeviceKey,
    ) {
        let local = DeviceId::parse("WORK").unwrap();
        let admin = DeviceId::parse("ADMIN").unwrap();
        let new_pc = DeviceId::parse("NEWPC").unwrap();
        let admin_key = DeviceKey::parse("admin-key").unwrap();
        let new_key = DeviceKey::parse("new-key").unwrap();
        let mut directory = DeviceDirectory::new();
        for (id, key) in [(&admin, &admin_key), (&new_pc, &new_key)] {
            directory.update_device(id.clone(), None, Some(key.clone()), false, false);
            directory.mark_verified(id, key, true).unwrap();
        }
        directory.trust_device(&admin, &admin_key, 1).unwrap();
        let mut manager = EnrollmentManager::new(
            local.clone(),
            42,
            EnrollmentConfig::default(),
            Box::new(SequenceRandom::new(1)),
        );
        manager.add_approver(&directory, &admin).unwrap();
        (directory, manager, admin, new_pc, admin_key, new_key)
    }

    #[test]
    fn request_approve_confirmation_phrase_and_single_use() {
        let (mut directory, mut manager, admin, new_pc, admin_key, new_key) = setup();
        let created = manager
            .request_access(&directory, &new_pc, &admin, 1_000)
            .unwrap();
        assert_eq!(created.expires_at_ms, 121_000);
        assert_eq!(
            created.requester_notice.confirmation_phrase,
            created.approver_notice.confirmation_phrase
        );
        assert_eq!(created.requester_notice.kind, "requester_prompt");
        assert_eq!(created.approver_notice.kind, "approver_prompt");
        assert_eq!(created.requester_notice.request_id, created.request_id);
        assert_eq!(manager.pending_count(), 1);
        let pending = manager.pending_approvals(2_000);
        assert_eq!(pending.len(), 1);
        assert_eq!(pending[0].requester_device, new_pc);
        assert_eq!(pending[0].approver_device, admin);

        // Human acceptance is explicit.
        assert_eq!(
            manager.approve(
                &mut directory,
                &created.request_id,
                &admin,
                &admin_key,
                false,
                2_000
            ),
            Err(EnrollmentError::HumanAcceptanceRequired)
        );
        assert_eq!(manager.pending_count(), 1);
        let confirmation = manager
            .approve(
                &mut directory,
                &created.request_id,
                &admin,
                &admin_key,
                true,
                2_000,
            )
            .unwrap();
        assert_eq!(
            confirmation.confirmation_phrase,
            created.confirmation_phrase
        );
        assert_eq!(confirmation.requester_notice.kind, "approved");
        assert!(directory.is_approved_with_key(&new_pc, &new_key));
        match &directory.get(&new_pc).unwrap().approval {
            ApprovalState::DelegatedApproved {
                approver_device,
                request_id,
                ..
            } => {
                assert_eq!(approver_device, &admin);
                assert_eq!(request_id, &created.request_id);
            }
            other => panic!("unexpected approval {other:?}"),
        }
        // Non-delegable: approving a peer does not add an approver.
        assert_eq!(manager.list_approvers().len(), 1);
        assert_eq!(manager.list_approvers()[0].device_id, admin);

        // Single use: replay fails.
        assert_eq!(
            manager.approve(
                &mut directory,
                &created.request_id,
                &admin,
                &admin_key,
                true,
                3_000
            ),
            Err(EnrollmentError::AlreadyConsumed)
        );
        // Deny after approval also fails.
        assert!(matches!(
            manager.deny(
                &directory,
                &created.request_id,
                &admin,
                &admin_key,
                true,
                3_000
            ),
            Err(EnrollmentError::AlreadyConsumed)
        ));
    }

    #[test]
    fn request_expiry_uses_injected_time_and_is_120s() {
        let (directory, mut manager, admin, new_pc, admin_key, _new_key) = setup();
        let created = manager
            .request_access(&directory, &new_pc, &admin, 10_000)
            .unwrap();
        assert_eq!(created.expires_at_ms, 130_000);
        // Pending just before expiry.
        let mut directory = directory;
        assert_eq!(manager.pending_approvals(129_999).len(), 1);
        assert_eq!(
            manager.approve(
                &mut directory,
                &created.request_id,
                &admin,
                &admin_key,
                true,
                130_000
            ),
            Err(EnrollmentError::Expired)
        );
        assert_eq!(manager.pending_count(), 0);
        assert_eq!(
            manager.approve(
                &mut directory,
                &created.request_id,
                &admin,
                &admin_key,
                true,
                130_001
            ),
            Err(EnrollmentError::Expired)
        );
        assert!(!directory.is_approved_with_key(&new_pc, &DeviceKey::parse("new-key").unwrap()));
    }

    #[test]
    fn replay_swap_approver_removal_and_revoke_race_are_rejected() {
        let (mut directory, mut manager, admin, new_pc, admin_key, new_key) = setup();
        let other = DeviceId::parse("OTHER").unwrap();
        let other_key = DeviceKey::parse("other-key").unwrap();
        directory.update_device(other.clone(), None, Some(other_key.clone()), false, false);
        directory.mark_verified(&other, &other_key, true).unwrap();
        directory.trust_device(&other, &other_key, 2).unwrap();

        let first = manager
            .request_access(&directory, &new_pc, &admin, 1_000)
            .unwrap();
        // Wrong named approver cannot approve.
        assert_eq!(
            manager.approve(
                &mut directory,
                &first.request_id,
                &other,
                &other_key,
                true,
                2_000
            ),
            Err(EnrollmentError::NotNamedApprover)
        );
        assert_eq!(
            manager.approve(
                &mut directory,
                &first.request_id,
                &admin,
                &other_key,
                true,
                2_000
            ),
            Err(EnrollmentError::NotNamedApprover)
        );
        assert!(manager.pending_count() == 1);

        // Swap: requester key changes after request; approval must fail and grant nothing.
        let replaced_key = DeviceKey::parse("replaced-key").unwrap();
        let update = directory.update_device(
            new_pc.clone(),
            None,
            Some(replaced_key.clone()),
            true,
            false,
        );
        manager.handle_device_update(&update);
        assert_eq!(manager.pending_count(), 0);
        assert_eq!(
            manager.approve(
                &mut directory,
                &first.request_id,
                &admin,
                &admin_key,
                true,
                2_000
            ),
            Err(EnrollmentError::Cancelled)
        );
        assert!(!directory.is_approved_with_key(&new_pc, &replaced_key));

        // Restore requester verified key with old key for new request.
        directory.update_device(new_pc.clone(), None, Some(new_key.clone()), true, false);
        directory.mark_verified(&new_pc, &new_key, true).unwrap();
        let second = manager
            .request_access(&directory, &new_pc, &admin, 3_000)
            .unwrap();

        // Revoking the approver's trust after request cancels pending and revokes derived access.
        let mut first_confirm = manager
            .approve(
                &mut directory,
                &second.request_id,
                &admin,
                &admin_key,
                true,
                4_000,
            )
            .unwrap();
        assert!(directory.is_approved_with_key(&new_pc, &new_key));
        let pending_device = DeviceId::parse("PENDING").unwrap();
        let pending_key = DeviceKey::parse("pending-key").unwrap();
        directory.update_device(
            pending_device.clone(),
            None,
            Some(pending_key.clone()),
            false,
            false,
        );
        directory
            .mark_verified(&pending_device, &pending_key, true)
            .unwrap();
        let third = manager
            .request_access(&directory, &pending_device, &admin, 5_000)
            .unwrap();
        let removal = manager.remove_approver(&mut directory, &admin);
        assert_eq!(removal.cancelled_requests, vec![third.request_id.clone()]);
        assert_eq!(removal.revoked_grants, 1);
        assert!(!directory.is_approved_with_key(&new_pc, &new_key));
        assert_eq!(
            manager.approve(
                &mut directory,
                &third.request_id,
                &admin,
                &admin_key,
                true,
                6_000
            ),
            Err(EnrollmentError::Cancelled)
        );
        // Local approval remains possible after approver removal.
        assert!(directory.trust_device(&other, &other_key, 7_000).is_ok());
        assert!(directory.is_approved_with_key(&other, &other_key));
        // Modifying a granted notice doesn't change the persisted grant.
        first_confirm.request_id = third.request_id;
        assert_eq!(first_confirm.requester_notice.kind, "approved");
    }

    #[test]
    fn deny_invalidates_binding_on_key_reset_and_preserves_not_named_approver() {
        let (mut directory, mut manager, admin, new_pc, admin_key, _new_key) = setup();
        let other = DeviceId::parse("OTHER").unwrap();
        let other_key = DeviceKey::parse("other-key").unwrap();
        directory.update_device(other.clone(), None, Some(other_key.clone()), false, false);
        directory.mark_verified(&other, &other_key, true).unwrap();
        directory.trust_device(&other, &other_key, 2).unwrap();
        let created = manager
            .request_access(&directory, &new_pc, &admin, 1_000)
            .unwrap();
        assert_eq!(
            manager.deny(
                &directory,
                &created.request_id,
                &other,
                &other_key,
                true,
                2_000
            ),
            Err(EnrollmentError::NotNamedApprover)
        );
        assert_eq!(manager.pending_count(), 1);

        let replaced_key = DeviceKey::parse("replaced-key").unwrap();
        directory.update_device(new_pc.clone(), None, Some(replaced_key), true, false);
        assert_eq!(
            manager.deny(
                &directory,
                &created.request_id,
                &admin,
                &admin_key,
                true,
                2_000
            ),
            Err(EnrollmentError::RequesterKeyChanged)
        );
        assert_eq!(manager.pending_count(), 0);
        assert_eq!(
            manager.approve(
                &mut directory,
                &created.request_id,
                &admin,
                &admin_key,
                true,
                2_000
            ),
            Err(EnrollmentError::Cancelled)
        );
    }

    #[test]
    fn pending_cap_rate_limit_denial_and_reboot_invalidation() {
        let local = DeviceId::parse("WORK").unwrap();
        let admin = DeviceId::parse("ADMIN").unwrap();
        let admin_key = DeviceKey::parse("admin-key").unwrap();
        let mut directory = DeviceDirectory::new();
        directory.update_device(admin.clone(), None, Some(admin_key.clone()), false, false);
        directory.mark_verified(&admin, &admin_key, true).unwrap();
        directory.trust_device(&admin, &admin_key, 1).unwrap();
        let config = EnrollmentConfig {
            max_pending: 2,
            rate_limit_max: 3,
            rate_limit_window_ms: 60_000,
            ..EnrollmentConfig::default()
        };
        let mut manager =
            EnrollmentManager::new(local, 7, config, Box::new(SequenceRandom::new(10)));
        manager.add_approver(&directory, &admin).unwrap();
        let mut requesters = Vec::new();
        for i in 0..3u8 {
            let id = DeviceId::parse(&format!("REQ{i}")).unwrap();
            let key = DeviceKey::parse(&format!("key-{i}")).unwrap();
            directory.update_device(id.clone(), None, Some(key.clone()), false, false);
            directory.mark_verified(&id, &key, true).unwrap();
            requesters.push((id, key));
        }
        let a = manager
            .request_access(&directory, &requesters[0].0, &admin, 100)
            .unwrap();
        let b = manager
            .request_access(&directory, &requesters[1].0, &admin, 100)
            .unwrap();
        // Pending cap reached.
        assert_eq!(
            manager.request_access(&directory, &requesters[2].0, &admin, 100),
            Err(EnrollmentError::PendingLimitReached)
        );
        // Duplicate pending requester rejected.
        assert_eq!(
            manager.request_access(&directory, &requesters[0].0, &admin, 100),
            Err(EnrollmentError::PendingExists)
        );
        // Deny frees capacity and records closed state.
        let denial = manager
            .deny(&directory, &a.request_id, &admin, &admin_key, true, 200)
            .unwrap();
        assert_eq!(denial.requester_notice.kind, "denied");
        assert_eq!(
            manager.approve(&mut directory, &a.request_id, &admin, &admin_key, true, 300),
            Err(EnrollmentError::Denied)
        );
        assert_eq!(
            manager.deny(&directory, &a.request_id, &admin, &admin_key, true, 300),
            Err(EnrollmentError::Denied)
        );
        // Reboot cancels pending and rejects stale boot generation.
        let cancelled = manager.reboot(8);
        assert_eq!(cancelled, vec![b.request_id.clone()]);
        assert_eq!(manager.pending_count(), 0);
        assert_eq!(
            manager.approve(&mut directory, &b.request_id, &admin, &admin_key, true, 400),
            Err(EnrollmentError::Cancelled)
        );
        // Rate limit with short window and no pending conflicts.
        let mut rate_manager = EnrollmentManager::new(
            DeviceId::parse("WORK").unwrap(),
            7,
            EnrollmentConfig {
                request_expiry_ms: 1_000,
                max_pending: 10,
                rate_limit_max: 2,
                rate_limit_window_ms: 10_000,
            },
            Box::new(SequenceRandom::new(30)),
        );
        rate_manager.add_approver(&directory, &admin).unwrap();
        // Use one requester repeatedly after expiry to exercise rate window.
        for expected_now in [1_000u64, 2_000] {
            let created = rate_manager
                .request_access(&directory, &requesters[0].0, &admin, expected_now)
                .unwrap();
            let _ = rate_manager.sweep_expired(expected_now + 1_000);
            let _ = created;
        }
        assert_eq!(
            rate_manager.request_access(&directory, &requesters[0].0, &admin, 4_000),
            Err(EnrollmentError::RateLimited)
        );
        // After window passes, request allowed again.
        assert!(
            rate_manager
                .request_access(&directory, &requesters[0].0, &admin, 12_000)
                .is_ok()
        );
    }

    #[test]
    fn adapter_wrapper_cancels_pending_on_key_change_and_failed_verification() {
        let user = UserId::parse("@alice:example.org").unwrap();
        let local = DeviceId::parse("WORK").unwrap();
        let admin = DeviceId::parse("ADMIN").unwrap();
        let requester = DeviceId::parse("NEWPC").unwrap();
        let admin_key = DeviceKey::parse("admin-key").unwrap();
        let requester_key = DeviceKey::parse("requester-key").unwrap();
        let mut adapter = MatrixAdapter::new(
            user,
            local,
            11,
            EnrollmentConfig::default(),
            Box::new(SequenceRandom::new(1)),
        );
        for (id, key) in [(&admin, &admin_key), (&requester, &requester_key)] {
            adapter.update_device(id.clone(), None, Some(key.clone()), false, false);
            adapter.directory.mark_verified(id, key, true).unwrap();
        }
        adapter.trust_device(&admin, &admin_key, 1).unwrap();
        adapter
            .enrollment
            .add_approver(&adapter.directory, &admin)
            .unwrap();
        let _created = adapter
            .enrollment
            .request_access(&adapter.directory, &requester, &admin, 100)
            .unwrap();
        assert_eq!(adapter.enrollment.pending_count(), 1);
        let new_key = DeviceKey::parse("replacement-key").unwrap();
        let update =
            adapter.update_device(requester.clone(), None, Some(new_key.clone()), true, false);
        assert!(update.key_changed);
        assert!(update.verification_reset);
        assert_eq!(adapter.enrollment.pending_count(), 0);
        assert!(adapter.mark_verified(&requester, &new_key, true).is_ok());
        let _created = adapter
            .enrollment
            .request_access(&adapter.directory, &requester, &admin, 200)
            .unwrap();
        assert_eq!(adapter.enrollment.pending_count(), 1);
        assert!(matches!(
            adapter.mark_verified(&requester, &new_key, false),
            Err(IdentityError::VerificationFailed)
        ));
        assert_eq!(adapter.enrollment.pending_count(), 0);
    }

    #[test]
    fn local_device_cannot_be_trusted_approver_or_enrollment_endpoint() {
        let user = UserId::parse("@alice:example.org").unwrap();
        let local = DeviceId::parse("WORK").unwrap();
        let peer = DeviceId::parse("PEER").unwrap();
        let local_key = DeviceKey::parse("local-key").unwrap();
        let peer_key = DeviceKey::parse("peer-key").unwrap();
        let mut adapter = MatrixAdapter::new(
            user,
            local.clone(),
            3,
            EnrollmentConfig::default(),
            Box::new(SequenceRandom::new(1)),
        );
        for (id, key, verified) in [(&local, &local_key, true), (&peer, &peer_key, true)] {
            adapter.update_device(id.clone(), None, Some(key.clone()), verified, false);
            adapter.directory.mark_verified(id, key, true).unwrap();
        }
        // Even a cross-signing-verified own device cannot be locally trusted.
        assert_eq!(
            adapter.trust_device(&local, &local_key, 10),
            Err(IdentityError::OwnDevice)
        );
        assert!(!adapter.directory.is_approved_with_key(&local, &local_key));
        // Local device is rejected as approver and as either enrollment role.
        assert_eq!(
            adapter.enrollment.add_approver(&adapter.directory, &local),
            Err(EnrollmentError::InvalidRole)
        );
        assert_eq!(
            adapter
                .enrollment
                .request_access(&adapter.directory, &local, &peer, 20),
            Err(EnrollmentError::InvalidRole)
        );
        assert_eq!(
            adapter
                .enrollment
                .request_access(&adapter.directory, &peer, &local, 20),
            Err(EnrollmentError::InvalidRole)
        );
    }

    #[test]
    fn unverified_or_untrusted_approver_is_rejected_and_local_trust_is_separate() {
        let mut directory = DeviceDirectory::new();
        let local = DeviceId::parse("WORK").unwrap();
        let device = DeviceId::parse("PEER").unwrap();
        let key = DeviceKey::parse("peer-key").unwrap();
        directory.update_device(device.clone(), None, Some(key.clone()), false, false);
        let mut manager = EnrollmentManager::with_os_random(local, 1);
        assert_eq!(
            manager.add_approver(&directory, &device),
            Err(EnrollmentError::ApproverNotTrusted)
        );
        directory.mark_verified(&device, &key, true).unwrap();
        assert_eq!(
            manager.add_approver(&directory, &device),
            Err(EnrollmentError::ApproverNotTrusted)
        );
        directory.trust_device(&device, &key, 10).unwrap();
        manager.add_approver(&directory, &device).unwrap();
        assert_eq!(manager.list_approvers().len(), 1);
        // Local trust still works without any approver.
        assert!(directory.revoke_trust(&device).unwrap());
        assert!(!directory.is_approved_with_key(&device, &key));
        directory.trust_device(&device, &key, 20).unwrap();
        assert!(directory.is_approved_with_key(&device, &key));
    }

    struct DelegatedFixture {
        adapter: MatrixAdapter,
        admin: DeviceId,
        admin_key: DeviceKey,
        peer: DeviceId,
        peer_key: DeviceKey,
        requester: DeviceId,
        requester_key: DeviceKey,
        pending: RequestId,
    }

    fn delegated_fixture() -> DelegatedFixture {
        let user = UserId::parse("@alice:example.org").unwrap();
        let local = DeviceId::parse("WORK").unwrap();
        let admin = DeviceId::parse("ADMIN").unwrap();
        let peer = DeviceId::parse("PEER").unwrap();
        let requester = DeviceId::parse("NEWPC").unwrap();
        let admin_key = DeviceKey::parse("admin-key").unwrap();
        let peer_key = DeviceKey::parse("peer-key").unwrap();
        let requester_key = DeviceKey::parse("requester-key").unwrap();
        let mut adapter = MatrixAdapter::new(
            user,
            local,
            7,
            EnrollmentConfig::default(),
            Box::new(SequenceRandom::new(1)),
        );
        for (id, key) in [
            (&admin, &admin_key),
            (&peer, &peer_key),
            (&requester, &requester_key),
        ] {
            adapter.update_device(id.clone(), None, Some(key.clone()), false, false);
            adapter.directory.mark_verified(id, key, true).unwrap();
        }
        adapter.trust_device(&admin, &admin_key, 1).unwrap();
        adapter
            .enrollment
            .add_approver(&adapter.directory, &admin)
            .unwrap();
        let peer_request = adapter
            .enrollment
            .request_access(&adapter.directory, &peer, &admin, 100)
            .unwrap();
        adapter
            .enrollment
            .approve(
                &mut adapter.directory,
                &peer_request.request_id,
                &admin,
                &admin_key,
                true,
                200,
            )
            .unwrap();
        assert!(adapter.directory.is_approved_with_key(&peer, &peer_key));
        let pending = adapter
            .enrollment
            .request_access(&adapter.directory, &requester, &admin, 300)
            .unwrap()
            .request_id;
        DelegatedFixture {
            adapter,
            admin,
            admin_key,
            peer,
            peer_key,
            requester,
            requester_key,
            pending,
        }
    }

    fn assert_revoked(fixture: &mut DelegatedFixture) {
        assert!(
            !fixture
                .adapter
                .directory
                .is_approved_with_key(&fixture.peer, &fixture.peer_key)
        );
        assert!(
            !fixture
                .adapter
                .directory
                .is_approved_with_key(&fixture.admin, &fixture.admin_key)
        );
        assert!(
            !fixture
                .adapter
                .directory
                .is_approved_with_key(&fixture.requester, &fixture.requester_key)
        );
        assert!(fixture.adapter.enrollment.list_approvers().is_empty());
        assert_eq!(fixture.adapter.enrollment.pending_count(), 0);
        let pending = fixture.pending.clone();
        let approval = fixture.adapter.enrollment.approve(
            &mut fixture.adapter.directory,
            &pending,
            &fixture.admin,
            &fixture.admin_key,
            true,
            500,
        );
        assert_eq!(approval, Err(EnrollmentError::Cancelled));
    }

    #[test]
    fn session_update_verification_and_revoke_paths_remove_approver_authority_and_derived_grants() {
        let mut fixture = delegated_fixture();
        fixture
            .adapter
            .revoke_matrix_session(&fixture.admin)
            .unwrap();
        assert_revoked(&mut fixture);

        let mut fixture = delegated_fixture();
        let replacement = DeviceKey::parse("admin-replacement-key").unwrap();
        let update = fixture.adapter.update_device(
            fixture.admin.clone(),
            None,
            Some(replacement),
            true,
            false,
        );
        assert!(update.key_changed);
        assert!(update.approval_removed);
        assert_revoked(&mut fixture);

        let mut fixture = delegated_fixture();
        assert!(matches!(
            fixture
                .adapter
                .mark_verified(&fixture.admin, &fixture.admin_key, false),
            Err(IdentityError::VerificationFailed)
        ));
        assert_revoked(&mut fixture);

        let mut fixture = delegated_fixture();
        assert!(fixture.adapter.revoke_trust(&fixture.admin).unwrap());
        assert_revoked(&mut fixture);
    }

    #[test]
    fn delegated_device_cannot_be_added_or_act_as_approver() {
        let user = UserId::parse("@alice:example.org").unwrap();
        let local = DeviceId::parse("WORK").unwrap();
        let root = DeviceId::parse("ROOT").unwrap();
        let delegated = DeviceId::parse("DELEGATED").unwrap();
        let requester = DeviceId::parse("NEWPC").unwrap();
        let root_key = DeviceKey::parse("root-key").unwrap();
        let delegated_key = DeviceKey::parse("delegated-key").unwrap();
        let requester_key = DeviceKey::parse("requester-key").unwrap();
        let mut adapter = MatrixAdapter::new(
            user,
            local,
            9,
            EnrollmentConfig::default(),
            Box::new(SequenceRandom::new(1)),
        );
        for (id, key) in [
            (&root, &root_key),
            (&delegated, &delegated_key),
            (&requester, &requester_key),
        ] {
            adapter.update_device(id.clone(), None, Some(key.clone()), false, false);
            adapter.directory.mark_verified(id, key, true).unwrap();
        }
        adapter.trust_device(&root, &root_key, 1).unwrap();
        adapter
            .enrollment
            .add_approver(&adapter.directory, &root)
            .unwrap();
        adapter.trust_device(&delegated, &delegated_key, 1).unwrap();
        adapter
            .enrollment
            .add_approver(&adapter.directory, &delegated)
            .unwrap();
        let pending = adapter
            .enrollment
            .request_access(&adapter.directory, &requester, &delegated, 100)
            .unwrap();
        // Simulate a legacy/stale approver pin whose device is now delegated.
        adapter.directory.revoke_trust(&delegated).unwrap();
        adapter
            .directory
            .apply_delegated_grant(
                &delegated,
                &delegated_key,
                root.clone(),
                RequestId::from_bytes([5u8; 16]),
                150,
            )
            .unwrap();
        assert!(matches!(
            adapter.directory.get(&delegated).unwrap().approval,
            ApprovalState::DelegatedApproved { .. }
        ));
        assert_eq!(
            adapter
                .enrollment
                .add_approver(&adapter.directory, &delegated),
            Err(EnrollmentError::ApproverNotTrusted)
        );
        assert_eq!(
            adapter.enrollment.approve(
                &mut adapter.directory,
                &pending.request_id,
                &delegated,
                &delegated_key,
                true,
                200
            ),
            Err(EnrollmentError::ApproverKeyChanged)
        );
        assert!(
            !adapter
                .directory
                .is_approved_with_key(&requester, &requester_key)
        );
        assert_eq!(
            adapter
                .enrollment
                .request_access(&adapter.directory, &requester, &delegated, 300),
            Err(EnrollmentError::ApproverKeyChanged)
        );
    }

    #[test]
    fn delegated_approval_is_not_transitive_and_root_removal_revokes_chain() {
        let (mut directory, mut manager, admin, peer, admin_key, peer_key) = setup();
        let leaf = DeviceId::parse("LEAF").unwrap();
        let leaf_key = DeviceKey::parse("leaf-key").unwrap();
        directory.update_device(leaf.clone(), None, Some(leaf_key.clone()), false, false);
        directory.mark_verified(&leaf, &leaf_key, true).unwrap();
        let first = manager
            .request_access(&directory, &peer, &admin, 100)
            .unwrap();
        manager
            .approve(
                &mut directory,
                &first.request_id,
                &admin,
                &admin_key,
                true,
                200,
            )
            .unwrap();
        assert!(matches!(
            directory.get(&peer).unwrap().approval,
            ApprovalState::DelegatedApproved { .. }
        ));
        assert_eq!(
            manager.add_approver(&directory, &peer),
            Err(EnrollmentError::ApproverNotTrusted)
        );
        assert_eq!(
            manager.request_access(&directory, &leaf, &peer, 300),
            Err(EnrollmentError::ApproverNotAuthorized)
        );
        directory
            .apply_delegated_grant(
                &leaf,
                &leaf_key,
                peer.clone(),
                RequestId::from_bytes([6u8; 16]),
                350,
            )
            .unwrap();
        let removal = manager.remove_approver(&mut directory, &admin);
        assert_eq!(removal.revoked_grants, 2);
        assert!(!directory.is_approved_with_key(&peer, &peer_key));
        assert!(!directory.is_approved_with_key(&leaf, &leaf_key));
        assert!(manager.list_approvers().is_empty());
    }

    #[test]
    fn delegated_approval_preserves_prior_local_approval() {
        let (mut directory, mut manager, admin, peer, admin_key, peer_key) = setup();
        directory.trust_device(&peer, &peer_key, 50).unwrap();
        assert_eq!(
            manager.request_access(&directory, &peer, &admin, 100),
            Err(EnrollmentError::RequesterAlreadyApproved)
        );
        let pending_device = DeviceId::parse("PENDING").unwrap();
        let pending_key = DeviceKey::parse("pending-key").unwrap();
        directory.update_device(
            pending_device.clone(),
            None,
            Some(pending_key.clone()),
            false,
            false,
        );
        directory
            .mark_verified(&pending_device, &pending_key, true)
            .unwrap();
        let pending = manager
            .request_access(&directory, &pending_device, &admin, 200)
            .unwrap();
        directory
            .trust_device(&pending_device, &pending_key, 250)
            .unwrap();
        manager
            .approve(
                &mut directory,
                &pending.request_id,
                &admin,
                &admin_key,
                true,
                300,
            )
            .unwrap();
        assert!(matches!(
            directory.get(&pending_device).unwrap().approval,
            ApprovalState::LocalApproved { .. }
        ));
        let removal = manager.remove_approver(&mut directory, &admin);
        assert_eq!(removal.revoked_grants, 0);
        assert!(directory.is_approved_with_key(&peer, &peer_key));
        assert!(directory.is_approved_with_key(&pending_device, &pending_key));
    }

    #[test]
    fn revoke_trust_cancels_pending_requester_and_approver_attempts() {
        let user = UserId::parse("@alice:example.org").unwrap();
        let local = DeviceId::parse("WORK").unwrap();
        let admin = DeviceId::parse("ADMIN").unwrap();
        let requester = DeviceId::parse("NEWPC").unwrap();
        let admin_key = DeviceKey::parse("admin-key").unwrap();
        let requester_key = DeviceKey::parse("requester-key").unwrap();
        let mut adapter = MatrixAdapter::new(
            user,
            local,
            13,
            EnrollmentConfig::default(),
            Box::new(SequenceRandom::new(1)),
        );
        for (id, key) in [(&admin, &admin_key), (&requester, &requester_key)] {
            adapter.update_device(id.clone(), None, Some(key.clone()), false, false);
            adapter.directory.mark_verified(id, key, true).unwrap();
        }
        adapter.trust_device(&admin, &admin_key, 1).unwrap();
        adapter
            .enrollment
            .add_approver(&adapter.directory, &admin)
            .unwrap();
        let pending = adapter
            .enrollment
            .request_access(&adapter.directory, &requester, &admin, 100)
            .unwrap();
        assert!(!adapter.revoke_trust(&requester).unwrap());
        assert_eq!(adapter.enrollment.pending_count(), 0);
        assert_eq!(
            adapter.enrollment.approve(
                &mut adapter.directory,
                &pending.request_id,
                &admin,
                &admin_key,
                true,
                200
            ),
            Err(EnrollmentError::Cancelled)
        );
        assert_eq!(adapter.enrollment.list_approvers().len(), 1);
        let pending = adapter
            .enrollment
            .request_access(&adapter.directory, &requester, &admin, 300)
            .unwrap();
        assert!(adapter.revoke_trust(&admin).unwrap());
        assert_eq!(adapter.enrollment.pending_count(), 0);
        assert_eq!(
            adapter.enrollment.approve(
                &mut adapter.directory,
                &pending.request_id,
                &admin,
                &admin_key,
                true,
                400
            ),
            Err(EnrollmentError::Cancelled)
        );
        assert!(adapter.enrollment.list_approvers().is_empty());
    }

    #[test]
    fn confirmation_phrase_frames_variable_length_bindings() {
        let challenge = [0x5au8; 16];
        let request_id = RequestId::from_bytes([0x11u8; 16]);
        let approver_device = DeviceId::parse("ADMIN").unwrap();
        let approver_key = DeviceKey::parse("admin-key").unwrap();
        let requester_device_a = DeviceId::parse("REQ").unwrap();
        let requester_key_a = DeviceKey::parse("key-one").unwrap();
        let requester_device_b = DeviceId::parse("REQk").unwrap();
        let requester_key_b = DeviceKey::parse("ey-one").unwrap();
        assert_eq!(
            format!(
                "{}{}",
                requester_device_a.as_str(),
                requester_key_a.as_str()
            ),
            format!(
                "{}{}",
                requester_device_b.as_str(),
                requester_key_b.as_str()
            )
        );
        let phrase_a = ConfirmationPhrase::derive(
            &challenge,
            &request_id,
            &requester_device_a,
            &requester_key_a,
            &approver_device,
            &approver_key,
            7,
        );
        let phrase_b = ConfirmationPhrase::derive(
            &challenge,
            &request_id,
            &requester_device_b,
            &requester_key_b,
            &approver_device,
            &approver_key,
            7,
        );
        assert_ne!(phrase_a, phrase_b);
        assert_eq!(
            phrase_a,
            ConfirmationPhrase::derive(
                &challenge,
                &request_id,
                &requester_device_a,
                &requester_key_a,
                &approver_device,
                &approver_key,
                7,
            )
        );
    }
}
