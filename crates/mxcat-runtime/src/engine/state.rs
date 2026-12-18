// SPDX-FileCopyrightText: 2026 mxcat contributors
// SPDX-License-Identifier: MPL-2.0

//! Restored runtime profile state and local approval/enrollment bookkeeping.

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use mxcat_matrix::adapter::MatrixAdapter;
use mxcat_matrix::identity::{
    DeviceDirectory, DeviceId as MatrixDeviceId, DeviceKey, RequestId as MatrixRequestId, UserId,
    VerificationState,
};
use sha2::{Digest, Sha256};

use super::backend::{DirectoryDevice, OwnIdentity};
use super::proto::random_hex_16;
use super::{EngineError, proto::now_ms};
use crate::ipc::ApprovalRequestInfo;
use crate::store::{
    ApprovalState, ApprovedDevice, ApproverRecord, AuditDecision, AuditLog, AuditRecord,
    DeviceTrustRecord, DeviceTrustState, RestoredState, ServicePolicyRecord, ServicePolicyState,
    StoredCredentials,
};

/// Maximum pending delegated enrollment requests.
pub const MAX_PENDING_APPROVALS: usize = 16;
/// Enrollment request expiry (120 s).
pub const ENROLLMENT_EXPIRY_MS: u64 = 120_000;
/// Rate limit window for enrollment requests (60 s).
pub const ENROLLMENT_RATE_WINDOW_MS: u64 = 60_000;
/// Maximum enrollment requests per requester per window.
pub const ENROLLMENT_RATE_MAX: usize = 5;
/// Minimum authenticated enrollment-message deduplication window (2 minutes).
pub const ENROLLMENT_DEDUP_MS: u64 = 120_000;
/// Bounded enrollment deduplication cache capacity.
pub const ENROLLMENT_DEDUP_CAPACITY: usize = 2048;
/// Bounded closed-request memory for single-use decisions.
pub const CLOSED_REQUEST_CAPACITY: usize = 256;

/// One pending delegated-enrollment request or prompt on this profile.
#[derive(Debug, Clone)]
pub struct PendingApproval {
    /// Request identifier (32 lowercase hex).
    pub request_id: String,
    /// Requesting device id.
    pub requester_device: String,
    /// Requesting device key token.
    pub requester_key: String,
    /// Short fingerprint of the requester key.
    pub requester_key_fingerprint: String,
    /// Named approver device id.
    pub approver_device: String,
    /// Pinned short fingerprint of the named approver key.
    pub approver_key_fingerprint: String,
    /// Listener device that owns this request/confirmation.
    pub listener_device: String,
    /// Random 128-bit challenge identifier.
    pub challenge: String,
    /// Human-comparable confirmation phrase.
    pub confirmation_phrase: String,
    /// Listener boot generation binding.
    pub boot_generation: u64,
    /// Creation wall time.
    pub created_at_ms: u64,
    /// Expiry wall time.
    pub expires_at_ms: u64,
}

impl PendingApproval {
    /// Build a bounded audit record carrying only identifiers and decision
    /// metadata (never keys, tokens, SDP or payload bytes).
    pub fn audit_record(
        &self,
        timestamp_ms: u64,
        actor_device: &str,
        decision: crate::store::AuditDecision,
    ) -> AuditRecord {
        AuditRecord {
            timestamp_ms,
            actor_device: actor_device.to_owned(),
            decision,
            request_id: Some(self.request_id.clone()),
            challenge_id: Some(self.challenge.clone()),
            requester_device: Some(self.requester_device.clone()),
            approver_device: Some(self.approver_device.clone()),
            listener_device: Some(self.listener_device.clone()),
            boot_generation: Some(self.boot_generation),
        }
    }
}

/// Result of applying a Matrix trust refresh change to local state.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TrustChangeOutcome {
    /// All devices whose live sessions/attempts must be revoked, including
    /// affected devices and derived grants removed with a lost approver.
    pub revoked_devices: Vec<String>,
    /// Whether persisted approval state changed.
    pub approvals_changed: bool,
    /// Whether audit entries were recorded for cancellations/revocations.
    pub audit_changed: bool,
}

/// Restored credentials, approvals, policies and live local bindings.
pub struct AuthState {
    /// Restored profile credentials.
    pub credentials: Option<StoredCredentials>,
    /// Restored local approvals and approvers.
    pub approvals: ApprovalState,
    /// Restored service policy metadata.
    pub policies: ServicePolicyState,
    /// Persisted device key/verification continuity and Reset markers.
    pub device_trust: DeviceTrustState,
    /// Latest backend device directory snapshot.
    pub devices: BTreeMap<String, DirectoryDevice>,
    /// mxcat-matrix policy device directory adapter.
    pub adapter: Option<MatrixAdapter>,
    /// Boot generation used for enrollment binding.
    pub boot_generation: u64,
    /// Live backend identity when available.
    pub own_identity: Option<OwnIdentity>,
    /// Pending enrollment requests awaiting approval or decision.
    pub pending_requests: BTreeMap<String, PendingApproval>,
    /// Confirmation prompts received by a requester after a challenge.
    pub requester_prompts: BTreeMap<String, PendingApproval>,
    /// Bounded single-use decision memory (request id -> terminal label).
    pub closed_requests: BTreeMap<String, String>,
    /// Bounded durable enrollment/approval/revoke audit log.
    pub audit_log: AuditLog,
    /// Per-requester enrollment rate windows.
    enrollment_rates: BTreeMap<String, VecDeque<u64>>,
    /// Bounded authenticated enrollment message dedup cache.
    enrollment_seen: BTreeMap<(String, String, String), u64>,
    /// Outgoing access request message ids mapped to their target device.
    pub outgoing_requests: BTreeMap<String, String>,
    /// Last restored or refreshed device error, for diagnostics only.
    pub restore_complete: bool,
    /// Monotonic generation bumped on any trust-relevant directory,
    /// verification or approval mutation. Commands capture this with a
    /// directory snapshot and re-check it under the approval gate before
    /// applying a stale snapshot.
    pub trust_epoch: u64,
    /// Whether `device_trust` changed since the last successful persistence.
    device_trust_dirty: bool,
}

impl Default for AuthState {
    fn default() -> Self {
        Self::new()
    }
}

impl AuthState {
    /// Empty state before restore.
    pub fn new() -> Self {
        Self {
            credentials: None,
            approvals: ApprovalState::empty(),
            policies: ServicePolicyState::empty(),
            device_trust: DeviceTrustState::empty(),
            devices: BTreeMap::new(),
            adapter: None,
            boot_generation: now_ms().max(1),
            own_identity: None,
            pending_requests: BTreeMap::new(),
            requester_prompts: BTreeMap::new(),
            closed_requests: BTreeMap::new(),
            audit_log: AuditLog::empty(),
            enrollment_rates: BTreeMap::new(),
            enrollment_seen: BTreeMap::new(),
            outgoing_requests: BTreeMap::new(),
            restore_complete: false,
            trust_epoch: 0,
            device_trust_dirty: false,
        }
    }

    /// Advance the trust-state generation after a trust-relevant mutation.
    pub fn bump_trust_epoch(&mut self) {
        self.trust_epoch = self.trust_epoch.wrapping_add(1);
    }

    /// Validate and install state restored from the profile store.
    ///
    /// Sessions and jobs are deliberately absent: a restart restores
    /// credentials, approvals and policies only, never stale ownership.
    pub fn restore(&mut self, state: RestoredState) -> Result<(), EngineError> {
        if let Some(credentials) = &state.credentials {
            credentials.validate().map_err(EngineError::Storage)?;
        }
        state.approvals.validate().map_err(EngineError::Storage)?;
        state.policies.validate().map_err(|err| {
            if err == crate::store::StoreError::UnsupportedPolicy
                || matches!(err, crate::store::StoreError::UnsupportedPolicy)
            {
                EngineError::AuthUnsupported(
                    "stored authorization policy uses an unsupported TOTP/unknown method".into(),
                )
            } else {
                EngineError::Storage(err)
            }
        })?;
        state.audit_log.validate().map_err(EngineError::Storage)?;
        state
            .device_trust
            .validate()
            .map_err(EngineError::Storage)?;
        self.credentials = state.credentials;
        self.approvals = state.approvals;
        self.policies = state.policies;
        self.audit_log = state.audit_log;
        self.device_trust = state.device_trust;
        self.device_trust_dirty = false;
        // A persisted verification reset already revoked implicit trust for
        // that device; fail closed even if a stale approval record survived.
        let reset_ids: BTreeSet<String> = self
            .device_trust
            .devices
            .iter()
            .filter(|record| record.verification_reset)
            .map(|record| record.device_id.clone())
            .collect();
        self.approvals.approved_devices.retain(|device| {
            !reset_ids.contains(&device.device_id)
                && !device
                    .delegated_by
                    .as_ref()
                    .is_some_and(|approver| reset_ids.contains(approver))
        });
        self.approvals
            .approvers
            .retain(|approver| !reset_ids.contains(&approver.device_id));
        self.devices.clear();
        self.adapter = None;
        self.pending_requests.clear();
        self.requester_prompts.clear();
        self.closed_requests.clear();
        self.enrollment_rates.clear();
        self.enrollment_seen.clear();
        self.outgoing_requests.clear();
        self.boot_generation = now_ms().max(1);
        self.own_identity = None;
        self.bump_trust_epoch();
        self.restore_complete = true;
        Ok(())
    }

    /// Whether device trust continuity/reset state changed since last save.
    pub fn take_device_trust_dirty(&mut self) -> bool {
        std::mem::take(&mut self.device_trust_dirty)
    }

    /// Snapshot persisted device trust continuity state.
    pub fn device_trust_snapshot(&self) -> DeviceTrustState {
        self.device_trust.clone()
    }

    fn set_device_trust(
        &mut self,
        device_id: &str,
        key: Option<String>,
        verified: bool,
        verification_reset: bool,
    ) -> bool {
        let changed = self.device_trust.upsert(DeviceTrustRecord {
            device_id: device_id.to_owned(),
            key,
            verified,
            verification_reset,
        });
        if changed {
            self.device_trust_dirty = true;
        }
        changed
    }

    fn mark_device_reset(&mut self, device_id: &str, key: Option<String>) {
        let key = key.or_else(|| {
            self.device_trust
                .get(device_id)
                .and_then(|record| record.key.clone())
        });
        let _ = self.set_device_trust(device_id, key, false, true);
    }

    /// Clear all session-bound state and advance the trust epoch.
    ///
    /// Callers hold the approval gate. Device trust continuity/reset markers
    /// and approvals are intentionally retained: they outlive one session.
    pub fn clear_session(&mut self) -> bool {
        let had_credentials = self.credentials.take().is_some();
        self.own_identity = None;
        self.devices.clear();
        self.adapter = None;
        self.clear_transient_enrollment_state();
        self.bump_trust_epoch();
        had_credentials
    }

    /// Clear session-bound pending enrollment requests, prompts and replay
    /// caches (used by logout under the approval gate).
    pub fn clear_transient_enrollment_state(&mut self) {
        self.pending_requests.clear();
        self.requester_prompts.clear();
        self.outgoing_requests.clear();
        self.enrollment_rates.clear();
        self.enrollment_seen.clear();
    }

    /// Explicitly mark a device verified after a completed SAS confirmation.
    ///
    /// Clears any Reset/key-change state for the current key and advances the
    /// trust epoch; callers hold the approval gate and persist the result.
    pub fn mark_device_verified(&mut self, device: &str) -> Result<(), EngineError> {
        let device_id = MatrixDeviceId::parse(device)
            .map_err(|err| EngineError::InvalidRequest(err.to_string()))?;
        let adapter = self.ensure_adapter()?;
        let Some(record) = adapter.directory.get(&device_id).cloned() else {
            return Err(EngineError::TrustRequired(
                "device is not known for verification".into(),
            ));
        };
        if record.session_revoked {
            return Err(EngineError::TrustRequired(
                "device session was revoked; verification cannot restore trust".into(),
            ));
        }
        let key = record
            .key
            .ok_or_else(|| EngineError::TrustRequired("device has no key to verify".into()))?;
        adapter
            .directory
            .mark_verified(&device_id, &key, true)
            .map_err(|err| EngineError::TrustRequired(err.to_string()))?;
        let _ = self.set_device_trust(device, Some(key.as_str().to_owned()), true, false);
        self.bump_trust_epoch();
        Ok(())
    }

    /// Require stored credentials for a live Matrix operation.
    pub fn credentials(&self) -> Result<&StoredCredentials, EngineError> {
        self.credentials
            .as_ref()
            .ok_or_else(|| EngineError::LoginRequired("Matrix login is required".into()))
    }

    /// Own device id, preferring the stored credential binding.
    pub fn own_device_id(&self) -> Option<String> {
        self.credentials
            .as_ref()
            .map(|credentials| credentials.device_id.clone())
            .or_else(|| {
                self.own_identity
                    .as_ref()
                    .map(|identity| identity.device_id.clone())
            })
    }

    /// Own user id, preferring the stored credential binding.
    pub fn own_user_id(&self) -> Option<String> {
        self.credentials
            .as_ref()
            .map(|credentials| credentials.user_id.clone())
            .or_else(|| {
                self.own_identity
                    .as_ref()
                    .map(|identity| identity.user_id.clone())
            })
    }

    /// Approved peer ids in core form.
    pub fn approved_peer_ids(&self) -> Vec<mxcat_core::DeviceId> {
        self.approvals
            .approved_devices
            .iter()
            .filter_map(|device| mxcat_core::DeviceId::new(&device.device_id).ok())
            .collect()
    }

    /// Whether a device has local approval.
    pub fn is_approved(&self, device_id: &str) -> bool {
        self.approvals
            .approved_devices
            .iter()
            .any(|device| device.device_id == device_id)
    }

    /// Whether a device is listed as a delegated approver.
    pub fn is_approver(&self, device_id: &str) -> bool {
        self.approvals
            .approvers
            .iter()
            .any(|approver| approver.device_id == device_id)
    }

    /// Pinned approver key fingerprint when `device_id` is configured.
    pub fn approver_key_fingerprint(&self, device_id: &str) -> Option<&str> {
        self.approvals
            .approvers
            .iter()
            .find(|approver| approver.device_id == device_id)
            .map(|approver| approver.key_fingerprint.as_str())
    }

    /// Pinned approved-peer key fingerprint when `device_id` has approval.
    pub fn approved_key_fingerprint(&self, device_id: &str) -> Option<&str> {
        self.approvals
            .approved_devices
            .iter()
            .find(|device| device.device_id == device_id)
            .map(|device| device.key_fingerprint.as_str())
    }

    /// Whether `device_id` holds local approval pinned to `fingerprint`.
    pub fn is_approved_with_fingerprint(&self, device_id: &str, fingerprint: &str) -> bool {
        !fingerprint.is_empty() && self.approved_key_fingerprint(device_id) == Some(fingerprint)
    }

    /// Local device key fingerprint from the live identity or device snapshot.
    pub fn own_key_fingerprint(&self) -> Option<String> {
        let device_id = self.own_device_id()?;
        let key = self
            .own_identity
            .as_ref()
            .and_then(|identity| identity.device_key.as_deref())
            .or_else(|| {
                self.devices
                    .get(&device_id)
                    .and_then(|device| device.key.as_deref())
            })?;
        DeviceKey::parse(key)
            .ok()
            .map(|key| key.short_fingerprint())
    }

    /// Record an audit decision in memory and return the bounded snapshot.
    pub fn record_audit(&mut self, record: AuditRecord) -> AuditLog {
        self.audit_log.push(record);
        self.audit_log.clone()
    }

    /// Whether an authenticated enrollment message id was already seen inside
    /// the two-minute deduplication window. Returns true for a replay.
    pub fn check_enrollment_replay(
        &mut self,
        sender_device: &str,
        sender_key_fingerprint: &str,
        message_id: &str,
        now: u64,
    ) -> bool {
        self.enrollment_seen.retain(|_, expires| *expires > now);
        let key = (
            sender_device.to_owned(),
            sender_key_fingerprint.to_owned(),
            message_id.to_owned(),
        );
        if self.enrollment_seen.contains_key(&key) {
            return true;
        }
        while self.enrollment_seen.len() >= ENROLLMENT_DEDUP_CAPACITY {
            let Some(oldest) = self
                .enrollment_seen
                .iter()
                .min_by_key(|(_, expires)| **expires)
                .map(|(key, _)| key.clone())
            else {
                break;
            };
            self.enrollment_seen.remove(&oldest);
        }
        self.enrollment_seen
            .insert(key, now.saturating_add(ENROLLMENT_DEDUP_MS));
        false
    }

    /// Mark a request id as consumed with a terminal label (single-use).
    pub fn mark_closed(&mut self, request_id: &str, state: &str) {
        if self.closed_requests.len() >= CLOSED_REQUEST_CAPACITY
            && let Some(first) = self.closed_requests.keys().next().cloned()
        {
            self.closed_requests.remove(&first);
        }
        self.closed_requests
            .insert(request_id.to_owned(), state.to_owned());
    }

    /// Terminal label recorded for a consumed request id.
    pub fn closed_state(&self, request_id: &str) -> Option<&str> {
        self.closed_requests.get(request_id).map(String::as_str)
    }

    /// Atomically claim a pending request for one terminal decision.
    pub fn claim_pending_decision(
        &mut self,
        request_id: &str,
        label: &str,
        now: u64,
    ) -> Result<PendingApproval, EngineError> {
        self.sweep_pending(now);
        let pending = self
            .pending_requests
            .remove(request_id)
            .ok_or_else(|| EngineError::NotFound("unknown approval request".into()))?;
        self.mark_closed(request_id, label);
        Ok(pending)
    }

    /// Restore a claimed decision when its outbound delivery failed before any
    /// terminal state was delivered.
    pub fn reopen_pending_decision(&mut self, pending: PendingApproval) {
        self.closed_requests.remove(&pending.request_id);
        self.pending_requests
            .insert(pending.request_id.clone(), pending);
    }

    /// Ensure a `mxcat-matrix` adapter exists when the local identity is known.
    pub fn ensure_adapter(&mut self) -> Result<&mut MatrixAdapter, EngineError> {
        if self.adapter.is_none() {
            let user_id = self
                .own_user_id()
                .ok_or_else(|| EngineError::LoginRequired("Matrix login is required".into()))?;
            let device_id = self
                .own_device_id()
                .ok_or_else(|| EngineError::LoginRequired("Matrix login is required".into()))?;
            let user = UserId::parse(&user_id)
                .map_err(|err| EngineError::InvalidRequest(err.to_string()))?;
            let device = MatrixDeviceId::parse(&device_id)
                .map_err(|err| EngineError::InvalidRequest(err.to_string()))?;
            let adapter = MatrixAdapter::with_os_random(user, device, self.boot_generation);
            self.adapter = Some(adapter);
        }
        Ok(self.adapter.as_mut().expect("adapter initialized"))
    }

    /// Synchronize a backend device snapshot into the adapter directory and
    /// apply stored local approvals whose pinned fingerprints still match.
    pub fn sync_devices(
        &mut self,
        devices: &[DirectoryDevice],
        now: u64,
    ) -> Result<(), EngineError> {
        let snapshot_devices: BTreeMap<String, DirectoryDevice> = devices
            .iter()
            .map(|device| (device.device_id.clone(), device.clone()))
            .collect();
        let mut changed = self.devices != snapshot_devices;
        self.devices = snapshot_devices;
        if self.own_user_id().is_none() {
            if changed {
                self.bump_trust_epoch();
            }
            return Ok(());
        }
        let approvals = self.approvals.approved_devices.clone();
        let approvers = self.approvals.approvers.clone();
        let prior_trust = self.device_trust.clone();
        let mut trust_updates: Vec<(String, Option<String>, bool, bool)> = Vec::new();
        let adapter_result = (|| -> Result<(), EngineError> {
            let adapter = self.ensure_adapter()?;
            let directory_epoch = adapter.directory.epoch();
            let enrolled_approvers = adapter.enrollment.list_approvers();
            for device in devices {
                let Ok(device_id) = MatrixDeviceId::parse(&device.device_id) else {
                    continue;
                };
                let key = device
                    .key
                    .as_deref()
                    .and_then(|key| DeviceKey::parse(key).ok());
                let key_text = key.as_ref().map(|key| key.as_str().to_owned());
                let update = adapter.update_device(
                    device_id.clone(),
                    device.label.clone(),
                    key.clone(),
                    device.verified,
                    device.cross_signed_by_owner,
                );
                if update.key_changed
                    || update.verification_reset
                    || update.approval_removed
                    || update.session_revoked
                {
                    changed = true;
                }
                let prior = prior_trust.get(device.device_id.as_str());
                let mut reset_required = prior.is_some_and(|record| record.verification_reset);
                if let Some(prior) = prior
                    && !reset_required
                {
                    let prior_key = prior
                        .key
                        .as_deref()
                        .and_then(|key| DeviceKey::parse(key).ok());
                    let key_changed = match (&prior_key, &key) {
                        (Some(old), Some(new)) => old != new,
                        (Some(_), None) => true,
                        _ => false,
                    };
                    if key_changed || (prior.verified && !device.verified) {
                        reset_required = true;
                    }
                }
                let current_verification = adapter
                    .directory
                    .get(&device_id)
                    .map(|record| record.verification);
                if reset_required
                    || current_verification == Some(VerificationState::Reset)
                    || update.key_changed
                    || update.verification_reset
                {
                    reset_required = true;
                    if current_verification != Some(VerificationState::Reset)
                        && adapter.directory.get(&device_id).is_some()
                        && adapter.directory.reset_verification(&device_id).is_ok()
                    {
                        changed = true;
                    }
                } else if device.verified
                    && let Some(key) = &key
                {
                    // Matrix verification of a still-unverified device may mark
                    // it verified. A Reset state is never cleared here.
                    let needs_verify = adapter
                        .directory
                        .get(&device_id)
                        .is_some_and(|record| record.verification == VerificationState::Unverified);
                    if needs_verify && adapter.mark_verified(&device_id, key, true).is_ok() {
                        changed = true;
                    }
                }
                let final_record = adapter.directory.get(&device_id);
                let final_verified = final_record.is_some_and(|record| {
                    !record.session_revoked && record.verification == VerificationState::Verified
                });
                let final_reset = reset_required
                    || final_record
                        .is_some_and(|record| record.verification == VerificationState::Reset);
                trust_updates.push((
                    device.device_id.clone(),
                    key_text,
                    final_verified && !final_reset,
                    final_reset,
                ));
            }
            for approval in &approvals {
                let Ok(device_id) = MatrixDeviceId::parse(&approval.device_id) else {
                    continue;
                };
                let Some(record) = adapter.directory.get(&device_id).cloned() else {
                    continue;
                };
                if record.session_revoked || record.verification != VerificationState::Verified {
                    continue;
                }
                let Some(key) = record.key.clone() else {
                    continue;
                };
                if key.short_fingerprint() != approval.key_fingerprint {
                    continue;
                }
                if !record.approval.is_approved()
                    && adapter
                        .trust_device(&device_id, &key, approval.approved_at_ms.max(now))
                        .is_ok()
                {
                    changed = true;
                }
            }
            for approver in &approvers {
                let Ok(device_id) = MatrixDeviceId::parse(&approver.device_id) else {
                    continue;
                };
                let _ = adapter
                    .enrollment
                    .add_approver(&adapter.directory, &device_id);
            }
            if adapter.directory.epoch() != directory_epoch
                || adapter.enrollment.list_approvers() != enrolled_approvers
            {
                changed = true;
            }
            Ok(())
        })();
        if adapter_result.is_ok() {
            for (device_id, key, verified, verification_reset) in trust_updates {
                if self.set_device_trust(&device_id, key, verified, verification_reset) {
                    changed = true;
                }
            }
        }
        if changed {
            self.bump_trust_epoch();
        }
        adapter_result
    }

    /// Drop approvals whose device is missing from the authoritative directory,
    /// whose live key no longer matches, or which lost Matrix verification.
    /// Missing/unknown devices fail closed. Returns true when approvals changed.
    pub fn reconcile_approvals(&mut self, devices: &[DirectoryDevice]) -> bool {
        let map: BTreeMap<&str, &DirectoryDevice> = devices
            .iter()
            .map(|device| (device.device_id.as_str(), device))
            .collect();
        let mut changed = false;
        let mut retained = Vec::with_capacity(self.approvals.approved_devices.len());
        for approval in &self.approvals.approved_devices {
            let Some(device) = map.get(approval.device_id.as_str()) else {
                // A device missing from the authoritative directory fails
                // closed: no approval may survive a removal or unknown device.
                changed = true;
                continue;
            };
            let fingerprint_matches = device.key.as_deref().and_then(|key| {
                DeviceKey::parse(key)
                    .ok()
                    .map(|key| key.short_fingerprint())
            }) == Some(approval.key_fingerprint.clone());
            let delegated_ok = match &approval.delegated_by {
                None => true,
                Some(approver) => {
                    !self.device_trust.is_reset(approver)
                        && self.approvals.approvers.iter().any(|record| {
                            record.device_id == *approver
                                && map.get(approver.as_str()).is_some_and(|approver_device| {
                                    approver_device.verified
                                        && approver_device
                                            .key
                                            .as_deref()
                                            .and_then(|key| DeviceKey::parse(key).ok())
                                            .map(|key| key.short_fingerprint())
                                            == Some(record.key_fingerprint.clone())
                                })
                        })
                }
            };
            if device.verified
                && fingerprint_matches
                && delegated_ok
                && !self.device_trust.is_reset(&approval.device_id)
            {
                retained.push(approval.clone());
            } else {
                changed = true;
            }
        }
        if changed {
            self.approvals.approved_devices = retained;
            let approved_ids: std::collections::BTreeSet<String> = self
                .approvals
                .approved_devices
                .iter()
                .map(|device| device.device_id.clone())
                .collect();
            if let Some(adapter) = self.adapter.as_mut() {
                let directory_ids: Vec<MatrixDeviceId> = adapter
                    .directory
                    .list()
                    .into_iter()
                    .map(|summary| summary.device_id)
                    .collect();
                for device_id in directory_ids {
                    if !approved_ids.contains(device_id.as_str()) {
                        let _ = adapter.revoke_trust(&device_id);
                    }
                }
            }
            self.bump_trust_epoch();
        }
        changed
    }

    /// Apply a Matrix trust change/revocation for `affected` devices.
    ///
    /// Removes affected approvals and approvers, revokes approvals derived from
    /// a removed approver, cancels affected pending enrollment requests/prompts,
    /// updates the pinned adapter directory and records bounded audit entries.
    pub fn apply_trust_change(
        &mut self,
        affected: &BTreeSet<String>,
        now: u64,
    ) -> TrustChangeOutcome {
        if affected.is_empty() {
            return TrustChangeOutcome::default();
        }
        self.bump_trust_epoch();
        for device in affected {
            if let Some(entry) = self.devices.get_mut(device) {
                entry.verified = false;
                entry.cross_signed_by_owner = false;
            }
            let key = MatrixDeviceId::parse(device)
                .ok()
                .and_then(|id| {
                    self.adapter
                        .as_ref()
                        .and_then(|adapter| adapter.directory.get(&id))
                        .and_then(|record| record.key.clone())
                })
                .map(|key| key.as_str().to_owned())
                .or_else(|| self.devices.get(device).and_then(|entry| entry.key.clone()));
            self.mark_device_reset(device, key);
        }
        let own_device = self.own_device_id().unwrap_or_else(|| "local".to_owned());
        let boot_generation = self.boot_generation;
        let removed_approvers: Vec<String> = self
            .approvals
            .approvers
            .iter()
            .filter(|approver| affected.contains(&approver.device_id))
            .map(|approver| approver.device_id.clone())
            .collect();
        let before_approvers = self.approvals.approvers.len();
        self.approvals
            .approvers
            .retain(|approver| !affected.contains(&approver.device_id));

        let before_approved = self.approvals.approved_devices.len();
        let mut removed_approved = Vec::new();
        self.approvals.approved_devices.retain(|device| {
            let delegated_to_affected = device
                .delegated_by
                .as_ref()
                .is_some_and(|approver| affected.contains(approver));
            let remove = affected.contains(&device.device_id) || delegated_to_affected;
            if remove {
                removed_approved.push(device.clone());
            }
            !remove
        });
        let approvals_changed = before_approvers != self.approvals.approvers.len()
            || before_approved != self.approvals.approved_devices.len();

        let mut revoked: BTreeSet<String> = affected.clone();
        for device in &removed_approved {
            revoked.insert(device.device_id.clone());
        }
        if let Some(adapter) = self.adapter.as_mut() {
            for device in affected {
                if let Ok(device_id) = MatrixDeviceId::parse(device) {
                    let _ = adapter.directory.reset_verification(&device_id);
                }
            }
            for device in &revoked {
                if let Ok(device_id) = MatrixDeviceId::parse(device) {
                    let _ = adapter.revoke_trust(&device_id);
                }
            }
            for approver in &removed_approvers {
                if let Ok(device_id) = MatrixDeviceId::parse(approver) {
                    let _ = adapter
                        .enrollment
                        .remove_approver(&mut adapter.directory, &device_id);
                }
            }
        }

        let pending_ids: Vec<String> = self
            .pending_requests
            .iter()
            .filter(|(_, request)| {
                revoked.contains(&request.requester_device)
                    || revoked.contains(&request.approver_device)
                    || revoked.contains(&request.listener_device)
            })
            .map(|(request_id, _)| request_id.clone())
            .collect();
        let mut cancelled = Vec::new();
        for request_id in pending_ids {
            if let Some(pending) = self.pending_requests.remove(&request_id) {
                self.mark_closed(&request_id, "cancelled");
                cancelled.push(pending);
            }
        }
        let prompt_ids: Vec<String> = self
            .requester_prompts
            .iter()
            .filter(|(_, prompt)| {
                revoked.contains(&prompt.requester_device)
                    || revoked.contains(&prompt.approver_device)
                    || revoked.contains(&prompt.listener_device)
            })
            .map(|(request_id, _)| request_id.clone())
            .collect();
        for request_id in prompt_ids {
            if let Some(prompt) = self.requester_prompts.remove(&request_id) {
                self.mark_closed(&request_id, "cancelled");
                cancelled.push(prompt);
            }
        }
        self.outgoing_requests
            .retain(|_, target| !revoked.contains(target));

        let audit_changed =
            !cancelled.is_empty() || !removed_approved.is_empty() || !removed_approvers.is_empty();
        for pending in &cancelled {
            self.audit_log
                .push(pending.audit_record(now, &own_device, AuditDecision::Cancelled));
        }
        for approver in &removed_approvers {
            self.audit_log.push(AuditRecord {
                timestamp_ms: now,
                actor_device: own_device.clone(),
                decision: AuditDecision::ApproverRemoved,
                request_id: None,
                challenge_id: None,
                requester_device: None,
                approver_device: Some(approver.clone()),
                listener_device: Some(own_device.clone()),
                boot_generation: Some(boot_generation),
            });
        }
        for device in &removed_approved {
            self.audit_log.push(AuditRecord {
                timestamp_ms: now,
                actor_device: own_device.clone(),
                decision: AuditDecision::Revoked,
                request_id: None,
                challenge_id: None,
                requester_device: Some(device.device_id.clone()),
                approver_device: device.delegated_by.clone(),
                listener_device: Some(own_device.clone()),
                boot_generation: Some(boot_generation),
            });
        }
        TrustChangeOutcome {
            revoked_devices: revoked.into_iter().collect(),
            approvals_changed,
            audit_changed,
        }
    }

    /// Persistable service policy record for `device-v1`.
    pub fn device_v1_policy(service: &str) -> ServicePolicyRecord {
        ServicePolicyRecord {
            schema_version: crate::store::STATE_SCHEMA_VERSION,
            service: service.to_owned(),
            required_method: mxcat_core::AuthorizationMethod::DEVICE_V1_ID.to_owned(),
            require_verified_device: true,
        }
    }

    /// Validate the service's stored policy (rejecting unsupported methods)
    /// and build the local `device-v1` listener policy.
    pub fn listener_policy(
        &self,
        service: &str,
    ) -> Result<mxcat_core::ListenerPolicy, EngineError> {
        if let Some(record) = self
            .policies
            .policies
            .iter()
            .find(|record| record.service == service)
        {
            record.validate().map_err(|err| {
                if matches!(err, crate::store::StoreError::UnsupportedPolicy) {
                    EngineError::AuthUnsupported(
                        "stored authorization policy uses an unsupported TOTP/unknown method"
                            .into(),
                    )
                } else {
                    EngineError::Storage(err)
                }
            })?;
        }
        Ok(mxcat_core::ListenerPolicy::device_v1_with_peers(
            self.approved_peer_ids(),
        ))
    }

    /// Remove expired pending approval requests and requester prompts.
    pub fn sweep_pending(&mut self, now: u64) -> usize {
        let expired_requests: Vec<String> = self
            .pending_requests
            .iter()
            .filter(|(_, request)| now >= request.expires_at_ms)
            .map(|(request_id, _)| request_id.clone())
            .collect();
        for request_id in &expired_requests {
            self.pending_requests.remove(request_id);
            self.mark_closed(request_id, "expired");
        }
        let expired_prompts: Vec<String> = self
            .requester_prompts
            .iter()
            .filter(|(_, prompt)| now >= prompt.expires_at_ms)
            .map(|(request_id, _)| request_id.clone())
            .collect();
        for request_id in &expired_prompts {
            self.requester_prompts.remove(request_id);
            self.mark_closed(request_id, "expired");
        }
        expired_requests.len() + expired_prompts.len()
    }

    /// Pending approval list for IPC output, including received confirmation
    /// prompts so both requester and approver can compare phrases.
    pub fn pending_infos(&mut self, now: u64) -> Vec<ApprovalRequestInfo> {
        self.sweep_pending(now);
        let mut infos: Vec<ApprovalRequestInfo> = self
            .pending_requests
            .values()
            .map(|request| ApprovalRequestInfo {
                request: request.request_id.clone(),
                device: request.requester_device.clone(),
                expires_in_ms: Some(request.expires_at_ms.saturating_sub(now)),
                confirmation_phrase: Some(request.confirmation_phrase.clone()),
            })
            .collect();
        infos.extend(
            self.requester_prompts
                .values()
                .map(|prompt| ApprovalRequestInfo {
                    request: prompt.request_id.clone(),
                    device: prompt.listener_device.clone(),
                    expires_in_ms: Some(prompt.expires_at_ms.saturating_sub(now)),
                    confirmation_phrase: Some(prompt.confirmation_phrase.clone()),
                }),
        );
        infos.sort_by(|a, b| a.request.cmp(&b.request));
        infos
    }

    /// Check enrollment pending cap, duplicate requester and rate limit.
    pub fn admit_enrollment_request(
        &mut self,
        requester_device: &str,
        now: u64,
    ) -> Result<(), EngineError> {
        self.sweep_pending(now);
        if self.pending_requests.len() >= MAX_PENDING_APPROVALS {
            return Err(EngineError::Busy(
                "maximum pending enrollment requests reached".into(),
            ));
        }
        if self
            .pending_requests
            .values()
            .any(|request| request.requester_device == requester_device)
        {
            return Err(EngineError::Busy(
                "requester already has a pending enrollment request".into(),
            ));
        }
        let window = self
            .enrollment_rates
            .entry(requester_device.to_owned())
            .or_default();
        while window
            .front()
            .is_some_and(|timestamp| now.saturating_sub(*timestamp) >= ENROLLMENT_RATE_WINDOW_MS)
        {
            window.pop_front();
        }
        if window.len() >= ENROLLMENT_RATE_MAX {
            return Err(EngineError::Busy(
                "enrollment request rate limit exceeded".into(),
            ));
        }
        window.push_back(now);
        Ok(())
    }

    /// Record a freshly generated pending enrollment request on a listener.
    pub fn insert_pending_request(
        &mut self,
        mut request: PendingApproval,
        now: u64,
    ) -> Result<String, EngineError> {
        let request_id = random_hex_16()?;
        let challenge = random_hex_16()?;
        let phrase = confirmation_phrase(
            &challenge,
            &request_id,
            &request.requester_device,
            &request.requester_key,
            &request.approver_device,
            &request.approver_key_fingerprint,
            self.boot_generation,
        );
        request.request_id = request_id.clone();
        request.challenge = challenge;
        request.confirmation_phrase = phrase;
        request.boot_generation = self.boot_generation;
        request.created_at_ms = now;
        request.expires_at_ms = now.saturating_add(ENROLLMENT_EXPIRY_MS);
        self.pending_requests.insert(request_id.clone(), request);
        Ok(request_id)
    }

    /// Record a received challenge prompt on an approver or requester device.
    pub fn insert_received_prompt(
        &mut self,
        request: PendingApproval,
        requester_side: bool,
    ) -> Result<(), EngineError> {
        let request_id = request.request_id.clone();
        if self.pending_requests.contains_key(&request_id)
            || self.requester_prompts.contains_key(&request_id)
            || self.closed_requests.contains_key(&request_id)
        {
            return Err(EngineError::AuthDenied(
                "duplicate or replayed enrollment prompt".into(),
            ));
        }
        if requester_side {
            if self.requester_prompts.len() >= MAX_PENDING_APPROVALS {
                return Err(EngineError::Busy(
                    "maximum pending requester prompts reached".into(),
                ));
            }
            self.requester_prompts.insert(request_id, request);
        } else {
            if self.pending_requests.len() >= MAX_PENDING_APPROVALS {
                return Err(EngineError::Busy(
                    "maximum pending enrollment requests reached".into(),
                ));
            }
            self.pending_requests.insert(request_id, request);
        }
        Ok(())
    }

    /// Record local approval for a pending request.
    pub fn approve_pending(
        &mut self,
        request_id: &str,
        now: u64,
    ) -> Result<(PendingApproval, bool), EngineError> {
        self.sweep_pending(now);
        let request = self
            .pending_requests
            .remove(request_id)
            .ok_or_else(|| EngineError::NotFound("unknown approval request".into()))?;
        self.mark_closed(request_id, "approved");
        let delegated_by =
            if self.own_device_id().as_deref() == Some(request.approver_device.as_str()) {
                None
            } else {
                Some(request.approver_device.clone())
            };
        self.approvals
            .approved_devices
            .retain(|device| device.device_id != request.requester_device);
        self.approvals.approved_devices.push(ApprovedDevice {
            device_id: request.requester_device.clone(),
            key_fingerprint: request.requester_key_fingerprint.clone(),
            delegated_by: delegated_by.clone(),
            approved_at_ms: now,
        });
        let mut adapter_updated = false;
        if let Ok(device_id) = MatrixDeviceId::parse(&request.requester_device)
            && let Ok(key) = DeviceKey::parse(&request.requester_key)
            && let Some(adapter) = self.adapter.as_mut()
        {
            if let Some(delegated) = delegated_by {
                if let Ok(approver) = MatrixDeviceId::parse(&delegated)
                    && let Ok(matrix_request) = MatrixRequestId::parse(request_id)
                {
                    adapter_updated = adapter
                        .directory
                        .apply_delegated_grant(&device_id, &key, approver, matrix_request, now)
                        .is_ok();
                }
            } else {
                adapter_updated = adapter.trust_device(&device_id, &key, now).is_ok();
            }
        }
        let _ = adapter_updated;
        self.bump_trust_epoch();
        Ok((request, true))
    }

    /// Remove an approver and revoke its derived grants. Returns the removed
    /// approver record and revoked device ids.
    pub fn remove_approver(
        &mut self,
        device_id: &str,
        now: u64,
    ) -> Result<(ApproverRecord, Vec<String>), EngineError> {
        let Some(index) = self
            .approvals
            .approvers
            .iter()
            .position(|approver| approver.device_id == device_id)
        else {
            return Err(EngineError::NotFound("unknown approver".into()));
        };
        let record = self.approvals.approvers.remove(index);
        let before: Vec<String> = self
            .approvals
            .approved_devices
            .iter()
            .filter(|device| device.delegated_by.as_deref() == Some(device_id))
            .map(|device| device.device_id.clone())
            .collect();
        self.approvals
            .approved_devices
            .retain(|device| device.delegated_by.as_deref() != Some(device_id));
        self.pending_requests
            .retain(|_, request| request.approver_device != device_id);
        if let Some(adapter) = self.adapter.as_mut()
            && let Ok(approver) = MatrixDeviceId::parse(device_id)
        {
            let _ = adapter
                .enrollment
                .remove_approver(&mut adapter.directory, &approver);
        }
        let _ = now;
        self.bump_trust_epoch();
        Ok((record, before))
    }
}

#[allow(clippy::too_many_arguments)]
fn confirmation_phrase(
    challenge: &str,
    request_id: &str,
    requester_device: &str,
    requester_key: &str,
    approver_device: &str,
    approver_key_fingerprint: &str,
    boot_generation: u64,
) -> String {
    let mut hasher = Sha256::new();
    hasher.update(b"mxcat-enrollment-phrase-v1");
    hasher.update(challenge.as_bytes());
    hasher.update(request_id.as_bytes());
    hasher.update(requester_device.as_bytes());
    hasher.update(requester_key.as_bytes());
    hasher.update(approver_device.as_bytes());
    hasher.update(approver_key_fingerprint.as_bytes());
    hasher.update(boot_generation.to_be_bytes());
    let digest = hasher.finalize();
    let text = hex::encode(&digest[..8]).to_ascii_uppercase();
    format!(
        "{}-{}-{}-{}",
        &text[0..4],
        &text[4..8],
        &text[8..12],
        &text[12..16]
    )
}

/// Add an approver record from a directory device.
pub fn approver_record_for(
    device: &DirectoryDevice,
    now: u64,
) -> Result<ApproverRecord, EngineError> {
    let key = device
        .key
        .as_deref()
        .ok_or_else(|| EngineError::AuthDenied("approver device has no pinned key".into()))?;
    let parsed =
        DeviceKey::parse(key).map_err(|err| EngineError::InvalidRequest(err.to_string()))?;
    Ok(ApproverRecord {
        device_id: device.device_id.clone(),
        key_fingerprint: parsed.short_fingerprint(),
        granted_at_ms: now,
    })
}

/// Device directory helper for tests and diagnostics.
pub fn empty_directory() -> DeviceDirectory {
    DeviceDirectory::new()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pending(requester: &str) -> PendingApproval {
        PendingApproval {
            request_id: String::new(),
            requester_device: requester.to_owned(),
            requester_key: format!("{requester}-key"),
            requester_key_fingerprint: format!("{requester}-fp"),
            approver_device: "ADMIN".to_owned(),
            approver_key_fingerprint: "ADMIN-fp".to_owned(),
            listener_device: "WORK".to_owned(),
            challenge: String::new(),
            confirmation_phrase: String::new(),
            boot_generation: 7,
            created_at_ms: 1_000,
            expires_at_ms: 1_000,
        }
    }

    #[test]
    fn trust_change_removes_approvals_derived_grants_and_pending_records() {
        let mut state = AuthState::new();
        state.own_identity = Some(OwnIdentity {
            user_id: "@alice:example.org".to_owned(),
            device_id: "WORK".to_owned(),
            device_key: None,
        });
        state.boot_generation = 7;
        let approved = |device: &str, delegated_by: Option<&str>| ApprovedDevice {
            device_id: device.to_owned(),
            key_fingerprint: format!("{device}-fp"),
            delegated_by: delegated_by.map(str::to_owned),
            approved_at_ms: 10,
        };
        state.approvals = ApprovalState {
            schema_version: 1,
            approved_devices: vec![
                approved("PEER", None),
                approved("ADMIN", None),
                approved("DERIVED", Some("ADMIN")),
                approved("KEEP", None),
            ],
            approvers: vec![
                ApproverRecord {
                    device_id: "ADMIN".to_owned(),
                    key_fingerprint: "ADMIN-fp".to_owned(),
                    granted_at_ms: 10,
                },
                ApproverRecord {
                    device_id: "KEEP_APPROVER".to_owned(),
                    key_fingerprint: "KEEP_APPROVER-fp".to_owned(),
                    granted_at_ms: 10,
                },
            ],
        };
        let request = |request_id: &str, requester: &str, approver: &str| {
            let mut entry = pending(requester);
            entry.request_id = request_id.to_owned();
            entry.approver_device = approver.to_owned();
            entry
        };
        state
            .pending_requests
            .insert("r-admin".to_owned(), request("r-admin", "NEW", "ADMIN"));
        state.pending_requests.insert(
            "r-peer".to_owned(),
            request("r-peer", "PEER", "KEEP_APPROVER"),
        );
        state.pending_requests.insert(
            "r-derived".to_owned(),
            request("r-derived", "DERIVED", "KEEP_APPROVER"),
        );
        state.pending_requests.insert(
            "r-keep".to_owned(),
            request("r-keep", "OTHER", "KEEP_APPROVER"),
        );
        let mut prompt = pending("WORK");
        prompt.request_id = "p-peer".to_owned();
        prompt.listener_device = "PEER".to_owned();
        state.requester_prompts.insert("p-peer".to_owned(), prompt);
        let mut kept_prompt = pending("WORK");
        kept_prompt.request_id = "p-keep".to_owned();
        kept_prompt.approver_device = "KEEP_APPROVER".to_owned();
        state
            .requester_prompts
            .insert("p-keep".to_owned(), kept_prompt);
        state
            .outgoing_requests
            .insert("o-peer".to_owned(), "PEER".to_owned());
        state
            .outgoing_requests
            .insert("o-other".to_owned(), "OTHER".to_owned());

        let affected: BTreeSet<String> = ["ADMIN".to_owned(), "PEER".to_owned()]
            .into_iter()
            .collect();
        let outcome = state.apply_trust_change(&affected, 5_000);
        assert!(outcome.approvals_changed);
        assert!(outcome.audit_changed);
        assert_eq!(
            outcome.revoked_devices,
            vec!["ADMIN".to_owned(), "DERIVED".to_owned(), "PEER".to_owned()]
        );
        let approved_ids: Vec<&str> = state
            .approvals
            .approved_devices
            .iter()
            .map(|device| device.device_id.as_str())
            .collect();
        assert_eq!(approved_ids, vec!["KEEP"]);
        let approver_ids: Vec<&str> = state
            .approvals
            .approvers
            .iter()
            .map(|approver| approver.device_id.as_str())
            .collect();
        assert_eq!(approver_ids, vec!["KEEP_APPROVER"]);
        assert!(state.pending_requests.contains_key("r-keep"));
        for cancelled in ["r-admin", "r-peer", "r-derived"] {
            assert!(!state.pending_requests.contains_key(cancelled));
            assert_eq!(state.closed_state(cancelled), Some("cancelled"));
        }
        assert!(state.requester_prompts.contains_key("p-keep"));
        assert!(!state.requester_prompts.contains_key("p-peer"));
        assert_eq!(state.closed_state("p-peer"), Some("cancelled"));
        assert_eq!(
            state.outgoing_requests.get("o-other").map(String::as_str),
            Some("OTHER")
        );
        assert!(!state.outgoing_requests.contains_key("o-peer"));
        assert!(state.audit_log.records.iter().any(|record| {
            record.decision == AuditDecision::Revoked
                && record.requester_device.as_deref() == Some("DERIVED")
        }));
        assert!(state.audit_log.records.iter().any(|record| {
            record.decision == AuditDecision::ApproverRemoved
                && record.approver_device.as_deref() == Some("ADMIN")
        }));
        assert!(state.audit_log.records.iter().any(|record| {
            record.decision == AuditDecision::Cancelled
                && record.request_id.as_deref() == Some("r-admin")
        }));
    }

    #[test]
    fn reconcile_approvals_drops_missing_unverified_and_key_changed_devices() {
        let mut state = AuthState::new();
        state.own_identity = Some(OwnIdentity {
            user_id: "@alice:example.org".to_owned(),
            device_id: "SELF".to_owned(),
            device_key: None,
        });
        let peer_key = DeviceKey::parse("curve-key-peer").unwrap();
        let peer_fp = peer_key.short_fingerprint();
        let missing_key = DeviceKey::parse("curve-key-missing").unwrap();
        let changed_key = DeviceKey::parse("curve-key-changed").unwrap();
        let unverified_key = DeviceKey::parse("curve-key-unverified").unwrap();
        state.approvals = ApprovalState {
            schema_version: 1,
            approved_devices: vec![
                ApprovedDevice {
                    device_id: "PEER".to_owned(),
                    key_fingerprint: peer_fp.clone(),
                    delegated_by: None,
                    approved_at_ms: 1,
                },
                ApprovedDevice {
                    device_id: "MISSING".to_owned(),
                    key_fingerprint: missing_key.short_fingerprint(),
                    delegated_by: None,
                    approved_at_ms: 1,
                },
                ApprovedDevice {
                    device_id: "CHANGED".to_owned(),
                    key_fingerprint: "old-fingerprint".to_owned(),
                    delegated_by: None,
                    approved_at_ms: 1,
                },
                ApprovedDevice {
                    device_id: "UNVERIFIED".to_owned(),
                    key_fingerprint: unverified_key.short_fingerprint(),
                    delegated_by: None,
                    approved_at_ms: 1,
                },
            ],
            approvers: Vec::new(),
        };
        let devices = vec![
            DirectoryDevice {
                device_id: "SELF".to_owned(),
                label: None,
                key: None,
                verified: true,
                cross_signed_by_owner: false,
            },
            DirectoryDevice {
                device_id: "PEER".to_owned(),
                label: Some("peer".to_owned()),
                key: Some(peer_key.as_str().to_owned()),
                verified: true,
                cross_signed_by_owner: false,
            },
            DirectoryDevice {
                device_id: "CHANGED".to_owned(),
                label: None,
                key: Some(changed_key.as_str().to_owned()),
                verified: true,
                cross_signed_by_owner: false,
            },
            DirectoryDevice {
                device_id: "UNVERIFIED".to_owned(),
                label: None,
                key: Some(unverified_key.as_str().to_owned()),
                verified: false,
                cross_signed_by_owner: false,
            },
        ];
        state.sync_devices(&devices, 10).unwrap();
        assert!(state.reconcile_approvals(&devices));
        let remaining: Vec<&str> = state
            .approvals
            .approved_devices
            .iter()
            .map(|device| device.device_id.as_str())
            .collect();
        assert_eq!(remaining, vec!["PEER"]);
        let adapter = state.adapter.as_ref().expect("adapter initialized");
        for removed in ["MISSING", "CHANGED", "UNVERIFIED"] {
            if let Ok(device_id) = MatrixDeviceId::parse(removed) {
                assert!(
                    adapter
                        .directory
                        .get(&device_id)
                        .is_none_or(|record| { !record.approval.is_approved() })
                );
            }
        }
    }

    fn state_with_own_identity() -> AuthState {
        let mut state = AuthState::new();
        state.own_identity = Some(OwnIdentity {
            user_id: "@alice:example.org".to_owned(),
            device_id: "WORK".to_owned(),
            device_key: None,
        });
        state
    }

    fn directory_device(device_id: &str, key: &DeviceKey, verified: bool) -> DirectoryDevice {
        DirectoryDevice {
            device_id: device_id.to_owned(),
            label: None,
            key: Some(key.as_str().to_owned()),
            verified,
            cross_signed_by_owner: false,
        }
    }

    #[test]
    fn sync_devices_preserves_reset_until_explicit_verification() {
        let mut state = state_with_own_identity();
        let old_key = DeviceKey::parse("curve-key-peer-old").unwrap();
        let new_key = DeviceKey::parse("curve-key-peer-new").unwrap();
        let id = MatrixDeviceId::parse("PEER").unwrap();
        state
            .sync_devices(&[directory_device("PEER", &old_key, true)], 10)
            .unwrap();
        assert_eq!(
            state
                .adapter
                .as_ref()
                .unwrap()
                .directory
                .get(&id)
                .unwrap()
                .verification,
            VerificationState::Verified
        );
        let epoch_after_key_rotation = {
            state
                .sync_devices(&[directory_device("PEER", &new_key, true)], 20)
                .unwrap();
            state.trust_epoch
        };
        assert_eq!(
            state
                .adapter
                .as_ref()
                .unwrap()
                .directory
                .get(&id)
                .unwrap()
                .verification,
            VerificationState::Reset,
            "key rotation must require explicit verification even when the snapshot reports verified"
        );
        state
            .sync_devices(&[directory_device("PEER", &new_key, true)], 30)
            .unwrap();
        assert_eq!(
            state
                .adapter
                .as_ref()
                .unwrap()
                .directory
                .get(&id)
                .unwrap()
                .verification,
            VerificationState::Reset,
            "directory snapshots must not undo a Reset verification state"
        );
        assert_eq!(state.trust_epoch, epoch_after_key_rotation);
        state
            .adapter
            .as_mut()
            .unwrap()
            .mark_verified(&id, &new_key, true)
            .unwrap();
        assert_eq!(
            state
                .adapter
                .as_ref()
                .unwrap()
                .directory
                .get(&id)
                .unwrap()
                .verification,
            VerificationState::Verified
        );
    }

    fn restored_with_trust(device_trust: DeviceTrustState) -> RestoredState {
        RestoredState {
            credentials: None,
            approvals: ApprovalState::empty(),
            policies: ServicePolicyState::empty(),
            audit_log: AuditLog::empty(),
            device_trust,
        }
    }

    #[test]
    fn reset_survives_restore_and_verified_snapshot_until_explicit_verification() {
        let old_key = DeviceKey::parse("curve-key-peer-old").unwrap();
        let new_key = DeviceKey::parse("curve-key-peer-new").unwrap();
        let mut state = state_with_own_identity();
        state
            .sync_devices(&[directory_device("PEER", &old_key, true)], 10)
            .unwrap();
        state
            .sync_devices(&[directory_device("PEER", &new_key, true)], 20)
            .unwrap();
        assert!(state.device_trust.is_reset("PEER"));
        let trust_snapshot = state.device_trust_snapshot();

        let mut restored = AuthState::new();
        restored
            .restore(restored_with_trust(trust_snapshot))
            .unwrap();
        restored.own_identity = Some(OwnIdentity {
            user_id: "@alice:example.org".to_owned(),
            device_id: "WORK".to_owned(),
            device_key: None,
        });
        let epoch_after_restore = restored.trust_epoch;
        restored
            .sync_devices(&[directory_device("PEER", &new_key, true)], 30)
            .unwrap();
        let id = MatrixDeviceId::parse("PEER").unwrap();
        assert_eq!(
            restored
                .adapter
                .as_ref()
                .unwrap()
                .directory
                .get(&id)
                .unwrap()
                .verification,
            VerificationState::Reset,
            "verified snapshot after restore must not clear a persisted Reset"
        );
        assert!(restored.device_trust.is_reset("PEER"));
        assert!(
            restored.trust_epoch > epoch_after_restore,
            "reapplying persisted Reset must advance the trust epoch"
        );
        let epoch_after_sync = restored.trust_epoch;
        restored
            .sync_devices(&[directory_device("PEER", &new_key, true)], 40)
            .unwrap();
        assert_eq!(
            restored
                .adapter
                .as_ref()
                .unwrap()
                .directory
                .get(&id)
                .unwrap()
                .verification,
            VerificationState::Reset
        );
        assert_eq!(
            restored.trust_epoch, epoch_after_sync,
            "unchanged sync must not bump epoch while Reset persists"
        );
        restored.mark_device_verified("PEER").unwrap();
        assert_eq!(
            restored
                .adapter
                .as_ref()
                .unwrap()
                .directory
                .get(&id)
                .unwrap()
                .verification,
            VerificationState::Verified
        );
        assert!(restored.trust_epoch > epoch_after_sync);
        let cleared = restored.device_trust_snapshot();
        assert!(!cleared.is_reset("PEER"));
        let record = cleared.get("PEER").unwrap();
        assert!(record.verified);
        assert_eq!(record.key.as_deref(), Some(new_key.as_str()));
        let epoch_after_verify = restored.trust_epoch;
        restored
            .sync_devices(&[directory_device("PEER", &new_key, true)], 50)
            .unwrap();
        assert_eq!(
            restored
                .adapter
                .as_ref()
                .unwrap()
                .directory
                .get(&id)
                .unwrap()
                .verification,
            VerificationState::Verified
        );
        assert_eq!(restored.trust_epoch, epoch_after_verify);
    }

    #[test]
    fn key_change_while_restored_requires_explicit_verification() {
        let old_key = DeviceKey::parse("curve-key-peer-old").unwrap();
        let new_key = DeviceKey::parse("curve-key-peer-new").unwrap();
        let mut state = state_with_own_identity();
        state
            .sync_devices(&[directory_device("PEER", &old_key, true)], 10)
            .unwrap();
        let trust_snapshot = state.device_trust_snapshot();
        let mut restored = AuthState::new();
        restored
            .restore(restored_with_trust(trust_snapshot))
            .unwrap();
        restored.own_identity = Some(OwnIdentity {
            user_id: "@alice:example.org".to_owned(),
            device_id: "WORK".to_owned(),
            device_key: None,
        });
        restored
            .sync_devices(&[directory_device("PEER", &new_key, true)], 20)
            .unwrap();
        let id = MatrixDeviceId::parse("PEER").unwrap();
        assert_eq!(
            restored
                .adapter
                .as_ref()
                .unwrap()
                .directory
                .get(&id)
                .unwrap()
                .verification,
            VerificationState::Reset,
            "key change across restore must still require fresh verification"
        );
        assert!(restored.device_trust.is_reset("PEER"));
        assert!(
            restored
                .adapter
                .as_mut()
                .unwrap()
                .directory
                .trust_device(&id, &new_key, 30)
                .is_err()
        );
    }

    #[test]
    fn trust_epoch_bumps_for_approver_and_adapter_reset_changes() {
        let mut state = state_with_own_identity();
        let key = DeviceKey::parse("curve-key-peer").unwrap();
        state
            .sync_devices(&[directory_device("PEER", &key, true)], 10)
            .unwrap();
        let id = MatrixDeviceId::parse("PEER").unwrap();
        let epoch = state.trust_epoch;
        state
            .adapter
            .as_mut()
            .unwrap()
            .directory
            .reset_verification(&id)
            .unwrap();
        state
            .sync_devices(&[directory_device("PEER", &key, true)], 20)
            .unwrap();
        assert!(state.trust_epoch > epoch);
        assert_eq!(
            state
                .adapter
                .as_ref()
                .unwrap()
                .directory
                .get(&id)
                .unwrap()
                .verification,
            VerificationState::Reset
        );
        assert!(state.device_trust.is_reset("PEER"));

        let mut state = state_with_own_identity();
        let requester_key = DeviceKey::parse("curve-key-requester").unwrap();
        let request = PendingApproval {
            request_id: String::new(),
            requester_device: "NEW".to_owned(),
            requester_key: requester_key.as_str().to_owned(),
            requester_key_fingerprint: requester_key.short_fingerprint(),
            approver_device: "WORK".to_owned(),
            approver_key_fingerprint: String::new(),
            listener_device: "WORK".to_owned(),
            challenge: String::new(),
            confirmation_phrase: String::new(),
            boot_generation: state.boot_generation,
            created_at_ms: 1,
            expires_at_ms: 1,
        };
        let request_id = state.insert_pending_request(request, 1_000).unwrap();
        let epoch = state.trust_epoch;
        state.approve_pending(&request_id, 1_100).unwrap();
        assert!(state.trust_epoch > epoch);
        state.approvals.approvers.push(ApproverRecord {
            device_id: "PEER".to_owned(),
            key_fingerprint: "peer-fp".to_owned(),
            granted_at_ms: 1_100,
        });
        let epoch = state.trust_epoch;
        state.remove_approver("PEER", 1_200).unwrap();
        assert!(state.trust_epoch > epoch);
        assert!(
            state
                .approvals
                .approved_devices
                .iter()
                .any(|device| device.device_id == "NEW")
        );
    }

    #[test]
    fn sync_devices_bumps_epoch_only_when_directory_changes() {
        let mut state = state_with_own_identity();
        let key = DeviceKey::parse("curve-key-peer").unwrap();
        let snapshot = [directory_device("PEER", &key, true)];
        let epoch_before = state.trust_epoch;
        state.sync_devices(&snapshot, 10).unwrap();
        assert!(state.trust_epoch > epoch_before);
        let epoch_after_first = state.trust_epoch;
        state.sync_devices(&snapshot, 20).unwrap();
        assert_eq!(
            state.trust_epoch, epoch_after_first,
            "unchanged sync must keep the trust epoch"
        );
        let changed = [directory_device("PEER", &key, false)];
        state.sync_devices(&changed, 30).unwrap();
        assert!(
            state.trust_epoch > epoch_after_first,
            "changed directory state must advance the trust epoch"
        );
    }

    #[test]
    fn restore_clears_devices_and_advances_trust_epoch() {
        let mut state = state_with_own_identity();
        let key = DeviceKey::parse("curve-key-peer").unwrap();
        state
            .sync_devices(&[directory_device("PEER", &key, true)], 10)
            .unwrap();
        assert!(state.adapter.is_some());
        let epoch_before = state.trust_epoch;
        state
            .restore(RestoredState {
                credentials: None,
                approvals: ApprovalState::empty(),
                policies: ServicePolicyState::empty(),
                audit_log: AuditLog::empty(),
                device_trust: DeviceTrustState::empty(),
            })
            .unwrap();
        assert_eq!(state.trust_epoch, epoch_before.wrapping_add(1));
        assert!(state.devices.is_empty());
        assert!(state.adapter.is_none());
        assert!(state.restore_complete);
    }

    #[test]
    fn apply_trust_change_resets_adapter_verification_and_bumps_epoch() {
        let mut state = state_with_own_identity();
        let key = DeviceKey::parse("curve-key-peer").unwrap();
        state
            .sync_devices(&[directory_device("PEER", &key, true)], 10)
            .unwrap();
        let id = MatrixDeviceId::parse("PEER").unwrap();
        assert_eq!(
            state
                .adapter
                .as_ref()
                .unwrap()
                .directory
                .get(&id)
                .unwrap()
                .verification,
            VerificationState::Verified
        );
        let epoch_before = state.trust_epoch;
        let affected: BTreeSet<String> = ["PEER".to_owned()].into_iter().collect();
        let outcome = state.apply_trust_change(&affected, 20);
        assert!(outcome.revoked_devices.contains(&"PEER".to_owned()));
        assert_eq!(state.trust_epoch, epoch_before.wrapping_add(1));
        assert!(!state.devices.get("PEER").unwrap().verified);
        assert_eq!(
            state
                .adapter
                .as_ref()
                .unwrap()
                .directory
                .get(&id)
                .unwrap()
                .verification,
            VerificationState::Reset
        );
    }

    #[test]
    fn pending_cap_rate_limit_expiry_and_single_use_are_bounded() {
        let mut state = AuthState::new();
        state.boot_generation = 7;
        for index in 0..MAX_PENDING_APPROVALS {
            let requester = format!("R{index}");
            state.admit_enrollment_request(&requester, 1_000).unwrap();
            let request_id = state
                .insert_pending_request(pending(&requester), 1_000)
                .unwrap();
            let stored = state.pending_requests.get(&request_id).unwrap();
            assert_eq!(stored.challenge.len(), 32);
            assert_eq!(stored.expires_at_ms, 1_000 + ENROLLMENT_EXPIRY_MS);
            assert_eq!(stored.boot_generation, 7);
        }
        assert!(state.admit_enrollment_request("R-NEW", 1_000).is_err());
        // Expiry removes all pending requests and records them closed.
        let expired = state.sweep_pending(1_000 + ENROLLMENT_EXPIRY_MS);
        assert_eq!(expired, MAX_PENDING_APPROVALS);
        assert!(state.pending_requests.is_empty());
        assert_eq!(state.closed_requests.len(), MAX_PENDING_APPROVALS);

        // Duplicate pending requester is refused even below the cap.
        let mut state = AuthState::new();
        state.admit_enrollment_request("R", 1_000).unwrap();
        let request_id = state.insert_pending_request(pending("R"), 1_000).unwrap();
        assert!(state.admit_enrollment_request("R", 1_001).is_err());
        // Single-use claim and reopen on failed delivery.
        let claimed = state
            .claim_pending_decision(&request_id, "approved", 1_002)
            .unwrap();
        assert_eq!(state.closed_state(&request_id), Some("approved"));
        assert!(
            state
                .claim_pending_decision(&request_id, "denied", 1_003)
                .is_err()
        );
        state.reopen_pending_decision(claimed);
        assert!(state.pending_requests.contains_key(&request_id));
        assert_eq!(state.closed_state(&request_id), None);

        // Rate limit is enforced per requester window.
        let mut state = AuthState::new();
        for _ in 0..ENROLLMENT_RATE_MAX {
            state.admit_enrollment_request("R", 1_000).unwrap();
        }
        assert!(state.admit_enrollment_request("R", 1_000).is_err());
        assert!(state.admit_enrollment_request("R", 61_000).is_ok());
    }

    #[test]
    fn restore_removes_grants_derived_from_reset_approver() {
        let mut state = AuthState::new();
        let trust = DeviceTrustState {
            schema_version: 1,
            devices: vec![DeviceTrustRecord {
                device_id: "ADMIN".into(),
                key: Some("curve-key-ADMIN".into()),
                verified: false,
                verification_reset: true,
            }],
        };
        let approvals = ApprovalState {
            schema_version: 1,
            approved_devices: vec![
                ApprovedDevice {
                    device_id: "DERIVED".into(),
                    key_fingerprint: "derived-fp".into(),
                    delegated_by: Some("ADMIN".into()),
                    approved_at_ms: 1,
                },
                ApprovedDevice {
                    device_id: "KEEP".into(),
                    key_fingerprint: "keep-fp".into(),
                    delegated_by: None,
                    approved_at_ms: 1,
                },
            ],
            approvers: vec![
                ApproverRecord {
                    device_id: "ADMIN".into(),
                    key_fingerprint: "admin-fp".into(),
                    granted_at_ms: 1,
                },
                ApproverRecord {
                    device_id: "KEEP_APPROVER".into(),
                    key_fingerprint: "keep-approver-fp".into(),
                    granted_at_ms: 1,
                },
            ],
        };
        state
            .restore(RestoredState {
                credentials: None,
                approvals,
                policies: ServicePolicyState::empty(),
                audit_log: AuditLog::empty(),
                device_trust: trust,
            })
            .unwrap();
        let approved: Vec<&str> = state
            .approvals
            .approved_devices
            .iter()
            .map(|device| device.device_id.as_str())
            .collect();
        assert_eq!(approved, vec!["KEEP"]);
        let approvers: Vec<&str> = state
            .approvals
            .approvers
            .iter()
            .map(|approver| approver.device_id.as_str())
            .collect();
        assert_eq!(approvers, vec!["KEEP_APPROVER"]);
        assert!(state.device_trust.is_reset("ADMIN"));
    }

    #[test]
    fn reconcile_approvals_drops_grants_derived_from_reset_approver() {
        let mut state = state_with_own_identity();
        let approver_key = DeviceKey::parse("curve-key-ADMIN").unwrap();
        let derived_key = DeviceKey::parse("curve-key-DERIVED").unwrap();
        state.device_trust.upsert(DeviceTrustRecord {
            device_id: "ADMIN".into(),
            key: Some(approver_key.as_str().to_owned()),
            verified: false,
            verification_reset: true,
        });
        state.approvals = ApprovalState {
            schema_version: 1,
            approved_devices: vec![ApprovedDevice {
                device_id: "DERIVED".into(),
                key_fingerprint: derived_key.short_fingerprint(),
                delegated_by: Some("ADMIN".into()),
                approved_at_ms: 1,
            }],
            approvers: vec![ApproverRecord {
                device_id: "ADMIN".into(),
                key_fingerprint: approver_key.short_fingerprint(),
                granted_at_ms: 1,
            }],
        };
        let devices = [
            directory_device("ADMIN", &approver_key, true),
            directory_device("DERIVED", &derived_key, true),
        ];
        assert!(state.reconcile_approvals(&devices));
        assert!(state.approvals.approved_devices.is_empty());
    }

    #[test]
    fn clear_session_clears_session_state_and_advances_trust_epoch() {
        use crate::store::SecretText;
        let mut state = state_with_own_identity();
        state.credentials = Some(StoredCredentials {
            schema_version: 1,
            user_id: "@alice:example.org".into(),
            device_id: "WORK".into(),
            homeserver: "https://matrix.example.org".into(),
            access_token: SecretText::new("token"),
            refresh_token: None,
            oauth_session_json: None,
            saved_at_ms: 1,
        });
        let key = DeviceKey::parse("curve-key-peer").unwrap();
        state
            .sync_devices(&[directory_device("PEER", &key, true)], 10)
            .unwrap();
        state.pending_requests.insert("req".into(), pending("PEER"));
        state
            .requester_prompts
            .insert("req".into(), pending("WORK"));
        state.outgoing_requests.insert("out".into(), "PEER".into());
        let epoch = state.trust_epoch;
        assert!(state.clear_session());
        assert!(state.credentials.is_none());
        assert!(state.own_identity.is_none());
        assert!(state.devices.is_empty());
        assert!(state.adapter.is_none());
        assert!(state.pending_requests.is_empty());
        assert!(state.requester_prompts.is_empty());
        assert!(state.outgoing_requests.is_empty());
        assert!(state.trust_epoch > epoch);
        assert!(!state.clear_session());
        assert!(state.trust_epoch > epoch + 1);
    }
}
