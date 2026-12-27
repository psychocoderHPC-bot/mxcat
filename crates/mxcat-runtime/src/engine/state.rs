// SPDX-FileCopyrightText: 2026 mxcat contributors
// SPDX-License-Identifier: MPL-2.0

//! Restored runtime profile state and local approval/enrollment bookkeeping.

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use mxcat_matrix::adapter::MatrixAdapter;
use mxcat_matrix::identity::{
    DeviceDirectory, DeviceId as MatrixDeviceId, DeviceKey, RequestId as MatrixRequestId, UserId,
    VerificationState, short_display_fingerprint_from_sha256,
};
use sha2::{Digest, Sha256};

use super::backend::{DirectoryDevice, OwnIdentity, SessionGeneration};
use super::proto::random_hex_16;
use super::{EngineError, proto::now_ms};
use crate::ipc::ApprovalRequestInfo;
use crate::store::{
    ApprovalState, ApprovedDevice, ApproverRecord, AuditDecision, AuditLog, AuditRecord,
    DeviceTrustRecord, DeviceTrustState, EnrollmentReplayRecord, EnrollmentReplayState,
    MAX_ENROLLMENT_REPLAY_RECORDS, RestoredState, ServicePolicyRecord, ServicePolicyState,
    StoredCredentials,
};

/// Maximum pending delegated enrollment requests.
pub const MAX_PENDING_APPROVALS: usize = 16;
/// Maximum tracked outgoing access requests. Oldest entries are evicted when
/// the bound is reached and all entries expire with the enrollment TTL.
pub const MAX_OUTGOING_REQUESTS: usize = MAX_PENDING_APPROVALS;
/// Enrollment request expiry (120 s).
pub const ENROLLMENT_EXPIRY_MS: u64 = 120_000;
/// Rate limit window for enrollment requests (60 s).
pub const ENROLLMENT_RATE_WINDOW_MS: u64 = 60_000;
/// Maximum enrollment requests per requester per window.
pub const ENROLLMENT_RATE_MAX: usize = 5;
/// Minimum authenticated enrollment-message deduplication window.
///
/// Covers the 120 s enrollment TTL plus two 10 s clock-skew terms, including
/// reception at the maximum early skew.
pub const ENROLLMENT_DEDUP_MS: u64 = mxcat_protocol::DEDUP_WINDOW_MS;
const _: () = assert!(
    ENROLLMENT_DEDUP_MS
        >= mxcat_protocol::MAX_ENROLLMENT_TTL_MS + 2 * mxcat_protocol::MAX_CLOCK_SKEW_MS
);
/// Bounded enrollment deduplication cache capacity. Unexpired entries are
/// never evicted; a full cache rejects new messages fail-closed.
pub const ENROLLMENT_DEDUP_CAPACITY: usize = MAX_ENROLLMENT_REPLAY_RECORDS;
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
    /// Full SHA-256 fingerprint of the requester key binding.
    pub requester_key_fingerprint: String,
    /// Named approver device id.
    pub approver_device: String,
    /// Pinned full SHA-256 fingerprint of the named approver key.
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

/// Trust/reset state captured when an explicit SAS verification starts.
///
/// Completion must compare this snapshot with current state so a trust reset
/// or Reset-marker mutation that happens during the live flow cannot be
/// confused with a Reset that already existed at flow start.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct VerificationTrustSnapshot {
    /// Whether an explicit verification Reset existed at flow start.
    pub started_reset: bool,
    /// Per-device trust/reset mutation generation at flow start.
    pub generation: u64,
}

/// Result of checking one authenticated enrollment message against the
/// consumed-ID cache. A newly accepted message carries the bounded snapshot
/// that must be persisted fail-closed before side effects.
#[derive(Debug, Clone)]
pub enum EnrollmentReplayCheckResult {
    Replay,
    CapacityExceeded,
    Accepted(EnrollmentReplayState),
}

/// Restored credentials, approvals, policies and live local bindings.
pub struct AuthState {
    /// Restored profile credentials.
    pub credentials: Option<StoredCredentials>,
    /// Persistent profile account binding retained across logout.
    pub account_binding: Option<String>,
    /// Monotonic credential generation bumped whenever credentials are
    /// cleared or replaced outside a refresh.
    pub credentials_epoch: u64,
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
    /// Backend live-session install generation matching `own_identity`.
    pub own_session_generation: Option<SessionGeneration>,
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
    /// Creation wall time for each outgoing access request, bounded together
    /// with `outgoing_requests`.
    outgoing_request_times: BTreeMap<String, u64>,
    /// Last restored or refreshed device error, for diagnostics only.
    pub restore_complete: bool,
    /// Monotonic generation bumped on any trust-relevant directory,
    /// verification or approval mutation. Commands capture this with a
    /// directory snapshot and re-check it under the approval gate before
    /// applying a stale snapshot.
    pub trust_epoch: u64,
    /// Per-device trust/reset mutation generations captured by active SAS
    /// verification flows. Repeated resets for an already-reset device still
    /// advance this generation even when persisted fields are unchanged.
    device_trust_generations: BTreeMap<String, u64>,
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
            account_binding: None,
            credentials_epoch: 0,
            approvals: ApprovalState::empty(),
            policies: ServicePolicyState::empty(),
            device_trust: DeviceTrustState::empty(),
            devices: BTreeMap::new(),
            adapter: None,
            boot_generation: now_ms().max(1),
            own_identity: None,
            own_session_generation: None,
            pending_requests: BTreeMap::new(),
            requester_prompts: BTreeMap::new(),
            closed_requests: BTreeMap::new(),
            audit_log: AuditLog::empty(),
            enrollment_rates: BTreeMap::new(),
            enrollment_seen: BTreeMap::new(),
            outgoing_requests: BTreeMap::new(),
            outgoing_request_times: BTreeMap::new(),
            restore_complete: false,
            trust_epoch: 0,
            device_trust_generations: BTreeMap::new(),
            device_trust_dirty: false,
        }
    }

    /// Advance the trust-state generation after a trust-relevant mutation.
    pub fn bump_trust_epoch(&mut self) {
        self.trust_epoch = self.trust_epoch.wrapping_add(1);
    }

    /// Advance one device's trust/reset mutation generation.
    pub(crate) fn bump_device_trust_generation(&mut self, device_id: &str) {
        let generation = self
            .device_trust_generations
            .entry(device_id.to_owned())
            .or_insert(0);
        *generation = generation.wrapping_add(1);
    }

    /// Current trust/reset mutation generation for one device.
    pub fn device_trust_generation(&self, device_id: &str) -> u64 {
        self.device_trust_generations
            .get(device_id)
            .copied()
            .unwrap_or(0)
    }

    /// Capture the trust/reset baseline for a starting SAS verification flow.
    pub fn verification_trust_snapshot(&self, device: &str) -> VerificationTrustSnapshot {
        VerificationTrustSnapshot {
            started_reset: self.device_verification_reset(device),
            generation: self.device_trust_generation(device),
        }
    }

    /// Advance the credential generation after credentials are replaced or
    /// cleared, invalidating any in-flight refresh result.
    pub fn bump_credentials_epoch(&mut self) {
        self.credentials_epoch = self.credentials_epoch.wrapping_add(1);
    }

    /// Validate and install state restored from the profile store.
    ///
    /// Sessions and jobs are deliberately absent: a restart restores
    /// credentials, approvals and policies only, never stale ownership.
    pub fn restore(&mut self, state: RestoredState) -> Result<(), EngineError> {
        if let Some(credentials) = &state.credentials {
            credentials.validate().map_err(EngineError::Storage)?;
        }
        if let Some(binding) = &state.account_binding {
            binding.validate().map_err(EngineError::Storage)?;
            if let Some(credentials) = &state.credentials
                && binding.user_id != credentials.user_id
            {
                return Err(EngineError::AccountMismatch(
                    "stored profile account binding does not match stored credentials".into(),
                ));
            }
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
        self.account_binding = state
            .account_binding
            .map(|binding| binding.user_id)
            .or_else(|| {
                state
                    .credentials
                    .as_ref()
                    .map(|credentials| credentials.user_id.clone())
            });
        self.credentials = state.credentials;
        self.bump_credentials_epoch();
        self.approvals = state.approvals;
        self.policies = state.policies;
        self.audit_log = state.audit_log;
        let restored_device_ids: Vec<String> = state
            .device_trust
            .devices
            .iter()
            .map(|record| record.device_id.clone())
            .collect();
        self.device_trust = state.device_trust;
        self.device_trust_dirty = false;
        let mut invalidated_devices: BTreeSet<String> =
            self.device_trust_generations.keys().cloned().collect();
        invalidated_devices.extend(restored_device_ids);
        for device_id in invalidated_devices {
            self.bump_device_trust_generation(&device_id);
        }
        // Enforce the design section 4.2 provenance chain on restore: an
        // approver must be a directly approved local root whose pinned key
        // matches persisted continuity state, and delegated grants derived
        // from anything else (including reset/unverified/chained approvers)
        // fail closed before any session or command can observe them.
        let trust = &self.device_trust;
        sanitize_approval_provenance(&mut self.approvals, |device_id, fingerprint| {
            match trust.get(device_id) {
                // Older profiles may not yet have a continuity record; the
                // directory reconcilers revalidate against live key state.
                None => true,
                Some(record) => {
                    !record.verification_reset
                        && record.verified
                        && record
                            .key
                            .as_deref()
                            .and_then(|key| DeviceKey::parse(key).ok())
                            .is_some_and(|key| key.full_fingerprint() == fingerprint)
                }
            }
        });
        self.devices.clear();
        self.adapter = None;
        self.pending_requests.clear();
        self.requester_prompts.clear();
        self.closed_requests.clear();
        self.enrollment_rates.clear();
        self.enrollment_seen.clear();
        self.outgoing_requests.clear();
        self.outgoing_request_times.clear();
        self.boot_generation = now_ms().max(1);
        self.own_identity = None;
        self.own_session_generation = None;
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
        let previous = self.device_trust.get(device_id).cloned();
        let record = DeviceTrustRecord {
            device_id: device_id.to_owned(),
            key,
            verified,
            verification_reset,
        };
        let changed = self.device_trust.upsert(record.clone());
        if changed {
            self.device_trust_dirty = true;
            let trust_reset_changed = match &previous {
                Some(prior) => {
                    prior.key.as_ref() != record.key.as_ref()
                        || prior.verification_reset != record.verification_reset
                        || (prior.verified && !record.verified)
                }
                // A new verification/reset record invalidates active flows; a
                // first-time verified snapshot alone does not.
                None => record.verification_reset || !record.verified,
            };
            if trust_reset_changed {
                self.bump_device_trust_generation(device_id);
            }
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
        // A reset event advances the generation even when the device already
        // held an identical persisted Reset record.
        self.bump_device_trust_generation(device_id);
    }

    /// Clear all session-bound state and advance the trust epoch.
    ///
    /// Callers hold the approval gate. Device trust continuity/reset markers
    /// and approvals are intentionally retained: they outlive one session.
    pub fn clear_session(&mut self) -> bool {
        let had_credentials = self.credentials.take().is_some();
        self.bump_credentials_epoch();
        self.own_identity = None;
        self.own_session_generation = None;
        self.devices.clear();
        let mut invalidated_devices: BTreeSet<String> =
            self.device_trust_generations.keys().cloned().collect();
        invalidated_devices.extend(
            self.device_trust
                .devices
                .iter()
                .map(|record| record.device_id.clone()),
        );
        for device_id in invalidated_devices {
            self.bump_device_trust_generation(&device_id);
        }
        self.adapter = None;
        self.clear_transient_enrollment_state();
        self.bump_trust_epoch();
        had_credentials
    }

    /// Clear session-bound pending enrollment requests, prompts and rate
    /// windows (used by logout under the approval gate). Consumed enrollment
    /// message IDs remain retained for their replay window.
    pub fn clear_transient_enrollment_state(&mut self) {
        self.pending_requests.clear();
        self.requester_prompts.clear();
        self.outgoing_requests.clear();
        self.outgoing_request_times.clear();
        self.enrollment_rates.clear();
    }

    /// Install credentials and the attached live session identity for a
    /// completed login, clearing session-bound state while preserving account
    /// binding, approvals and device trust. Rebuilds the adapter for the new
    /// own device. Callers hold the approval gate.
    pub fn install_login_session(
        &mut self,
        credentials: StoredCredentials,
        identity: OwnIdentity,
        session_generation: SessionGeneration,
    ) -> Result<(), EngineError> {
        if identity.user_id != credentials.user_id || identity.device_id != credentials.device_id {
            return Err(EngineError::LoginAccountMismatch(
                "authorization returned inconsistent backend session metadata".into(),
            ));
        }
        let user = UserId::parse(&credentials.user_id)
            .map_err(|err| EngineError::InvalidRequest(err.to_string()))?;
        let device = MatrixDeviceId::parse(&credentials.device_id)
            .map_err(|err| EngineError::InvalidRequest(err.to_string()))?;
        self.clear_session();
        self.account_binding = Some(credentials.user_id.clone());
        self.credentials = Some(credentials);
        self.own_identity = Some(identity);
        self.own_session_generation = Some(session_generation);
        self.adapter = Some(MatrixAdapter::with_os_random(
            user,
            device,
            self.boot_generation,
        ));
        Ok(())
    }

    /// Cancel pending enrollment requests, requester prompts and outgoing
    /// request bindings that involve any revoked device. Returns cancelled
    /// records for audit and marks each request id closed as cancelled.
    pub fn cancel_pending_for_revoked(
        &mut self,
        revoked: &BTreeSet<String>,
    ) -> Vec<PendingApproval> {
        if revoked.is_empty() {
            return Vec::new();
        }
        let involves_revoked = |request: &PendingApproval| {
            revoked.contains(&request.requester_device)
                || revoked.contains(&request.approver_device)
                || revoked.contains(&request.listener_device)
        };
        let pending_ids: Vec<String> = self
            .pending_requests
            .iter()
            .filter(|(_, request)| involves_revoked(request))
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
            .filter(|(_, prompt)| involves_revoked(prompt))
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
        cancelled
    }

    /// Whether the device currently has an explicit verification Reset marker.
    pub fn device_verification_reset(&self, device: &str) -> bool {
        self.device_trust.is_reset(device)
            || MatrixDeviceId::parse(device).ok().is_some_and(|device_id| {
                self.adapter.as_ref().is_some_and(|adapter| {
                    adapter
                        .directory
                        .get(&device_id)
                        .is_some_and(|record| record.verification == VerificationState::Reset)
                })
            })
    }

    fn validate_device_verification_target(
        &mut self,
        device: &str,
        expected_key_fingerprint: &str,
        snapshot: VerificationTrustSnapshot,
    ) -> Result<(MatrixDeviceId, DeviceKey), EngineError> {
        let device_id = MatrixDeviceId::parse(device)
            .map_err(|err| EngineError::InvalidRequest(err.to_string()))?;
        let trust_reset = self.device_trust.is_reset(device);
        let current_generation = self.device_trust_generation(device);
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
        if key.full_fingerprint() != expected_key_fingerprint {
            return Err(EngineError::TrustRequired(
                "device key changed during verification; verification cannot restore trust".into(),
            ));
        }
        if current_generation != snapshot.generation {
            return Err(EngineError::TrustRequired(
                "device trust state changed during verification; verify again".into(),
            ));
        }
        let current_reset = record.verification == VerificationState::Reset || trust_reset;
        if current_reset != snapshot.started_reset {
            return Err(EngineError::TrustRequired(
                "device verification state changed during verification; verify again".into(),
            ));
        }
        Ok((device_id, key))
    }

    /// Validate all auth-adjacent device trust, Reset and key conditions for
    /// completing an explicit SAS verification without mutating state.
    pub fn validate_device_verification(
        &mut self,
        device: &str,
        expected_key_fingerprint: &str,
        snapshot: VerificationTrustSnapshot,
    ) -> Result<(), EngineError> {
        self.validate_device_verification_target(device, expected_key_fingerprint, snapshot)
            .map(|_| ())
    }

    /// Explicitly mark a device verified after a completed SAS confirmation.
    ///
    /// `expected_key_fingerprint` is the full SHA-256 key fingerprint captured
    /// when the SAS flow started, and `snapshot` captures the per-device
    /// trust/reset generation and Reset state at that time. Completion fails
    /// closed with `TrustRequired` if the directory key rotated, a session was
    /// revoked, a trust reset/mutation occurred, or the Reset state changed
    /// during the flow; a Reset that already existed for the captured key at
    /// start is the fresh verification requested after rotation and may be
    /// cleared only when unchanged. Callers hold the approval gate and persist
    /// the result.
    pub fn mark_device_verified(
        &mut self,
        device: &str,
        expected_key_fingerprint: &str,
        snapshot: VerificationTrustSnapshot,
    ) -> Result<(), EngineError> {
        let (device_id, key) =
            self.validate_device_verification_target(device, expected_key_fingerprint, snapshot)?;
        let adapter = self.ensure_adapter()?;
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

    /// Account the profile is bound to, retained across logout.
    pub fn bound_account(&self) -> Option<String> {
        self.account_binding.clone().or_else(|| {
            self.credentials
                .as_ref()
                .map(|credentials| credentials.user_id.clone())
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

    /// Approved peers with their exact full SHA-256 key bindings in core form.
    pub fn approved_peer_bindings(&self) -> Vec<(mxcat_core::DeviceId, String)> {
        self.approvals
            .approved_devices
            .iter()
            .filter_map(|device| {
                mxcat_core::DeviceId::new(&device.device_id)
                    .ok()
                    .map(|id| (id, device.key_fingerprint.clone()))
            })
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

    /// Pinned approver full SHA-256 key fingerprint when `device_id` is configured.
    pub fn approver_key_fingerprint(&self, device_id: &str) -> Option<&str> {
        self.approvals
            .approvers
            .iter()
            .find(|approver| approver.device_id == device_id)
            .map(|approver| approver.key_fingerprint.as_str())
    }

    /// Pinned approved-peer full SHA-256 key fingerprint when `device_id` has approval.
    pub fn approved_key_fingerprint(&self, device_id: &str) -> Option<&str> {
        self.approvals
            .approved_devices
            .iter()
            .find(|device| device.device_id == device_id)
            .map(|device| device.key_fingerprint.as_str())
    }

    /// Whether `device_id` holds local approval pinned to the full SHA-256
    /// `fingerprint`.
    pub fn is_approved_with_fingerprint(&self, device_id: &str, fingerprint: &str) -> bool {
        !fingerprint.is_empty() && self.approved_key_fingerprint(device_id) == Some(fingerprint)
    }

    /// Whether `device_id` holds a direct, non-delegated local approval pinned
    /// to `fingerprint`. Only such local roots may act as delegated approvers
    /// (design section 4.2: approver privileges are never transitive).
    pub fn is_root_approved_with_fingerprint(&self, device_id: &str, fingerprint: &str) -> bool {
        !fingerprint.is_empty()
            && self.approvals.approved_devices.iter().any(|device| {
                device.device_id == device_id
                    && device.delegated_by.is_none()
                    && device.key_fingerprint == fingerprint
            })
    }

    /// Whether `device_id` is an active root approver pinned to `fingerprint`
    /// and not under verification reset.
    pub fn is_active_approver_with_fingerprint(&self, device_id: &str, fingerprint: &str) -> bool {
        !fingerprint.is_empty()
            && !self.device_trust.is_reset(device_id)
            && self.approver_key_fingerprint(device_id) == Some(fingerprint)
            && self.is_root_approved_with_fingerprint(device_id, fingerprint)
    }

    /// Local device full SHA-256 key fingerprint from the live identity or
    /// device snapshot.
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
        DeviceKey::parse(key).ok().map(|key| key.full_fingerprint())
    }

    /// Record an audit decision in memory and return the bounded snapshot.
    pub fn record_audit(&mut self, record: AuditRecord) -> AuditLog {
        self.audit_log.push(record);
        self.audit_log.clone()
    }

    /// Whether an authenticated enrollment message id must be rejected because
    /// it was already seen inside the deduplication window or the cache is
    /// full. Returns true for either fail-closed condition.
    pub fn check_enrollment_replay(
        &mut self,
        sender_device: &str,
        sender_key_fingerprint: &str,
        message_id: &str,
        now: u64,
    ) -> bool {
        !matches!(
            self.check_enrollment_replay_state(
                sender_device,
                sender_key_fingerprint,
                message_id,
                now
            ),
            EnrollmentReplayCheckResult::Accepted(_)
        )
    }

    /// Checks and records an authenticated enrollment message id, returning
    /// the bounded replay-state snapshot for durable persistence when new.
    /// Unexpired entries are never evicted; a full cache rejects new ids.
    pub fn check_enrollment_replay_state(
        &mut self,
        sender_device: &str,
        sender_key_fingerprint: &str,
        message_id: &str,
        now: u64,
    ) -> EnrollmentReplayCheckResult {
        self.enrollment_seen.retain(|_, expires| *expires >= now);
        let key = (
            sender_device.to_owned(),
            sender_key_fingerprint.to_owned(),
            message_id.to_owned(),
        );
        if self.enrollment_seen.contains_key(&key) {
            return EnrollmentReplayCheckResult::Replay;
        }
        if self.enrollment_seen.len() >= ENROLLMENT_DEDUP_CAPACITY {
            return EnrollmentReplayCheckResult::CapacityExceeded;
        }
        self.enrollment_seen
            .insert(key, now.saturating_add(ENROLLMENT_DEDUP_MS));
        EnrollmentReplayCheckResult::Accepted(self.enrollment_replay_snapshot())
    }

    /// Bounded snapshot of live consumed enrollment message IDs.
    #[must_use]
    pub fn enrollment_replay_snapshot(&self) -> EnrollmentReplayState {
        EnrollmentReplayState {
            schema_version: crate::store::STATE_SCHEMA_VERSION,
            entries: self
                .enrollment_seen
                .iter()
                .map(
                    |((sender_device, sender_key_fingerprint, message_id), expires_at_ms)| {
                        EnrollmentReplayRecord {
                            sender_device: sender_device.clone(),
                            sender_key_fingerprint: sender_key_fingerprint.clone(),
                            message_id: message_id.clone(),
                            expires_at_ms: *expires_at_ms,
                        }
                    },
                )
                .collect(),
        }
    }

    /// Installs persisted consumed enrollment message IDs, pruning expired
    /// entries against `now`. Returns whether expired entries were removed.
    pub fn install_enrollment_replay(
        &mut self,
        replay: EnrollmentReplayState,
        now: u64,
    ) -> Result<bool, EngineError> {
        replay.validate().map_err(EngineError::Storage)?;
        let _total = replay.entries.len();
        self.enrollment_seen.clear();
        let mut live = 0usize;
        for entry in replay.entries {
            if entry.expires_at_ms >= now {
                self.enrollment_seen.insert(
                    (
                        entry.sender_device,
                        entry.sender_key_fingerprint,
                        entry.message_id,
                    ),
                    entry.expires_at_ms,
                );
                live += 1;
            }
        }
        Ok(live != _total)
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
        self.sync_devices_with_outcome(devices, now).map(|_| ())
    }

    /// Synchronize a backend device snapshot and report any approval/audit
    /// changes caused by revoking stale approvals or approvers.
    pub fn sync_devices_with_outcome(
        &mut self,
        devices: &[DirectoryDevice],
        now: u64,
    ) -> Result<TrustChangeOutcome, EngineError> {
        let snapshot_devices: BTreeMap<String, DirectoryDevice> = devices
            .iter()
            .map(|device| (device.device_id.clone(), device.clone()))
            .collect();
        let prior_devices = std::mem::replace(&mut self.devices, snapshot_devices);
        let mut changed = prior_devices != self.devices;
        if self.own_user_id().is_none() {
            if changed {
                self.bump_trust_epoch();
            }
            return Ok(TrustChangeOutcome::default());
        }
        let approvals = self.approvals.approved_devices.clone();
        let approvers = self.approvals.approvers.clone();
        let prior_trust = self.device_trust.clone();
        let mut trust_updates: Vec<(String, Option<String>, bool, bool)> = Vec::new();
        let mut trust_generation_bumps: BTreeSet<String> = BTreeSet::new();
        let adapter_result = (|| -> Result<(), EngineError> {
            let adapter = self.ensure_adapter()?;
            let directory_epoch = adapter.directory.epoch();
            let enrolled_approvers = adapter.enrollment.list_approvers();
            for device in devices {
                let Ok(device_id) = MatrixDeviceId::parse(&device.device_id) else {
                    continue;
                };
                if prior_devices.get(&device.device_id).is_some_and(|prior| {
                    prior.key.as_ref() != device.key.as_ref()
                        || (prior.verified && !device.verified)
                }) {
                    trust_generation_bumps.insert(device.device_id.clone());
                }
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
                if update.key_changed || update.verification_reset || update.session_revoked {
                    trust_generation_bumps.insert(device.device_id.clone());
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
                    let key_changed = prior_key != key;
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
                        trust_generation_bumps.insert(device.device_id.clone());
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
                if key.full_fingerprint() != approval.key_fingerprint {
                    continue;
                }
                if !record.approval.is_approved() {
                    let applied = if let Some(approver) = &approval.delegated_by {
                        let Ok(approver_device) = MatrixDeviceId::parse(approver) else {
                            continue;
                        };
                        let mut hasher = Sha256::new();
                        hasher.update(b"mxcat-persisted-delegated-approval");
                        hasher.update(approval.device_id.as_bytes());
                        hasher.update(approval.key_fingerprint.as_bytes());
                        hasher.update(approver.as_bytes());
                        hasher.update(approval.approved_at_ms.to_be_bytes());
                        let digest = hasher.finalize();
                        let mut request_bytes = [0u8; 16];
                        request_bytes.copy_from_slice(&digest[..16]);
                        adapter
                            .directory
                            .apply_delegated_grant(
                                &device_id,
                                &key,
                                approver_device,
                                MatrixRequestId::from_bytes(request_bytes),
                                approval.approved_at_ms.max(now),
                            )
                            .is_ok()
                    } else {
                        adapter
                            .trust_device(&device_id, &key, approval.approved_at_ms.max(now))
                            .is_ok()
                    };
                    if applied {
                        changed = true;
                    }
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
        let mut reconcile_outcome = TrustChangeOutcome::default();
        if adapter_result.is_ok() {
            for (device_id, key, verified, verification_reset) in trust_updates {
                if self.set_device_trust(&device_id, key, verified, verification_reset) {
                    changed = true;
                }
            }
            for device_id in &trust_generation_bumps {
                self.bump_device_trust_generation(device_id);
            }
            reconcile_outcome = self.reconcile_approvals_inner(devices, now);
            if reconcile_outcome.approvals_changed || reconcile_outcome.audit_changed {
                changed = true;
            }
        }
        if changed {
            self.bump_trust_epoch();
        }
        adapter_result.map(|_| reconcile_outcome)
    }

    /// Drop approvals whose device is missing from the authoritative directory,
    /// whose live key no longer matches, or which lost Matrix verification.
    /// Missing/unknown devices fail closed. Returns true when approvals changed.
    pub fn reconcile_approvals(&mut self, devices: &[DirectoryDevice]) -> bool {
        let outcome = self.reconcile_approvals_at(devices, now_ms());
        outcome.approvals_changed || outcome.audit_changed
    }

    /// Reconcile approvals and pending enrollment state against a fresh device
    /// snapshot, recording audit entries with an explicit timestamp.
    pub fn reconcile_approvals_at(
        &mut self,
        devices: &[DirectoryDevice],
        now: u64,
    ) -> TrustChangeOutcome {
        let outcome = self.reconcile_approvals_inner(devices, now);
        if outcome.approvals_changed || outcome.audit_changed {
            self.bump_trust_epoch();
        }
        outcome
    }

    fn reconcile_approvals_inner(
        &mut self,
        devices: &[DirectoryDevice],
        now: u64,
    ) -> TrustChangeOutcome {
        let map: BTreeMap<&str, &DirectoryDevice> = devices
            .iter()
            .map(|device| (device.device_id.as_str(), device))
            .collect();
        let previous_approvers: BTreeSet<String> = self
            .approvals
            .approvers
            .iter()
            .map(|approver| approver.device_id.clone())
            .collect();
        let prior_approved = self.approvals.approved_devices.clone();
        let trust = &self.device_trust;
        let changed_ids =
            sanitize_approval_provenance(&mut self.approvals, |device_id, fingerprint| {
                let trust_ok = match trust.get(device_id) {
                    Some(record) => {
                        !record.verification_reset
                            && record.verified
                            && record
                                .key
                                .as_deref()
                                .and_then(|key| DeviceKey::parse(key).ok())
                                .is_some_and(|key| key.full_fingerprint() == fingerprint)
                    }
                    None => true,
                };
                trust_ok
                    && map.get(device_id).is_some_and(|device| {
                        device.verified
                            && device
                                .key
                                .as_deref()
                                .and_then(|key| DeviceKey::parse(key).ok())
                                .is_some_and(|key| key.full_fingerprint() == fingerprint)
                    })
            });
        if changed_ids.is_empty() {
            return TrustChangeOutcome::default();
        }
        for device_id in &changed_ids {
            self.bump_device_trust_generation(device_id);
        }
        let current_approvers: BTreeSet<&str> = self
            .approvals
            .approvers
            .iter()
            .map(|approver| approver.device_id.as_str())
            .collect();
        let removed_approvers: Vec<String> = previous_approvers
            .into_iter()
            .filter(|approver| !current_approvers.contains(approver.as_str()))
            .collect();
        let removed_approved: Vec<ApprovedDevice> = prior_approved
            .into_iter()
            .filter(|device| !self.approvals.approved_devices.contains(device))
            .collect();
        let approved_ids: BTreeSet<String> = self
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
        let revoked: BTreeSet<String> = changed_ids;
        self.apply_approval_removals(&removed_approvers, &removed_approved, &revoked, now)
    }

    fn apply_approval_removals(
        &mut self,
        removed_approvers: &[String],
        removed_approved: &[ApprovedDevice],
        revoked: &BTreeSet<String>,
        now: u64,
    ) -> TrustChangeOutcome {
        let own_device = self.own_device_id().unwrap_or_else(|| "local".to_owned());
        let boot_generation = self.boot_generation;
        for device in revoked {
            self.bump_device_trust_generation(device);
        }
        if let Some(adapter) = self.adapter.as_mut() {
            for device in revoked {
                if let Ok(device_id) = MatrixDeviceId::parse(device) {
                    let _ = adapter.revoke_trust(&device_id);
                }
            }
            for approver in removed_approvers {
                if let Ok(device_id) = MatrixDeviceId::parse(approver) {
                    let _ = adapter
                        .enrollment
                        .remove_approver(&mut adapter.directory, &device_id);
                }
            }
        }

        let cancelled = self.cancel_pending_for_revoked(revoked);
        self.retain_outgoing_request_times();

        for pending in &cancelled {
            self.audit_log
                .push(pending.audit_record(now, &own_device, AuditDecision::Cancelled));
        }
        for approver in removed_approvers {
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
        for device in removed_approved {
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
        let audit_changed =
            !cancelled.is_empty() || !removed_approved.is_empty() || !removed_approvers.is_empty();
        TrustChangeOutcome {
            revoked_devices: revoked.iter().cloned().collect(),
            approvals_changed: !removed_approvers.is_empty() || !removed_approved.is_empty(),
            audit_changed,
        }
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
        let removed_approvers: Vec<String> = self
            .approvals
            .approvers
            .iter()
            .filter(|approver| affected.contains(&approver.device_id))
            .map(|approver| approver.device_id.clone())
            .collect();
        self.approvals
            .approvers
            .retain(|approver| !affected.contains(&approver.device_id));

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
        }
        self.apply_approval_removals(&removed_approvers, &removed_approved, &revoked, now)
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

    /// Validate the service's stored policy and build the local `device-v1`
    /// listener policy. A stored TOTP record is rejected so `device-v1`
    /// authorization can never be granted for a TOTP-protected service.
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
            record.validate().map_err(map_policy_error)?;
            if record.is_totp() {
                return Err(EngineError::AuthUnsupported(
                    "stored authorization policy requires TOTP; device-v1 authorization is rejected"
                        .into(),
                ));
            }
            if record.required_method != mxcat_core::AuthorizationMethod::DEVICE_V1_ID {
                return Err(EngineError::AuthUnsupported(
                    "stored authorization policy method is not device-v1".into(),
                ));
            }
        }
        Ok(mxcat_core::ListenerPolicy::device_v1_with_peers(
            self.approved_peer_bindings(),
        ))
    }

    /// Validate the stored policy for a connector-side session.
    ///
    /// Connector local authorization enforces explicit approval of the remote
    /// peer instead of running the service policy as a listener. A stored
    /// TOTP policy is accepted only when the negotiated grant is `totp-v1`,
    /// keeping a device-v1 downgrade rejected while allowing a TOTP-protected
    /// service name to be used as a connector target.
    pub fn validate_connector_policy(
        &self,
        service: &str,
        totp_negotiated: bool,
    ) -> Result<(), EngineError> {
        if let Some(record) = self
            .policies
            .policies
            .iter()
            .find(|record| record.service == service)
        {
            record.validate().map_err(map_policy_error)?;
            if record.is_totp() {
                if !totp_negotiated {
                    return Err(EngineError::AuthUnsupported(
                        "stored authorization policy requires TOTP; device-v1 connector session is rejected"
                            .into(),
                    ));
                }
            } else if record.required_method != mxcat_core::AuthorizationMethod::DEVICE_V1_ID {
                return Err(EngineError::AuthUnsupported(
                    "stored authorization policy method is not device-v1".into(),
                ));
            }
        }
        Ok(())
    }

    /// Validate the stored policy record and return its required method.
    pub fn listener_required_method(&self, service: &str) -> Result<Option<String>, EngineError> {
        if let Some(record) = self
            .policies
            .policies
            .iter()
            .find(|record| record.service == service)
        {
            record.validate().map_err(map_policy_error)?;
            Ok(Some(record.required_method.clone()))
        } else {
            Ok(None)
        }
    }

    /// Replace the in-memory service policy snapshot after a persisted change.
    pub fn install_policies(&mut self, policies: ServicePolicyState) {
        self.policies = policies;
    }

    /// Insert or replace one in-memory service policy record.
    pub fn install_policy_record(&mut self, record: ServicePolicyRecord) {
        self.policies
            .policies
            .retain(|existing| existing.service != record.service);
        self.policies.policies.push(record);
    }

    /// Refresh the entire service policy snapshot from the durable store.
    pub fn reload_policies(
        &mut self,
        store: &dyn crate::store::StateStore,
    ) -> Result<(), EngineError> {
        let policies = store.load_service_policies().map_err(map_policy_error)?;
        self.policies = policies;
        Ok(())
    }

    /// Record an outgoing access request with its creation timestamp.
    pub fn insert_outgoing_request(&mut self, request_id: String, target: String, now: u64) {
        self.prune_outgoing_requests(now);
        while self.outgoing_requests.len() >= MAX_OUTGOING_REQUESTS {
            let Some(oldest_id) = self
                .outgoing_requests
                .keys()
                .min_by_key(|id| {
                    self.outgoing_request_times
                        .get(*id)
                        .copied()
                        .unwrap_or_default()
                })
                .cloned()
            else {
                break;
            };
            self.remove_outgoing_request(&oldest_id);
        }
        self.outgoing_request_times.insert(request_id.clone(), now);
        self.outgoing_requests.insert(request_id, target);
    }

    /// Remove one outgoing access request by id.
    pub fn remove_outgoing_request(&mut self, request_id: &str) -> Option<String> {
        self.outgoing_request_times.remove(request_id);
        self.outgoing_requests.remove(request_id)
    }

    fn retain_outgoing_request_times(&mut self) {
        let live: BTreeSet<String> = self.outgoing_requests.keys().cloned().collect();
        self.outgoing_request_times
            .retain(|request_id, _| live.contains(request_id));
    }

    fn prune_outgoing_requests(&mut self, now: u64) -> usize {
        let expired: Vec<String> = self
            .outgoing_requests
            .keys()
            .filter(|request_id| {
                self.outgoing_request_times
                    .get(*request_id)
                    .is_none_or(|created| now >= created.saturating_add(ENROLLMENT_EXPIRY_MS))
            })
            .cloned()
            .collect();
        let mut removed = 0;
        for request_id in expired {
            if self.remove_outgoing_request(&request_id).is_some() {
                removed += 1;
            }
        }
        self.retain_outgoing_request_times();
        removed
    }

    /// Remove expired pending approval requests, requester prompts and
    /// unmatched outgoing access requests.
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
            self.remove_outgoing_request(request_id);
        }
        expired_requests.len() + expired_prompts.len() + self.prune_outgoing_requests(now)
    }

    /// Directory display label for a local device ID when known.
    fn display_label(&self, device_id: &str) -> Option<String> {
        if let Some(device) = self.devices.get(device_id)
            && device.label.is_some()
        {
            return device.label.clone();
        }
        let matrix_id = MatrixDeviceId::parse(device_id).ok()?;
        self.adapter
            .as_ref()?
            .directory
            .get(&matrix_id)
            .and_then(|record| record.label.clone())
    }

    /// Short fingerprint for a local device ID from pinned approvals or the
    /// authenticated directory snapshot.
    fn display_fingerprint(&self, device_id: &str) -> Option<String> {
        if let Some(fingerprint) = self.approved_key_fingerprint(device_id) {
            return Some(display_short_fingerprint(fingerprint));
        }
        if let Some(key) = self
            .devices
            .get(device_id)
            .and_then(|device| device.key.as_deref())
            .and_then(|key| DeviceKey::parse(key).ok())
        {
            return Some(key.short_fingerprint());
        }
        let matrix_id = MatrixDeviceId::parse(device_id).ok()?;
        self.adapter
            .as_ref()?
            .directory
            .get(&matrix_id)
            .and_then(|record| record.short_fingerprint())
    }

    /// Pending approval list for IPC output, including received confirmation
    /// prompts so both requester and approver can compare phrases. Each entry
    /// carries the effective account, local device label, device ID,
    /// fingerprint and expiry for the required human-facing approval display.
    pub fn pending_infos(&mut self, now: u64) -> Vec<ApprovalRequestInfo> {
        self.sweep_pending(now);
        let account = self.own_user_id();
        let pending: Vec<ApprovalRequestInfo> = self
            .pending_requests
            .values()
            .map(|request| ApprovalRequestInfo {
                request: request.request_id.clone(),
                account: account.clone(),
                device_label: self.display_label(&request.requester_device),
                device: request.requester_device.clone(),
                fingerprint: Some(display_short_fingerprint(
                    &request.requester_key_fingerprint,
                )),
                expires_in_ms: Some(request.expires_at_ms.saturating_sub(now)),
                confirmation_phrase: Some(request.confirmation_phrase.clone()),
            })
            .collect();
        let prompts: Vec<ApprovalRequestInfo> = self
            .requester_prompts
            .values()
            .map(|prompt| {
                let fingerprint = self
                    .display_fingerprint(&prompt.listener_device)
                    .or_else(|| {
                        (!prompt.approver_key_fingerprint.is_empty())
                            .then(|| display_short_fingerprint(&prompt.approver_key_fingerprint))
                    });
                ApprovalRequestInfo {
                    request: prompt.request_id.clone(),
                    account: account.clone(),
                    device_label: self.display_label(&prompt.listener_device),
                    device: prompt.listener_device.clone(),
                    fingerprint,
                    expires_in_ms: Some(prompt.expires_at_ms.saturating_sub(now)),
                    confirmation_phrase: Some(prompt.confirmation_phrase.clone()),
                }
            })
            .collect();
        let mut infos = pending;
        infos.extend(prompts);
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
        request: PendingApproval,
        now: u64,
    ) -> Result<String, EngineError> {
        let request_id = random_hex_16()?;
        self.insert_pending_request_with_id(request, request_id, now)
    }

    /// Record a pending enrollment request under the requester-visible
    /// enrollment message ID so the CLI-printed ID and approver-visible request
    /// ID are identical. Rejects malformed or replayed IDs.
    pub fn insert_pending_request_with_id(
        &mut self,
        mut request: PendingApproval,
        request_id: String,
        now: u64,
    ) -> Result<String, EngineError> {
        if request_id.len() != 32
            || !request_id
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
        {
            return Err(EngineError::AuthDenied(
                "invalid enrollment request id".into(),
            ));
        }
        if self.pending_requests.contains_key(&request_id)
            || self.requester_prompts.contains_key(&request_id)
            || self.closed_requests.contains_key(&request_id)
        {
            return Err(EngineError::AuthDenied(
                "duplicate or replayed enrollment request id".into(),
            ));
        }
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
            .get(request_id)
            .cloned()
            .ok_or_else(|| EngineError::NotFound("unknown approval request".into()))?;
        let delegated_by =
            if self.own_device_id().as_deref() == Some(request.approver_device.as_str()) {
                None
            } else {
                Some(request.approver_device.clone())
            };
        if let Some(approver) = &delegated_by {
            let fingerprint = if request.approver_key_fingerprint.is_empty() {
                self.approver_key_fingerprint(approver)
                    .unwrap_or_default()
                    .to_owned()
            } else {
                request.approver_key_fingerprint.clone()
            };
            if !self.is_active_approver_with_fingerprint(approver, &fingerprint) {
                return Err(EngineError::AuthDenied(
                    "delegated approver is not an active directly approved root".into(),
                ));
            }
        }
        let requester_key = DeviceKey::parse(&request.requester_key).map_err(|err| {
            EngineError::TrustRequired(format!("requesting device key is invalid: {err}"))
        })?;
        if request.requester_key_fingerprint.is_empty()
            || requester_key.full_fingerprint() != request.requester_key_fingerprint
        {
            return Err(EngineError::TrustRequired(
                "requester key does not match the access request fingerprint".into(),
            ));
        }
        if self.device_trust.is_reset(&request.requester_device) {
            return Err(EngineError::TrustRequired(
                "requesting device verification is reset".into(),
            ));
        }
        let requester_ok = self
            .devices
            .get(&request.requester_device)
            .is_some_and(|device| {
                device.verified
                    && device
                        .key
                        .as_deref()
                        .and_then(|key| DeviceKey::parse(key).ok())
                        .is_some_and(|key| {
                            key.full_fingerprint() == request.requester_key_fingerprint
                        })
            });
        if !requester_ok {
            return Err(EngineError::TrustRequired(
                "requesting device is not verified for the requested key".into(),
            ));
        }
        let requester_device = MatrixDeviceId::parse(&request.requester_device)
            .map_err(|err| EngineError::TrustRequired(err.to_string()))?;
        {
            let adapter = self.adapter.as_ref().ok_or_else(|| {
                EngineError::TrustRequired("device trust directory is unavailable".into())
            })?;
            let record = adapter.directory.get(&requester_device).ok_or_else(|| {
                EngineError::TrustRequired("requesting device is not in the trust directory".into())
            })?;
            if record.session_revoked
                || record.verification != VerificationState::Verified
                || record.key.as_ref() != Some(&requester_key)
            {
                return Err(EngineError::TrustRequired(
                    "requesting device is not verified for the requested key".into(),
                ));
            }
        }
        let preserve_local = delegated_by.is_some()
            && self.approvals.approved_devices.iter().any(|device| {
                device.device_id == request.requester_device
                    && device.delegated_by.is_none()
                    && device.key_fingerprint == request.requester_key_fingerprint
            });
        {
            let adapter = self.adapter.as_mut().ok_or_else(|| {
                EngineError::TrustRequired("device trust directory is unavailable".into())
            })?;
            if let Some(delegated) = delegated_by.as_ref().filter(|_| !preserve_local) {
                let approver = MatrixDeviceId::parse(delegated)
                    .map_err(|err| EngineError::TrustRequired(err.to_string()))?;
                let matrix_request = MatrixRequestId::parse(request_id)
                    .map_err(|err| EngineError::TrustRequired(err.to_string()))?;
                adapter
                    .directory
                    .apply_delegated_grant(
                        &requester_device,
                        &requester_key,
                        approver,
                        matrix_request,
                        now,
                    )
                    .map_err(|err| {
                        EngineError::TrustRequired(format!(
                            "delegated approval grant failed: {err}"
                        ))
                    })?;
            } else {
                adapter
                    .trust_device(&requester_device, &requester_key, now)
                    .map_err(|err| {
                        EngineError::TrustRequired(format!("adapter trust update failed: {err}"))
                    })?;
            }
        }
        self.pending_requests.remove(request_id);
        self.mark_closed(request_id, "approved");
        if !preserve_local {
            self.approvals
                .approved_devices
                .retain(|device| device.device_id != request.requester_device);
            self.approvals.approved_devices.push(ApprovedDevice {
                device_id: request.requester_device.clone(),
                key_fingerprint: request.requester_key_fingerprint.clone(),
                delegated_by: delegated_by.clone(),
                approved_at_ms: now,
            });
        }
        self.bump_device_trust_generation(&request.requester_device);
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
        let mut revoked = BTreeSet::new();
        revoked.insert(device_id.to_owned());
        revoked.extend(before.iter().cloned());
        let cancelled_pending: Vec<(String, PendingApproval)> = self
            .pending_requests
            .iter()
            .filter(|(_, request)| {
                revoked.contains(&request.requester_device)
                    || revoked.contains(&request.approver_device)
                    || revoked.contains(&request.listener_device)
            })
            .map(|(request_id, request)| (request_id.clone(), request.clone()))
            .collect();
        let mut cancelled = Vec::new();
        for (request_id, pending) in cancelled_pending {
            self.pending_requests.remove(&request_id);
            self.mark_closed(&request_id, "cancelled");
            cancelled.push(pending);
        }
        let cancelled_prompts: Vec<(String, PendingApproval)> = self
            .requester_prompts
            .iter()
            .filter(|(_, prompt)| {
                revoked.contains(&prompt.requester_device)
                    || revoked.contains(&prompt.approver_device)
                    || revoked.contains(&prompt.listener_device)
            })
            .map(|(request_id, prompt)| (request_id.clone(), prompt.clone()))
            .collect();
        for (request_id, prompt) in cancelled_prompts {
            self.requester_prompts.remove(&request_id);
            self.mark_closed(&request_id, "cancelled");
            cancelled.push(prompt);
        }
        self.outgoing_requests
            .retain(|_, target| !revoked.contains(target));
        let own_device = self.own_device_id().unwrap_or_else(|| "local".to_owned());
        for pending in &cancelled {
            self.audit_log
                .push(pending.audit_record(now, &own_device, AuditDecision::Cancelled));
        }
        if let Some(adapter) = self.adapter.as_mut()
            && let Ok(approver) = MatrixDeviceId::parse(device_id)
        {
            let _ = adapter
                .enrollment
                .remove_approver(&mut adapter.directory, &approver);
        }
        self.bump_device_trust_generation(device_id);
        for device_id in &before {
            self.bump_device_trust_generation(device_id);
        }
        self.bump_trust_epoch();
        Ok((record, before))
    }
}

/// Convert a stored full SHA-256 key fingerprint into the short display
/// fingerprint. Values that are not a full fingerprint are not invented into a
/// display string.
pub(crate) fn display_short_fingerprint(full_sha256: &str) -> String {
    short_display_fingerprint_from_sha256(full_sha256).unwrap_or_else(|| full_sha256.to_owned())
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
    for field in [
        challenge.as_bytes(),
        request_id.as_bytes(),
        requester_device.as_bytes(),
        requester_key.as_bytes(),
        approver_device.as_bytes(),
        approver_key_fingerprint.as_bytes(),
    ] {
        hasher.update((field.len() as u64).to_be_bytes());
        hasher.update(field);
    }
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

fn map_policy_error(err: crate::store::StoreError) -> EngineError {
    if matches!(err, crate::store::StoreError::UnsupportedPolicy) {
        EngineError::AuthUnsupported(
            "stored authorization policy uses an unsupported TOTP/unknown method".into(),
        )
    } else {
        EngineError::Storage(err)
    }
}

/// Enforce the design section 4.2 approval provenance chain.
///
/// An approver must be a locally directly approved (non-delegated) root whose
/// pinned fingerprint matches both its direct approval and the supplied live
/// device check. A delegated grant survives only when its `delegated_by`
/// approver is such an active root approver. Invalid approver records, their
/// own approvals, and all grants derived from them are removed so approver
/// authority can never be transitive. Returns every affected device id so
/// callers can persist, sync and revoke the sanitized result.
pub(crate) fn sanitize_approval_provenance(
    approvals: &mut ApprovalState,
    mut device_ok: impl FnMut(&str, &str) -> bool,
) -> BTreeSet<String> {
    let mut root_approvers = BTreeSet::new();
    for approver in &approvals.approvers {
        let fingerprint = approver.key_fingerprint.as_str();
        let valid = !fingerprint.is_empty()
            && approvals.approved_devices.iter().any(|device| {
                device.device_id == approver.device_id
                    && device.delegated_by.is_none()
                    && device.key_fingerprint == fingerprint
            })
            && device_ok(&approver.device_id, fingerprint);
        if valid {
            root_approvers.insert(approver.device_id.clone());
        }
    }
    let invalid_approvers: BTreeSet<String> = approvals
        .approvers
        .iter()
        .filter(|approver| !root_approvers.contains(&approver.device_id))
        .map(|approver| approver.device_id.clone())
        .collect();
    let mut changed = invalid_approvers.clone();
    approvals
        .approvers
        .retain(|approver| root_approvers.contains(&approver.device_id));
    let mut retained = Vec::with_capacity(approvals.approved_devices.len());
    for approval in &approvals.approved_devices {
        let mut valid = !invalid_approvers.contains(&approval.device_id)
            && device_ok(&approval.device_id, &approval.key_fingerprint);
        if valid && let Some(approver) = &approval.delegated_by {
            valid = approver != &approval.device_id && root_approvers.contains(approver);
        }
        if valid {
            retained.push(approval.clone());
        } else {
            changed.insert(approval.device_id.clone());
        }
    }
    approvals.approved_devices = retained;
    changed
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
        key_fingerprint: parsed.full_fingerprint(),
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
            schema_version: crate::store::APPROVALS_SCHEMA_VERSION,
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
        let peer_fp = peer_key.full_fingerprint();
        let missing_key = DeviceKey::parse("curve-key-missing").unwrap();
        let changed_key = DeviceKey::parse("curve-key-changed").unwrap();
        let unverified_key = DeviceKey::parse("curve-key-unverified").unwrap();
        state.approvals = ApprovalState {
            schema_version: crate::store::APPROVALS_SCHEMA_VERSION,
            approved_devices: vec![
                ApprovedDevice {
                    device_id: "PEER".to_owned(),
                    key_fingerprint: peer_fp.clone(),
                    delegated_by: None,
                    approved_at_ms: 1,
                },
                ApprovedDevice {
                    device_id: "MISSING".to_owned(),
                    key_fingerprint: missing_key.full_fingerprint(),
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
                    key_fingerprint: unverified_key.full_fingerprint(),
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
        let outcome = state.sync_devices_with_outcome(&devices, 10).unwrap();
        assert!(outcome.approvals_changed);
        assert!(outcome.audit_changed);
        assert!(!state.reconcile_approvals(&devices));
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
    fn sync_devices_preserves_delegated_approval_provenance() {
        let admin_key = DeviceKey::parse("curve-key-admin").unwrap();
        let peer_key = DeviceKey::parse("curve-key-peer").unwrap();
        let mut state = state_with_own_identity();
        state.approvals = ApprovalState {
            schema_version: crate::store::APPROVALS_SCHEMA_VERSION,
            approved_devices: vec![
                ApprovedDevice {
                    device_id: "ADMIN".into(),
                    key_fingerprint: admin_key.full_fingerprint(),
                    delegated_by: None,
                    approved_at_ms: 10,
                },
                ApprovedDevice {
                    device_id: "PEER".into(),
                    key_fingerprint: peer_key.full_fingerprint(),
                    delegated_by: Some("ADMIN".into()),
                    approved_at_ms: 20,
                },
            ],
            approvers: vec![ApproverRecord {
                device_id: "ADMIN".into(),
                key_fingerprint: admin_key.full_fingerprint(),
                granted_at_ms: 10,
            }],
        };
        state
            .sync_devices(
                &[
                    directory_device("ADMIN", &admin_key, true),
                    directory_device("PEER", &peer_key, true),
                ],
                30,
            )
            .unwrap();
        let peer_id = MatrixDeviceId::parse("PEER").unwrap();
        let approval = state
            .adapter
            .as_ref()
            .expect("adapter")
            .directory
            .get(&peer_id)
            .expect("peer record")
            .approval
            .clone();
        assert!(matches!(
            approval,
            mxcat_matrix::identity::ApprovalState::DelegatedApproved {
                approver_device,
                ..
            } if approver_device.as_str() == "ADMIN"
        ));
    }

    #[test]
    fn remove_approver_marks_cancelled_pending_requests_terminal() {
        let mut state = state_with_own_identity();
        state.approvals.approvers.push(ApproverRecord {
            device_id: "ADMIN".into(),
            key_fingerprint: "ADMIN-fp".into(),
            granted_at_ms: 1,
        });
        state.approvals.approved_devices = vec![
            ApprovedDevice {
                device_id: "ADMIN".into(),
                key_fingerprint: "ADMIN-fp".into(),
                delegated_by: None,
                approved_at_ms: 1,
            },
            ApprovedDevice {
                device_id: "DERIVED".into(),
                key_fingerprint: "DERIVED-fp".into(),
                delegated_by: Some("ADMIN".into()),
                approved_at_ms: 2,
            },
        ];
        let mut request = pending("REQ");
        request.request_id = "pending-admin".into();
        state
            .pending_requests
            .insert("pending-admin".into(), request);
        let mut keep = pending("KEEP");
        keep.request_id = "pending-keep".into();
        keep.approver_device = "OTHER".into();
        state.pending_requests.insert("pending-keep".into(), keep);
        let mut derived_request = pending("DERIVED");
        derived_request.request_id = "pending-derived".into();
        derived_request.approver_device = "OTHER".into();
        state
            .pending_requests
            .insert("pending-derived".into(), derived_request);
        let mut derived_prompt = pending("WORK");
        derived_prompt.request_id = "prompt-derived".into();
        derived_prompt.approver_device = "OTHER".into();
        derived_prompt.listener_device = "DERIVED".into();
        state
            .requester_prompts
            .insert("prompt-derived".into(), derived_prompt);
        let mut keep_prompt = pending("WORK");
        keep_prompt.request_id = "prompt-keep".into();
        keep_prompt.approver_device = "OTHER".into();
        state
            .requester_prompts
            .insert("prompt-keep".into(), keep_prompt);
        state
            .outgoing_requests
            .insert("out-derived".into(), "DERIVED".into());
        state
            .outgoing_requests
            .insert("out-keep".into(), "KEEP".into());
        state.remove_approver("ADMIN", 100).unwrap();
        assert!(!state.pending_requests.contains_key("pending-admin"));
        assert_eq!(state.closed_state("pending-admin"), Some("cancelled"));
        assert!(!state.pending_requests.contains_key("pending-derived"));
        assert_eq!(state.closed_state("pending-derived"), Some("cancelled"));
        assert!(state.pending_requests.contains_key("pending-keep"));
        assert!(!state.requester_prompts.contains_key("prompt-derived"));
        assert_eq!(state.closed_state("prompt-derived"), Some("cancelled"));
        assert!(state.requester_prompts.contains_key("prompt-keep"));
        assert!(!state.outgoing_requests.contains_key("out-derived"));
        assert!(state.outgoing_requests.contains_key("out-keep"));
        let approved: Vec<&str> = state
            .approvals
            .approved_devices
            .iter()
            .map(|device| device.device_id.as_str())
            .collect();
        assert_eq!(approved, vec!["ADMIN"]);
        for request_id in ["pending-admin", "pending-derived", "prompt-derived"] {
            assert!(state.audit_log.records.iter().any(|record| {
                record.decision == AuditDecision::Cancelled
                    && record.request_id.as_deref() == Some(request_id)
            }));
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
            account_binding: None,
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
        let verification_snapshot = restored.verification_trust_snapshot("PEER");
        assert!(verification_snapshot.started_reset);
        restored
            .mark_device_verified("PEER", &new_key.full_fingerprint(), verification_snapshot)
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
    fn verification_rejects_trust_reset_during_flow_when_reset_existed_at_start() {
        let old_key = DeviceKey::parse("curve-key-peer-old").unwrap();
        let new_key = DeviceKey::parse("curve-key-peer-new").unwrap();
        let id = MatrixDeviceId::parse("PEER").unwrap();
        let mut state = state_with_own_identity();
        state
            .sync_devices(&[directory_device("PEER", &old_key, true)], 10)
            .unwrap();
        state
            .sync_devices(&[directory_device("PEER", &new_key, true)], 20)
            .unwrap();
        assert!(state.device_trust.is_reset("PEER"));
        let snapshot = state.verification_trust_snapshot("PEER");
        assert!(snapshot.started_reset);

        // A second trust/reset mutation for the same device and key happens
        // while the original SAS flow is still live.
        let affected: BTreeSet<String> = ["PEER".to_owned()].into_iter().collect();
        let outcome = state.apply_trust_change(&affected, 30);
        assert!(outcome.revoked_devices.contains(&"PEER".to_owned()));

        let error = state
            .mark_device_verified("PEER", &new_key.full_fingerprint(), snapshot)
            .expect_err("trust reset during SAS flow must require new verification");
        assert!(matches!(error, EngineError::TrustRequired(_)));
        assert!(state.device_trust.is_reset("PEER"));
        let record = state
            .device_trust
            .get("PEER")
            .expect("persisted trust record");
        assert!(!record.verified);
        assert_eq!(record.key.as_deref(), Some(new_key.as_str()));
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
    fn verification_snapshot_allows_normal_flow_success() {
        let key = DeviceKey::parse("curve-key-peer").unwrap();
        let id = MatrixDeviceId::parse("PEER").unwrap();
        let mut state = state_with_own_identity();
        state
            .sync_devices(&[directory_device("PEER", &key, true)], 10)
            .unwrap();
        let snapshot = state.verification_trust_snapshot("PEER");
        assert!(!snapshot.started_reset);
        state
            .mark_device_verified("PEER", &key.full_fingerprint(), snapshot)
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
        let record = state
            .device_trust
            .get("PEER")
            .expect("persisted trust record");
        assert!(record.verified);
        assert!(!record.verification_reset);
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
    fn keyless_to_keyed_while_restored_requires_explicit_verification() {
        let new_key = DeviceKey::parse("curve-key-peer-new").unwrap();
        let trust_snapshot = DeviceTrustState {
            schema_version: 1,
            devices: vec![DeviceTrustRecord {
                device_id: "PEER".into(),
                key: None,
                verified: true,
                verification_reset: false,
            }],
        };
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
            "keyless-to-keyed change across restore must require fresh verification"
        );
        assert!(restored.device_trust.is_reset("PEER"));
        let record = restored.device_trust.get("PEER").unwrap();
        assert!(!record.verified);
        assert_eq!(record.key.as_deref(), Some(new_key.as_str()));
        assert!(restored.trust_epoch > epoch_after_restore);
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
        state
            .sync_devices(&[directory_device("NEW", &requester_key, true)], 10)
            .unwrap();
        let request = PendingApproval {
            request_id: String::new(),
            requester_device: "NEW".to_owned(),
            requester_key: requester_key.as_str().to_owned(),
            requester_key_fingerprint: requester_key.full_fingerprint(),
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
                account_binding: None,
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
    fn outgoing_requests_expire_after_enrollment_ttl_and_prompt_expiry() {
        let mut state = AuthState::new();
        state.boot_generation = 7;
        state.insert_outgoing_request("out-ttl".into(), "PEER".into(), 1_000);
        assert!(state.outgoing_requests.contains_key("out-ttl"));
        let expired = state.sweep_pending(1_000 + ENROLLMENT_EXPIRY_MS);
        assert!(expired >= 1);
        assert!(!state.outgoing_requests.contains_key("out-ttl"));

        let mut prompt = pending("WORK");
        prompt.request_id = "out-prompt".into();
        prompt.expires_at_ms = 1_000 + ENROLLMENT_EXPIRY_MS;
        state.insert_outgoing_request("out-prompt".into(), "LISTENER".into(), 1_000);
        state
            .insert_received_prompt(prompt, true)
            .expect("insert requester prompt");
        state.sweep_pending(1_000 + ENROLLMENT_EXPIRY_MS);
        assert!(!state.requester_prompts.contains_key("out-prompt"));
        assert!(
            !state.outgoing_requests.contains_key("out-prompt"),
            "prompt expiry must remove the matching outgoing request"
        );

        for index in 0..(MAX_OUTGOING_REQUESTS + 8) {
            state.insert_outgoing_request(format!("out-{index}"), "PEER".into(), 2_000);
        }
        assert!(
            state.outgoing_requests.len() <= MAX_OUTGOING_REQUESTS,
            "outgoing request state must stay bounded"
        );
        state.sweep_pending(2_000 + ENROLLMENT_EXPIRY_MS);
        assert!(state.outgoing_requests.is_empty());
    }

    #[test]
    fn restore_removes_grants_derived_from_reset_approver() {
        let mut state = AuthState::new();
        let admin_key = DeviceKey::parse("curve-key-ADMIN").unwrap();
        let admin_fp = admin_key.full_fingerprint();
        let derived_fp = DeviceKey::parse("curve-key-DERIVED")
            .unwrap()
            .full_fingerprint();
        let keep_fp = DeviceKey::parse("curve-key-KEEP")
            .unwrap()
            .full_fingerprint();
        let keep_approver_fp = DeviceKey::parse("curve-key-KEEP_APPROVER")
            .unwrap()
            .full_fingerprint();
        let trust = DeviceTrustState {
            schema_version: 1,
            devices: vec![DeviceTrustRecord {
                device_id: "ADMIN".into(),
                key: Some(admin_key.as_str().to_owned()),
                verified: false,
                verification_reset: true,
            }],
        };
        let approvals = ApprovalState {
            schema_version: crate::store::APPROVALS_SCHEMA_VERSION,
            approved_devices: vec![
                ApprovedDevice {
                    device_id: "ADMIN".into(),
                    key_fingerprint: admin_fp.clone(),
                    delegated_by: None,
                    approved_at_ms: 1,
                },
                ApprovedDevice {
                    device_id: "DERIVED".into(),
                    key_fingerprint: derived_fp,
                    delegated_by: Some("ADMIN".into()),
                    approved_at_ms: 1,
                },
                ApprovedDevice {
                    device_id: "KEEP".into(),
                    key_fingerprint: keep_fp,
                    delegated_by: None,
                    approved_at_ms: 1,
                },
                ApprovedDevice {
                    device_id: "KEEP_APPROVER".into(),
                    key_fingerprint: keep_approver_fp.clone(),
                    delegated_by: None,
                    approved_at_ms: 1,
                },
            ],
            approvers: vec![
                ApproverRecord {
                    device_id: "ADMIN".into(),
                    key_fingerprint: admin_fp,
                    granted_at_ms: 1,
                },
                ApproverRecord {
                    device_id: "KEEP_APPROVER".into(),
                    key_fingerprint: keep_approver_fp,
                    granted_at_ms: 1,
                },
            ],
        };
        state
            .restore(RestoredState {
                credentials: None,
                account_binding: None,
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
        assert_eq!(approved, vec!["KEEP", "KEEP_APPROVER"]);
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
            schema_version: crate::store::APPROVALS_SCHEMA_VERSION,
            approved_devices: vec![ApprovedDevice {
                device_id: "DERIVED".into(),
                key_fingerprint: derived_key.full_fingerprint(),
                delegated_by: Some("ADMIN".into()),
                approved_at_ms: 1,
            }],
            approvers: vec![ApproverRecord {
                device_id: "ADMIN".into(),
                key_fingerprint: approver_key.full_fingerprint(),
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
    fn restore_drops_missing_and_chained_approver_grants_and_keeps_direct_delegation() {
        let mut state = AuthState::new();
        let admin_key = DeviceKey::parse("curve-key-ADMIN").unwrap();
        let a_key = DeviceKey::parse("curve-key-A").unwrap();
        let b_key = DeviceKey::parse("curve-key-B").unwrap();
        let legit_key = DeviceKey::parse("curve-key-LEGIT").unwrap();
        let missing_key = DeviceKey::parse("curve-key-MISSING").unwrap();
        let trust = DeviceTrustState {
            schema_version: 1,
            devices: vec![
                DeviceTrustRecord {
                    device_id: "A".into(),
                    key: Some(a_key.as_str().to_owned()),
                    verified: true,
                    verification_reset: false,
                },
                DeviceTrustRecord {
                    device_id: "ADMIN".into(),
                    key: Some(admin_key.as_str().to_owned()),
                    verified: true,
                    verification_reset: false,
                },
                DeviceTrustRecord {
                    device_id: "B".into(),
                    key: Some(b_key.as_str().to_owned()),
                    verified: true,
                    verification_reset: false,
                },
                DeviceTrustRecord {
                    device_id: "LEGIT".into(),
                    key: Some(legit_key.as_str().to_owned()),
                    verified: true,
                    verification_reset: false,
                },
                DeviceTrustRecord {
                    device_id: "MISSING".into(),
                    key: Some(missing_key.as_str().to_owned()),
                    verified: true,
                    verification_reset: false,
                },
            ],
        };
        state
            .restore(RestoredState {
                credentials: None,
                account_binding: None,
                approvals: ApprovalState {
                    schema_version: crate::store::APPROVALS_SCHEMA_VERSION,
                    approved_devices: vec![
                        ApprovedDevice {
                            device_id: "ADMIN".into(),
                            key_fingerprint: admin_key.full_fingerprint(),
                            delegated_by: None,
                            approved_at_ms: 1,
                        },
                        ApprovedDevice {
                            device_id: "A".into(),
                            key_fingerprint: a_key.full_fingerprint(),
                            delegated_by: Some("ADMIN".into()),
                            approved_at_ms: 1,
                        },
                        ApprovedDevice {
                            device_id: "B".into(),
                            key_fingerprint: b_key.full_fingerprint(),
                            delegated_by: Some("A".into()),
                            approved_at_ms: 1,
                        },
                        ApprovedDevice {
                            device_id: "LEGIT".into(),
                            key_fingerprint: legit_key.full_fingerprint(),
                            delegated_by: Some("ADMIN".into()),
                            approved_at_ms: 1,
                        },
                        ApprovedDevice {
                            device_id: "MISSING".into(),
                            key_fingerprint: missing_key.full_fingerprint(),
                            delegated_by: Some("ABSENT".into()),
                            approved_at_ms: 1,
                        },
                    ],
                    approvers: vec![
                        ApproverRecord {
                            device_id: "ADMIN".into(),
                            key_fingerprint: admin_key.full_fingerprint(),
                            granted_at_ms: 1,
                        },
                        ApproverRecord {
                            device_id: "A".into(),
                            key_fingerprint: a_key.full_fingerprint(),
                            granted_at_ms: 1,
                        },
                    ],
                },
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
        assert_eq!(approved, vec!["ADMIN", "LEGIT"]);
        let approvers: Vec<&str> = state
            .approvals
            .approvers
            .iter()
            .map(|approver| approver.device_id.as_str())
            .collect();
        assert_eq!(approvers, vec!["ADMIN"]);
    }

    #[test]
    fn reconcile_approvals_enforces_non_transitive_root_approver_provenance() {
        let mut state = state_with_own_identity();
        let admin_key = DeviceKey::parse("curve-key-ADMIN").unwrap();
        let a_key = DeviceKey::parse("curve-key-A").unwrap();
        let b_key = DeviceKey::parse("curve-key-B").unwrap();
        let legit_key = DeviceKey::parse("curve-key-LEGIT").unwrap();
        let unverified_key = DeviceKey::parse("curve-key-UNVERIFIED").unwrap();
        state.approvals = ApprovalState {
            schema_version: crate::store::APPROVALS_SCHEMA_VERSION,
            approved_devices: vec![
                ApprovedDevice {
                    device_id: "ADMIN".into(),
                    key_fingerprint: admin_key.full_fingerprint(),
                    delegated_by: None,
                    approved_at_ms: 1,
                },
                ApprovedDevice {
                    device_id: "A".into(),
                    key_fingerprint: a_key.full_fingerprint(),
                    delegated_by: Some("ADMIN".into()),
                    approved_at_ms: 1,
                },
                ApprovedDevice {
                    device_id: "B".into(),
                    key_fingerprint: b_key.full_fingerprint(),
                    delegated_by: Some("A".into()),
                    approved_at_ms: 1,
                },
                ApprovedDevice {
                    device_id: "LEGIT".into(),
                    key_fingerprint: legit_key.full_fingerprint(),
                    delegated_by: Some("ADMIN".into()),
                    approved_at_ms: 1,
                },
                ApprovedDevice {
                    device_id: "UNVERIFIED".into(),
                    key_fingerprint: unverified_key.full_fingerprint(),
                    delegated_by: None,
                    approved_at_ms: 1,
                },
            ],
            approvers: vec![
                ApproverRecord {
                    device_id: "ADMIN".into(),
                    key_fingerprint: admin_key.full_fingerprint(),
                    granted_at_ms: 1,
                },
                ApproverRecord {
                    device_id: "A".into(),
                    key_fingerprint: a_key.full_fingerprint(),
                    granted_at_ms: 1,
                },
                ApproverRecord {
                    device_id: "UNVERIFIED".into(),
                    key_fingerprint: unverified_key.full_fingerprint(),
                    granted_at_ms: 1,
                },
            ],
        };
        let devices = [
            directory_device("ADMIN", &admin_key, true),
            directory_device("A", &a_key, true),
            directory_device("B", &b_key, true),
            directory_device("LEGIT", &legit_key, true),
            directory_device("UNVERIFIED", &unverified_key, false),
        ];
        assert!(state.reconcile_approvals(&devices));
        let approved: Vec<&str> = state
            .approvals
            .approved_devices
            .iter()
            .map(|device| device.device_id.as_str())
            .collect();
        assert_eq!(approved, vec!["ADMIN", "LEGIT"]);
        let approvers: Vec<&str> = state
            .approvals
            .approvers
            .iter()
            .map(|approver| approver.device_id.as_str())
            .collect();
        assert_eq!(approvers, vec!["ADMIN"]);
    }

    #[test]
    fn approve_pending_rejects_chained_and_missing_approver_authority() {
        let mut state = state_with_own_identity();
        let admin_key = DeviceKey::parse("curve-key-ADMIN").unwrap();
        let a_key = DeviceKey::parse("curve-key-A").unwrap();
        let b_key = DeviceKey::parse("curve-key-B").unwrap();
        let c_key = DeviceKey::parse("curve-key-C").unwrap();
        state.approvals = ApprovalState {
            schema_version: crate::store::APPROVALS_SCHEMA_VERSION,
            approved_devices: vec![
                ApprovedDevice {
                    device_id: "ADMIN".into(),
                    key_fingerprint: admin_key.full_fingerprint(),
                    delegated_by: None,
                    approved_at_ms: 1,
                },
                ApprovedDevice {
                    device_id: "A".into(),
                    key_fingerprint: a_key.full_fingerprint(),
                    delegated_by: Some("ADMIN".into()),
                    approved_at_ms: 1,
                },
            ],
            approvers: vec![
                ApproverRecord {
                    device_id: "ADMIN".into(),
                    key_fingerprint: admin_key.full_fingerprint(),
                    granted_at_ms: 1,
                },
                ApproverRecord {
                    device_id: "A".into(),
                    key_fingerprint: a_key.full_fingerprint(),
                    granted_at_ms: 1,
                },
            ],
        };
        let boot_generation = state.boot_generation;
        let make_request =
            |requester: &str, key: &DeviceKey, approver: &str, fp: &str| PendingApproval {
                request_id: String::new(),
                requester_device: requester.to_owned(),
                requester_key: key.as_str().to_owned(),
                requester_key_fingerprint: key.full_fingerprint(),
                approver_device: approver.to_owned(),
                approver_key_fingerprint: fp.to_owned(),
                listener_device: "WORK".to_owned(),
                challenge: String::new(),
                confirmation_phrase: String::new(),
                boot_generation,
                created_at_ms: 1_000,
                expires_at_ms: 10_000,
            };
        let chained = state
            .insert_pending_request(
                make_request("B", &b_key, "A", &a_key.full_fingerprint()),
                1_000,
            )
            .unwrap();
        assert!(matches!(
            state.approve_pending(&chained, 1_100),
            Err(EngineError::AuthDenied(_))
        ));
        assert!(!state.is_approved("B"));
        let missing = state
            .insert_pending_request(make_request("C", &c_key, "ABSENT", "absent-fp"), 1_000)
            .unwrap();
        assert!(matches!(
            state.approve_pending(&missing, 1_100),
            Err(EngineError::AuthDenied(_))
        ));
        assert!(!state.is_approved("C"));
        state
            .sync_devices(
                &[
                    directory_device("ADMIN", &admin_key, true),
                    directory_device("B", &b_key, true),
                ],
                1_050,
            )
            .unwrap();
        let legit = state
            .insert_pending_request(
                make_request("B", &b_key, "ADMIN", &admin_key.full_fingerprint()),
                1_000,
            )
            .unwrap();
        state.approve_pending(&legit, 1_100).unwrap();
        let grant = state
            .approvals
            .approved_devices
            .iter()
            .find(|device| device.device_id == "B")
            .expect("legitimate direct delegated grant");
        assert_eq!(grant.delegated_by.as_deref(), Some("ADMIN"));
    }

    #[test]
    fn delegated_approval_preserves_local_approval() {
        let admin_key = DeviceKey::parse("curve-key-ADMIN").unwrap();
        let peer_key = DeviceKey::parse("curve-key-PEER").unwrap();
        let mut state = state_with_own_identity();
        state.approvals = ApprovalState {
            schema_version: crate::store::APPROVALS_SCHEMA_VERSION,
            approved_devices: vec![
                ApprovedDevice {
                    device_id: "ADMIN".into(),
                    key_fingerprint: admin_key.full_fingerprint(),
                    delegated_by: None,
                    approved_at_ms: 1,
                },
                ApprovedDevice {
                    device_id: "PEER".into(),
                    key_fingerprint: peer_key.full_fingerprint(),
                    delegated_by: None,
                    approved_at_ms: 1,
                },
            ],
            approvers: vec![ApproverRecord {
                device_id: "ADMIN".into(),
                key_fingerprint: admin_key.full_fingerprint(),
                granted_at_ms: 1,
            }],
        };
        state
            .sync_devices(
                &[
                    directory_device("ADMIN", &admin_key, true),
                    directory_device("PEER", &peer_key, true),
                ],
                1_000,
            )
            .unwrap();
        let request_id = state
            .insert_pending_request(
                PendingApproval {
                    request_id: String::new(),
                    requester_device: "PEER".into(),
                    requester_key: peer_key.as_str().to_owned(),
                    requester_key_fingerprint: peer_key.full_fingerprint(),
                    approver_device: "ADMIN".into(),
                    approver_key_fingerprint: admin_key.full_fingerprint(),
                    listener_device: "WORK".into(),
                    challenge: String::new(),
                    confirmation_phrase: String::new(),
                    boot_generation: state.boot_generation,
                    created_at_ms: 1_000,
                    expires_at_ms: 10_000,
                },
                1_100,
            )
            .unwrap();
        state.approve_pending(&request_id, 1_200).unwrap();
        let grant = state
            .approvals
            .approved_devices
            .iter()
            .find(|device| device.device_id == "PEER")
            .expect("local approval remains");
        assert!(grant.delegated_by.is_none());
        assert_eq!(grant.key_fingerprint, peer_key.full_fingerprint());
        state.remove_approver("ADMIN", 1_300).unwrap();
        assert!(state.is_approved("PEER"));
        assert!(!state.is_approved("REQUESTER"));
    }

    #[test]
    fn distinct_keys_with_forged_short_fingerprint_are_rejected() {
        let key_a = DeviceKey::parse("curve-key-A").unwrap();
        let key_b = DeviceKey::parse("curve-key-B").unwrap();
        assert_ne!(key_a.as_str(), key_b.as_str());
        let forged = ApprovalState {
            schema_version: crate::store::APPROVALS_SCHEMA_VERSION,
            approved_devices: vec![ApprovedDevice {
                device_id: "PEER".into(),
                key_fingerprint: key_a.short_fingerprint(),
                delegated_by: None,
                approved_at_ms: 1,
            }],
            approvers: Vec::new(),
        };
        assert!(forged.validate().is_err());

        let mut state = AuthState::new();
        state.approvals = ApprovalState {
            schema_version: crate::store::APPROVALS_SCHEMA_VERSION,
            approved_devices: vec![ApprovedDevice {
                device_id: "PEER".into(),
                key_fingerprint: key_a.full_fingerprint(),
                delegated_by: None,
                approved_at_ms: 1,
            }],
            approvers: Vec::new(),
        };
        // The short display fingerprint of key A is never an approval binding,
        // and neither key A's full digest nor a fabricated short value approves
        // the distinct key B.
        assert!(!state.is_approved_with_fingerprint("PEER", &key_a.short_fingerprint()));
        assert!(!state.is_approved_with_fingerprint("PEER", &key_b.full_fingerprint()));
        assert!(state.is_approved_with_fingerprint("PEER", &key_a.full_fingerprint()));

        let rotated = [DirectoryDevice {
            device_id: "PEER".to_owned(),
            label: None,
            key: Some(key_b.as_str().to_owned()),
            verified: true,
            cross_signed_by_owner: false,
        }];
        assert!(state.reconcile_approvals(&rotated));
        assert!(!state.is_approved("PEER"));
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
            access_token_expires_at_ms: None,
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

    #[cfg(feature = "totp-v1")]
    #[test]
    fn listener_policy_rejects_stored_totp_records_for_device_v1() {
        let mut state = state_with_own_identity();
        state.policies = ServicePolicyState {
            schema_version: 1,
            policies: vec![ServicePolicyRecord {
                schema_version: 1,
                service: "opencode".into(),
                required_method: crate::totp::TOTP_AUTH_METHOD.into(),
                require_verified_device: true,
            }],
        };
        assert!(matches!(
            state.listener_policy("opencode"),
            Err(EngineError::AuthUnsupported(_))
        ));
        assert_eq!(
            state
                .listener_required_method("opencode")
                .unwrap()
                .as_deref(),
            Some(crate::totp::TOTP_AUTH_METHOD)
        );
        // Unprotected services still build the device-v1 policy.
        assert!(state.listener_policy("unprotected").is_ok());
    }

    #[cfg(feature = "totp-v1")]
    #[test]
    fn connector_policy_accepts_stored_totp_only_for_totp_negotiated() {
        let mut state = state_with_own_identity();
        state.policies = ServicePolicyState {
            schema_version: 1,
            policies: vec![ServicePolicyRecord {
                schema_version: 1,
                service: "opencode".into(),
                required_method: crate::totp::TOTP_AUTH_METHOD.into(),
                require_verified_device: true,
            }],
        };
        assert!(matches!(
            state.validate_connector_policy("opencode", false),
            Err(EngineError::AuthUnsupported(_))
        ));
        assert!(state.validate_connector_policy("opencode", true).is_ok());
        assert!(
            state
                .validate_connector_policy("unprotected", false)
                .is_ok()
        );
        assert!(state.validate_connector_policy("unprotected", true).is_ok());
    }

    #[test]
    fn enrollment_replay_retains_130s_window_and_restores_persisted_ids() {
        let id = "0123456789abcdef0123456789abcdef";
        let start = 10_000;
        let boundary =
            start + mxcat_protocol::MAX_ENROLLMENT_TTL_MS + mxcat_protocol::MAX_CLOCK_SKEW_MS;
        let mut state = AuthState::new();
        assert!(!state.check_enrollment_replay("PEER", "fingerprint", id, start));
        assert!(
            state.check_enrollment_replay("PEER", "fingerprint", id, boundary),
            "replay at 130s boundary must still be rejected by dedup"
        );
        let snapshot = state.enrollment_replay_snapshot();
        snapshot.validate().unwrap();
        assert_eq!(snapshot.entries.len(), 1);

        // A restarted state restores persisted consumed IDs and rejects replay.
        let mut restored = AuthState::new();
        assert!(
            !restored
                .install_enrollment_replay(snapshot.clone(), boundary)
                .unwrap()
        );
        assert!(restored.check_enrollment_replay("PEER", "fingerprint", id, boundary));

        // Expired persisted entries are cleaned on restore, not kept forever.
        let mut expired = AuthState::new();
        let after_expiry = start + ENROLLMENT_DEDUP_MS + 1;
        assert!(
            expired
                .install_enrollment_replay(snapshot, after_expiry)
                .unwrap()
        );
        assert!(!expired.check_enrollment_replay("PEER", "fingerprint", id, after_expiry));
        assert_eq!(expired.enrollment_replay_snapshot().entries.len(), 1);
    }

    #[test]
    fn enrollment_replay_retains_consumed_id_at_freshness_boundary() {
        let id = "0123456789abcdef0123456789abcdef";
        let start = 10_000;
        let boundary = start + ENROLLMENT_DEDUP_MS;
        let mut state = AuthState::new();
        assert!(matches!(
            state.check_enrollment_replay_state("PEER", "fingerprint", id, start),
            EnrollmentReplayCheckResult::Accepted(_)
        ));
        let snapshot = state.enrollment_replay_snapshot();
        assert!(
            state.check_enrollment_replay("PEER", "fingerprint", id, boundary),
            "replay at T + ENROLLMENT_DEDUP_MS must remain rejected"
        );

        let mut restored = AuthState::new();
        assert!(
            !restored
                .install_enrollment_replay(snapshot, boundary)
                .unwrap(),
            "entry expiring exactly at the boundary must be retained"
        );
        assert!(restored.check_enrollment_replay("PEER", "fingerprint", id, boundary));

        let mut message = crate::engine::proto::enrollment_request(
            "WORK",
            "NEW",
            "curve-key-NEW",
            "ADMIN",
            start + mxcat_protocol::MAX_CLOCK_SKEW_MS,
        )
        .unwrap();
        message.ttl_ms =
            mxcat_protocol::DurationMs::from_millis(mxcat_protocol::MAX_ENROLLMENT_TTL_MS);
        assert!(
            message
                .validate_freshness(mxcat_protocol::TimestampMs::from_millis(boundary))
                .is_ok(),
            "maximum-skew enrollment message is still fresh at the dedup boundary"
        );
        assert!(
            !message.is_fresh(mxcat_protocol::TimestampMs::from_millis(boundary + 1)),
            "freshness deadline is inclusive and ends after the boundary"
        );
        let mut persisted = restored.enrollment_replay_snapshot();
        assert!(!persisted.prune_expired(boundary));
        assert!(persisted.prune_expired(boundary + 1));
    }

    #[test]
    fn confirmation_phrase_frames_variable_length_bindings() {
        let challenge = "0123456789abcdef0123456789abcdef";
        let request_id = "fedcba9876543210fedcba9876543210";
        let approver_device = "ADMIN";
        let approver_fp = "admin-fp";
        let phrase_a = confirmation_phrase(
            challenge,
            request_id,
            "REQ",
            "key-one",
            approver_device,
            approver_fp,
            7,
        );
        let phrase_b = confirmation_phrase(
            challenge,
            request_id,
            "REQk",
            "ey-one",
            approver_device,
            approver_fp,
            7,
        );
        assert_eq!(
            format!("{}{}", "REQ", "key-one"),
            format!("{}{}", "REQk", "ey-one")
        );
        assert_ne!(phrase_a, phrase_b);
        assert_eq!(
            phrase_a,
            confirmation_phrase(
                challenge,
                request_id,
                "REQ",
                "key-one",
                approver_device,
                approver_fp,
                7,
            )
        );
    }

    #[test]
    fn enrollment_replay_cache_fails_closed_instead_of_evicting_unexpired_entries() {
        let now = 10_000;
        let mut state = AuthState::new();
        for index in 0..ENROLLMENT_DEDUP_CAPACITY {
            let id = format!("{index:032x}");
            assert!(matches!(
                state.check_enrollment_replay_state("PEER", "fingerprint", &id, now),
                EnrollmentReplayCheckResult::Accepted(_)
            ));
        }
        let oldest = "00000000000000000000000000000000";
        assert!(matches!(
            state.check_enrollment_replay_state("PEER", "fingerprint", oldest, now),
            EnrollmentReplayCheckResult::Replay
        ));
        let extra = "ffffffffffffffffffffffffffffffff";
        assert!(matches!(
            state.check_enrollment_replay_state("PEER", "fingerprint", extra, now),
            EnrollmentReplayCheckResult::CapacityExceeded
        ));
        assert!(state.check_enrollment_replay("PEER", "fingerprint", extra, now));
        assert_eq!(
            state.enrollment_replay_snapshot().entries.len(),
            ENROLLMENT_DEDUP_CAPACITY
        );
        assert!(matches!(
            state.check_enrollment_replay_state("PEER", "fingerprint", oldest, now),
            EnrollmentReplayCheckResult::Replay
        ));
        // Entries remain live at the inclusive window boundary.
        let boundary = now + ENROLLMENT_DEDUP_MS;
        assert!(matches!(
            state.check_enrollment_replay_state("PEER", "fingerprint", oldest, boundary),
            EnrollmentReplayCheckResult::Replay
        ));
        assert!(matches!(
            state.check_enrollment_replay_state("PEER", "fingerprint", extra, boundary),
            EnrollmentReplayCheckResult::CapacityExceeded
        ));
        // Expiry cleanup one millisecond later frees capacity again.
        let after_window = boundary + 1;
        assert!(matches!(
            state.check_enrollment_replay_state("PEER", "fingerprint", extra, after_window),
            EnrollmentReplayCheckResult::Accepted(_)
        ));
        assert_eq!(state.enrollment_replay_snapshot().entries.len(), 1);
    }

    #[test]
    fn sync_devices_reconciles_removed_rotated_unverified_and_revoked_approvals() {
        let mut state = state_with_own_identity();
        let admin_key = DeviceKey::parse("curve-key-admin").unwrap();
        let derived_key = DeviceKey::parse("curve-key-derived").unwrap();
        let removed_key = DeviceKey::parse("curve-key-removed").unwrap();
        let rotated_old = DeviceKey::parse("curve-key-rotated-old").unwrap();
        let rotated_new = DeviceKey::parse("curve-key-rotated-new").unwrap();
        let unverified_key = DeviceKey::parse("curve-key-unverified").unwrap();
        let gone_approver_key = DeviceKey::parse("curve-key-gone-approver").unwrap();
        let approved = |device: &str, key: &DeviceKey, delegated_by: Option<&str>| ApprovedDevice {
            device_id: device.to_owned(),
            key_fingerprint: key.full_fingerprint(),
            delegated_by: delegated_by.map(str::to_owned),
            approved_at_ms: 1,
        };
        state.approvals = ApprovalState {
            schema_version: crate::store::APPROVALS_SCHEMA_VERSION,
            approved_devices: vec![
                approved("ADMIN", &admin_key, None),
                approved("DERIVED", &derived_key, Some("ADMIN")),
                approved("REMOVED", &removed_key, None),
                approved("ROTATED", &rotated_old, None),
                approved("UNVERIFIED", &unverified_key, None),
                approved("GONE_APPROVER", &gone_approver_key, None),
            ],
            approvers: vec![
                ApproverRecord {
                    device_id: "ADMIN".into(),
                    key_fingerprint: admin_key.full_fingerprint(),
                    granted_at_ms: 1,
                },
                ApproverRecord {
                    device_id: "GONE_APPROVER".into(),
                    key_fingerprint: gone_approver_key.full_fingerprint(),
                    granted_at_ms: 1,
                },
            ],
        };
        let initial = [
            directory_device("ADMIN", &admin_key, true),
            directory_device("DERIVED", &derived_key, true),
            directory_device("REMOVED", &removed_key, true),
            directory_device("ROTATED", &rotated_old, true),
            directory_device("UNVERIFIED", &unverified_key, true),
            directory_device("GONE_APPROVER", &gone_approver_key, true),
        ];
        state.sync_devices(&initial, 10).unwrap();
        let mut request = pending("REMOVED");
        request.request_id = "req-removed".into();
        state.pending_requests.insert("req-removed".into(), request);
        let mut kept_request = pending("NEW");
        kept_request.request_id = "req-keep".into();
        state
            .pending_requests
            .insert("req-keep".into(), kept_request);
        let mut prompt = pending("NEW");
        prompt.request_id = "prompt-removed".into();
        prompt.listener_device = "REMOVED".into();
        state
            .requester_prompts
            .insert("prompt-removed".into(), prompt);
        state
            .outgoing_requests
            .insert("out-removed".into(), "REMOVED".into());
        state
            .outgoing_requests
            .insert("out-keep".into(), "ADMIN".into());

        let next = [
            directory_device("ADMIN", &admin_key, true),
            directory_device("DERIVED", &derived_key, true),
            directory_device("ROTATED", &rotated_new, true),
            directory_device("UNVERIFIED", &unverified_key, false),
        ];
        let outcome = state.sync_devices_with_outcome(&next, 20).unwrap();
        assert!(outcome.approvals_changed);
        assert!(outcome.audit_changed);
        for removed in ["REMOVED", "ROTATED", "UNVERIFIED", "GONE_APPROVER"] {
            assert!(
                outcome
                    .revoked_devices
                    .iter()
                    .any(|device| device == removed),
                "expected {removed} to be revoked"
            );
            assert!(!state.is_approved(removed));
            assert!(!state.is_approver(removed));
        }
        let remaining: Vec<&str> = state
            .approvals
            .approved_devices
            .iter()
            .map(|device| device.device_id.as_str())
            .collect();
        assert_eq!(remaining, vec!["ADMIN", "DERIVED"]);
        let approvers: Vec<&str> = state
            .approvals
            .approvers
            .iter()
            .map(|approver| approver.device_id.as_str())
            .collect();
        assert_eq!(approvers, vec!["ADMIN"]);
        assert!(!state.pending_requests.contains_key("req-removed"));
        assert_eq!(state.closed_state("req-removed"), Some("cancelled"));
        assert!(state.pending_requests.contains_key("req-keep"));
        assert!(!state.requester_prompts.contains_key("prompt-removed"));
        assert_eq!(state.closed_state("prompt-removed"), Some("cancelled"));
        assert!(!state.outgoing_requests.contains_key("out-removed"));
        assert_eq!(
            state.outgoing_requests.get("out-keep").map(String::as_str),
            Some("ADMIN")
        );
        assert!(state.audit_log.records.iter().any(|record| {
            record.decision == AuditDecision::ApproverRemoved
                && record.approver_device.as_deref() == Some("GONE_APPROVER")
        }));
        for removed in ["REMOVED", "ROTATED", "UNVERIFIED", "GONE_APPROVER"] {
            assert!(state.audit_log.records.iter().any(|record| {
                record.decision == AuditDecision::Revoked
                    && record.requester_device.as_deref() == Some(removed)
            }));
        }
        assert!(state.audit_log.records.iter().any(|record| {
            record.decision == AuditDecision::Cancelled
                && record.request_id.as_deref() == Some("req-removed")
        }));
        let adapter = state.adapter.as_ref().expect("adapter initialized");
        for removed in ["REMOVED", "ROTATED", "UNVERIFIED", "GONE_APPROVER"] {
            if let Ok(device_id) = MatrixDeviceId::parse(removed) {
                assert!(
                    adapter
                        .directory
                        .get(&device_id)
                        .is_none_or(|record| !record.approval.is_approved()),
                    "adapter approval for {removed} was not revoked"
                );
            }
        }
    }

    #[test]
    fn approve_pending_rejects_untrusted_requester_before_mutation() {
        let mut state = state_with_own_identity();
        let admin_key = DeviceKey::parse("curve-key-admin").unwrap();
        let requester_key = DeviceKey::parse("curve-key-requester").unwrap();
        let other_key = DeviceKey::parse("curve-key-other").unwrap();
        state.approvals = ApprovalState {
            schema_version: crate::store::APPROVALS_SCHEMA_VERSION,
            approved_devices: vec![ApprovedDevice {
                device_id: "ADMIN".into(),
                key_fingerprint: admin_key.full_fingerprint(),
                delegated_by: None,
                approved_at_ms: 1,
            }],
            approvers: vec![ApproverRecord {
                device_id: "ADMIN".into(),
                key_fingerprint: admin_key.full_fingerprint(),
                granted_at_ms: 1,
            }],
        };
        state
            .sync_devices(
                &[
                    directory_device("ADMIN", &admin_key, true),
                    directory_device("NEW", &requester_key, true),
                ],
                10,
            )
            .unwrap();
        let admin_fp = admin_key.full_fingerprint();
        let requester_key_text = requester_key.as_str().to_owned();
        let requester_fp = requester_key.full_fingerprint();
        let other_fp = other_key.full_fingerprint();
        let boot_generation = state.boot_generation;
        let make_request = |fingerprint: &str| PendingApproval {
            request_id: String::new(),
            requester_device: "NEW".into(),
            requester_key: requester_key_text.clone(),
            requester_key_fingerprint: fingerprint.to_owned(),
            approver_device: "ADMIN".into(),
            approver_key_fingerprint: admin_fp.clone(),
            listener_device: "WORK".into(),
            challenge: String::new(),
            confirmation_phrase: String::new(),
            boot_generation,
            created_at_ms: 1_000,
            expires_at_ms: 10_000,
        };
        let approvals_before = state.approvals.clone();
        let check_rejected = |state: &AuthState, request_id: &str| {
            assert!(state.pending_requests.contains_key(request_id));
            assert_eq!(state.closed_state(request_id), None);
            assert_eq!(state.approvals, approvals_before);
            assert!(state.audit_log.records.is_empty());
            assert!(!state.is_approved("NEW"));
        };

        let mismatched = state
            .insert_pending_request(make_request(&other_fp), 1_000)
            .unwrap();
        assert!(matches!(
            state.approve_pending(&mismatched, 1_100),
            Err(EngineError::TrustRequired(_))
        ));
        check_rejected(&state, &mismatched);

        state.devices.get_mut("NEW").unwrap().verified = false;
        let unverified = state
            .insert_pending_request(make_request(&requester_fp), 1_000)
            .unwrap();
        assert!(matches!(
            state.approve_pending(&unverified, 1_100),
            Err(EngineError::TrustRequired(_))
        ));
        check_rejected(&state, &unverified);
        state.devices.get_mut("NEW").unwrap().verified = true;

        state.device_trust.upsert(DeviceTrustRecord {
            device_id: "NEW".into(),
            key: Some(requester_key_text.clone()),
            verified: true,
            verification_reset: true,
        });
        let reset = state
            .insert_pending_request(make_request(&requester_fp), 1_000)
            .unwrap();
        assert!(matches!(
            state.approve_pending(&reset, 1_100),
            Err(EngineError::TrustRequired(_))
        ));
        check_rejected(&state, &reset);
        state.device_trust.upsert(DeviceTrustRecord {
            device_id: "NEW".into(),
            key: Some(requester_key_text.clone()),
            verified: true,
            verification_reset: false,
        });

        let new_id = MatrixDeviceId::parse("NEW").unwrap();
        state
            .adapter
            .as_mut()
            .unwrap()
            .directory
            .reset_verification(&new_id)
            .unwrap();
        let adapter_reset = state
            .insert_pending_request(make_request(&requester_fp), 1_000)
            .unwrap();
        assert!(matches!(
            state.approve_pending(&adapter_reset, 1_100),
            Err(EngineError::TrustRequired(_))
        ));
        check_rejected(&state, &adapter_reset);
    }

    #[test]
    fn reconcile_approvals_cancels_pending_and_records_revocation_audit() {
        let mut state = state_with_own_identity();
        let admin_key = DeviceKey::parse("curve-key-admin").unwrap();
        let derived_key = DeviceKey::parse("curve-key-derived").unwrap();
        let peer_key = DeviceKey::parse("curve-key-peer").unwrap();
        state.approvals = ApprovalState {
            schema_version: crate::store::APPROVALS_SCHEMA_VERSION,
            approved_devices: vec![
                ApprovedDevice {
                    device_id: "ADMIN".into(),
                    key_fingerprint: admin_key.full_fingerprint(),
                    delegated_by: None,
                    approved_at_ms: 1,
                },
                ApprovedDevice {
                    device_id: "DERIVED".into(),
                    key_fingerprint: derived_key.full_fingerprint(),
                    delegated_by: Some("ADMIN".into()),
                    approved_at_ms: 1,
                },
                ApprovedDevice {
                    device_id: "PEER".into(),
                    key_fingerprint: peer_key.full_fingerprint(),
                    delegated_by: None,
                    approved_at_ms: 1,
                },
            ],
            approvers: vec![ApproverRecord {
                device_id: "ADMIN".into(),
                key_fingerprint: admin_key.full_fingerprint(),
                granted_at_ms: 1,
            }],
        };
        let mut admin_request = pending("PEER");
        admin_request.request_id = "req-admin".into();
        state
            .pending_requests
            .insert("req-admin".into(), admin_request);
        let mut derived_request = pending("DERIVED");
        derived_request.request_id = "req-derived".into();
        derived_request.approver_device = "PEER".into();
        state
            .pending_requests
            .insert("req-derived".into(), derived_request);
        let mut kept_request = pending("PEER");
        kept_request.request_id = "req-keep".into();
        kept_request.approver_device = "PEER".into();
        state
            .pending_requests
            .insert("req-keep".into(), kept_request);
        let mut admin_prompt = pending("PEER");
        admin_prompt.request_id = "prompt-admin".into();
        admin_prompt.listener_device = "ADMIN".into();
        state
            .requester_prompts
            .insert("prompt-admin".into(), admin_prompt);
        let mut kept_prompt = pending("PEER");
        kept_prompt.request_id = "prompt-keep".into();
        kept_prompt.approver_device = "PEER".into();
        state
            .requester_prompts
            .insert("prompt-keep".into(), kept_prompt);
        state
            .outgoing_requests
            .insert("out-admin".into(), "ADMIN".into());
        state
            .outgoing_requests
            .insert("out-peer".into(), "PEER".into());

        let devices = [
            directory_device("DERIVED", &derived_key, true),
            directory_device("PEER", &peer_key, true),
        ];
        let outcome = state.reconcile_approvals_at(&devices, 5_000);
        assert!(outcome.approvals_changed);
        assert!(outcome.audit_changed);
        assert!(outcome.revoked_devices.iter().any(|id| id == "ADMIN"));
        assert!(outcome.revoked_devices.iter().any(|id| id == "DERIVED"));
        let remaining: Vec<&str> = state
            .approvals
            .approved_devices
            .iter()
            .map(|device| device.device_id.as_str())
            .collect();
        assert_eq!(remaining, vec!["PEER"]);
        assert!(state.approvals.approvers.is_empty());
        assert!(!state.pending_requests.contains_key("req-admin"));
        assert_eq!(state.closed_state("req-admin"), Some("cancelled"));
        assert!(!state.pending_requests.contains_key("req-derived"));
        assert_eq!(state.closed_state("req-derived"), Some("cancelled"));
        assert!(state.pending_requests.contains_key("req-keep"));
        assert!(!state.requester_prompts.contains_key("prompt-admin"));
        assert_eq!(state.closed_state("prompt-admin"), Some("cancelled"));
        assert!(state.requester_prompts.contains_key("prompt-keep"));
        assert!(!state.outgoing_requests.contains_key("out-admin"));
        assert_eq!(
            state.outgoing_requests.get("out-peer").map(String::as_str),
            Some("PEER")
        );
        assert!(state.audit_log.records.iter().any(|record| {
            record.decision == AuditDecision::ApproverRemoved
                && record.approver_device.as_deref() == Some("ADMIN")
                && record.timestamp_ms == 5_000
        }));
        for revoked in ["ADMIN", "DERIVED"] {
            assert!(state.audit_log.records.iter().any(|record| {
                record.decision == AuditDecision::Revoked
                    && record.requester_device.as_deref() == Some(revoked)
                    && record.timestamp_ms == 5_000
            }));
        }
        for cancelled in ["req-admin", "req-derived", "prompt-admin"] {
            assert!(state.audit_log.records.iter().any(|record| {
                record.decision == AuditDecision::Cancelled
                    && record.request_id.as_deref() == Some(cancelled)
                    && record.timestamp_ms == 5_000
            }));
        }
    }

    #[test]
    fn install_login_session_clears_session_state_and_rebuilds_adapter() {
        let mut state = state_with_own_identity();
        state.credentials = Some(StoredCredentials {
            schema_version: crate::store::CREDENTIALS_SCHEMA_VERSION,
            user_id: "@alice:example.org".to_owned(),
            device_id: "A".to_owned(),
            homeserver: "https://matrix.example.org".to_owned(),
            access_token: crate::store::SecretText::new("OLD-TOKEN"),
            refresh_token: None,
            oauth_session_json: None,
            access_token_expires_at_ms: None,
            saved_at_ms: 1,
        });
        state.account_binding = Some("@alice:example.org".to_owned());
        state.approvals.approved_devices.push(ApprovedDevice {
            device_id: "PEER".to_owned(),
            key_fingerprint: "PEER-fp".to_owned(),
            delegated_by: None,
            approved_at_ms: 1,
        });
        let _ = state.set_device_trust("PEER", Some("curve-key-PEER".to_owned()), true, false);
        state.own_identity = Some(OwnIdentity {
            user_id: "@alice:example.org".to_owned(),
            device_id: "A".to_owned(),
            device_key: None,
        });
        state.own_session_generation = Some(1);
        state.ensure_adapter().unwrap();
        assert_eq!(
            state
                .adapter
                .as_ref()
                .unwrap()
                .enrollment
                .local_device()
                .as_str(),
            "A"
        );
        let mut request = pending("REQ");
        request.request_id = "pending-1".to_owned();
        state
            .pending_requests
            .insert("pending-1".to_owned(), request.clone());
        state
            .requester_prompts
            .insert("prompt-1".to_owned(), request);
        state
            .outgoing_requests
            .insert("out-1".to_owned(), "PEER".to_owned());
        state
            .enrollment_rates
            .insert("REQ".to_owned(), VecDeque::from([1_000]));
        state.devices.insert(
            "PEER".to_owned(),
            DirectoryDevice {
                device_id: "PEER".to_owned(),
                label: None,
                key: None,
                verified: true,
                cross_signed_by_owner: false,
            },
        );
        let snapshot = crate::engine::credential_snapshot_locked(&state, None);
        let trust_epoch = state.trust_epoch;
        let credentials_epoch = state.credentials_epoch;
        let new_credentials = StoredCredentials {
            schema_version: crate::store::CREDENTIALS_SCHEMA_VERSION,
            user_id: "@alice:example.org".to_owned(),
            device_id: "B".to_owned(),
            homeserver: "https://matrix.example.org".to_owned(),
            access_token: crate::store::SecretText::new("NEW-TOKEN"),
            refresh_token: None,
            oauth_session_json: None,
            access_token_expires_at_ms: None,
            saved_at_ms: 2,
        };
        state
            .install_login_session(
                new_credentials,
                OwnIdentity {
                    user_id: "@alice:example.org".to_owned(),
                    device_id: "B".to_owned(),
                    device_key: None,
                },
                2,
            )
            .unwrap();
        assert!(state.trust_epoch > trust_epoch);
        assert!(state.credentials_epoch > credentials_epoch);
        assert!(!crate::engine::credential_snapshot_unchanged(
            &state, None, &snapshot
        ));
        assert!(state.pending_requests.is_empty());
        assert!(state.requester_prompts.is_empty());
        assert!(state.outgoing_requests.is_empty());
        assert!(state.enrollment_rates.is_empty());
        assert!(state.devices.is_empty());
        assert_eq!(
            state.credentials.as_ref().unwrap().access_token.expose(),
            "NEW-TOKEN"
        );
        assert_eq!(state.own_device_id().as_deref(), Some("B"));
        assert_eq!(state.own_session_generation, Some(2));
        assert_eq!(
            state
                .adapter
                .as_ref()
                .unwrap()
                .enrollment
                .local_device()
                .as_str(),
            "B"
        );
        assert_eq!(state.approvals.approved_devices.len(), 1);
        assert_eq!(state.approvals.approved_devices[0].device_id, "PEER");
        assert!(
            state
                .device_trust
                .get("PEER")
                .is_some_and(|record| record.verified)
        );
        assert_eq!(state.account_binding.as_deref(), Some("@alice:example.org"));
    }

    #[test]
    fn cancel_pending_for_revoked_clears_all_roles_and_outgoing_bindings() {
        let mut state = state_with_own_identity();
        let request = |id: &str, requester: &str, approver: &str, listener: &str| {
            let mut entry = pending(requester);
            entry.request_id = id.to_owned();
            entry.approver_device = approver.to_owned();
            entry.listener_device = listener.to_owned();
            entry
        };
        state.pending_requests.insert(
            "r-derived-requester".to_owned(),
            request("r-derived-requester", "DERIVED", "OTHER", "WORK"),
        );
        state.pending_requests.insert(
            "r-derived-listener".to_owned(),
            request("r-derived-listener", "OTHER", "OTHER", "DERIVED"),
        );
        state.pending_requests.insert(
            "r-revoked-approver".to_owned(),
            request("r-revoked-approver", "OTHER", "APPROVER", "WORK"),
        );
        state.pending_requests.insert(
            "r-keep".to_owned(),
            request("r-keep", "OTHER", "OTHER", "WORK"),
        );
        state.requester_prompts.insert(
            "p-revoked-approver".to_owned(),
            request("p-revoked-approver", "OTHER", "APPROVER", "WORK"),
        );
        state.requester_prompts.insert(
            "p-keep".to_owned(),
            request("p-keep", "OTHER", "OTHER", "WORK"),
        );
        state
            .outgoing_requests
            .insert("o-derived".to_owned(), "DERIVED".to_owned());
        state
            .outgoing_requests
            .insert("o-keep".to_owned(), "OTHER".to_owned());
        let revoked: BTreeSet<String> = ["APPROVER".to_owned(), "DERIVED".to_owned()]
            .into_iter()
            .collect();
        let cancelled = state.cancel_pending_for_revoked(&revoked);
        let mut cancelled_ids: Vec<&str> = cancelled
            .iter()
            .map(|request| request.request_id.as_str())
            .collect();
        cancelled_ids.sort_unstable();
        assert_eq!(
            cancelled_ids,
            vec![
                "p-revoked-approver",
                "r-derived-listener",
                "r-derived-requester",
                "r-revoked-approver"
            ]
        );
        assert!(state.pending_requests.contains_key("r-keep"));
        assert!(state.requester_prompts.contains_key("p-keep"));
        for id in [
            "r-derived-requester",
            "r-derived-listener",
            "r-revoked-approver",
            "p-revoked-approver",
        ] {
            assert_eq!(state.closed_state(id), Some("cancelled"));
        }
        assert_eq!(
            state.outgoing_requests.get("o-keep").map(String::as_str),
            Some("OTHER")
        );
        assert!(!state.outgoing_requests.contains_key("o-derived"));
    }
}
