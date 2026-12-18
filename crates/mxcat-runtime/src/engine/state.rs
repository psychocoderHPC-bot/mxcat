// SPDX-FileCopyrightText: 2026 mxcat contributors
// SPDX-License-Identifier: MPL-2.0

//! Restored runtime profile state and local approval/enrollment bookkeeping.

use std::collections::{BTreeMap, VecDeque};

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
    ApprovalState, ApprovedDevice, ApproverRecord, RestoredState, ServicePolicyRecord,
    ServicePolicyState, StoredCredentials,
};

/// Maximum pending delegated enrollment requests.
pub const MAX_PENDING_APPROVALS: usize = 16;
/// Enrollment request expiry (120 s).
pub const ENROLLMENT_EXPIRY_MS: u64 = 120_000;
/// Rate limit window for enrollment requests (60 s).
pub const ENROLLMENT_RATE_WINDOW_MS: u64 = 60_000;
/// Maximum enrollment requests per requester per window.
pub const ENROLLMENT_RATE_MAX: usize = 5;

/// One pending delegated-enrollment request on this listener/profile.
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
    /// Random challenge identifier.
    pub challenge: String,
    /// Human-comparable confirmation phrase.
    pub confirmation_phrase: String,
    /// Creation wall time.
    pub created_at_ms: u64,
    /// Expiry wall time.
    pub expires_at_ms: u64,
}

/// Restored credentials, approvals, policies and live local bindings.
pub struct AuthState {
    /// Restored profile credentials.
    pub credentials: Option<StoredCredentials>,
    /// Restored local approvals and approvers.
    pub approvals: ApprovalState,
    /// Restored service policy metadata.
    pub policies: ServicePolicyState,
    /// Latest backend device directory snapshot.
    pub devices: BTreeMap<String, DirectoryDevice>,
    /// mxcat-matrix policy device directory adapter.
    pub adapter: Option<MatrixAdapter>,
    /// Boot generation used for enrollment binding.
    pub boot_generation: u64,
    /// Live backend identity when available.
    pub own_identity: Option<OwnIdentity>,
    /// Pending enrollment requests awaiting local approval.
    pub pending_requests: BTreeMap<String, PendingApproval>,
    /// Per-requester enrollment rate windows.
    enrollment_rates: BTreeMap<String, VecDeque<u64>>,
    /// Outgoing access request ids mapped to their target device.
    pub outgoing_requests: BTreeMap<String, String>,
    /// Last restored or refreshed device error, for diagnostics only.
    pub restore_complete: bool,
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
            devices: BTreeMap::new(),
            adapter: None,
            boot_generation: now_ms().max(1),
            own_identity: None,
            pending_requests: BTreeMap::new(),
            enrollment_rates: BTreeMap::new(),
            outgoing_requests: BTreeMap::new(),
            restore_complete: false,
        }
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
        self.credentials = state.credentials;
        self.approvals = state.approvals;
        self.policies = state.policies;
        self.devices.clear();
        self.adapter = None;
        self.pending_requests.clear();
        self.enrollment_rates.clear();
        self.outgoing_requests.clear();
        self.boot_generation = now_ms().max(1);
        self.own_identity = None;
        self.restore_complete = true;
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
        self.devices = devices
            .iter()
            .map(|device| (device.device_id.clone(), device.clone()))
            .collect();
        if self.own_user_id().is_none() {
            return Ok(());
        }
        let approvals = self.approvals.approved_devices.clone();
        let approvers = self.approvals.approvers.clone();
        let adapter = self.ensure_adapter()?;
        for device in devices {
            let Ok(device_id) = MatrixDeviceId::parse(&device.device_id) else {
                continue;
            };
            let key = device
                .key
                .as_deref()
                .and_then(|key| DeviceKey::parse(key).ok());
            let update = adapter.update_device(
                device_id.clone(),
                device.label.clone(),
                key.clone(),
                device.verified,
            );
            if device.verified
                && let Some(key) = &key
            {
                let needs_verify = adapter
                    .directory
                    .get(&device_id)
                    .is_some_and(|record| record.verification != VerificationState::Verified);
                if needs_verify {
                    let _ = adapter.mark_verified(&device_id, key, true);
                }
            }
            let _ = update;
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
            if !record.approval.is_approved() {
                let _ = adapter.trust_device(&device_id, &key, approval.approved_at_ms.max(now));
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
        Ok(())
    }

    /// Drop approvals whose live device key no longer matches or which lost
    /// Matrix verification. Returns true when approvals changed.
    pub fn reconcile_approvals(&mut self, devices: &[DirectoryDevice]) -> bool {
        let map: BTreeMap<&str, &DirectoryDevice> = devices
            .iter()
            .map(|device| (device.device_id.as_str(), device))
            .collect();
        let mut changed = false;
        let mut retained = Vec::with_capacity(self.approvals.approved_devices.len());
        for approval in &self.approvals.approved_devices {
            let Some(device) = map.get(approval.device_id.as_str()) else {
                retained.push(approval.clone());
                continue;
            };
            let fingerprint_matches = device.key.as_deref().and_then(|key| {
                DeviceKey::parse(key)
                    .ok()
                    .map(|key| key.short_fingerprint())
            }) == Some(approval.key_fingerprint.clone());
            if device.verified && fingerprint_matches {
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
            let device_ids: Vec<String> = self
                .devices
                .values()
                .map(|device| device.device_id.clone())
                .collect();
            if let Some(adapter) = self.adapter.as_mut() {
                for device in device_ids {
                    if !approved_ids.contains(&device)
                        && let Ok(device_id) = MatrixDeviceId::parse(&device)
                    {
                        let _ = adapter.revoke_trust(&device_id);
                    }
                }
            }
        }
        changed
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

    /// Remove expired pending approval requests.
    pub fn sweep_pending(&mut self, now: u64) -> usize {
        let before = self.pending_requests.len();
        self.pending_requests
            .retain(|_, request| now < request.expires_at_ms);
        before - self.pending_requests.len()
    }

    /// Pending approval list for IPC output.
    pub fn pending_infos(&mut self, now: u64) -> Vec<ApprovalRequestInfo> {
        self.sweep_pending(now);
        self.pending_requests
            .values()
            .map(|request| ApprovalRequestInfo {
                request: request.request_id.clone(),
                device: request.requester_device.clone(),
                expires_in_ms: Some(request.expires_at_ms.saturating_sub(now)),
            })
            .collect()
    }

    /// Check enrollment pending cap and rate limit for one requester.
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

    /// Record a pending enrollment request.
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
            self.boot_generation,
        );
        request.request_id = request_id.clone();
        request.challenge = challenge;
        request.confirmation_phrase = phrase;
        request.created_at_ms = now;
        request.expires_at_ms = now.saturating_add(ENROLLMENT_EXPIRY_MS);
        self.pending_requests.insert(request_id.clone(), request);
        Ok(request_id)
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
        Ok((record, before))
    }
}

fn confirmation_phrase(
    challenge: &str,
    request_id: &str,
    requester_device: &str,
    requester_key: &str,
    approver_device: &str,
    boot_generation: u64,
) -> String {
    let mut hasher = Sha256::new();
    hasher.update(b"mxcat-enrollment-phrase-v1");
    hasher.update(challenge.as_bytes());
    hasher.update(request_id.as_bytes());
    hasher.update(requester_device.as_bytes());
    hasher.update(requester_key.as_bytes());
    hasher.update(approver_device.as_bytes());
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
