// SPDX-FileCopyrightText: 2026 mxcat contributors
// SPDX-License-Identifier: MPL-2.0

//! Fail-closed feature-off TOTP runtime stub.
//!
//! Without the `totp-v1` feature there is no vault, no keyring dependency and
//! no TOTP code path. The capability is never advertised. Mutating and
//! verification operations return [`TotpRuntimeError::Unsupported`] (mapped to
//! `AUTH_UNSUPPORTED`), maintenance hooks are no-ops, and [`TotpService::list`]
//! returns a non-secret summary with `vault_state` and TOTP binding states set
//! to `unsupported` and backend `unavailable`.

use std::fmt;

use mxcat_core::{ServiceName, TotpAuthorizer, TotpBinding};

use super::{
    BindingSnapshot, FactorVerification, ListenerTotpResolution, TotpBindingInfo,
    TotpEnrollmentStarted, TotpListSummary, TotpProfileSummary, TotpRotateOutcome,
    TotpRuntimeError,
};
use crate::store::{ProfilePaths, SecretText, ServicePolicyState};

/// Feature-off placeholder service.
pub struct TotpService {
    _paths: ProfilePaths,
}

impl fmt::Debug for TotpService {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TotpService")
            .field("enabled", &false)
            .finish_non_exhaustive()
    }
}

impl TotpService {
    /// Create a disabled service stub.
    pub fn new(paths: ProfilePaths) -> Self {
        Self { _paths: paths }
    }

    /// Feature-off vault is never unlocked.
    pub fn is_unlocked(&self) -> bool {
        false
    }

    /// Feature-off lock is a no-op.
    pub fn lock(&self) {}

    /// Feature-off unlock fails closed.
    pub fn unlock(&self, _passphrase: &str) -> Result<(), TotpRuntimeError> {
        Err(TotpRuntimeError::Unsupported)
    }

    /// Feature-off administrative reauthentication fails closed.
    pub fn reauthenticate(&self, _passphrase: Option<&SecretText>) -> Result<(), TotpRuntimeError> {
        Err(TotpRuntimeError::Unsupported)
    }

    /// Feature-off keyring administrative reauthentication fails closed.
    pub fn reauthenticate_admin(
        &self,
        _passphrase: Option<&SecretText>,
    ) -> Result<(), TotpRuntimeError> {
        Err(TotpRuntimeError::Unsupported)
    }

    /// Feature-off capability/list state never exposes TOTP material.
    ///
    /// Reports `vault_state: "unsupported"` and binding `state: "unsupported"`
    /// with backend `unavailable` so clients can distinguish a build without
    /// TOTP support from an uninitialized or locked vault.
    pub fn list(&self, policies: &ServicePolicyState, _now_mono_ms: u64) -> TotpListSummary {
        TotpListSummary {
            vault_state: "unsupported".to_owned(),
            backend: "unavailable".to_owned(),
            installation_id: None,
            profiles: Vec::new(),
            bindings: policies
                .policies
                .iter()
                .filter(|policy| policy.is_totp())
                .map(|policy| TotpBindingInfo {
                    service: policy.service.clone(),
                    factor: None,
                    installation_id: None,
                    factor_generation: None,
                    policy_generation: None,
                    state: "unsupported".to_owned(),
                })
                .collect(),
            clock_jump_warning: None,
        }
    }

    /// Feature-off pending enrollment count.
    pub fn pending_count(&self) -> usize {
        0
    }

    /// Feature-off timer purge is a no-op.
    pub fn purge_expired(&self, _now_mono_ms: u64) {}

    /// Feature-off connection cleanup is a no-op.
    pub fn purge_connection(&self, _connection_id: u64) {}

    /// Feature-off enrollment fails closed.
    pub fn init_begin(
        &self,
        _name: &str,
        _issuer: Option<&str>,
        _account: Option<&str>,
        _connection_id: u64,
        _now_mono_ms: u64,
    ) -> Result<TotpEnrollmentStarted, TotpRuntimeError> {
        Err(TotpRuntimeError::Unsupported)
    }

    /// Feature-off QR delivery fails closed.
    pub fn enrollment_qr(
        &self,
        _enrollment_id: &str,
        _nonce: &str,
        _connection_id: u64,
        _now_mono_ms: u64,
    ) -> Result<SecretText, TotpRuntimeError> {
        Err(TotpRuntimeError::Unsupported)
    }

    /// Feature-off cancellation fails closed.
    pub fn init_cancel(
        &self,
        _enrollment_id: &str,
        _nonce: &str,
        _connection_id: u64,
    ) -> Result<(), TotpRuntimeError> {
        Err(TotpRuntimeError::Unsupported)
    }

    /// Feature-off confirmation fails closed.
    pub fn init_confirm(
        &self,
        _enrollment_id: &str,
        _nonce: &str,
        _connection_id: u64,
        _code: &SecretText,
        _now_unix_secs: u64,
        _now_mono_ms: u64,
    ) -> Result<TotpProfileSummary, TotpRuntimeError> {
        Err(TotpRuntimeError::Unsupported)
    }

    /// Feature-off rotation fails closed.
    #[allow(clippy::too_many_arguments)]
    pub fn rotate_begin(
        &self,
        _name: &str,
        _issuer: Option<&str>,
        _account: Option<&str>,
        _current_code: Option<&SecretText>,
        _recovery: bool,
        _confirm_recovery: bool,
        _reauth: Option<&SecretText>,
        _connection_id: u64,
        _now_unix_secs: u64,
        _now_rate_secs: u64,
        _now_mono_ms: u64,
    ) -> Result<TotpEnrollmentStarted, TotpRuntimeError> {
        Err(TotpRuntimeError::Unsupported)
    }

    /// Feature-off rotation confirmation fails closed.
    pub fn rotate_confirm(
        &self,
        _enrollment_id: &str,
        _nonce: &str,
        _connection_id: u64,
        _code: &SecretText,
        _now_unix_secs: u64,
        _now_mono_ms: u64,
    ) -> Result<TotpRotateOutcome, TotpRuntimeError> {
        Err(TotpRuntimeError::Unsupported)
    }

    /// Feature-off local verification fails closed.
    pub fn verify_local(
        &self,
        _name: &str,
        _code: &SecretText,
        _now_unix_secs: u64,
        _now_rate_secs: u64,
        _now_mono_ms: u64,
    ) -> Result<(), TotpRuntimeError> {
        Err(TotpRuntimeError::Unsupported)
    }

    /// Feature-off removal fails closed.
    pub fn remove(
        &self,
        _name: &str,
        _code: &SecretText,
        _confirmed: bool,
        _now_unix_secs: u64,
        _now_rate_secs: u64,
        _now_mono_ms: u64,
    ) -> Result<(), TotpRuntimeError> {
        Err(TotpRuntimeError::Unsupported)
    }

    /// Feature-off sticky resolution fails closed for TOTP policies/requests.
    pub(crate) fn resolve_listener(
        &self,
        _service: &ServiceName,
        _requested_factor: Option<&str>,
        _existing_required_method: Option<&str>,
        _now_mono_ms: u64,
    ) -> Result<ListenerTotpResolution, TotpRuntimeError> {
        Err(TotpRuntimeError::Unsupported)
    }

    /// Feature-off binding snapshot fails closed.
    pub(crate) fn binding_snapshot(
        &self,
        _service: &ServiceName,
        _now_mono_ms: u64,
    ) -> Result<Option<BindingSnapshot>, TotpRuntimeError> {
        Err(TotpRuntimeError::Unsupported)
    }

    /// Feature-off binding rollback fails closed.
    pub(crate) fn restore_service_binding(
        &self,
        _service: &ServiceName,
        _previous: Option<BindingSnapshot>,
        _now_mono_ms: u64,
    ) -> Result<(), TotpRuntimeError> {
        Err(TotpRuntimeError::Unsupported)
    }

    /// Feature-off binding fails closed.
    pub fn bind_factor(
        &self,
        _service: &ServiceName,
        _factor: &str,
        _reauth: Option<&SecretText>,
        _now_mono_ms: u64,
    ) -> Result<(TotpBinding, u64), TotpRuntimeError> {
        Err(TotpRuntimeError::Unsupported)
    }

    /// Feature-off unbinding fails closed.
    pub fn unbind_service(
        &self,
        _service: &ServiceName,
        _reauth: Option<&SecretText>,
        _confirmed: bool,
        _now_mono_ms: u64,
    ) -> Result<(), TotpRuntimeError> {
        Err(TotpRuntimeError::Unsupported)
    }

    /// Feature-off bound-service query fails closed.
    pub(crate) fn bound_services(
        &self,
        _factor: &str,
        _now_mono_ms: u64,
    ) -> Result<Vec<String>, TotpRuntimeError> {
        Err(TotpRuntimeError::Unsupported)
    }

    /// Feature-off binding validation fails closed.
    pub(crate) fn check_binding(
        &self,
        _binding: &TotpBinding,
        _now_mono_ms: u64,
    ) -> Result<(), TotpRuntimeError> {
        Err(TotpRuntimeError::Unsupported)
    }

    /// Feature-off handshake verification fails closed.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn verify_and_consume(
        &self,
        _factor: &str,
        _generation: u64,
        _peer: &str,
        _code: &str,
        _now_unix_secs: u64,
        _now_rate_secs: u64,
        _now_mono_ms: u64,
    ) -> FactorVerification {
        FactorVerification::Unavailable
    }

    /// Feature-off authorizer creation fails closed.
    #[allow(dead_code)]
    pub(crate) fn authorizer_for(
        &self,
        _service: &ServiceName,
        mut existing: Option<TotpAuthorizer>,
        _approved_peers: impl IntoIterator<Item = (mxcat_core::DeviceId, String)>,
        _now_mono_ms: u64,
    ) -> Result<TotpAuthorizer, TotpRuntimeError> {
        if let Some(authorizer) = existing.as_mut() {
            authorizer.invalidate_all();
        }
        Err(TotpRuntimeError::Unsupported)
    }

    /// Feature-off authorizer update fails closed without dropping the slot.
    pub(crate) fn authorizer_for_existing(
        &self,
        _service: &ServiceName,
        _existing: &mut Option<TotpAuthorizer>,
        _approved_peers: impl IntoIterator<Item = (mxcat_core::DeviceId, String)>,
        _now_mono_ms: u64,
    ) -> Result<(), TotpRuntimeError> {
        Err(TotpRuntimeError::Unsupported)
    }
}
