// SPDX-FileCopyrightText: 2026 mxcat contributors
// SPDX-License-Identifier: MPL-2.0

//! Runtime TOTP authentication integration.
//!
//! The runtime owns listener-only encrypted seed storage, durable replay and
//! rate state, sticky service bindings, enrollment/rotation/removal flows and
//! the WebRTC control-channel authorization state machine. Cryptographic TOTP
//! primitives, the authenticated vault and pure policy helpers live in the
//! optional `mxcat-totp` crate and are compiled only with the default-off
//! `totp-v1` Cargo feature.
//!
//! No secret material (seed, Base32 secret, `otpauth` URI, QR payload, TOTP
//! code, passphrase or vault key) is serialized into status, generic events,
//! structured logs or filenames. Enrollment QR text is returned only through
//! a nonce-scoped private IPC response; prompt codes are accepted only through
//! a nonce-scoped private IPC request.

use serde::{Deserialize, Serialize};

use crate::ipc::IpcError;
use crate::store::SecretText;

/// Capability feature advertised by listeners with TOTP wiring compiled in.
pub const FEATURE_AUTHZ_TOTP_V1: &str = "authz.totp-v1";
/// Runtime TOTP policy/binding schema version.
pub const TOTP_POLICY_SCHEMA_VERSION: u32 = 1;
/// TOTP vault data schema version.
pub const TOTP_VAULT_SCHEMA_VERSION: u32 = 1;
/// Absolute authorization phase deadline used by the runtime state machine.
pub const TOTP_AUTHORIZATION_DEADLINE_MS: u64 = 60_000;
/// Pending enrollment seed lifetime in milliseconds (five minutes).
pub const ENROLLMENT_PENDING_TTL_MS: u64 = 300_000;
/// Maximum invalid enrollment confirmations before discarding a pending seed.
pub const ENROLLMENT_MAX_INVALID_CONFIRMATIONS: u32 = 3;
/// Number of ASCII digits in a TOTP code.
pub const TOTP_CODE_DIGITS: usize = 6;
/// Canonical `totp-v1` method identifier.
pub const TOTP_AUTH_METHOD: &str = "totp-v1";

/// Whether this build includes the runtime TOTP implementation.
pub const fn enabled() -> bool {
    cfg!(feature = "totp-v1")
}

/// Stable runtime TOTP failure without secret detail.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum TotpRuntimeError {
    /// The `totp-v1` Cargo feature is not enabled.
    #[error("TOTP support is not enabled in this build")]
    Unsupported,
    /// The listener TOTP vault is locked and needs its passphrase.
    #[error("TOTP vault is locked; run `mxcat unlock`")]
    Locked,
    /// The vault, metadata or cryptographic operation failed closed.
    #[error("TOTP storage is unavailable or corrupt")]
    Storage,
    /// A restored backup or rollback marker violated monotonic state.
    #[error("TOTP backup rollback detected; explicit re-enrollment is required")]
    Rollback,
    /// Stored TOTP state is inconsistent with the policy or key material.
    #[error("TOTP storage is incompatible with the current policy")]
    Incompatible,
    /// The requested profile, binding or enrollment does not exist.
    #[error("TOTP profile or binding was not found")]
    NotFound,
    /// A profile with the requested name already exists.
    #[error("TOTP profile already exists")]
    AlreadyExists,
    /// The request fields or state transition are invalid.
    #[error("invalid TOTP request")]
    InvalidRequest,
    /// Local administrative reauthentication was not established.
    #[error("local administrative reauthentication is required")]
    AdminAuthRequired,
    /// The OS keyring backend cannot prove user presence for administrative
    /// mutations; a passphrase-backed vault is required.
    #[error(
        "OS user-presence reauthentication is unavailable for the keyring vault; use a passphrase-backed vault for local TOTP administration"
    )]
    AdminReauthUnsupported,
    /// Normal removal/replacement was refused because the factor is bound.
    #[error("TOTP profile is bound to a service; unbind it first")]
    Bound,
    /// Durable rate limits or a cooldown refused the attempt.
    #[error("TOTP rate limit or cooldown is active")]
    RateLimited,
    /// Pending enrollment expired, was cancelled or exhausted confirmations.
    #[error("TOTP enrollment failed or expired")]
    EnrollmentFailed,
    /// The bound secret or active generation is missing.
    #[error("TOTP secret is missing or stale")]
    SecretMissing,
    /// Verification or local code confirmation was rejected.
    #[error("TOTP authentication denied")]
    Denied,
}

impl TotpRuntimeError {
    /// Map to the stable IPC error contract without leaking secret detail.
    pub fn to_ipc_error(&self) -> IpcError {
        use mxcat_core::ExitStatus;
        let (code, message, status, retryable) = match self {
            Self::Unsupported => (
                "AUTH_UNSUPPORTED",
                "TOTP authorization is not enabled in this mxcat build",
                ExitStatus::AuthorizationDenied,
                false,
            ),
            Self::Locked => (
                "STORE_LOCKED",
                "TOTP vault is locked; unlock the profile with its passphrase",
                ExitStatus::LoginOrTrustRequired,
                false,
            ),
            Self::Storage => (
                "STORAGE_FAILURE",
                "TOTP storage is unavailable or corrupt; protected services remain disabled",
                ExitStatus::DaemonOrStorage,
                false,
            ),
            Self::Rollback => (
                "STORAGE_FAILURE",
                "TOTP backup rollback detected; re-enroll before using protected services",
                ExitStatus::DaemonOrStorage,
                false,
            ),
            Self::Incompatible => (
                "STORAGE_FAILURE",
                "TOTP storage or policy is incompatible; protected services remain disabled",
                ExitStatus::DaemonOrStorage,
                false,
            ),
            Self::NotFound => (
                "NOT_FOUND",
                "TOTP profile or binding was not found",
                ExitStatus::InvalidInput,
                false,
            ),
            Self::AlreadyExists => (
                "INVALID_REQUEST",
                "TOTP profile already exists",
                ExitStatus::InvalidInput,
                false,
            ),
            Self::InvalidRequest => (
                "INVALID_REQUEST",
                "invalid TOTP request",
                ExitStatus::InvalidInput,
                false,
            ),
            Self::AdminAuthRequired => (
                "AUTH_DENIED",
                "local administrative reauthentication is required for TOTP bindings",
                ExitStatus::AuthorizationDenied,
                false,
            ),
            Self::AdminReauthUnsupported => (
                "AUTH_UNSUPPORTED",
                "OS user-presence reauthentication is unavailable for the keyring vault; use a passphrase-backed vault for local TOTP administration",
                ExitStatus::AuthorizationDenied,
                false,
            ),
            Self::Bound => (
                "INVALID_REQUEST",
                "TOTP profile is bound to a service; unbind it first",
                ExitStatus::InvalidInput,
                false,
            ),
            Self::RateLimited => (
                "AUTH_DENIED",
                "TOTP rate limit or cooldown is active",
                ExitStatus::AuthorizationDenied,
                false,
            ),
            Self::EnrollmentFailed => (
                "AUTH_DENIED",
                "TOTP enrollment failed or expired",
                ExitStatus::AuthorizationDenied,
                false,
            ),
            Self::SecretMissing => (
                "STORAGE_FAILURE",
                "TOTP secret is missing or belongs to a stale generation",
                ExitStatus::DaemonOrStorage,
                false,
            ),
            Self::Denied => (
                "AUTH_DENIED",
                "TOTP authentication denied",
                ExitStatus::AuthorizationDenied,
                false,
            ),
        };
        IpcError::new(code, message, status, retryable)
    }
}

/// Non-secret profile summary returned by list/init/rotate admin operations.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TotpProfileSummary {
    /// Profile/factor name.
    pub name: String,
    /// Current secret generation.
    pub generation: u64,
    /// Service names currently bound to this factor.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub bound_services: Vec<String>,
    /// Safe state label (`active`, `locked`, `rollback`, `corrupt`, or
    /// `unsupported` when TOTP support is compiled out).
    pub state: String,
}

/// Non-secret binding summary returned by list.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TotpBindingInfo {
    /// Bound service name.
    pub service: String,
    /// Bound factor/profile name when readable.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub factor: Option<String>,
    /// Bound listener installation identifier.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub installation_id: Option<String>,
    /// Bound factor generation.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub factor_generation: Option<u64>,
    /// Bound policy generation.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub policy_generation: Option<u64>,
    /// Safe state label (`bound`, `locked`, `invalid`, `rollback`, or
    /// `unsupported` when TOTP support is compiled out).
    pub state: String,
}

/// Non-secret TOTP store state summary.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TotpListSummary {
    /// Vault state (`uninitialized`, `unlocked`, `locked`, `corrupt`,
    /// `rollback`, or `unsupported` when TOTP support is compiled out).
    pub vault_state: String,
    /// Selected key backend (`passphrase`, `keyring`, or `unavailable`).
    pub backend: String,
    /// Listener installation identifier when unlocked and initialized.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub installation_id: Option<String>,
    /// Local profiles when readable.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub profiles: Vec<TotpProfileSummary>,
    /// Sticky service bindings.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub bindings: Vec<TotpBindingInfo>,
    /// Local wall-clock jump warning for TOTP step calculation, if detected.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub clock_jump_warning: Option<String>,
}

/// Started pending enrollment or rotation flow. Contains no secret material.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TotpEnrollmentStarted {
    /// Opaque enrollment flow identifier (128-bit lowercase hex).
    pub enrollment_id: String,
    /// Single-flow nonce required by private QR/confirm/cancel requests.
    pub nonce: String,
    /// Target profile name.
    pub name: String,
    /// Remaining lifetime of the pending seed in milliseconds.
    pub expires_in_ms: u64,
    /// Distinct local warning for loss-of-authenticator recovery.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub warning: Option<String>,
}

/// Result of a completed rotation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TotpRotateOutcome {
    /// Rotated profile name.
    pub name: String,
    /// New secret generation.
    pub generation: u64,
    /// Services whose policy binding was updated or invalidated.
    pub invalidated_services: Vec<String>,
}

/// Captured binding metadata used to roll back a failed binding/policy
/// transaction.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct BindingSnapshot {
    pub(crate) factor: String,
    pub(crate) factor_generation: u64,
    pub(crate) policy_generation: u64,
}

/// Listener sticky policy resolution without secret data.
#[allow(dead_code)]
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum ListenerTotpResolution {
    /// Preserve the device-only default.
    DeviceOnly,
    /// Use an existing persistent binding; omitted flags cannot weaken it.
    UseExisting(mxcat_core::TotpBinding, u64),
    /// Create and persist a new binding for the requested factor.
    Create(mxcat_core::TotpBinding, u64),
}

/// Verification outcome used by the handshake verifier adapter.
#[allow(dead_code)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum FactorVerification {
    /// Code consumed durably at `step`.
    Approved {
        /// Matched TOTP step.
        step: u64,
    },
    /// Invalid, replayed or older code; failure accounting committed.
    Rejected,
    /// Durable rate limit or cooldown refused the attempt.
    RateLimited,
    /// Storage, lock or generation failure; fail closed.
    Unavailable,
}

/// Validate a factor name without feature-specific types.
pub fn validate_factor_name(value: &str) -> Result<String, TotpRuntimeError> {
    let name =
        mxcat_core::TotpFactorName::new(value).map_err(|_| TotpRuntimeError::InvalidRequest)?;
    Ok(name.as_str().to_owned())
}

/// Validate a service name.
pub fn validate_service_name(value: &str) -> Result<String, TotpRuntimeError> {
    let name = mxcat_core::ServiceName::new(value).map_err(|_| TotpRuntimeError::InvalidRequest)?;
    Ok(name.as_str().to_owned())
}

/// Validate an opaque 128-bit lowercase hex identifier.
pub fn validate_hex_id(value: &str) -> Result<(), TotpRuntimeError> {
    if value.len() != 32
        || !value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    {
        return Err(TotpRuntimeError::InvalidRequest);
    }
    Ok(())
}

/// Validate an issuer or account label component.
pub fn validate_label(value: &str, max_bytes: usize) -> Result<(), TotpRuntimeError> {
    if value.is_empty()
        || value.len() > max_bytes
        || value.contains(':')
        || value.chars().any(char::is_control)
    {
        return Err(TotpRuntimeError::InvalidRequest);
    }
    Ok(())
}

/// Validate a six-digit code carried as redacted `SecretText`.
pub fn validate_code_secret(code: &SecretText) -> Result<mxcat_core::TotpCode, TotpRuntimeError> {
    mxcat_core::TotpCode::parse(code.expose()).map_err(|_| TotpRuntimeError::InvalidRequest)
}

/// Validate an optional administrative passphrase.
pub fn validate_passphrase(passphrase: &SecretText) -> Result<(), TotpRuntimeError> {
    if passphrase.is_empty() || passphrase.expose().len() > 1024 {
        return Err(TotpRuntimeError::InvalidRequest);
    }
    Ok(())
}

/// Validate a Unix wall-clock timestamp for TOTP step calculation.
pub(crate) fn validate_wall_time(unix_secs: u64) -> Result<(), TotpRuntimeError> {
    if unix_secs == 0 || unix_secs > 253_402_300_799 {
        Err(TotpRuntimeError::Denied)
    } else {
        Ok(())
    }
}

mod guard;

#[cfg(feature = "totp-v1")]
mod manager;

#[cfg(feature = "totp-v1")]
pub use manager::TotpService;

#[cfg(not(feature = "totp-v1"))]
mod disabled;

#[cfg(not(feature = "totp-v1"))]
pub use disabled::TotpService;

pub(crate) use guard::guard_listener_metadata;
