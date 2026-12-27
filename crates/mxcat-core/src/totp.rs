// SPDX-FileCopyrightText: 2026 mxcat contributors
// SPDX-License-Identifier: MPL-2.0

//! TOTP authorization policy, challenge/response state machine and replay/rate
//! contracts.
//!
//! This module is deterministic and contains no cryptographic or terminal
//! logic. A verifier adapter supplies TOTP verification and durable atomic
//! consumption through [`TotpVerifier`]. The listener-side state machine here
//! binds a challenge to the authenticated peer key, service instance, session,
//! policy generation and one connection, enforces the absolute 60 second
//! authorization deadline and three-attempt session budget, consumes the
//! challenge on every rejection, and rechecks ownership, trust and policy
//! generation after durable consumption before minting an authorized session
//! capability.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use crate::auth::{AuthorizationMethod, AuthorizedSession, DenialCode};
use crate::error::{CoreError, CoreResult};
use crate::lease::MonotonicMs;
use crate::model::{
    ChallengeId, DeviceId, DurationMs, Generation, ServiceName, SessionId, VerifiedPeer,
    VerifiedSessionContext,
};

/// Canonical Matrix TOTP authorization method identifier.
pub const TOTP_AUTH_METHOD: &str = "totp-v1";
/// Listener policy schema version understood by this contract layer.
pub const TOTP_POLICY_SCHEMA_VERSION: u32 = 1;
/// Capability version reported by TOTP-aware listeners.
pub const TOTP_CAPABILITY_VERSION: u16 = 1;
/// Absolute monotonic authorization phase deadline for TOTP (60 seconds).
pub const TOTP_AUTHORIZATION_TIMEOUT_MS: u64 = 60_000;
/// Absolute monotonic authorization phase deadline as a duration.
pub const TOTP_AUTHORIZATION_TIMEOUT: DurationMs =
    DurationMs::from_millis(TOTP_AUTHORIZATION_TIMEOUT_MS);
/// Maximum number of TOTP attempts per session.
pub const TOTP_MAX_ATTEMPTS_PER_SESSION: u8 = 3;
/// Number of ASCII digits in a TOTP response code.
pub const TOTP_CODE_DIGITS: usize = 6;
/// Failure accounting window (five minutes).
pub const TOTP_RATE_WINDOW_MS: u64 = 300_000;
/// Cooldown applied after a failure threshold is reached (five minutes).
pub const TOTP_COOLDOWN_MS: u64 = 300_000;
/// Maximum failures per peer and factor within one window.
pub const TOTP_PEER_FACTOR_FAILURE_LIMIT: u32 = 5;
/// Maximum failures across one factor within one window.
pub const TOTP_FACTOR_FAILURE_LIMIT: u32 = 10;
/// Maximum retained rate-limit entries before failing closed.
pub const TOTP_MAX_RATE_ENTRIES: usize = 1024;
/// Maximum retained replay counters before failing closed.
pub const TOTP_MAX_REPLAY_ENTRIES: usize = 1024;

fn denied(code: DenialCode) -> CoreError {
    code.into_core_error()
}

fn validate_token(value: &str, what: &'static str, max: usize) -> CoreResult<()> {
    if value.is_empty() || value.len() > max {
        return Err(CoreError::invalid_spec(format!(
            "{what} must be 1 to {max} ASCII characters"
        )));
    }
    if !value.bytes().all(|byte| {
        byte.is_ascii_alphanumeric()
            || matches!(byte, b'.' | b'_' | b'-' | b':' | b'+' | b'/' | b'=' | b'@')
    }) {
        return Err(CoreError::invalid_spec(format!(
            "{what} contains an unsupported character"
        )));
    }
    Ok(())
}

macro_rules! define_generation {
    ($(#[$meta:meta])* $name:ident) => {
        $(#[$meta])*
        #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
        pub struct $name(u64);

        impl $name {
            /// Create a nonzero generation.
            pub fn new(value: u64) -> CoreResult<Self> {
                if value == 0 {
                    return Err(CoreError::invalid_spec("generation must be nonzero"));
                }
                Ok(Self(value))
            }

            /// Numeric generation value.
            pub const fn get(self) -> u64 {
                self.0
            }

            /// Checked successor generation.
            pub fn next(self) -> CoreResult<Self> {
                self.0
                    .checked_add(1)
                    .ok_or_else(|| CoreError::invalid_spec("generation overflow"))
                    .and_then(Self::new)
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                write!(f, "{}", self.0)
            }
        }
    };
}

define_generation!(
    /// Local service policy binding/configuration generation.
    PolicyGeneration
);
define_generation!(
    /// Secret/profile factor generation. Rotation changes this value.
    FactorGeneration
);

/// Validated TOTP factor/profile name.
#[derive(Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct TotpFactorName(String);

impl TotpFactorName {
    /// Parse a bounded non-secret factor name.
    pub fn new(value: &str) -> CoreResult<Self> {
        if value.is_empty() || value.len() > 63 {
            return Err(CoreError::invalid_spec(
                "factor name must be 1 to 63 ASCII characters",
            ));
        }
        if !value.as_bytes()[0].is_ascii_alphanumeric() {
            return Err(CoreError::invalid_spec(
                "factor name must start with an ASCII letter or digit",
            ));
        }
        if !value.as_bytes()[1..]
            .iter()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
        {
            return Err(CoreError::invalid_spec(
                "factor name contains an unsupported character",
            ));
        }
        Ok(Self(value.to_owned()))
    }

    /// Revalidate the stored name.
    pub fn validate(&self) -> CoreResult<()> {
        Self::new(&self.0).map(|_| ())
    }

    /// Borrow the factor name.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for TotpFactorName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl fmt::Debug for TotpFactorName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("TotpFactorName").field(&self.0).finish()
    }
}

/// Opaque listener installation/profile identifier bound into policy metadata.
#[derive(Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct TotpInstallationId(String);

impl TotpInstallationId {
    /// Parse a bounded installation identifier.
    pub fn new(value: &str) -> CoreResult<Self> {
        validate_token(value, "installation id", 128)?;
        Ok(Self(value.to_owned()))
    }

    /// Revalidate the stored identifier.
    pub fn validate(&self) -> CoreResult<()> {
        validate_token(&self.0, "installation id", 128)
    }

    /// Borrow the identifier.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for TotpInstallationId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl fmt::Debug for TotpInstallationId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("TotpInstallationId").field(&self.0).finish()
    }
}

/// 128-bit connection binding identifier (32 lowercase hex characters).
#[derive(Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct TotpConnectionId(String);

impl TotpConnectionId {
    /// Parse a 128-bit lowercase hex connection identifier.
    pub fn new(value: &str) -> CoreResult<Self> {
        if value.len() != 32
            || !value
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
        {
            return Err(CoreError::invalid_spec(
                "connection id must be 32 lowercase hexadecimal characters",
            ));
        }
        Ok(Self(value.to_owned()))
    }

    /// Format raw bytes as a connection identifier.
    pub fn from_bytes(bytes: [u8; 16]) -> Self {
        const HEX: &[u8; 16] = b"0123456789abcdef";
        let mut output = String::with_capacity(32);
        for byte in bytes {
            output.push(HEX[(byte >> 4) as usize] as char);
            output.push(HEX[(byte & 0x0f) as usize] as char);
        }
        Self(output)
    }

    /// Revalidate the stored identifier.
    pub fn validate(&self) -> CoreResult<()> {
        Self::new(&self.0).map(|_| ())
    }

    /// Borrow the identifier.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for TotpConnectionId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl fmt::Debug for TotpConnectionId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("TotpConnectionId").field(&self.0).finish()
    }
}

/// Validated six-digit ASCII TOTP response code.
///
/// Leading zeros are preserved and `Debug`/`Display` never reveal the value.
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct TotpCode([u8; TOTP_CODE_DIGITS]);

impl Drop for TotpCode {
    fn drop(&mut self) {
        self.0.fill(0);
    }
}

impl TotpCode {
    /// Parse exactly six ASCII digits. Spaces, signs, Unicode digits, extra
    /// bytes and short input are rejected.
    pub fn parse(value: &str) -> CoreResult<Self> {
        let bytes = value.as_bytes();
        if bytes.len() != TOTP_CODE_DIGITS || !bytes.iter().all(|byte| byte.is_ascii_digit()) {
            return Err(CoreError::invalid_spec(
                "TOTP code must be exactly six ASCII digits",
            ));
        }
        let mut digits = [0u8; TOTP_CODE_DIGITS];
        digits.copy_from_slice(bytes);
        Ok(Self(digits))
    }

    /// Alias for [`Self::parse`].
    pub fn new(value: &str) -> CoreResult<Self> {
        Self::parse(value)
    }

    /// Revalidate the stored code.
    pub fn validate(&self) -> CoreResult<()> {
        if !self.0.iter().all(|byte| byte.is_ascii_digit()) {
            return Err(CoreError::invalid_spec(
                "TOTP code must be exactly six ASCII digits",
            ));
        }
        Ok(())
    }

    /// Borrow the sensitive six-digit string for immediate verifier input.
    ///
    /// Callers must not log, persist in diagnostics, or include this value in
    /// peer-facing messages.
    pub fn expose(&self) -> &str {
        std::str::from_utf8(&self.0).expect("TOTP digits are ASCII")
    }
}

impl fmt::Debug for TotpCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("TotpCode(<redacted>)")
    }
}

impl fmt::Display for TotpCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("<redacted>")
    }
}

/// Non-secret TOTP policy binding metadata for one service and installation.
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct TotpBinding {
    schema_version: u32,
    service: ServiceName,
    factor: TotpFactorName,
    installation: TotpInstallationId,
    factor_generation: FactorGeneration,
    policy_generation: PolicyGeneration,
}

impl TotpBinding {
    /// Construct sticky service binding metadata without secrets.
    pub fn new(
        service: ServiceName,
        factor: TotpFactorName,
        installation: TotpInstallationId,
        factor_generation: FactorGeneration,
        policy_generation: PolicyGeneration,
    ) -> CoreResult<Self> {
        let binding = Self {
            schema_version: TOTP_POLICY_SCHEMA_VERSION,
            service,
            factor,
            installation,
            factor_generation,
            policy_generation,
        };
        binding.validate()?;
        Ok(binding)
    }

    /// Revalidate schema, identities and generations.
    pub fn validate(&self) -> CoreResult<()> {
        if self.schema_version != TOTP_POLICY_SCHEMA_VERSION {
            return Err(CoreError::invalid_spec(
                "unsupported TOTP policy schema version",
            ));
        }
        self.service.validate()?;
        self.factor.validate()?;
        self.installation.validate()?;
        Ok(())
    }

    /// Policy schema version.
    pub const fn schema_version(&self) -> u32 {
        self.schema_version
    }

    /// Bound service name.
    pub const fn service(&self) -> &ServiceName {
        &self.service
    }

    /// Bound TOTP factor/profile name.
    pub const fn factor(&self) -> &TotpFactorName {
        &self.factor
    }

    /// Bound listener installation/profile identifier.
    pub const fn installation(&self) -> &TotpInstallationId {
        &self.installation
    }

    /// Current secret/factor generation.
    pub const fn factor_generation(&self) -> FactorGeneration {
        self.factor_generation
    }

    /// Current policy binding generation.
    pub const fn policy_generation(&self) -> PolicyGeneration {
        self.policy_generation
    }

    /// Build the same binding with a new policy generation.
    pub fn with_policy_generation(&self, generation: PolicyGeneration) -> CoreResult<Self> {
        Self::new(
            self.service.clone(),
            self.factor.clone(),
            self.installation.clone(),
            self.factor_generation,
            generation,
        )
    }

    /// Build the same binding with a new factor generation.
    pub fn with_factor_generation(&self, generation: FactorGeneration) -> CoreResult<Self> {
        Self::new(
            self.service.clone(),
            self.factor.clone(),
            self.installation.clone(),
            generation,
            self.policy_generation,
        )
    }

    /// Whether two bindings refer to the same service/factor/installation.
    pub fn same_identity(&self, other: &Self) -> bool {
        self.service == other.service
            && self.factor == other.factor
            && self.installation == other.installation
    }
}

impl fmt::Debug for TotpBinding {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TotpBinding")
            .field("schema_version", &self.schema_version)
            .field("service", &self.service)
            .field("factor", &self.factor)
            .field("installation", &self.installation)
            .field("factor_generation", &self.factor_generation)
            .field("policy_generation", &self.policy_generation)
            .finish()
    }
}

/// Listener-local TOTP policy with sticky binding metadata and approved peers.
#[derive(Clone, PartialEq, Eq)]
pub struct TotpListenerPolicy {
    schema_version: u32,
    required_method: AuthorizationMethod,
    binding: TotpBinding,
    approved_peers: BTreeMap<DeviceId, BTreeSet<String>>,
    pending_decision_timeout: DurationMs,
    max_attempts: u8,
}

impl TotpListenerPolicy {
    /// Construct a TOTP policy for one bound service.
    pub fn new(binding: TotpBinding) -> CoreResult<Self> {
        let policy = Self {
            schema_version: TOTP_POLICY_SCHEMA_VERSION,
            required_method: AuthorizationMethod::TotpV1,
            binding,
            approved_peers: BTreeMap::new(),
            pending_decision_timeout: TOTP_AUTHORIZATION_TIMEOUT,
            max_attempts: TOTP_MAX_ATTEMPTS_PER_SESSION,
        };
        policy.validate()?;
        Ok(policy)
    }

    /// Replace the explicitly approved peer set with exact `(device, full key
    /// fingerprint)` bindings.
    pub fn with_approved_peers<I, F>(mut self, approved_peers: I) -> Self
    where
        I: IntoIterator<Item = (DeviceId, F)>,
        F: Into<String>,
    {
        self.approved_peers.clear();
        for (device_id, fingerprint) in approved_peers {
            self.approve_peer(device_id, fingerprint);
        }
        self
    }

    /// Explicitly approve one device and its exact full key fingerprint.
    pub fn approve_peer(&mut self, device_id: DeviceId, key_fingerprint: impl Into<String>) {
        self.approved_peers
            .entry(device_id)
            .or_default()
            .insert(key_fingerprint.into());
    }

    /// Revoke explicit local approval for a peer and every key bound to it.
    pub fn revoke_peer(&mut self, device_id: &DeviceId) -> bool {
        self.approved_peers.remove(device_id).is_some()
    }

    /// Whether `(device_id, key_fingerprint)` is explicitly approved in local
    /// policy state.
    pub fn is_peer_approved(&self, device_id: &DeviceId, key_fingerprint: &str) -> bool {
        !key_fingerprint.is_empty()
            && self
                .approved_peers
                .get(device_id)
                .is_some_and(|keys| keys.contains(key_fingerprint))
    }

    /// Policy schema version.
    pub const fn schema_version(&self) -> u32 {
        self.schema_version
    }

    /// Capability version advertised alongside this policy.
    pub const fn capability_version() -> u16 {
        TOTP_CAPABILITY_VERSION
    }

    /// Required authorization method (always `totp-v1`).
    pub const fn required_method(&self) -> &AuthorizationMethod {
        &self.required_method
    }

    /// Sticky binding metadata.
    pub const fn binding(&self) -> &TotpBinding {
        &self.binding
    }

    /// Current policy generation.
    pub const fn policy_generation(&self) -> PolicyGeneration {
        self.binding.policy_generation()
    }

    /// Current factor generation.
    pub const fn factor_generation(&self) -> FactorGeneration {
        self.binding.factor_generation()
    }

    /// Bounded authorization phase deadline (60 seconds by default).
    pub const fn pending_decision_timeout(&self) -> DurationMs {
        self.pending_decision_timeout
    }

    /// Maximum attempts per session (three).
    pub const fn max_attempts(&self) -> u8 {
        self.max_attempts
    }

    /// Revalidate policy schema, method, binding and limits.
    pub fn validate(&self) -> CoreResult<()> {
        if self.schema_version != TOTP_POLICY_SCHEMA_VERSION {
            return Err(CoreError::invalid_spec(
                "unsupported TOTP listener policy schema version",
            ));
        }
        if self.required_method != AuthorizationMethod::TotpV1 {
            return Err(CoreError::auth_unsupported(
                "TOTP listener policy requires the totp-v1 method",
            ));
        }
        self.binding.validate()?;
        if self.binding.schema_version() != self.schema_version {
            return Err(CoreError::invalid_spec(
                "TOTP binding schema version does not match listener policy",
            ));
        }
        if self.pending_decision_timeout.is_zero()
            || self.pending_decision_timeout.as_millis() > TOTP_AUTHORIZATION_TIMEOUT_MS
        {
            return Err(CoreError::invalid_spec(
                "TOTP authorization deadline must be between 1 and 60000 ms",
            ));
        }
        if self.max_attempts == 0 || self.max_attempts > TOTP_MAX_ATTEMPTS_PER_SESSION {
            return Err(CoreError::invalid_spec(
                "TOTP session attempts must be between 1 and 3",
            ));
        }
        for (device_id, keys) in &self.approved_peers {
            device_id.validate()?;
            if keys.is_empty() {
                return Err(CoreError::invalid_spec(
                    "approved TOTP peer requires an exact key binding",
                ));
            }
            for fingerprint in keys {
                validate_token(fingerprint, "peer key binding", 512)?;
            }
        }
        Ok(())
    }
}

impl fmt::Debug for TotpListenerPolicy {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TotpListenerPolicy")
            .field("schema_version", &self.schema_version)
            .field("required_method", &self.required_method.as_str())
            .field("binding", &self.binding)
            .field("approved_peers", &self.approved_peers.len())
            .field("pending_decision_timeout", &self.pending_decision_timeout)
            .field("max_attempts", &self.max_attempts)
            .finish()
    }
}

/// Sticky policy resolution for listener CLI/store integration.
#[derive(Clone, PartialEq, Eq)]
pub enum StickyTotpResolution {
    /// No binding and no flag: preserve the device-v1 default.
    DeviceOnly,
    /// Existing sticky binding remains required even when the flag is omitted.
    UseExisting(TotpBinding),
    /// Create a new explicit binding for the requested factor.
    CreateBinding {
        /// Service being bound.
        service: ServiceName,
        /// Requested factor name.
        factor: TotpFactorName,
    },
}

impl fmt::Debug for StickyTotpResolution {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::DeviceOnly => f.write_str("StickyTotpResolution::DeviceOnly"),
            Self::UseExisting(binding) => f
                .debug_tuple("StickyTotpResolution::UseExisting")
                .field(binding)
                .finish(),
            Self::CreateBinding { service, factor } => f
                .debug_struct("StickyTotpResolution::CreateBinding")
                .field("service", service)
                .field("factor", factor)
                .finish(),
        }
    }
}

/// Resolve sticky local policy metadata without secret material.
///
/// An existing binding remains effective when the CLI flag is omitted or names
/// the same factor. A different explicit factor is refused instead of silently
/// replacing the binding. The caller handles explicit administrative rebinding.
pub fn resolve_sticky_policy(
    existing: Option<&TotpBinding>,
    requested_factor: Option<&TotpFactorName>,
    service: &ServiceName,
    installation: &TotpInstallationId,
) -> CoreResult<StickyTotpResolution> {
    service.validate()?;
    installation.validate()?;
    if let Some(binding) = existing {
        binding.validate()?;
        if binding.service() != service {
            return Err(CoreError::auth_denied(
                "service binding metadata does not match the requested service",
            ));
        }
        if binding.installation() != installation {
            return Err(CoreError::auth_denied(
                "service binding metadata belongs to a different listener installation",
            ));
        }
        if let Some(factor) = requested_factor {
            factor.validate()?;
            if factor != binding.factor() {
                return Err(CoreError::auth_denied(
                    "refusing silent replacement of a different TOTP binding",
                ));
            }
        }
        return Ok(StickyTotpResolution::UseExisting(binding.clone()));
    }
    match requested_factor {
        Some(factor) => {
            factor.validate()?;
            Ok(StickyTotpResolution::CreateBinding {
                service: service.clone(),
                factor: factor.clone(),
            })
        }
        None => Ok(StickyTotpResolution::DeviceOnly),
    }
}

/// Server-side binding snapshot for one TOTP authorization attempt.
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct TotpAuthorizationBinding {
    service: ServiceName,
    peer_device: DeviceId,
    peer_key_fingerprint: String,
    service_instance: Generation,
    session_id: SessionId,
    policy_generation: PolicyGeneration,
    factor_generation: FactorGeneration,
    connection_id: TotpConnectionId,
}

impl TotpAuthorizationBinding {
    /// Construct a binding from authenticated session context and connection.
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        service: ServiceName,
        peer_device: DeviceId,
        peer_key_fingerprint: impl Into<String>,
        service_instance: Generation,
        session_id: SessionId,
        policy_generation: PolicyGeneration,
        factor_generation: FactorGeneration,
        connection_id: TotpConnectionId,
    ) -> CoreResult<Self> {
        let fingerprint = peer_key_fingerprint.into();
        if fingerprint.is_empty()
            || fingerprint.len() > 512
            || fingerprint
                .bytes()
                .any(|byte| byte.is_ascii_control() || byte.is_ascii_whitespace())
        {
            return Err(CoreError::invalid_spec(
                "peer key fingerprint must be non-empty printable token text",
            ));
        }
        let binding = Self {
            service,
            peer_device,
            peer_key_fingerprint: fingerprint,
            service_instance,
            session_id,
            policy_generation,
            factor_generation,
            connection_id,
        };
        binding.validate()?;
        Ok(binding)
    }

    /// Build a binding from the authenticated control-channel context and
    /// listener policy.
    pub fn from_context(
        context: &VerifiedSessionContext,
        service: ServiceName,
        policy: &TotpListenerPolicy,
        connection_id: TotpConnectionId,
    ) -> CoreResult<Self> {
        context.validate()?;
        policy.validate()?;
        if policy.binding().service() != &service {
            return Err(denied(DenialCode::PolicyDenied));
        }
        Self::new(
            service,
            context.peer().device_id().clone(),
            context.peer().key_fingerprint(),
            context.generation(),
            context.session_id().clone(),
            policy.policy_generation(),
            policy.factor_generation(),
            connection_id,
        )
    }

    /// Revalidate binding fields.
    pub fn validate(&self) -> CoreResult<()> {
        self.service.validate()?;
        self.peer_device.validate()?;
        if self.peer_key_fingerprint.is_empty()
            || self.peer_key_fingerprint.len() > 512
            || self
                .peer_key_fingerprint
                .bytes()
                .any(|byte| byte.is_ascii_control() || byte.is_ascii_whitespace())
        {
            return Err(CoreError::invalid_spec("invalid peer key binding"));
        }
        if self.service_instance.get() == 0 {
            return Err(CoreError::invalid_spec(
                "service instance generation must be nonzero",
            ));
        }
        self.session_id.validate()?;
        self.connection_id.validate()?;
        Ok(())
    }

    /// Bound service name.
    pub const fn service(&self) -> &ServiceName {
        &self.service
    }

    /// Authenticated peer device identifier.
    pub const fn peer_device(&self) -> &DeviceId {
        &self.peer_device
    }

    /// Bound peer key fingerprint (sensitive correlation material).
    pub fn peer_key_fingerprint(&self) -> &str {
        &self.peer_key_fingerprint
    }

    /// Bound listener service instance generation.
    pub const fn service_instance(&self) -> Generation {
        self.service_instance
    }

    /// Bound session identifier.
    pub const fn session_id(&self) -> &SessionId {
        &self.session_id
    }

    /// Bound policy generation.
    pub const fn policy_generation(&self) -> PolicyGeneration {
        self.policy_generation
    }

    /// Bound factor generation.
    pub const fn factor_generation(&self) -> FactorGeneration {
        self.factor_generation
    }

    /// Bound WebRTC connection identifier.
    pub const fn connection_id(&self) -> &TotpConnectionId {
        &self.connection_id
    }
}

impl fmt::Debug for TotpAuthorizationBinding {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TotpAuthorizationBinding")
            .field("service", &self.service)
            .field("peer_device", &self.peer_device)
            .field("peer_key_fingerprint", &"<redacted>")
            .field("service_instance", &self.service_instance)
            .field("session_id", &self.session_id)
            .field("policy_generation", &self.policy_generation)
            .field("factor_generation", &self.factor_generation)
            .field("connection_id", &self.connection_id)
            .finish()
    }
}

/// Opaque step value returned after durable single-use consumption.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct TotpConsumedStep(u64);

impl TotpConsumedStep {
    /// Construct from the verifier's matched counter step.
    pub const fn new(step: u64) -> Self {
        Self(step)
    }

    /// Numeric step value for durable store bookkeeping. Never send to peers.
    pub const fn as_u64(self) -> u64 {
        self.0
    }
}

impl fmt::Debug for TotpConsumedStep {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("TotpConsumedStep(<opaque>)")
    }
}

/// Request passed to a TOTP verifier adapter for one bound response.
pub struct TotpVerificationRequest<'a> {
    binding: &'a TotpAuthorizationBinding,
    policy_binding: &'a TotpBinding,
    challenge_id: &'a ChallengeId,
    code: &'a TotpCode,
}

impl<'a> TotpVerificationRequest<'a> {
    /// Authenticated authorization binding snapshot.
    pub const fn binding(&self) -> &'a TotpAuthorizationBinding {
        self.binding
    }

    /// Sticky policy binding (factor, installation, generations).
    pub const fn policy_binding(&self) -> &'a TotpBinding {
        self.policy_binding
    }

    /// Challenge identifier echoed by the response.
    pub const fn challenge_id(&self) -> &'a ChallengeId {
        self.challenge_id
    }

    /// Six-digit response code for immediate verifier input.
    pub const fn code(&self) -> &'a TotpCode {
        self.code
    }
}

impl fmt::Debug for TotpVerificationRequest<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TotpVerificationRequest")
            .field("binding", &self.binding)
            .field("policy_binding", &self.policy_binding)
            .field("challenge_id", &self.challenge_id)
            .field("code", &"<redacted>")
            .finish()
    }
}

/// Result of a verifier adapter's atomic verification and consumption.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TotpVerificationOutcome {
    /// The code matched and durable consumption committed before returning.
    Approved {
        /// Durable matched step marker.
        consumed: TotpConsumedStep,
    },
    /// Code mismatch, replay, or other ordinary rejection.
    Rejected,
    /// Durable rate limit or cooldown refused the attempt.
    RateLimited,
    /// Durable store or verifier failure; fail closed.
    Unavailable,
}

/// Crypto-free verifier adapter interface.
///
/// Implementations must consult durable rate limits before verification,
/// compare candidate codes in constant time, and atomically compare-and-update
/// the replay counter before returning [`TotpVerificationOutcome::Approved`].
/// Failed-attempt accounting must commit durably before returning. A failed
/// commit must not return `Approved`.
pub trait TotpVerifier {
    /// Verify and consume one six-digit response.
    fn verify_and_consume(
        &mut self,
        request: &TotpVerificationRequest<'_>,
    ) -> TotpVerificationOutcome;
}

/// Post-consumption recheck failure reason (never exposed to the peer).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TotpRecheckFailure {
    /// Session/job ownership changed.
    OwnershipLost,
    /// Peer key, verification or explicit approval is no longer current.
    PeerUntrusted,
    /// Listener policy generation changed.
    PolicyChanged,
    /// Factor secret generation was rotated.
    FactorRotated,
    /// The bound WebRTC connection is no longer live.
    ConnectionLost,
    /// Service instance/generation no longer matches.
    GenerationChanged,
}

/// Request for post-consumption live-state recheck.
pub struct TotpRecheckRequest<'a> {
    binding: &'a TotpAuthorizationBinding,
    policy_binding: &'a TotpBinding,
    consumed: TotpConsumedStep,
}

impl<'a> TotpRecheckRequest<'a> {
    /// Authorization binding snapshot.
    pub const fn binding(&self) -> &'a TotpAuthorizationBinding {
        self.binding
    }

    /// Sticky policy binding snapshot.
    pub const fn policy_binding(&self) -> &'a TotpBinding {
        self.policy_binding
    }

    /// Already-consumed step marker.
    pub const fn consumed(&self) -> TotpConsumedStep {
        self.consumed
    }
}

impl fmt::Debug for TotpRecheckRequest<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TotpRecheckRequest")
            .field("binding", &self.binding)
            .field("policy_binding", &self.policy_binding)
            .field("consumed", &self.consumed)
            .finish()
    }
}

/// Result of the live-state recheck that follows durable consumption.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TotpRecheckOutcome {
    /// Ownership, peer trust and current generations are still valid.
    Valid,
    /// Recheck rejected the admission; the consumed code remains consumed.
    Rejected(TotpRecheckFailure),
}

/// Runtime-side live-state recheck hook.
pub trait TotpAdmissionRecheck {
    /// Recheck live session ownership, peer trust, policy/factor generation,
    /// service instance and connection after the verifier consumed the code.
    fn recheck(&mut self, request: &TotpRecheckRequest<'_>) -> TotpRecheckOutcome;
}

/// One `AUTH_CHALLENGE` payload emitted by the listener.
#[derive(Clone, PartialEq, Eq)]
pub struct TotpChallengePrompt {
    session_id: SessionId,
    challenge_id: ChallengeId,
    method: AuthorizationMethod,
    remaining_ms: DurationMs,
}

impl TotpChallengePrompt {
    /// Construct a validated challenge prompt.
    pub fn new(
        session_id: SessionId,
        challenge_id: ChallengeId,
        method: AuthorizationMethod,
        remaining_ms: DurationMs,
    ) -> CoreResult<Self> {
        if method != AuthorizationMethod::TotpV1 {
            return Err(CoreError::auth_unsupported(
                "TOTP challenge requires totp-v1",
            ));
        }
        if remaining_ms.is_zero() || remaining_ms.as_millis() > TOTP_AUTHORIZATION_TIMEOUT_MS {
            return Err(CoreError::invalid_spec(
                "TOTP remaining_ms must be between 1 and 60000",
            ));
        }
        session_id.validate()?;
        challenge_id.validate()?;
        Ok(Self {
            session_id,
            challenge_id,
            method,
            remaining_ms,
        })
    }

    /// Bound session identifier.
    pub const fn session_id(&self) -> &SessionId {
        &self.session_id
    }

    /// Fresh 128-bit challenge identifier.
    pub const fn challenge_id(&self) -> &ChallengeId {
        &self.challenge_id
    }

    /// Required authorization method (`totp-v1`).
    pub const fn method(&self) -> &AuthorizationMethod {
        &self.method
    }

    /// Remaining milliseconds until the fixed authorization deadline.
    pub const fn remaining_ms(&self) -> DurationMs {
        self.remaining_ms
    }
}

impl fmt::Debug for TotpChallengePrompt {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TotpChallengePrompt")
            .field("session_id", &self.session_id)
            .field("challenge_id", &"<opaque>")
            .field("method", &self.method.as_str())
            .field("remaining_ms", &self.remaining_ms)
            .finish()
    }
}

/// One validated `AUTH_RESPONSE` payload.
#[derive(Clone, PartialEq, Eq)]
pub struct TotpResponse {
    session_id: SessionId,
    challenge_id: ChallengeId,
    code: TotpCode,
}

impl TotpResponse {
    /// Construct and validate a response echoing both identifiers.
    pub fn new(
        session_id: SessionId,
        challenge_id: ChallengeId,
        code: TotpCode,
    ) -> CoreResult<Self> {
        session_id.validate()?;
        challenge_id.validate()?;
        code.validate()?;
        Ok(Self {
            session_id,
            challenge_id,
            code,
        })
    }

    /// Parse a response from identifiers and six-digit text.
    pub fn parse(session_id: SessionId, challenge_id: ChallengeId, code: &str) -> CoreResult<Self> {
        Self::new(session_id, challenge_id, TotpCode::parse(code)?)
    }

    /// Bound session identifier.
    pub const fn session_id(&self) -> &SessionId {
        &self.session_id
    }

    /// Echoed challenge identifier.
    pub const fn challenge_id(&self) -> &ChallengeId {
        &self.challenge_id
    }

    /// Six-digit response code.
    pub const fn code(&self) -> &TotpCode {
        &self.code
    }
}

impl fmt::Debug for TotpResponse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TotpResponse")
            .field("session_id", &self.session_id)
            .field("challenge_id", &self.challenge_id)
            .field("code", &"<redacted>")
            .finish()
    }
}

/// Response rejection that does not verify or consume the active challenge.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TotpResponseRejection {
    /// No pending TOTP authorization exists for that session.
    UnknownSession,
    /// The session is not awaiting an `AUTH_RESPONSE` (for example after a
    /// challenge was consumed or the session completed).
    OutOfOrder,
    /// The response repeated a previously issued challenge identifier.
    DuplicateChallenge,
    /// The response challenge identifier does not match the active challenge.
    ChallengeMismatch,
    /// The response session identifier does not match the pending binding.
    SessionMismatch,
}

/// Internal denial cause; the wire layer must send generic `AUTH_DENIED`
/// without any reason field.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TotpDenialCause {
    /// The absolute monotonic deadline elapsed.
    Expired,
    /// All session attempts were consumed.
    AttemptsExhausted,
    /// The durable verifier/store reported a rate limit or cooldown.
    RateLimited,
    /// The durable verifier/store failed closed.
    VerifierUnavailable,
    /// A post-consumption ownership/trust/generation recheck failed.
    RecheckRejected(TotpRecheckFailure),
}

/// Outcome of one `AUTH_RESPONSE` processing step.
#[derive(Debug)]
pub enum TotpResponseOutcome {
    /// Code consumed and rechecks passed; only this variant mints a capability.
    Approved {
        /// Consumed challenge identifier.
        challenge_id: ChallengeId,
        /// Durable consumption marker.
        consumed: TotpConsumedStep,
        /// Live session capability; caller may now send READY.
        capability: AuthorizedSession,
    },
    /// Challenge consumed and rejected; issue a fresh challenge within the same
    /// absolute deadline and attempt budget.
    Retry {
        /// Consumed challenge identifier.
        challenge_id: ChallengeId,
        /// Remaining milliseconds until the fixed deadline.
        remaining_ms: DurationMs,
        /// Attempts remaining after this rejection.
        attempts_remaining: u8,
    },
    /// Final generic denial: release capacity when this is mapped to the wire.
    Denied {
        /// Last consumed/expired challenge identifier, if any.
        challenge_id: Option<ChallengeId>,
        /// Internal reason; never sent to the peer.
        cause: TotpDenialCause,
    },
    /// Protocol-level rejection that did not verify or grant access.
    Rejected(TotpResponseRejection),
}

impl PartialEq for TotpResponseOutcome {
    fn eq(&self, other: &Self) -> bool {
        match (self, other) {
            (
                Self::Approved {
                    challenge_id: left_c,
                    consumed: left_s,
                    capability: left_cap,
                },
                Self::Approved {
                    challenge_id: right_c,
                    consumed: right_s,
                    capability: right_cap,
                },
            ) => {
                left_c == right_c
                    && left_s == right_s
                    && left_cap.session_id() == right_cap.session_id()
                    && left_cap.generation() == right_cap.generation()
                    && left_cap.is_live() == right_cap.is_live()
            }
            (
                Self::Retry {
                    challenge_id: left_c,
                    remaining_ms: left_r,
                    attempts_remaining: left_a,
                },
                Self::Retry {
                    challenge_id: right_c,
                    remaining_ms: right_r,
                    attempts_remaining: right_a,
                },
            ) => left_c == right_c && left_r == right_r && left_a == right_a,
            (
                Self::Denied {
                    challenge_id: left_c,
                    cause: left_reason,
                },
                Self::Denied {
                    challenge_id: right_c,
                    cause: right_reason,
                },
            ) => left_c == right_c && left_reason == right_reason,
            (Self::Rejected(left), Self::Rejected(right)) => left == right,
            _ => false,
        }
    }
}

impl Eq for TotpResponseOutcome {}

/// Generic denial event emitted when a pending authorization expires.
#[derive(Clone, PartialEq, Eq)]
pub struct TotpExpired {
    session_id: SessionId,
    challenge_id: Option<ChallengeId>,
}

impl TotpExpired {
    /// Bound session identifier.
    pub const fn session_id(&self) -> &SessionId {
        &self.session_id
    }

    /// Active challenge identifier at expiry, if one was outstanding.
    pub const fn challenge_id(&self) -> Option<&ChallengeId> {
        self.challenge_id.as_ref()
    }
}

impl fmt::Debug for TotpExpired {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TotpExpired")
            .field("session_id", &self.session_id)
            .field("challenge_id", &"<opaque>")
            .finish()
    }
}

enum PendingState {
    AwaitingResponse(ChallengeId),
    AwaitingChallenge,
}

struct PendingAuthorization {
    binding: TotpAuthorizationBinding,
    policy_binding: TotpBinding,
    deadline: MonotonicMs,
    attempts_used: u8,
    max_attempts: u8,
    state: PendingState,
    seen_challenges: BTreeSet<ChallengeId>,
}

impl PendingAuthorization {
    fn current_challenge(&self) -> Option<&ChallengeId> {
        match &self.state {
            PendingState::AwaitingResponse(challenge) => Some(challenge),
            PendingState::AwaitingChallenge => None,
        }
    }

    fn remaining_ms(&self, now: MonotonicMs) -> Option<DurationMs> {
        if now.as_millis() >= self.deadline.as_millis() {
            None
        } else {
            Some(DurationMs::from_millis(
                self.deadline.as_millis() - now.as_millis(),
            ))
        }
    }
}

struct IssuedTotpSession {
    session: AuthorizedSession,
    binding: TotpAuthorizationBinding,
    consumed: TotpConsumedStep,
}

/// Deterministic TOTP authorization state machine and capability issuer.
pub struct TotpAuthorizer {
    policy: TotpListenerPolicy,
    pending: BTreeMap<SessionId, PendingAuthorization>,
    issued: BTreeMap<SessionId, IssuedTotpSession>,
}

impl TotpAuthorizer {
    /// Create a fail-closed TOTP authorizer from validated policy.
    pub fn new(policy: TotpListenerPolicy) -> CoreResult<Self> {
        policy.validate()?;
        Ok(Self {
            policy,
            pending: BTreeMap::new(),
            issued: BTreeMap::new(),
        })
    }

    /// Current listener policy.
    pub const fn policy(&self) -> &TotpListenerPolicy {
        &self.policy
    }

    /// Current sticky binding metadata.
    pub const fn policy_binding(&self) -> &TotpBinding {
        self.policy.binding()
    }

    /// Current policy generation.
    pub const fn policy_generation(&self) -> PolicyGeneration {
        self.policy.policy_generation()
    }

    /// Current factor generation.
    pub const fn factor_generation(&self) -> FactorGeneration {
        self.policy.factor_generation()
    }

    /// Approve a peer and exact key binding in local policy state.
    pub fn approve_peer(&mut self, device_id: DeviceId, key_fingerprint: impl Into<String>) {
        self.policy.approve_peer(device_id, key_fingerprint);
    }

    /// Begin authorization for one bound session and issue the first challenge.
    ///
    /// The absolute monotonic deadline starts now and is never reset by
    /// retries. The caller supplies a fresh random 128-bit challenge ID.
    pub fn begin(
        &mut self,
        context: VerifiedSessionContext,
        service: ServiceName,
        connection_id: TotpConnectionId,
        challenge_id: ChallengeId,
        now: MonotonicMs,
    ) -> CoreResult<TotpChallengePrompt> {
        self.policy.validate()?;
        context.validate()?;
        if context.method() != &AuthorizationMethod::TotpV1 || !context.method().is_supported() {
            return Err(denied(DenialCode::UnsupportedMethod));
        }
        if !context.dtls_bound() {
            return Err(denied(DenialCode::DtlsNotBound));
        }
        let peer = context.peer();
        match peer.verification() {
            crate::model::PeerVerification::Verified => {}
            crate::model::PeerVerification::Unverified => {
                return Err(denied(DenialCode::UnverifiedPeer));
            }
            crate::model::PeerVerification::Unknown => {
                return Err(denied(DenialCode::UnknownPeer));
            }
        }
        match peer.approval() {
            crate::model::PeerApproval::Approved => {}
            crate::model::PeerApproval::Unapproved => {
                return Err(denied(DenialCode::UnapprovedPeer));
            }
            crate::model::PeerApproval::Unknown => {
                return Err(denied(DenialCode::UnknownPeer));
            }
        }
        if !self
            .policy
            .is_peer_approved(peer.device_id(), peer.key_fingerprint())
        {
            return Err(denied(DenialCode::UnknownPeer));
        }
        if self.policy.binding().service() != &service {
            return Err(denied(DenialCode::PolicyDenied));
        }
        let session_id = context.session_id().clone();
        if self.pending.contains_key(&session_id) || self.issued.contains_key(&session_id) {
            return Err(denied(DenialCode::DuplicateSession));
        }
        if self
            .pending
            .values()
            .any(|pending| pending.seen_challenges.contains(&challenge_id))
        {
            return Err(CoreError::invalid_spec(
                "challenge identifier was already issued",
            ));
        }
        challenge_id.validate()?;
        let binding =
            TotpAuthorizationBinding::from_context(&context, service, &self.policy, connection_id)?;
        let timeout = self.policy.pending_decision_timeout();
        let deadline = now.saturating_add(timeout);
        let mut seen_challenges = BTreeSet::new();
        seen_challenges.insert(challenge_id.clone());
        let pending = PendingAuthorization {
            binding,
            policy_binding: self.policy.binding().clone(),
            deadline,
            attempts_used: 0,
            max_attempts: self.policy.max_attempts(),
            state: PendingState::AwaitingResponse(challenge_id.clone()),
            seen_challenges,
        };
        let prompt = TotpChallengePrompt::new(
            session_id.clone(),
            challenge_id,
            AuthorizationMethod::TotpV1,
            timeout,
        )?;
        self.pending.insert(session_id, pending);
        Ok(prompt)
    }

    /// Issue a fresh challenge after a rejection consumed the previous one.
    ///
    /// The absolute deadline and attempt budget are not reset.
    pub fn issue_next_challenge(
        &mut self,
        session_id: &SessionId,
        challenge_id: ChallengeId,
        now: MonotonicMs,
    ) -> CoreResult<TotpChallengePrompt> {
        let Some(pending) = self.pending.get(session_id) else {
            return Err(denied(DenialCode::StaleSession));
        };
        if !matches!(pending.state, PendingState::AwaitingChallenge) {
            return Err(denied(DenialCode::ChallengeMismatch));
        }
        if now.as_millis() >= pending.deadline.as_millis() {
            self.pending.remove(session_id);
            return Err(denied(DenialCode::ChallengeExpired));
        }
        if pending.seen_challenges.contains(&challenge_id) {
            return Err(CoreError::invalid_spec(
                "challenge identifier must be fresh",
            ));
        }
        if self
            .pending
            .values()
            .any(|pending| pending.seen_challenges.contains(&challenge_id))
        {
            return Err(CoreError::invalid_spec(
                "challenge identifier was already issued",
            ));
        }
        challenge_id.validate()?;
        let Some(pending) = self.pending.get_mut(session_id) else {
            return Err(denied(DenialCode::StaleSession));
        };
        let remaining_ms = pending
            .remaining_ms(now)
            .ok_or_else(|| denied(DenialCode::ChallengeExpired))?;
        pending.seen_challenges.insert(challenge_id.clone());
        pending.state = PendingState::AwaitingResponse(challenge_id.clone());
        TotpChallengePrompt::new(
            session_id.clone(),
            challenge_id,
            AuthorizationMethod::TotpV1,
            remaining_ms,
        )
    }

    /// Process one validated `AUTH_RESPONSE`.
    ///
    /// A bound response consumes its challenge identifier before verification.
    /// On approval, durable consumption occurs in the verifier and then core
    /// policy state plus the supplied live-state recheck hook are evaluated
    /// before a capability is minted. If recheck fails, the code remains
    /// consumed and no capability is issued.
    pub fn respond(
        &mut self,
        response: &TotpResponse,
        now: MonotonicMs,
        verifier: &mut dyn TotpVerifier,
        recheck: &mut dyn TotpAdmissionRecheck,
    ) -> TotpResponseOutcome {
        let Some(pending) = self.pending.get(response.session_id()) else {
            return TotpResponseOutcome::Rejected(TotpResponseRejection::UnknownSession);
        };
        if response.session_id() != pending.binding.session_id() {
            return TotpResponseOutcome::Rejected(TotpResponseRejection::SessionMismatch);
        }
        let current_challenge = pending.current_challenge().cloned();
        if now.as_millis() >= pending.deadline.as_millis() {
            let challenge_id = self
                .pending
                .remove(response.session_id())
                .and_then(|pending| pending.current_challenge().cloned())
                .or(current_challenge);
            return TotpResponseOutcome::Denied {
                challenge_id,
                cause: TotpDenialCause::Expired,
            };
        }
        let Some(current_challenge) = current_challenge else {
            return TotpResponseOutcome::Rejected(TotpResponseRejection::OutOfOrder);
        };
        if response.challenge_id() != &current_challenge {
            let duplicate = pending.seen_challenges.contains(response.challenge_id());
            return TotpResponseOutcome::Rejected(if duplicate {
                TotpResponseRejection::DuplicateChallenge
            } else {
                TotpResponseRejection::ChallengeMismatch
            });
        }
        let Some(mut pending) = self.pending.remove(response.session_id()) else {
            return TotpResponseOutcome::Rejected(TotpResponseRejection::UnknownSession);
        };
        pending.attempts_used = pending.attempts_used.saturating_add(1);
        pending.state = PendingState::AwaitingChallenge;
        let attempts_remaining = pending.max_attempts.saturating_sub(pending.attempts_used);

        let verification_request = TotpVerificationRequest {
            binding: &pending.binding,
            policy_binding: &pending.policy_binding,
            challenge_id: &current_challenge,
            code: response.code(),
        };
        let outcome = verifier.verify_and_consume(&verification_request);
        match outcome {
            TotpVerificationOutcome::Approved { consumed } => {
                let recheck_request = TotpRecheckRequest {
                    binding: &pending.binding,
                    policy_binding: &pending.policy_binding,
                    consumed,
                };
                let live = recheck.recheck(&recheck_request);
                let core_check = self.check_current_policy(&pending);
                let outcome = match (core_check, live) {
                    (Ok(()), TotpRecheckOutcome::Valid) => TotpRecheckOutcome::Valid,
                    (Err(failure), _) => TotpRecheckOutcome::Rejected(failure),
                    (Ok(()), rejected) => rejected,
                };
                match outcome {
                    TotpRecheckOutcome::Valid => {
                        let session = AuthorizedSession::mint(
                            pending.binding.session_id().clone(),
                            pending.binding.service_instance(),
                        );
                        self.issued.insert(
                            pending.binding.session_id().clone(),
                            IssuedTotpSession {
                                session: session.clone(),
                                binding: pending.binding.clone(),
                                consumed,
                            },
                        );
                        TotpResponseOutcome::Approved {
                            challenge_id: current_challenge,
                            consumed,
                            capability: session,
                        }
                    }
                    TotpRecheckOutcome::Rejected(failure) => TotpResponseOutcome::Denied {
                        challenge_id: Some(current_challenge),
                        cause: TotpDenialCause::RecheckRejected(failure),
                    },
                }
            }
            TotpVerificationOutcome::Rejected => {
                if attempts_remaining == 0 {
                    TotpResponseOutcome::Denied {
                        challenge_id: Some(current_challenge),
                        cause: TotpDenialCause::AttemptsExhausted,
                    }
                } else {
                    let Some(remaining_ms) = pending.remaining_ms(now) else {
                        return TotpResponseOutcome::Denied {
                            challenge_id: Some(current_challenge),
                            cause: TotpDenialCause::Expired,
                        };
                    };
                    self.pending.insert(response.session_id().clone(), pending);
                    TotpResponseOutcome::Retry {
                        challenge_id: current_challenge,
                        remaining_ms,
                        attempts_remaining,
                    }
                }
            }
            TotpVerificationOutcome::RateLimited => TotpResponseOutcome::Denied {
                challenge_id: Some(current_challenge),
                cause: TotpDenialCause::RateLimited,
            },
            TotpVerificationOutcome::Unavailable => TotpResponseOutcome::Denied {
                challenge_id: Some(current_challenge),
                cause: TotpDenialCause::VerifierUnavailable,
            },
        }
    }

    fn check_current_policy(
        &self,
        pending: &PendingAuthorization,
    ) -> Result<(), TotpRecheckFailure> {
        let binding = &pending.binding;
        let policy_binding = &pending.policy_binding;
        if self.policy.policy_generation() != binding.policy_generation()
            || self.policy.policy_generation() != policy_binding.policy_generation()
        {
            return Err(TotpRecheckFailure::PolicyChanged);
        }
        if self.policy.factor_generation() != binding.factor_generation()
            || self.policy.factor_generation() != policy_binding.factor_generation()
        {
            return Err(TotpRecheckFailure::FactorRotated);
        }
        if self.policy.binding().service() != binding.service()
            || self.policy.binding().factor() != policy_binding.factor()
            || self.policy.binding().installation() != policy_binding.installation()
        {
            return Err(TotpRecheckFailure::PolicyChanged);
        }
        if !self
            .policy
            .is_peer_approved(binding.peer_device(), binding.peer_key_fingerprint())
        {
            return Err(TotpRecheckFailure::PeerUntrusted);
        }
        Ok(())
    }

    /// Expire all pending authorizations whose absolute deadline has elapsed.
    pub fn expire_due(&mut self, now: MonotonicMs) -> Vec<TotpExpired> {
        let expired_ids: Vec<SessionId> = self
            .pending
            .iter()
            .filter(|(_, pending)| now.as_millis() >= pending.deadline.as_millis())
            .map(|(session_id, _)| session_id.clone())
            .collect();
        let mut expired = Vec::with_capacity(expired_ids.len());
        for session_id in expired_ids {
            if let Some(pending) = self.pending.remove(&session_id) {
                expired.push(TotpExpired {
                    session_id,
                    challenge_id: pending.current_challenge().cloned(),
                });
            }
        }
        expired
    }

    /// Whether any pending authorization deadline is overdue at `now`.
    pub fn has_overdue(&self, now: MonotonicMs) -> bool {
        self.pending
            .values()
            .any(|pending| now.as_millis() >= pending.deadline.as_millis())
    }

    /// Cancel one pending authorization and invalidate its issued capability.
    pub fn cancel(&mut self, session_id: &SessionId) -> bool {
        let pending_removed = self.pending.remove(session_id).is_some();
        let issued_removed = self
            .issued
            .remove(session_id)
            .map(|issued| issued.session.invalidate())
            .is_some();
        pending_removed || issued_removed
    }

    /// Invalidate one session capability while keeping policy state.
    pub fn invalidate_session(&mut self, session_id: &SessionId) -> bool {
        let pending_removed = self.pending.remove(session_id).is_some();
        let issued_removed = self
            .issued
            .remove(session_id)
            .map(|issued| issued.session.invalidate())
            .is_some();
        pending_removed || issued_removed
    }

    /// Revoke peer trust and invalidate all pending and issued sessions for it.
    pub fn revoke_peer(&mut self, device_id: &DeviceId) -> usize {
        self.policy.revoke_peer(device_id);
        let pending_ids: Vec<SessionId> = self
            .pending
            .iter()
            .filter(|(_, pending)| pending.binding.peer_device() == device_id)
            .map(|(session_id, _)| session_id.clone())
            .collect();
        let mut invalidated = 0;
        for session_id in pending_ids {
            if self.pending.remove(&session_id).is_some() {
                invalidated += 1;
            }
        }
        let issued_ids: Vec<SessionId> = self
            .issued
            .iter()
            .filter(|(_, issued)| issued.binding.peer_device() == device_id)
            .map(|(session_id, _)| session_id.clone())
            .collect();
        for session_id in issued_ids {
            if let Some(issued) = self.issued.remove(&session_id) {
                issued.session.invalidate();
                invalidated += 1;
            }
        }
        invalidated
    }

    /// Invalidate every pending and issued authorization.
    pub fn invalidate_all(&mut self) -> usize {
        let pending_count = self.pending.len();
        self.pending.clear();
        let issued_count = self.issued.len();
        for (_, issued) in std::mem::take(&mut self.issued) {
            issued.session.invalidate();
        }
        pending_count + issued_count
    }

    /// Number of pending authorizations.
    pub fn pending_count(&self) -> usize {
        self.pending.len()
    }

    /// Number of live issued capabilities.
    pub fn live_session_count(&self) -> usize {
        self.issued
            .values()
            .filter(|issued| issued.session.is_live())
            .count()
    }

    /// Live capability for one session, if issued.
    pub fn issued_session(&self, session_id: &SessionId) -> Option<&AuthorizedSession> {
        self.issued
            .get(session_id)
            .filter(|issued| issued.session.is_live())
            .map(|issued| &issued.session)
    }

    /// Durable consumption marker for one issued session.
    pub fn consumed_step(&self, session_id: &SessionId) -> Option<TotpConsumedStep> {
        self.issued.get(session_id).map(|issued| issued.consumed)
    }

    /// Active challenge identifier while awaiting a response.
    pub fn pending_challenge(&self, session_id: &SessionId) -> Option<&ChallengeId> {
        self.pending
            .get(session_id)
            .and_then(PendingAuthorization::current_challenge)
    }

    /// Whether a prior rejection consumed the challenge and a fresh one must be
    /// issued.
    pub fn is_awaiting_next_challenge(&self, session_id: &SessionId) -> bool {
        self.pending
            .get(session_id)
            .is_some_and(|pending| matches!(pending.state, PendingState::AwaitingChallenge))
    }

    /// Attempts used for a pending authorization.
    pub fn attempts_used(&self, session_id: &SessionId) -> Option<u8> {
        self.pending
            .get(session_id)
            .map(|pending| pending.attempts_used)
    }

    /// Absolute monotonic deadline for a pending authorization.
    pub fn pending_deadline(&self, session_id: &SessionId) -> Option<MonotonicMs> {
        self.pending.get(session_id).map(|pending| pending.deadline)
    }

    /// Rotate the factor generation and invalidate every pending and issued
    /// authorization. The new generation must be strictly newer.
    pub fn rotate_factor_generation(&mut self, next: FactorGeneration) -> CoreResult<usize> {
        if next.get() <= self.policy.factor_generation().get() {
            return Err(CoreError::invalid_spec(
                "factor generation must advance on rotation",
            ));
        }
        let binding = self.policy.binding().with_factor_generation(next)?;
        let mut candidate = self.policy.clone();
        candidate.binding = binding;
        candidate.validate()?;
        self.policy = candidate;
        Ok(self.invalidate_all())
    }

    /// Advance the policy generation and invalidate every pending and issued
    /// authorization.
    pub fn rotate_policy_generation(&mut self, next: PolicyGeneration) -> CoreResult<usize> {
        if next.get() <= self.policy.policy_generation().get() {
            return Err(CoreError::invalid_spec(
                "policy generation must advance on rotation",
            ));
        }
        let binding = self.policy.binding().with_policy_generation(next)?;
        let mut candidate = self.policy.clone();
        candidate.binding = binding;
        candidate.validate()?;
        self.policy = candidate;
        Ok(self.invalidate_all())
    }

    /// Replace sticky binding metadata when the identity matches, invalidating
    /// pending and issued authorizations when any generation changes or the
    /// binding is replaced. Changed generations must advance monotonically.
    pub fn replace_binding(&mut self, binding: TotpBinding) -> CoreResult<usize> {
        binding.validate()?;
        let current = self.policy.binding();
        if !current.same_identity(&binding) {
            return Err(CoreError::invalid_spec(
                "replacement binding identity does not match the service policy",
            ));
        }
        if binding.factor_generation().get() < current.factor_generation().get()
            || binding.policy_generation().get() < current.policy_generation().get()
        {
            return Err(CoreError::invalid_spec(
                "replacement binding generations must advance monotonically",
            ));
        }
        let changed = binding != *current;
        if changed
            && binding.factor_generation().get() == current.factor_generation().get()
            && binding.policy_generation().get() == current.policy_generation().get()
        {
            return Err(CoreError::invalid_spec(
                "changed replacement binding must advance a generation",
            ));
        }
        let mut candidate = self.policy.clone();
        candidate.binding = binding;
        candidate.validate()?;
        self.policy = candidate;
        if changed {
            Ok(self.invalidate_all())
        } else {
            Ok(0)
        }
    }

    /// Whether a challenge identifier was issued on any currently pending
    /// authorization.
    pub fn pending_challenge_seen(&self, challenge_id: &ChallengeId) -> bool {
        self.pending
            .values()
            .any(|pending| pending.seen_challenges.contains(challenge_id))
    }
}

impl fmt::Debug for TotpAuthorizer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TotpAuthorizer")
            .field("policy", &self.policy)
            .field("pending", &self.pending.len())
            .field("issued", &self.issued.len())
            .finish()
    }
}

/// Rate limit policy for TOTP failures.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TotpRateLimitPolicy {
    max_peer_factor_failures: u32,
    max_factor_failures: u32,
    window_ms: u64,
    cooldown_ms: u64,
}

impl Default for TotpRateLimitPolicy {
    fn default() -> Self {
        Self {
            max_peer_factor_failures: TOTP_PEER_FACTOR_FAILURE_LIMIT,
            max_factor_failures: TOTP_FACTOR_FAILURE_LIMIT,
            window_ms: TOTP_RATE_WINDOW_MS,
            cooldown_ms: TOTP_COOLDOWN_MS,
        }
    }
}

impl TotpRateLimitPolicy {
    /// Validate bounded positive rate limits.
    pub fn validate(&self) -> CoreResult<()> {
        if self.max_peer_factor_failures == 0
            || self.max_factor_failures == 0
            || self.window_ms == 0
            || self.cooldown_ms == 0
        {
            return Err(CoreError::invalid_spec(
                "TOTP rate limits and windows must be positive",
            ));
        }
        Ok(())
    }

    /// Maximum failures per peer and factor.
    pub const fn max_peer_factor_failures(&self) -> u32 {
        self.max_peer_factor_failures
    }

    /// Maximum failures across one factor.
    pub const fn max_factor_failures(&self) -> u32 {
        self.max_factor_failures
    }

    /// Failure accounting window.
    pub const fn window_ms(&self) -> u64 {
        self.window_ms
    }

    /// Cooldown applied after a threshold.
    pub const fn cooldown_ms(&self) -> u64 {
        self.cooldown_ms
    }
}

/// Rate-limit refusal with retry delay.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TotpRateLimitExceeded {
    retry_after_ms: u64,
}

impl TotpRateLimitExceeded {
    /// Construct a refusal.
    pub const fn new(retry_after_ms: u64) -> Self {
        Self { retry_after_ms }
    }

    /// Retry delay in milliseconds.
    pub const fn retry_after_ms(&self) -> u64 {
        self.retry_after_ms
    }
}

/// Factor-level rate key (per installation, factor and generation).
#[derive(Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct TotpFactorRateKey {
    installation: TotpInstallationId,
    factor: TotpFactorName,
    factor_generation: FactorGeneration,
}

impl TotpFactorRateKey {
    /// Construct from sticky binding metadata.
    pub fn from_binding(binding: &TotpBinding) -> Self {
        Self {
            installation: binding.installation().clone(),
            factor: binding.factor().clone(),
            factor_generation: binding.factor_generation(),
        }
    }

    /// Bound installation.
    pub const fn installation(&self) -> &TotpInstallationId {
        &self.installation
    }

    /// Bound factor.
    pub const fn factor(&self) -> &TotpFactorName {
        &self.factor
    }

    /// Bound factor generation.
    pub const fn factor_generation(&self) -> FactorGeneration {
        self.factor_generation
    }
}

impl fmt::Debug for TotpFactorRateKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TotpFactorRateKey")
            .field("installation", &self.installation)
            .field("factor", &self.factor)
            .field("factor_generation", &self.factor_generation)
            .finish()
    }
}

/// Durable rate limiter hook contract.
pub trait TotpRateLimiter {
    /// Consult limits before verification.
    fn check(
        &mut self,
        key: &TotpFactorRateKey,
        peer: &DeviceId,
        now_ms: u64,
    ) -> Result<(), TotpRateLimitExceeded>;

    /// Record one failed attempt durably.
    fn record_failure(
        &mut self,
        key: &TotpFactorRateKey,
        peer: &DeviceId,
        now_ms: u64,
    ) -> Result<(), TotpRateLimitExceeded>;

    /// Clear only the per-peer counter after a successful consumed code.
    fn record_success(&mut self, key: &TotpFactorRateKey, peer: &DeviceId, now_ms: u64);
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
struct TotpRateWindowCounter {
    failures: u32,
    window_started_ms: u64,
    cooldown_until_ms: u64,
}

impl TotpRateWindowCounter {
    fn refresh(&mut self, now_ms: u64, window_ms: u64) {
        if self.failures > 0
            && now_ms >= self.cooldown_until_ms
            && now_ms >= self.window_started_ms.saturating_add(window_ms)
        {
            self.failures = 0;
            self.window_started_ms = now_ms;
            self.cooldown_until_ms = 0;
        }
    }

    fn retry_after(&self, now_ms: u64) -> Option<u64> {
        if now_ms < self.cooldown_until_ms {
            Some(self.cooldown_until_ms - now_ms)
        } else {
            None
        }
    }

    fn record_failure(
        &mut self,
        now_ms: u64,
        limit: u32,
        window_ms: u64,
        cooldown_ms: u64,
    ) -> Result<(), TotpRateLimitExceeded> {
        self.refresh(now_ms, window_ms);
        if let Some(retry_after_ms) = self.retry_after(now_ms) {
            return Err(TotpRateLimitExceeded::new(retry_after_ms));
        }
        if self.failures == 0 {
            self.window_started_ms = now_ms;
        }
        self.failures = self.failures.saturating_add(1);
        if self.failures >= limit {
            self.cooldown_until_ms = now_ms.saturating_add(cooldown_ms);
            Err(TotpRateLimitExceeded::new(cooldown_ms))
        } else {
            Ok(())
        }
    }

    fn reset(&mut self) {
        *self = Self::default();
    }
}

/// Bounded deterministic durable-counter model implementing [`TotpRateLimiter`].
pub struct TotpRateCounters {
    policy: TotpRateLimitPolicy,
    factor: BTreeMap<TotpFactorRateKey, TotpRateWindowCounter>,
    peer_factor: BTreeMap<(TotpFactorRateKey, DeviceId), TotpRateWindowCounter>,
}

impl TotpRateCounters {
    /// Construct empty bounded counters.
    pub fn new(policy: TotpRateLimitPolicy) -> CoreResult<Self> {
        policy.validate()?;
        Ok(Self {
            policy,
            factor: BTreeMap::new(),
            peer_factor: BTreeMap::new(),
        })
    }

    /// Current policy.
    pub const fn policy(&self) -> &TotpRateLimitPolicy {
        &self.policy
    }

    /// Number of retained factor-level counters.
    pub fn factor_entry_count(&self) -> usize {
        self.factor.len()
    }

    /// Number of retained peer/factor counters.
    pub fn peer_factor_entry_count(&self) -> usize {
        self.peer_factor.len()
    }

    fn prune_expired(&mut self, now_ms: u64) {
        let window_ms = self.policy.window_ms;
        self.factor.retain(|_, counter| {
            counter.refresh(now_ms, window_ms);
            counter.failures > 0 || counter.cooldown_until_ms > now_ms
        });
        self.peer_factor.retain(|_, counter| {
            counter.refresh(now_ms, window_ms);
            counter.failures > 0 || counter.cooldown_until_ms > now_ms
        });
    }

    fn total_entries(&self) -> usize {
        self.factor.len() + self.peer_factor.len()
    }
}

impl TotpRateLimiter for TotpRateCounters {
    fn check(
        &mut self,
        key: &TotpFactorRateKey,
        peer: &DeviceId,
        now_ms: u64,
    ) -> Result<(), TotpRateLimitExceeded> {
        self.prune_expired(now_ms);
        if let Some(retry) = self
            .factor
            .get(key)
            .and_then(|counter| counter.retry_after(now_ms))
            .or_else(|| {
                self.peer_factor
                    .get(&(key.clone(), peer.clone()))
                    .and_then(|counter| counter.retry_after(now_ms))
            })
        {
            return Err(TotpRateLimitExceeded::new(retry));
        }
        let peer_key = (key.clone(), peer.clone());
        let new_factor = !self.factor.contains_key(key);
        let new_peer = !self.peer_factor.contains_key(&peer_key);
        let additions = u8::from(new_factor) + u8::from(new_peer);
        if additions > 0 && self.total_entries() + usize::from(additions) > TOTP_MAX_RATE_ENTRIES {
            return Err(TotpRateLimitExceeded::new(self.policy.cooldown_ms));
        }
        Ok(())
    }

    fn record_failure(
        &mut self,
        key: &TotpFactorRateKey,
        peer: &DeviceId,
        now_ms: u64,
    ) -> Result<(), TotpRateLimitExceeded> {
        self.prune_expired(now_ms);
        let peer_key = (key.clone(), peer.clone());
        let new_factor = !self.factor.contains_key(key);
        let new_peer = !self.peer_factor.contains_key(&peer_key);
        let additions = u8::from(new_factor) + u8::from(new_peer);
        if additions > 0 && self.total_entries() + usize::from(additions) > TOTP_MAX_RATE_ENTRIES {
            return Err(TotpRateLimitExceeded::new(self.policy.cooldown_ms));
        }

        let mut result = Ok(());
        if let Err(exceeded) = self
            .peer_factor
            .entry(peer_key)
            .or_default()
            .record_failure(
                now_ms,
                self.policy.max_peer_factor_failures,
                self.policy.window_ms,
                self.policy.cooldown_ms,
            )
        {
            result = Err(exceeded);
        }
        if let Err(exceeded) = self.factor.entry(key.clone()).or_default().record_failure(
            now_ms,
            self.policy.max_factor_failures,
            self.policy.window_ms,
            self.policy.cooldown_ms,
        ) {
            result = Err(exceeded);
        }
        result
    }

    fn record_success(&mut self, key: &TotpFactorRateKey, peer: &DeviceId, _now_ms: u64) {
        if let Some(counter) = self.peer_factor.get_mut(&(key.clone(), peer.clone())) {
            counter.reset();
        }
    }
}

impl fmt::Debug for TotpRateCounters {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TotpRateCounters")
            .field("policy", &self.policy)
            .field("factor_entries", &self.factor.len())
            .field("peer_factor_entries", &self.peer_factor.len())
            .finish()
    }
}

/// Replay counter key (installation, factor and factor generation).
#[derive(Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct TotpReplayKey {
    installation: TotpInstallationId,
    factor: TotpFactorName,
    factor_generation: FactorGeneration,
}

impl TotpReplayKey {
    /// Construct from sticky binding metadata.
    pub fn from_binding(binding: &TotpBinding) -> Self {
        Self {
            installation: binding.installation().clone(),
            factor: binding.factor().clone(),
            factor_generation: binding.factor_generation(),
        }
    }

    /// Bound installation.
    pub const fn installation(&self) -> &TotpInstallationId {
        &self.installation
    }

    /// Bound factor.
    pub const fn factor(&self) -> &TotpFactorName {
        &self.factor
    }

    /// Bound factor generation.
    pub const fn factor_generation(&self) -> FactorGeneration {
        self.factor_generation
    }
}

impl fmt::Debug for TotpReplayKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TotpReplayKey")
            .field("installation", &self.installation)
            .field("factor", &self.factor)
            .field("factor_generation", &self.factor_generation)
            .finish()
    }
}

/// Replay refusal reason (never exposed to peers).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TotpReplayError {
    /// The same step was already consumed.
    Replayed,
    /// The candidate step is older than the consumed high-water mark.
    Older,
    /// Bounded replay state is full for a new factor key.
    StateFull,
}

/// Pure high-water replay counter for one factor generation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct TotpReplayCounter {
    highest_consumed_step: Option<u64>,
}

impl TotpReplayCounter {
    /// Empty counter.
    pub const fn new() -> Self {
        Self {
            highest_consumed_step: None,
        }
    }

    /// Highest durably consumed step, if any.
    pub const fn highest_consumed_step(&self) -> Option<u64> {
        self.highest_consumed_step
    }

    /// Accept and update only a step strictly newer than the high-water mark.
    pub fn accept_step(&mut self, step: u64) -> Result<TotpConsumedStep, TotpReplayError> {
        if let Some(highest) = self.highest_consumed_step {
            if step == highest {
                return Err(TotpReplayError::Replayed);
            }
            if step < highest {
                return Err(TotpReplayError::Older);
            }
        }
        self.highest_consumed_step = Some(step);
        Ok(TotpConsumedStep::new(step))
    }
}

/// Durable single-use replay hook contract.
pub trait TotpDurableReplay {
    /// Atomically compare-and-update the replay high-water mark.
    fn consume_step(
        &mut self,
        key: &TotpReplayKey,
        step: u64,
    ) -> Result<TotpConsumedStep, TotpReplayError>;
}

/// Bounded deterministic replay state implementing [`TotpDurableReplay`].
#[derive(Debug, Default)]
pub struct TotpReplayState {
    counters: BTreeMap<TotpReplayKey, TotpReplayCounter>,
}

impl TotpReplayState {
    /// Create empty replay state.
    pub fn new() -> Self {
        Self::default()
    }

    /// Number of retained factor-generation counters.
    pub fn entry_count(&self) -> usize {
        self.counters.len()
    }

    /// Current high-water mark for a key.
    pub fn highest_consumed_step(&self, key: &TotpReplayKey) -> Option<u64> {
        self.counters
            .get(key)
            .and_then(TotpReplayCounter::highest_consumed_step)
    }

    /// Consume one step with compare-and-update semantics.
    pub fn consume(
        &mut self,
        key: &TotpReplayKey,
        step: u64,
    ) -> Result<TotpConsumedStep, TotpReplayError> {
        if !self.counters.contains_key(key) && self.counters.len() >= TOTP_MAX_REPLAY_ENTRIES {
            return Err(TotpReplayError::StateFull);
        }
        self.counters
            .entry(key.clone())
            .or_default()
            .accept_step(step)
    }
}

impl TotpDurableReplay for TotpReplayState {
    fn consume_step(
        &mut self,
        key: &TotpReplayKey,
        step: u64,
    ) -> Result<TotpConsumedStep, TotpReplayError> {
        self.consume(key, step)
    }
}

/// Validate a peer for TOTP policy evaluation without terminal or crypto state.
pub fn peer_satisfies_totp_policy(
    policy: &TotpListenerPolicy,
    peer: &VerifiedPeer,
) -> CoreResult<()> {
    if !peer.is_verified() {
        return Err(denied(DenialCode::UnverifiedPeer));
    }
    if !peer.is_approved() {
        return Err(denied(DenialCode::UnapprovedPeer));
    }
    if !policy.is_peer_approved(peer.device_id(), peer.key_fingerprint()) {
        return Err(denied(DenialCode::UnknownPeer));
    }
    Ok(())
}
