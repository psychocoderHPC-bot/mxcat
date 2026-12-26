// SPDX-FileCopyrightText: 2026 mxcat contributors
// SPDX-License-Identifier: MPL-2.0

//! Session authorization boundary required by v1.
//!
//! Authorization is local to the listener. A Matrix grant reserves capacity
//! only; after the encrypted control channel and HELLO are confirmed, the
//! listener policy evaluates trust and DTLS binding before READY. Only this
//! module can mint an opaque, session-scoped [`AuthorizedSession`] capability.
//! The TCP layer accepts that capability instead of a boolean flag.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use crate::error::{CoreError, CoreResult};
use crate::local::LocalSessionContext;
use crate::model::{
    ChallengeHandle, DeviceId, DurationMs, Generation, PeerApproval, PeerVerification, SessionId,
    VerifiedSessionContext,
};
use crate::totp::{TOTP_AUTH_METHOD, TOTP_AUTHORIZATION_TIMEOUT, TotpBinding};

/// The only authorization method supported in v1.
pub const SUPPORTED_AUTH_METHOD: &str = "device-v1";

/// Reserved TOTP identifiers that must not be accepted as service names or
/// CLI no-ops before the runtime/CLI TOTP milestone lands.
///
/// `totp-v1` is a valid Matrix authorization method in the protocol/core
/// contract layer; the remaining entries stay reserved flags/identifiers.
pub const RESERVED_TOTP_IDENTIFIERS: [&str; 4] = ["2fa", "--2fa", "--2fa-stdin", "totp-v1"];

/// Reserved critical authorization message types that fail closed in v1.
pub const RESERVED_AUTH_CONTROL_TYPES: [&str; 3] =
    ["AUTH_CHALLENGE", "AUTH_RESPONSE", "AUTH_DENIED"];

/// Whether a string is a reserved TOTP identifier.
pub fn is_reserved_totp_identifier(value: &str) -> bool {
    RESERVED_TOTP_IDENTIFIERS.contains(&value)
}

/// Reject a reserved TOTP identifier as unsupported in v1.
pub fn validate_not_reserved_totp_identifier(value: &str) -> CoreResult<()> {
    if is_reserved_totp_identifier(value) {
        Err(CoreError::auth_unsupported(format!(
            "reserved TOTP identifier `{value}` is unsupported in v1"
        )))
    } else {
        Ok(())
    }
}

/// Reject reserved reserved-2fa CLI flags as unsupported in v1.
pub fn reject_reserved_auth_flag(flag: &str) -> CoreResult<()> {
    validate_not_reserved_totp_identifier(flag)
}

/// Authorization method identifier.
#[derive(Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Default)]
pub enum AuthorizationMethod {
    /// Default verified and explicitly approved Matrix device method.
    #[default]
    DeviceV1,
    /// Matrix TOTP factor method (`totp-v1`); required mode adds a verifier
    /// challenge after the verified device/DTLS checks.
    TotpV1,
    /// Any unknown, weaker or reserved method identifier, kept only so the
    /// authorizer can deny it explicitly.
    Unsupported(String),
}

impl AuthorizationMethod {
    /// Identifier string for `device-v1`.
    pub const DEVICE_V1_ID: &'static str = SUPPORTED_AUTH_METHOD;
    /// Identifier string for `totp-v1`.
    pub const TOTP_V1_ID: &'static str = TOTP_AUTH_METHOD;

    /// Parse an authorization method for local configuration or HELLO.
    ///
    /// `device-v1` remains the default. `totp-v1` is accepted by the contract
    /// layer; reserved flags and unknown weaker methods return
    /// [`CoreError`] with code `AUTH_UNSUPPORTED`.
    pub fn parse(value: &str) -> CoreResult<Self> {
        match value {
            Self::DEVICE_V1_ID => Ok(Self::DeviceV1),
            Self::TOTP_V1_ID => Ok(Self::TotpV1),
            _ => {
                validate_not_reserved_totp_identifier(value)?;
                Err(CoreError::auth_unsupported(format!(
                    "authorization method `{value}` is not supported"
                )))
            }
        }
    }

    /// Represent an identifier received from a peer so that the authorizer
    /// can record a denial instead of silently accepting or weakening it.
    pub fn from_identifier(value: &str) -> Self {
        match value {
            Self::DEVICE_V1_ID => Self::DeviceV1,
            Self::TOTP_V1_ID => Self::TotpV1,
            _ => Self::Unsupported(value.to_owned()),
        }
    }

    /// Stable identifier string.
    pub fn as_str(&self) -> &str {
        match self {
            Self::DeviceV1 => Self::DEVICE_V1_ID,
            Self::TotpV1 => Self::TOTP_V1_ID,
            Self::Unsupported(value) => value,
        }
    }

    /// Whether this method is executable by the contract layer.
    pub fn is_supported(&self) -> bool {
        matches!(self, Self::DeviceV1 | Self::TotpV1)
    }

    /// Whether this is the default device-only method.
    pub fn is_device_v1(&self) -> bool {
        matches!(self, Self::DeviceV1)
    }

    /// Whether this is the TOTP factor method.
    pub fn is_totp_v1(&self) -> bool {
        matches!(self, Self::TotpV1)
    }
}

impl fmt::Display for AuthorizationMethod {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl fmt::Debug for AuthorizationMethod {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("AuthorizationMethod")
            .field(&self.as_str())
            .finish()
    }
}

impl std::str::FromStr for AuthorizationMethod {
    type Err = CoreError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s)
    }
}

/// Control messages permitted while the session is in `Authorizing`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum AuthorizingControl {
    /// Handshake method list and negotiation confirmation.
    Hello,
    /// Listener-to-connector TOTP challenge.
    AuthChallenge,
    /// Connector-to-listener TOTP response.
    AuthResponse,
    /// Generic listener-to-connector TOTP denial.
    AuthDenied,
    /// Cancellation of the pending attempt.
    Cancel,
    /// Best-effort close of the attempted session.
    Close,
}

/// Whether a control type is one of the critical authorization messages.
///
/// These types are never ignored or downgraded when unexpected; the contract
/// layer classifies them explicitly and unsupported states fail closed.
pub fn is_reserved_auth_control_type(message_type: &str) -> bool {
    RESERVED_AUTH_CONTROL_TYPES.contains(&message_type)
}

/// Classify a control message received in the `Authorizing` state.
///
/// `AUTH_CHALLENGE`, `AUTH_RESPONSE` and `AUTH_DENIED` are recognized TOTP
/// contract messages. Unknown message types fail closed.
pub fn classify_authorizing_control(message_type: &str) -> CoreResult<AuthorizingControl> {
    match message_type {
        "HELLO" => Ok(AuthorizingControl::Hello),
        "AUTH_CHALLENGE" => Ok(AuthorizingControl::AuthChallenge),
        "AUTH_RESPONSE" => Ok(AuthorizingControl::AuthResponse),
        "AUTH_DENIED" => Ok(AuthorizingControl::AuthDenied),
        "CANCEL" | "cancel" => Ok(AuthorizingControl::Cancel),
        "CLOSE" | "close" => Ok(AuthorizingControl::Close),
        _ if is_reserved_auth_control_type(message_type) => Err(CoreError::auth_unsupported(
            format!("authorization control `{message_type}` is unsupported"),
        )),
        _ => Err(CoreError::auth_denied(format!(
            "control message `{message_type}` is not permitted while authorizing"
        ))),
    }
}

/// Listener-local authorization policy.
#[derive(Clone, PartialEq, Eq)]
pub struct ListenerPolicy {
    required_method: AuthorizationMethod,
    approved_peers: BTreeMap<DeviceId, BTreeSet<String>>,
    pending_decision_timeout: DurationMs,
    totp_binding: Option<TotpBinding>,
}

impl fmt::Debug for ListenerPolicy {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ListenerPolicy")
            .field("required_method", &self.required_method.as_str())
            .field("approved_peers", &self.approved_peers.len())
            .field("pending_decision_timeout", &self.pending_decision_timeout)
            .field("totp_binding", &self.totp_binding)
            .finish()
    }
}

impl ListenerPolicy {
    /// Create the v1 `device-v1` policy with no approved peers.
    pub fn device_v1() -> Self {
        Self {
            required_method: AuthorizationMethod::DeviceV1,
            approved_peers: BTreeMap::new(),
            pending_decision_timeout: crate::model::DEFAULT_PENDING_DECISION_TIMEOUT,
            totp_binding: None,
        }
    }

    /// Create the v1 policy with explicit pre-approved `(device, full key
    /// fingerprint)` bindings. A device ID without its exact key binding is
    /// never approved.
    pub fn device_v1_with_peers<I, F>(approved_peers: I) -> Self
    where
        I: IntoIterator<Item = (DeviceId, F)>,
        F: Into<String>,
    {
        let mut policy = Self::device_v1();
        for (device_id, fingerprint) in approved_peers {
            policy.approve_peer(device_id, fingerprint);
        }
        policy
    }

    /// Parse the required method identifier from local listener state.
    ///
    /// `device-v1` remains the default. `totp-v1` requires sticky binding
    /// metadata, so construct it with [`Self::totp_v1`].
    pub fn from_method_identifier(identifier: &str) -> CoreResult<Self> {
        let method = AuthorizationMethod::parse(identifier)?;
        if method == AuthorizationMethod::TotpV1 {
            return Err(CoreError::invalid_spec(
                "totp-v1 listener policy requires sticky binding metadata",
            ));
        }
        Self::new(method)
    }

    /// Construct a listener policy and validate its required method.
    ///
    /// `device-v1` is the default. `totp-v1` must be constructed with
    /// [`Self::totp_v1`] so translate the binding metadata.
    pub fn new(required_method: AuthorizationMethod) -> CoreResult<Self> {
        if required_method == AuthorizationMethod::TotpV1 {
            return Err(CoreError::invalid_spec(
                "totp-v1 listener policy requires sticky binding metadata",
            ));
        }
        let policy = Self {
            required_method,
            approved_peers: BTreeMap::new(),
            pending_decision_timeout: crate::model::DEFAULT_PENDING_DECISION_TIMEOUT,
            totp_binding: None,
        };
        policy.validate()?;
        Ok(policy)
    }

    /// Construct a TOTP listener policy bound to one service/profile.
    pub fn totp_v1(binding: TotpBinding) -> CoreResult<Self> {
        let policy = Self {
            required_method: AuthorizationMethod::TotpV1,
            approved_peers: BTreeMap::new(),
            pending_decision_timeout: TOTP_AUTHORIZATION_TIMEOUT,
            totp_binding: Some(binding),
        };
        policy.validate()?;
        Ok(policy)
    }

    /// Replace the approved peer set with exact `(device, full key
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

    /// Set the bounded deadline for a pending policy decision.
    pub fn with_pending_decision_timeout(mut self, timeout: DurationMs) -> CoreResult<Self> {
        self.pending_decision_timeout = timeout;
        self.validate()?;
        Ok(self)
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
    /// listener state.
    pub fn is_peer_approved(&self, device_id: &DeviceId, key_fingerprint: &str) -> bool {
        !key_fingerprint.is_empty()
            && self
                .approved_peers
                .get(device_id)
                .is_some_and(|keys| keys.contains(key_fingerprint))
    }

    /// Required authorization method.
    pub const fn required_method(&self) -> &AuthorizationMethod {
        &self.required_method
    }

    /// Bounded pending-decision deadline.
    pub const fn pending_decision_timeout(&self) -> DurationMs {
        self.pending_decision_timeout
    }

    /// Sticky TOTP binding metadata when TOTP is required.
    pub const fn totp_binding(&self) -> Option<&TotpBinding> {
        self.totp_binding.as_ref()
    }

    /// Revalidate policy requirements.
    pub fn validate(&self) -> CoreResult<()> {
        match self.required_method {
            AuthorizationMethod::DeviceV1 => {
                if self.totp_binding.is_some() {
                    return Err(CoreError::invalid_spec(
                        "device-v1 listener policy cannot carry TOTP binding metadata",
                    ));
                }
            }
            AuthorizationMethod::TotpV1 => {
                let binding = self.totp_binding.as_ref().ok_or_else(|| {
                    CoreError::invalid_spec(
                        "totp-v1 listener policy requires sticky binding metadata",
                    )
                })?;
                binding.validate()?;
            }
            ref other => {
                validate_not_reserved_totp_identifier(other.as_str())?;
                return Err(CoreError::auth_unsupported(format!(
                    "listener policy method `{}` is not supported",
                    other.as_str()
                )));
            }
        }
        if self.pending_decision_timeout.is_zero() {
            return Err(CoreError::invalid_spec(
                "pending decision deadline must be positive",
            ));
        }
        if self.required_method == AuthorizationMethod::TotpV1
            && self.pending_decision_timeout.as_millis() > TOTP_AUTHORIZATION_TIMEOUT.as_millis()
        {
            return Err(CoreError::invalid_spec(
                "TOTP pending decision deadline must not exceed 60000 ms",
            ));
        }
        for (device_id, keys) in &self.approved_peers {
            device_id.validate()?;
            if keys.is_empty() {
                return Err(CoreError::invalid_spec(
                    "approved peer requires an exact key binding",
                ));
            }
            for fingerprint in keys {
                validate_key_binding(fingerprint)?;
            }
        }
        Ok(())
    }
}

fn validate_key_binding(fingerprint: &str) -> CoreResult<()> {
    if fingerprint.is_empty()
        || fingerprint.len() > 512
        || fingerprint
            .bytes()
            .any(|byte| byte.is_ascii_control() || byte.is_ascii_whitespace())
    {
        return Err(CoreError::invalid_spec(
            "peer key binding must be non-empty printable token text",
        ));
    }
    Ok(())
}

/// Session-scoped stream permit minted only from a live [`AuthorizedSession`].
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct StreamPermit {
    session_id: SessionId,
    generation: Generation,
}

impl StreamPermit {
    /// Bound session identifier.
    pub const fn session_id(&self) -> &SessionId {
        &self.session_id
    }

    /// Bound listener generation.
    pub const fn generation(&self) -> Generation {
        self.generation
    }
}

impl fmt::Debug for StreamPermit {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StreamPermit")
            .field("session_id", &self.session_id)
            .field("generation", &self.generation)
            .finish()
    }
}

impl fmt::Display for StreamPermit {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "StreamPermit(session={}, generation={})",
            self.session_id, self.generation
        )
    }
}

/// Opaque, session-scoped authorization capability.
///
/// Fields and the constructor are private to the policy layer. Callers cannot
/// create one from a boolean, JSON or wire message. The capability is tied to
/// the exact session identifier and listener generation and can be
/// invalidated when the session closes or trust is revoked.
///
/// ```compile_fail
/// use mxcat_core::AuthorizedSession;
///
/// fn forge() -> AuthorizedSession {
///     AuthorizedSession {
///         session_id: todo!(),
///         generation: todo!(),
///         live: todo!(),
///     }
/// }
/// ```
///
/// ```compile_fail
/// use mxcat_core::AuthorizedSession;
///
/// fn forge() {
///     let _ = AuthorizedSession::mint(todo!(), todo!());
/// }
/// ```
#[derive(Clone)]
pub struct AuthorizedSession {
    session_id: SessionId,
    generation: Generation,
    live: Arc<AtomicBool>,
}

impl AuthorizedSession {
    pub(crate) fn mint(session_id: SessionId, generation: Generation) -> Self {
        Self {
            session_id,
            generation,
            live: Arc::new(AtomicBool::new(true)),
        }
    }

    /// Session identifier bound into this capability.
    pub const fn session_id(&self) -> &SessionId {
        &self.session_id
    }

    /// Listener generation bound into this capability.
    pub const fn generation(&self) -> Generation {
        self.generation
    }

    /// Whether the capability is currently live.
    pub fn is_live(&self) -> bool {
        self.live.load(Ordering::Acquire)
    }

    /// Live generation, or `None` after invalidation.
    pub fn live_generation(&self) -> Option<Generation> {
        self.is_live().then_some(self.generation)
    }

    /// Invalidate this capability and every cloned handle to it.
    pub fn invalidate(&self) {
        self.live.store(false, Ordering::Release);
    }

    /// Ensure the capability is still live.
    pub fn ensure_live(&self) -> CoreResult<()> {
        if self.is_live() {
            Ok(())
        } else {
            Err(CoreError::auth_denied(
                "authorized session capability has been invalidated",
            ))
        }
    }

    /// Whether two handles refer to the exact same underlying capability.
    pub(crate) fn is_same_capability(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.live, &other.live)
            && self.session_id == other.session_id
            && self.generation == other.generation
    }

    /// Whether a stream open attempt matches this live session and generation.
    pub fn permits_generation(&self, session_id: &SessionId, generation: Generation) -> bool {
        self.is_live() && self.session_id == *session_id && self.generation == generation
    }

    /// Mint a stream permit for a matching live session and generation.
    pub fn permit_stream(
        &self,
        session_id: &SessionId,
        generation: Generation,
    ) -> CoreResult<StreamPermit> {
        self.ensure_live()?;
        if self.session_id != *session_id || self.generation != generation {
            return Err(CoreError::auth_denied(
                "stream request does not match the authorized session and generation",
            ));
        }
        Ok(StreamPermit {
            session_id: self.session_id.clone(),
            generation: self.generation,
        })
    }
}

impl fmt::Debug for AuthorizedSession {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AuthorizedSession")
            .field("live", &self.is_live())
            .field("session_id", &"<opaque>")
            .field("generation", &"<opaque>")
            .finish()
    }
}

impl fmt::Display for AuthorizedSession {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("AuthorizedSession(<opaque>)")
    }
}

/// Result of evaluating local listener authorization policy.
#[derive(Debug, Clone)]
pub enum Admission {
    /// Policy granted access; only this variant carries a capability.
    Granted(AuthorizedSession),
    /// Policy requires a bounded asynchronous decision.
    Pending(ChallengeHandle),
    /// Policy denied access with a stable reason.
    Denied(DenialCode),
}

/// Stable denial reasons returned by policy evaluation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum DenialCode {
    /// Peer key was not verified.
    UnverifiedPeer,
    /// Peer key has no explicit mxcat approval.
    UnapprovedPeer,
    /// Peer identity or trust state is unknown.
    UnknownPeer,
    /// The DTLS fingerprint is not bound to the encrypted control channel.
    DtlsNotBound,
    /// Required method is unknown, weaker or reserved.
    UnsupportedMethod,
    /// HELLO selected a different method than the listener policy.
    MethodMismatch,
    /// Reserved critical authorization control message.
    ReservedMessage,
    /// Session context failed validation.
    InvalidContext,
    /// A duplicate live session could not be reconciled.
    DuplicateSession,
    /// A stale session or generation attempted authorization.
    StaleSession,
    /// Pending challenge expired before a decision.
    ChallengeExpired,
    /// Completion did not match the outstanding challenge.
    ChallengeMismatch,
    /// Pending challenge was cancelled.
    SessionCancelled,
    /// Listener policy refused the session.
    PolicyDenied,
}

impl DenialCode {
    /// Stable uppercase reason identifier.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::UnverifiedPeer => "UNVERIFIED_PEER",
            Self::UnapprovedPeer => "UNAPPROVED_PEER",
            Self::UnknownPeer => "UNKNOWN_PEER",
            Self::DtlsNotBound => "DTLS_NOT_BOUND",
            Self::UnsupportedMethod => "UNSUPPORTED_METHOD",
            Self::MethodMismatch => "METHOD_MISMATCH",
            Self::ReservedMessage => "RESERVED_MESSAGE",
            Self::InvalidContext => "INVALID_CONTEXT",
            Self::DuplicateSession => "DUPLICATE_SESSION",
            Self::StaleSession => "STALE_SESSION",
            Self::ChallengeExpired => "CHALLENGE_EXPIRED",
            Self::ChallengeMismatch => "CHALLENGE_MISMATCH",
            Self::SessionCancelled => "SESSION_CANCELLED",
            Self::PolicyDenied => "POLICY_DENIED",
        }
    }

    /// Whether this denial maps to the unsupported feature error class.
    pub const fn is_unsupported(self) -> bool {
        matches!(
            self,
            Self::UnsupportedMethod | Self::MethodMismatch | Self::ReservedMessage
        )
    }

    /// Convert to a core error with the v1 authorization exit mapping.
    pub fn into_core_error(self) -> CoreError {
        if self.is_unsupported() {
            CoreError::auth_unsupported(format!(
                "session authorization unsupported: {}",
                self.as_str()
            ))
        } else {
            CoreError::auth_denied(format!("session authorization denied: {}", self.as_str()))
        }
    }
}

impl fmt::Display for DenialCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Policy evaluation interface.
///
/// Implementations are deterministic and are driven by reducer events tagged
/// with the session, generation and challenge identifier.
pub trait SessionAuthorizer {
    /// Evaluate authorization for one authenticated Matrix session context.
    fn begin(&mut self, context: VerifiedSessionContext) -> Admission;

    /// Cancel and invalidate authorization for a session.
    fn cancel(&mut self, session_id: SessionId);

    /// Evaluate authorization for one verified local session context.
    ///
    /// The default fails closed so a Matrix-only authorizer can never grant a
    /// local session. [`LocalAuthorizer`](crate::local::LocalAuthorizer)
    /// overrides this while keeping `begin` denied for Matrix contexts.
    fn begin_local(&mut self, _context: LocalSessionContext) -> Admission {
        Admission::Denied(DenialCode::UnsupportedMethod)
    }
}

/// Authorize one connector-side local session from explicit peer approval.
///
/// Connector sessions have already completed the remote listener's negotiated
/// authorization method. Local connector policy still requires the negotiated
/// method, a DTLS-bound context, verified peer state and an exact approved key
/// binding before minting the opaque session capability.
pub fn authorize_connector_peer<I>(
    required_method: AuthorizationMethod,
    approved_peers: I,
    context: VerifiedSessionContext,
) -> Admission
where
    I: IntoIterator<Item = (DeviceId, String)>,
{
    if context.validate().is_err() {
        return Admission::Denied(DenialCode::InvalidContext);
    }
    if !required_method.is_supported() || context.method() != &required_method {
        return Admission::Denied(DenialCode::UnsupportedMethod);
    }
    if !context.dtls_bound() {
        return Admission::Denied(DenialCode::DtlsNotBound);
    }
    let peer = context.peer();
    match peer.verification() {
        PeerVerification::Verified => {}
        PeerVerification::Unverified => return Admission::Denied(DenialCode::UnverifiedPeer),
        PeerVerification::Unknown => return Admission::Denied(DenialCode::UnknownPeer),
    }
    match peer.approval() {
        PeerApproval::Approved => {}
        PeerApproval::Unapproved => return Admission::Denied(DenialCode::UnapprovedPeer),
        PeerApproval::Unknown => return Admission::Denied(DenialCode::UnknownPeer),
    }
    if !approved_peers.into_iter().any(|(device_id, fingerprint)| {
        device_id.as_str() == peer.device_id().as_str()
            && fingerprint.as_str() == peer.key_fingerprint()
    }) {
        return Admission::Denied(DenialCode::UnknownPeer);
    }
    Admission::Granted(AuthorizedSession::mint(
        context.session_id().clone(),
        context.generation(),
    ))
}

struct IssuedSession {
    session: AuthorizedSession,
    generation: Generation,
    device_id: DeviceId,
    key_fingerprint: String,
}

impl fmt::Debug for IssuedSession {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("IssuedSession")
            .field("session", &self.session)
            .field("generation", &self.generation)
            .field("device_id", &self.device_id)
            .field("key_fingerprint", &"<redacted>")
            .finish()
    }
}

/// Fail-closed `device-v1` listener authorization policy.
pub struct DeviceV1Authorizer {
    policy: ListenerPolicy,
    issued: BTreeMap<SessionId, IssuedSession>,
}

impl fmt::Debug for DeviceV1Authorizer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DeviceV1Authorizer")
            .field("policy", &self.policy)
            .field("issued", &self.issued.values().collect::<Vec<_>>())
            .finish()
    }
}

impl DeviceV1Authorizer {
    /// Construct an authorizer from validated listener-local policy.
    pub fn new(policy: ListenerPolicy) -> CoreResult<Self> {
        policy.validate()?;
        if policy.required_method() != &AuthorizationMethod::DeviceV1 {
            return Err(CoreError::auth_unsupported(
                "device-v1 authorizer requires a device-v1 listener policy",
            ));
        }
        Ok(Self {
            policy,
            issued: BTreeMap::new(),
        })
    }

    /// Listener policy currently in force.
    pub const fn policy(&self) -> &ListenerPolicy {
        &self.policy
    }

    /// Approve a peer and exact key binding in local policy state.
    pub fn approve_peer(&mut self, device_id: DeviceId, key_fingerprint: impl Into<String>) {
        self.policy.approve_peer(device_id, key_fingerprint);
    }

    /// Revoke approval and invalidate every active capability for the peer.
    ///
    /// Returns the number of invalidated capabilities.
    pub fn revoke_peer(&mut self, device_id: &DeviceId) -> usize {
        self.policy.revoke_peer(device_id);
        let mut invalidated = 0;
        self.issued.retain(|_, issued| {
            if issued.device_id == *device_id {
                issued.session.invalidate();
                invalidated += 1;
                false
            } else {
                true
            }
        });
        invalidated
    }

    /// Invalidate one session capability while keeping its policy state.
    pub fn invalidate_session(&mut self, session_id: &SessionId) -> bool {
        if let Some(issued) = self.issued.remove(session_id) {
            issued.session.invalidate();
            true
        } else {
            false
        }
    }

    /// Invalidate every issued capability, for example after trust reset.
    pub fn invalidate_all(&mut self) -> usize {
        let count = self.issued.len();
        for (_, issued) in std::mem::take(&mut self.issued) {
            issued.session.invalidate();
        }
        count
    }

    /// Number of currently issued capabilities.
    pub fn live_session_count(&self) -> usize {
        self.issued
            .values()
            .filter(|issued| issued.session.is_live())
            .count()
    }

    fn deny(code: DenialCode) -> Admission {
        Admission::Denied(code)
    }
}

impl SessionAuthorizer for DeviceV1Authorizer {
    fn begin(&mut self, context: VerifiedSessionContext) -> Admission {
        if context.validate().is_err() {
            return Self::deny(DenialCode::InvalidContext);
        }
        if context.method() != &AuthorizationMethod::DeviceV1
            || !context.method().is_supported()
            || context.method() != self.policy.required_method()
        {
            return Self::deny(DenialCode::UnsupportedMethod);
        }
        if !context.dtls_bound() {
            return Self::deny(DenialCode::DtlsNotBound);
        }
        let peer = context.peer();
        match peer.verification() {
            PeerVerification::Verified => {}
            PeerVerification::Unverified => return Self::deny(DenialCode::UnverifiedPeer),
            PeerVerification::Unknown => return Self::deny(DenialCode::UnknownPeer),
        }
        match peer.approval() {
            PeerApproval::Approved => {}
            PeerApproval::Unapproved => return Self::deny(DenialCode::UnapprovedPeer),
            PeerApproval::Unknown => return Self::deny(DenialCode::UnknownPeer),
        }
        if !self
            .policy
            .is_peer_approved(peer.device_id(), peer.key_fingerprint())
        {
            return Self::deny(DenialCode::UnknownPeer);
        }
        let session_id = context.session_id().clone();
        let generation = context.generation();
        if let Some(existing) = self.issued.get(&session_id) {
            if existing.generation > generation {
                return Self::deny(DenialCode::StaleSession);
            }
            if existing.generation == generation
                && existing.device_id == *peer.device_id()
                && existing.key_fingerprint == peer.key_fingerprint()
                && existing.session.is_live()
            {
                return Admission::Granted(existing.session.clone());
            }
            if existing.generation == generation && existing.session.is_live() {
                return Self::deny(DenialCode::DuplicateSession);
            }
            if let Some(old) = self.issued.remove(&session_id) {
                old.session.invalidate();
            }
        }
        let session = AuthorizedSession::mint(session_id.clone(), generation);
        self.issued.insert(
            session_id,
            IssuedSession {
                session: session.clone(),
                generation,
                device_id: peer.device_id().clone(),
                key_fingerprint: peer.key_fingerprint().to_owned(),
            },
        );
        Admission::Granted(session)
    }

    fn cancel(&mut self, session_id: SessionId) {
        self.invalidate_session(&session_id);
    }
}
