// SPDX-FileCopyrightText: 2026 mxcat contributors
// SPDX-License-Identifier: MPL-2.0

//! Core model, error contract, authorization boundary, lease state machine and
//! deterministic session admission machine.
//!
//! The crate is self-contained: it has no CLI, Matrix, Android, wire-schema or
//! `mxcat-protocol` dependencies. The reducer composes these pure types with
//! injected time and tagged events.

#![forbid(unsafe_code)]

pub mod auth;
pub mod discovery;
pub mod error;
pub mod lease;
pub mod local;
pub mod machine;
pub mod model;
pub mod signaling;
pub mod totp;

pub use auth::{
    Admission, AuthorizationMethod, AuthorizedSession, DenialCode, DeviceV1Authorizer,
    ListenerPolicy, SessionAuthorizer, StreamPermit,
};
pub use discovery::{
    BUSY_RETRY_JITTER_MAX, ConnectPhase, DiscoveryOffer, DiscoveryOffers, DiscoveryQuery,
    DiscoveryResolution, MAX_DISCOVERY_OFFERS, MAX_STALE_REDISCOVERIES, ReserveRefusal,
    busy_retry_jitter,
};
pub use error::{CoreError, CoreResult, ErrorCode, ExitStatus, RecoveryAction};
pub use lease::{
    ControlPlaneGate, ControlPlaneState, Lease, LeaseCloseReason, LeaseConfig, LeaseState,
    MonotonicClock, MonotonicMs, Ping, PingNonce, Pong, PongOutcome,
};
pub use local::{
    CertificateFingerprint, ChannelBinding, ExpectedPeerNames, IdentityDir, LOCAL_AUTH_METHOD,
    LOCAL_CA_FILE, LOCAL_CERT_FILE, LOCAL_KEY_FILE, LOCAL_PEER_NAME_FILE, LOCAL_SHA256_HEX_LEN,
    LocalAuthorizationMethod, LocalAuthorizer, LocalCertificateEvidence, LocalChannelProof,
    LocalDiscoveryOffer, LocalDiscoveryOffers, LocalDiscoveryResolution, LocalListenerPolicy,
    LocalPeerName, LocalPeerSummary, LocalRole, LocalSessionContext,
    MAX_LOCAL_CERTIFICATE_DNS_NAMES, MAX_LOCAL_IDENTITY_PATH_BYTES, MAX_LOCAL_PEER_NAME_BYTES,
    MAX_LOCAL_PEER_NAMES, Principal, PrincipalKind, UntrustedEndpoint, VerifiedCertificate,
    verify_local_certificate,
};
pub use machine::{
    ActiveSession, AdmissionState, AuthorizerDecision, BUSY_RETRY_DELAY, CancelReason, CloseReason,
    Command, Completion, CompletionPayload, Effect, Event, INITIAL_RECEIVE_CREDIT_BYTES, Input,
    MAX_STREAMS_PER_SESSION, PendingAttempt, RegisteredService, SessionAdmission, SessionMachine,
    StopTarget, StreamError, StreamInfo, StreamPhase, TargetConnectOutcome, Tick, TimerTick,
};
pub use model::{
    AttemptId, BindSpec, ChallengeHandle, ChallengeId, ConnectSpec, DeviceId, DurationMs,
    Generation, IcePolicy, IpFamily, JobId, ListenSpec, Mode, Port, RequestId, ServiceName,
    SessionId, SourcePrefix, StunPolicy, StunUri, TargetEndpoint, TurnMode, VerifiedPeer,
    VerifiedSessionContext,
};
pub use signaling::{
    DEFAULT_LOCAL_STARTUP_TIMEOUT, DirectSpec, LOCAL_ID_BYTES, LOCAL_ID_HEX_LEN,
    LOCAL_RETRY_BACKOFF_MAX, LOCAL_RETRY_BACKOFF_MIN, LOCAL_TLS_HANDSHAKE_TIMEOUT,
    MAX_CONCURRENT_LOCAL_PROBES, MAX_LOCAL_DISCOVERY_CANDIDATES, MAX_LOCAL_DISCOVERY_OFFERS,
    MAX_LOCAL_STARTUP_TIMEOUT, MAX_MDNS_INSTANCE_LABEL_LEN, MAX_PENDING_LOCAL_HANDSHAKES,
    MDNS_DEFAULT_SIGNAL_PORT, MDNS_HOST_SUFFIX, MDNS_INSTANCE_LABEL_DEFAULT_LEN, MDNS_SERVICE_TYPE,
    MDNS_TXT_VERSION, MIN_LOCAL_STARTUP_TIMEOUT, MatrixSpec, MdnsSignalPort, MdnsSpec,
    PeerEndpoint, SIGNALING_ALPN, SignalBind, SignalingMode, SignalingRole, SignalingSpec,
    resolve_local_ice_policy, validate_signal_addr,
};
pub use totp::{
    FactorGeneration, PolicyGeneration, StickyTotpResolution, TOTP_AUTH_METHOD,
    TOTP_AUTHORIZATION_TIMEOUT, TOTP_AUTHORIZATION_TIMEOUT_MS, TOTP_CAPABILITY_VERSION,
    TOTP_CODE_DIGITS, TOTP_COOLDOWN_MS, TOTP_FACTOR_FAILURE_LIMIT, TOTP_MAX_ATTEMPTS_PER_SESSION,
    TOTP_MAX_RATE_ENTRIES, TOTP_MAX_REPLAY_ENTRIES, TOTP_PEER_FACTOR_FAILURE_LIMIT,
    TOTP_POLICY_SCHEMA_VERSION, TOTP_RATE_WINDOW_MS, TotpAdmissionRecheck,
    TotpAuthorizationBinding, TotpAuthorizer, TotpBinding, TotpChallengePrompt, TotpCode,
    TotpConnectionId, TotpConsumedStep, TotpDenialCause, TotpDurableReplay, TotpExpired,
    TotpFactorName, TotpFactorRateKey, TotpInstallationId, TotpListenerPolicy, TotpRateCounters,
    TotpRateLimitExceeded, TotpRateLimitPolicy, TotpRateLimiter, TotpRecheckFailure,
    TotpRecheckOutcome, TotpRecheckRequest, TotpReplayCounter, TotpReplayError, TotpReplayKey,
    TotpReplayState, TotpResponse, TotpResponseOutcome, TotpResponseRejection,
    TotpVerificationOutcome, TotpVerificationRequest, TotpVerifier, peer_satisfies_totp_policy,
    resolve_sticky_policy,
};
