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
pub mod machine;
pub mod model;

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
