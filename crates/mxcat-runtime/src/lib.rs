// SPDX-FileCopyrightText: 2026 mxcat contributors
// SPDX-License-Identifier: MPL-2.0

//! Runtime composition: bounded Unix IPC, per-profile daemon lifecycle,
//! private persistence, graceful shutdown and redacted logging.
//!
//! The runtime is self-contained around a generic [`daemon::EngineHandler`]
//! boundary so concrete Matrix/WebRTC/TCP wiring can be added without changing
//! IPC, store permissions, job ownership or shutdown semantics.

#![forbid(unsafe_code)]
// Rust 1.96 overflows the default trait-evaluation recursion depth when proving
// the deeply nested Matrix SDK sync future is `Send`; 256 is the compiler's
// suggested limit for this crate.
#![recursion_limit = "256"]

pub mod clock;
pub mod daemon;
pub mod engine;
pub mod ipc;
pub mod local_signaling;
pub mod shutdown;
pub mod store;
mod strict_json;
pub mod totp;

pub use clock::{
    MonotonicInstant, SUSPEND_WAKE_SLICE, SuspendAwareClock, SystemSuspendClock,
    sleep_until_monotonic, system_now_millis,
};
pub use daemon::{
    Daemon, DaemonConfig, DaemonError, DaemonExitReason, DaemonExitReport, DaemonLock,
    EngineCommand, EngineContext, EngineFuture, EngineHandler, JobContext, JobEventSender,
    JobRegistry, JobRole, JobSpec, SYSTEMD_USER_UNIT_HINT, StopResolution, connect_or_start,
    default_store_for, exit_code_for_daemon_error, exit_code_for_daemon_exit,
    resolve_stop_selector, try_connect, wait_for_ready,
};
pub use engine::proto::network_disclosure_for_wire;
pub use engine::{
    AuthRefreshCallback, AuthRefreshFuture, AuthRefreshPolicy, AuthRefreshStatus, AuthRefreshTimer,
    ControlError, ControlMessage, DEFAULT_OAUTH_ACCESS_TOKEN_LIFETIME_MS,
    DEFAULT_OAUTH_REFRESH_MARGIN_MS, DEFAULT_OAUTH_REFRESH_RETRY_MS, DeviceUpdateStream,
    DeviceVerificationMark, DeviceVerificationState, DirectoryDevice, EngineError, EventStream,
    FilteredSyncSource, InboundEnrollment, InboundEvent, InboundProtocol, InstalledSession,
    LoginConfirmation, LoginPollOutcome, LoginStart, LoginStartRequest, MAX_OAUTH_REFRESH_RETRY_MS,
    MAX_OAUTH_REFRESH_WAIT_MS, ManagedTurnProvider, MatrixBackend, OwnIdentity,
    ProductionMatrixBackend, RefreshOutcome, RestoreFailure, RestoreFuture, RestoreOutcome,
    RestoreSessionRequest, RtcBackend, RtcChannel, RtcPeer, RtcRole, RtcSessionRequest,
    RtcStreamTransport, RuntimeEngine, SasEmojiPrompt, SasPrompt, SessionGeneration, SharedBackend,
    SharedRtcBackend, StreamByteStats, SyncControl, SyncFailure, SyncFuture, SyncLoopEvent,
    SyncLoopHandle, SyncSubscriptions, SyncTiming, SystemClock, TokioAuthRefreshTimer,
    TrustRefresh, TurnCredentialsLease, UnavailableRtcBackend, VerificationCancelKind,
    VerificationFailure, VerificationFailureKind, VerificationOutcome, VerificationSnapshot,
    VerificationStatus, WebrtcBackend, spawn_filtered_sync,
};
pub use ipc::{
    ApprovalRequestInfo, CONNECTION_EVENT_BUFFER, ConnectRequest, ConnectionContext,
    DEFAULT_SUPPORTED_FEATURES, DeviceInfo, DiscoveryOffer, DoctorCheck, EventFrame, EventSink,
    FEATURE_ATTACH_V1, FEATURE_AUTHZ_DEVICE_V1, FEATURE_ENROLLMENT_V1, FEATURE_FORWARDING_V1,
    FEATURE_LOGIN_DEVICE_CODE_V1, FEATURE_VERIFY_SAS_V1, FixedPeerUid, FrameReadError,
    HandlerReply, IPC_PROTOCOL_VERSION, IcePolicyWire, IpFamilyWire, IpcClient,
    IpcConnectionConfig, IpcConnectionHandler, IpcError, IpcEvent, IpcRequest, IpcResponse,
    IpcResult, IpcServer, IpcServerError, JobInfo, LinuxPeerUid, ListenRequest, ListenerModeWire,
    MAX_IPC_FRAME_BYTES, NetworkDisclosureInfo, ObservedCandidateInfo, PRIVATE_FRAME_MAGIC,
    PRIVATE_REQUEST_MAGIC, PeerUidSource, PrivateFrame, PrivateRequestFrame, RequestFrame,
    RequestId, ResponseFrame, SCOPE_WARNING, SasEmojiInfo, ServerFrame, StopSelectorWire,
    TurnModeWire, WirePath, decode_client_request_frame, decode_frame, encode_frame,
    read_frame_bytes, validate_feature_id, write_frame_body,
};
pub use local_signaling::{
    FEATURE_LOCAL_SIGNALING_V1, LOCAL_SIGNALING_UNSUPPORTED_CODE, LocalConnectRequest,
    LocalEngineRequest, LocalJobSpec, LocalJobStatus, LocalListenRequest, LocalSignalingSpecWire,
    local_ice_policy, validate_local_discover,
};
pub use mxcat_matrix::identity::{DeviceDisplayName, MAX_DEVICE_DISPLAY_NAME_CHARS};

/// Current OS hostname as a raw UTF-8 label candidate when available.
#[must_use]
pub fn system_hostname_label() -> Option<String> {
    nix::unistd::gethostname()
        .ok()
        .and_then(|name| name.into_string().ok())
}

/// Builds the default Matrix device display name from the current OS
/// hostname: `mxcat on <hostname>`, falling back to `mxcat`.
pub fn default_device_display_name()
-> Result<DeviceDisplayName, mxcat_matrix::identity::IdentityError> {
    let hostname = system_hostname_label();
    mxcat_matrix::identity::default_device_display_name(hostname.as_deref())
}
pub use shutdown::{
    DEFAULT_IDLE_EXIT, DEFAULT_SHUTDOWN_TIMEOUT, IdleTimer, LogError, LogLevel, LogOptions,
    Shutdown, ShutdownReport, build_dispatch, exit_code_for_core, exit_code_for_ipc,
    exit_code_for_status, exit_code_for_tcp, init_logging, redact_log_line, resolve_log_level,
    spawn_signal_handler,
};
pub use store::{
    ACCOUNT_BINDING_FILE, APPROVALS_FILE, APPROVALS_POISON_FILE, APPROVALS_SCHEMA_VERSION,
    AccountBinding, ApprovalState, ApprovedDevice, ApproverRecord, CREDENTIALS_ENTRY,
    CREDENTIALS_SCHEMA_VERSION, DEFAULT_PROFILE, DEVICE_TRUST_FILE, DeviceTrustRecord,
    DeviceTrustState, ENROLLMENT_REPLAY_FILE, EnrollmentReplayRecord, EnrollmentReplayState,
    MAX_ENROLLMENT_REPLAY_RECORDS, MAX_PRIVATE_STATE_BYTES, MemoryStateStore, POLICIES_FILE,
    PassphraseKeyProvider, PathEnv, ProfilePaths, ProfileStateStore, RestoredState,
    SecretKeyProvider, SecretText, ServicePolicyRecord, ServicePolicyState, StateStore, StoreError,
    StoredCredentials, UnlockablePassphraseKeyProvider, atomic_write_private, current_uid,
    ensure_private_dir, open_private_log_file, open_private_read, resolve_paths,
    validate_private_dir, validate_private_file, validate_profile_name,
};
pub use totp::{
    FEATURE_AUTHZ_TOTP_V1, TOTP_AUTH_METHOD, TOTP_POLICY_SCHEMA_VERSION, TotpBindingInfo,
    TotpEnrollmentStarted, TotpListSummary, TotpProfileSummary, TotpRotateOutcome,
    TotpRuntimeError, TotpService,
};
