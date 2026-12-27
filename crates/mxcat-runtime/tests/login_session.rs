// SPDX-FileCopyrightText: 2026 mxcat contributors
// SPDX-License-Identifier: MPL-2.0

mod engine_common;

use std::collections::VecDeque;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use engine_common::{
    ControlledStore, EngineEnv, approvals_for, key_fingerprint, ready_client, spawn_engine_daemon,
};
use mxcat_protocol::{EnrollmentMessage, Message};
use mxcat_runtime::engine::backend::BackendFuture;
use mxcat_runtime::{
    AccountBinding, ApprovalState, AuthRefreshStatus, CREDENTIALS_SCHEMA_VERSION, ConnectRequest,
    DaemonConfig, DirectoryDevice, EngineCommand, EngineContext, EngineError, EngineHandler,
    IcePolicyWire, InboundEnrollment, InboundEvent, InstalledSession, IpFamilyWire, IpcClient,
    IpcRequest, IpcResult, ListenRequest, ListenerModeWire, LoginConfirmation, LoginPollOutcome,
    LoginStart, LoginStartRequest, MatrixBackend, OwnIdentity, ProfilePaths, ProfileStateStore,
    RefreshOutcome, RestoreFailure, RestoreFuture, RestoreOutcome, RestoreSessionRequest,
    RuntimeEngine, SecretText, SharedBackend, StateStore, StoreError, StoredCredentials,
    TurnModeWire, UnavailableRtcBackend, UnlockablePassphraseKeyProvider, read_frame_bytes,
    write_frame_body,
};
use tokio_util::sync::CancellationToken;

fn current_hostname_label() -> String {
    let hostname = nix::unistd::gethostname()
        .expect("read hostname")
        .into_string()
        .expect("hostname is UTF-8");
    hostname.trim().trim_end_matches('.').to_owned()
}

struct TestClock {
    now_ms: AtomicU64,
}

impl TestClock {
    fn new(now_ms: u64) -> Self {
        Self {
            now_ms: AtomicU64::new(now_ms),
        }
    }

    fn advance(&self, delta_ms: u64) {
        self.now_ms.fetch_add(delta_ms, Ordering::SeqCst);
    }
}

impl mxcat_matrix::Clock for TestClock {
    fn now_ms(&self) -> u64 {
        self.now_ms.load(Ordering::SeqCst)
    }
}

#[derive(Debug, Clone)]
struct RecordedStart {
    user: String,
    homeserver: Option<String>,
    passphrase_present: bool,
    passphrase_len: usize,
    state_dir_present: bool,
    device_name: Option<String>,
}

#[derive(Debug, Clone)]
struct RecordedRestore {
    user: String,
    device: String,
    homeserver: String,
    access_token: String,
    has_oauth: bool,
    passphrase_present: bool,
    state_dir_present: bool,
}

#[derive(Clone, Debug)]
enum MockStartMode {
    DeviceCode,
    BrowserPkce,
    SyncSuccess,
    Unsupported(String),
}

#[derive(Clone)]
struct LoginBlock {
    entered: Arc<tokio::sync::Semaphore>,
    release: Arc<tokio::sync::Semaphore>,
}

impl LoginBlock {
    fn new() -> Self {
        Self {
            entered: Arc::new(tokio::sync::Semaphore::new(0)),
            release: Arc::new(tokio::sync::Semaphore::new(0)),
        }
    }

    async fn wait_entered(&self, timeout: Duration) -> bool {
        tokio::time::timeout(timeout, self.entered.acquire())
            .await
            .is_ok_and(|permit| permit.is_ok())
    }

    fn release(&self) {
        self.release.add_permits(1);
    }

    async fn block(&self) {
        self.entered.add_permits(1);
        let _permit = self.release.acquire().await;
    }
}

struct MockState {
    start_mode: MockStartMode,
    outcomes: VecDeque<LoginPollOutcome>,
    refresh_outcomes: VecDeque<RefreshOutcome>,
    start_requests: Vec<RecordedStart>,
    restore_requests: Vec<RecordedRestore>,
    restore_errors: VecDeque<EngineError>,
    restore_failures: VecDeque<String>,
    restore_error_refreshed_failures: VecDeque<(EngineError, StoredCredentials)>,
    restore_refresh_failures: VecDeque<(String, StoredCredentials)>,
    restore_terminal_refresh_failures: VecDeque<(String, StoredCredentials)>,
    restore_refreshed: VecDeque<Option<StoredCredentials>>,
    poll_failures: VecDeque<String>,
    start_gates: VecDeque<LoginBlock>,
    poll_gates: VecDeque<LoginBlock>,
    cancel_gates: VecDeque<LoginBlock>,
    directory_devices: Vec<DirectoryDevice>,
    synced_approvals: Vec<ApprovalState>,
    list_devices_gates: VecDeque<LoginBlock>,
    refresh_gates: VecDeque<LoginBlock>,
    restore_gates: VecDeque<LoginBlock>,
    poll_calls: usize,
    cancel_calls: usize,
    refresh_calls: usize,
    logout_calls: usize,
    discard_calls: usize,
    pending_flow_id: Option<String>,
    start_expires_ms: u64,
    live_identity: Option<OwnIdentity>,
    live_generation: u64,
    next_generation: u64,
    expected_device: String,
    sync_live_device: Option<String>,
}

struct MockLoginBackend {
    state: Mutex<MockState>,
    inbox_tx: tokio::sync::mpsc::UnboundedSender<InboundEvent>,
    inbox_rx: tokio::sync::Mutex<tokio::sync::mpsc::UnboundedReceiver<InboundEvent>>,
}

impl MockLoginBackend {
    fn new() -> Self {
        let (inbox_tx, inbox_rx) = tokio::sync::mpsc::unbounded_channel();
        Self {
            inbox_tx,
            inbox_rx: tokio::sync::Mutex::new(inbox_rx),
            state: Mutex::new(MockState {
                start_mode: MockStartMode::DeviceCode,
                outcomes: VecDeque::new(),
                refresh_outcomes: VecDeque::new(),
                start_requests: Vec::new(),
                restore_requests: Vec::new(),
                restore_errors: VecDeque::new(),
                restore_failures: VecDeque::new(),
                restore_error_refreshed_failures: VecDeque::new(),
                restore_refresh_failures: VecDeque::new(),
                restore_terminal_refresh_failures: VecDeque::new(),
                restore_refreshed: VecDeque::new(),
                poll_failures: VecDeque::new(),
                start_gates: VecDeque::new(),
                poll_gates: VecDeque::new(),
                cancel_gates: VecDeque::new(),
                directory_devices: Vec::new(),
                synced_approvals: Vec::new(),
                list_devices_gates: VecDeque::new(),
                refresh_gates: VecDeque::new(),
                restore_gates: VecDeque::new(),
                poll_calls: 0,
                cancel_calls: 0,
                refresh_calls: 0,
                logout_calls: 0,
                discard_calls: 0,
                pending_flow_id: None,
                start_expires_ms: 60_000,
                live_identity: None,
                live_generation: 0,
                next_generation: 0,
                expected_device: "DEV-NEW".to_owned(),
                sync_live_device: None,
            }),
        }
    }

    fn push_outcome(&self, outcome: LoginPollOutcome) {
        self.state.lock().unwrap().outcomes.push_back(outcome);
    }

    fn push_inbound(&self, event: InboundEvent) {
        self.inbox_tx.send(event).expect("mock inbox open");
    }

    fn push_refresh(&self, outcome: RefreshOutcome) {
        self.state
            .lock()
            .unwrap()
            .refresh_outcomes
            .push_back(outcome);
    }

    fn set_start_expires_ms(&self, expires_ms: u64) {
        self.state.lock().unwrap().start_expires_ms = expires_ms;
    }

    fn set_browser_pkce_start(&self) {
        self.state.lock().unwrap().start_mode = MockStartMode::BrowserPkce;
    }

    fn set_start_unsupported(&self, diagnostic: &str) {
        self.state.lock().unwrap().start_mode = MockStartMode::Unsupported(diagnostic.to_owned());
    }

    fn set_sync_success(&self) {
        self.state.lock().unwrap().start_mode = MockStartMode::SyncSuccess;
    }

    fn set_sync_live_device(&self, device: Option<&str>) {
        self.state.lock().unwrap().sync_live_device = device.map(str::to_owned);
    }

    fn set_directory_devices(&self, devices: Vec<DirectoryDevice>) {
        self.state.lock().unwrap().directory_devices = devices;
    }

    fn set_expected_device(&self, device: &str) {
        self.state.lock().unwrap().expected_device = device.to_owned();
    }

    fn fail_next_restore_login_required(&self, message: &str) {
        self.state
            .lock()
            .unwrap()
            .restore_failures
            .push_back(message.to_owned());
    }

    #[cfg(feature = "totp-v1")]
    fn fail_next_restore_busy(&self, message: &str) {
        self.state
            .lock()
            .unwrap()
            .restore_errors
            .push_back(EngineError::Busy(message.to_owned()));
    }

    fn block_next_list_devices(&self) -> LoginBlock {
        let block = LoginBlock::new();
        self.state
            .lock()
            .unwrap()
            .list_devices_gates
            .push_back(block.clone());
        block
    }

    fn block_next_refresh_session(&self) -> LoginBlock {
        let block = LoginBlock::new();
        self.state
            .lock()
            .unwrap()
            .refresh_gates
            .push_back(block.clone());
        block
    }

    fn block_next_restore_session(&self) -> LoginBlock {
        let block = LoginBlock::new();
        self.state
            .lock()
            .unwrap()
            .restore_gates
            .push_back(block.clone());
        block
    }

    fn push_restore_refreshed(&self, credentials: StoredCredentials) {
        self.state
            .lock()
            .unwrap()
            .restore_refreshed
            .push_back(Some(credentials));
    }

    fn fail_next_restore_network_with_refreshed(
        &self,
        message: &str,
        credentials: StoredCredentials,
    ) {
        self.state
            .lock()
            .unwrap()
            .restore_refresh_failures
            .push_back((message.to_owned(), credentials));
    }

    fn fail_next_restore_error_with_refreshed(
        &self,
        error: EngineError,
        credentials: StoredCredentials,
    ) {
        self.state
            .lock()
            .unwrap()
            .restore_error_refreshed_failures
            .push_back((error, credentials));
    }

    fn fail_next_restore_login_required_with_refreshed(
        &self,
        message: &str,
        credentials: StoredCredentials,
    ) {
        self.state
            .lock()
            .unwrap()
            .restore_terminal_refresh_failures
            .push_back((message.to_owned(), credentials));
    }

    fn fail_next_poll(&self, message: &str) {
        self.state
            .lock()
            .unwrap()
            .poll_failures
            .push_back(message.to_owned());
    }

    fn block_next_cancel_login(&self) -> LoginBlock {
        let block = LoginBlock::new();
        self.state
            .lock()
            .unwrap()
            .cancel_gates
            .push_back(block.clone());
        block
    }

    fn block_next_start_login(&self) -> LoginBlock {
        let block = LoginBlock::new();
        self.state
            .lock()
            .unwrap()
            .start_gates
            .push_back(block.clone());
        block
    }

    fn block_next_poll_login(&self) -> LoginBlock {
        let block = LoginBlock::new();
        self.state
            .lock()
            .unwrap()
            .poll_gates
            .push_back(block.clone());
        block
    }

    fn discard_calls(&self) -> usize {
        self.state.lock().unwrap().discard_calls
    }

    fn cancel_calls(&self) -> usize {
        self.state.lock().unwrap().cancel_calls
    }

    fn refresh_calls(&self) -> usize {
        self.state.lock().unwrap().refresh_calls
    }

    fn logout_calls(&self) -> usize {
        self.state.lock().unwrap().logout_calls
    }

    fn approvals_synced(&self) -> Vec<ApprovalState> {
        self.state.lock().unwrap().synced_approvals.clone()
    }
}

impl MatrixBackend for MockLoginBackend {
    fn start_login<'a>(&'a self, request: LoginStartRequest) -> BackendFuture<'a, LoginStart> {
        Box::pin(async move {
            mxcat_matrix::identity::UserId::parse(&request.user)
                .map_err(|err| EngineError::InvalidRequest(err.to_string()))?;
            let flow_id = request.flow_id.clone();
            let (gate, result) = {
                let mut guard = self.state.lock().unwrap();
                guard.pending_flow_id = Some(flow_id);
                guard.start_requests.push(RecordedStart {
                    user: request.user.clone(),
                    homeserver: request.homeserver.clone(),
                    passphrase_present: request.passphrase.is_some(),
                    passphrase_len: request
                        .passphrase
                        .as_ref()
                        .map_or(0, |pass| pass.expose().len()),
                    state_dir_present: request.state_dir.is_some(),
                    device_name: request
                        .device_name
                        .as_ref()
                        .map(|name| name.as_str().to_owned()),
                });
                let homeserver = request
                    .homeserver
                    .clone()
                    .unwrap_or_else(|| "https://matrix.example.org".to_owned());
                let start_mode = guard.start_mode.clone();
                let result = match start_mode {
                    MockStartMode::DeviceCode => Ok(LoginStart {
                        state: "device_code_pending".to_owned(),
                        method: "device_code".to_owned(),
                        credentials: None,
                        verification_uri: Some("https://verify.example/device".to_owned()),
                        verification_uri_complete: Some(
                            "https://verify.example/device?user_code=ABCD-1234".to_owned(),
                        ),
                        user_code: Some("ABCD-1234".to_owned()),
                        interval_ms: Some(1_000),
                        expires_in_ms: Some(guard.start_expires_ms),
                        expected_device: Some(guard.expected_device.clone()),
                        homeserver: Some(homeserver),
                    }),
                    MockStartMode::BrowserPkce => Ok(LoginStart {
                        state: "browser_pkce_pending".to_owned(),
                        method: "browser_pkce".to_owned(),
                        credentials: None,
                        verification_uri: Some(
                            "https://auth.example.org/auth?state=opaque&client_id=mxcat".to_owned(),
                        ),
                        verification_uri_complete: None,
                        user_code: None,
                        interval_ms: Some(1_000),
                        expires_in_ms: Some(guard.start_expires_ms),
                        expected_device: None,
                        homeserver: Some(homeserver),
                    }),
                    MockStartMode::SyncSuccess => {
                        let device = guard.expected_device.clone();
                        let credentials = StoredCredentials {
                            schema_version: CREDENTIALS_SCHEMA_VERSION,
                            user_id: request.user.clone(),
                            device_id: device.clone(),
                            homeserver: homeserver.clone(),
                            access_token: SecretText::new("SYNC-ACCESS-TOKEN"),
                            refresh_token: Some(SecretText::new("SYNC-REFRESH-TOKEN")),
                            oauth_session_json: Some(SecretText::new(
                                "{\"sync-session\":\"SYNC-OAUTH-SESSION\"}",
                            )),
                            access_token_expires_at_ms: None,
                            saved_at_ms: request.now_ms,
                        };
                        let live_device = guard
                            .sync_live_device
                            .clone()
                            .unwrap_or_else(|| device.clone());
                        guard.next_generation += 1;
                        guard.live_generation = guard.next_generation;
                        guard.live_identity = Some(OwnIdentity {
                            user_id: request.user.clone(),
                            device_id: live_device.clone(),
                            device_key: Some(format!("curve-key-{live_device}")),
                        });
                        Ok(LoginStart {
                            state: "complete".to_owned(),
                            method: "device_code".to_owned(),
                            credentials: Some(credentials),
                            verification_uri: None,
                            verification_uri_complete: None,
                            user_code: None,
                            interval_ms: None,
                            expires_in_ms: None,
                            expected_device: Some(device),
                            homeserver: Some(homeserver),
                        })
                    }
                    MockStartMode::Unsupported(diagnostic) => {
                        Err(EngineError::LoginUnsupported(diagnostic))
                    }
                };
                (guard.start_gates.pop_front(), result)
            };
            if let Some(gate) = gate {
                gate.block().await;
            }
            result
        })
    }

    fn poll_login<'a>(
        &'a self,
        _now_ms: u64,
        flow_id: &'a str,
    ) -> BackendFuture<'a, LoginPollOutcome> {
        Box::pin(async move {
            let gate = {
                let mut guard = self.state.lock().unwrap();
                guard.poll_calls += 1;
                guard.poll_gates.pop_front()
            };
            if let Some(gate) = gate {
                gate.block().await;
            }
            let mut guard = self.state.lock().unwrap();
            if guard.pending_flow_id.as_deref() != Some(flow_id) {
                return Ok(LoginPollOutcome::Failed(
                    "login flow was replaced; stale poll ignored".into(),
                ));
            }
            if let Some(message) = guard.poll_failures.pop_front() {
                return Err(EngineError::Backend(message));
            }
            let mut outcome = guard
                .outcomes
                .pop_front()
                .unwrap_or(LoginPollOutcome::Pending);
            if let LoginPollOutcome::Success {
                confirmation,
                credentials,
                session,
            } = &mut outcome
                && !confirmation.is_guest
                && guard
                    .start_requests
                    .last()
                    .is_some_and(|start| start.user == confirmation.user_id)
                && credentials.device_id == confirmation.device_id
            {
                guard.next_generation += 1;
                guard.live_generation = guard.next_generation;
                let identity = OwnIdentity {
                    user_id: confirmation.user_id.clone(),
                    device_id: confirmation.device_id.clone(),
                    device_key: Some("curve-key-DEV-NEW".to_owned()),
                };
                guard.live_identity = Some(identity.clone());
                *session = InstalledSession {
                    identity,
                    generation: guard.live_generation,
                };
            }
            Ok(outcome)
        })
    }

    fn cancel_login<'a>(&'a self) -> BackendFuture<'a, ()> {
        Box::pin(async move {
            let gate = {
                let mut guard = self.state.lock().unwrap();
                guard.cancel_calls += 1;
                guard.cancel_gates.pop_front()
            };
            if let Some(gate) = gate {
                gate.block().await;
            }
            Ok(())
        })
    }

    fn restore_session<'a>(&'a self, request: RestoreSessionRequest) -> RestoreFuture<'a> {
        Box::pin(async move {
            let (gate, previous_generation) = {
                let mut guard = self.state.lock().unwrap();
                if let Some(error) = guard.restore_errors.pop_front() {
                    return Err(RestoreFailure::from(error));
                }
                if let Some(message) = guard.restore_failures.pop_front() {
                    return Err(RestoreFailure::from(EngineError::LoginRequired(message)));
                }
                if let Some((error, refreshed)) = guard.restore_error_refreshed_failures.pop_front()
                {
                    return Err(RestoreFailure {
                        error,
                        refreshed_credentials: Some(refreshed),
                    });
                }
                if let Some((message, refreshed)) = guard.restore_refresh_failures.pop_front() {
                    return Err(RestoreFailure {
                        error: EngineError::Network(message),
                        refreshed_credentials: Some(refreshed),
                    });
                }
                if let Some((message, refreshed)) =
                    guard.restore_terminal_refresh_failures.pop_front()
                {
                    return Err(RestoreFailure {
                        error: EngineError::LoginRequired(message),
                        refreshed_credentials: Some(refreshed),
                    });
                }
                guard.restore_requests.push(RecordedRestore {
                    user: request.credentials.user_id.clone(),
                    device: request.credentials.device_id.clone(),
                    homeserver: request.credentials.homeserver.clone(),
                    access_token: request.credentials.access_token.expose().to_owned(),
                    has_oauth: request.credentials.has_oauth_session(),
                    passphrase_present: request.passphrase.is_some(),
                    state_dir_present: request.state_dir.is_some(),
                });
                let previous = guard.live_identity.as_ref().map(|_| guard.live_generation);
                (guard.restore_gates.pop_front(), previous)
            };
            if let Some(gate) = gate {
                gate.block().await;
            }
            let mut guard = self.state.lock().unwrap();
            let current = guard.live_identity.as_ref().map(|_| guard.live_generation);
            if let Some(current) = current
                && previous_generation != Some(current)
            {
                return Err(RestoreFailure::from(EngineError::Busy(
                    "Matrix session changed during restore; retry".into(),
                )));
            }
            let identity = OwnIdentity {
                user_id: request.credentials.user_id.clone(),
                device_id: request.credentials.device_id.clone(),
                device_key: Some(format!("curve-key-{}", request.credentials.device_id)),
            };
            guard.next_generation += 1;
            guard.live_generation = guard.next_generation;
            guard.live_identity = Some(identity.clone());
            let refreshed_credentials = guard.restore_refreshed.pop_front().flatten();
            Ok(RestoreOutcome {
                session: Some(InstalledSession {
                    identity,
                    generation: guard.live_generation,
                }),
                refreshed_credentials,
            })
        })
    }

    fn refresh_session<'a>(&'a self, _now_ms: u64) -> BackendFuture<'a, RefreshOutcome> {
        Box::pin(async move {
            let (outcome, gate) = {
                let mut guard = self.state.lock().unwrap();
                guard.refresh_calls += 1;
                let outcome =
                    guard
                        .refresh_outcomes
                        .pop_front()
                        .unwrap_or(RefreshOutcome::Transient {
                            message: "no scripted refresh".into(),
                        });
                (outcome, guard.refresh_gates.pop_front())
            };
            if let Some(gate) = gate {
                gate.block().await;
            }
            let mut guard = self.state.lock().unwrap();
            match &outcome {
                RefreshOutcome::Refreshed { confirmation, .. } => {
                    if guard.live_identity.as_ref().is_some_and(|identity| {
                        identity.user_id == confirmation.user_id
                            && identity.device_id == confirmation.device_id
                    }) {
                        guard.live_identity = Some(OwnIdentity {
                            user_id: confirmation.user_id.clone(),
                            device_id: confirmation.device_id.clone(),
                            device_key: Some("curve-key-refreshed".to_owned()),
                        });
                    }
                }
                RefreshOutcome::Terminal { .. } => {
                    guard.live_identity = None;
                }
                RefreshOutcome::RotatedUnconfirmed { .. } => {}
                RefreshOutcome::Transient { .. } => {}
            }
            Ok(outcome)
        })
    }

    fn list_devices<'a>(&'a self) -> BackendFuture<'a, Vec<DirectoryDevice>> {
        Box::pin(async move {
            let (snapshot, gate) = {
                let mut guard = self.state.lock().unwrap();
                let Some(identity) = guard.live_identity.clone() else {
                    return Err(EngineError::BackendUnavailable(
                        "no live Matrix session is attached".into(),
                    ));
                };
                let mut devices = vec![DirectoryDevice {
                    device_id: identity.device_id,
                    label: Some("mxcat".into()),
                    key: identity.device_key,
                    verified: true,
                    cross_signed_by_owner: true,
                }];
                devices.extend(guard.directory_devices.clone());
                (devices, guard.list_devices_gates.pop_front())
            };
            if let Some(gate) = gate {
                gate.block().await;
            }
            Ok(snapshot)
        })
    }

    fn sync_approvals<'a>(&'a self, approvals: &'a ApprovalState) -> BackendFuture<'a, ()> {
        Box::pin(async move {
            self.state
                .lock()
                .unwrap()
                .synced_approvals
                .push(approvals.clone());
            Ok(())
        })
    }

    fn logout<'a>(&'a self) -> BackendFuture<'a, ()> {
        Box::pin(async move {
            let mut guard = self.state.lock().unwrap();
            guard.logout_calls += 1;
            guard.live_identity = None;
            Ok(())
        })
    }

    fn logout_session<'a>(&'a self, expected: &'a InstalledSession) -> BackendFuture<'a, bool> {
        Box::pin(async move {
            let mut guard = self.state.lock().unwrap();
            let matches = guard.live_identity.as_ref().is_some_and(|live| {
                InstalledSession {
                    identity: live.clone(),
                    generation: guard.live_generation,
                }
                .matches(expected)
            });
            if !matches {
                return Ok(false);
            }
            guard.logout_calls += 1;
            guard.live_identity = None;
            Ok(true)
        })
    }

    fn live_session(&self) -> Option<InstalledSession> {
        let guard = self.state.lock().unwrap();
        guard
            .live_identity
            .clone()
            .map(|identity| InstalledSession {
                identity,
                generation: guard.live_generation,
            })
    }

    fn discard_session<'a>(&'a self, session: &'a InstalledSession) -> BackendFuture<'a, ()> {
        Box::pin(async move {
            let mut guard = self.state.lock().unwrap();
            let matches = guard.live_identity.as_ref().is_some_and(|live| {
                InstalledSession {
                    identity: live.clone(),
                    generation: guard.live_generation,
                }
                .matches(session)
            });
            if matches {
                guard.live_identity = None;
                guard.discard_calls += 1;
            }
            Ok(())
        })
    }

    fn send_protocol<'a>(
        &'a self,
        _recipient: &'a str,
        _message: Message,
    ) -> BackendFuture<'a, ()> {
        Box::pin(async {
            Err(EngineError::BackendUnavailable(
                "mock signaling unavailable".into(),
            ))
        })
    }

    fn send_enrollment<'a>(
        &'a self,
        _recipient: &'a str,
        _message: EnrollmentMessage,
    ) -> BackendFuture<'a, ()> {
        Box::pin(async {
            Err(EngineError::BackendUnavailable(
                "mock enrollment unavailable".into(),
            ))
        })
    }

    fn next_inbound<'a>(&'a self) -> BackendFuture<'a, Option<mxcat_runtime::InboundEvent>> {
        Box::pin(async move {
            let mut inbox = self.inbox_rx.lock().await;
            Ok(inbox.recv().await)
        })
    }

    fn turn_credentials<'a>(&'a self) -> BackendFuture<'a, mxcat_rtc::TurnCredentials> {
        Box::pin(async {
            Err(EngineError::BackendUnavailable(
                "mock TURN unavailable".into(),
            ))
        })
    }

    fn own_identity(&self) -> Option<OwnIdentity> {
        self.state.lock().unwrap().live_identity.clone()
    }

    fn probe_network<'a>(&'a self) -> BackendFuture<'a, String> {
        Box::pin(async { Ok("mock network reachable".to_owned()) })
    }
}

fn success_outcome(user: &str, device: &str, homeserver: &str, token: &str) -> LoginPollOutcome {
    LoginPollOutcome::Success {
        confirmation: LoginConfirmation {
            user_id: user.to_owned(),
            device_id: device.to_owned(),
            is_guest: false,
        },
        credentials: StoredCredentials {
            schema_version: CREDENTIALS_SCHEMA_VERSION,
            user_id: user.to_owned(),
            device_id: device.to_owned(),
            homeserver: homeserver.to_owned(),
            access_token: SecretText::new(token),
            refresh_token: Some(SecretText::new("REFRESH-SECRET-TOKEN-B")),
            oauth_session_json: Some(SecretText::new(
                "{\"oauth-session-secret\":\"OAUTH-SESSION-SECRET-C\"}",
            )),
            access_token_expires_at_ms: None,
            saved_at_ms: 0,
        },
        session: InstalledSession {
            identity: OwnIdentity {
                user_id: user.to_owned(),
                device_id: device.to_owned(),
                device_key: Some(format!("curve-key-{device}")),
            },
            generation: 0,
        },
    }
}

fn scan_tree_for_secrets(path: &Path, needles: &[&str]) {
    let meta = fs::symlink_metadata(path).expect("metadata");
    if meta.is_dir() {
        for entry in fs::read_dir(path).expect("read dir") {
            scan_tree_for_secrets(&entry.expect("entry").path(), needles);
        }
    } else if meta.is_file() {
        let bytes = fs::read(path).expect("read file");
        for needle in needles {
            assert!(
                !bytes
                    .windows(needle.len())
                    .any(|window| window == needle.as_bytes()),
                "secret {needle:?} found in plaintext in {}",
                path.display()
            );
        }
    }
}

fn assert_private_permissions(root: &Path) {
    let meta = fs::symlink_metadata(root).expect("root metadata");
    assert_eq!(meta.permissions().mode() & 0o777, 0o700);
    let credentials = root.join("credentials.enc");
    let meta = fs::symlink_metadata(&credentials).expect("credentials metadata");
    assert_eq!(meta.permissions().mode() & 0o777, 0o600);
}

struct Fixture {
    env: EngineEnv,
    paths: ProfilePaths,
    clock: Arc<TestClock>,
    backend: Arc<MockLoginBackend>,
    engine: Arc<RuntimeEngine>,
    store: Arc<dyn StateStore>,
    controlled: Arc<ControlledStore>,
    cancel: CancellationToken,
    handle: tokio::task::JoinHandle<
        Result<mxcat_runtime::DaemonExitReport, mxcat_runtime::DaemonError>,
    >,
    client: IpcClient,
}

async fn start_fixture(label: &str) -> Fixture {
    start_policy_fixture(label, false, false).await
}

async fn start_policy_fixture(
    label: &str,
    strict_isolation: bool,
    seed_locked_credentials: bool,
) -> Fixture {
    let env = EngineEnv::new(label);
    let paths = env.paths("default");
    let inner_store: Arc<dyn StateStore> = if seed_locked_credentials {
        {
            let provider = Arc::new(UnlockablePassphraseKeyProvider::with_iterations(1));
            let seed = ProfileStateStore::open(&paths, provider).expect("open seed store");
            seed.unlock("STORE-PASSPHRASE-SECRET-E")
                .expect("unlock seed store");
            seed.save_credentials(&StoredCredentials {
                schema_version: CREDENTIALS_SCHEMA_VERSION,
                user_id: "@alice:example.org".into(),
                device_id: "DEV1".into(),
                homeserver: "https://matrix.example.org".into(),
                access_token: SecretText::new("SEED-ACCESS-TOKEN"),
                refresh_token: None,
                oauth_session_json: None,
                access_token_expires_at_ms: None,
                saved_at_ms: 1,
            })
            .expect("seed credentials");
            seed.save_account_binding(&AccountBinding::new("@alice:example.org"))
                .expect("seed account binding");
        }
        let provider = Arc::new(UnlockablePassphraseKeyProvider::with_iterations(1));
        Arc::new(ProfileStateStore::open(&paths, provider).expect("reopen locked store"))
    } else {
        let provider = Arc::new(UnlockablePassphraseKeyProvider::with_iterations(1));
        let store_impl = ProfileStateStore::open(&paths, provider).expect("open store");
        Arc::new(store_impl)
    };
    let controlled = ControlledStore::new(inner_store);
    let store: Arc<dyn StateStore> = controlled.clone();
    let clock = Arc::new(TestClock::new(1_000_000));
    let backend = Arc::new(MockLoginBackend::new());
    let backend_trait: SharedBackend = backend.clone();
    let engine = Arc::new(RuntimeEngine::with_backends_and_clock(
        backend_trait,
        Arc::new(UnavailableRtcBackend),
        clock.clone(),
    ));
    let cancel = CancellationToken::new();
    let config = DaemonConfig::new(paths.clone())
        .expect("daemon config")
        .with_strict_isolation(strict_isolation);
    let handle = spawn_engine_daemon(config, engine.clone(), store.clone(), cancel.clone()).await;
    let client = ready_client(&paths).await;
    Fixture {
        env,
        paths,
        clock,
        backend,
        engine,
        store,
        controlled,
        cancel,
        handle,
        client,
    }
}

fn stale_locked_credentials(token: &str) -> StoredCredentials {
    StoredCredentials {
        schema_version: CREDENTIALS_SCHEMA_VERSION,
        user_id: "@alice:example.org".to_owned(),
        device_id: "DEV1".to_owned(),
        homeserver: "https://matrix.example.org".to_owned(),
        access_token: SecretText::new(token),
        refresh_token: Some(SecretText::new("REFRESH-STALE-SECRET")),
        oauth_session_json: Some(SecretText::new(
            "{\"oauth-stale-secret\":\"OAUTH-STALE-SECRET\"}",
        )),
        access_token_expires_at_ms: Some(500),
        saved_at_ms: 10,
    }
}

fn refreshed_outcome(token: &str) -> RefreshOutcome {
    RefreshOutcome::Refreshed {
        confirmation: LoginConfirmation {
            user_id: "@alice:example.org".to_owned(),
            device_id: "DEV1".to_owned(),
            is_guest: false,
        },
        credentials: StoredCredentials {
            schema_version: CREDENTIALS_SCHEMA_VERSION,
            user_id: "@alice:example.org".to_owned(),
            device_id: "DEV1".to_owned(),
            homeserver: "https://matrix.example.org".to_owned(),
            access_token: SecretText::new(token),
            refresh_token: Some(SecretText::new("REFRESH-NEW-SECRET")),
            oauth_session_json: Some(SecretText::new(
                "{\"oauth-new-secret\":\"OAUTH-NEW-SECRET\"}",
            )),
            access_token_expires_at_ms: None,
            saved_at_ms: 1_000_000,
        },
    }
}

fn seed_locked_stale_store(paths: &ProfilePaths) -> Arc<dyn StateStore> {
    {
        let provider = Arc::new(UnlockablePassphraseKeyProvider::with_iterations(1));
        let seed = ProfileStateStore::open(paths, provider).expect("open seed store");
        seed.unlock("STORE-PASSPHRASE-SECRET-E")
            .expect("unlock seed store");
        seed.save_credentials(&stale_locked_credentials("OLD-STALE-TOKEN"))
            .expect("seed stale credentials");
    }
    let provider = Arc::new(UnlockablePassphraseKeyProvider::with_iterations(1));
    Arc::new(ProfileStateStore::open(paths, provider).expect("reopen locked store"))
}

async fn start_stale_locked_fixture(label: &str, refresh_outcomes: Vec<RefreshOutcome>) -> Fixture {
    let env = EngineEnv::new(label);
    let paths = env.paths("default");
    let inner_store = seed_locked_stale_store(&paths);
    let controlled = ControlledStore::new(inner_store);
    let store: Arc<dyn StateStore> = controlled.clone();
    let clock = Arc::new(TestClock::new(1_000_000));
    let backend = Arc::new(MockLoginBackend::new());
    for outcome in refresh_outcomes {
        backend.push_refresh(outcome);
    }
    let backend_trait: SharedBackend = backend.clone();
    let engine = Arc::new(RuntimeEngine::with_backends_and_clock(
        backend_trait,
        Arc::new(UnavailableRtcBackend),
        clock.clone(),
    ));
    let cancel = CancellationToken::new();
    let config = DaemonConfig::new(paths.clone()).expect("daemon config");
    let handle = spawn_engine_daemon(config, engine.clone(), store.clone(), cancel.clone()).await;
    let client = ready_client(&paths).await;
    Fixture {
        env,
        paths,
        clock,
        backend,
        engine,
        store,
        controlled,
        cancel,
        handle,
        client,
    }
}

async fn wait_for_condition(label: &str, mut predicate: impl FnMut() -> bool) {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    loop {
        if predicate() {
            return;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "timed out waiting for {label}"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

async fn send_legacy_login_frame(
    paths: &ProfilePaths,
    id: &str,
    user: &str,
) -> mxcat_runtime::ResponseFrame {
    // A login without passphrase and with strict_isolation omitted/false must
    // still obey the daemon's loaded strict-isolation policy. Login secrets
    // travel in the private non-JSON frame, so this uses that frame.
    let request_id = mxcat_runtime::RequestId::new(id).expect("request id");
    let request = IpcRequest::Login {
        user: user.to_owned(),
        homeserver: None,
        passphrase: None,
        strict_isolation: false,
        device_name: None,
    };
    let private =
        mxcat_runtime::PrivateRequestFrame::new(request_id, request).expect("private frame");
    let body = private.encode_body().expect("encode private login frame");
    let mut stream = tokio::net::UnixStream::connect(&paths.socket_path)
        .await
        .expect("connect raw login IPC");
    write_frame_body(&mut stream, &body)
        .await
        .expect("write private login frame");
    let response_body = read_frame_bytes(&mut stream)
        .await
        .expect("read login response");
    serde_json::from_slice(&response_body).expect("decode response frame")
}

async fn stop_fixture(fixture: Fixture) {
    fixture.cancel.cancel();
    let report = tokio::time::timeout(Duration::from_secs(3), fixture.handle)
        .await
        .expect("daemon shutdown timeout")
        .expect("daemon join")
        .expect("daemon result");
    assert_eq!(report.remaining_tasks, 0);
    assert!(wait_socket_gone(&fixture.paths).await);
}

async fn wait_socket_gone(paths: &ProfilePaths) -> bool {
    for _ in 0..200 {
        if !paths.socket_path.exists() {
            return true;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    !paths.socket_path.exists()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn device_code_login_persists_encrypted_session_and_unlock_restores() {
    let mut fixture = start_fixture("login-success").await;
    let user = "@alice:example.org";
    let passphrase = SecretText::new("STORE-PASSPHRASE-SECRET-E");
    fixture.backend.push_outcome(LoginPollOutcome::Pending);
    fixture.backend.push_outcome(LoginPollOutcome::SlowDown);
    fixture.backend.push_outcome(success_outcome(
        user,
        "DEV-NEW",
        "https://matrix.example.org:8448/base",
        "ACCESS-TOKEN-SECRET-A",
    ));

    let started = fixture
        .client
        .call(IpcRequest::Login {
            user: user.to_owned(),
            homeserver: Some("https://matrix.example.org:8448/base/".to_owned()),
            passphrase: Some(passphrase.clone()),
            strict_isolation: false,
            device_name: Some("mxcat@laptop".into()),
        })
        .await
        .expect("login start");
    let login_id = match &started {
        IpcResult::LoginStarted {
            scope_warning,
            login_id: Some(login_id),
            homeserver,
            verification_uri,
            verification_uri_complete,
            user_code,
            interval_ms,
            expires_at_ms,
            ..
        } => {
            assert_eq!(scope_warning.as_deref(), Some(mxcat_runtime::SCOPE_WARNING));
            assert_eq!(
                homeserver.as_deref(),
                Some("https://matrix.example.org:8448/base")
            );
            assert_eq!(
                verification_uri.as_deref(),
                Some("https://verify.example/device")
            );
            assert!(verification_uri_complete.is_some());
            assert_eq!(user_code.as_deref(), Some("ABCD-1234"));
            assert_eq!(*interval_ms, Some(1_000));
            assert_eq!(*expires_at_ms, Some(1_060_000));
            login_id.clone()
        }
        other => panic!("expected LoginStarted, got {other:?}"),
    };
    let started_json = serde_json::to_string(&started).expect("json");
    for secret in [
        "STORE-PASSPHRASE-SECRET-E",
        "ACCESS-TOKEN-SECRET-A",
        "REFRESH-SECRET-TOKEN-B",
        "OAUTH-SESSION-SECRET-C",
    ] {
        assert!(!started_json.contains(secret), "secret leaked: {secret}");
        assert!(!format!("{started:?}").contains(secret));
    }
    {
        let guard = fixture.backend.state.lock().unwrap();
        let recorded = guard.start_requests.last().unwrap();
        assert_eq!(recorded.user, user);
        assert_eq!(
            recorded.homeserver.as_deref(),
            Some("https://matrix.example.org:8448/base")
        );
        assert!(recorded.passphrase_present);
        assert_eq!(recorded.passphrase_len, passphrase.expose().len());
        assert!(recorded.state_dir_present);
        assert_eq!(recorded.device_name.as_deref(), Some("mxcat@laptop"));
    }

    // Polling before the interval returns a wait instruction without backend IO.
    let early = fixture
        .client
        .call(IpcRequest::LoginPoll {
            login_id: login_id.clone(),
        })
        .await
        .expect("early poll");
    match early {
        IpcResult::LoginPending {
            next_poll_at_ms,
            interval_ms,
            ..
        } => {
            assert_eq!(next_poll_at_ms, 1_001_000);
            assert_eq!(interval_ms, 1_000);
        }
        other => panic!("expected LoginPending, got {other:?}"),
    }
    assert_eq!(fixture.backend.state.lock().unwrap().poll_calls, 0);

    fixture.clock.advance(1_000);
    match fixture
        .client
        .call(IpcRequest::LoginPoll {
            login_id: login_id.clone(),
        })
        .await
        .expect("pending poll")
    {
        IpcResult::LoginPending {
            next_poll_at_ms,
            interval_ms,
            ..
        } => {
            assert_eq!(next_poll_at_ms, 1_002_000);
            assert_eq!(interval_ms, 1_000);
        }
        other => panic!("expected LoginPending, got {other:?}"),
    }
    assert_eq!(fixture.backend.state.lock().unwrap().poll_calls, 1);

    fixture.clock.advance(1_000);
    match fixture
        .client
        .call(IpcRequest::LoginPoll {
            login_id: login_id.clone(),
        })
        .await
        .expect("slow_down poll")
    {
        IpcResult::LoginPending {
            next_poll_at_ms,
            interval_ms,
            ..
        } => {
            assert_eq!(interval_ms, 6_000);
            assert_eq!(next_poll_at_ms, 1_008_000);
        }
        other => panic!("expected LoginPending after slow_down, got {other:?}"),
    }
    assert_eq!(fixture.backend.state.lock().unwrap().poll_calls, 2);

    fixture.clock.advance(6_000);
    let completed = fixture
        .client
        .call(IpcRequest::LoginPoll { login_id })
        .await
        .expect("login completion");
    match &completed {
        IpcResult::LoginCompleted {
            user: completed_user,
            device,
            homeserver,
            state,
            ..
        } => {
            assert_eq!(completed_user, user);
            assert_eq!(device, "DEV-NEW");
            assert_eq!(homeserver, "https://matrix.example.org:8448/base");
            assert_eq!(state, "complete");
        }
        other => panic!("expected LoginCompleted, got {other:?}"),
    }
    let completed_json = serde_json::to_string(&completed).expect("json");
    for secret in [
        "STORE-PASSPHRASE-SECRET-E",
        "ACCESS-TOKEN-SECRET-A",
        "REFRESH-SECRET-TOKEN-B",
        "OAUTH-SESSION-SECRET-C",
    ] {
        assert!(!completed_json.contains(secret));
    }
    assert_eq!(fixture.backend.state.lock().unwrap().poll_calls, 3);

    let paths = fixture.paths.clone();
    let state_dir = paths.profile_state_dir.clone();
    let store_for_check = ProfileStateStore::open(
        &paths,
        Arc::new(UnlockablePassphraseKeyProvider::with_iterations(1)),
    )
    .expect("reopen store");
    assert!(store_for_check.is_locked());
    assert!(
        store_for_check
            .load_credentials()
            .expect("locked read")
            .is_none()
    );
    assert_eq!(
        store_for_check.unlock("WRONG-PASSPHRASE"),
        Err(mxcat_runtime::StoreError::UnlockFailed)
    );
    assert!(store_for_check.is_locked());
    store_for_check
        .unlock("STORE-PASSPHRASE-SECRET-E")
        .expect("correct passphrase");
    let credentials = store_for_check
        .load_credentials()
        .expect("load credentials")
        .expect("stored credentials");
    assert_eq!(credentials.schema_version, CREDENTIALS_SCHEMA_VERSION);
    assert_eq!(credentials.user_id, user);
    assert_eq!(credentials.device_id, "DEV-NEW");
    assert_eq!(
        credentials.homeserver,
        "https://matrix.example.org:8448/base"
    );
    assert_eq!(credentials.access_token.expose(), "ACCESS-TOKEN-SECRET-A");
    assert_eq!(
        credentials
            .refresh_token
            .as_ref()
            .map(|token| token.expose()),
        Some("REFRESH-SECRET-TOKEN-B")
    );
    assert!(credentials.has_oauth_session());
    assert_eq!(
        credentials
            .oauth_session_json
            .as_ref()
            .map(|session| session.expose()),
        Some("{\"oauth-session-secret\":\"OAUTH-SESSION-SECRET-C\"}")
    );
    assert_private_permissions(&state_dir);
    scan_tree_for_secrets(
        &state_dir,
        &[
            "STORE-PASSPHRASE-SECRET-E",
            "ACCESS-TOKEN-SECRET-A",
            "REFRESH-SECRET-TOKEN-B",
            "OAUTH-SESSION-SECRET-C",
        ],
    );

    // Profile isolation: another profile cannot see this profile's credentials.
    let other_paths = fixture.env.paths("other");
    let other_store = ProfileStateStore::open(
        &other_paths,
        Arc::new(UnlockablePassphraseKeyProvider::with_iterations(1)),
    )
    .expect("other store");
    assert_ne!(other_paths.profile_state_dir, paths.profile_state_dir);
    assert!(!other_store.is_locked());
    assert!(
        other_store
            .load_credentials()
            .expect("other read")
            .is_none()
    );

    // Restart: locked credentials do not block daemon startup; unlock restores
    // the live backend without copying any token.
    let env = fixture.env;
    let paths = fixture.paths;
    fixture.cancel.cancel();
    let report = fixture.handle.await.expect("join").expect("report");
    assert_eq!(report.remaining_tasks, 0);
    assert!(wait_socket_gone(&paths).await);

    let provider = Arc::new(UnlockablePassphraseKeyProvider::with_iterations(1));
    let store_impl = ProfileStateStore::open(&paths, provider).expect("reopen store");
    let store: Arc<dyn StateStore> = Arc::new(store_impl);
    let clock = Arc::new(TestClock::new(2_000_000));
    let backend = Arc::new(MockLoginBackend::new());
    let backend_trait: SharedBackend = backend.clone();
    let engine = Arc::new(RuntimeEngine::with_backends_and_clock(
        backend_trait,
        Arc::new(UnavailableRtcBackend),
        clock,
    ));
    let cancel = CancellationToken::new();
    let config = DaemonConfig::new(paths.clone()).expect("restart config");
    let handle = spawn_engine_daemon(config, engine, store, cancel.clone()).await;
    let mut client = ready_client(&paths).await;

    let locked = client
        .call(IpcRequest::Devices)
        .await
        .expect_err("locked store must fail closed");
    assert_eq!(locked.code, "STORE_LOCKED");
    assert_eq!(locked.exit_code(), 3);

    let ice = IcePolicyWire {
        stun: Vec::new(),
        no_stun: true,
        turn: TurnModeWire::Off,
        relay_only: false,
        ip_family: IpFamilyWire::Auto,
        network_consent: false,
    };
    let listen_request = ListenRequest {
        name: "foo".into(),
        target: "127.0.0.1:4096".into(),
        mode: ListenerModeWire::Exclusive,
        max_clients: None,
        heartbeat_ms: 100,
        timeout_ms: 300,
        handshake_timeout_ms: 500,
        ice: ice.clone(),
    };
    let connect_request = ConnectRequest {
        name: "foo".into(),
        bind: None,
        interface: None,
        port: Some(18080),
        allow_from: Vec::new(),
        device: None,
        wait_ms: 0,
        discovery_timeout_ms: 50,
        ice: ice.clone(),
    };
    for request in [
        IpcRequest::Listen {
            job: listen_request.clone(),
        },
        IpcRequest::Connect {
            job: connect_request.clone(),
        },
        IpcRequest::Discover {
            name: None,
            discovery_timeout_ms: Some(50),
        },
    ] {
        let error = client
            .call(request)
            .await
            .expect_err("direct listen/connect/discover must return STORE_LOCKED");
        assert_eq!(error.code, "STORE_LOCKED");
        assert_eq!(error.exit_code(), 3);
    }

    let wrong = client
        .call(IpcRequest::Unlock {
            passphrase: SecretText::new("WRONG-PASSPHRASE"),
        })
        .await
        .expect_err("wrong passphrase");
    assert_eq!(wrong.code, "STORE_UNLOCK_FAILED");
    assert_eq!(wrong.exit_code(), 3);
    assert!(
        client
            .call(IpcRequest::Devices)
            .await
            .expect_err("still locked")
            .code
            == "STORE_LOCKED"
    );

    let unlocked = client
        .call(IpcRequest::Unlock {
            passphrase: SecretText::new("STORE-PASSPHRASE-SECRET-E"),
        })
        .await
        .expect("unlock");
    match &unlocked {
        IpcResult::Unlocked {
            user: Some(restored_user),
            device: Some(restored_device),
            homeserver: Some(restored_homeserver),
        } => {
            assert_eq!(restored_user, user);
            assert_eq!(restored_device, "DEV-NEW");
            assert_eq!(restored_homeserver, "https://matrix.example.org:8448/base");
        }
        other => panic!("expected Unlocked, got {other:?}"),
    }
    {
        let guard = backend.state.lock().unwrap();
        assert_eq!(guard.restore_requests.len(), 1);
        let restore = &guard.restore_requests[0];
        assert_eq!(restore.user, user);
        assert_eq!(restore.device, "DEV-NEW");
        assert_eq!(restore.homeserver, "https://matrix.example.org:8448/base");
        assert!(restore.has_oauth);
        assert!(restore.passphrase_present);
        assert!(restore.state_dir_present);
    }
    let devices = client
        .call(IpcRequest::Devices)
        .await
        .expect("devices after unlock");
    match devices {
        IpcResult::Devices { devices } => {
            assert_eq!(devices.len(), 1);
            assert_eq!(devices[0].device_id, "DEV-NEW");
            assert!(devices[0].verified);
        }
        other => panic!("expected Devices, got {other:?}"),
    }
    let listened = client
        .call(IpcRequest::Listen {
            job: listen_request,
        })
        .await
        .expect("listen works after unlock");
    assert!(matches!(listened, IpcResult::JobAccepted { .. }));
    match client
        .call(IpcRequest::Discover {
            name: None,
            discovery_timeout_ms: Some(50),
        })
        .await
        .expect("discover works after unlock")
    {
        IpcResult::Discovered { .. } => {}
        other => panic!("expected Discovered, got {other:?}"),
    }
    match client
        .call(IpcRequest::Connect {
            job: connect_request,
        })
        .await
    {
        Ok(_) => {}
        Err(error) => assert!(
            !matches!(error.code.as_str(), "STORE_LOCKED" | "LOGIN_REQUIRED"),
            "connect after unlock must not be locked/login-gated: {error:?}"
        ),
    }
    let _ = client
        .call(IpcRequest::Stop {
            selector: mxcat_runtime::StopSelectorWire::Name { name: "foo".into() },
        })
        .await;
    let unlocked_json = serde_json::to_string(&unlocked).expect("json");
    assert!(!unlocked_json.contains("STORE-PASSPHRASE-SECRET-E"));
    assert!(!unlocked_json.contains("ACCESS-TOKEN-SECRET-A"));

    cancel.cancel();
    let _ = tokio::time::timeout(Duration::from_secs(3), handle).await;
    let _ = env;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn acknowledged_login_flow_survives_owner_connection_disconnect() {
    let mut fixture = start_fixture("login-disconnect").await;
    let user = "@alice:example.org";
    let passphrase = Some(SecretText::new("STORE-PASSPHRASE-SECRET-E"));
    let mut owner = IpcClient::connect(&fixture.paths.socket_path)
        .await
        .expect("connect owning client");
    let started = owner
        .call(IpcRequest::Login {
            user: user.to_owned(),
            homeserver: None,
            passphrase,
            strict_isolation: false,
            device_name: None,
        })
        .await
        .expect("start login");
    let login_id = match started {
        IpcResult::LoginStarted {
            login_id: Some(id), ..
        } => id,
        other => panic!("expected LoginStarted, got {other:?}"),
    };
    let cancels_before = fixture.backend.cancel_calls();
    let connections_before = fixture.engine.connection_closed_count();
    drop(owner);
    wait_for_condition("owner connection disconnect cleanup", || {
        fixture.engine.connection_closed_count() > connections_before
    })
    .await;
    assert_eq!(
        fixture.backend.cancel_calls(),
        cancels_before,
        "acknowledged flow must not be cancelled by start-connection disconnect"
    );
    fixture.clock.advance(1_000);
    match fixture
        .client
        .call(IpcRequest::LoginPoll {
            login_id: login_id.clone(),
        })
        .await
        .expect("acknowledged flow remains pollable")
    {
        IpcResult::LoginPending { .. } => {}
        other => panic!("expected LoginPending, got {other:?}"),
    }
    let cancelled = fixture
        .client
        .call(IpcRequest::LoginCancel {
            login_id: login_id.clone(),
        })
        .await
        .expect("explicit cancel");
    assert!(matches!(cancelled, IpcResult::LoginCancelled { .. }));
    stop_fixture(fixture).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn login_cancel_distinguishes_not_pending_from_cancelled_flow() {
    let mut fixture = start_fixture("login-cancel-not-pending").await;
    let missing = fixture
        .client
        .call(IpcRequest::LoginCancel {
            login_id: "login-missing".into(),
        })
        .await
        .expect("cancel absent flow");
    assert!(
        matches!(&missing, IpcResult::LoginNotPending { .. }),
        "absent flow must not report cancellation: {missing:?}"
    );

    let user = "@alice:example.org";
    fixture.backend.push_outcome(success_outcome(
        user,
        "DEV-NEW",
        "https://matrix.example.org",
        "ACCESS-TOKEN-SECRET-A",
    ));
    let started = fixture
        .client
        .call(IpcRequest::Login {
            user: user.to_owned(),
            homeserver: None,
            passphrase: Some(SecretText::new("STORE-PASSPHRASE-SECRET-E")),
            strict_isolation: false,
            device_name: None,
        })
        .await
        .expect("start login");
    let login_id = match started {
        IpcResult::LoginStarted {
            login_id: Some(login_id),
            ..
        } => login_id,
        other => panic!("expected LoginStarted, got {other:?}"),
    };
    fixture.clock.advance(1_000);
    let completed = fixture
        .client
        .call(IpcRequest::LoginPoll {
            login_id: login_id.clone(),
        })
        .await
        .expect("complete login");
    assert!(matches!(completed, IpcResult::LoginCompleted { .. }));
    let after_completion = fixture
        .client
        .call(IpcRequest::LoginCancel { login_id })
        .await
        .expect("cancel completed flow");
    assert!(
        matches!(&after_completion, IpcResult::LoginNotPending { .. }),
        "completed flow must not report cancellation: {after_completion:?}"
    );
    stop_fixture(fixture).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn disconnect_during_login_start_leaves_no_pending_flow() {
    let mut fixture = start_fixture("login-start-disconnect").await;
    let user = "@alice:example.org";
    let passphrase = Some(SecretText::new("STORE-PASSPHRASE-SECRET-E"));
    let block = fixture.backend.block_next_start_login();
    let mut owner = IpcClient::connect(&fixture.paths.socket_path)
        .await
        .expect("connect owning client");
    let call_task = tokio::spawn(async move {
        let _ = owner
            .call(IpcRequest::Login {
                user: user.to_owned(),
                homeserver: None,
                passphrase,
                strict_isolation: false,
                device_name: None,
            })
            .await;
    });
    assert!(
        block.wait_entered(Duration::from_secs(3)).await,
        "start_login was not entered"
    );
    call_task.abort();
    let _ = call_task.await;
    block.release();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    loop {
        match fixture
            .client
            .call(IpcRequest::LoginPoll {
                login_id: "any".into(),
            })
            .await
        {
            Err(error) if error.code == "NOT_FOUND" => break,
            Ok(_) => {}
            Err(error) => panic!("unexpected poll error: {error}"),
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "timed out waiting for disconnected login start cleanup"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    stop_fixture(fixture).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn device_code_denial_expiry_cancel_and_mismatch_leave_no_session() {
    let mut fixture = start_fixture("login-failures").await;
    let user = "@alice:example.org";
    let passphrase = Some(SecretText::new("STORE-PASSPHRASE"));

    // Denial.
    fixture.backend.push_outcome(LoginPollOutcome::AccessDenied);
    let denied_start = fixture
        .client
        .call(IpcRequest::Login {
            user: user.to_owned(),
            homeserver: None,
            passphrase: passphrase.clone(),
            strict_isolation: false,
            device_name: None,
        })
        .await
        .expect("start denied login");
    let denied_id = match denied_start {
        IpcResult::LoginStarted {
            login_id: Some(id), ..
        } => id,
        other => panic!("expected LoginStarted, got {other:?}"),
    };
    fixture.clock.advance(1_000);
    let error = fixture
        .client
        .call(IpcRequest::LoginPoll {
            login_id: denied_id,
        })
        .await
        .expect_err("denied login");
    assert_eq!(error.code, "LOGIN_DENIED");
    assert_eq!(error.exit_code(), 10);
    assert!(fixture.store.load_credentials().unwrap().is_none());
    let cancels_after_denial = fixture.backend.state.lock().unwrap().cancel_calls;
    assert!(cancels_after_denial >= 1);

    // Expired token response.
    fixture.backend.push_outcome(LoginPollOutcome::ExpiredToken);
    let expired_start = fixture
        .client
        .call(IpcRequest::Login {
            user: user.to_owned(),
            homeserver: None,
            passphrase: passphrase.clone(),
            strict_isolation: false,
            device_name: None,
        })
        .await
        .expect("start expired login");
    let expired_id = match expired_start {
        IpcResult::LoginStarted {
            login_id: Some(id), ..
        } => id,
        other => panic!("expected LoginStarted, got {other:?}"),
    };
    fixture.clock.advance(1_000);
    let error = fixture
        .client
        .call(IpcRequest::LoginPoll {
            login_id: expired_id,
        })
        .await
        .expect_err("expired token");
    assert_eq!(error.code, "LOGIN_EXPIRED");
    assert_eq!(error.exit_code(), 3);
    assert!(fixture.store.load_credentials().unwrap().is_none());

    // Local expiry before any poll.
    fixture.backend.set_start_expires_ms(5_000);
    let expiry_start = fixture
        .client
        .call(IpcRequest::Login {
            user: user.to_owned(),
            homeserver: None,
            passphrase: passphrase.clone(),
            strict_isolation: false,
            device_name: None,
        })
        .await
        .expect("start expiring login");
    let expiry_id = match expiry_start {
        IpcResult::LoginStarted {
            login_id: Some(id), ..
        } => id,
        other => panic!("expected LoginStarted, got {other:?}"),
    };
    fixture.clock.advance(5_000);
    let error = fixture
        .client
        .call(IpcRequest::LoginPoll {
            login_id: expiry_id,
        })
        .await
        .expect_err("expired flow");
    assert_eq!(error.code, "LOGIN_EXPIRED");
    assert_eq!(error.exit_code(), 3);
    assert!(fixture.store.load_credentials().unwrap().is_none());

    // Explicit cancel.
    let cancel_start = fixture
        .client
        .call(IpcRequest::Login {
            user: user.to_owned(),
            homeserver: None,
            passphrase: passphrase.clone(),
            strict_isolation: false,
            device_name: None,
        })
        .await
        .expect("start cancellable login");
    let cancel_id = match cancel_start {
        IpcResult::LoginStarted {
            login_id: Some(id), ..
        } => id,
        other => panic!("expected LoginStarted, got {other:?}"),
    };
    let cancelled = fixture
        .client
        .call(IpcRequest::LoginCancel {
            login_id: cancel_id.clone(),
        })
        .await
        .expect("cancel login");
    assert!(matches!(cancelled, IpcResult::LoginCancelled { .. }));
    assert!(fixture.store.load_credentials().unwrap().is_none());

    // Mismatched account.
    fixture.backend.push_outcome(success_outcome(
        "@mallory:example.org",
        "DEV-NEW",
        "https://matrix.example.org",
        "MISMATCH-TOKEN",
    ));
    let mismatch_start = fixture
        .client
        .call(IpcRequest::Login {
            user: user.to_owned(),
            homeserver: None,
            passphrase: passphrase.clone(),
            strict_isolation: false,
            device_name: None,
        })
        .await
        .expect("start mismatch login");
    let mismatch_id = match mismatch_start {
        IpcResult::LoginStarted {
            login_id: Some(id), ..
        } => id,
        other => panic!("expected LoginStarted, got {other:?}"),
    };
    fixture.clock.advance(1_000);
    let error = fixture
        .client
        .call(IpcRequest::LoginPoll {
            login_id: mismatch_id,
        })
        .await
        .expect_err("mismatched account");
    assert_eq!(error.code, "LOGIN_ACCOUNT_MISMATCH");
    assert_eq!(error.exit_code(), 10);
    assert!(fixture.store.load_credentials().unwrap().is_none());

    // Mismatched device id.
    fixture.backend.push_outcome(success_outcome(
        user,
        "WRONG-DEVICE",
        "https://matrix.example.org",
        "MISMATCH-TOKEN",
    ));
    let device_start = fixture
        .client
        .call(IpcRequest::Login {
            user: user.to_owned(),
            homeserver: None,
            passphrase: passphrase.clone(),
            strict_isolation: false,
            device_name: None,
        })
        .await
        .expect("start device mismatch login");
    let device_id = match device_start {
        IpcResult::LoginStarted {
            login_id: Some(id), ..
        } => id,
        other => panic!("expected LoginStarted, got {other:?}"),
    };
    fixture.clock.advance(1_000);
    let error = fixture
        .client
        .call(IpcRequest::LoginPoll {
            login_id: device_id,
        })
        .await
        .expect_err("mismatched device");
    assert_eq!(error.code, "LOGIN_ACCOUNT_MISMATCH");
    assert!(fixture.store.load_credentials().unwrap().is_none());

    // Guest account is rejected.
    fixture.backend.push_outcome(LoginPollOutcome::Success {
        confirmation: LoginConfirmation {
            user_id: user.to_owned(),
            device_id: "DEV-NEW".to_owned(),
            is_guest: true,
        },
        credentials: StoredCredentials {
            schema_version: CREDENTIALS_SCHEMA_VERSION,
            user_id: user.to_owned(),
            device_id: "DEV-NEW".to_owned(),
            homeserver: "https://matrix.example.org".to_owned(),
            access_token: SecretText::new("GUEST-TOKEN"),
            refresh_token: None,
            oauth_session_json: Some(SecretText::new("{\"guest\":true}")),
            access_token_expires_at_ms: None,
            saved_at_ms: 0,
        },
        session: InstalledSession {
            identity: OwnIdentity {
                user_id: user.to_owned(),
                device_id: "DEV-NEW".to_owned(),
                device_key: Some("curve-key-DEV-NEW".to_owned()),
            },
            generation: 0,
        },
    });
    let guest_start = fixture
        .client
        .call(IpcRequest::Login {
            user: user.to_owned(),
            homeserver: None,
            passphrase: passphrase.clone(),
            strict_isolation: false,
            device_name: None,
        })
        .await
        .expect("start guest login");
    let guest_id = match guest_start {
        IpcResult::LoginStarted {
            login_id: Some(id), ..
        } => id,
        other => panic!("expected LoginStarted, got {other:?}"),
    };
    fixture.clock.advance(1_000);
    let error = fixture
        .client
        .call(IpcRequest::LoginPoll { login_id: guest_id })
        .await
        .expect_err("guest login");
    assert_eq!(error.code, "LOGIN_ACCOUNT_MISMATCH");
    assert!(fixture.store.load_credentials().unwrap().is_none());

    stop_fixture(fixture).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn explicit_homeserver_validation_and_default_well_known() {
    let mut fixture = start_fixture("homeserver").await;
    let user = "@alice:example.org";
    for invalid in [
        "http://matrix.example.org",
        "https://user:pass@matrix.example.org",
        "https://matrix.example.org/?query=1",
        "https://matrix.example.org/#fragment",
        "https://",
        "not-a-url",
        "https://matrix.example.org/with space",
        "https://evil.example.com",
        "https://notexample.org",
        "https://example.org.evil.com",
        "https://matrix.example.org:0",
    ] {
        let error = fixture
            .client
            .call(IpcRequest::Login {
                user: user.to_owned(),
                homeserver: Some(invalid.to_owned()),
                passphrase: Some(SecretText::new("pass")),
                strict_isolation: false,
                device_name: None,
            })
            .await
            .expect_err("invalid homeserver");
        assert_eq!(error.code, "INVALID_REQUEST", "input {invalid}");
        assert_eq!(error.exit_code(), 2);
    }
    assert!(
        fixture
            .backend
            .state
            .lock()
            .unwrap()
            .start_requests
            .is_empty()
    );

    let started = fixture
        .client
        .call(IpcRequest::Login {
            user: user.to_owned(),
            homeserver: Some("https://matrix.example.org:8448/base/".to_owned()),
            passphrase: Some(SecretText::new("pass")),
            strict_isolation: false,
            device_name: None,
        })
        .await
        .expect("valid explicit homeserver");
    let started_json = serde_json::to_string(&started).expect("json");
    assert!(!started_json.contains("pass"));
    assert!(!format!("{started:?}").contains("pass"));
    match &started {
        IpcResult::LoginStarted {
            login_id: Some(id),
            homeserver,
            ..
        } => {
            assert_eq!(
                homeserver.as_deref(),
                Some("https://matrix.example.org:8448/base")
            );
            let _ = fixture
                .client
                .call(IpcRequest::LoginCancel {
                    login_id: id.clone(),
                })
                .await
                .expect("cancel explicit login");
        }
        other => panic!("expected LoginStarted, got {other:?}"),
    }
    {
        let guard = fixture.backend.state.lock().unwrap();
        assert_eq!(guard.start_requests.len(), 1);
        assert_eq!(
            guard.start_requests[0].homeserver.as_deref(),
            Some("https://matrix.example.org:8448/base")
        );
        assert!(guard.start_requests[0].passphrase_present);
    }

    let default_start = fixture
        .client
        .call(IpcRequest::Login {
            user: user.to_owned(),
            homeserver: None,
            passphrase: Some(SecretText::new("pass")),
            strict_isolation: false,
            device_name: None,
        })
        .await
        .expect("default well-known login");
    match &default_start {
        IpcResult::LoginStarted {
            login_id: Some(id),
            homeserver,
            ..
        } => {
            assert_eq!(homeserver.as_deref(), Some("https://matrix.example.org"));
            let _ = fixture
                .client
                .call(IpcRequest::LoginCancel {
                    login_id: id.clone(),
                })
                .await
                .expect("cancel default login");
        }
        other => panic!("expected LoginStarted, got {other:?}"),
    }
    {
        let guard = fixture.backend.state.lock().unwrap();
        assert_eq!(guard.start_requests.len(), 2);
        assert_eq!(guard.start_requests[1].homeserver, None);
    }
    stop_fixture(fixture).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn login_ipc_requires_protocol_version_and_capability_feature() {
    let fixture = start_fixture("login-ipc").await;
    let socket_path = fixture.paths.socket_path.clone();
    let mut stream = tokio::net::UnixStream::connect(&socket_path)
        .await
        .expect("connect raw");
    let frame = mxcat_runtime::RequestFrame {
        protocol: 1,
        id: mxcat_runtime::RequestId::new("missing-feature").unwrap(),
        required_features: Vec::new(),
        request: IpcRequest::ApproverList,
    };
    write_frame_body(&mut stream, &serde_json::to_vec(&frame).unwrap())
        .await
        .unwrap();
    let body = read_frame_bytes(&mut stream).await.expect("response");
    let response: mxcat_runtime::ResponseFrame = serde_json::from_slice(&body).unwrap();
    match response.response {
        mxcat_runtime::IpcResponse::Error { error } => {
            assert_eq!(error.code, "MISSING_REQUIRED_FEATURE");
            assert_eq!(error.exit_code(), 10);
        }
        other => panic!("expected error, got {other:?}"),
    }

    let mut stream = tokio::net::UnixStream::connect(&socket_path)
        .await
        .expect("connect raw version");
    let frame = mxcat_runtime::RequestFrame {
        protocol: 2,
        id: mxcat_runtime::RequestId::new("wrong-version").unwrap(),
        required_features: Vec::new(),
        request: IpcRequest::ApproverList,
    };
    write_frame_body(&mut stream, &serde_json::to_vec(&frame).unwrap())
        .await
        .unwrap();
    let body = read_frame_bytes(&mut stream)
        .await
        .expect("version response");
    let response: mxcat_runtime::ResponseFrame = serde_json::from_slice(&body).unwrap();
    match response.response {
        mxcat_runtime::IpcResponse::Error { error } => {
            assert_eq!(error.code, "IPC_VERSION_MISMATCH");
            assert_eq!(error.exit_code(), 10);
        }
        other => panic!("expected error, got {other:?}"),
    }
    assert!(
        fixture
            .backend
            .state
            .lock()
            .unwrap()
            .start_requests
            .is_empty()
    );
    stop_fixture(fixture).await;
}

fn refreshed_credentials(token: &str, saved_at_ms: u64) -> StoredCredentials {
    StoredCredentials {
        schema_version: CREDENTIALS_SCHEMA_VERSION,
        user_id: "@alice:example.org".to_owned(),
        device_id: "DEV1".to_owned(),
        homeserver: "https://matrix.example.org".to_owned(),
        access_token: SecretText::new(token),
        refresh_token: Some(SecretText::new("REFRESH-TOKEN")),
        oauth_session_json: Some(SecretText::new("{\"session\":\"seeded\"}")),
        access_token_expires_at_ms: None,
        saved_at_ms,
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn refresh_single_owner_and_terminal_revocation() {
    let env = EngineEnv::new("refresh");
    let paths = env.paths("default");
    let provider = Arc::new(UnlockablePassphraseKeyProvider::with_iterations(1));
    let store_impl = ProfileStateStore::open(&paths, provider).expect("open store");
    store_impl.unlock("passphrase").expect("unlock new store");
    store_impl
        .save_credentials(&refreshed_credentials("OLD-TOKEN", 10))
        .expect("seed credentials");
    let store: Arc<dyn StateStore> = Arc::new(store_impl);
    let clock = Arc::new(TestClock::new(500_000));
    let backend = Arc::new(MockLoginBackend::new());
    backend.push_refresh(RefreshOutcome::Transient {
        message: "temporary outage".into(),
    });
    backend.push_refresh(RefreshOutcome::Refreshed {
        confirmation: LoginConfirmation {
            user_id: "@alice:example.org".into(),
            device_id: "DEV1".into(),
            is_guest: false,
        },
        credentials: refreshed_credentials("NEW-TOKEN", 20),
    });
    backend.push_refresh(RefreshOutcome::Terminal {
        message: "oauth grant revoked".into(),
    });
    let backend_trait: SharedBackend = backend.clone();
    let engine = Arc::new(RuntimeEngine::with_backends_and_clock(
        backend_trait,
        Arc::new(UnavailableRtcBackend),
        clock,
    ));
    let cancel = CancellationToken::new();
    let config = DaemonConfig::new(paths.clone()).expect("config");
    let handle = spawn_engine_daemon(config, engine.clone(), store.clone(), cancel.clone()).await;
    let _client = ready_client(&paths).await;
    assert_eq!(backend.state.lock().unwrap().restore_requests.len(), 1);

    let ctx = EngineContext {
        profile: "default".into(),
        paths: paths.clone(),
        store: store.clone(),
        connection_id: 1,
        peer_uid: 1000,
        strict_isolation: false,
        local_test_harness: false,
    };

    // Transient failure keeps stored credentials.
    let error = engine
        .refresh_session(&ctx)
        .await
        .expect_err("transient refresh");
    assert!(matches!(error, EngineError::Network(_)));
    assert_eq!(
        store
            .load_credentials()
            .unwrap()
            .unwrap()
            .access_token
            .expose(),
        "OLD-TOKEN"
    );

    // Two concurrent callers with the same observed generation cause exactly
    // one backend refresh call.
    let block = backend.block_next_refresh_session();
    let engine_a = engine.clone();
    let engine_b = engine.clone();
    let ctx_a = ctx.clone();
    let ctx_b = ctx.clone();
    let first = tokio::spawn(async move { engine_a.refresh_session(&ctx_a).await });
    assert!(
        block.wait_entered(Duration::from_secs(3)).await,
        "first refresh caller must reach the backend before the second joins"
    );
    let second = tokio::spawn(async move { engine_b.refresh_session(&ctx_b).await });
    assert!(
        engine
            .wait_for_auth_refresh_waiters(1, Duration::from_secs(3))
            .await,
        "second refresh caller must wait on the in-flight refresh owner"
    );
    assert_eq!(engine.auth_refresh_waiters(), 1);
    block.release();
    let (result_a, result_b) = tokio::join!(first, second);
    let creds_a = result_a.unwrap().expect("refresh a");
    let creds_b = result_b.unwrap().expect("refresh b");
    assert_eq!(backend.state.lock().unwrap().refresh_calls, 2);
    assert_eq!(creds_a.access_token.expose(), "NEW-TOKEN");
    assert_eq!(creds_b.access_token.expose(), "NEW-TOKEN");
    assert_eq!(
        store
            .load_credentials()
            .unwrap()
            .unwrap()
            .access_token
            .expose(),
        "NEW-TOKEN"
    );
    scan_tree_for_secrets(&paths.profile_state_dir, &["NEW-TOKEN", "OLD-TOKEN"]);

    // Terminal revocation deletes stored credentials and requires re-login.
    let error = engine
        .refresh_session(&ctx)
        .await
        .expect_err("terminal refresh");
    assert!(matches!(error, EngineError::LoginRequired(_)));
    assert!(store.load_credentials().unwrap().is_none());
    assert!(backend.state.lock().unwrap().live_identity.is_none());
    let error = engine
        .refresh_session(&ctx)
        .await
        .expect_err("refresh after revocation");
    assert!(matches!(error, EngineError::LoginRequired(_)));

    cancel.cancel();
    let _ = tokio::time::timeout(Duration::from_secs(3), handle).await;
    let _ = env;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn stale_revocation_marker_without_credentials_allows_fresh_login_and_clears_marker() {
    let env = EngineEnv::new("stale-marker-login");
    let paths = env.paths("default");
    let state_dir = paths.profile_state_dir.clone();
    let provider = Arc::new(UnlockablePassphraseKeyProvider::with_iterations(1));
    let store_impl = ProfileStateStore::open(&paths, provider).expect("open store");
    store_impl.unlock("passphrase").expect("unlock store");
    store_impl
        .save_credentials(&refreshed_credentials("STALE-REVOKED-TOKEN", 10))
        .expect("seed credentials");
    store_impl.delete_credentials().expect("delete credentials");
    store_impl
        .mark_credentials_revoked("stale marker after credential delete")
        .expect("write stale marker");
    let marker_path = state_dir.join("credentials.revoked");
    assert!(!state_dir.join("credentials.enc").exists());
    assert_eq!(
        fs::symlink_metadata(&marker_path)
            .expect("marker metadata")
            .permissions()
            .mode()
            & 0o777,
        0o600
    );
    let marker_bytes = fs::read(&marker_path).expect("read marker");
    assert!(
        !marker_bytes
            .windows("STALE-REVOKED-TOKEN".len())
            .any(|window| window == b"STALE-REVOKED-TOKEN")
    );

    let inner: Arc<dyn StateStore> = Arc::new(store_impl);
    let clock = Arc::new(TestClock::new(1_000_000));
    let backend = Arc::new(MockLoginBackend::new());
    let backend_trait: SharedBackend = backend.clone();
    let engine = Arc::new(RuntimeEngine::with_backends_and_clock(
        backend_trait.clone(),
        Arc::new(UnavailableRtcBackend),
        clock.clone(),
    ));
    let cancel = CancellationToken::new();
    let handle = spawn_engine_daemon(
        DaemonConfig::new(paths.clone()).expect("daemon config"),
        engine,
        inner.clone(),
        cancel.clone(),
    )
    .await;
    let mut client = ready_client(&paths).await;
    assert!(
        inner.credentials_revoked_reason().unwrap().is_none(),
        "startup must clear a stale marker when credentials.enc is absent"
    );
    assert!(!marker_path.exists());
    assert!(inner.load_credentials().unwrap().is_none());
    assert!(
        backend.state.lock().unwrap().restore_requests.is_empty(),
        "revoked credentials must never be restored"
    );

    // Recreate a stale marker while the daemon is running. Fresh authenticated
    // login must clear it and replace credentials without restoring revoked ones.
    inner
        .mark_credentials_revoked("stale marker during runtime")
        .expect("write runtime stale marker");
    backend.push_outcome(success_outcome(
        "@alice:example.org",
        "DEV-NEW",
        "https://matrix.example.org",
        "FRESH-ACCESS-TOKEN",
    ));
    let user = "@alice:example.org";
    let started = client
        .call(IpcRequest::Login {
            user: user.to_owned(),
            homeserver: None,
            passphrase: Some(SecretText::new("STORE-PASSPHRASE-SECRET-E")),
            strict_isolation: false,
            device_name: None,
        })
        .await
        .expect("fresh login start");
    let login_id = match started {
        IpcResult::LoginStarted {
            login_id: Some(login_id),
            ..
        } => login_id,
        other => panic!("expected LoginStarted, got {other:?}"),
    };
    clock.advance(1_000);
    let completed = client
        .call(IpcRequest::LoginPoll { login_id })
        .await
        .expect("fresh login completion");
    assert!(matches!(completed, IpcResult::LoginCompleted { .. }));
    assert!(inner.credentials_revoked_reason().unwrap().is_none());
    assert!(!marker_path.exists());

    let reopened = ProfileStateStore::open(
        &paths,
        Arc::new(UnlockablePassphraseKeyProvider::with_iterations(1)),
    )
    .expect("reopen store");
    reopened
        .unlock("STORE-PASSPHRASE-SECRET-E")
        .expect("unlock fresh credentials");
    let credentials = reopened
        .load_credentials()
        .expect("load fresh credentials")
        .expect("fresh credentials present");
    assert_eq!(credentials.user_id, user);
    assert_eq!(credentials.device_id, "DEV-NEW");
    assert_eq!(credentials.access_token.expose(), "FRESH-ACCESS-TOKEN");
    scan_tree_for_secrets(&state_dir, &["STALE-REVOKED-TOKEN", "FRESH-ACCESS-TOKEN"]);
    assert_private_permissions(&state_dir);

    drop(client);
    cancel.cancel();
    let report = handle.await.expect("daemon join").expect("daemon result");
    assert_eq!(report.remaining_tasks, 0);
    assert!(wait_socket_gone(&paths).await);

    // Restart restores only the fresh session, never the revoked token.
    let restarted = Arc::new(RuntimeEngine::with_backends_and_clock(
        backend_trait.clone(),
        Arc::new(UnavailableRtcBackend),
        clock.clone(),
    ));
    let cancel2 = CancellationToken::new();
    let handle2 = spawn_engine_daemon(
        DaemonConfig::new(paths.clone()).expect("restart config"),
        restarted,
        inner.clone(),
        cancel2.clone(),
    )
    .await;
    let client2 = ready_client(&paths).await;
    assert!(inner.credentials_revoked_reason().unwrap().is_none());
    {
        let guard = backend.state.lock().unwrap();
        let restored = guard
            .restore_requests
            .last()
            .expect("fresh session restored");
        assert_eq!(restored.user, user);
        assert_eq!(restored.device, "DEV-NEW");
    }
    drop(client2);
    cancel2.cancel();
    let report = handle2
        .await
        .expect("restart join")
        .expect("restart result");
    assert_eq!(report.remaining_tasks, 0);
    assert!(wait_socket_gone(&paths).await);
    let _ = env;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn wrong_passphrase_login_fails_until_profile_state_is_discarded() {
    let mut fixture = start_policy_fixture("login-lost-passphrase", false, true).await;
    let state_dir = fixture.paths.profile_state_dir.clone();
    // Simulate the SDK state that shares the profile state directory.
    fs::create_dir_all(state_dir.join("secure")).expect("secure dir");
    fs::create_dir_all(state_dir.join("matrix-sdk-store")).expect("sdk store dir");
    fs::write(state_dir.join("secure").join("sdk-store-key.enc"), b"stub")
        .expect("stub secure store");
    fs::write(state_dir.join("matrix-sdk-store").join("store.db"), b"stub")
        .expect("stub sdk store");

    let user = "@alice:example.org";
    let credentials_path = fixture.paths.profile_state_dir.join("credentials.enc");
    let credentials_before = fs::read(&credentials_path).expect("read seeded credentials");
    let binding_before = fixture
        .store
        .load_account_binding()
        .expect("load seeded binding")
        .expect("seeded binding");
    assert_eq!(binding_before.user_id, user);
    assert!(fixture.store.is_locked());
    let wrong = fixture
        .client
        .call(IpcRequest::Login {
            user: user.to_owned(),
            homeserver: None,
            passphrase: Some(SecretText::new("WRONG-PASSPHRASE")),
            strict_isolation: false,
            device_name: None,
        })
        .await
        .expect_err("wrong passphrase login must fail");
    assert_eq!(wrong.code, "STORE_UNLOCK_FAILED");
    assert_eq!(wrong.exit_code(), 3);
    assert!(
        fixture.store.is_locked(),
        "wrong passphrase login must leave the store locked"
    );
    assert_eq!(
        fs::read(&credentials_path).expect("read credentials after failure"),
        credentials_before,
        "wrong passphrase must not rewrite stored credentials"
    );
    assert_eq!(
        fixture.store.load_account_binding().expect("load binding"),
        Some(binding_before),
        "wrong passphrase must not change the account binding"
    );
    assert!(
        fixture
            .backend
            .state
            .lock()
            .unwrap()
            .start_requests
            .is_empty(),
        "wrong passphrase must fail before starting authorization"
    );
    let locked = fixture
        .client
        .call(IpcRequest::Devices)
        .await
        .expect_err("store must remain locked");
    assert_eq!(locked.code, "STORE_LOCKED");

    // Follow the documented recovery: stop the daemon and discard the profile
    // state directory (credentials, SDK secure key, SDK store, metadata).
    drop(fixture.client);
    fixture.cancel.cancel();
    let report = fixture.handle.await.expect("join").expect("report");
    assert_eq!(report.remaining_tasks, 0);
    assert!(wait_socket_gone(&fixture.paths).await);
    fs::remove_dir_all(&state_dir).expect("discard profile state directory");
    assert!(!state_dir.exists());

    let clock = fixture.clock.clone();
    let provider = Arc::new(UnlockablePassphraseKeyProvider::with_iterations(1));
    let store: Arc<dyn StateStore> =
        Arc::new(ProfileStateStore::open(&fixture.paths, provider).expect("fresh store"));
    let backend = Arc::new(MockLoginBackend::new());
    backend.push_outcome(success_outcome(
        user,
        "DEV-NEW",
        "https://matrix.example.org",
        "ACCESS-TOKEN-SECRET-A",
    ));
    let backend_trait: SharedBackend = backend.clone();
    let engine = Arc::new(RuntimeEngine::with_backends_and_clock(
        backend_trait,
        Arc::new(UnavailableRtcBackend),
        clock.clone(),
    ));
    let cancel = CancellationToken::new();
    let handle = spawn_engine_daemon(
        DaemonConfig::new(fixture.paths.clone()).expect("fresh config"),
        engine,
        store.clone(),
        cancel.clone(),
    )
    .await;
    let mut client = ready_client(&fixture.paths).await;
    let fresh_passphrase = SecretText::new("NEW-STORE-PASSPHRASE");
    let started = client
        .call(IpcRequest::Login {
            user: user.to_owned(),
            homeserver: None,
            passphrase: Some(fresh_passphrase),
            strict_isolation: false,
            device_name: None,
        })
        .await
        .expect("fresh login starts after state discard");
    let login_id = match started {
        IpcResult::LoginStarted {
            login_id: Some(login_id),
            ..
        } => login_id,
        other => panic!("expected LoginStarted, got {other:?}"),
    };
    clock.advance(1_000);
    let completed = client
        .call(IpcRequest::LoginPoll { login_id })
        .await
        .expect("fresh login completes");
    assert!(matches!(completed, IpcResult::LoginCompleted { .. }));

    let reopened = ProfileStateStore::open(
        &fixture.paths,
        Arc::new(UnlockablePassphraseKeyProvider::with_iterations(1)),
    )
    .expect("reopen fresh store");
    assert!(reopened.is_locked());
    assert_eq!(
        reopened.unlock("STORE-PASSPHRASE-SECRET-E"),
        Err(StoreError::UnlockFailed)
    );
    reopened
        .unlock("NEW-STORE-PASSPHRASE")
        .expect("new passphrase unlocks");
    let credentials = reopened
        .load_credentials()
        .expect("load credentials")
        .expect("credentials saved");
    assert_eq!(credentials.user_id, user);
    assert_eq!(credentials.device_id, "DEV-NEW");
    scan_tree_for_secrets(
        &fixture.paths.profile_state_dir,
        &["STORE-PASSPHRASE-SECRET-E", "NEW-STORE-PASSPHRASE"],
    );

    drop(client);
    cancel.cancel();
    let report = handle.await.expect("join").expect("report");
    assert_eq!(report.remaining_tasks, 0);
    assert!(wait_socket_gone(&fixture.paths).await);
    let _env = fixture.env;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn revocation_marker_with_existing_credentials_still_fails_closed_on_restart() {
    let env = EngineEnv::new("marker-existing-creds");
    let paths = env.paths("default");
    let provider = Arc::new(UnlockablePassphraseKeyProvider::with_iterations(1));
    let store_impl = ProfileStateStore::open(&paths, provider).expect("open store");
    store_impl.unlock("passphrase").expect("unlock store");
    store_impl
        .save_credentials(&refreshed_credentials("REVOKED-TOKEN", 10))
        .expect("seed credentials");
    store_impl
        .mark_credentials_revoked("credential deletion failed")
        .expect("marker");
    let inner: Arc<dyn StateStore> = Arc::new(store_impl);
    let clock = Arc::new(TestClock::new(1_000_000));
    let backend = Arc::new(MockLoginBackend::new());
    let backend_trait: SharedBackend = backend.clone();
    let engine = Arc::new(RuntimeEngine::with_backends_and_clock(
        backend_trait,
        Arc::new(UnavailableRtcBackend),
        clock,
    ));
    let cancel = CancellationToken::new();
    let handle = spawn_engine_daemon(
        DaemonConfig::new(paths.clone()).expect("daemon config"),
        engine,
        inner.clone(),
        cancel,
    )
    .await;
    let startup = handle.await.expect("daemon join");
    assert!(
        matches!(
            startup,
            Err(mxcat_runtime::DaemonError::Store(
                StoreError::CredentialsRevoked(_)
            ))
        ),
        "restart with revoked credentials present must fail closed: {startup:?}"
    );
    assert!(inner.credentials_revoked_reason().unwrap().is_some());
    assert!(paths.profile_state_dir.join("credentials.enc").exists());
    assert!(backend.state.lock().unwrap().restore_requests.is_empty());
    assert!(matches!(
        inner.load_restored(),
        Err(StoreError::CredentialsRevoked(_))
    ));
    let _ = env;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn transient_delete_failure_retry_logout_clears_marker() {
    let env = EngineEnv::new("marker-retry-logout");
    let paths = env.paths("default");
    let provider = Arc::new(UnlockablePassphraseKeyProvider::with_iterations(1));
    let store_impl = ProfileStateStore::open(&paths, provider).expect("open store");
    store_impl.unlock("passphrase").expect("unlock store");
    store_impl
        .save_credentials(&refreshed_credentials("RETRY-LOGOUT-TOKEN", 10))
        .expect("seed credentials");
    let inner: Arc<dyn StateStore> = Arc::new(store_impl);
    let controlled = ControlledStore::new(inner.clone());
    controlled.set_fail_delete_credentials(true);
    let clock = Arc::new(TestClock::new(1_000_000));
    let backend = Arc::new(MockLoginBackend::new());
    let backend_trait: SharedBackend = backend.clone();
    let engine = Arc::new(RuntimeEngine::with_backends_and_clock(
        backend_trait.clone(),
        Arc::new(UnavailableRtcBackend),
        clock.clone(),
    ));
    let cancel = CancellationToken::new();
    let handle = spawn_engine_daemon(
        DaemonConfig::new(paths.clone()).expect("daemon config"),
        engine,
        controlled.clone(),
        cancel.clone(),
    )
    .await;
    let mut client = ready_client(&paths).await;
    let error = client
        .call(IpcRequest::Logout)
        .await
        .expect_err("logout deletion failure must fail closed");
    assert_eq!(error.code, "STORAGE_FAILURE");
    assert!(inner.credentials_revoked_reason().unwrap().is_some());
    assert!(paths.profile_state_dir.join("credentials.enc").exists());

    controlled.set_fail_delete_credentials(false);
    let logout = client
        .call(IpcRequest::Logout)
        .await
        .expect("retry logout after transient delete failure");
    assert!(matches!(logout, IpcResult::LoggedOut { .. }));
    assert!(inner.credentials_revoked_reason().unwrap().is_none());
    assert!(!paths.profile_state_dir.join("credentials.enc").exists());

    drop(client);
    cancel.cancel();
    let report = handle.await.expect("daemon join").expect("daemon result");
    assert_eq!(report.remaining_tasks, 0);
    assert!(wait_socket_gone(&paths).await);

    let restarted = Arc::new(RuntimeEngine::with_backends_and_clock(
        backend_trait,
        Arc::new(UnavailableRtcBackend),
        clock,
    ));
    let cancel2 = CancellationToken::new();
    let handle2 = spawn_engine_daemon(
        DaemonConfig::new(paths.clone()).expect("restart config"),
        restarted,
        controlled.clone(),
        cancel2.clone(),
    )
    .await;
    let client2 = ready_client(&paths).await;
    assert!(inner.load_credentials().unwrap().is_none());
    drop(client2);
    cancel2.cancel();
    let report = handle2
        .await
        .expect("restart join")
        .expect("restart result");
    assert_eq!(report.remaining_tasks, 0);
    assert!(wait_socket_gone(&paths).await);
    let _ = env;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn credential_marker_persistence_failure_still_poisons_fail_closed() {
    let env = EngineEnv::new("marker-persist-fail");
    let paths = env.paths("default");
    let provider = Arc::new(UnlockablePassphraseKeyProvider::with_iterations(1));
    let store_impl = ProfileStateStore::open(&paths, provider).expect("open store");
    store_impl.unlock("passphrase").expect("unlock store");
    store_impl
        .save_credentials(&refreshed_credentials("POISONED-TOKEN", 10))
        .expect("seed credentials");
    let inner: Arc<dyn StateStore> = Arc::new(store_impl);
    let controlled = ControlledStore::new(inner.clone());
    controlled.set_fail_delete_credentials(true);
    controlled.set_fail_mark_credentials_revoked(true);
    let clock = Arc::new(TestClock::new(1_000_000));
    let backend = Arc::new(MockLoginBackend::new());
    let backend_trait: SharedBackend = backend.clone();
    let engine = Arc::new(RuntimeEngine::with_backends_and_clock(
        backend_trait.clone(),
        Arc::new(UnavailableRtcBackend),
        clock.clone(),
    ));
    let cancel = CancellationToken::new();
    let handle = spawn_engine_daemon(
        DaemonConfig::new(paths.clone()).expect("daemon config"),
        engine,
        controlled.clone(),
        cancel.clone(),
    )
    .await;
    let mut client = ready_client(&paths).await;
    let restores_before = backend.state.lock().unwrap().restore_requests.len();
    let error = client
        .call(IpcRequest::Logout)
        .await
        .expect_err("marker persistence failure must fail closed");
    assert_eq!(error.code, "STORAGE_FAILURE");
    assert!(inner.credentials_revoked_reason().unwrap().is_none());
    assert!(
        inner.approval_poison_reason().unwrap().is_some(),
        "failed marker persistence must poison approval state fail-closed"
    );
    assert!(paths.profile_state_dir.join("credentials.enc").exists());

    drop(client);
    cancel.cancel();
    let report = handle.await.expect("daemon join").expect("daemon result");
    assert_eq!(report.remaining_tasks, 0);
    assert!(wait_socket_gone(&paths).await);

    controlled.set_fail_delete_credentials(false);
    controlled.set_fail_mark_credentials_revoked(false);
    let restarted = Arc::new(RuntimeEngine::with_backends_and_clock(
        backend_trait,
        Arc::new(UnavailableRtcBackend),
        clock,
    ));
    let handle2 = spawn_engine_daemon(
        DaemonConfig::new(paths.clone()).expect("restart config"),
        restarted,
        controlled.clone(),
        CancellationToken::new(),
    )
    .await;
    let startup = handle2.await.expect("restart join");
    assert!(
        matches!(
            startup,
            Err(mxcat_runtime::DaemonError::Store(
                StoreError::ApprovalStatePoisoned(_)
            ))
        ),
        "restart after marker persistence failure must fail closed: {startup:?}"
    );
    assert_eq!(
        backend.state.lock().unwrap().restore_requests.len(),
        restores_before,
        "poisoned restart must not restore the retained credentials"
    );
    assert!(matches!(
        inner.load_restored(),
        Err(StoreError::ApprovalStatePoisoned(_))
    ));
    let _ = env;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn credential_delete_failure_is_fail_closed_for_refresh_logout_and_restart() {
    let env = EngineEnv::new("credential-delete-fail");
    let paths = env.paths("default");
    let provider = Arc::new(UnlockablePassphraseKeyProvider::with_iterations(1));
    let store_impl = ProfileStateStore::open(&paths, provider).expect("open store");
    store_impl.unlock("passphrase").expect("unlock store");
    store_impl
        .save_credentials(&refreshed_credentials("STALE-TOKEN", 10))
        .expect("seed credentials");
    let inner: Arc<dyn StateStore> = Arc::new(store_impl);
    let controlled = ControlledStore::new(inner.clone());
    controlled.set_fail_delete_credentials(true);
    let clock = Arc::new(TestClock::new(1_000_000));
    let backend = Arc::new(MockLoginBackend::new());
    backend.push_refresh(RefreshOutcome::Terminal {
        message: "oauth grant revoked".into(),
    });
    let backend_trait: SharedBackend = backend.clone();
    let engine = Arc::new(RuntimeEngine::with_backends_and_clock(
        backend_trait.clone(),
        Arc::new(UnavailableRtcBackend),
        clock.clone(),
    ));
    let cancel = CancellationToken::new();
    let handle = spawn_engine_daemon(
        DaemonConfig::new(paths.clone()).expect("daemon config"),
        engine.clone(),
        controlled.clone(),
        cancel.clone(),
    )
    .await;
    let mut client = ready_client(&paths).await;
    let ctx = EngineContext {
        profile: "default".into(),
        paths: paths.clone(),
        store: controlled.clone(),
        connection_id: 1,
        peer_uid: 1000,
        strict_isolation: false,
        local_test_harness: false,
    };
    let terminal_error = engine
        .refresh_session(&ctx)
        .await
        .expect_err("terminal refresh clear must fail closed when deletion fails");
    assert!(
        matches!(
            terminal_error,
            EngineError::Storage(StoreError::CredentialsRevoked(_))
        ),
        "unexpected terminal error: {terminal_error:?}"
    );
    assert!(matches!(
        inner.load_credentials(),
        Err(StoreError::CredentialsRevoked(_))
    ));
    assert!(matches!(
        inner.load_restored(),
        Err(StoreError::CredentialsRevoked(_))
    ));

    let logout_error = client
        .call(IpcRequest::Logout)
        .await
        .expect_err("logout must not report clean success after delete failure");
    assert_eq!(logout_error.code, "STORAGE_FAILURE");
    assert!(!logout_error.retryable);
    assert!(
        inner.credentials_revoked_reason().unwrap().is_some(),
        "durable credential revocation marker must be present"
    );

    drop(client);
    cancel.cancel();
    let report = handle.await.unwrap().unwrap();
    assert_eq!(report.remaining_tasks, 0);
    assert!(wait_socket_gone(&paths).await);

    let restarted = Arc::new(RuntimeEngine::with_backends_and_clock(
        backend_trait,
        Arc::new(UnavailableRtcBackend),
        clock,
    ));
    let cancel2 = CancellationToken::new();
    let handle2 = spawn_engine_daemon(
        DaemonConfig::new(paths.clone()).expect("restart daemon config"),
        restarted,
        inner.clone(),
        cancel2,
    )
    .await;
    let startup = handle2.await.unwrap();
    assert!(
        matches!(
            startup,
            Err(mxcat_runtime::DaemonError::Store(
                StoreError::CredentialsRevoked(_)
            ))
        ),
        "restart must fail closed instead of restoring cleared credentials: {startup:?}"
    );
    let _ = env;
}

#[test]
fn unlockable_provider_locked_store_fails_closed_without_plaintext_fallback() {
    let env = EngineEnv::new("locked-save");
    let paths = env.paths("default");
    let provider = Arc::new(UnlockablePassphraseKeyProvider::with_iterations(1));
    let store = ProfileStateStore::open(&paths, provider.clone()).expect("open store");
    let credentials = StoredCredentials {
        schema_version: CREDENTIALS_SCHEMA_VERSION,
        user_id: "@alice:example.org".into(),
        device_id: "DEV-LOCKED".into(),
        homeserver: "https://matrix.example.org".into(),
        access_token: SecretText::new("ACCESS-TOKEN-SECRET-A"),
        refresh_token: Some(SecretText::new("REFRESH-SECRET-TOKEN-B")),
        oauth_session_json: Some(SecretText::new(
            "{\"oauth-session-secret\":\"OAUTH-SESSION-SECRET-C\"}",
        )),
        access_token_expires_at_ms: None,
        saved_at_ms: 1,
    };
    assert!(matches!(
        store.save_credentials(&credentials),
        Err(StoreError::KeyProviderUnavailable(_))
    ));
    assert!(!paths.profile_state_dir.join("credentials.enc").exists());
    scan_tree_for_secrets(
        &paths.profile_state_dir,
        &[
            "ACCESS-TOKEN-SECRET-A",
            "REFRESH-SECRET-TOKEN-B",
            "OAUTH-SESSION-SECRET-C",
        ],
    );

    store.unlock("correct horse").expect("unlock provider");
    store.save_credentials(&credentials).expect("save unlocked");
    scan_tree_for_secrets(
        &paths.profile_state_dir,
        &[
            "ACCESS-TOKEN-SECRET-A",
            "REFRESH-SECRET-TOKEN-B",
            "OAUTH-SESSION-SECRET-C",
        ],
    );
    assert_eq!(
        store
            .load_credentials()
            .expect("load")
            .expect("present")
            .device_id,
        "DEV-LOCKED"
    );

    let reopened = ProfileStateStore::open(
        &paths,
        Arc::new(UnlockablePassphraseKeyProvider::with_iterations(1)),
    )
    .expect("reopen locked");
    assert!(reopened.is_locked());
    assert!(reopened.load_credentials().expect("locked read").is_none());
    assert_eq!(reopened.unlock("wrong"), Err(StoreError::UnlockFailed));
    assert!(reopened.is_locked());
    reopened.unlock("correct horse").expect("unlock reopened");
    assert!(!reopened.is_locked());
    assert_eq!(
        reopened
            .load_credentials()
            .expect("load")
            .expect("present")
            .schema_version,
        CREDENTIALS_SCHEMA_VERSION
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn browser_pkce_login_shows_url_without_tokens_and_completes() {
    let mut fixture = start_fixture("browser-pkce-success").await;
    let user = "@alice:example.org";
    let passphrase = Some(SecretText::new("STORE-PASSPHRASE-PKCE-E"));
    fixture.backend.set_browser_pkce_start();
    fixture.backend.push_outcome(success_outcome(
        user,
        "DEV-PKCE",
        "https://matrix.example.org",
        "ACCESS-TOKEN-PKCE-A",
    ));
    let started = fixture
        .client
        .call(IpcRequest::Login {
            user: user.to_owned(),
            homeserver: None,
            passphrase,
            strict_isolation: false,
            device_name: None,
        })
        .await
        .expect("browser pkce start");
    let login_id = match &started {
        IpcResult::LoginStarted {
            login_id: Some(login_id),
            method,
            state,
            verification_uri,
            verification_uri_complete,
            user_code,
            interval_ms,
            expires_at_ms,
            ..
        } => {
            assert_eq!(method.as_deref(), Some("browser_pkce"));
            assert_eq!(state, "browser_pkce_pending");
            assert_eq!(
                verification_uri.as_deref(),
                Some("https://auth.example.org/auth?state=opaque&client_id=mxcat")
            );
            assert!(verification_uri_complete.is_none());
            assert!(user_code.is_none());
            assert_eq!(*interval_ms, Some(1_000));
            assert_eq!(*expires_at_ms, Some(1_060_000));
            login_id.clone()
        }
        other => panic!("expected LoginStarted, got {other:?}"),
    };
    let started_json = serde_json::to_string(&started).expect("json");
    for secret in [
        "STORE-PASSPHRASE-PKCE-E",
        "ACCESS-TOKEN-PKCE-A",
        "REFRESH-SECRET-TOKEN-B",
        "OAUTH-SESSION-SECRET-C",
    ] {
        assert!(!started_json.contains(secret), "secret leaked: {secret}");
        assert!(!format!("{started:?}").contains(secret));
    }
    fixture.clock.advance(1_000);
    let completed = fixture
        .client
        .call(IpcRequest::LoginPoll { login_id })
        .await
        .expect("browser pkce completion");
    match completed {
        IpcResult::LoginCompleted {
            user: completed_user,
            device,
            state,
            ..
        } => {
            assert_eq!(completed_user, user);
            assert_eq!(device, "DEV-PKCE");
            assert_eq!(state, "complete");
        }
        other => panic!("expected LoginCompleted, got {other:?}"),
    }
    let stored = fixture
        .store
        .load_credentials()
        .expect("load credentials")
        .expect("stored credentials");
    assert_eq!(stored.user_id, user);
    assert_eq!(stored.device_id, "DEV-PKCE");
    stop_fixture(fixture).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn browser_pkce_mismatch_expiry_and_unsupported_fail_closed() {
    let mut fixture = start_fixture("browser-pkce-fail").await;
    let user = "@alice:example.org";
    let passphrase = Some(SecretText::new("STORE-PASSPHRASE-PKCE-F"));
    fixture.backend.set_browser_pkce_start();

    fixture.backend.push_outcome(success_outcome(
        "@mallory:example.org",
        "DEV-PKCE",
        "https://matrix.example.org",
        "MISMATCH-PKCE-TOKEN",
    ));
    let mismatch = fixture
        .client
        .call(IpcRequest::Login {
            user: user.to_owned(),
            homeserver: None,
            passphrase: passphrase.clone(),
            strict_isolation: false,
            device_name: None,
        })
        .await
        .expect("browser pkce mismatch start");
    let mismatch_id = match mismatch {
        IpcResult::LoginStarted {
            login_id: Some(id), ..
        } => id,
        other => panic!("expected LoginStarted, got {other:?}"),
    };
    fixture.clock.advance(1_000);
    let error = fixture
        .client
        .call(IpcRequest::LoginPoll {
            login_id: mismatch_id,
        })
        .await
        .expect_err("mismatch must fail");
    assert_eq!(error.code, "LOGIN_ACCOUNT_MISMATCH");
    assert!(fixture.store.load_credentials().unwrap().is_none());
    let json = serde_json::to_string(&error).unwrap();
    assert!(!json.contains("MISMATCH-PKCE-TOKEN"));
    assert!(!json.contains("STORE-PASSPHRASE-PKCE-F"));

    fixture.backend.set_start_expires_ms(5_000);
    let expiring = fixture
        .client
        .call(IpcRequest::Login {
            user: user.to_owned(),
            homeserver: None,
            passphrase: passphrase.clone(),
            strict_isolation: false,
            device_name: None,
        })
        .await
        .expect("browser pkce expiry start");
    let expiry_id = match expiring {
        IpcResult::LoginStarted {
            login_id: Some(id), ..
        } => id,
        other => panic!("expected LoginStarted, got {other:?}"),
    };
    fixture.clock.advance(5_000);
    let error = fixture
        .client
        .call(IpcRequest::LoginPoll {
            login_id: expiry_id,
        })
        .await
        .expect_err("expiry must fail");
    assert_eq!(error.code, "LOGIN_EXPIRED");
    assert!(fixture.store.load_credentials().unwrap().is_none());

    fixture.backend.set_start_unsupported(
        "homeserver advertises neither OAuth device-code nor PKCE browser login; legacy SSO is unavailable",
    );
    let error = fixture
        .client
        .call(IpcRequest::Login {
            user: user.to_owned(),
            homeserver: None,
            passphrase,
            strict_isolation: false,
            device_name: None,
        })
        .await
        .expect_err("unsupported login must fail with diagnostic");
    assert_eq!(error.code, "LOGIN_UNSUPPORTED");
    assert_eq!(error.exit_code(), 3);
    assert!(
        error
            .message
            .contains("homeserver advertises neither OAuth device-code nor PKCE")
    );
    assert!(fixture.store.load_credentials().unwrap().is_none());
    stop_fixture(fixture).await;
}

struct SeededFixture {
    env: EngineEnv,
    paths: ProfilePaths,
    clock: Arc<TestClock>,
    backend: Arc<MockLoginBackend>,
    store: Arc<dyn StateStore>,
    engine: Arc<RuntimeEngine>,
    cancel: CancellationToken,
    handle: tokio::task::JoinHandle<
        Result<mxcat_runtime::DaemonExitReport, mxcat_runtime::DaemonError>,
    >,
    client: IpcClient,
}

impl SeededFixture {
    fn context(&self) -> EngineContext {
        EngineContext {
            profile: "default".into(),
            paths: self.paths.clone(),
            store: self.store.clone(),
            connection_id: 1,
            peer_uid: 1000,
            strict_isolation: false,
            local_test_harness: false,
        }
    }

    async fn shutdown(self) {
        let _env = self.shutdown_keep_env().await;
    }

    async fn shutdown_keep_env(self) -> EngineEnv {
        let SeededFixture {
            env,
            paths,
            cancel,
            handle,
            ..
        } = self;
        cancel.cancel();
        let report = tokio::time::timeout(Duration::from_secs(3), handle)
            .await
            .expect("daemon shutdown timeout")
            .expect("daemon join")
            .expect("daemon result");
        assert_eq!(report.remaining_tasks, 0);
        assert!(wait_socket_gone(&paths).await);
        env
    }
}

async fn start_seeded_fixture(
    label: &str,
    approvals: ApprovalState,
    devices: Vec<DirectoryDevice>,
) -> SeededFixture {
    let env = EngineEnv::new(label);
    let paths = env.paths("default");
    let provider = Arc::new(UnlockablePassphraseKeyProvider::with_iterations(1));
    let store_impl = ProfileStateStore::open(&paths, provider).expect("open store");
    store_impl.unlock("passphrase").expect("unlock store");
    store_impl
        .save_credentials(&refreshed_credentials("OLD-TOKEN", 10))
        .expect("seed credentials");
    store_impl
        .save_approvals(&approvals)
        .expect("seed approvals");
    let store: Arc<dyn StateStore> = Arc::new(store_impl);
    let clock = Arc::new(TestClock::new(1_000_000));
    let backend = Arc::new(MockLoginBackend::new());
    backend.set_directory_devices(devices);
    let backend_trait: SharedBackend = backend.clone();
    let engine = Arc::new(RuntimeEngine::with_backends_and_clock(
        backend_trait,
        Arc::new(UnavailableRtcBackend),
        clock.clone(),
    ));
    let cancel = CancellationToken::new();
    let handle = spawn_engine_daemon(
        DaemonConfig::new(paths.clone()).expect("daemon config"),
        engine.clone(),
        store.clone(),
        cancel.clone(),
    )
    .await;
    let client = ready_client(&paths).await;
    SeededFixture {
        env,
        paths,
        clock,
        backend,
        store,
        engine,
        cancel,
        handle,
        client,
    }
}

async fn start_failed_restore_fixture(label: &str) -> SeededFixture {
    let env = EngineEnv::new(label);
    let paths = env.paths("default");
    let provider = Arc::new(UnlockablePassphraseKeyProvider::with_iterations(1));
    let store_impl = ProfileStateStore::open(&paths, provider).expect("open store");
    store_impl.unlock("passphrase").expect("unlock store");
    store_impl
        .save_credentials(&refreshed_credentials("OLD-TOKEN", 10))
        .expect("seed credentials");
    store_impl
        .save_account_binding(&AccountBinding::new("@alice:example.org"))
        .expect("seed account binding");
    let store: Arc<dyn StateStore> = Arc::new(store_impl);
    let clock = Arc::new(TestClock::new(1_000_000));
    let backend = Arc::new(MockLoginBackend::new());
    backend.fail_next_restore_login_required("startup restore failed");
    let backend_trait: SharedBackend = backend.clone();
    let engine = Arc::new(RuntimeEngine::with_backends_and_clock(
        backend_trait,
        Arc::new(UnavailableRtcBackend),
        clock.clone(),
    ));
    let cancel = CancellationToken::new();
    let handle = spawn_engine_daemon(
        DaemonConfig::new(paths.clone()).expect("daemon config"),
        engine.clone(),
        store.clone(),
        cancel.clone(),
    )
    .await;
    let client = ready_client(&paths).await;
    let fx = SeededFixture {
        env,
        paths,
        clock,
        backend,
        store,
        engine,
        cancel,
        handle,
        client,
    };
    assert!(
        fx.backend.live_session().is_none(),
        "failed startup restore must not leave a live session"
    );
    assert!(
        fx.store
            .load_credentials()
            .expect("load startup credentials")
            .is_some(),
        "failed startup restore keeps credentials.enc loadable"
    );
    assert!(!fx.store.is_locked(), "fixture store starts unlocked");
    fx
}

async fn start_device_login(fx: &mut SeededFixture, user: &str) -> String {
    let started = fx
        .client
        .call(IpcRequest::Login {
            user: user.to_owned(),
            homeserver: None,
            passphrase: None,
            strict_isolation: false,
            device_name: None,
        })
        .await
        .expect("start login");
    match started {
        IpcResult::LoginStarted {
            login_id: Some(id), ..
        } => id,
        other => panic!("expected LoginStarted, got {other:?}"),
    }
}

async fn unlock_after_locked_cleanup(fx: &mut SeededFixture, user: &str) {
    let unlocked = fx
        .client
        .call(IpcRequest::Unlock {
            passphrase: SecretText::new("passphrase"),
        })
        .await
        .expect("unlock after locked cleanup");
    match unlocked {
        IpcResult::Unlocked {
            user: Some(unlocked_user),
            device: Some(device),
            ..
        } => {
            assert_eq!(unlocked_user, user);
            assert_eq!(device, "DEV1");
        }
        other => panic!("expected prior session to unlock, got {other:?}"),
    }
    let (token, restored) = assert_live_session_and_credentials_coherent(fx);
    assert_eq!(token, "OLD-TOKEN");
    assert_eq!(restored.identity.device_id, "DEV1");
}

fn peer_device(device: &str, key: &str) -> DirectoryDevice {
    DirectoryDevice {
        device_id: device.to_owned(),
        label: Some(device.to_owned()),
        key: Some(key.to_owned()),
        verified: true,
        cross_signed_by_owner: false,
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn trust_rejects_concurrent_local_session_delete() {
    let mut fx = start_seeded_fixture(
        "concurrent-trust-delete",
        ApprovalState::empty(),
        vec![peer_device("PEER1", "curve-key-PEER1")],
    )
    .await;
    match fx.client.call(IpcRequest::Devices).await.unwrap() {
        IpcResult::Devices { devices } => assert!(
            devices
                .iter()
                .any(|device| device.device_id == "PEER1" && !device.approved)
        ),
        other => panic!("expected devices, got {other:?}"),
    }
    let block = fx.backend.block_next_list_devices();
    let trust_paths = fx.paths.clone();
    let trust_task = tokio::spawn(async move {
        let mut client = ready_client(&trust_paths).await;
        client
            .call(IpcRequest::Trust {
                device: "PEER1".into(),
            })
            .await
    });
    assert!(
        block.wait_entered(Duration::from_secs(3)).await,
        "trust refresh must pause in list_devices"
    );
    fx.backend
        .fail_next_restore_login_required("local session deleted");
    let unlock_error = fx
        .client
        .call(IpcRequest::Unlock {
            passphrase: SecretText::new("passphrase"),
        })
        .await
        .expect_err("local restore failure must clear the session");
    assert_eq!(unlock_error.code, "LOGIN_REQUIRED");
    assert!(fx.store.load_credentials().unwrap().is_none());
    block.release();
    let trust_error = trust_task
        .await
        .unwrap()
        .expect_err("trust must not commit after concurrent local clear");
    assert_eq!(trust_error.code, "LOGIN_REQUIRED");
    assert!(
        fx.store
            .load_approvals()
            .unwrap()
            .approved_devices
            .is_empty(),
        "cleared session must not persist an approval"
    );
    assert!(
        fx.backend
            .approvals_synced()
            .iter()
            .all(|approvals| approvals.approved_devices.is_empty()),
        "cleared session must not synchronize an approval"
    );
    let devices_error = fx
        .client
        .call(IpcRequest::Devices)
        .await
        .expect_err("session remains cleared");
    assert_eq!(devices_error.code, "LOGIN_REQUIRED");
    fx.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn approver_add_rejects_concurrent_terminal_refresh_clear() {
    let approvals = ApprovalState {
        schema_version: mxcat_runtime::APPROVALS_SCHEMA_VERSION,
        approved_devices: vec![mxcat_runtime::store::ApprovedDevice {
            device_id: "PEER1".into(),
            key_fingerprint: key_fingerprint("curve-key-PEER1"),
            delegated_by: None,
            approved_at_ms: 10,
        }],
        approvers: Vec::new(),
    };
    let mut fx = start_seeded_fixture(
        "concurrent-approver-terminal",
        approvals,
        vec![peer_device("PEER1", "curve-key-PEER1")],
    )
    .await;
    match fx.client.call(IpcRequest::Devices).await.unwrap() {
        IpcResult::Devices { devices } => assert!(
            devices
                .iter()
                .any(|device| device.device_id == "PEER1" && device.approved)
        ),
        other => panic!("expected devices, got {other:?}"),
    }
    fx.backend.push_refresh(RefreshOutcome::Terminal {
        message: "oauth grant revoked".into(),
    });
    let block = fx.backend.block_next_list_devices();
    let approver_paths = fx.paths.clone();
    let approver_task = tokio::spawn(async move {
        let mut client = ready_client(&approver_paths).await;
        client
            .call(IpcRequest::ApproverAdd {
                device: "PEER1".into(),
            })
            .await
    });
    assert!(
        block.wait_entered(Duration::from_secs(3)).await,
        "approver refresh must pause in list_devices"
    );
    let ctx = fx.context();
    let refresh_error = fx
        .engine
        .refresh_session(&ctx)
        .await
        .expect_err("terminal revocation clears the session");
    assert!(matches!(refresh_error, EngineError::LoginRequired(_)));
    assert!(fx.store.load_credentials().unwrap().is_none());
    block.release();
    let approver_error = approver_task
        .await
        .unwrap()
        .expect_err("approver add must not commit after concurrent clear");
    assert_eq!(approver_error.code, "LOGIN_REQUIRED");
    let persisted = fx.store.load_approvals().unwrap();
    assert!(persisted.approvers.is_empty());
    assert!(
        persisted
            .approved_devices
            .iter()
            .any(|device| device.device_id == "PEER1"),
        "session clear preserves persisted approvals"
    );
    assert!(
        fx.backend
            .approvals_synced()
            .iter()
            .all(|approvals| approvals.approvers.is_empty()),
        "cleared session must not synchronize an approver"
    );
    fx.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn refresh_discards_stale_result_after_concurrent_local_session_delete() {
    let mut fx = start_seeded_fixture(
        "concurrent-refresh-clear",
        ApprovalState::empty(),
        Vec::new(),
    )
    .await;
    fx.backend.push_refresh(RefreshOutcome::Refreshed {
        confirmation: LoginConfirmation {
            user_id: "@alice:example.org".into(),
            device_id: "DEV1".into(),
            is_guest: false,
        },
        credentials: refreshed_credentials("NEW-TOKEN", 20),
    });
    let block = fx.backend.block_next_refresh_session();
    let ctx = fx.context();
    let engine = fx.engine.clone();
    let refresh_task = tokio::spawn(async move { engine.refresh_session(&ctx).await });
    assert!(
        block.wait_entered(Duration::from_secs(3)).await,
        "refresh must pause after capturing the session snapshot"
    );
    fx.backend
        .fail_next_restore_login_required("local session deleted during refresh");
    let unlock_error = fx
        .client
        .call(IpcRequest::Unlock {
            passphrase: SecretText::new("passphrase"),
        })
        .await
        .expect_err("local clear during refresh");
    assert_eq!(unlock_error.code, "LOGIN_REQUIRED");
    assert!(fx.store.load_credentials().unwrap().is_none());
    block.release();
    let refresh_error = refresh_task
        .await
        .unwrap()
        .expect_err("stale refresh result must be discarded");
    assert!(matches!(refresh_error, EngineError::LoginRequired(_)));
    assert!(
        fx.store.load_credentials().unwrap().is_none(),
        "stale refresh must not persist credentials after clear"
    );
    let devices_error = fx
        .client
        .call(IpcRequest::Devices)
        .await
        .expect_err("session remains cleared");
    assert_eq!(devices_error.code, "LOGIN_REQUIRED");
    fx.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn refresh_account_mismatch_clears_session_state_and_credentials() {
    let mut fx = start_seeded_fixture("refresh-mismatch", ApprovalState::empty(), Vec::new()).await;
    fx.client.call(IpcRequest::Devices).await.unwrap();
    fx.backend.push_refresh(RefreshOutcome::Refreshed {
        confirmation: LoginConfirmation {
            user_id: "@mallory:example.org".into(),
            device_id: "OTHER".into(),
            is_guest: false,
        },
        credentials: refreshed_credentials("MISMATCH-TOKEN", 20),
    });
    let ctx = fx.context();
    let error = fx
        .engine
        .refresh_session(&ctx)
        .await
        .expect_err("mismatched refresh");
    assert!(matches!(error, EngineError::LoginAccountMismatch(_)));
    assert!(fx.store.load_credentials().unwrap().is_none());
    let devices_error = fx
        .client
        .call(IpcRequest::Devices)
        .await
        .expect_err("mismatch clears the session");
    assert_eq!(devices_error.code, "LOGIN_REQUIRED");
    fx.shutdown().await;
}

fn legacy_strict_isolation_error(
    response: mxcat_runtime::ResponseFrame,
) -> mxcat_runtime::IpcError {
    match response {
        mxcat_runtime::ResponseFrame {
            response: mxcat_runtime::IpcResponse::Error { error },
            ..
        } => error,
        other => panic!("expected error response, got {other:?}"),
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn daemon_strict_isolation_policy_refuses_legacy_login_before_unlock_and_authorization() {
    let mut fixture = start_policy_fixture("strict-policy-legacy", true, true).await;
    assert!(
        fixture.store.is_locked(),
        "fixture must start with locked stored credentials"
    );
    let response =
        send_legacy_login_frame(&fixture.paths, "legacy-strict-login", "@alice:example.org").await;
    let error = legacy_strict_isolation_error(response);
    assert_eq!(error.code, "STRICT_ISOLATION_REFUSED");
    assert_eq!(error.exit_code(), 10);
    assert!(
        error.message.contains("dedicated Matrix account"),
        "message: {}",
        error.message
    );
    assert!(
        error
            .recovery
            .as_deref()
            .is_some_and(|recovery| recovery.contains("dedicated Matrix account"))
    );
    assert!(
        fixture.store.is_locked(),
        "configured strict isolation must refuse before store unlock"
    );
    {
        let guard = fixture.backend.state.lock().unwrap();
        assert!(
            guard.start_requests.is_empty(),
            "authorization must not start for legacy Login frame under configured policy"
        );
        assert_eq!(guard.poll_calls, 0);
    }
    match fixture
        .client
        .call(IpcRequest::Doctor {
            network: false,
            config_path: None,
        })
        .await
        .expect("doctor")
    {
        IpcResult::Doctor {
            checks,
            isolation_mode,
            ..
        } => {
            assert_eq!(isolation_mode.as_deref(), Some("strict_isolation_refused"));
            let isolation = checks
                .iter()
                .find(|check| check.name == "isolation_mode")
                .expect("isolation check");
            assert!(isolation.detail.contains("strict_isolation_refused"));
            assert!(
                isolation
                    .detail
                    .contains("strict_isolation=unsupported_refused")
            );
        }
        other => panic!("expected doctor, got {other:?}"),
    }
    stop_fixture(fixture).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn daemon_config_false_explicit_strict_isolation_request_still_refuses() {
    let mut fixture = start_policy_fixture("explicit-strict-config-false", false, true).await;
    assert!(fixture.store.is_locked());
    let error = fixture
        .client
        .call(IpcRequest::Login {
            user: "@alice:example.org".into(),
            homeserver: None,
            passphrase: Some(SecretText::new("STORE-PASSPHRASE-SECRET-E")),
            strict_isolation: true,
            device_name: None,
        })
        .await
        .expect_err("explicit strict isolation must still refuse with config false");
    assert_eq!(error.code, "STRICT_ISOLATION_REFUSED");
    assert_eq!(error.exit_code(), 10);
    assert!(error.message.contains("dedicated Matrix account"));
    assert!(
        error
            .recovery
            .as_deref()
            .is_some_and(|recovery| recovery.contains("dedicated Matrix account"))
    );
    assert!(
        fixture.store.is_locked(),
        "explicit strict isolation must refuse before store unlock"
    );
    {
        let guard = fixture.backend.state.lock().unwrap();
        assert!(guard.start_requests.is_empty());
        assert_eq!(guard.poll_calls, 0);
    }
    stop_fixture(fixture).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn daemon_config_false_allows_normal_login_and_reports_standard_doctor() {
    let mut fixture = start_fixture("normal-config-false").await;
    match fixture
        .client
        .call(IpcRequest::Doctor {
            network: false,
            config_path: None,
        })
        .await
        .expect("doctor")
    {
        IpcResult::Doctor {
            checks,
            isolation_mode,
            ..
        } => {
            assert_eq!(isolation_mode.as_deref(), Some("standard"));
            let isolation = checks
                .iter()
                .find(|check| check.name == "isolation_mode")
                .expect("isolation check");
            assert!(isolation.detail.contains("standard"));
            assert!(
                isolation
                    .detail
                    .contains("strict_isolation=unsupported_refused")
            );
        }
        other => panic!("expected doctor, got {other:?}"),
    }
    let result = fixture
        .client
        .call(IpcRequest::Login {
            user: "@alice:example.org".into(),
            homeserver: None,
            passphrase: Some(SecretText::new("STORE-PASSPHRASE-SECRET-E")),
            strict_isolation: false,
            device_name: None,
        })
        .await
        .expect("normal login must start when config is false");
    assert!(matches!(
        result,
        IpcResult::LoginStarted { ref user, .. } if user == "@alice:example.org"
    ));
    {
        let guard = fixture.backend.state.lock().unwrap();
        assert_eq!(guard.start_requests.len(), 1);
        assert_eq!(guard.start_requests[0].user, "@alice:example.org");
        let hostname = current_hostname_label();
        let expected = format!("mxcat on {hostname}");
        assert!(
            expected.contains(&hostname),
            "default device name must include the system hostname"
        );
        assert_eq!(
            guard.start_requests[0].device_name.as_deref(),
            Some(expected.as_str())
        );
    }
    stop_fixture(fixture).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn strict_isolation_login_refuses_broad_token_before_authorization() {
    let mut fixture = start_fixture("strict-isolation").await;
    let error = fixture
        .client
        .call(IpcRequest::Login {
            user: "@alice:example.org".into(),
            homeserver: None,
            passphrase: Some(SecretText::new("STORE-PASSPHRASE-SECRET-E")),
            strict_isolation: true,
            device_name: None,
        })
        .await
        .expect_err("strict isolation must refuse broad-scope login");
    assert_eq!(error.code, "STRICT_ISOLATION_REFUSED");
    assert_eq!(error.exit_code(), 10);
    assert!(
        error.message.contains("dedicated Matrix account"),
        "message: {}",
        error.message
    );
    assert!(
        error
            .recovery
            .as_deref()
            .is_some_and(|recovery| recovery.contains("dedicated Matrix account"))
    );
    {
        let guard = fixture.backend.state.lock().unwrap();
        assert!(
            guard.start_requests.is_empty(),
            "authorization must not start when strict isolation is refused"
        );
        assert_eq!(guard.poll_calls, 0);
    }
    assert!(fixture.store.load_credentials().unwrap().is_none());
    stop_fixture(fixture).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn unlock_restore_aborts_and_discards_session_after_concurrent_logout() {
    let mut fx = start_policy_fixture("unlock-logout-race", false, true).await;
    assert!(fx.store.is_locked(), "fixture must start locked");
    let gate = fx.backend.block_next_restore_session();
    let paths = fx.paths.clone();
    let unlock_task = tokio::spawn(async move {
        let mut client = ready_client(&paths).await;
        client
            .call(IpcRequest::Unlock {
                passphrase: SecretText::new("STORE-PASSPHRASE-SECRET-E"),
            })
            .await
    });
    assert!(
        gate.wait_entered(Duration::from_secs(3)).await,
        "unlock restore must pause"
    );
    let logout = fx
        .client
        .call(IpcRequest::Logout)
        .await
        .expect("logout during unlock restore");
    assert!(matches!(logout, IpcResult::LoggedOut { .. }));
    assert!(fx.store.load_credentials().unwrap().is_none());
    gate.release();
    let error = unlock_task
        .await
        .expect("unlock join")
        .expect_err("stale unlock must abort");
    assert_eq!(error.code, "LOGIN_REQUIRED");
    assert!(
        fx.store.load_credentials().unwrap().is_none(),
        "stale unlock must not persist credentials"
    );
    assert_eq!(
        fx.backend.discard_calls(),
        1,
        "restored stale backend session must be discarded"
    );
    assert!(fx.backend.own_identity().is_none());
    let devices = fx
        .client
        .call(IpcRequest::Devices)
        .await
        .expect_err("session remains logged out");
    assert_eq!(devices.code, "LOGIN_REQUIRED");
    stop_fixture(fx).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn unlock_restore_aborts_and_discards_session_after_concurrent_fail_closed() {
    let fx =
        start_seeded_fixture("unlock-failclosed-race", ApprovalState::empty(), Vec::new()).await;
    let gate = fx.backend.block_next_restore_session();
    let paths = fx.paths.clone();
    let unlock_task = tokio::spawn(async move {
        let mut client = ready_client(&paths).await;
        client
            .call(IpcRequest::Unlock {
                passphrase: SecretText::new("passphrase"),
            })
            .await
    });
    assert!(
        gate.wait_entered(Duration::from_secs(3)).await,
        "unlock restore must pause"
    );
    fx.backend.push_refresh(RefreshOutcome::Terminal {
        message: "oauth grant revoked".into(),
    });
    let ctx = fx.context();
    let refresh_error = fx
        .engine
        .refresh_session(&ctx)
        .await
        .expect_err("terminal revocation fails closed");
    assert!(matches!(refresh_error, EngineError::LoginRequired(_)));
    assert!(fx.store.load_credentials().unwrap().is_none());
    gate.release();
    let error = unlock_task
        .await
        .expect("unlock join")
        .expect_err("stale unlock must abort");
    assert_eq!(error.code, "LOGIN_REQUIRED");
    assert!(fx.store.load_credentials().unwrap().is_none());
    assert_eq!(
        fx.backend.discard_calls(),
        1,
        "restored stale backend session must be discarded"
    );
    assert!(fx.backend.own_identity().is_none());
    fx.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn restore_aborts_and_discards_session_after_concurrent_logout() {
    let env = EngineEnv::new("restore-logout-race");
    let paths = env.paths("default");
    let provider = Arc::new(UnlockablePassphraseKeyProvider::with_iterations(1));
    let store_impl = ProfileStateStore::open(&paths, provider).expect("open store");
    store_impl.unlock("passphrase").expect("unlock store");
    store_impl
        .save_credentials(&refreshed_credentials("OLD-TOKEN", 10))
        .expect("seed credentials");
    let store: Arc<dyn StateStore> = Arc::new(store_impl);
    let backend = Arc::new(MockLoginBackend::new());
    let engine = Arc::new(RuntimeEngine::with_backends_and_clock(
        backend.clone(),
        Arc::new(UnavailableRtcBackend),
        Arc::new(TestClock::new(1_000_000)),
    ));
    engine.attach_store(store.clone());
    let state = store.load_restored().expect("restored state");
    let gate = backend.block_next_restore_session();
    let restore_engine = engine.clone();
    let restore_task =
        tokio::spawn(async move { EngineHandler::restore(&*restore_engine, state).await });
    assert!(
        gate.wait_entered(Duration::from_secs(3)).await,
        "restore must pause"
    );
    let ctx = EngineContext {
        profile: "default".into(),
        paths: paths.clone(),
        store: store.clone(),
        connection_id: 1,
        peer_uid: 1000,
        strict_isolation: false,
        local_test_harness: false,
    };
    let logout = EngineHandler::handle_command(&*engine, &ctx, EngineCommand::Logout)
        .await
        .expect("logout during restore");
    assert!(matches!(logout, IpcResult::LoggedOut { .. }));
    assert!(store.load_credentials().unwrap().is_none());
    gate.release();
    let error = restore_task
        .await
        .expect("restore join")
        .expect_err("stale restore must abort");
    assert_eq!(error.code, "LOGIN_REQUIRED");
    assert!(store.load_credentials().unwrap().is_none());
    assert_eq!(
        backend.discard_calls(),
        1,
        "restored stale backend session must be discarded"
    );
    assert!(backend.own_identity().is_none());
    drop(engine);
    let _ = env;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_duplicate_unlocks_keep_accepted_session_and_reject_noop() {
    let mut fx = start_seeded_fixture(
        "duplicate-unlock-session",
        ApprovalState::empty(),
        Vec::new(),
    )
    .await;
    let initial = fx.backend.live_session().expect("daemon startup session");
    let restores_before = fx.backend.state.lock().unwrap().restore_requests.len();
    let gate = fx.backend.block_next_restore_session();
    let paths_a = fx.paths.clone();
    let unlock_a = tokio::spawn(async move {
        let mut client = ready_client(&paths_a).await;
        client
            .call(IpcRequest::Unlock {
                passphrase: SecretText::new("passphrase"),
            })
            .await
    });
    assert!(
        gate.wait_entered(Duration::from_secs(3)).await,
        "first unlock restore must pause in the backend"
    );
    let paths_b = fx.paths.clone();
    let unlock_b = tokio::spawn(async move {
        let mut client = ready_client(&paths_b).await;
        client
            .call(IpcRequest::Unlock {
                passphrase: SecretText::new("passphrase"),
            })
            .await
    });
    assert!(
        fx.engine
            .wait_for_session_restore_lock_waiter(Duration::from_secs(3))
            .await,
        "second unlock must reach the serialized restore section"
    );
    gate.release();
    let first = unlock_a.await.expect("unlock a join").expect("unlock a");
    assert!(matches!(first, IpcResult::Unlocked { user: Some(_), .. }));
    let rejected = unlock_b
        .await
        .expect("unlock b join")
        .expect_err("duplicate unlock must be rejected");
    assert_eq!(rejected.code, "BUSY");
    let live = fx
        .backend
        .live_session()
        .expect("accepted unlock backend session must survive");
    assert_eq!(live.identity.user_id, initial.identity.user_id);
    assert_eq!(live.identity.device_id, initial.identity.device_id);
    assert!(live.generation > initial.generation);
    assert_eq!(
        fx.backend.state.lock().unwrap().restore_requests.len(),
        restores_before + 1,
        "rejected duplicate unlock must not install another backend session"
    );
    assert_eq!(fx.backend.discard_calls(), 0);
    assert_eq!(fx.backend.logout_calls(), 0);
    match fx.client.call(IpcRequest::Devices).await.expect("devices") {
        IpcResult::Devices { devices } => assert!(!devices.is_empty()),
        other => panic!("expected devices, got {other:?}"),
    }
    fx.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn aborted_duplicate_unlock_does_not_relock_concurrent_winner() {
    let mut fx = start_policy_fixture("aborted-duplicate-unlock", false, true).await;
    let gate = fx.backend.block_next_restore_session();
    let paths_a = fx.paths.clone();
    let unlock_a = tokio::spawn(async move {
        let mut client = ready_client(&paths_a).await;
        client
            .call(IpcRequest::Unlock {
                passphrase: SecretText::new("STORE-PASSPHRASE-SECRET-E"),
            })
            .await
    });
    assert!(
        gate.wait_entered(Duration::from_secs(3)).await,
        "first unlock restore must pause in the backend"
    );
    let paths_b = fx.paths.clone();
    let unlock_b = tokio::spawn(async move {
        let mut client = ready_client(&paths_b).await;
        client
            .call(IpcRequest::Unlock {
                passphrase: SecretText::new("STORE-PASSPHRASE-SECRET-E"),
            })
            .await
    });
    assert!(
        fx.engine
            .wait_for_session_restore_lock_waiter(Duration::from_secs(3))
            .await,
        "second unlock must reach the serialized restore section"
    );
    unlock_b.abort();
    assert!(unlock_b.await.expect_err("aborted").is_cancelled());
    gate.release();
    let first = unlock_a.await.expect("unlock a join").expect("unlock a");
    assert!(matches!(first, IpcResult::Unlocked { user: Some(_), .. }));
    assert!(
        fx.store
            .load_credentials()
            .expect("load credentials")
            .is_some(),
        "aborted losing unlock must not re-lock the winner's store"
    );
    match fx.client.call(IpcRequest::Devices).await.expect("devices") {
        IpcResult::Devices { devices } => assert!(!devices.is_empty()),
        other => panic!("expected devices, got {other:?}"),
    }
    stop_fixture(fx).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn aborted_locked_unlock_relocks_store() {
    let fx = start_policy_fixture("aborted-locked-unlock-relock", false, true).await;
    let gate = fx.backend.block_next_restore_session();
    let paths = fx.paths.clone();
    let unlock = tokio::spawn(async move {
        let mut client = ready_client(&paths).await;
        client
            .call(IpcRequest::Unlock {
                passphrase: SecretText::new("STORE-PASSPHRASE-SECRET-E"),
            })
            .await
    });
    assert!(
        gate.wait_entered(Duration::from_secs(3)).await,
        "unlock restore must pause in the backend"
    );
    unlock.abort();
    assert!(unlock.await.expect_err("aborted").is_cancelled());
    let mut locked = false;
    for _ in 0..200 {
        if fx.store.is_locked() {
            locked = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(
        locked,
        "aborted locked unlock must re-lock the profile store"
    );
    stop_fixture(fx).await;
}

fn assert_live_session_and_credentials_coherent(fx: &SeededFixture) -> (String, InstalledSession) {
    let stored = fx
        .store
        .load_credentials()
        .expect("load credentials")
        .expect("stored credentials");
    let live = fx
        .backend
        .live_session()
        .expect("stored credentials must have a live backend session");
    assert_eq!(live.identity.user_id, stored.user_id);
    assert_eq!(live.identity.device_id, stored.device_id);
    assert_eq!(fx.backend.own_identity().as_ref(), Some(&live.identity));
    (stored.access_token.expose().to_owned(), live)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn live_unlock_and_refresh_keep_credentials_and_backend_session_coherent() {
    let mut fx =
        start_seeded_fixture("unlock-refresh-live", ApprovalState::empty(), Vec::new()).await;
    let initial = fx.backend.live_session().expect("startup live session");
    assert_eq!(
        assert_live_session_and_credentials_coherent(&fx).0,
        "OLD-TOKEN"
    );
    let refresh_gate = fx.backend.block_next_refresh_session();
    let restore_gate = fx.backend.block_next_restore_session();
    fx.backend.push_refresh(RefreshOutcome::Refreshed {
        confirmation: LoginConfirmation {
            user_id: "@alice:example.org".into(),
            device_id: "DEV1".into(),
            is_guest: false,
        },
        credentials: refreshed_credentials("REFRESHED-TOKEN", 20),
    });
    let engine = fx.engine.clone();
    let ctx = fx.context();
    let refresh_task = tokio::spawn(async move { engine.refresh_session(&ctx).await });
    assert!(
        refresh_gate.wait_entered(Duration::from_secs(3)).await,
        "refresh backend must pause"
    );
    let paths = fx.paths.clone();
    let unlock_task = tokio::spawn(async move {
        let mut client = ready_client(&paths).await;
        client
            .call(IpcRequest::Unlock {
                passphrase: SecretText::new("passphrase"),
            })
            .await
    });
    assert!(
        restore_gate.wait_entered(Duration::from_secs(3)).await,
        "live unlock restore must pause while holding the restore section"
    );

    // Let the backend refresh finish and race its persistence against the
    // restore awaiting in the backend. Persistence must queue behind the
    // serialized restore section instead of installing C2 on live g1.
    refresh_gate.release();
    assert!(
        fx.engine
            .wait_for_session_restore_lock_waiter(Duration::from_secs(3))
            .await,
        "refresh persistence must wait for the in-flight restore section"
    );
    assert_eq!(
        fx.store
            .load_credentials()
            .unwrap()
            .expect("stored credentials")
            .access_token
            .expose(),
        "OLD-TOKEN",
        "refresh must not persist new credentials while restore is pending"
    );
    assert!(
        !refresh_task.is_finished(),
        "refresh must remain blocked until the restore section completes"
    );

    restore_gate.release();
    let unlocked = unlock_task
        .await
        .expect("unlock join")
        .expect("unlock accepted");
    assert!(matches!(
        unlocked,
        IpcResult::Unlocked { user: Some(_), .. }
    ));
    let refreshed = refresh_task
        .await
        .expect("refresh join")
        .expect("superseded refresh returns the current credentials");
    assert_eq!(refreshed.access_token.expose(), "OLD-TOKEN");
    let (token, live) = assert_live_session_and_credentials_coherent(&fx);
    assert_eq!(token, "OLD-TOKEN");
    assert!(live.generation > initial.generation);
    assert_eq!(fx.backend.discard_calls(), 0);
    assert_eq!(fx.backend.logout_calls(), 0);
    assert!(!fx.engine.auth_refresh_status().is_terminal());
    match fx
        .client
        .call(IpcRequest::Doctor {
            network: false,
            config_path: None,
        })
        .await
        .expect("doctor")
    {
        IpcResult::Doctor { checks, .. } => {
            let credentials = checks
                .iter()
                .find(|check| check.name == "credentials")
                .expect("credentials check");
            assert!(credentials.ok, "{credentials:?}");
            let refresh = checks
                .iter()
                .find(|check| check.name == "auth_refresh")
                .expect("auth_refresh check");
            assert!(refresh.ok, "{refresh:?}");
            let account = checks
                .iter()
                .find(|check| check.name == "account")
                .expect("account check");
            assert!(account.detail.contains("@alice:example.org"));
        }
        other => panic!("expected doctor, got {other:?}"),
    }
    match fx.client.call(IpcRequest::Devices).await.expect("devices") {
        IpcResult::Devices { devices } => assert!(!devices.is_empty()),
        other => panic!("expected devices, got {other:?}"),
    }
    fx.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn persisted_refresh_before_live_unlock_keeps_new_credentials_with_session() {
    let mut fx = start_seeded_fixture(
        "refresh-then-live-unlock",
        ApprovalState::empty(),
        Vec::new(),
    )
    .await;
    fx.backend.push_refresh(RefreshOutcome::Refreshed {
        confirmation: LoginConfirmation {
            user_id: "@alice:example.org".into(),
            device_id: "DEV1".into(),
            is_guest: false,
        },
        credentials: refreshed_credentials("REFRESHED-TOKEN", 20),
    });
    let refreshed = fx
        .engine
        .refresh_session(&fx.context())
        .await
        .expect("refresh persists on the live session");
    assert_eq!(refreshed.access_token.expose(), "REFRESHED-TOKEN");
    let live_before = fx
        .backend
        .live_session()
        .expect("live session after refresh");
    assert_eq!(
        assert_live_session_and_credentials_coherent(&fx).0,
        "REFRESHED-TOKEN"
    );
    let gate = fx.backend.block_next_restore_session();
    let paths = fx.paths.clone();
    let unlock_task = tokio::spawn(async move {
        let mut client = ready_client(&paths).await;
        client
            .call(IpcRequest::Unlock {
                passphrase: SecretText::new("passphrase"),
            })
            .await
    });
    assert!(gate.wait_entered(Duration::from_secs(3)).await);
    gate.release();
    let unlocked = unlock_task
        .await
        .expect("unlock join")
        .expect("unlock accepted refreshed credentials");
    assert!(matches!(
        unlocked,
        IpcResult::Unlocked { user: Some(_), .. }
    ));
    let (token, live) = assert_live_session_and_credentials_coherent(&fx);
    assert_eq!(token, "REFRESHED-TOKEN");
    assert!(live.generation > live_before.generation);
    assert_eq!(fx.backend.discard_calls(), 0);
    assert!(!fx.engine.auth_refresh_status().is_terminal());
    match fx
        .client
        .call(IpcRequest::Doctor {
            network: false,
            config_path: None,
        })
        .await
        .expect("doctor")
    {
        IpcResult::Doctor { checks, .. } => {
            assert!(
                checks
                    .iter()
                    .find(|check| check.name == "credentials")
                    .is_some_and(|check| check.ok)
            );
            assert!(
                checks
                    .iter()
                    .find(|check| check.name == "auth_refresh")
                    .is_some_and(|check| check.ok)
            );
        }
        other => panic!("expected doctor, got {other:?}"),
    }
    fx.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn blocked_refresh_persistence_and_live_unlock_logout_stay_fail_closed() {
    let mut fx = start_seeded_fixture(
        "unlock-refresh-logout-race",
        ApprovalState::empty(),
        Vec::new(),
    )
    .await;
    assert_live_session_and_credentials_coherent(&fx);
    let refresh_gate = fx.backend.block_next_refresh_session();
    let restore_gate = fx.backend.block_next_restore_session();
    fx.backend.push_refresh(RefreshOutcome::Refreshed {
        confirmation: LoginConfirmation {
            user_id: "@alice:example.org".into(),
            device_id: "DEV1".into(),
            is_guest: false,
        },
        credentials: refreshed_credentials("REFRESHED-TOKEN", 20),
    });
    let engine = fx.engine.clone();
    let ctx = fx.context();
    let refresh_task = tokio::spawn(async move { engine.refresh_session(&ctx).await });
    assert!(refresh_gate.wait_entered(Duration::from_secs(3)).await);
    let paths = fx.paths.clone();
    let unlock_task = tokio::spawn(async move {
        let mut client = ready_client(&paths).await;
        client
            .call(IpcRequest::Unlock {
                passphrase: SecretText::new("passphrase"),
            })
            .await
    });
    assert!(restore_gate.wait_entered(Duration::from_secs(3)).await);
    refresh_gate.release();
    assert!(
        fx.engine
            .wait_for_session_restore_lock_waiter(Duration::from_secs(3))
            .await,
        "refresh persistence must wait for the in-flight restore section"
    );

    let logout = fx.client.call(IpcRequest::Logout).await.expect("logout");
    assert!(matches!(logout, IpcResult::LoggedOut { .. }));
    assert!(fx.store.load_credentials().unwrap().is_none());
    restore_gate.release();
    let unlock_error = unlock_task
        .await
        .expect("unlock join")
        .expect_err("stale unlock must fail closed after logout");
    assert_eq!(unlock_error.code, "LOGIN_REQUIRED");
    let refresh_error = refresh_task
        .await
        .expect("refresh join")
        .expect_err("blocked refresh must not persist after logout");
    assert!(matches!(refresh_error, EngineError::LoginRequired(_)));
    assert!(fx.store.load_credentials().unwrap().is_none());
    assert!(
        fx.store
            .credentials_revoked_reason()
            .expect("marker read")
            .is_none()
    );
    assert!(fx.backend.live_session().is_none());
    assert_eq!(
        fx.backend.discard_calls(),
        1,
        "only the rejected speculative restore session is discarded"
    );
    assert_eq!(fx.backend.logout_calls(), 1);
    assert!(
        !fx.engine.auth_refresh_status().is_terminal(),
        "logout leaves automatic refresh idle, not failed closed"
    );
    match fx
        .client
        .call(IpcRequest::Doctor {
            network: false,
            config_path: None,
        })
        .await
        .expect("doctor")
    {
        IpcResult::Doctor { checks, .. } => {
            let credentials = checks
                .iter()
                .find(|check| check.name == "credentials")
                .expect("credentials check");
            assert!(credentials.ok, "{credentials:?}");
            assert!(credentials.detail.contains("not logged in"));
            let refresh = checks
                .iter()
                .find(|check| check.name == "auth_refresh")
                .expect("auth_refresh check");
            assert!(refresh.ok, "{refresh:?}");
        }
        other => panic!("expected doctor, got {other:?}"),
    }
    let devices = fx
        .client
        .call(IpcRequest::Devices)
        .await
        .expect_err("session remains logged out");
    assert_eq!(devices.code, "LOGIN_REQUIRED");
    fx.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn unlock_restore_does_not_overwrite_concurrent_same_device_login() {
    let mut fx = start_policy_fixture("unlock-same-device-login", false, true).await;
    assert!(fx.store.is_locked(), "fixture must start locked");
    let gate = fx.backend.block_next_restore_session();
    let paths = fx.paths.clone();
    let unlock_task = tokio::spawn(async move {
        let mut client = ready_client(&paths).await;
        client
            .call(IpcRequest::Unlock {
                passphrase: SecretText::new("STORE-PASSPHRASE-SECRET-E"),
            })
            .await
    });
    assert!(
        gate.wait_entered(Duration::from_secs(3)).await,
        "unlock restore must pause in the backend"
    );
    let user = "@alice:example.org";
    fx.backend.set_expected_device("DEV1");
    fx.backend.push_outcome(success_outcome(
        user,
        "DEV1",
        "https://matrix.example.org",
        "RELOGIN-TOKEN",
    ));
    let started = fx
        .client
        .call(IpcRequest::Login {
            user: user.to_owned(),
            homeserver: None,
            passphrase: None,
            strict_isolation: false,
            device_name: None,
        })
        .await
        .expect("fresh same-device login start");
    let login_id = match started {
        IpcResult::LoginStarted {
            login_id: Some(id), ..
        } => id,
        other => panic!("expected LoginStarted, got {other:?}"),
    };
    fx.clock.advance(1_000);
    let completed = fx
        .client
        .call(IpcRequest::LoginPoll { login_id })
        .await
        .expect("fresh same-device login completion");
    assert!(matches!(completed, IpcResult::LoginCompleted { .. }));
    let live_after_login = fx
        .backend
        .live_session()
        .expect("fresh login must install a live backend session");
    gate.release();
    let unlock_error = unlock_task
        .await
        .expect("unlock join")
        .expect_err("stale restore must not overwrite the newer same-device login");
    assert_eq!(unlock_error.code, "BUSY");
    let live = fx
        .backend
        .live_session()
        .expect("newer same-device login session must survive");
    assert_eq!(live, live_after_login);
    assert_eq!(live.identity.device_id, "DEV1");
    assert_eq!(
        fx.store
            .load_credentials()
            .unwrap()
            .expect("login credentials persist")
            .access_token
            .expose(),
        "RELOGIN-TOKEN"
    );
    assert_eq!(fx.backend.discard_calls(), 0);
    assert_eq!(fx.backend.logout_calls(), 0);
    match fx.client.call(IpcRequest::Devices).await.expect("devices") {
        IpcResult::Devices { devices } => assert!(!devices.is_empty()),
        other => panic!("expected devices, got {other:?}"),
    }
    stop_fixture(fx).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn stale_discard_cannot_kill_newer_same_device_login_or_refresh() {
    let mut fx = start_seeded_fixture(
        "stale-discard-same-device",
        ApprovalState::empty(),
        Vec::new(),
    )
    .await;
    let initial = fx.backend.live_session().expect("startup live session");
    let stale = InstalledSession {
        identity: initial.identity.clone(),
        generation: initial.generation.wrapping_sub(1),
    };
    assert!(
        !fx.backend
            .logout_session(&stale)
            .await
            .expect("stale guarded logout"),
        "stale logout must skip a newer same-device session"
    );
    fx.backend
        .discard_session(&stale)
        .await
        .expect("stale discard");
    assert_eq!(fx.backend.live_session(), Some(initial.clone()));
    assert_eq!(fx.backend.logout_calls(), 0);
    assert_eq!(fx.backend.discard_calls(), 0);

    fx.backend.push_refresh(RefreshOutcome::Refreshed {
        confirmation: LoginConfirmation {
            user_id: "@alice:example.org".into(),
            device_id: "DEV1".into(),
            is_guest: false,
        },
        credentials: refreshed_credentials("REFRESHED-TOKEN", 20),
    });
    let refreshed = fx
        .engine
        .refresh_session(&fx.context())
        .await
        .expect("same-session refresh");
    assert_eq!(refreshed.access_token.expose(), "REFRESHED-TOKEN");
    let after_refresh = fx
        .backend
        .live_session()
        .expect("refresh must keep the live session");
    assert_eq!(after_refresh.generation, initial.generation);
    fx.backend
        .discard_session(&stale)
        .await
        .expect("stale discard after refresh");
    assert!(
        !fx.backend
            .logout_session(&stale)
            .await
            .expect("stale logout after refresh")
    );
    assert!(fx.backend.live_session().is_some());
    assert_eq!(fx.backend.logout_calls(), 0);
    assert_eq!(fx.backend.discard_calls(), 0);

    let user = "@alice:example.org";
    fx.backend.set_expected_device("DEV1");
    fx.backend.push_outcome(success_outcome(
        user,
        "DEV1",
        "https://matrix.example.org",
        "RELOGIN-TOKEN",
    ));
    let started = fx
        .client
        .call(IpcRequest::Login {
            user: user.to_owned(),
            homeserver: None,
            passphrase: None,
            strict_isolation: false,
            device_name: None,
        })
        .await
        .expect("same-device re-login start");
    let login_id = match started {
        IpcResult::LoginStarted {
            login_id: Some(id), ..
        } => id,
        other => panic!("expected LoginStarted, got {other:?}"),
    };
    fx.clock.advance(1_000);
    let completed = fx
        .client
        .call(IpcRequest::LoginPoll { login_id })
        .await
        .expect("same-device re-login completion");
    assert!(matches!(completed, IpcResult::LoginCompleted { .. }));
    let after_relogin = fx
        .backend
        .live_session()
        .expect("same-device re-login must install a live session");
    assert_eq!(after_relogin.identity.device_id, "DEV1");
    assert!(after_relogin.generation > initial.generation);
    let stale_after_relogin = InstalledSession {
        identity: initial.identity.clone(),
        generation: initial.generation,
    };
    assert!(
        !fx.backend
            .logout_session(&stale_after_relogin)
            .await
            .expect("stale logout after re-login")
    );
    fx.backend
        .discard_session(&stale_after_relogin)
        .await
        .expect("stale discard after re-login");
    assert_eq!(fx.backend.live_session(), Some(after_relogin));
    assert_eq!(fx.backend.logout_calls(), 0);
    assert_eq!(fx.backend.discard_calls(), 0);
    assert_eq!(
        fx.store
            .load_credentials()
            .unwrap()
            .expect("re-login credentials persist")
            .access_token
            .expose(),
        "RELOGIN-TOKEN"
    );
    match fx.client.call(IpcRequest::Devices).await.expect("devices") {
        IpcResult::Devices { devices } => assert!(!devices.is_empty()),
        other => panic!("expected devices, got {other:?}"),
    }
    fx.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn unlock_stale_credentials_past_modeled_expiry_refreshes_and_continues() {
    let mut fx = start_stale_locked_fixture(
        "unlock-stale-refresh",
        vec![refreshed_outcome("NEW-REFRESHED-TOKEN")],
    )
    .await;
    assert!(fx.store.is_locked(), "fixture must start locked");
    let unlocked = fx
        .client
        .call(IpcRequest::Unlock {
            passphrase: SecretText::new("STORE-PASSPHRASE-SECRET-E"),
        })
        .await
        .expect("unlock stale credentials");
    assert!(matches!(
        unlocked,
        IpcResult::Unlocked {
            user: Some(_),
            device: Some(_),
            homeserver: Some(_),
        }
    ));
    wait_for_condition("unlock refresh attempt and persisted credentials", || {
        fx.backend.refresh_calls() == 1
            && fx
                .store
                .load_credentials()
                .ok()
                .flatten()
                .is_some_and(|creds| creds.access_token.expose() == "NEW-REFRESHED-TOKEN")
    })
    .await;
    wait_for_condition("healthy or scheduled refresh status", || {
        matches!(
            fx.engine.auth_refresh_status(),
            AuthRefreshStatus::Healthy { .. } | AuthRefreshStatus::Scheduled { .. }
        )
    })
    .await;
    assert_eq!(fx.backend.refresh_calls(), 1);
    assert_eq!(fx.backend.logout_calls(), 0);
    assert_eq!(fx.backend.discard_calls(), 0);
    let stored = fx
        .store
        .load_credentials()
        .expect("load credentials")
        .expect("refreshed credentials persisted");
    assert_eq!(stored.access_token.expose(), "NEW-REFRESHED-TOKEN");
    assert_eq!(
        stored.refresh_token.as_ref().map(|token| token.expose()),
        Some("REFRESH-NEW-SECRET")
    );
    assert_eq!(stored.access_token_expires_at_ms, Some(4_600_000));
    assert!(fx.backend.own_identity().is_some());
    match fx
        .client
        .call(IpcRequest::Doctor {
            network: false,
            config_path: None,
        })
        .await
        .expect("doctor")
    {
        IpcResult::Doctor { checks, .. } => {
            let refresh = checks
                .iter()
                .find(|check| check.name == "auth_refresh")
                .expect("auth_refresh check");
            assert!(refresh.ok, "{refresh:?}");
            let credentials = checks
                .iter()
                .find(|check| check.name == "credentials")
                .expect("credentials check");
            assert!(credentials.ok, "{credentials:?}");
            assert!(!refresh.detail.contains("OLD-STALE"));
        }
        other => panic!("expected doctor, got {other:?}"),
    }
    scan_tree_for_secrets(
        &fx.paths.profile_state_dir,
        &[
            "OLD-STALE-TOKEN",
            "NEW-REFRESHED-TOKEN",
            "REFRESH-STALE-SECRET",
            "REFRESH-NEW-SECRET",
            "OAUTH-STALE-SECRET",
            "OAUTH-NEW-SECRET",
        ],
    );
    stop_fixture(fx).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn unlock_stale_transient_refresh_retains_credentials_for_retry() {
    let mut fx = start_stale_locked_fixture(
        "unlock-stale-transient",
        vec![RefreshOutcome::Transient {
            message: "temporary outage".into(),
        }],
    )
    .await;
    let unlocked = fx
        .client
        .call(IpcRequest::Unlock {
            passphrase: SecretText::new("STORE-PASSPHRASE-SECRET-E"),
        })
        .await
        .expect("unlock stale credentials");
    assert!(matches!(unlocked, IpcResult::Unlocked { .. }));
    wait_for_condition("unlock refresh attempt", || fx.backend.refresh_calls() == 1).await;
    wait_for_condition("retrying refresh status", || {
        matches!(
            fx.engine.auth_refresh_status(),
            AuthRefreshStatus::Retrying {
                expires_at_ms: 500,
                attempts: 1,
                ..
            }
        )
    })
    .await;
    let stored = fx
        .store
        .load_credentials()
        .expect("load credentials")
        .expect("transient failure must not delete credentials");
    assert_eq!(stored.access_token.expose(), "OLD-STALE-TOKEN");
    assert!(fx.backend.own_identity().is_some());
    assert_eq!(fx.backend.logout_calls(), 0);
    assert_eq!(fx.backend.discard_calls(), 0);
    scan_tree_for_secrets(
        &fx.paths.profile_state_dir,
        &[
            "OLD-STALE-TOKEN",
            "REFRESH-STALE-SECRET",
            "OAUTH-STALE-SECRET",
        ],
    );
    stop_fixture(fx).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn unlock_stale_terminal_invalid_grant_fails_closed_after_attempt() {
    let mut fx = start_stale_locked_fixture(
        "unlock-stale-terminal",
        vec![RefreshOutcome::Terminal {
            message: "oauth invalid_grant".into(),
        }],
    )
    .await;
    let unlocked = fx
        .client
        .call(IpcRequest::Unlock {
            passphrase: SecretText::new("STORE-PASSPHRASE-SECRET-E"),
        })
        .await
        .expect("unlock stale credentials");
    assert!(matches!(unlocked, IpcResult::Unlocked { .. }));
    wait_for_condition("terminal fail-closed after refresh attempt", || {
        fx.backend.refresh_calls() == 1
            && fx
                .store
                .load_credentials()
                .expect("load credentials")
                .is_none()
            && matches!(
                fx.engine.auth_refresh_status(),
                AuthRefreshStatus::Revoked { .. }
            )
    })
    .await;
    assert_eq!(fx.backend.refresh_calls(), 1);
    assert!(fx.backend.own_identity().is_none());
    match fx
        .client
        .call(IpcRequest::Doctor {
            network: false,
            config_path: None,
        })
        .await
        .expect("doctor")
    {
        IpcResult::Doctor { checks, .. } => {
            let refresh = checks
                .iter()
                .find(|check| check.name == "auth_refresh")
                .expect("auth_refresh check");
            assert!(!refresh.ok, "{refresh:?}");
            assert!(refresh.detail.contains("revoked"));
            assert!(!refresh.detail.contains("OLD-STALE"));
        }
        other => panic!("expected doctor, got {other:?}"),
    }
    let ctx = EngineContext {
        profile: "default".into(),
        paths: fx.paths.clone(),
        store: fx.store.clone(),
        connection_id: 1,
        peer_uid: 1000,
        strict_isolation: false,
        local_test_harness: false,
    };
    let error = fx
        .engine
        .refresh_session(&ctx)
        .await
        .expect_err("terminal invalid_grant requires login");
    assert!(matches!(error, EngineError::LoginRequired(_)));
    scan_tree_for_secrets(
        &fx.paths.profile_state_dir,
        &[
            "OLD-STALE-TOKEN",
            "REFRESH-STALE-SECRET",
            "OAUTH-STALE-SECRET",
        ],
    );
    stop_fixture(fx).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn daemon_idle_exit_then_late_unlock_refreshes_past_modeled_expiry() {
    let env = EngineEnv::new("idle-late-unlock");
    let paths = env.paths("default");
    let store = seed_locked_stale_store(&paths);
    let clock = Arc::new(TestClock::new(1_000_000));

    let backend_idle = Arc::new(MockLoginBackend::new());
    let backend_trait: SharedBackend = backend_idle.clone();
    let engine_idle = Arc::new(RuntimeEngine::with_backends_and_clock(
        backend_trait,
        Arc::new(UnavailableRtcBackend),
        clock.clone(),
    ));
    let cancel_idle = CancellationToken::new();
    let config_idle = DaemonConfig::new(paths.clone())
        .expect("daemon config")
        .with_idle_timeout(Duration::from_millis(200));
    let handle_idle =
        spawn_engine_daemon(config_idle, engine_idle, store.clone(), cancel_idle).await;
    let idle_client = ready_client(&paths).await;
    drop(idle_client);
    let report = tokio::time::timeout(Duration::from_secs(3), handle_idle)
        .await
        .expect("daemon idle exit timeout")
        .expect("daemon join")
        .expect("daemon exit");
    assert_eq!(report.reason, mxcat_runtime::DaemonExitReason::IdleTimeout);
    assert_eq!(report.remaining_tasks, 0);
    assert!(report.socket_removed);
    assert!(!paths.socket_path.exists());
    assert_eq!(backend_idle.refresh_calls(), 0);
    assert!(
        store
            .load_credentials()
            .expect("load credentials")
            .is_none(),
        "locked store remains unreadable while the daemon idles out"
    );

    let backend = Arc::new(MockLoginBackend::new());
    backend.push_refresh(refreshed_outcome("NEW-REFRESHED-TOKEN"));
    let backend_trait: SharedBackend = backend.clone();
    let engine = Arc::new(RuntimeEngine::with_backends_and_clock(
        backend_trait,
        Arc::new(UnavailableRtcBackend),
        clock,
    ));
    let cancel = CancellationToken::new();
    let handle = spawn_engine_daemon(
        DaemonConfig::new(paths.clone()).expect("daemon config"),
        engine.clone(),
        store.clone(),
        cancel.clone(),
    )
    .await;
    let mut client = ready_client(&paths).await;
    assert_eq!(
        backend.refresh_calls(),
        0,
        "startup with a locked store must not refresh before unlock"
    );
    let unlocked = client
        .call(IpcRequest::Unlock {
            passphrase: SecretText::new("STORE-PASSPHRASE-SECRET-E"),
        })
        .await
        .expect("late unlock after idle exit");
    assert!(matches!(unlocked, IpcResult::Unlocked { .. }));
    wait_for_condition("late unlock refresh attempt after idle exit", || {
        backend.refresh_calls() == 1
            && store
                .load_credentials()
                .ok()
                .flatten()
                .is_some_and(|creds| creds.access_token.expose() == "NEW-REFRESHED-TOKEN")
    })
    .await;
    wait_for_condition("non-terminal status after idle exit refresh", || {
        matches!(
            engine.auth_refresh_status(),
            AuthRefreshStatus::Healthy { .. } | AuthRefreshStatus::Scheduled { .. }
        )
    })
    .await;
    assert_eq!(backend.refresh_calls(), 1);
    assert_eq!(backend.logout_calls(), 0);
    assert_eq!(backend.discard_calls(), 0);
    match client
        .call(IpcRequest::Doctor {
            network: false,
            config_path: None,
        })
        .await
        .expect("doctor")
    {
        IpcResult::Doctor { checks, .. } => {
            let refresh = checks
                .iter()
                .find(|check| check.name == "auth_refresh")
                .expect("auth_refresh check");
            assert!(refresh.ok, "{refresh:?}");
        }
        other => panic!("expected doctor, got {other:?}"),
    }
    scan_tree_for_secrets(
        &paths.profile_state_dir,
        &[
            "OLD-STALE-TOKEN",
            "NEW-REFRESHED-TOKEN",
            "REFRESH-STALE-SECRET",
            "REFRESH-NEW-SECRET",
            "OAUTH-STALE-SECRET",
            "OAUTH-NEW-SECRET",
        ],
    );
    cancel.cancel();
    let report = tokio::time::timeout(Duration::from_secs(3), handle)
        .await
        .expect("daemon shutdown timeout")
        .expect("daemon join")
        .expect("daemon exit");
    assert_eq!(report.remaining_tasks, 0);
    let _ = env;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn locked_logout_deletes_credentials_and_restart_cannot_restore() {
    let env = EngineEnv::new("locked-logout-delete");
    let paths = env.paths("default");
    let provider = Arc::new(UnlockablePassphraseKeyProvider::with_iterations(1));
    let seed = ProfileStateStore::open(&paths, provider).expect("open seed store");
    seed.unlock("passphrase").expect("unlock seed store");
    seed.save_credentials(&refreshed_credentials("LOCKED-STALE-TOKEN", 10))
        .expect("seed credentials");
    drop(seed);
    let store_impl = ProfileStateStore::open(
        &paths,
        Arc::new(UnlockablePassphraseKeyProvider::with_iterations(1)),
    )
    .expect("reopen store");
    store_impl.unlock("passphrase").expect("unlock store");
    let store: Arc<dyn StateStore> = Arc::new(store_impl);
    let clock = Arc::new(TestClock::new(1_000_000));
    let backend = Arc::new(MockLoginBackend::new());
    let engine = Arc::new(RuntimeEngine::with_backends_and_clock(
        backend.clone(),
        Arc::new(UnavailableRtcBackend),
        clock.clone(),
    ));
    let cancel = CancellationToken::new();
    let handle = spawn_engine_daemon(
        DaemonConfig::new(paths.clone()).expect("daemon config"),
        engine,
        store.clone(),
        cancel.clone(),
    )
    .await;
    let mut client = ready_client(&paths).await;
    assert!(backend.live_session().is_some());

    let locked = client.call(IpcRequest::Lock).await.expect("lock profile");
    assert!(matches!(locked, IpcResult::Locked));
    assert!(store.is_locked());
    let logout = client
        .call(IpcRequest::Logout)
        .await
        .expect("logout while locked must delete credentials");
    assert!(matches!(logout, IpcResult::LoggedOut { .. }));
    assert!(
        !paths.profile_state_dir.join("credentials.enc").exists(),
        "locked logout must unlink credentials.enc"
    );
    assert!(!store.is_locked());

    drop(client);
    cancel.cancel();
    let report = handle.await.expect("daemon join").expect("daemon result");
    assert_eq!(report.remaining_tasks, 0);
    assert!(wait_socket_gone(&paths).await);

    let restarted_store: Arc<dyn StateStore> = Arc::new(
        ProfileStateStore::open(
            &paths,
            Arc::new(UnlockablePassphraseKeyProvider::with_iterations(1)),
        )
        .expect("reopen after locked logout"),
    );
    assert!(restarted_store.load_credentials().expect("load").is_none());
    let restarted_backend = Arc::new(MockLoginBackend::new());
    let restarted_engine = Arc::new(RuntimeEngine::with_backends_and_clock(
        restarted_backend.clone(),
        Arc::new(UnavailableRtcBackend),
        clock,
    ));
    let cancel2 = CancellationToken::new();
    let handle2 = spawn_engine_daemon(
        DaemonConfig::new(paths.clone()).expect("restart config"),
        restarted_engine,
        restarted_store.clone(),
        cancel2.clone(),
    )
    .await;
    let client2 = ready_client(&paths).await;
    assert!(
        restarted_backend
            .state
            .lock()
            .unwrap()
            .restore_requests
            .is_empty(),
        "restart must not restore credentials deleted while locked"
    );
    assert!(restarted_store.load_credentials().unwrap().is_none());
    drop(client2);
    cancel2.cancel();
    let report2 = handle2
        .await
        .expect("restart join")
        .expect("restart result");
    assert_eq!(report2.remaining_tasks, 0);
    assert!(wait_socket_gone(&paths).await);
    let _ = env;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn locked_successful_refresh_persists_rotated_credentials_before_lock() {
    let mut fx = start_seeded_fixture(
        "locked-successful-refresh",
        ApprovalState::empty(),
        Vec::new(),
    )
    .await;
    assert_live_session_and_credentials_coherent(&fx);
    let gate = fx.backend.block_next_refresh_session();
    let mut rotated = refreshed_credentials("REFRESHED-TOKEN", 20);
    rotated.refresh_token = Some(SecretText::new("ROTATED-REFRESH-TOKEN"));
    fx.backend.push_refresh(RefreshOutcome::Refreshed {
        confirmation: LoginConfirmation {
            user_id: "@alice:example.org".into(),
            device_id: "DEV1".into(),
            is_guest: false,
        },
        credentials: rotated,
    });
    let engine = fx.engine.clone();
    let ctx = fx.context();
    let refresh_task = tokio::spawn(async move { engine.refresh_session(&ctx).await });
    assert!(gate.wait_entered(Duration::from_secs(3)).await);
    let lock_paths = fx.paths.clone();
    let lock_task = tokio::spawn(async move {
        let mut client = ready_client(&lock_paths).await;
        client.call(IpcRequest::Lock).await
    });
    gate.release();
    let refreshed = refresh_task
        .await
        .expect("refresh join")
        .expect("successful refresh must persist before lock key drop");
    assert_eq!(refreshed.access_token.expose(), "REFRESHED-TOKEN");
    let locked = lock_task.await.expect("lock join").expect("lock profile");
    assert!(matches!(locked, IpcResult::Locked));
    assert!(fx.store.is_locked());
    assert!(
        fx.paths.profile_state_dir.join("credentials.enc").exists(),
        "locked successful refresh must preserve credentials.enc"
    );
    // A fresh store reader proves the rotated single-use token is already on
    // disk while the daemon is locked, so a daemon exit/restart cannot lose it.
    let persisted_store = ProfileStateStore::open(
        &fx.paths,
        Arc::new(UnlockablePassphraseKeyProvider::with_iterations(1)),
    )
    .expect("reopen store while daemon locked");
    persisted_store
        .unlock("passphrase")
        .expect("unlock disk copy");
    let persisted = persisted_store
        .load_credentials()
        .expect("load persisted credentials")
        .expect("rotated credentials persisted before lock");
    assert_eq!(persisted.access_token.expose(), "REFRESHED-TOKEN");
    assert_eq!(
        persisted.refresh_token.as_ref().map(SecretText::expose),
        Some("ROTATED-REFRESH-TOKEN")
    );
    drop(persisted_store);
    assert!(fx.backend.live_session().is_some());
    assert_eq!(fx.backend.discard_calls(), 0);
    assert!(matches!(
        fx.engine.auth_refresh_status(),
        AuthRefreshStatus::Locked
    ));

    let unlocked = fx
        .client
        .call(IpcRequest::Unlock {
            passphrase: SecretText::new("passphrase"),
        })
        .await
        .expect("unlock after locked refresh");
    assert!(matches!(
        unlocked,
        IpcResult::Unlocked { user: Some(_), .. }
    ));
    let stored = fx
        .store
        .load_credentials()
        .expect("load stored credentials")
        .expect("persisted refreshed credentials");
    assert_eq!(stored.access_token.expose(), "REFRESHED-TOKEN");
    assert_eq!(
        stored.refresh_token.as_ref().map(SecretText::expose),
        Some("ROTATED-REFRESH-TOKEN")
    );
    assert_live_session_and_credentials_coherent(&fx);
    fx.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn locked_terminal_refresh_deletes_credentials_and_restart_cannot_restore() {
    let fx = start_seeded_fixture(
        "locked-terminal-refresh",
        ApprovalState::empty(),
        Vec::new(),
    )
    .await;
    assert_live_session_and_credentials_coherent(&fx);
    let gate = fx.backend.block_next_refresh_session();
    fx.backend.push_refresh(RefreshOutcome::Terminal {
        message: "oauth grant revoked".into(),
    });
    let engine = fx.engine.clone();
    let ctx = fx.context();
    let refresh_task = tokio::spawn(async move { engine.refresh_session(&ctx).await });
    assert!(gate.wait_entered(Duration::from_secs(3)).await);
    let lock_paths = fx.paths.clone();
    let lock_task = tokio::spawn(async move {
        let mut client = ready_client(&lock_paths).await;
        client.call(IpcRequest::Lock).await
    });
    gate.release();
    let error = refresh_task
        .await
        .expect("refresh join")
        .expect_err("terminal refresh before lock fails closed");
    assert!(matches!(error, EngineError::LoginRequired(_)));
    let locked = lock_task.await.expect("lock join").expect("lock profile");
    assert!(matches!(locked, IpcResult::Locked));
    assert!(
        !fx.paths.profile_state_dir.join("credentials.enc").exists(),
        "locked terminal refresh must unlink credentials.enc"
    );
    assert!(!fx.store.is_locked());
    assert!(fx.store.load_credentials().unwrap().is_none());

    let env = fx.shutdown_keep_env().await;
    let paths = env.paths("default");
    let restarted_store: Arc<dyn StateStore> = Arc::new(
        ProfileStateStore::open(
            &paths,
            Arc::new(UnlockablePassphraseKeyProvider::with_iterations(1)),
        )
        .expect("reopen store"),
    );
    assert!(restarted_store.load_credentials().expect("load").is_none());
    let restarted_backend = Arc::new(MockLoginBackend::new());
    let clock = Arc::new(TestClock::new(2_000_000));
    let restarted_engine = Arc::new(RuntimeEngine::with_backends_and_clock(
        restarted_backend.clone(),
        Arc::new(UnavailableRtcBackend),
        clock,
    ));
    let cancel = CancellationToken::new();
    let handle = spawn_engine_daemon(
        DaemonConfig::new(paths.clone()).expect("restart config"),
        restarted_engine,
        restarted_store,
        cancel.clone(),
    )
    .await;
    let client = ready_client(&paths).await;
    assert!(
        restarted_backend
            .state
            .lock()
            .unwrap()
            .restore_requests
            .is_empty(),
        "restart must not restore credentials cleared while locked"
    );
    drop(client);
    cancel.cancel();
    let report = handle.await.expect("restart join").expect("restart result");
    assert_eq!(report.remaining_tasks, 0);
    assert!(wait_socket_gone(&paths).await);
    let _ = env;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn restore_time_refresh_persists_rotated_credentials_and_restart_uses_them() {
    let env = EngineEnv::new("restore-refresh-persist");
    let paths = env.paths("default");
    {
        let seed = ProfileStateStore::open(
            &paths,
            Arc::new(UnlockablePassphraseKeyProvider::with_iterations(1)),
        )
        .expect("open seed store");
        seed.unlock("passphrase").expect("unlock seed store");
        seed.save_credentials(&refreshed_credentials("OLD-RESTORE-TOKEN", 10))
            .expect("seed credentials");
    }
    let store: Arc<dyn StateStore> = Arc::new(
        ProfileStateStore::open(
            &paths,
            Arc::new(UnlockablePassphraseKeyProvider::with_iterations(1)),
        )
        .expect("reopen locked store"),
    );
    let clock = Arc::new(TestClock::new(1_000_000));
    let backend = Arc::new(MockLoginBackend::new());
    backend.push_restore_refreshed(refreshed_credentials("ROTATED-RESTORE-TOKEN", 20));
    let engine = Arc::new(RuntimeEngine::with_backends_and_clock(
        backend.clone(),
        Arc::new(UnavailableRtcBackend),
        clock.clone(),
    ));
    let cancel = CancellationToken::new();
    let handle = spawn_engine_daemon(
        DaemonConfig::new(paths.clone()).expect("daemon config"),
        engine,
        store.clone(),
        cancel.clone(),
    )
    .await;
    let mut client = ready_client(&paths).await;
    let unlocked = client
        .call(IpcRequest::Unlock {
            passphrase: SecretText::new("passphrase"),
        })
        .await
        .expect("unlock with restore-time refresh");
    assert!(matches!(
        unlocked,
        IpcResult::Unlocked { user: Some(_), .. }
    ));
    let persisted = store
        .load_credentials()
        .expect("load persisted refresh")
        .expect("rotated credentials must be persisted");
    assert_eq!(persisted.access_token.expose(), "ROTATED-RESTORE-TOKEN");
    assert!(
        persisted.access_token_expires_at_ms.is_some(),
        "refreshed credentials must have stamped expiry"
    );
    let live = backend.live_session().expect("restored live session");
    assert_eq!(live.identity.user_id, persisted.user_id);
    assert_eq!(live.identity.device_id, persisted.device_id);

    drop(client);
    cancel.cancel();
    let report = handle.await.expect("daemon join").expect("daemon result");
    assert_eq!(report.remaining_tasks, 0);
    assert!(wait_socket_gone(&paths).await);

    let restarted_store: Arc<dyn StateStore> = Arc::new(
        ProfileStateStore::open(
            &paths,
            Arc::new(UnlockablePassphraseKeyProvider::with_iterations(1)),
        )
        .expect("reopen restarted store"),
    );
    assert!(restarted_store.is_locked());
    let restarted_backend = Arc::new(MockLoginBackend::new());
    let clock2 = Arc::new(TestClock::new(2_000_000));
    let restarted_engine = Arc::new(RuntimeEngine::with_backends_and_clock(
        restarted_backend.clone(),
        Arc::new(UnavailableRtcBackend),
        clock2,
    ));
    let cancel2 = CancellationToken::new();
    let handle2 = spawn_engine_daemon(
        DaemonConfig::new(paths.clone()).expect("restart config"),
        restarted_engine,
        restarted_store,
        cancel2.clone(),
    )
    .await;
    let mut client2 = ready_client(&paths).await;
    let unlocked2 = client2
        .call(IpcRequest::Unlock {
            passphrase: SecretText::new("passphrase"),
        })
        .await
        .expect("unlock after restart");
    assert!(matches!(
        unlocked2,
        IpcResult::Unlocked { user: Some(_), .. }
    ));
    {
        let guard = restarted_backend.state.lock().unwrap();
        let restore = guard.restore_requests.last().expect("restore request");
        assert_eq!(
            restore.access_token, "ROTATED-RESTORE-TOKEN",
            "restart must restore using the rotated token persisted during unlock"
        );
    }
    drop(client2);
    cancel2.cancel();
    let report2 = handle2
        .await
        .expect("restart join")
        .expect("restart result");
    assert_eq!(report2.remaining_tasks, 0);
    assert!(wait_socket_gone(&paths).await);
    let _ = env;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn restore_time_refresh_failure_persists_rotated_credentials_for_retry() {
    let env = EngineEnv::new("restore-refresh-failure-persist");
    let paths = env.paths("default");
    {
        let seed = ProfileStateStore::open(
            &paths,
            Arc::new(UnlockablePassphraseKeyProvider::with_iterations(1)),
        )
        .expect("open seed store");
        seed.unlock("passphrase").expect("unlock seed store");
        seed.save_credentials(&refreshed_credentials("OLD-RESTORE-TOKEN", 10))
            .expect("seed credentials");
    }
    let store: Arc<dyn StateStore> = Arc::new(
        ProfileStateStore::open(
            &paths,
            Arc::new(UnlockablePassphraseKeyProvider::with_iterations(1)),
        )
        .expect("reopen locked store"),
    );
    let clock = Arc::new(TestClock::new(1_000_000));
    let backend = Arc::new(MockLoginBackend::new());
    backend.fail_next_restore_network_with_refreshed(
        "transient whoami failure after refresh",
        refreshed_credentials("ROTATED-ON-ERROR-TOKEN", 20),
    );
    let engine = Arc::new(RuntimeEngine::with_backends_and_clock(
        backend.clone(),
        Arc::new(UnavailableRtcBackend),
        clock.clone(),
    ));
    let cancel = CancellationToken::new();
    let handle = spawn_engine_daemon(
        DaemonConfig::new(paths.clone()).expect("daemon config"),
        engine,
        store.clone(),
        cancel.clone(),
    )
    .await;
    let mut client = ready_client(&paths).await;
    let error = client
        .call(IpcRequest::Unlock {
            passphrase: SecretText::new("passphrase"),
        })
        .await
        .expect_err("transient post-refresh failure must fail the unlock");
    assert_eq!(error.code, "NETWORK_FAILURE");
    assert!(
        store.is_locked(),
        "failed unlock must re-lock the profile store"
    );
    store
        .unlock("passphrase")
        .expect("unlock store to inspect persisted rotation");
    let persisted = store
        .load_credentials()
        .expect("load persisted rotation")
        .expect("rotated credentials must be persisted despite restore failure");
    assert_eq!(persisted.access_token.expose(), "ROTATED-ON-ERROR-TOKEN");
    assert!(
        persisted.access_token_expires_at_ms.is_some(),
        "rotated credentials must have stamped expiry"
    );
    assert!(backend.live_session().is_none());

    let unlocked = client
        .call(IpcRequest::Unlock {
            passphrase: SecretText::new("passphrase"),
        })
        .await
        .expect("retry unlock uses persisted rotated credentials");
    assert!(matches!(
        unlocked,
        IpcResult::Unlocked { user: Some(_), .. }
    ));
    {
        let guard = backend.state.lock().unwrap();
        let restore = guard.restore_requests.last().expect("restore request");
        assert_eq!(
            restore.access_token, "ROTATED-ON-ERROR-TOKEN",
            "retry must restore using the rotated credentials surfaced by the failed restore"
        );
    }
    drop(client);
    cancel.cancel();
    let report = handle.await.expect("daemon join").expect("daemon result");
    assert_eq!(report.remaining_tasks, 0);
    assert!(wait_socket_gone(&paths).await);
    let _ = env;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn unlock_restore_terminal_failure_with_rotated_credentials_clears_credentials() {
    let env = EngineEnv::new("unlock-restore-terminal-refresh-clear");
    let paths = env.paths("default");
    {
        let seed = ProfileStateStore::open(
            &paths,
            Arc::new(UnlockablePassphraseKeyProvider::with_iterations(1)),
        )
        .expect("open seed store");
        seed.unlock("passphrase").expect("unlock seed store");
        seed.save_credentials(&refreshed_credentials("OLD-RESTORE-TOKEN", 10))
            .expect("seed credentials");
    }
    let store: Arc<dyn StateStore> = Arc::new(
        ProfileStateStore::open(
            &paths,
            Arc::new(UnlockablePassphraseKeyProvider::with_iterations(1)),
        )
        .expect("reopen locked store"),
    );
    let clock = Arc::new(TestClock::new(1_000_000));
    let backend = Arc::new(MockLoginBackend::new());
    backend.fail_next_restore_login_required_with_refreshed(
        "restored session rejected after refresh",
        refreshed_credentials("ROTATED-TERMINAL-TOKEN", 20),
    );
    let engine = Arc::new(RuntimeEngine::with_backends_and_clock(
        backend.clone(),
        Arc::new(UnavailableRtcBackend),
        clock,
    ));
    let cancel = CancellationToken::new();
    let handle = spawn_engine_daemon(
        DaemonConfig::new(paths.clone()).expect("daemon config"),
        engine,
        store.clone(),
        cancel.clone(),
    )
    .await;
    let mut client = ready_client(&paths).await;
    let error = client
        .call(IpcRequest::Unlock {
            passphrase: SecretText::new("passphrase"),
        })
        .await
        .expect_err("terminal restore failure with rotated credentials must fail closed");
    assert_eq!(error.code, "LOGIN_REQUIRED");
    assert!(
        store.load_credentials().unwrap().is_none(),
        "terminal unlock restore failure must clear rotated credentials"
    );
    assert!(!paths.profile_state_dir.join("credentials.enc").exists());
    assert!(backend.live_session().is_none());
    let devices = client
        .call(IpcRequest::Devices)
        .await
        .expect_err("terminal restore failure leaves no session");
    assert_eq!(devices.code, "LOGIN_REQUIRED");
    drop(client);
    cancel.cancel();
    let report = handle.await.expect("daemon join").expect("daemon result");
    assert_eq!(report.remaining_tasks, 0);
    let _ = env;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn restore_time_refresh_identity_mismatch_fails_closed() {
    let mut fx = start_policy_fixture("restore-refresh-mismatch", false, true).await;
    let mut mismatched = refreshed_credentials("WRONG-DEVICE-TOKEN", 20);
    mismatched.device_id = "DEV-OTHER".to_owned();
    fx.backend.push_restore_refreshed(mismatched);
    let error = fx
        .client
        .call(IpcRequest::Unlock {
            passphrase: SecretText::new("STORE-PASSPHRASE-SECRET-E"),
        })
        .await
        .expect_err("identity-changing restore refresh must fail closed");
    assert_eq!(error.code, "LOGIN_ACCOUNT_MISMATCH");
    assert!(fx.store.load_credentials().unwrap().is_none());
    assert!(fx.backend.live_session().is_none());
    assert!(fx.backend.logout_calls() >= 1);
    stop_fixture(fx).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn startup_restore_rotation_persist_failure_fails_closed() {
    let env = EngineEnv::new("restore-refresh-persist-fail");
    let paths = env.paths("default");
    let provider = Arc::new(UnlockablePassphraseKeyProvider::with_iterations(1));
    let store_impl = ProfileStateStore::open(&paths, provider).expect("open store");
    store_impl.unlock("passphrase").expect("unlock store");
    store_impl
        .save_credentials(&refreshed_credentials("OLD-RESTORE-TOKEN", 10))
        .expect("seed credentials");
    let base: Arc<dyn StateStore> = Arc::new(store_impl);
    let controlled = ControlledStore::new(base);
    controlled.set_fail_credentials_save(true);
    let clock = Arc::new(TestClock::new(1_000_000));
    let backend = Arc::new(MockLoginBackend::new());
    backend.fail_next_restore_network_with_refreshed(
        "transient failure after refresh",
        refreshed_credentials("ROTATED-UNPERSISTED-TOKEN", 20),
    );
    let engine = Arc::new(RuntimeEngine::with_backends_and_clock(
        backend.clone(),
        Arc::new(UnavailableRtcBackend),
        clock,
    ));
    engine.attach_store(controlled.clone());
    let state = controlled.load_restored().expect("restored state");
    let error = engine
        .restore(state)
        .await
        .expect_err("failed rotated credential persistence must fail restore closed");
    assert_eq!(error.code, "STORAGE_FAILURE");
    assert!(
        controlled
            .load_credentials()
            .expect("load credentials")
            .is_none(),
        "failed rotated credential persistence must clear the stale session"
    );
    assert!(backend.live_session().is_none());
    let _ = env;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn failed_relogin_preserves_seeded_session_on_denial_and_mismatch() {
    let mut fx = start_seeded_fixture("relogin-preserve", ApprovalState::empty(), Vec::new()).await;
    assert_eq!(
        assert_live_session_and_credentials_coherent(&fx).0,
        "OLD-TOKEN"
    );
    let user = "@alice:example.org";
    let passphrase = Some(SecretText::new("passphrase"));

    fx.backend.push_outcome(LoginPollOutcome::AccessDenied);
    let started = fx
        .client
        .call(IpcRequest::Login {
            user: user.to_owned(),
            homeserver: None,
            passphrase: passphrase.clone(),
            strict_isolation: false,
            device_name: None,
        })
        .await
        .expect("start denied re-login");
    let login_id = match started {
        IpcResult::LoginStarted {
            login_id: Some(id), ..
        } => id,
        other => panic!("expected LoginStarted, got {other:?}"),
    };
    fx.clock.advance(1_000);
    let error = fx
        .client
        .call(IpcRequest::LoginPoll { login_id })
        .await
        .expect_err("denied re-login");
    assert_eq!(error.code, "LOGIN_DENIED");
    assert_eq!(
        assert_live_session_and_credentials_coherent(&fx).0,
        "OLD-TOKEN",
        "failed re-login denial must preserve the seeded live session and credentials"
    );
    assert_eq!(fx.backend.logout_calls(), 0);
    assert_eq!(fx.backend.discard_calls(), 0);

    fx.backend.push_outcome(LoginPollOutcome::AccountMismatch);
    let started = fx
        .client
        .call(IpcRequest::Login {
            user: user.to_owned(),
            homeserver: None,
            passphrase,
            strict_isolation: false,
            device_name: None,
        })
        .await
        .expect("start mismatched re-login");
    let login_id = match started {
        IpcResult::LoginStarted {
            login_id: Some(id), ..
        } => id,
        other => panic!("expected LoginStarted, got {other:?}"),
    };
    fx.clock.advance(1_000);
    let error = fx
        .client
        .call(IpcRequest::LoginPoll { login_id })
        .await
        .expect_err("mismatched re-login");
    assert_eq!(error.code, "LOGIN_ACCOUNT_MISMATCH");
    assert_eq!(
        assert_live_session_and_credentials_coherent(&fx).0,
        "OLD-TOKEN",
        "failed re-login mismatch must preserve the seeded live session and credentials"
    );
    assert_eq!(fx.backend.logout_calls(), 0);
    assert_eq!(fx.backend.discard_calls(), 0);
    fx.client
        .call(IpcRequest::Devices)
        .await
        .expect("preserved session remains usable");
    fx.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn login_cancel_during_rejected_poll_restores_seeded_session() {
    let mut fx =
        start_seeded_fixture("relogin-cancel-restore", ApprovalState::empty(), Vec::new()).await;
    let user = "@alice:example.org";
    assert_eq!(
        assert_live_session_and_credentials_coherent(&fx).0,
        "OLD-TOKEN"
    );
    fx.backend.push_outcome(success_outcome(
        user,
        "DEV-NEW",
        "https://matrix.example.org",
        "CANCELLED-RELOGIN-TOKEN",
    ));
    let gate = fx.backend.block_next_poll_login();
    let started = fx
        .client
        .call(IpcRequest::Login {
            user: user.to_owned(),
            homeserver: None,
            passphrase: Some(SecretText::new("passphrase")),
            strict_isolation: false,
            device_name: None,
        })
        .await
        .expect("start re-login");
    let login_id = match started {
        IpcResult::LoginStarted {
            login_id: Some(id), ..
        } => id,
        other => panic!("expected LoginStarted, got {other:?}"),
    };
    fx.clock.advance(1_000);
    let paths = fx.paths.clone();
    let poll_id = login_id.clone();
    let poll_task = tokio::spawn(async move {
        let mut client = ready_client(&paths).await;
        client
            .call(IpcRequest::LoginPoll { login_id: poll_id })
            .await
    });
    assert!(gate.wait_entered(Duration::from_secs(3)).await);
    let cancelled = fx
        .client
        .call(IpcRequest::LoginCancel {
            login_id: login_id.clone(),
        })
        .await
        .expect("cancel during re-login poll");
    assert!(matches!(cancelled, IpcResult::LoginCancelled { .. }));
    gate.release();
    let poll_error = poll_task
        .await
        .expect("poll join")
        .expect_err("cancelled poll must not complete");
    assert_eq!(poll_error.code, "NOT_FOUND");
    let (token, restored) = assert_live_session_and_credentials_coherent(&fx);
    assert_eq!(
        token, "OLD-TOKEN",
        "cancelled re-login must restore the prior live session and credentials"
    );
    assert_eq!(restored.identity.device_id, "DEV1");
    assert_eq!(
        fx.store
            .load_account_binding()
            .unwrap()
            .expect("binding preserved")
            .user_id,
        user
    );
    assert!(
        fx.backend.logout_calls() >= 1,
        "cancelled candidate session must be logged out"
    );
    fx.clock.advance(1_000);
    let stale = fx
        .client
        .call(IpcRequest::LoginPoll { login_id })
        .await
        .expect_err("cancelled pending flow must be cleared");
    assert_eq!(stale.code, "NOT_FOUND");
    fx.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn connection_disconnect_cancels_unacknowledged_relogin_and_restores_session() {
    let mut fx = start_seeded_fixture(
        "relogin-disconnect-restore",
        ApprovalState::empty(),
        Vec::new(),
    )
    .await;
    let user = "@alice:example.org";
    assert_eq!(
        assert_live_session_and_credentials_coherent(&fx).0,
        "OLD-TOKEN"
    );
    fx.backend.push_outcome(success_outcome(
        user,
        "DEV-NEW",
        "https://matrix.example.org",
        "DISCONNECT-RELOGIN-TOKEN",
    ));
    let gate = fx.backend.block_next_poll_login();
    let ctx = EngineContext {
        profile: "default".into(),
        paths: fx.paths.clone(),
        store: fx.store.clone(),
        connection_id: 4242,
        peer_uid: 1000,
        strict_isolation: false,
        local_test_harness: false,
    };
    let started = fx
        .engine
        .handle_command(
            &ctx,
            EngineCommand::Login {
                user: user.to_owned(),
                homeserver: None,
                passphrase: Some(SecretText::new("passphrase")),
                strict_isolation: false,
                device_name: None,
            },
        )
        .await
        .expect("start unacknowledged re-login");
    let login_id = match started {
        IpcResult::LoginStarted {
            login_id: Some(id), ..
        } => id,
        other => panic!("expected LoginStarted, got {other:?}"),
    };
    fx.clock.advance(1_000);
    let paths = fx.paths.clone();
    let poll_id = login_id.clone();
    let poll_task = tokio::spawn(async move {
        let mut client = ready_client(&paths).await;
        client
            .call(IpcRequest::LoginPoll { login_id: poll_id })
            .await
    });
    assert!(gate.wait_entered(Duration::from_secs(3)).await);
    fx.engine.connection_closed(4242).await;
    gate.release();
    let poll_error = poll_task
        .await
        .expect("poll join")
        .expect_err("disconnected flow must not complete");
    assert_eq!(poll_error.code, "NOT_FOUND");
    let (token, restored) = assert_live_session_and_credentials_coherent(&fx);
    assert_eq!(
        token, "OLD-TOKEN",
        "disconnect cancellation must restore the prior live session and credentials"
    );
    assert_eq!(restored.identity.device_id, "DEV1");
    assert!(
        fx.backend.logout_calls() >= 1,
        "disconnected candidate session must be logged out"
    );
    fx.clock.advance(1_000);
    let stale = fx
        .client
        .call(IpcRequest::LoginPoll { login_id })
        .await
        .expect_err("disconnected pending flow must be cleared");
    assert_eq!(stale.code, "NOT_FOUND");
    fx.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn failed_relogin_poll_keeps_seeded_session_and_clears_pending() {
    let mut fx =
        start_seeded_fixture("relogin-failed-keep", ApprovalState::empty(), Vec::new()).await;
    let user = "@alice:example.org";
    assert_eq!(
        assert_live_session_and_credentials_coherent(&fx).0,
        "OLD-TOKEN"
    );
    fx.backend
        .push_outcome(LoginPollOutcome::Failed("login was cancelled".into()));
    let started = fx
        .client
        .call(IpcRequest::Login {
            user: user.to_owned(),
            homeserver: None,
            passphrase: Some(SecretText::new("passphrase")),
            strict_isolation: false,
            device_name: None,
        })
        .await
        .expect("start re-login");
    let login_id = match started {
        IpcResult::LoginStarted {
            login_id: Some(id), ..
        } => id,
        other => panic!("expected LoginStarted, got {other:?}"),
    };
    fx.clock.advance(1_000);
    let error = fx
        .client
        .call(IpcRequest::LoginPoll {
            login_id: login_id.clone(),
        })
        .await
        .expect_err("failed re-login poll");
    assert_eq!(error.code, "MATRIX_BACKEND_FAILURE");
    assert_eq!(
        assert_live_session_and_credentials_coherent(&fx).0,
        "OLD-TOKEN",
        "failed re-login poll must preserve the seeded live session"
    );
    fx.clock.advance(1_000);
    let stale = fx
        .client
        .call(IpcRequest::LoginPoll { login_id })
        .await
        .expect_err("failed pending flow must be cleared");
    assert_eq!(stale.code, "NOT_FOUND");
    fx.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn lock_during_inflight_relogin_poll_cleanup_preserves_credentials_for_unlock() {
    let mut fx = start_seeded_fixture(
        "relogin-lock-poll-preserve",
        ApprovalState::empty(),
        Vec::new(),
    )
    .await;
    let user = "@alice:example.org";
    assert_eq!(
        assert_live_session_and_credentials_coherent(&fx).0,
        "OLD-TOKEN"
    );
    fx.backend.push_outcome(success_outcome(
        user,
        "DEV-NEW",
        "https://matrix.example.org",
        "LOCKED-RACING-RELOGIN-TOKEN",
    ));
    let gate = fx.backend.block_next_poll_login();
    let started = fx
        .client
        .call(IpcRequest::Login {
            user: user.to_owned(),
            homeserver: None,
            passphrase: Some(SecretText::new("passphrase")),
            strict_isolation: false,
            device_name: None,
        })
        .await
        .expect("start re-login");
    let login_id = match started {
        IpcResult::LoginStarted {
            login_id: Some(id), ..
        } => id,
        other => panic!("expected LoginStarted, got {other:?}"),
    };
    fx.clock.advance(1_000);
    let paths = fx.paths.clone();
    let poll_id = login_id.clone();
    let poll_task = tokio::spawn(async move {
        let mut client = ready_client(&paths).await;
        client
            .call(IpcRequest::LoginPoll { login_id: poll_id })
            .await
    });
    assert!(gate.wait_entered(Duration::from_secs(3)).await);
    let credentials_path = fx.paths.profile_state_dir.join("credentials.enc");
    let credentials_before = fs::read(&credentials_path).expect("credentials file present");
    let locked = fx
        .client
        .call(IpcRequest::Lock)
        .await
        .expect("lock while login poll is in flight");
    assert!(matches!(locked, IpcResult::Locked));
    assert!(fx.store.is_locked());
    assert_eq!(
        fs::read(&credentials_path).expect("credentials file after lock"),
        credentials_before,
        "Lock must leave credentials.enc intact while a login poll is in flight"
    );
    gate.release();
    let poll_error = poll_task
        .await
        .expect("poll join")
        .expect_err("locked poll cleanup must not complete login");
    assert_eq!(poll_error.code, "NOT_FOUND");
    assert!(fx.store.is_locked());
    assert_eq!(
        fs::read(&credentials_path).expect("credentials file after poll cleanup"),
        credentials_before,
        "locked poll cleanup must not delete or rewrite credentials.enc"
    );
    let unlocked = fx
        .client
        .call(IpcRequest::Unlock {
            passphrase: SecretText::new("passphrase"),
        })
        .await
        .expect("unlock after locked poll cleanup");
    match unlocked {
        IpcResult::Unlocked {
            user: Some(unlocked_user),
            device: Some(device),
            ..
        } => {
            assert_eq!(unlocked_user, user);
            assert_eq!(device, "DEV1");
        }
        other => panic!("expected prior session to unlock, got {other:?}"),
    }
    let (token, restored) = assert_live_session_and_credentials_coherent(&fx);
    assert_eq!(token, "OLD-TOKEN");
    assert_eq!(restored.identity.device_id, "DEV1");
    fx.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn lock_during_inflight_relogin_refresh_cleanup_retains_rotated_credentials() {
    let mut fx = start_seeded_fixture(
        "relogin-lock-poll-refresh",
        ApprovalState::empty(),
        Vec::new(),
    )
    .await;
    let user = "@alice:example.org";
    assert_eq!(
        assert_live_session_and_credentials_coherent(&fx).0,
        "OLD-TOKEN"
    );
    fx.backend.push_outcome(success_outcome(
        user,
        "DEV-NEW",
        "https://matrix.example.org",
        "LOCKED-RACING-RELOGIN-TOKEN",
    ));
    fx.backend
        .push_restore_refreshed(refreshed_credentials("ROTATED-ON-LOCK-TOKEN", 20));
    let gate = fx.backend.block_next_poll_login();
    let started = fx
        .client
        .call(IpcRequest::Login {
            user: user.to_owned(),
            homeserver: None,
            passphrase: Some(SecretText::new("passphrase")),
            strict_isolation: false,
            device_name: None,
        })
        .await
        .expect("start re-login");
    let login_id = match started {
        IpcResult::LoginStarted {
            login_id: Some(id), ..
        } => id,
        other => panic!("expected LoginStarted, got {other:?}"),
    };
    fx.clock.advance(1_000);
    let paths = fx.paths.clone();
    let poll_id = login_id.clone();
    let poll_task = tokio::spawn(async move {
        let mut client = ready_client(&paths).await;
        client
            .call(IpcRequest::LoginPoll { login_id: poll_id })
            .await
    });
    assert!(gate.wait_entered(Duration::from_secs(3)).await);
    let locked = fx
        .client
        .call(IpcRequest::Lock)
        .await
        .expect("lock while login poll is in flight");
    assert!(matches!(locked, IpcResult::Locked));
    assert!(fx.store.is_locked());
    gate.release();
    let poll_error = poll_task
        .await
        .expect("poll join")
        .expect_err("locked poll cleanup must not complete login");
    assert_eq!(poll_error.code, "NOT_FOUND");
    assert!(fx.store.is_locked());
    let unlocked = fx
        .client
        .call(IpcRequest::Unlock {
            passphrase: SecretText::new("passphrase"),
        })
        .await
        .expect("unlock after locked rotated-credential restore");
    match unlocked {
        IpcResult::Unlocked {
            user: Some(unlocked_user),
            device: Some(device),
            ..
        } => {
            assert_eq!(unlocked_user, user);
            assert_eq!(device, "DEV1");
        }
        other => panic!("expected rotated prior session to unlock, got {other:?}"),
    }
    let (token, restored) = assert_live_session_and_credentials_coherent(&fx);
    assert_eq!(token, "ROTATED-ON-LOCK-TOKEN");
    assert_eq!(restored.identity.device_id, "DEV1");
    fx.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn lock_during_invalid_candidate_cleanup_preserves_credentials() {
    let mut fx = start_failed_restore_fixture("lock-invalid-cleanup").await;
    let user = "@alice:example.org";
    fx.backend.set_expected_device("DEV-EXPECTED");
    fx.backend.push_outcome(success_outcome(
        user,
        "DEV-NEW",
        "https://matrix.example.org",
        "INVALID-CANDIDATE-TOKEN",
    ));
    let gate = fx.backend.block_next_poll_login();
    let login_id = start_device_login(&mut fx, user).await;
    fx.clock.advance(1_000);
    let paths = fx.paths.clone();
    let poll_id = login_id.clone();
    let poll_task = tokio::spawn(async move {
        let mut client = ready_client(&paths).await;
        client
            .call(IpcRequest::LoginPoll { login_id: poll_id })
            .await
    });
    assert!(gate.wait_entered(Duration::from_secs(3)).await);
    let credentials_path = fx.paths.profile_state_dir.join("credentials.enc");
    let credentials_before = fs::read(&credentials_path).expect("credentials present");
    let locked = fx
        .client
        .call(IpcRequest::Lock)
        .await
        .expect("lock while invalid candidate poll is in flight");
    assert!(matches!(locked, IpcResult::Locked));
    assert!(fx.store.is_locked());
    gate.release();
    let poll_error = poll_task
        .await
        .expect("poll join")
        .expect_err("locked invalid candidate cleanup must not complete login");
    assert_eq!(poll_error.code, "NOT_FOUND");
    assert!(fx.store.is_locked());
    assert_eq!(
        fs::read(&credentials_path).expect("credentials after invalid cleanup"),
        credentials_before,
        "locked invalid candidate cleanup must preserve credentials.enc"
    );
    unlock_after_locked_cleanup(&mut fx, user).await;
    fx.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn lock_during_failed_poll_cleanup_preserves_credentials() {
    let mut fx = start_failed_restore_fixture("lock-failed-cleanup").await;
    let user = "@alice:example.org";
    fx.backend
        .push_outcome(LoginPollOutcome::Failed("login was cancelled".into()));
    let gate = fx.backend.block_next_poll_login();
    let login_id = start_device_login(&mut fx, user).await;
    fx.clock.advance(1_000);
    let paths = fx.paths.clone();
    let poll_id = login_id.clone();
    let poll_task = tokio::spawn(async move {
        let mut client = ready_client(&paths).await;
        client
            .call(IpcRequest::LoginPoll { login_id: poll_id })
            .await
    });
    assert!(gate.wait_entered(Duration::from_secs(3)).await);
    let credentials_path = fx.paths.profile_state_dir.join("credentials.enc");
    let credentials_before = fs::read(&credentials_path).expect("credentials present");
    let locked = fx
        .client
        .call(IpcRequest::Lock)
        .await
        .expect("lock while failed poll is in flight");
    assert!(matches!(locked, IpcResult::Locked));
    assert!(fx.store.is_locked());
    gate.release();
    let poll_error = poll_task
        .await
        .expect("poll join")
        .expect_err("locked failed poll cleanup must not complete login");
    assert_eq!(poll_error.code, "NOT_FOUND");
    assert!(fx.store.is_locked());
    assert_eq!(
        fs::read(&credentials_path).expect("credentials after failed cleanup"),
        credentials_before,
        "locked failed poll cleanup must preserve credentials.enc"
    );
    unlock_after_locked_cleanup(&mut fx, user).await;
    fx.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn lock_during_poll_error_cleanup_preserves_credentials() {
    let mut fx = start_failed_restore_fixture("lock-poll-error-cleanup").await;
    let user = "@alice:example.org";
    fx.backend.fail_next_poll("poll transport failed");
    let gate = fx.backend.block_next_poll_login();
    let login_id = start_device_login(&mut fx, user).await;
    fx.clock.advance(1_000);
    let paths = fx.paths.clone();
    let poll_id = login_id.clone();
    let poll_task = tokio::spawn(async move {
        let mut client = ready_client(&paths).await;
        client
            .call(IpcRequest::LoginPoll { login_id: poll_id })
            .await
    });
    assert!(gate.wait_entered(Duration::from_secs(3)).await);
    let credentials_path = fx.paths.profile_state_dir.join("credentials.enc");
    let credentials_before = fs::read(&credentials_path).expect("credentials present");
    let locked = fx
        .client
        .call(IpcRequest::Lock)
        .await
        .expect("lock while poll error path is in flight");
    assert!(matches!(locked, IpcResult::Locked));
    assert!(fx.store.is_locked());
    gate.release();
    let poll_error = poll_task
        .await
        .expect("poll join")
        .expect_err("locked poll error cleanup must not complete login");
    assert_eq!(poll_error.code, "MATRIX_BACKEND_FAILURE");
    assert!(fx.store.is_locked());
    assert_eq!(
        fs::read(&credentials_path).expect("credentials after poll error cleanup"),
        credentials_before,
        "locked poll error cleanup must preserve credentials.enc"
    );
    unlock_after_locked_cleanup(&mut fx, user).await;
    fx.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn lock_during_denied_relogin_cleanup_preserves_seeded_session() {
    let mut fx = start_seeded_fixture(
        "lock-denied-seeded-cleanup",
        ApprovalState::empty(),
        Vec::new(),
    )
    .await;
    let user = "@alice:example.org";
    assert_eq!(
        assert_live_session_and_credentials_coherent(&fx).0,
        "OLD-TOKEN"
    );
    fx.backend.push_outcome(LoginPollOutcome::AccessDenied);
    let login_id = start_device_login(&mut fx, user).await;
    let cancel_gate = fx.backend.block_next_cancel_login();
    fx.clock.advance(1_000);
    let paths = fx.paths.clone();
    let poll_id = login_id.clone();
    let poll_task = tokio::spawn(async move {
        let mut client = ready_client(&paths).await;
        client
            .call(IpcRequest::LoginPoll { login_id: poll_id })
            .await
    });
    assert!(cancel_gate.wait_entered(Duration::from_secs(3)).await);
    let credentials_path = fx.paths.profile_state_dir.join("credentials.enc");
    let credentials_before = fs::read(&credentials_path).expect("credentials present");
    let lock_paths = fx.paths.clone();
    let lock_task = tokio::spawn(async move {
        let mut client = ready_client(&lock_paths).await;
        client.call(IpcRequest::Lock).await
    });
    tokio::time::sleep(Duration::from_millis(50)).await;
    cancel_gate.release();
    let poll_error = poll_task
        .await
        .expect("poll join")
        .expect_err("denied relogin must fail");
    assert_eq!(poll_error.code, "LOGIN_DENIED");
    let locked = lock_task.await.expect("lock join").expect("lock profile");
    assert!(matches!(locked, IpcResult::Locked));
    assert!(fx.store.is_locked());
    assert_eq!(
        fs::read(&credentials_path).expect("credentials after seeded cleanup"),
        credentials_before,
        "locked seeded denied cleanup must preserve credentials.enc"
    );
    unlock_after_locked_cleanup(&mut fx, user).await;
    fx.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn stale_poll_cleanup_waits_for_new_login_start() {
    let mut fx = start_failed_restore_fixture("stale-poll-new-login-race").await;
    let user = "@alice:example.org";
    let stale_login_id = start_device_login(&mut fx, user).await;
    let poll_gate = fx.backend.block_next_poll_login();
    fx.clock.advance(1_000);
    let paths = fx.paths.clone();
    let poll_id = stale_login_id.clone();
    let mut stale_poll = tokio::spawn(async move {
        let mut client = ready_client(&paths).await;
        client
            .call(IpcRequest::LoginPoll { login_id: poll_id })
            .await
    });
    assert!(poll_gate.wait_entered(Duration::from_secs(3)).await);
    let cancelled = fx
        .client
        .call(IpcRequest::LoginCancel {
            login_id: stale_login_id,
        })
        .await
        .expect("cancel stale login flow");
    assert!(matches!(cancelled, IpcResult::LoginCancelled { .. }));
    let credentials_path = fx.paths.profile_state_dir.join("credentials.enc");
    let credentials_before = fs::read(&credentials_path).expect("credentials present");

    let start_gate = fx.backend.block_next_start_login();
    let login_paths = fx.paths.clone();
    let new_login = tokio::spawn(async move {
        let mut client = ready_client(&login_paths).await;
        client
            .call(IpcRequest::Login {
                user: user.to_owned(),
                homeserver: None,
                passphrase: None,
                strict_isolation: false,
                device_name: None,
            })
            .await
    });
    assert!(
        start_gate.wait_entered(Duration::from_secs(3)).await,
        "new login must reach backend start_login"
    );
    poll_gate.release();
    assert!(
        tokio::time::timeout(Duration::from_millis(250), &mut stale_poll)
            .await
            .is_err(),
        "stale poll cleanup must wait for the newer login start to finish"
    );
    start_gate.release();
    let started = new_login
        .await
        .expect("new login join")
        .expect("new login start");
    let new_login_id = match started {
        IpcResult::LoginStarted {
            login_id: Some(id), ..
        } => id,
        other => panic!("expected LoginStarted, got {other:?}"),
    };
    let stale_error = stale_poll
        .await
        .expect("stale poll join")
        .expect_err("stale poll must not succeed");
    assert_eq!(stale_error.code, "NOT_FOUND");
    assert_eq!(
        fs::read(&credentials_path).expect("credentials after stale cleanup"),
        credentials_before,
        "stale poll cleanup must not clear credentials of the newer login"
    );

    fx.backend.push_outcome(success_outcome(
        user,
        "DEV-NEW",
        "https://matrix.example.org",
        "NEW-AFTER-STALE-TOKEN",
    ));
    fx.clock.advance(1_000);
    let completed = fx
        .client
        .call(IpcRequest::LoginPoll {
            login_id: new_login_id,
        })
        .await
        .expect("newer login poll must complete");
    assert!(matches!(completed, IpcResult::LoginCompleted { .. }));
    let stored = fx
        .store
        .load_credentials()
        .expect("load credentials")
        .expect("newer login credentials stored");
    assert_eq!(stored.access_token.expose(), "NEW-AFTER-STALE-TOKEN");
    fx.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn login_cancel_during_successful_poll_logs_out_orphan_session() {
    let mut fixture = start_fixture("cancel-during-success-poll").await;
    let user = "@alice:example.org";
    fixture.backend.push_outcome(success_outcome(
        user,
        "DEV-NEW",
        "https://matrix.example.org",
        "ORPHAN-POLL-TOKEN",
    ));
    let gate = fixture.backend.block_next_poll_login();
    let started = fixture
        .client
        .call(IpcRequest::Login {
            user: user.to_owned(),
            homeserver: None,
            passphrase: Some(SecretText::new("STORE-PASSPHRASE")),
            strict_isolation: false,
            device_name: None,
        })
        .await
        .expect("start login");
    let login_id = match started {
        IpcResult::LoginStarted {
            login_id: Some(id), ..
        } => id,
        other => panic!("expected LoginStarted, got {other:?}"),
    };
    fixture.clock.advance(1_000);
    let paths = fixture.paths.clone();
    let poll_id = login_id.clone();
    let poll_task = tokio::spawn(async move {
        let mut client = ready_client(&paths).await;
        client
            .call(IpcRequest::LoginPoll { login_id: poll_id })
            .await
    });
    assert!(gate.wait_entered(Duration::from_secs(3)).await);
    let cancelled = fixture
        .client
        .call(IpcRequest::LoginCancel {
            login_id: login_id.clone(),
        })
        .await
        .expect("cancel during poll");
    assert!(matches!(cancelled, IpcResult::LoginCancelled { .. }));
    gate.release();
    let poll_result = poll_task.await.expect("poll join");
    assert!(
        poll_result.is_err(),
        "cancelled poll must not report completion: {poll_result:?}"
    );
    assert!(fixture.store.load_credentials().unwrap().is_none());
    assert!(
        fixture.backend.live_session().is_none(),
        "cancelled poll must not leave an orphan installed live session"
    );
    assert!(
        fixture.backend.logout_calls() >= 1,
        "orphan session must be logged out"
    );
    stop_fixture(fixture).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn backend_poll_error_clears_runtime_pending_flow() {
    let mut fixture = start_fixture("backend-poll-error").await;
    let user = "@alice:example.org";
    let started = fixture
        .client
        .call(IpcRequest::Login {
            user: user.to_owned(),
            homeserver: None,
            passphrase: Some(SecretText::new("STORE-PASSPHRASE")),
            strict_isolation: false,
            device_name: None,
        })
        .await
        .expect("start login");
    let login_id = match started {
        IpcResult::LoginStarted {
            login_id: Some(id), ..
        } => id,
        other => panic!("expected LoginStarted, got {other:?}"),
    };
    fixture
        .backend
        .fail_next_poll("injected backend poll failure");
    fixture.clock.advance(1_000);
    let error = fixture
        .client
        .call(IpcRequest::LoginPoll {
            login_id: login_id.clone(),
        })
        .await
        .expect_err("backend poll error");
    assert_eq!(error.code, "MATRIX_BACKEND_FAILURE");
    let cancels = fixture.backend.state.lock().unwrap().cancel_calls;
    assert!(cancels >= 1);
    fixture.clock.advance(1_000);
    let stale = fixture
        .client
        .call(IpcRequest::LoginPoll { login_id })
        .await
        .expect_err("pending flow must be cleared after backend poll error");
    assert_eq!(stale.code, "NOT_FOUND");
    let restarted = fixture
        .client
        .call(IpcRequest::Login {
            user: user.to_owned(),
            homeserver: None,
            passphrase: Some(SecretText::new("STORE-PASSPHRASE")),
            strict_isolation: false,
            device_name: None,
        })
        .await
        .expect("new login can start after backend poll error");
    assert!(matches!(restarted, IpcResult::LoginStarted { .. }));
    stop_fixture(fixture).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn blocked_login_failure_cleanup_serializes_concurrent_login() {
    let mut fixture = start_fixture("blocked-login-failure-cleanup").await;
    let user = "@alice:example.org";
    let passphrase = Some(SecretText::new("STORE-PASSPHRASE"));
    fixture.backend.push_outcome(LoginPollOutcome::AccessDenied);
    let started = fixture
        .client
        .call(IpcRequest::Login {
            user: user.to_owned(),
            homeserver: None,
            passphrase: passphrase.clone(),
            strict_isolation: false,
            device_name: None,
        })
        .await
        .expect("start login before denied cleanup");
    let login_id = match started {
        IpcResult::LoginStarted {
            login_id: Some(id), ..
        } => id,
        other => panic!("expected LoginStarted, got {other:?}"),
    };
    fixture.clock.advance(1_000);
    let gate = fixture.backend.block_next_cancel_login();
    let paths = fixture.paths.clone();
    let poll_id = login_id.clone();
    let poll_task = tokio::spawn(async move {
        let mut client = ready_client(&paths).await;
        client
            .call(IpcRequest::LoginPoll { login_id: poll_id })
            .await
    });
    assert!(
        gate.wait_entered(Duration::from_secs(3)).await,
        "denied login teardown must pause before backend cancel finishes"
    );
    fixture.backend.set_sync_success();
    let busy = fixture
        .client
        .call(IpcRequest::Login {
            user: user.to_owned(),
            homeserver: None,
            passphrase: passphrase.clone(),
            strict_isolation: false,
            device_name: None,
        })
        .await
        .expect_err("concurrent login during blocked failure cleanup must be busy");
    assert_eq!(busy.code, "BUSY");
    gate.release();
    let denied = poll_task
        .await
        .expect("poll join")
        .expect_err("denied login");
    assert_eq!(denied.code, "LOGIN_DENIED");
    assert!(
        fixture.store.load_credentials().unwrap().is_none(),
        "failed fresh login cleanup must not leave credentials"
    );

    let started = fixture
        .client
        .call(IpcRequest::Login {
            user: user.to_owned(),
            homeserver: None,
            passphrase,
            strict_isolation: false,
            device_name: None,
        })
        .await
        .expect("fresh login after blocked cleanup completes");
    assert!(matches!(
        started,
        IpcResult::LoginStarted {
            state,
            login_id: None,
            ..
        } if state == "complete"
    ));
    let stored = fixture
        .store
        .load_credentials()
        .unwrap()
        .expect("fresh credentials persist after failed cleanup");
    assert_eq!(stored.access_token.expose(), "SYNC-ACCESS-TOKEN");
    assert!(
        fixture.backend.live_session().is_some(),
        "fresh login session must survive earlier failure cleanup"
    );
    stop_fixture(fixture).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_login_start_returns_busy_and_keeps_single_paired_flow() {
    let mut fixture = start_fixture("concurrent-login-start").await;
    let user = "@alice:example.org";
    let gate = fixture.backend.block_next_start_login();
    let paths = fixture.paths.clone();
    let first_user = user.to_owned();
    let first_task = tokio::spawn(async move {
        let mut client = ready_client(&paths).await;
        client
            .call(IpcRequest::Login {
                user: first_user,
                homeserver: None,
                passphrase: Some(SecretText::new("STORE-PASSPHRASE")),
                strict_isolation: false,
                device_name: None,
            })
            .await
    });
    assert!(gate.wait_entered(Duration::from_secs(3)).await);
    let second = fixture
        .client
        .call(IpcRequest::Login {
            user: user.to_owned(),
            homeserver: None,
            passphrase: Some(SecretText::new("STORE-PASSPHRASE")),
            strict_isolation: false,
            device_name: None,
        })
        .await
        .expect_err("concurrent login start must be busy");
    assert_eq!(second.code, "BUSY");
    gate.release();
    let first = first_task
        .await
        .expect("first start join")
        .expect("first login start");
    let first_id = match first {
        IpcResult::LoginStarted {
            login_id: Some(id), ..
        } => id,
        other => panic!("expected LoginStarted, got {other:?}"),
    };
    assert_eq!(
        fixture.backend.state.lock().unwrap().start_requests.len(),
        1,
        "busy start must not reach the backend"
    );
    fixture.clock.advance(1_000);
    match fixture
        .client
        .call(IpcRequest::LoginPoll {
            login_id: first_id.clone(),
        })
        .await
        .expect("first flow poll")
    {
        IpcResult::LoginPending { login_id, .. } => assert_eq!(login_id, first_id),
        other => panic!("expected LoginPending, got {other:?}"),
    }
    let replacement = fixture
        .client
        .call(IpcRequest::Login {
            user: user.to_owned(),
            homeserver: None,
            passphrase: Some(SecretText::new("STORE-PASSPHRASE")),
            strict_isolation: false,
            device_name: None,
        })
        .await
        .expect("sequential replacement login start");
    let replacement_id = match replacement {
        IpcResult::LoginStarted {
            login_id: Some(id), ..
        } => id,
        other => panic!("expected LoginStarted, got {other:?}"),
    };
    assert_ne!(replacement_id, first_id);
    assert_eq!(
        fixture.backend.state.lock().unwrap().start_requests.len(),
        2
    );
    let stale = fixture
        .client
        .call(IpcRequest::LoginPoll { login_id: first_id })
        .await
        .expect_err("old flow id must be invalidated by replacement");
    assert_eq!(stale.code, "NOT_FOUND");
    fixture.clock.advance(1_000);
    match fixture
        .client
        .call(IpcRequest::LoginPoll {
            login_id: replacement_id.clone(),
        })
        .await
        .expect("replacement flow poll")
    {
        IpcResult::LoginPending { login_id, .. } => assert_eq!(login_id, replacement_id),
        other => panic!("expected LoginPending, got {other:?}"),
    }
    fixture
        .client
        .call(IpcRequest::LoginCancel {
            login_id: replacement_id,
        })
        .await
        .expect("cancel replacement");
    stop_fixture(fixture).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn login_account_binding_survives_logout_and_rejects_account_switch() {
    let mut fixture = start_fixture("account-binding-logout").await;
    let passphrase = SecretText::new("STORE-PASSPHRASE-SECRET-E");
    let alice = "@alice:example.org";
    let bob = "@bob:example.org";
    fixture.backend.set_expected_device("DEV-A");
    fixture.backend.push_outcome(success_outcome(
        alice,
        "DEV-A",
        "https://matrix.example.org",
        "TOKEN-A",
    ));
    let started = fixture
        .client
        .call(IpcRequest::Login {
            user: alice.to_owned(),
            homeserver: None,
            passphrase: Some(passphrase.clone()),
            strict_isolation: false,
            device_name: None,
        })
        .await
        .expect("alice login start");
    let login_id = match started {
        IpcResult::LoginStarted {
            login_id: Some(login_id),
            ..
        } => login_id,
        other => panic!("expected LoginStarted, got {other:?}"),
    };
    fixture.clock.advance(1_000);
    assert!(matches!(
        fixture
            .client
            .call(IpcRequest::LoginPoll { login_id })
            .await
            .expect("alice login poll"),
        IpcResult::LoginCompleted { .. }
    ));
    assert_eq!(
        fixture
            .store
            .load_account_binding()
            .unwrap()
            .expect("binding persisted on login")
            .user_id,
        alice
    );
    assert!(fixture.store.load_credentials().unwrap().is_some());

    let logout = fixture.client.call(IpcRequest::Logout).await.unwrap();
    assert!(matches!(logout, IpcResult::LoggedOut { .. }));
    assert!(fixture.store.load_credentials().unwrap().is_none());
    assert_eq!(
        fixture
            .store
            .load_account_binding()
            .unwrap()
            .expect("binding retained across logout")
            .user_id,
        alice
    );

    let start_count = fixture.backend.state.lock().unwrap().start_requests.len();
    let mismatch = fixture
        .client
        .call(IpcRequest::Login {
            user: bob.to_owned(),
            homeserver: None,
            passphrase: None,
            strict_isolation: false,
            device_name: None,
        })
        .await
        .expect_err("different account after logout must be rejected");
    assert_eq!(mismatch.code, "ACCOUNT_MISMATCH");
    assert_eq!(mismatch.exit_code(), 2);
    assert_eq!(
        fixture.backend.state.lock().unwrap().start_requests.len(),
        start_count,
        "rejected account must never start a backend login"
    );
    assert!(fixture.store.load_credentials().unwrap().is_none());
    assert_eq!(
        fixture
            .store
            .load_account_binding()
            .unwrap()
            .unwrap()
            .user_id,
        alice
    );

    let relogin = fixture
        .client
        .call(IpcRequest::Login {
            user: alice.to_owned(),
            homeserver: None,
            passphrase: Some(passphrase),
            strict_isolation: false,
            device_name: None,
        })
        .await
        .expect("same account re-login must stay allowed");
    assert!(matches!(relogin, IpcResult::LoginStarted { .. }));
    stop_fixture(fixture).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn unlock_mismatched_binding_relocks_store() {
    let env = EngineEnv::new("unlock-mismatched-binding-relock");
    let paths = env.paths("default");
    let alice = "@alice:example.org";
    let bob = "@bob:example.org";
    {
        let provider = Arc::new(UnlockablePassphraseKeyProvider::with_iterations(1));
        let seed = ProfileStateStore::open(&paths, provider).expect("seed store");
        seed.unlock("STORE-PASSPHRASE-SECRET-E")
            .expect("unlock seed store");
        seed.save_credentials(&StoredCredentials {
            schema_version: CREDENTIALS_SCHEMA_VERSION,
            user_id: alice.to_owned(),
            device_id: "DEV1".to_owned(),
            homeserver: "https://matrix.example.org".to_owned(),
            access_token: SecretText::new("MISMATCH-SEED-TOKEN"),
            refresh_token: None,
            oauth_session_json: None,
            access_token_expires_at_ms: None,
            saved_at_ms: 1,
        })
        .expect("seed credentials");
        seed.save_account_binding(&AccountBinding::new(bob))
            .expect("seed conflicting binding");
    }
    let provider = Arc::new(UnlockablePassphraseKeyProvider::with_iterations(1));
    let store: Arc<dyn StateStore> =
        Arc::new(ProfileStateStore::open(&paths, provider).expect("reopen locked store"));
    assert!(store.is_locked());
    let clock = Arc::new(TestClock::new(1_000_000));
    let backend = Arc::new(MockLoginBackend::new());
    let engine = Arc::new(RuntimeEngine::with_backends_and_clock(
        backend.clone(),
        Arc::new(UnavailableRtcBackend),
        clock,
    ));
    let cancel = CancellationToken::new();
    let handle = spawn_engine_daemon(
        DaemonConfig::new(paths.clone()).expect("daemon config"),
        engine,
        store.clone(),
        cancel.clone(),
    )
    .await;
    let mut client = ready_client(&paths).await;
    let error = client
        .call(IpcRequest::Unlock {
            passphrase: SecretText::new("STORE-PASSPHRASE-SECRET-E"),
        })
        .await
        .expect_err("mismatched binding must fail unlock");
    assert_eq!(error.code, "ACCOUNT_MISMATCH");
    assert!(
        store.is_locked(),
        "mismatched binding error must re-lock the profile store"
    );
    assert!(
        backend.state.lock().unwrap().restore_requests.is_empty(),
        "mismatched binding must fail before backend session restore"
    );
    drop(client);
    cancel.cancel();
    let report = handle.await.expect("daemon join").expect("daemon result");
    assert_eq!(report.remaining_tasks, 0);
    let _ = env;
}

#[cfg(feature = "totp-v1")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn unlock_restore_login_required_relocks_store_and_totp_vault() {
    let mut fx = start_policy_fixture("unlock-restore-login-required-relock", false, true).await;
    fx.backend
        .fail_next_restore_login_required("local session deleted");
    let error = fx
        .client
        .call(IpcRequest::Unlock {
            passphrase: SecretText::new("STORE-PASSPHRASE-SECRET-E"),
        })
        .await
        .expect_err("restore login failure must fail unlock");
    assert_eq!(error.code, "LOGIN_REQUIRED");
    assert!(
        fx.store.load_credentials().unwrap().is_none(),
        "restore login failure must clear credentials"
    );
    match fx
        .client
        .call(IpcRequest::TotpList)
        .await
        .expect("totp list")
    {
        IpcResult::TotpList { vault_state, .. } => assert_eq!(
            vault_state, "locked",
            "restore login failure must re-lock the TOTP vault"
        ),
        other => panic!("unexpected list result: {other:?}"),
    }
    stop_fixture(fx).await;
}

#[cfg(feature = "totp-v1")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn unlock_restore_busy_relocks_store_and_totp_vault_with_credentials_present() {
    let mut fx = start_policy_fixture("unlock-restore-busy-relock", false, true).await;
    fx.backend
        .fail_next_restore_busy("Matrix session changed during restore; retry");
    let error = fx
        .client
        .call(IpcRequest::Unlock {
            passphrase: SecretText::new("STORE-PASSPHRASE-SECRET-E"),
        })
        .await
        .expect_err("restore busy failure must fail unlock");
    assert_eq!(error.code, "BUSY");
    assert!(
        fx.store.is_locked(),
        "restore busy failure must re-lock the profile store"
    );
    match fx
        .client
        .call(IpcRequest::TotpList)
        .await
        .expect("totp list")
    {
        IpcResult::TotpList { vault_state, .. } => assert_eq!(
            vault_state, "locked",
            "restore busy failure must re-lock the TOTP vault"
        ),
        other => panic!("unexpected list result: {other:?}"),
    }
    let check = ProfileStateStore::open(
        &fx.paths,
        Arc::new(UnlockablePassphraseKeyProvider::with_iterations(1)),
    )
    .expect("reopen store for verification");
    check
        .unlock("STORE-PASSPHRASE-SECRET-E")
        .expect("unlock verification store");
    assert!(
        check.load_credentials().unwrap().is_some(),
        "busy restore failure must preserve stored credentials"
    );
    stop_fixture(fx).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn locked_startup_unlock_backfills_account_binding_and_blocks_switch() {
    let env = EngineEnv::new("account-binding-locked-backfill");
    let paths = env.paths("default");
    let alice = "@alice:example.org";
    let bob = "@bob:example.org";
    {
        let provider = Arc::new(UnlockablePassphraseKeyProvider::with_iterations(1));
        let seed = ProfileStateStore::open(&paths, provider).expect("seed store");
        seed.unlock("STORE-PASSPHRASE-SECRET-E")
            .expect("unlock seed store");
        seed.save_credentials(&StoredCredentials {
            schema_version: CREDENTIALS_SCHEMA_VERSION,
            user_id: alice.to_owned(),
            device_id: "DEV1".to_owned(),
            homeserver: "https://matrix.example.org".to_owned(),
            access_token: SecretText::new("SEED-ACCESS-TOKEN"),
            refresh_token: None,
            oauth_session_json: None,
            access_token_expires_at_ms: None,
            saved_at_ms: 1,
        })
        .expect("seed credentials");
        seed.save_approvals(&approvals_for(&[(
            "PEER1",
            &key_fingerprint("curve-key-PEER1"),
        )]))
        .expect("seed approvals");
    }
    let provider = Arc::new(UnlockablePassphraseKeyProvider::with_iterations(1));
    let store: Arc<dyn StateStore> =
        Arc::new(ProfileStateStore::open(&paths, provider).expect("reopen locked store"));
    assert!(store.is_locked());
    let clock = Arc::new(TestClock::new(1_000_000));
    let backend = Arc::new(MockLoginBackend::new());
    let engine = Arc::new(RuntimeEngine::with_backends_and_clock(
        backend.clone(),
        Arc::new(UnavailableRtcBackend),
        clock,
    ));
    let cancel = CancellationToken::new();
    let handle = spawn_engine_daemon(
        DaemonConfig::new(paths.clone()).unwrap(),
        engine,
        store.clone(),
        cancel.clone(),
    )
    .await;
    let mut client = ready_client(&paths).await;
    let passphrase = SecretText::new("STORE-PASSPHRASE-SECRET-E");

    let mismatch = client
        .call(IpcRequest::Login {
            user: bob.to_owned(),
            homeserver: None,
            passphrase: Some(passphrase.clone()),
            strict_isolation: false,
            device_name: None,
        })
        .await
        .expect_err("locked legacy profile rejects a different account");
    assert_eq!(mismatch.code, "ACCOUNT_MISMATCH");
    assert_eq!(mismatch.exit_code(), 2);
    assert!(backend.state.lock().unwrap().start_requests.is_empty());
    assert!(
        store.is_locked(),
        "rejected different-account login must not leave the store unlocked"
    );
    assert!(
        store.load_account_binding().unwrap().is_none(),
        "rejected different-account login must not backfill a binding"
    );

    let unlocked = client
        .call(IpcRequest::Unlock {
            passphrase: passphrase.clone(),
        })
        .await
        .expect("dedicated unlock-only backfill");
    assert!(matches!(
        unlocked,
        IpcResult::Unlocked { ref user, .. } if user.as_deref() == Some(alice)
    ));
    assert_eq!(
        store
            .load_account_binding()
            .unwrap()
            .expect("unlock backfills binding")
            .user_id,
        alice
    );
    let logout = client.call(IpcRequest::Logout).await.unwrap();
    assert!(matches!(logout, IpcResult::LoggedOut { .. }));
    assert!(store.load_credentials().unwrap().is_none());
    assert_eq!(
        store.load_account_binding().unwrap().unwrap().user_id,
        alice
    );
    let mismatch = client
        .call(IpcRequest::Login {
            user: bob.to_owned(),
            homeserver: None,
            passphrase: None,
            strict_isolation: false,
            device_name: None,
        })
        .await
        .expect_err("logout keeps the account binding");
    assert_eq!(mismatch.code, "ACCOUNT_MISMATCH");
    assert_eq!(mismatch.exit_code(), 2);
    assert!(backend.state.lock().unwrap().start_requests.is_empty());
    assert_eq!(store.load_approvals().unwrap().approved_devices.len(), 1);
    cancel.cancel();
    let report = handle.await.unwrap().unwrap();
    assert_eq!(report.remaining_tasks, 0);
    let _ = env;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn locked_startup_reads_persisted_binding_before_unlock() {
    let env = EngineEnv::new("account-binding-locked-early");
    let paths = env.paths("default");
    let alice = "@alice:example.org";
    let bob = "@bob:example.org";
    {
        let provider = Arc::new(UnlockablePassphraseKeyProvider::with_iterations(1));
        let seed = ProfileStateStore::open(&paths, provider).expect("seed store");
        seed.unlock("STORE-PASSPHRASE-SECRET-E")
            .expect("unlock seed store");
        seed.save_credentials(&StoredCredentials {
            schema_version: CREDENTIALS_SCHEMA_VERSION,
            user_id: alice.to_owned(),
            device_id: "DEV1".to_owned(),
            homeserver: "https://matrix.example.org".to_owned(),
            access_token: SecretText::new("SEED-ACCESS-TOKEN"),
            refresh_token: None,
            oauth_session_json: None,
            access_token_expires_at_ms: None,
            saved_at_ms: 1,
        })
        .expect("seed credentials");
        seed.save_account_binding(&AccountBinding::new(alice))
            .expect("seed binding");
        seed.save_approvals(&approvals_for(&[(
            "PEER1",
            &key_fingerprint("curve-key-PEER1"),
        )]))
        .expect("seed approvals");
    }
    let provider = Arc::new(UnlockablePassphraseKeyProvider::with_iterations(1));
    let store: Arc<dyn StateStore> =
        Arc::new(ProfileStateStore::open(&paths, provider).expect("reopen locked store"));
    assert!(store.is_locked());
    let clock = Arc::new(TestClock::new(1_000_000));
    let backend = Arc::new(MockLoginBackend::new());
    let engine = Arc::new(RuntimeEngine::with_backends_and_clock(
        backend.clone(),
        Arc::new(UnavailableRtcBackend),
        clock,
    ));
    let cancel = CancellationToken::new();
    let handle = spawn_engine_daemon(
        DaemonConfig::new(paths.clone()).unwrap(),
        engine,
        store.clone(),
        cancel.clone(),
    )
    .await;
    let mut client = ready_client(&paths).await;
    let mismatch = client
        .call(IpcRequest::Login {
            user: bob.to_owned(),
            homeserver: None,
            passphrase: None,
            strict_isolation: false,
            device_name: None,
        })
        .await
        .expect_err("persisted binding must be enforced while locked");
    assert_eq!(mismatch.code, "ACCOUNT_MISMATCH");
    assert_eq!(mismatch.exit_code(), 2);
    assert!(backend.state.lock().unwrap().start_requests.is_empty());
    assert_eq!(store.load_approvals().unwrap().approved_devices.len(), 1);
    cancel.cancel();
    let report = handle.await.unwrap().unwrap();
    assert_eq!(report.remaining_tasks, 0);
    let _ = env;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn logout_and_lock_cancel_pending_login_and_reject_old_poll() {
    let mut fixture = start_fixture("logout-lock-cancel-login").await;
    let user = "@alice:example.org";
    let passphrase = Some(SecretText::new("STORE-PASSPHRASE"));
    fixture.backend.push_outcome(success_outcome(
        user,
        "DEV-NEW",
        "https://matrix.example.org",
        "SHOULD-NOT-INSTALL-AFTER-LOGOUT",
    ));
    let started = fixture
        .client
        .call(IpcRequest::Login {
            user: user.to_owned(),
            homeserver: None,
            passphrase: passphrase.clone(),
            strict_isolation: false,
            device_name: None,
        })
        .await
        .expect("start login before logout");
    let login_id = match started {
        IpcResult::LoginStarted {
            login_id: Some(id), ..
        } => id,
        other => panic!("expected LoginStarted, got {other:?}"),
    };
    let cancels_before = fixture.backend.cancel_calls();
    let logout = fixture
        .client
        .call(IpcRequest::Logout)
        .await
        .expect("logout");
    assert!(matches!(logout, IpcResult::LoggedOut { .. }));
    assert!(
        fixture.backend.cancel_calls() > cancels_before,
        "logout must cancel the backend pending login"
    );
    fixture.clock.advance(1_000);
    let stale = fixture
        .client
        .call(IpcRequest::LoginPoll { login_id })
        .await
        .expect_err("old login poll after logout must not resume");
    assert_eq!(stale.code, "NOT_FOUND");
    assert!(fixture.store.load_credentials().unwrap().is_none());
    assert!(fixture.backend.live_session().is_none());
    assert_eq!(
        fixture.backend.state.lock().unwrap().poll_calls,
        0,
        "cancelled flow must not reach backend poll"
    );

    fixture.backend.push_outcome(success_outcome(
        user,
        "DEV-NEW",
        "https://matrix.example.org",
        "SHOULD-NOT-INSTALL-AFTER-LOCK",
    ));
    let started = fixture
        .client
        .call(IpcRequest::Login {
            user: user.to_owned(),
            homeserver: None,
            passphrase,
            strict_isolation: false,
            device_name: None,
        })
        .await
        .expect("start login before lock");
    let login_id = match started {
        IpcResult::LoginStarted {
            login_id: Some(id), ..
        } => id,
        other => panic!("expected LoginStarted, got {other:?}"),
    };
    let cancels_before = fixture.backend.cancel_calls();
    let locked = fixture.client.call(IpcRequest::Lock).await.expect("lock");
    assert!(matches!(locked, IpcResult::Locked));
    assert!(
        fixture.backend.cancel_calls() > cancels_before,
        "lock must cancel the backend pending login"
    );
    assert!(fixture.store.load_credentials().unwrap().is_none());
    fixture.clock.advance(1_000);
    let stale = fixture
        .client
        .call(IpcRequest::LoginPoll { login_id })
        .await
        .expect_err("old login poll after lock must not resume");
    assert_eq!(stale.code, "NOT_FOUND");
    assert!(fixture.backend.live_session().is_none());
    assert_eq!(
        fixture.backend.state.lock().unwrap().poll_calls,
        0,
        "locked profile must not poll the cancelled login"
    );
    stop_fixture(fixture).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn poll_racing_logout_cannot_install_session() {
    let mut fixture = start_fixture("poll-race-logout").await;
    let user = "@alice:example.org";
    fixture.backend.push_outcome(success_outcome(
        user,
        "DEV-NEW",
        "https://matrix.example.org",
        "RACING-LOGIN-TOKEN",
    ));
    let started = fixture
        .client
        .call(IpcRequest::Login {
            user: user.to_owned(),
            homeserver: None,
            passphrase: Some(SecretText::new("STORE-PASSPHRASE")),
            strict_isolation: false,
            device_name: None,
        })
        .await
        .expect("start login");
    let login_id = match started {
        IpcResult::LoginStarted {
            login_id: Some(id), ..
        } => id,
        other => panic!("expected LoginStarted, got {other:?}"),
    };
    fixture.clock.advance(1_000);
    let gate = fixture.backend.block_next_poll_login();
    let paths = fixture.paths.clone();
    let poll_id = login_id.clone();
    let poll_task = tokio::spawn(async move {
        let mut client = ready_client(&paths).await;
        client
            .call(IpcRequest::LoginPoll { login_id: poll_id })
            .await
    });
    assert!(
        gate.wait_entered(Duration::from_secs(3)).await,
        "login poll must pause in the backend"
    );
    let cancels_before = fixture.backend.cancel_calls();
    let logout = fixture
        .client
        .call(IpcRequest::Logout)
        .await
        .expect("logout while poll is in flight");
    assert!(matches!(logout, IpcResult::LoggedOut { .. }));
    assert!(fixture.backend.cancel_calls() > cancels_before);
    gate.release();
    let poll_error = poll_task
        .await
        .expect("poll join")
        .expect_err("poll racing logout must not complete");
    assert_eq!(poll_error.code, "NOT_FOUND");
    assert!(fixture.store.load_credentials().unwrap().is_none());
    assert!(fixture.store.load_account_binding().unwrap().is_none());
    assert!(
        fixture.backend.live_session().is_none(),
        "racing poll must not leave an installed session after logout"
    );
    assert!(
        fixture.backend.logout_calls() >= 1,
        "orphan candidate session must be logged out"
    );
    stop_fixture(fixture).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn stale_login_poll_cannot_logout_replacement_flow_session() {
    let mut fixture = start_fixture("stale-poll-replacement-flow").await;
    let user = "@alice:example.org";
    let passphrase = Some(SecretText::new("STORE-PASSPHRASE"));
    let started = fixture
        .client
        .call(IpcRequest::Login {
            user: user.to_owned(),
            homeserver: None,
            passphrase: passphrase.clone(),
            strict_isolation: false,
            device_name: None,
        })
        .await
        .expect("start flow A");
    let a_id = match started {
        IpcResult::LoginStarted {
            login_id: Some(id), ..
        } => id,
        other => panic!("expected LoginStarted, got {other:?}"),
    };
    fixture.clock.advance(1_000);
    let gate = fixture.backend.block_next_poll_login();
    let paths = fixture.paths.clone();
    let poll_id = a_id.clone();
    let poll_task = tokio::spawn(async move {
        let mut client = ready_client(&paths).await;
        client
            .call(IpcRequest::LoginPoll { login_id: poll_id })
            .await
    });
    assert!(
        gate.wait_entered(Duration::from_secs(3)).await,
        "stale poll must pause after the early runtime flow-id check"
    );
    // An unbound stale poll would consume this outcome as the replacement
    // flow's Success, attach it, and then log the new session out.
    fixture.backend.push_outcome(success_outcome(
        user,
        "DEV-NEW",
        "https://matrix.example.org",
        "STALE-POLL-TOKEN",
    ));
    fixture.backend.set_sync_success();
    let completed = fixture
        .client
        .call(IpcRequest::Login {
            user: user.to_owned(),
            homeserver: None,
            passphrase,
            strict_isolation: false,
            device_name: None,
        })
        .await
        .expect("replacement flow B completes synchronously");
    assert!(matches!(
        completed,
        IpcResult::LoginStarted {
            state,
            login_id: None,
            ..
        } if state == "complete"
    ));
    let replacement_live = fixture
        .backend
        .live_session()
        .expect("replacement login must install its live session");
    assert_eq!(replacement_live.identity.user_id, user);

    gate.release();
    let stale = poll_task
        .await
        .expect("poll join")
        .expect_err("stale flow A poll must not complete");
    assert_eq!(stale.code, "NOT_FOUND");
    assert_eq!(
        fixture.backend.live_session(),
        Some(replacement_live),
        "stale poll must not log out the replacement flow's session"
    );
    let stored = fixture
        .store
        .load_credentials()
        .unwrap()
        .expect("replacement credentials must remain installed");
    assert_eq!(stored.access_token.expose(), "SYNC-ACCESS-TOKEN");
    assert_eq!(fixture.backend.logout_calls(), 0);
    stop_fixture(fixture).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn failed_relogin_success_validation_failure_preserves_seeded_session() {
    let mut fx = start_seeded_fixture(
        "relogin-preserve-validation",
        ApprovalState::empty(),
        Vec::new(),
    )
    .await;
    let user = "@alice:example.org";
    let passphrase = Some(SecretText::new("passphrase"));
    assert_eq!(
        assert_live_session_and_credentials_coherent(&fx).0,
        "OLD-TOKEN"
    );
    assert_eq!(
        fx.store
            .load_account_binding()
            .unwrap()
            .expect("seeded binding")
            .user_id,
        user
    );

    // The backend installs and replaces the live session on Success; the
    // runtime then rejects the candidate for failing expected-device
    // validation and must restore the prior session, not wipe credentials.
    fx.backend.set_expected_device("DEV-EXPECTED");
    fx.backend.push_outcome(success_outcome(
        user,
        "DEV-NEW",
        "https://matrix.example.org",
        "REJECTED-DEVICE-TOKEN",
    ));
    let started = fx
        .client
        .call(IpcRequest::Login {
            user: user.to_owned(),
            homeserver: None,
            passphrase: passphrase.clone(),
            strict_isolation: false,
            device_name: None,
        })
        .await
        .expect("start device-mismatch re-login");
    let login_id = match started {
        IpcResult::LoginStarted {
            login_id: Some(id), ..
        } => id,
        other => panic!("expected LoginStarted, got {other:?}"),
    };
    fx.clock.advance(1_000);
    let error = fx
        .client
        .call(IpcRequest::LoginPoll { login_id })
        .await
        .expect_err("device validation failure");
    assert_eq!(error.code, "LOGIN_ACCOUNT_MISMATCH");
    assert_eq!(
        assert_live_session_and_credentials_coherent(&fx).0,
        "OLD-TOKEN",
        "rejected candidate must restore the prior session and credentials"
    );
    assert_eq!(
        fx.store
            .load_account_binding()
            .unwrap()
            .expect("binding preserved")
            .user_id,
        user
    );
    assert!(
        fx.backend.logout_calls() >= 1,
        "rejected candidate session must be logged out"
    );
    fx.client
        .call(IpcRequest::Devices)
        .await
        .expect("prior session remains usable after device rejection");

    fx.backend.set_expected_device("DEV-NEW");
    fx.backend.push_outcome(success_outcome(
        user,
        "DEV-NEW",
        "https://matrix.example.org",
        "REJECTED-HOMESERVER-TOKEN",
    ));
    let started = fx
        .client
        .call(IpcRequest::Login {
            user: user.to_owned(),
            homeserver: Some("https://matrix.example.org:8448/base".into()),
            passphrase,
            strict_isolation: false,
            device_name: None,
        })
        .await
        .expect("start homeserver-mismatch re-login");
    let login_id = match started {
        IpcResult::LoginStarted {
            login_id: Some(id), ..
        } => id,
        other => panic!("expected LoginStarted, got {other:?}"),
    };
    fx.clock.advance(1_000);
    let error = fx
        .client
        .call(IpcRequest::LoginPoll { login_id })
        .await
        .expect_err("homeserver validation failure");
    assert_eq!(error.code, "LOGIN_ACCOUNT_MISMATCH");
    assert_eq!(
        assert_live_session_and_credentials_coherent(&fx).0,
        "OLD-TOKEN",
        "homeserver validation failure must preserve the prior session"
    );
    fx.client
        .call(IpcRequest::Devices)
        .await
        .expect("prior session remains usable after homeserver rejection");
    fx.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn synchronous_login_persists_account_binding_and_rejects_switch() {
    let mut fixture = start_fixture("sync-login-binding").await;
    let alice = "@alice:example.org";
    let bob = "@bob:example.org";
    fixture.backend.set_sync_success();
    let started = fixture
        .client
        .call(IpcRequest::Login {
            user: alice.to_owned(),
            homeserver: None,
            passphrase: Some(SecretText::new("STORE-PASSPHRASE")),
            strict_isolation: false,
            device_name: None,
        })
        .await
        .expect("synchronous login");
    match &started {
        IpcResult::LoginStarted {
            state,
            login_id: None,
            ..
        } => assert_eq!(state, "complete"),
        other => panic!("expected completed LoginStarted, got {other:?}"),
    }
    assert_eq!(
        fixture
            .store
            .load_account_binding()
            .unwrap()
            .expect("sync login binding")
            .user_id,
        alice
    );
    let stored = fixture
        .store
        .load_credentials()
        .unwrap()
        .expect("sync login credentials");
    assert_eq!(stored.access_token.expose(), "SYNC-ACCESS-TOKEN");
    assert_eq!(stored.device_id, "DEV-NEW");
    let live = fixture
        .backend
        .live_session()
        .expect("sync live session installed");
    assert_eq!(live.identity.user_id, alice);
    assert_eq!(live.identity.device_id, stored.device_id);

    let logout = fixture.client.call(IpcRequest::Logout).await.unwrap();
    assert!(matches!(logout, IpcResult::LoggedOut { .. }));
    assert!(fixture.store.load_credentials().unwrap().is_none());
    assert_eq!(
        fixture
            .store
            .load_account_binding()
            .unwrap()
            .unwrap()
            .user_id,
        alice
    );
    let start_count = fixture.backend.state.lock().unwrap().start_requests.len();
    let mismatch = fixture
        .client
        .call(IpcRequest::Login {
            user: bob.to_owned(),
            homeserver: None,
            passphrase: None,
            strict_isolation: false,
            device_name: None,
        })
        .await
        .expect_err("post-logout account switch must be rejected");
    assert_eq!(mismatch.code, "ACCOUNT_MISMATCH");
    assert_eq!(
        fixture.backend.state.lock().unwrap().start_requests.len(),
        start_count,
        "rejected account switch must not reach the backend"
    );
    stop_fixture(fixture).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn synchronous_login_rejects_mismatched_live_session() {
    let mut fixture = start_fixture("sync-login-mismatch").await;
    let alice = "@alice:example.org";
    fixture.backend.set_sync_success();
    fixture.backend.set_sync_live_device(Some("DEV-OTHER"));
    let error = fixture
        .client
        .call(IpcRequest::Login {
            user: alice.to_owned(),
            homeserver: None,
            passphrase: Some(SecretText::new("STORE-PASSPHRASE")),
            strict_isolation: false,
            device_name: None,
        })
        .await
        .expect_err("mismatched live session must be rejected");
    assert_eq!(error.code, "LOGIN_ACCOUNT_MISMATCH");
    assert!(fixture.store.load_credentials().unwrap().is_none());
    assert!(fixture.store.load_account_binding().unwrap().is_none());
    assert!(fixture.backend.live_session().is_none());
    stop_fixture(fixture).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn failed_first_poll_login_install_rejection_removes_binding_and_restart_works() {
    let env = EngineEnv::new("first-login-install-rollback");
    let paths = env.paths("default");
    let store: Arc<dyn StateStore> = Arc::new(
        ProfileStateStore::open(
            &paths,
            Arc::new(UnlockablePassphraseKeyProvider::with_iterations(1)),
        )
        .expect("open store"),
    );
    let clock = Arc::new(TestClock::new(1_000_000));
    let backend = Arc::new(MockLoginBackend::new());
    let engine = Arc::new(RuntimeEngine::with_backends_and_clock(
        backend.clone(),
        Arc::new(UnavailableRtcBackend),
        clock.clone(),
    ));
    let cancel = CancellationToken::new();
    let handle = spawn_engine_daemon(
        DaemonConfig::new(paths.clone()).expect("daemon config"),
        engine,
        store.clone(),
        cancel.clone(),
    )
    .await;
    let mut client = ready_client(&paths).await;
    let user = "@alice:example.org";
    backend.set_expected_device("BAD DEVICE");
    backend.push_outcome(success_outcome(
        user,
        "BAD DEVICE",
        "https://matrix.example.org",
        "REJECTED-FIRST-LOGIN-TOKEN",
    ));
    let started = client
        .call(IpcRequest::Login {
            user: user.to_owned(),
            homeserver: None,
            passphrase: Some(SecretText::new("STORE-PASSPHRASE-SECRET-E")),
            strict_isolation: false,
            device_name: None,
        })
        .await
        .expect("first login start");
    let login_id = match started {
        IpcResult::LoginStarted {
            login_id: Some(id), ..
        } => id,
        other => panic!("expected LoginStarted, got {other:?}"),
    };
    clock.advance(1_500);
    let error = client
        .call(IpcRequest::LoginPoll { login_id })
        .await
        .expect_err("invalid identity metadata must reject first login");
    assert_eq!(error.code, "INVALID_REQUEST");
    assert!(
        store.load_credentials().unwrap().is_none(),
        "failed first login must not leave credentials"
    );
    assert!(
        store.load_account_binding().unwrap().is_none(),
        "failed first login must roll back newly created account binding"
    );
    assert!(
        !paths
            .profile_state_dir
            .join("account_binding.json")
            .exists(),
        "failed first login must remove account_binding.json"
    );
    assert!(backend.live_session().is_none());
    assert!(backend.logout_calls() >= 1);
    drop(client);
    cancel.cancel();
    let report = handle.await.expect("daemon join").expect("daemon result");
    assert_eq!(report.remaining_tasks, 0);
    assert!(wait_socket_gone(&paths).await);

    let restarted_store: Arc<dyn StateStore> = Arc::new(
        ProfileStateStore::open(
            &paths,
            Arc::new(UnlockablePassphraseKeyProvider::with_iterations(1)),
        )
        .expect("reopen after failed first login"),
    );
    assert!(restarted_store.load_credentials().unwrap().is_none());
    assert!(restarted_store.load_account_binding().unwrap().is_none());
    let restarted_backend = Arc::new(MockLoginBackend::new());
    let restarted_engine = Arc::new(RuntimeEngine::with_backends_and_clock(
        restarted_backend.clone(),
        Arc::new(UnavailableRtcBackend),
        clock.clone(),
    ));
    let restart_cancel = CancellationToken::new();
    let restart_handle = spawn_engine_daemon(
        DaemonConfig::new(paths.clone()).expect("restart config"),
        restarted_engine,
        restarted_store,
        restart_cancel.clone(),
    )
    .await;
    let mut restarted_client = ready_client(&paths).await;
    assert!(
        restarted_backend
            .state
            .lock()
            .unwrap()
            .restore_requests
            .is_empty(),
        "restart must not restore a session after failed first login"
    );
    let bob = "@bob:example.org";
    restarted_backend.push_outcome(success_outcome(
        bob,
        "DEV-NEW",
        "https://matrix.example.org",
        "BOB-AFTER-RESTART-TOKEN",
    ));
    let started = restarted_client
        .call(IpcRequest::Login {
            user: bob.to_owned(),
            homeserver: None,
            passphrase: Some(SecretText::new("STORE-PASSPHRASE-SECRET-E")),
            strict_isolation: false,
            device_name: None,
        })
        .await
        .expect("restart login start");
    let login_id = match started {
        IpcResult::LoginStarted {
            login_id: Some(id), ..
        } => id,
        other => panic!("expected LoginStarted, got {other:?}"),
    };
    clock.advance(1_500);
    let completed = restarted_client
        .call(IpcRequest::LoginPoll { login_id })
        .await
        .expect("restart login poll");
    assert!(matches!(completed, IpcResult::LoginCompleted { .. }));
    drop(restarted_client);
    restart_cancel.cancel();
    let restart_report = restart_handle
        .await
        .expect("restart join")
        .expect("restart result");
    assert_eq!(restart_report.remaining_tasks, 0);
    let _ = env;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn failed_synchronous_login_install_rejection_removes_binding() {
    let mut fixture = start_fixture("sync-login-install-rollback").await;
    let user = "@alice:example.org";
    fixture.backend.set_sync_success();
    fixture.backend.set_expected_device("BAD DEVICE");
    let error = fixture
        .client
        .call(IpcRequest::Login {
            user: user.to_owned(),
            homeserver: None,
            passphrase: Some(SecretText::new("STORE-PASSPHRASE")),
            strict_isolation: false,
            device_name: None,
        })
        .await
        .expect_err("invalid identity metadata must reject synchronous login");
    assert_eq!(error.code, "INVALID_REQUEST");
    assert!(fixture.store.load_credentials().unwrap().is_none());
    assert!(fixture.store.load_account_binding().unwrap().is_none());
    assert!(
        !fixture
            .paths
            .profile_state_dir
            .join("account_binding.json")
            .exists(),
        "failed synchronous login must remove account_binding.json"
    );
    assert!(fixture.backend.live_session().is_none());
    assert!(fixture.backend.logout_calls() >= 1);
    stop_fixture(fixture).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn failed_relogin_install_rejection_preserves_existing_binding() {
    let mut fx = start_seeded_fixture(
        "relogin-install-rollback-binding",
        ApprovalState::empty(),
        Vec::new(),
    )
    .await;
    let user = "@alice:example.org";
    assert_eq!(
        assert_live_session_and_credentials_coherent(&fx).0,
        "OLD-TOKEN"
    );
    assert_eq!(
        fx.store
            .load_account_binding()
            .unwrap()
            .expect("seeded binding")
            .user_id,
        user
    );
    fx.backend.set_expected_device("BAD DEVICE");
    fx.backend.push_outcome(success_outcome(
        user,
        "BAD DEVICE",
        "https://matrix.example.org",
        "REJECTED-RELOGIN-TOKEN",
    ));
    let started = fx
        .client
        .call(IpcRequest::Login {
            user: user.to_owned(),
            homeserver: None,
            passphrase: Some(SecretText::new("passphrase")),
            strict_isolation: false,
            device_name: None,
        })
        .await
        .expect("start re-login");
    let login_id = match started {
        IpcResult::LoginStarted {
            login_id: Some(id), ..
        } => id,
        other => panic!("expected LoginStarted, got {other:?}"),
    };
    fx.clock.advance(1_500);
    let error = fx
        .client
        .call(IpcRequest::LoginPoll { login_id })
        .await
        .expect_err("invalid identity metadata must reject re-login");
    assert_eq!(error.code, "INVALID_REQUEST");
    let (token, restored) = assert_live_session_and_credentials_coherent(&fx);
    assert_eq!(
        token, "OLD-TOKEN",
        "failed re-login must restore prior credentials"
    );
    assert_eq!(restored.identity.device_id, "DEV1");
    assert_eq!(
        fx.store
            .load_account_binding()
            .unwrap()
            .expect("pre-existing binding preserved")
            .user_id,
        user
    );
    assert!(
        fx.paths
            .profile_state_dir
            .join("account_binding.json")
            .exists(),
        "failed re-login must not delete pre-existing account_binding.json"
    );
    assert!(fx.backend.logout_calls() >= 1);
    fx.client
        .call(IpcRequest::Devices)
        .await
        .expect("restored session remains usable");
    fx.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn conflicting_account_binding_and_credentials_fail_closed_before_restore() {
    let env = EngineEnv::new("binding-conflict-startup");
    let paths = env.paths("default");
    let provider = Arc::new(UnlockablePassphraseKeyProvider::with_iterations(1));
    let store_impl = ProfileStateStore::open(&paths, provider).expect("open store");
    store_impl.unlock("passphrase").expect("unlock store");
    store_impl
        .save_credentials(&refreshed_credentials("CONFLICT-TOKEN", 10))
        .expect("seed credentials");
    store_impl
        .save_account_binding(&AccountBinding::new("@bob:example.org"))
        .expect("seed conflicting binding");
    let store: Arc<dyn StateStore> = Arc::new(store_impl);
    let clock = Arc::new(TestClock::new(1_000_000));
    let backend = Arc::new(MockLoginBackend::new());
    let engine = Arc::new(RuntimeEngine::with_backends_and_clock(
        backend.clone(),
        Arc::new(UnavailableRtcBackend),
        clock,
    ));
    let cancel = CancellationToken::new();
    let handle = spawn_engine_daemon(
        DaemonConfig::new(paths.clone()).expect("daemon config"),
        engine,
        store.clone(),
        cancel,
    )
    .await;
    let outcome = tokio::time::timeout(Duration::from_secs(3), handle)
        .await
        .expect("startup join")
        .expect("daemon task");
    match outcome {
        Err(mxcat_runtime::DaemonError::Restore(error)) => {
            assert_eq!(error.code, "ACCOUNT_MISMATCH");
        }
        other => panic!("expected fail-closed restore error, got {other:?}"),
    }
    assert!(
        backend.state.lock().unwrap().restore_requests.is_empty(),
        "conflicting binding must fail before backend session restore"
    );
    assert!(backend.live_session().is_none());
    assert!(store.load_credentials().unwrap().is_some());
    assert_eq!(
        store.load_account_binding().unwrap().unwrap().user_id,
        "@bob:example.org"
    );
    let _ = env;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn failed_poll_login_binding_save_leaves_no_credentials_or_session() {
    let env = EngineEnv::new("poll-binding-save-fail");
    let paths = env.paths("default");
    let provider = Arc::new(UnlockablePassphraseKeyProvider::with_iterations(1));
    let base: Arc<dyn StateStore> =
        Arc::new(ProfileStateStore::open(&paths, provider).expect("open store"));
    let controlled = ControlledStore::new(base);
    controlled.set_fail_account_binding_save(true);
    let store: Arc<dyn StateStore> = controlled.clone();
    let clock = Arc::new(TestClock::new(1_000_000));
    let backend = Arc::new(MockLoginBackend::new());
    let engine = Arc::new(RuntimeEngine::with_backends_and_clock(
        backend.clone(),
        Arc::new(UnavailableRtcBackend),
        clock.clone(),
    ));
    let cancel = CancellationToken::new();
    let handle = spawn_engine_daemon(
        DaemonConfig::new(paths.clone()).expect("daemon config"),
        engine,
        store.clone(),
        cancel.clone(),
    )
    .await;
    let mut client = ready_client(&paths).await;
    let user = "@alice:example.org";
    backend.push_outcome(success_outcome(
        user,
        "DEV-NEW",
        "https://matrix.example.org",
        "UNSAVED-BINDING-TOKEN",
    ));
    let started = client
        .call(IpcRequest::Login {
            user: user.to_owned(),
            homeserver: None,
            passphrase: Some(SecretText::new("STORE-PASSPHRASE")),
            strict_isolation: false,
            device_name: None,
        })
        .await
        .expect("login start");
    let login_id = match started {
        IpcResult::LoginStarted {
            login_id: Some(id), ..
        } => id,
        other => panic!("expected LoginStarted, got {other:?}"),
    };
    clock.advance(1_000);
    let error = client
        .call(IpcRequest::LoginPoll { login_id })
        .await
        .expect_err("binding persistence failure");
    assert_eq!(error.code, "STORAGE_FAILURE");
    assert!(
        store.load_credentials().unwrap().is_none(),
        "failed binding write must not leave saved credentials"
    );
    assert!(
        store.load_account_binding().unwrap().is_none(),
        "failed binding write must not record a binding"
    );
    assert!(
        backend.live_session().is_none(),
        "failed binding write must not leave a live session"
    );
    assert!(
        backend.logout_calls() >= 1,
        "rejected candidate session must be logged out"
    );
    drop(client);
    cancel.cancel();
    let report = handle.await.expect("daemon join").expect("daemon result");
    assert_eq!(report.remaining_tasks, 0);
    let _ = env;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn logout_racing_login_start_cannot_restore_prior_session() {
    let mut fx = start_seeded_fixture(
        "logout-race-login-start",
        ApprovalState::empty(),
        Vec::new(),
    )
    .await;
    fx.backend.set_sync_success();
    fx.backend.set_expected_device("DEV1");
    fx.backend.set_sync_live_device(Some("DEV-OTHER"));
    let gate = fx.backend.block_next_start_login();
    let login_paths = fx.paths.clone();
    let login_task = tokio::spawn(async move {
        let mut client = ready_client(&login_paths).await;
        client
            .call(IpcRequest::Login {
                user: "@alice:example.org".to_owned(),
                homeserver: None,
                passphrase: Some(SecretText::new("passphrase")),
                strict_isolation: false,
                device_name: None,
            })
            .await
    });
    assert!(gate.wait_entered(Duration::from_secs(3)).await);
    let cancels_before = fx.backend.cancel_calls();
    let logout_paths = fx.paths.clone();
    let logout_task = tokio::spawn(async move {
        let mut client = ready_client(&logout_paths).await;
        client.call(IpcRequest::Logout).await
    });
    let _ = tokio::time::timeout(Duration::from_millis(100), async {
        loop {
            if fx.backend.cancel_calls() > cancels_before {
                break;
            }
            tokio::task::yield_now().await;
        }
    })
    .await;
    gate.release();
    let login_error = login_task
        .await
        .expect("login join")
        .expect_err("mismatched sync login must fail");
    assert_eq!(login_error.code, "LOGIN_ACCOUNT_MISMATCH");
    let logout = logout_task
        .await
        .expect("logout join")
        .expect("logout result");
    assert!(matches!(logout, IpcResult::LoggedOut { .. }));
    assert!(
        fx.store.load_credentials().unwrap().is_none(),
        "logout must not be undone by rejected-login prior-session restore"
    );
    assert!(
        fx.backend.live_session().is_none(),
        "prior backend session must not survive logout"
    );
    let devices = fx
        .client
        .call(IpcRequest::Devices)
        .await
        .expect_err("session remains logged out");
    assert_eq!(devices.code, "LOGIN_REQUIRED");
    fx.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn lock_racing_login_start_cancels_pending_flow() {
    let mut fixture = start_fixture("lock-race-login-start").await;
    let gate = fixture.backend.block_next_start_login();
    let login_paths = fixture.paths.clone();
    let login_task = tokio::spawn(async move {
        let mut client = ready_client(&login_paths).await;
        client
            .call(IpcRequest::Login {
                user: "@alice:example.org".to_owned(),
                homeserver: None,
                passphrase: Some(SecretText::new("STORE-PASSPHRASE")),
                strict_isolation: false,
                device_name: None,
            })
            .await
    });
    assert!(gate.wait_entered(Duration::from_secs(3)).await);
    let cancels_before = fixture.backend.cancel_calls();
    let lock_paths = fixture.paths.clone();
    let lock_task = tokio::spawn(async move {
        let mut client = ready_client(&lock_paths).await;
        client.call(IpcRequest::Lock).await
    });
    let _ = tokio::time::timeout(Duration::from_millis(100), async {
        loop {
            if fixture.backend.cancel_calls() > cancels_before {
                break;
            }
            tokio::task::yield_now().await;
        }
    })
    .await;
    gate.release();
    let started = login_task
        .await
        .expect("login join")
        .expect("login start result");
    let login_id = match started {
        IpcResult::LoginStarted {
            login_id: Some(id), ..
        } => id,
        other => panic!("expected LoginStarted, got {other:?}"),
    };
    let locked = lock_task.await.expect("lock join").expect("lock result");
    assert!(matches!(locked, IpcResult::Locked));
    fixture.clock.advance(1_000);
    let stale = fixture
        .client
        .call(IpcRequest::LoginPoll { login_id })
        .await
        .expect_err("lock must cancel login installed by racing start");
    assert_eq!(stale.code, "NOT_FOUND");
    assert_eq!(
        fixture.backend.state.lock().unwrap().poll_calls,
        0,
        "cancelled flow must not reach backend poll after lock"
    );
    stop_fixture(fixture).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn login_failure_relock_waits_for_restore_and_preserves_accepted_unlock() {
    let fixture = start_policy_fixture("login-relock", false, true).await;
    let user = "@alice:example.org";
    assert!(fixture.store.is_locked());
    fixture
        .backend
        .set_start_unsupported("login start failed for relock test");
    let start_gate = fixture.backend.block_next_start_login();
    let restore_gate = fixture.backend.block_next_restore_session();
    let paths = fixture.paths.clone();
    let login_task = tokio::spawn(async move {
        let mut client = ready_client(&paths).await;
        client
            .call(IpcRequest::Login {
                user: user.to_owned(),
                homeserver: None,
                passphrase: Some(SecretText::new("STORE-PASSPHRASE-SECRET-E")),
                strict_isolation: false,
                device_name: None,
            })
            .await
    });
    assert!(
        start_gate.wait_entered(Duration::from_secs(3)).await,
        "login start must pause after unlocking the store"
    );
    assert!(!fixture.store.is_locked());
    let unlock_paths = fixture.paths.clone();
    let unlock_task = tokio::spawn(async move {
        let mut client = ready_client(&unlock_paths).await;
        client
            .call(IpcRequest::Unlock {
                passphrase: SecretText::new("STORE-PASSPHRASE-SECRET-E"),
            })
            .await
    });
    assert!(
        restore_gate.wait_entered(Duration::from_secs(3)).await,
        "unlock restore must pause while holding session_restore_lock"
    );
    start_gate.release();
    assert!(
        fixture
            .engine
            .wait_for_session_restore_lock_waiter(Duration::from_secs(3))
            .await,
        "failed login relock must queue behind the in-flight restore section"
    );
    assert!(
        !login_task.is_finished(),
        "failed login relock must wait for the in-flight restore section"
    );
    assert!(
        !fixture.store.is_locked(),
        "failed login must not lock the store during restore"
    );
    restore_gate.release();
    let login_error = login_task
        .await
        .expect("login join")
        .expect_err("unsupported login must fail");
    assert_eq!(login_error.code, "LOGIN_UNSUPPORTED");
    let unlocked = unlock_task
        .await
        .expect("unlock join")
        .expect("concurrent unlock must succeed");
    assert!(matches!(
        unlocked,
        IpcResult::Unlocked { ref user, .. } if user.as_deref() == Some("@alice:example.org")
    ));
    assert!(
        !fixture.store.is_locked(),
        "accepted concurrent unlock must leave the store unlocked"
    );
    let stored = fixture
        .store
        .load_credentials()
        .expect("load credentials")
        .expect("stored credentials");
    let live = fixture
        .backend
        .live_session()
        .expect("accepted unlock must leave a live session");
    assert_eq!(stored.user_id, live.identity.user_id);
    assert_eq!(stored.device_id, live.identity.device_id);
    assert_eq!(
        fixture.backend.own_identity().as_ref(),
        Some(&live.identity)
    );
    stop_fixture(fixture).await;
}

#[cfg(feature = "totp-v1")]
fn totp_code_for(seed: [u8; 20], unix_secs: u64) -> String {
    totp_rs::Builder::new()
        .with_algorithm(totp_rs::Algorithm::SHA1)
        .with_digits(6)
        .with_step_duration(30)
        .with_secret(totp_rs::Secret::new_stack(seed))
        .build()
        .expect("totp profile")
        .generate(unix_secs)
        .to_string()
}

#[cfg(feature = "totp-v1")]
fn totp_decode_terminal_qr(text: &str) -> String {
    let lines: Vec<&str> = text.lines().collect();
    let width = lines[0].chars().count();
    let mut bitmap = vec![vec![false; width]; lines.len() * 2];
    for (row, line) in lines.iter().enumerate() {
        for (col, ch) in line.chars().enumerate() {
            let (top, bot) = match ch {
                ' ' => (false, false),
                '\u{2584}' => (false, true),
                '\u{2580}' => (true, false),
                '\u{2588}' => (true, true),
                other => panic!("unexpected glyph {other:?}"),
            };
            bitmap[row * 2][col] = top;
            bitmap[row * 2 + 1][col] = bot;
        }
    }
    let mut image =
        rqrr::PreparedImage::prepare_from_bitmap(width, lines.len() * 2, |x, y| bitmap[y][x]);
    let grids = image.detect_grids();
    assert_eq!(grids.len(), 1);
    grids[0].decode().expect("decode qr").1
}

#[cfg(feature = "totp-v1")]
fn totp_secret_from_uri(uri: &str) -> [u8; 20] {
    let secret = uri
        .split("secret=")
        .nth(1)
        .and_then(|rest| rest.split('&').next())
        .expect("secret");
    data_encoding::BASE32_NOPAD
        .decode(secret.as_bytes())
        .expect("base32")
        .try_into()
        .expect("seed")
}

#[cfg(feature = "totp-v1")]
async fn init_totp_vault(client: &mut IpcClient, now_ms: u64) {
    let (enrollment_id, nonce) = match client
        .call(IpcRequest::TotpInit {
            name: "test".into(),
            issuer: None,
            account: None,
        })
        .await
        .expect("totp init")
    {
        IpcResult::TotpEnrollmentStarted {
            enrollment_id,
            nonce,
            ..
        } => (enrollment_id, nonce),
        other => panic!("unexpected totp init result: {other:?}"),
    };
    let (qr_result, qr_private) = client
        .call_with_private(IpcRequest::TotpEnrollmentQr {
            enrollment_id: enrollment_id.clone(),
            nonce: nonce.clone(),
        })
        .await
        .expect("totp qr");
    assert!(matches!(qr_result, IpcResult::TotpEnrollmentQr { .. }));
    let qr_text = qr_private
        .expect("private QR frame")
        .payload()
        .expose()
        .to_owned();
    let seed = totp_secret_from_uri(&totp_decode_terminal_qr(&qr_text));
    client
        .call(IpcRequest::TotpInitConfirm {
            enrollment_id,
            nonce,
            code: SecretText::new(totp_code_for(seed, now_ms / 1000)),
        })
        .await
        .expect("totp init confirm");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn cancelled_login_after_unlock_relocks_store_and_totp_without_deadlock() {
    let mut fixture = start_policy_fixture("login-cancel-relock", false, true).await;
    let user = "@alice:example.org";
    #[cfg(feature = "totp-v1")]
    {
        let unlocked = fixture
            .client
            .call(IpcRequest::Unlock {
                passphrase: SecretText::new("STORE-PASSPHRASE-SECRET-E"),
            })
            .await
            .expect("pre-unlock TOTP fixture");
        assert!(matches!(unlocked, IpcResult::Unlocked { .. }));
        init_totp_vault(
            &mut fixture.client,
            fixture
                .clock
                .now_ms
                .load(std::sync::atomic::Ordering::SeqCst),
        )
        .await;
        match fixture
            .client
            .call(IpcRequest::TotpList)
            .await
            .expect("totp list before login")
        {
            IpcResult::TotpList { vault_state, .. } => assert_eq!(vault_state, "unlocked"),
            other => panic!("unexpected totp list result: {other:?}"),
        }
        // Leave store locked but the TOTP vault unlocked so cancellation must
        // relock both key stores.
        fixture.store.lock();
        match fixture
            .client
            .call(IpcRequest::TotpList)
            .await
            .expect("totp list after store lock")
        {
            IpcResult::TotpList { vault_state, .. } => assert_eq!(vault_state, "unlocked"),
            other => panic!("unexpected totp list result: {other:?}"),
        }
    }
    assert!(fixture.store.is_locked());
    let start_gate = fixture.backend.block_next_start_login();
    let paths = fixture.paths.clone();
    let login_task = tokio::spawn(async move {
        let mut client = ready_client(&paths).await;
        client
            .call(IpcRequest::Login {
                user: user.to_owned(),
                homeserver: None,
                passphrase: Some(SecretText::new("STORE-PASSPHRASE-SECRET-E")),
                strict_isolation: false,
                device_name: None,
            })
            .await
    });
    assert!(
        start_gate.wait_entered(Duration::from_secs(3)).await,
        "login must reach pending start_login after unlocking the store"
    );
    assert!(
        !fixture.store.is_locked(),
        "login must unlock the store before start_login"
    );
    // Dropping the client connection aborts its IPC handler future while the
    // login backend call is still pending.
    login_task.abort();
    let _ = login_task.await;
    wait_for_condition("cancelled login relock", || fixture.store.is_locked()).await;
    start_gate.release();
    #[cfg(feature = "totp-v1")]
    {
        let list = tokio::time::timeout(
            Duration::from_secs(3),
            fixture.client.call(IpcRequest::TotpList),
        )
        .await
        .expect("totp list must not deadlock after cancelled login")
        .expect("totp list");
        match list {
            IpcResult::TotpList { vault_state, .. } => assert_eq!(
                vault_state, "locked",
                "cancelled login must relock the TOTP vault"
            ),
            other => panic!("unexpected totp list result: {other:?}"),
        }
    }
    let locked = tokio::time::timeout(
        Duration::from_secs(3),
        fixture.client.call(IpcRequest::Lock),
    )
    .await
    .expect("lock must not deadlock after cancelled login")
    .expect("lock succeeds");
    assert!(matches!(locked, IpcResult::Locked));
    assert!(fixture.store.is_locked());
    stop_fixture(fixture).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn login_failure_relock_preserves_unlock_completed_before_credential_lock() {
    let fixture = start_policy_fixture("login-relock-unlock-race", false, true).await;
    let user = "@alice:example.org";
    assert!(fixture.store.is_locked());
    fixture
        .backend
        .set_start_unsupported("login start failed after concurrent unlock");
    let start_gate = fixture.backend.block_next_start_login();
    fixture.controlled.arm_block_next_is_locked_after_read();
    let login_paths = fixture.paths.clone();
    let login_task = tokio::spawn(async move {
        let mut client = ready_client(&login_paths).await;
        client
            .call(IpcRequest::Login {
                user: user.to_owned(),
                homeserver: None,
                passphrase: Some(SecretText::new("STORE-PASSPHRASE-SECRET-E")),
                strict_isolation: false,
                device_name: None,
            })
            .await
    });
    assert!(
        fixture
            .controlled
            .wait_for_blocked_is_locked_after_read(Duration::from_secs(3)),
        "login must inspect stored lock state before unlock"
    );
    let unlock_paths = fixture.paths.clone();
    let unlock_task = tokio::spawn(async move {
        let mut client = ready_client(&unlock_paths).await;
        client
            .call(IpcRequest::Unlock {
                passphrase: SecretText::new("STORE-PASSPHRASE-SECRET-E"),
            })
            .await
    });
    let unlocked = tokio::time::timeout(Duration::from_secs(5), unlock_task)
        .await
        .expect("unlock join timeout")
        .expect("unlock task")
        .expect("unlock must complete while login is blocked before relock");
    assert!(matches!(
        unlocked,
        IpcResult::Unlocked { ref user, .. } if user.as_deref() == Some("@alice:example.org")
    ));
    fixture.controlled.release_blocked_is_locked_after_read();
    start_gate.release();
    let login_error = tokio::time::timeout(Duration::from_secs(5), login_task)
        .await
        .expect("login join timeout")
        .expect("login task")
        .expect_err("unsupported login must fail after accepted unlock");
    assert_eq!(login_error.code, "LOGIN_UNSUPPORTED");
    assert!(
        !fixture.store.is_locked(),
        "failed login must not relock the store after accepted unlock"
    );
    let stored = fixture
        .store
        .load_credentials()
        .expect("load credentials")
        .expect("stored credentials");
    let live = fixture
        .backend
        .live_session()
        .expect("accepted unlock must leave a live session");
    assert_eq!(stored.user_id, live.identity.user_id);
    assert_eq!(stored.device_id, live.identity.device_id);
    assert_eq!(
        fixture.backend.own_identity().as_ref(),
        Some(&live.identity)
    );
    stop_fixture(fixture).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn rejected_relogin_prior_restore_persistence_failure_fails_closed() {
    let env = EngineEnv::new("reject-restore-persist-fail");
    let paths = env.paths("default");
    let provider = Arc::new(UnlockablePassphraseKeyProvider::with_iterations(1));
    let store_impl = ProfileStateStore::open(&paths, provider).expect("open store");
    store_impl.unlock("passphrase").expect("unlock store");
    store_impl
        .save_credentials(&refreshed_credentials("OLD-TOKEN", 10))
        .expect("seed credentials");
    let controlled = ControlledStore::new(Arc::new(store_impl));
    let store: Arc<dyn StateStore> = controlled.clone();
    let clock = Arc::new(TestClock::new(1_000_000));
    let backend = Arc::new(MockLoginBackend::new());
    let engine = Arc::new(RuntimeEngine::with_backends_and_clock(
        backend.clone(),
        Arc::new(UnavailableRtcBackend),
        clock.clone(),
    ));
    let cancel = CancellationToken::new();
    let handle = spawn_engine_daemon(
        DaemonConfig::new(paths.clone()).expect("daemon config"),
        engine,
        store.clone(),
        cancel.clone(),
    )
    .await;
    let mut client = ready_client(&paths).await;
    let user = "@alice:example.org";
    backend.set_expected_device("DEV-EXPECTED");
    backend.push_outcome(success_outcome(
        user,
        "DEV-NEW",
        "https://matrix.example.org",
        "REJECTED-RELOGIN-TOKEN",
    ));
    backend.push_restore_refreshed(refreshed_credentials("PRIOR-REFRESH-TOKEN", 20));
    controlled.set_fail_credentials_save(true);
    let started = client
        .call(IpcRequest::Login {
            user: user.to_owned(),
            homeserver: None,
            passphrase: Some(SecretText::new("passphrase")),
            strict_isolation: false,
            device_name: None,
        })
        .await
        .expect("relogin start");
    let login_id = match started {
        IpcResult::LoginStarted {
            login_id: Some(id), ..
        } => id,
        other => panic!("expected LoginStarted, got {other:?}"),
    };
    clock.advance(1_000);
    let error = client
        .call(IpcRequest::LoginPoll { login_id })
        .await
        .expect_err("prior restore persistence failure must fail login");
    assert_eq!(error.code, "STORAGE_FAILURE");
    assert!(
        store.load_credentials().unwrap().is_none(),
        "failed prior restore must clear stored credentials"
    );
    assert!(
        store.load_account_binding().unwrap().is_some(),
        "logout-independent account binding must remain"
    );
    assert!(
        backend.live_session().is_none(),
        "failed prior restore must not leave a live session"
    );
    let devices = client
        .call(IpcRequest::Devices)
        .await
        .expect_err("failed prior restore leaves no session");
    assert_eq!(devices.code, "LOGIN_REQUIRED");
    drop(client);
    cancel.cancel();
    let report = handle.await.expect("daemon join").expect("daemon result");
    assert_eq!(report.remaining_tasks, 0);
    let _ = env;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn rejected_relogin_restore_failure_persists_rotated_credentials() {
    let mut fixture = start_policy_fixture("rejected-relogin-rotated-persist", false, true).await;
    let user = "@alice:example.org";
    let passphrase = SecretText::new("STORE-PASSPHRASE-SECRET-E");
    assert!(fixture.store.is_locked(), "fixture must start locked");
    fixture.backend.fail_next_restore_network_with_refreshed(
        "transient whoami failure after refresh",
        refreshed_credentials("ROTATED-AFTER-REJECTED-LOGIN", 20),
    );
    fixture.backend.push_outcome(LoginPollOutcome::AccessDenied);
    let started = fixture
        .client
        .call(IpcRequest::Login {
            user: user.to_owned(),
            homeserver: None,
            passphrase: Some(passphrase.clone()),
            strict_isolation: false,
            device_name: None,
        })
        .await
        .expect("start re-login on locked profile");
    let login_id = match started {
        IpcResult::LoginStarted {
            login_id: Some(id), ..
        } => id,
        other => panic!("expected LoginStarted, got {other:?}"),
    };
    fixture.clock.advance(1_500);
    let error = fixture
        .client
        .call(IpcRequest::LoginPoll { login_id })
        .await
        .expect_err("rejected re-login with rotated restore failure must fail");
    assert_eq!(error.code, "LOGIN_DENIED");
    let persisted = fixture
        .store
        .load_credentials()
        .expect("load persisted rotation")
        .expect("rotated credentials from failed restore must be persisted");
    assert_eq!(
        persisted.access_token.expose(),
        "ROTATED-AFTER-REJECTED-LOGIN"
    );
    assert_eq!(persisted.device_id, "DEV1");
    assert!(
        persisted.access_token_expires_at_ms.is_some(),
        "rotated credentials must have stamped expiry"
    );
    assert!(
        fixture
            .store
            .load_account_binding()
            .expect("load binding")
            .is_some(),
        "failed restore rotation must preserve the account binding"
    );
    assert!(
        fixture.backend.live_session().is_none(),
        "failed restore must not leave a live session"
    );

    let unlocked = fixture
        .client
        .call(IpcRequest::Unlock {
            passphrase: SecretText::new("STORE-PASSPHRASE-SECRET-E"),
        })
        .await
        .expect("unlock uses persisted rotated credentials");
    assert!(matches!(
        unlocked,
        IpcResult::Unlocked { ref user, .. } if user.as_deref() == Some("@alice:example.org")
    ));
    {
        let guard = fixture.backend.state.lock().unwrap();
        let restore = guard.restore_requests.last().expect("restore request");
        assert_eq!(
            restore.access_token, "ROTATED-AFTER-REJECTED-LOGIN",
            "later restore must use the rotated credentials persisted after failure"
        );
    }
    stop_fixture(fixture).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn rejected_relogin_restore_skips_restore_when_store_locked() {
    let mut fixture = start_policy_fixture("rejected-relogin-locked-store", false, true).await;
    let user = "@alice:example.org";
    let passphrase = SecretText::new("STORE-PASSPHRASE-SECRET-E");
    assert!(fixture.store.is_locked(), "fixture must start locked");
    let started = fixture
        .client
        .call(IpcRequest::Login {
            user: user.to_owned(),
            homeserver: None,
            passphrase: Some(passphrase),
            strict_isolation: false,
            device_name: None,
        })
        .await
        .expect("start re-login before lock");
    let login_id = match started {
        IpcResult::LoginStarted {
            login_id: Some(id), ..
        } => id,
        other => panic!("expected LoginStarted, got {other:?}"),
    };
    fixture.clock.advance(1_000);
    let gate = fixture.backend.block_next_poll_login();
    let paths = fixture.paths.clone();
    let poll_id = login_id.clone();
    let poll_task = tokio::spawn(async move {
        let mut client = ready_client(&paths).await;
        client
            .call(IpcRequest::LoginPoll { login_id: poll_id })
            .await
    });
    assert!(
        gate.wait_entered(Duration::from_secs(3)).await,
        "login poll must pause in the backend"
    );
    let locked = fixture
        .client
        .call(IpcRequest::Lock)
        .await
        .expect("lock while poll is in flight");
    assert!(matches!(locked, IpcResult::Locked));
    assert!(
        fixture.store.is_locked(),
        "lock must relock the profile store"
    );
    gate.release();
    let poll_error = poll_task
        .await
        .expect("poll join")
        .expect_err("cancelled poll on locked profile must not complete");
    assert_eq!(poll_error.code, "NOT_FOUND");
    assert!(
        fixture
            .backend
            .state
            .lock()
            .unwrap()
            .restore_requests
            .is_empty(),
        "locked profile must skip restore_session instead of rotating tokens"
    );
    assert!(
        fixture.backend.live_session().is_none(),
        "locked profile must not attach a restored backend session"
    );
    assert!(
        fixture.store.is_locked(),
        "failed locked-store restore must leave the profile locked"
    );
    let reopened = ProfileStateStore::open(
        &fixture.paths,
        Arc::new(UnlockablePassphraseKeyProvider::with_iterations(1)),
    )
    .expect("reopen profile store");
    assert!(reopened.is_locked());
    reopened
        .unlock("STORE-PASSPHRASE-SECRET-E")
        .expect("original passphrase still unlocks intact credentials");
    let stored = reopened
        .load_credentials()
        .expect("load intact credentials")
        .expect("locked-store restore must preserve stored credentials");
    assert_eq!(stored.access_token.expose(), "SEED-ACCESS-TOKEN");
    assert_eq!(stored.device_id, "DEV1");
    assert!(stored.access_token_expires_at_ms.is_none());
    stop_fixture(fixture).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn restore_failure_with_refreshed_credentials_relocks_store() {
    let cases = [
        (
            EngineError::LoginRequired("session revoked".into()),
            "LOGIN_REQUIRED",
        ),
        (
            EngineError::AccountMismatch("account changed".into()),
            "LOGIN_REQUIRED",
        ),
        (EngineError::Busy("restore busy".into()), "BUSY"),
    ];
    for (index, (error, expected_code)) in cases.into_iter().enumerate() {
        let env = EngineEnv::new(&format!("restore-failure-refreshed-relock-{index}"));
        let paths = env.paths("default");
        {
            let seed = ProfileStateStore::open(
                &paths,
                Arc::new(UnlockablePassphraseKeyProvider::with_iterations(1)),
            )
            .expect("open seed store");
            seed.unlock("passphrase").expect("unlock seed store");
            seed.save_credentials(&refreshed_credentials("OLD-TOKEN", 10))
                .expect("seed credentials");
        }
        let store: Arc<dyn StateStore> = Arc::new(
            ProfileStateStore::open(
                &paths,
                Arc::new(UnlockablePassphraseKeyProvider::with_iterations(1)),
            )
            .expect("reopen locked store"),
        );
        let backend = Arc::new(MockLoginBackend::new());
        backend.fail_next_restore_error_with_refreshed(
            error,
            refreshed_credentials("ROTATED-ON-FAILURE", 20),
        );
        let engine = Arc::new(RuntimeEngine::with_backends_and_clock(
            backend.clone(),
            Arc::new(UnavailableRtcBackend),
            Arc::new(TestClock::new(1_000_000)),
        ));
        let cancel = CancellationToken::new();
        let handle = spawn_engine_daemon(
            DaemonConfig::new(paths.clone()).expect("daemon config"),
            engine,
            store.clone(),
            cancel.clone(),
        )
        .await;
        let mut client = ready_client(&paths).await;
        let failure = client
            .call(IpcRequest::Unlock {
                passphrase: SecretText::new("passphrase"),
            })
            .await
            .expect_err("restore failure with refreshed credentials must fail unlock");
        assert_eq!(failure.code, expected_code);
        assert!(
            !store.key_material_unlocked(),
            "failed unlock must re-lock key material for {expected_code}"
        );
        if expected_code == "LOGIN_REQUIRED" {
            assert!(
                store
                    .load_credentials()
                    .expect("load credentials")
                    .is_none(),
                "login failure must clear rotated credentials"
            );
        }
        drop(client);
        cancel.cancel();
        let report = handle.await.expect("daemon join").expect("daemon result");
        assert_eq!(report.remaining_tasks, 0);
        let _ = env;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn unlock_rotated_restore_failure_does_not_adopt_concurrent_login_snapshot() {
    let env = EngineEnv::new("unlock-rotation-login-race");
    let paths = env.paths("default");
    {
        let seed = ProfileStateStore::open(
            &paths,
            Arc::new(UnlockablePassphraseKeyProvider::with_iterations(1)),
        )
        .expect("open seed store");
        seed.unlock("passphrase").expect("unlock seed store");
        seed.save_credentials(&refreshed_credentials("OLD-TOKEN", 10))
            .expect("seed credentials");
    }
    let base = ProfileStateStore::open(
        &paths,
        Arc::new(UnlockablePassphraseKeyProvider::with_iterations(1)),
    )
    .expect("reopen locked store");
    let controlled = ControlledStore::new(Arc::new(base));
    let store: Arc<dyn StateStore> = controlled.clone();
    let clock = Arc::new(TestClock::new(1_000_000));
    let backend = Arc::new(MockLoginBackend::new());
    backend.fail_next_restore_error_with_refreshed(
        EngineError::LoginRequired("session revoked".into()),
        refreshed_credentials("ROTATED-ON-FAILURE", 20),
    );
    backend.set_sync_success();
    let engine = Arc::new(RuntimeEngine::with_backends_and_clock(
        backend.clone(),
        Arc::new(UnavailableRtcBackend),
        clock,
    ));
    let cancel = CancellationToken::new();
    let handle = spawn_engine_daemon(
        DaemonConfig::new(paths.clone()).expect("daemon config"),
        engine.clone(),
        store.clone(),
        cancel.clone(),
    )
    .await;
    let client = ready_client(&paths).await;

    // Start a fresh login first and pause it in start_login after its initial
    // credential load completed and credential_lock was released.
    let start_gate = backend.block_next_start_login();
    let login_paths = paths.clone();
    let login_task = tokio::spawn(async move {
        let mut client = ready_client(&login_paths).await;
        client
            .call(IpcRequest::Login {
                user: "@alice:example.org".to_owned(),
                homeserver: None,
                passphrase: Some(SecretText::new("passphrase")),
                strict_isolation: false,
                device_name: None,
            })
            .await
    });
    assert!(
        start_gate.wait_entered(Duration::from_secs(3)).await,
        "fresh login must pause in start_login"
    );

    // Now run unlock; its rotated restore-failure save holds credential_lock.
    controlled.arm_block_next_save_credentials();
    let unlock_paths = paths.clone();
    let unlock_task = tokio::spawn(async move {
        let mut client = ready_client(&unlock_paths).await;
        client
            .call(IpcRequest::Unlock {
                passphrase: SecretText::new("passphrase"),
            })
            .await
    });
    assert!(
        controlled.wait_for_blocked_save_credentials(Duration::from_secs(3)),
        "rotated restore-failure persistence must hold credential_lock across save"
    );

    // Release the login start gate so the fresh login reaches its commit and
    // queues on credential_lock behind the rotated save.
    start_gate.release();
    assert!(
        engine
            .wait_for_credential_lock_waiter(Duration::from_secs(3))
            .await,
        "fresh login commit must queue on credential_lock behind rotated persistence"
    );
    controlled.release_blocked_save_credentials();

    let login_result = tokio::time::timeout(Duration::from_secs(3), login_task)
        .await
        .expect("fresh login timeout")
        .expect("fresh login join")
        .expect("fresh login must commit while unlock cleanup is pending");
    assert!(matches!(
        login_result,
        IpcResult::LoginStarted {
            state,
            login_id: None,
            ..
        } if state == "complete"
    ));
    let unlock_result = tokio::time::timeout(Duration::from_secs(3), unlock_task)
        .await
        .expect("unlock timeout")
        .expect("unlock join");
    let error = unlock_result.expect_err("racing fresh login must supersede unlock cleanup");
    assert_eq!(error.code, "BUSY");
    let stored = store
        .load_credentials()
        .expect("load credentials")
        .expect("fresh login credentials must remain persisted");
    assert_eq!(stored.access_token.expose(), "SYNC-ACCESS-TOKEN");
    let live = backend
        .live_session()
        .expect("fresh login session must remain installed");
    assert_eq!(live.identity.user_id, "@alice:example.org");
    assert_eq!(live.identity.device_id, "DEV-NEW");
    assert!(store.key_material_unlocked());

    drop(client);
    cancel.cancel();
    let report = handle.await.expect("daemon join").expect("daemon result");
    assert_eq!(report.remaining_tasks, 0);
    let _ = env;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn rejected_relogin_account_mismatch_persists_rotated_credentials() {
    let mut fx = start_seeded_fixture(
        "reject-restore-refreshed",
        ApprovalState::empty(),
        Vec::new(),
    )
    .await;
    let user = "@alice:example.org";
    fx.backend.set_expected_device("DEV-EXPECTED");
    fx.backend.push_outcome(success_outcome(
        user,
        "DEV-NEW",
        "https://matrix.example.org",
        "REJECTED-RELOGIN-TOKEN",
    ));
    fx.backend.fail_next_restore_network_with_refreshed(
        "transient whoami failure after refresh",
        refreshed_credentials("PRIOR-REFRESHED-TOKEN", 20),
    );
    let started = fx
        .client
        .call(IpcRequest::Login {
            user: user.to_owned(),
            homeserver: None,
            passphrase: Some(SecretText::new("passphrase")),
            strict_isolation: false,
            device_name: None,
        })
        .await
        .expect("relogin start");
    let login_id = match started {
        IpcResult::LoginStarted {
            login_id: Some(id), ..
        } => id,
        other => panic!("expected LoginStarted, got {other:?}"),
    };
    fx.clock.advance(1_000);
    let error = fx
        .client
        .call(IpcRequest::LoginPoll { login_id })
        .await
        .expect_err("rejected relogin with rotated prior credentials");
    assert_eq!(error.code, "LOGIN_ACCOUNT_MISMATCH");
    let stored = fx
        .store
        .load_credentials()
        .expect("load credentials")
        .expect("rotated prior credentials must be persisted");
    assert_eq!(stored.access_token.expose(), "PRIOR-REFRESHED-TOKEN");
    assert!(fx.store.load_account_binding().unwrap().is_some());
    assert!(fx.backend.live_session().is_none());
    let unlocked = fx
        .client
        .call(IpcRequest::Unlock {
            passphrase: SecretText::new("passphrase"),
        })
        .await
        .expect("unlock persists and restores rotated prior credentials");
    assert!(matches!(
        unlocked,
        IpcResult::Unlocked { user: Some(_), .. }
    ));
    {
        let guard = fx.backend.state.lock().unwrap();
        let restore = guard.restore_requests.last().expect("restore request");
        assert_eq!(
            restore.access_token, "PRIOR-REFRESHED-TOKEN",
            "in-memory auth credentials must match the persisted rotated token"
        );
    }
    fx.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn rejected_relogin_terminal_restore_failure_clears_credentials() {
    let mut fx = start_seeded_fixture(
        "reject-restore-terminal",
        ApprovalState::empty(),
        Vec::new(),
    )
    .await;
    let user = "@alice:example.org";
    fx.backend.set_expected_device("DEV-EXPECTED");
    fx.backend.push_outcome(success_outcome(
        user,
        "DEV-NEW",
        "https://matrix.example.org",
        "REJECTED-RELOGIN-TOKEN",
    ));
    fx.backend.fail_next_restore_login_required_with_refreshed(
        "prior session is terminally invalid",
        refreshed_credentials("ROTATED-BUT-TERMINAL", 20),
    );
    let started = fx
        .client
        .call(IpcRequest::Login {
            user: user.to_owned(),
            homeserver: None,
            passphrase: Some(SecretText::new("passphrase")),
            strict_isolation: false,
            device_name: None,
        })
        .await
        .expect("relogin start");
    let login_id = match started {
        IpcResult::LoginStarted {
            login_id: Some(id), ..
        } => id,
        other => panic!("expected LoginStarted, got {other:?}"),
    };
    fx.clock.advance(1_000);
    let error = fx
        .client
        .call(IpcRequest::LoginPoll { login_id })
        .await
        .expect_err("terminal prior restore failure must fail closed");
    assert_eq!(error.code, "LOGIN_REQUIRED");
    assert!(
        fx.store.load_credentials().unwrap().is_none(),
        "terminal prior restore failure must clear stored credentials"
    );
    assert!(
        fx.store.load_account_binding().unwrap().is_some(),
        "logout-independent account binding must remain"
    );
    assert!(fx.backend.live_session().is_none());
    let devices = fx
        .client
        .call(IpcRequest::Devices)
        .await
        .expect_err("failed prior restore leaves no session");
    assert_eq!(devices.code, "LOGIN_REQUIRED");
    fx.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn unlock_post_save_binding_failure_clears_refreshed_credentials() {
    let env = EngineEnv::new("unlock-post-save-binding-fail");
    let paths = env.paths("default");
    {
        let provider = Arc::new(UnlockablePassphraseKeyProvider::with_iterations(1));
        let seed = ProfileStateStore::open(&paths, provider).expect("open seed store");
        seed.unlock("STORE-PASSPHRASE-SECRET-E")
            .expect("unlock seed store");
        seed.save_credentials(&refreshed_credentials("OLD-TOKEN", 10))
            .expect("seed credentials");
    }
    let provider = Arc::new(UnlockablePassphraseKeyProvider::with_iterations(1));
    let base: Arc<dyn StateStore> =
        Arc::new(ProfileStateStore::open(&paths, provider).expect("reopen locked store"));
    let controlled = ControlledStore::new(base);
    controlled.set_fail_account_binding_save(true);
    let store: Arc<dyn StateStore> = controlled.clone();
    let clock = Arc::new(TestClock::new(1_000_000));
    let backend = Arc::new(MockLoginBackend::new());
    backend.push_restore_refreshed(refreshed_credentials("REFRESHED-ON-UNLOCK", 20));
    let engine = Arc::new(RuntimeEngine::with_backends_and_clock(
        backend.clone(),
        Arc::new(UnavailableRtcBackend),
        clock,
    ));
    let cancel = CancellationToken::new();
    let handle = spawn_engine_daemon(
        DaemonConfig::new(paths.clone()).expect("daemon config"),
        engine,
        store.clone(),
        cancel.clone(),
    )
    .await;
    let mut client = ready_client(&paths).await;
    let error = client
        .call(IpcRequest::Unlock {
            passphrase: SecretText::new("STORE-PASSPHRASE-SECRET-E"),
        })
        .await
        .expect_err("binding persistence failure must fail unlock");
    assert_eq!(error.code, "STORAGE_FAILURE");
    assert!(
        store.load_credentials().unwrap().is_none(),
        "post-refresh binding failure must delete the newly saved credentials"
    );
    assert!(store.load_account_binding().unwrap().is_none());
    assert!(
        backend.live_session().is_none(),
        "failed unlock must log out the restored backend session"
    );
    let devices = client
        .call(IpcRequest::Devices)
        .await
        .expect_err("failed unlock leaves no session");
    assert_eq!(devices.code, "LOGIN_REQUIRED");
    drop(client);
    cancel.cancel();
    let report = handle.await.expect("daemon join").expect("daemon result");
    assert_eq!(report.remaining_tasks, 0);
    let _ = env;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn locked_profile_failed_login_preserves_stored_credentials() {
    let mut fixture = start_policy_fixture("locked-relogin-preserve", false, true).await;
    let user = "@alice:example.org";
    let passphrase = SecretText::new("STORE-PASSPHRASE-SECRET-E");
    assert!(fixture.store.is_locked(), "fixture must start locked");

    for (outcome, expected_code) in [
        (LoginPollOutcome::AccessDenied, "LOGIN_DENIED"),
        (LoginPollOutcome::AccountMismatch, "LOGIN_ACCOUNT_MISMATCH"),
    ] {
        fixture.backend.push_outcome(outcome);
        let started = fixture
            .client
            .call(IpcRequest::Login {
                user: user.to_owned(),
                homeserver: None,
                passphrase: Some(passphrase.clone()),
                strict_isolation: false,
                device_name: None,
            })
            .await
            .expect("start re-login on locked profile");
        let login_id = match started {
            IpcResult::LoginStarted {
                login_id: Some(id), ..
            } => id,
            other => panic!("expected LoginStarted, got {other:?}"),
        };
        fixture.clock.advance(1_500);
        let error = fixture
            .client
            .call(IpcRequest::LoginPoll { login_id })
            .await
            .expect_err("rejected re-login must fail");
        assert_eq!(error.code, expected_code);

        let stored = fixture
            .store
            .load_credentials()
            .expect("load preserved credentials")
            .expect("failed login must preserve stored credentials");
        assert_eq!(stored.user_id, user);
        assert_eq!(stored.device_id, "DEV1");
        assert_eq!(stored.access_token.expose(), "SEED-ACCESS-TOKEN");
        assert_eq!(
            fixture
                .store
                .load_account_binding()
                .expect("load preserved binding")
                .expect("binding preserved")
                .user_id,
            user
        );
        let reopened = ProfileStateStore::open(
            &fixture.paths,
            Arc::new(UnlockablePassphraseKeyProvider::with_iterations(1)),
        )
        .expect("reopen profile store");
        assert!(reopened.is_locked());
        reopened
            .unlock("STORE-PASSPHRASE-SECRET-E")
            .expect("original passphrase still unlocks preserved credentials");
        assert_eq!(
            reopened
                .load_credentials()
                .expect("load reopened credentials")
                .expect("preserved credentials remain on disk")
                .access_token
                .expose(),
            "SEED-ACCESS-TOKEN"
        );
        let unlocked = fixture
            .client
            .call(IpcRequest::Unlock {
                passphrase: passphrase.clone(),
            })
            .await
            .expect("preserved credentials still unlock");
        assert!(matches!(
            unlocked,
            IpcResult::Unlocked { ref user, .. } if user.as_deref() == Some("@alice:example.org")
        ));
    }
    stop_fixture(fixture).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn locked_profile_partial_login_commit_rolls_back_candidate_credentials() {
    let env = EngineEnv::new("locked-partial-commit");
    let paths = env.paths("default");
    {
        let provider = Arc::new(UnlockablePassphraseKeyProvider::with_iterations(1));
        let seed = ProfileStateStore::open(&paths, provider).expect("open seed store");
        seed.unlock("STORE-PASSPHRASE-SECRET-E")
            .expect("unlock seed store");
        seed.save_credentials(&StoredCredentials {
            schema_version: CREDENTIALS_SCHEMA_VERSION,
            user_id: "@alice:example.org".into(),
            device_id: "DEV1".into(),
            homeserver: "https://matrix.example.org".into(),
            access_token: SecretText::new("ORIGINAL-TOKEN"),
            refresh_token: None,
            oauth_session_json: None,
            access_token_expires_at_ms: None,
            saved_at_ms: 1,
        })
        .expect("seed original credentials");
    }
    let provider = Arc::new(UnlockablePassphraseKeyProvider::with_iterations(1));
    let base: Arc<dyn StateStore> =
        Arc::new(ProfileStateStore::open(&paths, provider).expect("reopen locked store"));
    let controlled = ControlledStore::new(base);
    controlled.set_fail_account_binding_save(true);
    let store: Arc<dyn StateStore> = controlled;
    let clock = Arc::new(TestClock::new(1_000_000));
    let backend = Arc::new(MockLoginBackend::new());
    let engine = Arc::new(RuntimeEngine::with_backends_and_clock(
        backend.clone(),
        Arc::new(UnavailableRtcBackend),
        clock.clone(),
    ));
    let cancel = CancellationToken::new();
    let handle = spawn_engine_daemon(
        DaemonConfig::new(paths.clone()).expect("daemon config"),
        engine,
        store.clone(),
        cancel.clone(),
    )
    .await;
    let mut client = ready_client(&paths).await;
    let user = "@alice:example.org";
    backend.push_outcome(success_outcome(
        user,
        "DEV-NEW",
        "https://matrix.example.org",
        "CANDIDATE-TOKEN",
    ));
    let started = client
        .call(IpcRequest::Login {
            user: user.to_owned(),
            homeserver: None,
            passphrase: Some(SecretText::new("STORE-PASSPHRASE-SECRET-E")),
            strict_isolation: false,
            device_name: None,
        })
        .await
        .expect("login start");
    let login_id = match started {
        IpcResult::LoginStarted {
            login_id: Some(id), ..
        } => id,
        other => panic!("expected LoginStarted, got {other:?}"),
    };
    clock.advance(1_500);
    let error = client
        .call(IpcRequest::LoginPoll { login_id })
        .await
        .expect_err("partial commit must fail");
    assert_eq!(error.code, "STORAGE_FAILURE");
    let stored = store
        .load_credentials()
        .expect("load credentials")
        .expect("original credentials restored");
    assert_eq!(stored.access_token.expose(), "ORIGINAL-TOKEN");
    assert_eq!(stored.device_id, "DEV1");
    assert!(
        store
            .load_account_binding()
            .expect("load binding")
            .is_none(),
        "rollback must not leave a binding that did not exist before"
    );
    assert_eq!(
        backend
            .live_session()
            .expect("original session restored")
            .identity
            .device_id,
        "DEV1"
    );
    client
        .call(IpcRequest::Devices)
        .await
        .expect("restored original session remains usable");
    drop(client);
    cancel.cancel();
    let report = handle.await.expect("daemon join").expect("daemon result");
    assert_eq!(report.remaining_tasks, 0);
    let _ = env;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn successful_relogin_rebuilds_session_state_for_new_device() {
    let mut fx = start_seeded_fixture(
        "relogin-a-to-b-state",
        ApprovalState::empty(),
        vec![peer_device("PEER1", "curve-key-PEER1")],
    )
    .await;
    let user = "@alice:example.org";
    fx.client
        .call(IpcRequest::Devices)
        .await
        .expect("initialize adapter for device A");
    let initial = fx
        .backend
        .live_session()
        .expect("initial seeded live session");
    assert_eq!(initial.identity.device_id, "DEV1");

    let request_message = mxcat_runtime::engine::proto::enrollment_request(
        "DEV1",
        "PEER1",
        "curve-key-PEER1",
        "DEV1",
        mxcat_runtime::engine::proto::now_ms(),
    )
    .expect("pending enrollment request message");
    let pending_id = request_message.id.as_str().to_owned();
    fx.backend
        .push_inbound(InboundEvent::Enrollment(InboundEnrollment {
            sender_device: "PEER1".into(),
            sender_key: format!("curve-key-{}", "PEER1"),
            sender_key_fingerprint: key_fingerprint("curve-key-PEER1"),
            verified: true,
            message: request_message,
        }));
    let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    loop {
        if let IpcResult::Approvals { requests } =
            fx.client.call(IpcRequest::Approvals).await.unwrap()
            && requests.iter().any(|request| request.request == pending_id)
        {
            break;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "timed out waiting for pending enrollment request"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }

    let block = fx.backend.block_next_list_devices();
    let paths = fx.paths.clone();
    let stale_refresh = tokio::spawn(async move {
        let mut client = ready_client(&paths).await;
        client.call(IpcRequest::Devices).await
    });
    assert!(
        block.wait_entered(Duration::from_secs(3)).await,
        "stale refresh must pause in list_devices"
    );

    fx.backend.set_expected_device("DEV2");
    fx.backend.push_outcome(success_outcome(
        user,
        "DEV2",
        "https://matrix.example.org",
        "RELOGIN-B-TOKEN",
    ));
    let started = fx
        .client
        .call(IpcRequest::Login {
            user: user.to_owned(),
            homeserver: None,
            passphrase: Some(SecretText::new("passphrase")),
            strict_isolation: false,
            device_name: None,
        })
        .await
        .expect("re-login A to B start");
    let login_id = match started {
        IpcResult::LoginStarted {
            login_id: Some(id), ..
        } => id,
        other => panic!("expected LoginStarted, got {other:?}"),
    };
    fx.clock.advance(1_500);
    let completed = fx
        .client
        .call(IpcRequest::LoginPoll { login_id })
        .await
        .expect("re-login A to B completion");
    assert!(matches!(
        completed,
        IpcResult::LoginCompleted { ref device, .. } if device == "DEV2"
    ));

    match fx.client.call(IpcRequest::Approvals).await.unwrap() {
        IpcResult::Approvals { requests } => {
            assert!(
                requests.is_empty(),
                "successful re-login must clear pending enrollment state"
            );
        }
        other => panic!("expected Approvals, got {other:?}"),
    }

    block.release();
    let stale_error = stale_refresh
        .await
        .expect("stale refresh join")
        .expect_err("pre-login device snapshot must be rejected");
    assert_eq!(stale_error.code, "TRUST_REQUIRED");

    let stale_session = initial;
    assert!(
        !fx.backend
            .logout_session(&stale_session)
            .await
            .expect("stale logout check"),
        "old device session binding must be stale after re-login"
    );
    fx.backend
        .set_directory_devices(vec![peer_device("DEV1", "curve-key-DEV1")]);
    fx.client
        .call(IpcRequest::Devices)
        .await
        .expect("refresh directory for new own device");
    let trusted = fx
        .client
        .call(IpcRequest::Trust {
            device: "DEV1".into(),
        })
        .await
        .expect("old device A must not be the adapter local device after re-login");
    assert!(matches!(trusted, IpcResult::Trusted { .. }));
    let own_trust = fx
        .client
        .call(IpcRequest::Trust {
            device: "DEV2".into(),
        })
        .await
        .expect_err("new own device cannot be trusted");
    assert_eq!(own_trust.code, "INVALID_REQUEST");
    fx.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn passphrase_login_after_failed_logout_delete_replaces_revoked_credentials() {
    let mut fixture = start_policy_fixture("login-passphrase-revoked-marker", false, true).await;
    fixture.controlled.set_fail_delete_credentials(true);
    let error = fixture
        .client
        .call(IpcRequest::Logout)
        .await
        .expect_err("failed delete must surface");
    assert_eq!(error.code, "STORAGE_FAILURE");
    fixture.controlled.set_fail_delete_credentials(false);
    fixture.backend.set_sync_success();
    let started = fixture
        .client
        .call(IpcRequest::Login {
            user: "@alice:example.org".into(),
            homeserver: None,
            passphrase: Some(SecretText::new("STORE-PASSPHRASE-SECRET-E")),
            strict_isolation: false,
            device_name: None,
        })
        .await
        .expect("passphrase fresh login must replace revoked credentials");
    assert!(matches!(started, IpcResult::LoginStarted { .. }));
    let stored = fixture
        .store
        .load_credentials()
        .expect("load credentials")
        .expect("fresh credentials persisted");
    assert_eq!(stored.access_token.expose(), "SYNC-ACCESS-TOKEN");
    assert!(
        fixture
            .store
            .credentials_revoked_reason()
            .expect("marker read")
            .is_none(),
        "fresh login must clear stale revocation marker"
    );
    stop_fixture(fixture).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn rejected_passphrase_login_terminal_restore_failure_relocks_store() {
    let mut fixture =
        start_policy_fixture("login-terminal-restore-failure-relock", false, true).await;
    #[cfg(feature = "totp-v1")]
    {
        fixture
            .client
            .call(IpcRequest::Unlock {
                passphrase: SecretText::new("STORE-PASSPHRASE-SECRET-E"),
            })
            .await
            .expect("pre-unlock for TOTP fixture");
        let now_ms = fixture
            .clock
            .now_ms
            .load(std::sync::atomic::Ordering::SeqCst);
        init_totp_vault(&mut fixture.client, now_ms).await;
        fixture
            .backend
            .logout()
            .await
            .expect("clear pre-unlock mock session");
        fixture
            .client
            .call(IpcRequest::Lock)
            .await
            .expect("lock pre-unlocked fixture with initialized TOTP");
        match fixture
            .client
            .call(IpcRequest::TotpList)
            .await
            .expect("totp list before failing login")
        {
            IpcResult::TotpList { vault_state, .. } => {
                assert_eq!(vault_state, "locked", "precondition TOTP vault locked")
            }
            other => panic!("unexpected list result: {other:?}"),
        }
    }
    fixture.backend.set_sync_success();
    fixture.backend.set_sync_live_device(Some("DEV-MISMATCH"));
    fixture
        .backend
        .fail_next_restore_login_required("prior session revoked");
    let error = fixture
        .client
        .call(IpcRequest::Login {
            user: "@alice:example.org".into(),
            homeserver: None,
            passphrase: Some(SecretText::new("STORE-PASSPHRASE-SECRET-E")),
            strict_isolation: false,
            device_name: None,
        })
        .await
        .expect_err("terminal prior-restore failure must fail login");
    assert_eq!(error.code, "LOGIN_REQUIRED");
    assert!(
        fixture
            .store
            .load_credentials()
            .expect("load credentials")
            .is_none(),
        "terminal restore failure must clear credentials"
    );
    assert!(
        !fixture.store.key_material_unlocked(),
        "failed passphrase login must re-lock key material after cleanup removed credentials"
    );
    #[cfg(feature = "totp-v1")]
    {
        match fixture
            .client
            .call(IpcRequest::TotpList)
            .await
            .expect("totp list")
        {
            IpcResult::TotpList { vault_state, .. } => assert_eq!(
                vault_state, "locked",
                "failed passphrase login must re-lock the TOTP vault"
            ),
            other => panic!("unexpected list result: {other:?}"),
        }
    }
    stop_fixture(fixture).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn failed_passphrase_login_after_failed_logout_delete_relocks_store() {
    let mut fixture =
        start_policy_fixture("login-passphrase-revoked-fail-relock", false, true).await;
    fixture.controlled.set_fail_delete_credentials(true);
    let error = fixture
        .client
        .call(IpcRequest::Logout)
        .await
        .expect_err("failed delete must surface");
    assert_eq!(error.code, "STORAGE_FAILURE");
    fixture.controlled.set_fail_delete_credentials(false);
    fixture
        .backend
        .set_start_unsupported("login start fails after marker unlock");
    let error = fixture
        .client
        .call(IpcRequest::Login {
            user: "@alice:example.org".into(),
            homeserver: None,
            passphrase: Some(SecretText::new("STORE-PASSPHRASE-SECRET-E")),
            strict_isolation: false,
            device_name: None,
        })
        .await
        .expect_err("failed fresh login must surface backend error");
    assert_eq!(error.code, "LOGIN_UNSUPPORTED");
    assert!(
        fixture.store.is_locked(),
        "failed passphrase login must relock the store despite revocation marker"
    );
    stop_fixture(fixture).await;
}
