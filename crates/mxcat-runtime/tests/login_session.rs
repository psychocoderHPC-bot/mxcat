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

use engine_common::{EngineEnv, ready_client, spawn_engine_daemon};
use mxcat_protocol::{EnrollmentMessage, Message};
use mxcat_runtime::engine::backend::BackendFuture;
use mxcat_runtime::{
    CREDENTIALS_SCHEMA_VERSION, ConnectRequest, DaemonConfig, DirectoryDevice, EngineContext,
    EngineError, IcePolicyWire, IpFamilyWire, IpcClient, IpcRequest, IpcResult, ListenRequest,
    ListenerModeWire, LoginConfirmation, LoginPollOutcome, LoginStart, LoginStartRequest,
    MatrixBackend, OwnIdentity, ProfilePaths, ProfileStateStore, RefreshOutcome,
    RestoreSessionRequest, RuntimeEngine, SecretText, SharedBackend, StateStore, StoreError,
    StoredCredentials, TurnModeWire, UnavailableRtcBackend, UnlockablePassphraseKeyProvider,
    read_frame_bytes, write_frame_body,
};
use tokio::sync::Barrier;
use tokio_util::sync::CancellationToken;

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
}

#[derive(Debug, Clone)]
struct RecordedRestore {
    user: String,
    device: String,
    homeserver: String,
    has_oauth: bool,
    passphrase_present: bool,
    state_dir_present: bool,
}

#[derive(Clone, Debug)]
enum MockStartMode {
    DeviceCode,
    BrowserPkce,
    Unsupported(String),
}

struct MockState {
    start_mode: MockStartMode,
    outcomes: VecDeque<LoginPollOutcome>,
    refresh_outcomes: VecDeque<RefreshOutcome>,
    start_requests: Vec<RecordedStart>,
    restore_requests: Vec<RecordedRestore>,
    poll_calls: usize,
    cancel_calls: usize,
    refresh_calls: usize,
    logout_calls: usize,
    start_expires_ms: u64,
    refresh_delay_ms: u64,
    live_identity: Option<OwnIdentity>,
}

struct MockLoginBackend {
    state: Mutex<MockState>,
}

impl MockLoginBackend {
    fn new() -> Self {
        Self {
            state: Mutex::new(MockState {
                start_mode: MockStartMode::DeviceCode,
                outcomes: VecDeque::new(),
                refresh_outcomes: VecDeque::new(),
                start_requests: Vec::new(),
                restore_requests: Vec::new(),
                poll_calls: 0,
                cancel_calls: 0,
                refresh_calls: 0,
                logout_calls: 0,
                start_expires_ms: 60_000,
                refresh_delay_ms: 0,
                live_identity: None,
            }),
        }
    }

    fn push_outcome(&self, outcome: LoginPollOutcome) {
        self.state.lock().unwrap().outcomes.push_back(outcome);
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

    fn set_refresh_delay_ms(&self, delay_ms: u64) {
        self.state.lock().unwrap().refresh_delay_ms = delay_ms;
    }

    fn set_browser_pkce_start(&self) {
        self.state.lock().unwrap().start_mode = MockStartMode::BrowserPkce;
    }

    fn set_start_unsupported(&self, diagnostic: &str) {
        self.state.lock().unwrap().start_mode = MockStartMode::Unsupported(diagnostic.to_owned());
    }
}

impl MatrixBackend for MockLoginBackend {
    fn start_login<'a>(&'a self, request: LoginStartRequest) -> BackendFuture<'a, LoginStart> {
        Box::pin(async move {
            mxcat_matrix::identity::UserId::parse(&request.user)
                .map_err(|err| EngineError::InvalidRequest(err.to_string()))?;
            let mut guard = self.state.lock().unwrap();
            guard.start_requests.push(RecordedStart {
                user: request.user.clone(),
                homeserver: request.homeserver.clone(),
                passphrase_present: request.passphrase.is_some(),
                passphrase_len: request
                    .passphrase
                    .as_ref()
                    .map_or(0, |pass| pass.expose().len()),
                state_dir_present: request.state_dir.is_some(),
            });
            let homeserver = request
                .homeserver
                .clone()
                .unwrap_or_else(|| "https://matrix.example.org".to_owned());
            match &guard.start_mode {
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
                    expected_device: Some("DEV-NEW".to_owned()),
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
                MockStartMode::Unsupported(diagnostic) => {
                    Err(EngineError::LoginUnsupported(diagnostic.clone()))
                }
            }
        })
    }

    fn poll_login<'a>(&'a self, _now_ms: u64) -> BackendFuture<'a, LoginPollOutcome> {
        Box::pin(async move {
            let mut guard = self.state.lock().unwrap();
            guard.poll_calls += 1;
            let outcome = guard
                .outcomes
                .pop_front()
                .unwrap_or(LoginPollOutcome::Pending);
            if let LoginPollOutcome::Success {
                confirmation,
                credentials,
            } = &outcome
                && !confirmation.is_guest
                && guard
                    .start_requests
                    .last()
                    .is_some_and(|start| start.user == confirmation.user_id)
                && credentials.device_id == confirmation.device_id
            {
                guard.live_identity = Some(OwnIdentity {
                    user_id: confirmation.user_id.clone(),
                    device_id: confirmation.device_id.clone(),
                    device_key: Some("curve-key-DEV-NEW".to_owned()),
                });
            }
            Ok(outcome)
        })
    }

    fn cancel_login<'a>(&'a self) -> BackendFuture<'a, ()> {
        Box::pin(async move {
            self.state.lock().unwrap().cancel_calls += 1;
            Ok(())
        })
    }

    fn restore_session<'a>(
        &'a self,
        request: RestoreSessionRequest,
    ) -> BackendFuture<'a, Option<OwnIdentity>> {
        Box::pin(async move {
            let mut guard = self.state.lock().unwrap();
            guard.restore_requests.push(RecordedRestore {
                user: request.credentials.user_id.clone(),
                device: request.credentials.device_id.clone(),
                homeserver: request.credentials.homeserver.clone(),
                has_oauth: request.credentials.has_oauth_session(),
                passphrase_present: request.passphrase.is_some(),
                state_dir_present: request.state_dir.is_some(),
            });
            let identity = OwnIdentity {
                user_id: request.credentials.user_id.clone(),
                device_id: request.credentials.device_id.clone(),
                device_key: Some(format!("curve-key-{}", request.credentials.device_id)),
            };
            guard.live_identity = Some(identity.clone());
            Ok(Some(identity))
        })
    }

    fn refresh_session<'a>(&'a self, _now_ms: u64) -> BackendFuture<'a, RefreshOutcome> {
        Box::pin(async move {
            let (outcome, delay_ms) = {
                let mut guard = self.state.lock().unwrap();
                guard.refresh_calls += 1;
                let outcome =
                    guard
                        .refresh_outcomes
                        .pop_front()
                        .unwrap_or(RefreshOutcome::Transient {
                            message: "no scripted refresh".into(),
                        });
                (outcome, guard.refresh_delay_ms)
            };
            if delay_ms > 0 {
                tokio::time::sleep(Duration::from_millis(delay_ms)).await;
            }
            let mut guard = self.state.lock().unwrap();
            match &outcome {
                RefreshOutcome::Refreshed { confirmation, .. } => {
                    guard.live_identity = Some(OwnIdentity {
                        user_id: confirmation.user_id.clone(),
                        device_id: confirmation.device_id.clone(),
                        device_key: Some("curve-key-refreshed".to_owned()),
                    });
                }
                RefreshOutcome::Terminal { .. } => {
                    guard.live_identity = None;
                }
                RefreshOutcome::Transient { .. } => {}
            }
            Ok(outcome)
        })
    }

    fn list_devices<'a>(&'a self) -> BackendFuture<'a, Vec<DirectoryDevice>> {
        Box::pin(async move {
            let guard = self.state.lock().unwrap();
            let Some(identity) = guard.live_identity.clone() else {
                return Err(EngineError::BackendUnavailable(
                    "no live Matrix session is attached".into(),
                ));
            };
            Ok(vec![DirectoryDevice {
                device_id: identity.device_id,
                label: Some("mxcat".into()),
                key: identity.device_key,
                verified: true,
                cross_signed_by_owner: true,
            }])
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
        Box::pin(async {
            std::future::pending::<Result<Option<mxcat_runtime::InboundEvent>, EngineError>>().await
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
            saved_at_ms: 0,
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
    store: Arc<dyn StateStore>,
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
    let store: Arc<dyn StateStore> = if seed_locked_credentials {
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
                saved_at_ms: 1,
            })
            .expect("seed credentials");
        }
        let provider = Arc::new(UnlockablePassphraseKeyProvider::with_iterations(1));
        Arc::new(ProfileStateStore::open(&paths, provider).expect("reopen locked store"))
    } else {
        let provider = Arc::new(UnlockablePassphraseKeyProvider::with_iterations(1));
        let store_impl = ProfileStateStore::open(&paths, provider).expect("open store");
        Arc::new(store_impl)
    };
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
        store,
        cancel,
        handle,
        client,
    }
}

async fn send_legacy_login_frame(
    paths: &ProfilePaths,
    id: &str,
    user: &str,
) -> mxcat_runtime::ResponseFrame {
    let legacy = serde_json::json!({
        "protocol": 1,
        "id": id,
        "required_features": ["login.device-code.v1"],
        "request": {"op": "login", "user": user},
    });
    let body = serde_json::to_vec(&legacy).expect("encode legacy login frame");
    let mut stream = tokio::net::UnixStream::connect(&paths.socket_path)
        .await
        .expect("connect raw legacy IPC");
    write_frame_body(&mut stream, &body)
        .await
        .expect("write legacy login frame");
    let response_body = read_frame_bytes(&mut stream)
        .await
        .expect("read legacy login response");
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
            saved_at_ms: 0,
        },
    });
    let guest_start = fixture
        .client
        .call(IpcRequest::Login {
            user: user.to_owned(),
            homeserver: None,
            passphrase: passphrase.clone(),
            strict_isolation: false,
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
        request: IpcRequest::Login {
            user: "@alice:example.org".into(),
            homeserver: None,
            passphrase: None,
            strict_isolation: false,
        },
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
        request: IpcRequest::Login {
            user: "@alice:example.org".into(),
            homeserver: None,
            passphrase: None,
            strict_isolation: false,
        },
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
    backend.set_refresh_delay_ms(50);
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
    let barrier = Arc::new(Barrier::new(2));
    let engine_a = engine.clone();
    let engine_b = engine.clone();
    let ctx_a = ctx.clone();
    let ctx_b = ctx.clone();
    let barrier_a = barrier.clone();
    let barrier_b = barrier.clone();
    let first = tokio::spawn(async move {
        barrier_a.wait().await;
        engine_a.refresh_session(&ctx_a).await
    });
    let second = tokio::spawn(async move {
        barrier_b.wait().await;
        engine_b.refresh_session(&ctx_b).await
    });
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
