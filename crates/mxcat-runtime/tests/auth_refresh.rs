// SPDX-FileCopyrightText: 2026 mxcat contributors
// SPDX-License-Identifier: MPL-2.0

mod engine_common;

use std::collections::VecDeque;
use std::fs;
use std::future::Future;
use std::path::Path;
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use engine_common::{
    ControlledStore, EngineEnv, FastKeyProvider, ready_client, spawn_engine_daemon,
};
use mxcat_matrix::Clock;
use mxcat_protocol::{EnrollmentMessage, Message};
use mxcat_runtime::engine::backend::BackendFuture;
use mxcat_runtime::{
    AuthRefreshPolicy, AuthRefreshStatus, AuthRefreshTimer, CREDENTIALS_SCHEMA_VERSION,
    DaemonConfig, DaemonError, DaemonExitReport, DirectoryDevice, EngineContext, EngineError,
    InboundEvent, InstalledSession, IpcClient, IpcRequest, IpcResult, LoginConfirmation,
    LoginPollOutcome, LoginStart, LoginStartRequest, MatrixBackend, OwnIdentity, ProfilePaths,
    ProfileStateStore, RefreshOutcome, RestoreFailure, RestoreFuture, RestoreOutcome,
    RestoreSessionRequest, RuntimeEngine, SecretText, StateStore, StoredCredentials,
    UnavailableRtcBackend, UnlockablePassphraseKeyProvider,
};
use tokio::sync::{Barrier, Notify, Semaphore, watch};
use tokio_util::sync::CancellationToken;

struct TestClock {
    now_ms: AtomicU64,
}

impl TestClock {
    fn new(now_ms: u64) -> Arc<Self> {
        Arc::new(Self {
            now_ms: AtomicU64::new(now_ms),
        })
    }

    fn advance(&self, delta_ms: u64) {
        self.now_ms.fetch_add(delta_ms, Ordering::SeqCst);
    }

    fn set(&self, now_ms: u64) {
        self.now_ms.store(now_ms, Ordering::SeqCst);
    }
}

impl mxcat_matrix::Clock for TestClock {
    fn now_ms(&self) -> u64 {
        self.now_ms.load(Ordering::SeqCst)
    }
}

struct ManualTimer {
    notify: Notify,
}

impl ManualTimer {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            notify: Notify::new(),
        })
    }

    fn trigger(&self) {
        self.notify.notify_one();
    }
}

impl AuthRefreshTimer for ManualTimer {
    fn wait<'a>(&'a self, _delay: Duration) -> Pin<Box<dyn Future<Output = ()> + Send + 'a>> {
        Box::pin(async move {
            self.notify.notified().await;
        })
    }
}

struct BackendState {
    outcomes: VecDeque<RefreshOutcome>,
    calls: usize,
    active: usize,
    max_active: usize,
    gate: Option<Arc<Semaphore>>,
    shutdown_calls: usize,
    logout_calls: usize,
    discard_calls: usize,
    identity: Option<OwnIdentity>,
    generation: u64,
    next_generation: u64,
    restore_gate: Option<Arc<Semaphore>>,
    restore_error: Option<String>,
}

struct RefreshBackend {
    state: Mutex<BackendState>,
    started: Notify,
    restore_started: Notify,
}

impl RefreshBackend {
    fn new(identity: OwnIdentity) -> Arc<Self> {
        Arc::new(Self {
            state: Mutex::new(BackendState {
                outcomes: VecDeque::new(),
                calls: 0,
                active: 0,
                max_active: 0,
                gate: None,
                shutdown_calls: 0,
                logout_calls: 0,
                discard_calls: 0,
                identity: Some(identity),
                generation: 0,
                next_generation: 0,
                restore_gate: None,
                restore_error: None,
            }),
            started: Notify::new(),
            restore_started: Notify::new(),
        })
    }

    fn push(&self, outcome: RefreshOutcome) {
        self.state.lock().unwrap().outcomes.push_back(outcome);
    }

    fn block_next_refresh(&self) -> Arc<Semaphore> {
        let gate = Arc::new(Semaphore::new(0));
        self.state.lock().unwrap().gate = Some(gate.clone());
        gate
    }

    fn block_next_restore_with_failure(&self, message: &str) -> Arc<Semaphore> {
        let gate = Arc::new(Semaphore::new(0));
        let mut state = self.state.lock().unwrap();
        state.restore_gate = Some(gate.clone());
        state.restore_error = Some(message.to_owned());
        gate
    }

    fn calls(&self) -> usize {
        self.state.lock().unwrap().calls
    }

    fn max_active(&self) -> usize {
        self.state.lock().unwrap().max_active
    }

    fn teardown_calls(&self) -> usize {
        let state = self.state.lock().unwrap();
        state.shutdown_calls + state.discard_calls
    }

    fn discard_calls(&self) -> usize {
        self.state.lock().unwrap().discard_calls
    }

    fn logout_calls(&self) -> usize {
        self.state.lock().unwrap().logout_calls
    }

    fn generation(&self) -> u64 {
        self.state.lock().unwrap().generation
    }

    fn install_live(&self) -> InstalledSession {
        let mut state = self.state.lock().unwrap();
        state.next_generation += 1;
        state.generation = state.next_generation;
        let identity = state.identity.clone().unwrap_or_else(|| OwnIdentity {
            user_id: "@alice:example.org".into(),
            device_id: "DEV1".into(),
            device_key: Some("curve-key-reinstalled".into()),
        });
        InstalledSession {
            identity,
            generation: state.generation,
        }
    }
}

impl MatrixBackend for RefreshBackend {
    fn start_login<'a>(&'a self, request: LoginStartRequest) -> BackendFuture<'a, LoginStart> {
        Box::pin(async move {
            let homeserver = "https://matrix.example.org".to_owned();
            let credentials = StoredCredentials {
                schema_version: CREDENTIALS_SCHEMA_VERSION,
                user_id: request.user.clone(),
                device_id: "DEV2".to_owned(),
                homeserver: homeserver.clone(),
                access_token: SecretText::new("NEW-LOGIN-TOKEN"),
                refresh_token: Some(SecretText::new("NEW-LOGIN-REFRESH")),
                oauth_session_json: Some(SecretText::new("{\"session\":\"new-login\"}")),
                access_token_expires_at_ms: None,
                saved_at_ms: request.now_ms,
            };
            {
                let mut state = self.state.lock().unwrap();
                state.next_generation += 1;
                state.generation = state.next_generation;
                state.identity = Some(OwnIdentity {
                    user_id: request.user.clone(),
                    device_id: "DEV2".to_owned(),
                    device_key: Some("curve-key-DEV2".to_owned()),
                });
            }
            Ok(LoginStart {
                state: "complete".to_owned(),
                method: "device_code".to_owned(),
                credentials: Some(credentials),
                verification_uri: None,
                verification_uri_complete: None,
                user_code: None,
                interval_ms: None,
                expires_in_ms: None,
                expected_device: Some("DEV2".to_owned()),
                homeserver: Some(homeserver),
            })
        })
    }

    fn poll_login<'a>(
        &'a self,
        _now_ms: u64,
        _flow_id: &'a str,
    ) -> BackendFuture<'a, LoginPollOutcome> {
        Box::pin(async { Ok(LoginPollOutcome::Pending) })
    }

    fn restore_session<'a>(&'a self, _request: RestoreSessionRequest) -> RestoreFuture<'a> {
        Box::pin(async move {
            let (gate, failure) = {
                let mut state = self.state.lock().unwrap();
                (state.restore_gate.take(), state.restore_error.take())
            };
            if gate.is_some() {
                self.restore_started.notify_one();
            }
            if let Some(gate) = gate {
                let _ = gate.acquire().await;
            }
            if let Some(message) = failure {
                return Err(RestoreFailure::from(EngineError::Network(message)));
            }
            let mut state = self.state.lock().unwrap();
            let Some(identity) = state.identity.clone() else {
                return Ok(RestoreOutcome::empty());
            };
            state.next_generation += 1;
            state.generation = state.next_generation;
            Ok(RestoreOutcome {
                session: Some(InstalledSession {
                    identity,
                    generation: state.generation,
                }),
                refreshed_credentials: None,
            })
        })
    }

    fn refresh_session<'a>(&'a self, _now_ms: u64) -> BackendFuture<'a, RefreshOutcome> {
        Box::pin(async move {
            let gate = {
                let mut state = self.state.lock().unwrap();
                state.calls += 1;
                state.active += 1;
                state.max_active = state.max_active.max(state.active);
                state.gate.take()
            };
            self.started.notify_one();
            if let Some(gate) = gate {
                let _ = gate.acquire().await;
            }
            let mut state = self.state.lock().unwrap();
            let outcome = state
                .outcomes
                .pop_front()
                .unwrap_or(RefreshOutcome::Transient {
                    message: "no scripted refresh".into(),
                });
            match &outcome {
                RefreshOutcome::Refreshed { confirmation, .. } => {
                    if state.identity.as_ref().is_some_and(|identity| {
                        identity.user_id == confirmation.user_id
                            && identity.device_id == confirmation.device_id
                    }) {
                        state.identity = Some(OwnIdentity {
                            user_id: confirmation.user_id.clone(),
                            device_id: confirmation.device_id.clone(),
                            device_key: Some("curve-key-refreshed".into()),
                        });
                    }
                }
                RefreshOutcome::Terminal { .. } => {
                    // Leave the live session attached so engine fail-closed
                    // cleanup must explicitly discard this stale session.
                }
                RefreshOutcome::RotatedUnconfirmed { .. } => {}
                RefreshOutcome::Transient { .. } => {}
            }
            state.active -= 1;
            Ok(outcome)
        })
    }

    fn list_devices<'a>(&'a self) -> BackendFuture<'a, Vec<DirectoryDevice>> {
        Box::pin(async move {
            let state = self.state.lock().unwrap();
            let Some(identity) = state.identity.clone() else {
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
            let mut state = self.state.lock().unwrap();
            state.logout_calls += 1;
            state.identity = None;
            Ok(())
        })
    }

    fn logout_session<'a>(&'a self, expected: &'a InstalledSession) -> BackendFuture<'a, bool> {
        Box::pin(async move {
            let mut state = self.state.lock().unwrap();
            let matches = state.identity.as_ref().is_some_and(|identity| {
                InstalledSession {
                    identity: identity.clone(),
                    generation: state.generation,
                }
                .matches(expected)
            });
            if !matches {
                return Ok(false);
            }
            state.logout_calls += 1;
            state.identity = None;
            Ok(true)
        })
    }

    fn live_session(&self) -> Option<InstalledSession> {
        let state = self.state.lock().unwrap();
        state.identity.clone().map(|identity| InstalledSession {
            identity,
            generation: state.generation,
        })
    }

    fn send_protocol<'a>(
        &'a self,
        _recipient: &'a str,
        _message: Message,
    ) -> BackendFuture<'a, ()> {
        Box::pin(async {
            Err(EngineError::BackendUnavailable(
                "refresh test backend has no signaling".into(),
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
                "refresh test backend has no enrollment".into(),
            ))
        })
    }

    fn next_inbound<'a>(&'a self) -> BackendFuture<'a, Option<InboundEvent>> {
        Box::pin(async { Ok(None) })
    }

    fn turn_credentials<'a>(&'a self) -> BackendFuture<'a, mxcat_rtc::TurnCredentials> {
        Box::pin(async {
            Err(EngineError::BackendUnavailable(
                "refresh test backend has no TURN".into(),
            ))
        })
    }

    fn own_identity(&self) -> Option<OwnIdentity> {
        self.state.lock().unwrap().identity.clone()
    }

    fn discard_session<'a>(&'a self, session: &'a InstalledSession) -> BackendFuture<'a, ()> {
        Box::pin(async move {
            let mut state = self.state.lock().unwrap();
            let matches = state.identity.as_ref().is_some_and(|identity| {
                InstalledSession {
                    identity: identity.clone(),
                    generation: state.generation,
                }
                .matches(session)
            });
            if matches {
                state.identity = None;
                state.discard_calls += 1;
            }
            Ok(())
        })
    }

    fn shutdown<'a>(&'a self) -> BackendFuture<'a, ()> {
        Box::pin(async move {
            let mut state = self.state.lock().unwrap();
            state.shutdown_calls += 1;
            state.identity = None;
            Ok(())
        })
    }
}

fn short_policy() -> AuthRefreshPolicy {
    AuthRefreshPolicy {
        token_lifetime_ms: 1_000,
        refresh_margin_ms: 200,
        retry_initial_ms: 100,
        retry_max_ms: 400,
        max_wait_ms: 5_000,
    }
}

fn credentials(token: &str, saved_at_ms: u64, expires_at_ms: Option<u64>) -> StoredCredentials {
    StoredCredentials {
        schema_version: CREDENTIALS_SCHEMA_VERSION,
        user_id: "@alice:example.org".to_owned(),
        device_id: "DEV1".to_owned(),
        homeserver: "https://matrix.example.org".to_owned(),
        access_token: SecretText::new(token),
        refresh_token: Some(SecretText::new("test-fixture-refresh")),
        oauth_session_json: Some(SecretText::new("{\"session\":\"seeded\"}")),
        access_token_expires_at_ms: expires_at_ms,
        saved_at_ms,
    }
}

fn credentials_without_refresh_token(
    token: &str,
    saved_at_ms: u64,
    expires_at_ms: Option<u64>,
) -> StoredCredentials {
    let mut credentials = credentials(token, saved_at_ms, expires_at_ms);
    credentials.refresh_token = None;
    credentials
}

fn refreshed(token: &str, saved_at_ms: u64, expires_at_ms: Option<u64>) -> RefreshOutcome {
    RefreshOutcome::Refreshed {
        confirmation: LoginConfirmation {
            user_id: "@alice:example.org".into(),
            device_id: "DEV1".into(),
            is_guest: false,
        },
        credentials: credentials(token, saved_at_ms, expires_at_ms),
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

struct Fixture {
    env: EngineEnv,
    paths: ProfilePaths,
    store: Arc<dyn StateStore>,
    controlled: Arc<ControlledStore>,
    clock: Arc<TestClock>,
    timer: Arc<ManualTimer>,
    backend: Arc<RefreshBackend>,
    engine: Arc<RuntimeEngine>,
    cancel: CancellationToken,
    handle: tokio::task::JoinHandle<Result<DaemonExitReport, DaemonError>>,
    client: IpcClient,
    status: watch::Receiver<AuthRefreshStatus>,
}

impl Fixture {
    async fn start(
        label: &str,
        now_ms: u64,
        policy: AuthRefreshPolicy,
        seed: StoredCredentials,
    ) -> Self {
        Self::start_with_outcomes(label, now_ms, policy, seed, Vec::new()).await
    }

    async fn start_with_outcomes(
        label: &str,
        now_ms: u64,
        policy: AuthRefreshPolicy,
        seed: StoredCredentials,
        outcomes: Vec<RefreshOutcome>,
    ) -> Self {
        let env = EngineEnv::new(label);
        let paths = env.paths("default");
        let base_store = env.store(&paths);
        base_store
            .save_credentials(&seed)
            .expect("seed credentials");
        let controlled = ControlledStore::new(base_store);
        let store: Arc<dyn StateStore> = controlled.clone();
        let clock = TestClock::new(now_ms);
        let timer = ManualTimer::new();
        let backend = RefreshBackend::new(OwnIdentity {
            user_id: "@alice:example.org".into(),
            device_id: "DEV1".into(),
            device_key: Some("curve-key-DEV1".into()),
        });
        for outcome in outcomes {
            backend.push(outcome);
        }
        let engine = Arc::new(RuntimeEngine::with_backends_clock_and_auth_refresh(
            backend.clone(),
            Arc::new(UnavailableRtcBackend),
            clock.clone(),
            timer.clone(),
            policy,
        ));
        let status = engine.subscribe_auth_refresh_status();
        let cancel = CancellationToken::new();
        let handle = spawn_engine_daemon(
            DaemonConfig::new(paths.clone()).unwrap(),
            engine.clone(),
            store.clone(),
            cancel.clone(),
        )
        .await;
        let client = ready_client(&paths).await;
        Self {
            env,
            paths,
            store,
            controlled,
            clock,
            timer,
            backend,
            engine,
            cancel,
            handle,
            client,
            status,
        }
    }

    async fn wait_status<F>(&mut self, predicate: F) -> AuthRefreshStatus
    where
        F: Fn(&AuthRefreshStatus) -> bool,
    {
        let result = tokio::time::timeout(
            Duration::from_secs(3),
            self.status.wait_for(|status| predicate(status)),
        )
        .await
        .expect("refresh status timeout")
        .expect("refresh status channel closed");
        (*result).clone()
    }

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

    async fn shutdown(self) -> DaemonExitReport {
        let Self {
            env,
            paths: _,
            store,
            controlled,
            clock: _,
            timer,
            backend,
            engine,
            cancel,
            handle,
            client: _,
            status,
        } = self;
        drop(status);
        cancel.cancel();
        let report = handle.await.expect("daemon join").expect("daemon exit");
        drop(engine);
        drop(store);
        drop(controlled);
        drop(timer);
        drop(backend);
        drop(env);
        report
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn scheduler_refreshes_before_expiry_persists_and_surfaces_state() {
    let expiry = 11_000;
    let mut fixture = Fixture::start(
        "auth-refresh-before-expiry",
        10_000,
        short_policy(),
        credentials("test-fixture-old-access", 10_000, Some(expiry)),
    )
    .await;
    let scheduled = fixture
        .wait_status(|status| {
            matches!(
                status,
                AuthRefreshStatus::Scheduled {
                    refresh_at_ms: 10_800,
                    expires_at_ms: 11_000
                }
            )
        })
        .await;
    assert!(matches!(scheduled, AuthRefreshStatus::Scheduled { .. }));
    assert_eq!(fixture.backend.calls(), 0);

    fixture
        .backend
        .push(refreshed("test-fixture-new-access", 10_800, None));
    fixture.clock.advance(800);
    assert!(fixture.clock.now_ms() < expiry);
    fixture.timer.trigger();
    fixture
        .wait_status(|status| matches!(status, AuthRefreshStatus::Healthy { .. }))
        .await;

    assert_eq!(fixture.backend.calls(), 1);
    assert_eq!(fixture.backend.max_active(), 1);
    let stored = fixture
        .store
        .load_credentials()
        .expect("load credentials")
        .expect("credentials persisted");
    assert_eq!(stored.access_token.expose(), "test-fixture-new-access");
    assert_eq!(stored.access_token_expires_at_ms, Some(11_800));
    let reopened =
        ProfileStateStore::open(&fixture.paths, Arc::new(FastKeyProvider)).expect("reopen store");
    assert_eq!(
        reopened
            .load_credentials()
            .unwrap()
            .unwrap()
            .access_token
            .expose(),
        "test-fixture-new-access"
    );
    scan_tree_for_secrets(
        &fixture.paths.profile_state_dir,
        &["test-fixture-old-access", "test-fixture-new-access"],
    );

    match fixture
        .client
        .call(IpcRequest::Doctor {
            network: false,
            config_path: None,
        })
        .await
        .expect("doctor")
    {
        IpcResult::Doctor { checks, .. } => {
            let check = checks
                .iter()
                .find(|check| check.name == "auth_refresh")
                .expect("auth_refresh check");
            assert!(check.ok, "{check:?}");
            assert!(check.detail.contains("automatic refresh"));
            assert!(!check.detail.contains("test-fixture"));
        }
        other => panic!("expected doctor, got {other:?}"),
    }

    let report = fixture.shutdown().await;
    assert_eq!(report.remaining_tasks, 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn scheduler_and_concurrent_callers_share_one_refresh_owner() {
    let mut fixture = Fixture::start(
        "auth-refresh-no-overlap",
        10_000,
        short_policy(),
        credentials("OLD-TOKEN", 10_000, Some(11_000)),
    )
    .await;
    fixture
        .wait_status(|status| matches!(status, AuthRefreshStatus::Scheduled { .. }))
        .await;
    let gate = fixture.backend.block_next_refresh();
    fixture.backend.push(refreshed("NEW-TOKEN", 10_800, None));

    let ctx = fixture.context();
    let barrier = Arc::new(Barrier::new(2));
    let mut callers = Vec::new();
    for _ in 0..2 {
        let engine = fixture.engine.clone();
        let ctx = ctx.clone();
        let barrier = barrier.clone();
        callers.push(tokio::spawn(async move {
            barrier.wait().await;
            engine.refresh_session(&ctx).await
        }));
    }
    fixture.backend.started.notified().await;
    fixture.clock.set(10_800);
    fixture.timer.trigger();
    fixture
        .wait_status(|status| matches!(status, AuthRefreshStatus::Refreshing { .. }))
        .await;
    // Prove both remaining participants (second caller and scheduler) are
    // registered waiters on the gated owner before releasing it. Without this
    // proof a participant can arrive after the owner publishes completion and
    // start a second backend refresh with the new credential generation.
    assert!(
        fixture
            .engine
            .wait_for_auth_refresh_waiters(2, Duration::from_secs(3))
            .await,
        "second caller and scheduler must both wait on the in-flight refresh owner"
    );
    assert_eq!(fixture.engine.auth_refresh_waiters(), 2);
    assert_eq!(fixture.backend.calls(), 1);
    gate.add_permits(1);
    let (first, second) = tokio::join!(callers.pop().unwrap(), callers.pop().unwrap());
    assert_eq!(first.unwrap().unwrap().access_token.expose(), "NEW-TOKEN");
    assert_eq!(second.unwrap().unwrap().access_token.expose(), "NEW-TOKEN");
    fixture
        .wait_status(|status| matches!(status, AuthRefreshStatus::Healthy { .. }))
        .await;
    assert_eq!(fixture.backend.calls(), 1);
    assert_eq!(fixture.backend.max_active(), 1);
    assert_eq!(fixture.engine.auth_refresh_waiters(), 0);
    assert_eq!(
        fixture
            .store
            .load_credentials()
            .unwrap()
            .unwrap()
            .access_token
            .expose(),
        "NEW-TOKEN"
    );
    let report = fixture.shutdown().await;
    assert_eq!(report.remaining_tasks, 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn scheduler_skips_redundant_refresh_after_concurrent_refresh_installs_new_credentials() {
    let mut fixture = Fixture::start(
        "auth-refresh-scheduler-skip",
        10_000,
        short_policy(),
        credentials("OLD-TOKEN", 10_000, Some(11_000)),
    )
    .await;
    fixture
        .wait_status(|status| matches!(status, AuthRefreshStatus::Scheduled { .. }))
        .await;
    // The first `is_locked` call is scheduler_tick's own check; the second is
    // refresh_session_with_store before it snapshots credentials. Pause there
    // so a concurrent explicit refresh can install newer credentials between
    // the scheduler's due decision and its own snapshot.
    fixture.controlled.arm_block_is_locked_after(1);
    fixture.backend.push(refreshed("NEW-TOKEN", 10_800, None));
    fixture.clock.set(10_800);
    fixture.timer.trigger();
    assert!(
        fixture
            .controlled
            .wait_for_blocked_is_locked(Duration::from_secs(3)),
        "scheduler refresh path must pause before snapshotting credentials"
    );
    let result = fixture
        .engine
        .refresh_session(&fixture.context())
        .await
        .expect("concurrent explicit refresh");
    assert_eq!(result.access_token.expose(), "NEW-TOKEN");
    assert_eq!(fixture.backend.calls(), 1);
    fixture.controlled.release_blocked_is_locked();
    let healthy = fixture
        .wait_status(|status| matches!(status, AuthRefreshStatus::Healthy { .. }))
        .await;
    assert!(matches!(healthy, AuthRefreshStatus::Healthy { .. }));
    assert_eq!(
        fixture.backend.calls(),
        1,
        "scheduler must not start another backend refresh when newly installed credentials are not due"
    );
    assert_eq!(fixture.backend.max_active(), 1);
    assert_eq!(
        fixture
            .store
            .load_credentials()
            .unwrap()
            .unwrap()
            .access_token
            .expose(),
        "NEW-TOKEN"
    );
    let report = fixture.shutdown().await;
    assert_eq!(report.remaining_tasks, 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn startup_restore_past_modeled_expiry_refreshes_success_and_continues() {
    let mut fixture = Fixture::start_with_outcomes(
        "auth-refresh-startup-past-expiry",
        11_500,
        short_policy(),
        credentials("test-fixture-stale-access", 10_000, Some(11_000)),
        vec![refreshed("test-fixture-refreshed-access", 11_500, None)],
    )
    .await;
    let healthy = fixture
        .wait_status(|status| matches!(status, AuthRefreshStatus::Healthy { .. }))
        .await;
    assert_eq!(
        healthy,
        AuthRefreshStatus::Healthy {
            refreshed_at_ms: 11_500,
            refresh_at_ms: 12_300,
            expires_at_ms: 12_500,
        }
    );
    assert_eq!(fixture.backend.calls(), 1);
    assert_eq!(fixture.backend.max_active(), 1);
    assert_eq!(fixture.backend.teardown_calls(), 0);
    let stored = fixture
        .store
        .load_credentials()
        .expect("load credentials")
        .expect("refreshed credentials persisted");
    assert_eq!(
        stored.access_token.expose(),
        "test-fixture-refreshed-access"
    );
    assert_eq!(stored.access_token_expires_at_ms, Some(12_500));
    assert_eq!(
        stored.refresh_token.as_ref().map(|t| t.expose()),
        Some("test-fixture-refresh")
    );
    let reopened =
        ProfileStateStore::open(&fixture.paths, Arc::new(FastKeyProvider)).expect("reopen store");
    assert_eq!(
        reopened
            .load_credentials()
            .unwrap()
            .unwrap()
            .access_token
            .expose(),
        "test-fixture-refreshed-access"
    );
    assert!(fixture.backend.own_identity().is_some());
    match fixture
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
            assert!(refresh.detail.contains("automatic refresh"));
            let credentials = checks
                .iter()
                .find(|check| check.name == "credentials")
                .expect("credentials check");
            assert!(credentials.ok, "{credentials:?}");
            assert!(!refresh.detail.contains("test-fixture"));
        }
        other => panic!("expected doctor, got {other:?}"),
    }
    scan_tree_for_secrets(
        &fixture.paths.profile_state_dir,
        &["test-fixture-stale-access", "test-fixture-refreshed-access"],
    );
    let report = fixture.shutdown().await;
    assert_eq!(report.remaining_tasks, 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn missed_refresh_window_refreshes_success_after_modeled_expiry() {
    let mut fixture = Fixture::start(
        "auth-refresh-missed-window",
        10_000,
        short_policy(),
        credentials("test-fixture-stale-access", 10_000, Some(11_000)),
    )
    .await;
    fixture
        .wait_status(|status| matches!(status, AuthRefreshStatus::Scheduled { .. }))
        .await;
    fixture
        .backend
        .push(refreshed("test-fixture-refreshed-access", 11_500, None));
    // Simulate a suspended/sleeping daemon that wakes well after the modeled
    // expiry instead of hitting the refresh margin.
    fixture.clock.set(11_500);
    fixture.timer.trigger();
    let healthy = fixture
        .wait_status(|status| matches!(status, AuthRefreshStatus::Healthy { .. }))
        .await;
    assert!(matches!(healthy, AuthRefreshStatus::Healthy { .. }));
    assert_eq!(fixture.backend.calls(), 1);
    assert_eq!(fixture.backend.teardown_calls(), 0);
    assert_eq!(
        fixture
            .store
            .load_credentials()
            .unwrap()
            .unwrap()
            .access_token
            .expose(),
        "test-fixture-refreshed-access"
    );
    scan_tree_for_secrets(
        &fixture.paths.profile_state_dir,
        &["test-fixture-stale-access", "test-fixture-refreshed-access"],
    );
    let report = fixture.shutdown().await;
    assert_eq!(report.remaining_tasks, 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn missing_refresh_token_past_expiry_fails_closed_after_attempt() {
    let mut fixture = Fixture::start(
        "auth-refresh-missing-token",
        10_000,
        short_policy(),
        credentials_without_refresh_token("test-fixture-stale-access", 10_000, Some(11_000)),
    )
    .await;
    fixture
        .wait_status(|status| matches!(status, AuthRefreshStatus::Scheduled { .. }))
        .await;
    fixture.backend.push(RefreshOutcome::Terminal {
        message: "missing refresh token".into(),
    });
    fixture.clock.set(11_500);
    let error = fixture
        .engine
        .refresh_session(&fixture.context())
        .await
        .expect_err("missing refresh token fails closed");
    match error {
        EngineError::LoginRequired(message) => {
            assert!(message.contains("refresh token missing"), "{message}");
            assert!(!message.contains("test-fixture"));
        }
        other => panic!("expected LoginRequired, got {other:?}"),
    }
    let closed = fixture
        .wait_status(|status| {
            matches!(
                status,
                AuthRefreshStatus::FailedClosed { reason, .. }
                    if reason.contains("refresh token missing")
            )
        })
        .await;
    assert!(matches!(closed, AuthRefreshStatus::FailedClosed { .. }));
    assert_eq!(
        fixture.backend.calls(),
        1,
        "missing refresh token must be detected only after a refresh attempt"
    );
    assert!(
        fixture.backend.own_identity().is_none(),
        "engine cleanup must remove the stale backend session"
    );
    assert_eq!(
        fixture.backend.discard_calls(),
        1,
        "engine cleanup must discard the stale backend session once"
    );
    assert!(fixture.store.load_credentials().unwrap().is_none());
    let error = fixture
        .engine
        .refresh_session(&fixture.context())
        .await
        .expect_err("failed-closed session cannot refresh");
    assert!(matches!(error, EngineError::LoginRequired(_)));
    assert_eq!(fixture.backend.calls(), 1);
    match fixture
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
            assert!(refresh.detail.contains("refresh token missing"));
            assert!(!refresh.detail.contains("test-fixture"));
        }
        other => panic!("expected doctor, got {other:?}"),
    }
    scan_tree_for_secrets(
        &fixture.paths.profile_state_dir,
        &["test-fixture-stale-access"],
    );
    let report = fixture.shutdown().await;
    assert_eq!(report.remaining_tasks, 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn rotated_credentials_persist_when_post_refresh_confirmation_fails() {
    let mut fixture = Fixture::start(
        "auth-refresh-rotated-unconfirmed",
        10_000,
        short_policy(),
        credentials("test-fixture-stale-access", 10_000, Some(11_000)),
    )
    .await;
    fixture
        .wait_status(|status| matches!(status, AuthRefreshStatus::Scheduled { .. }))
        .await;
    fixture.backend.push(RefreshOutcome::RotatedUnconfirmed {
        credentials: credentials("test-fixture-rotated-access", 10_800, None),
        message: "matrix server error during post-refresh whoami".into(),
    });
    fixture.clock.set(10_800);
    fixture.timer.trigger();
    let retrying = fixture
        .wait_status(|status| matches!(status, AuthRefreshStatus::Retrying { attempts: 1, .. }))
        .await;
    assert!(matches!(retrying, AuthRefreshStatus::Retrying { .. }));
    assert_eq!(fixture.backend.calls(), 1);
    assert!(fixture.backend.own_identity().is_some());
    let persisted = fixture
        .store
        .load_credentials()
        .expect("load persisted rotation")
        .expect("rotated credentials must be persisted despite confirmation failure");
    assert_eq!(
        persisted.access_token.expose(),
        "test-fixture-rotated-access"
    );
    assert!(
        persisted.access_token_expires_at_ms.is_some(),
        "rotated credentials must have stamped expiry"
    );
    let report = fixture.shutdown().await;
    assert_eq!(report.remaining_tasks, 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn transient_refresh_failure_past_expiry_retries_without_deleting_credentials() {
    let mut fixture = Fixture::start(
        "auth-refresh-transient-past-expiry",
        10_000,
        short_policy(),
        credentials("test-fixture-stale-access", 10_000, Some(11_000)),
    )
    .await;
    fixture
        .wait_status(|status| matches!(status, AuthRefreshStatus::Scheduled { .. }))
        .await;
    fixture.backend.push(RefreshOutcome::Transient {
        message: "temporary outage".into(),
    });
    fixture.clock.set(10_800);
    fixture.timer.trigger();
    fixture
        .wait_status(|status| {
            matches!(
                status,
                AuthRefreshStatus::Retrying {
                    retry_at_ms: 10_900,
                    expires_at_ms: 11_000,
                    attempts: 1
                }
            )
        })
        .await;
    assert_eq!(fixture.backend.calls(), 1);
    assert_eq!(
        fixture
            .store
            .load_credentials()
            .unwrap()
            .unwrap()
            .access_token
            .expose(),
        "test-fixture-stale-access"
    );

    // The modeled deadline passes while the refresh backend is failing
    // transiently. Credentials stay stored and the scheduler keeps the
    // bounded backoff cadence instead of failing closed on time alone.
    fixture.backend.push(RefreshOutcome::Transient {
        message: "temporary outage again".into(),
    });
    fixture.clock.set(11_200);
    fixture.timer.trigger();
    fixture
        .wait_status(|status| {
            matches!(
                status,
                AuthRefreshStatus::Retrying {
                    retry_at_ms: 11_400,
                    expires_at_ms: 11_000,
                    attempts: 2
                }
            )
        })
        .await;
    assert_eq!(fixture.backend.calls(), 2);
    assert_eq!(fixture.backend.teardown_calls(), 0);
    assert!(fixture.backend.own_identity().is_some());
    let stored = fixture
        .store
        .load_credentials()
        .unwrap()
        .expect("transient failure must keep stored credentials");
    assert_eq!(stored.access_token.expose(), "test-fixture-stale-access");
    let reopened =
        ProfileStateStore::open(&fixture.paths, Arc::new(FastKeyProvider)).expect("reopen store");
    assert_eq!(
        reopened
            .load_credentials()
            .unwrap()
            .unwrap()
            .access_token
            .expose(),
        "test-fixture-stale-access"
    );
    scan_tree_for_secrets(
        &fixture.paths.profile_state_dir,
        &["test-fixture-stale-access"],
    );
    let report = fixture.shutdown().await;
    assert_eq!(report.remaining_tasks, 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn terminal_revocation_fails_closed_and_requires_login() {
    let mut fixture = Fixture::start(
        "auth-refresh-revoked",
        10_000,
        short_policy(),
        credentials("OLD-TOKEN", 10_000, Some(11_000)),
    )
    .await;
    fixture
        .wait_status(|status| matches!(status, AuthRefreshStatus::Scheduled { .. }))
        .await;
    fixture.backend.push(RefreshOutcome::Terminal {
        message: "oauth grant revoked".into(),
    });
    fixture.clock.set(11_500);
    fixture.timer.trigger();
    fixture
        .wait_status(|status| matches!(status, AuthRefreshStatus::Revoked { at_ms: 11_500 }))
        .await;
    assert_eq!(fixture.backend.calls(), 1);
    assert!(fixture.store.load_credentials().unwrap().is_none());
    let error = fixture
        .engine
        .refresh_session(&fixture.context())
        .await
        .expect_err("revoked session cannot refresh");
    assert!(matches!(error, EngineError::LoginRequired(_)));
    match fixture
        .client
        .call(IpcRequest::Doctor {
            network: false,
            config_path: None,
        })
        .await
        .expect("doctor")
    {
        IpcResult::Doctor { checks, .. } => {
            let check = checks
                .iter()
                .find(|check| check.name == "auth_refresh")
                .expect("auth_refresh check");
            assert!(!check.ok, "{check:?}");
            assert!(check.detail.contains("revoked"));
        }
        other => panic!("expected doctor, got {other:?}"),
    }
    // A later timer wake with no credentials must not call the backend again.
    // Pause the scheduler at the first store lock check after the wake so the
    // assertion runs only after it demonstrably processed the timer event.
    fixture.controlled.arm_block_is_locked_after(0);
    fixture.timer.trigger();
    assert!(
        fixture
            .controlled
            .wait_for_blocked_is_locked(Duration::from_secs(3)),
        "scheduler must process the post-revocation timer wake"
    );
    // The scheduler publishes Revoked before discarding the stale backend
    // session. Reaching the next tick's store lock check proves the awaited
    // cleanup has completed, so assert its effects here.
    assert!(
        fixture.backend.own_identity().is_none(),
        "terminal revocation cleanup removes the backend live session"
    );
    assert_eq!(
        fixture.backend.discard_calls(),
        1,
        "terminal revocation cleanup must discard the stale backend session once"
    );
    let backend = fixture.backend.clone();
    fixture.controlled.release_blocked_is_locked();
    let report = fixture.shutdown().await;
    assert_eq!(report.remaining_tasks, 0);
    assert_eq!(
        backend.calls(),
        1,
        "post-revocation timer wake must not call the backend after the tick completes"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn scheduler_shutdown_joins_task_and_releases_engine() {
    let mut fixture = Fixture::start(
        "auth-refresh-shutdown",
        10_000,
        short_policy(),
        credentials("OLD-TOKEN", 10_000, Some(11_000)),
    )
    .await;
    fixture
        .wait_status(|status| matches!(status, AuthRefreshStatus::Scheduled { .. }))
        .await;
    let inner = fixture.engine.inner();
    let weak = Arc::downgrade(&inner);
    drop(inner);
    let timer = fixture.timer.clone();
    let backend = fixture.backend.clone();
    let calls = backend.calls();
    let report = fixture.shutdown().await;
    assert_eq!(report.remaining_tasks, 0);
    assert!(
        weak.upgrade().is_none(),
        "scheduler task leaked engine state"
    );
    timer.trigger();
    tokio::task::yield_now().await;
    tokio::task::yield_now().await;
    assert_eq!(backend.calls(), calls);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_refresh_failure_is_shared_without_duplicate_backend_call() {
    let mut fixture = Fixture::start(
        "auth-refresh-shared-failure",
        10_000,
        short_policy(),
        credentials("OLD-TOKEN", 10_000, Some(11_000)),
    )
    .await;
    fixture
        .wait_status(|status| matches!(status, AuthRefreshStatus::Scheduled { .. }))
        .await;
    let gate = fixture.backend.block_next_refresh();
    fixture.backend.push(RefreshOutcome::Transient {
        message: "temporary outage".into(),
    });
    let ctx = fixture.context();
    let engine_a = fixture.engine.clone();
    let engine_b = fixture.engine.clone();
    let ctx_a = ctx.clone();
    let ctx_b = ctx.clone();
    let first = tokio::spawn(async move { engine_a.refresh_session(&ctx_a).await });
    fixture.backend.started.notified().await;
    let second = tokio::spawn(async move { engine_b.refresh_session(&ctx_b).await });
    assert!(
        fixture
            .engine
            .wait_for_auth_refresh_waiters(1, Duration::from_secs(3))
            .await,
        "second caller must wait on the in-flight failing refresh owner"
    );
    assert_eq!(fixture.engine.auth_refresh_waiters(), 1);
    assert_eq!(fixture.backend.calls(), 1);
    gate.add_permits(1);
    let first = first.await.expect("first join");
    let second = second.await.expect("second join");
    assert!(matches!(first, Err(EngineError::Network(_))));
    assert!(matches!(second, Err(EngineError::Network(_))));
    assert_eq!(fixture.backend.calls(), 1);
    assert_eq!(fixture.backend.max_active(), 1);
    assert_eq!(fixture.engine.auth_refresh_waiters(), 0);
    assert_eq!(
        fixture
            .store
            .load_credentials()
            .unwrap()
            .unwrap()
            .access_token
            .expose(),
        "OLD-TOKEN"
    );
    let report = fixture.shutdown().await;
    assert_eq!(report.remaining_tasks, 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn rotated_refresh_fails_closed_when_backend_session_generation_changes() {
    let mut fixture = Fixture::start(
        "auth-refresh-backend-generation-change",
        10_000,
        short_policy(),
        credentials("OLD-TOKEN", 10_000, Some(11_000)),
    )
    .await;
    fixture
        .wait_status(|status| matches!(status, AuthRefreshStatus::Scheduled { .. }))
        .await;
    let gate = fixture.backend.block_next_refresh();
    fixture
        .backend
        .push(refreshed("ROTATED-TOKEN", 10_800, None));
    let engine = fixture.engine.clone();
    let ctx = fixture.context();
    let task = tokio::spawn(async move { engine.refresh_session(&ctx).await });
    fixture.backend.started.notified().await;
    let generation_before = fixture.backend.generation();
    assert_eq!(
        fixture.engine.own_session_generation(),
        Some(generation_before),
        "engine must be bound to the live backend session generation before rotation"
    );
    let installed = fixture.backend.install_live();
    assert!(installed.generation > generation_before);
    gate.add_permits(1);
    let error = task
        .await
        .expect("refresh join")
        .expect_err("backend session rotation must fail refresh closed");
    assert!(
        matches!(error, EngineError::LoginRequired(_)),
        "expected typed fail-closed error, got {error:?}"
    );
    assert!(
        fixture.store.load_credentials().unwrap().is_none(),
        "fail-closed rotation must not leave stale stored credentials"
    );
    assert!(matches!(
        fixture.engine.auth_refresh_status(),
        AuthRefreshStatus::FailedClosed { reason, .. }
            if reason.contains("backend session changed")
    ));
    assert_eq!(fixture.backend.calls(), 1);
    let report = fixture.shutdown().await;
    assert_eq!(report.remaining_tasks, 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn refresh_then_logout_discards_inflight_result_and_never_resurrects_credentials() {
    let mut fixture = Fixture::start(
        "auth-refresh-logout-race",
        10_000,
        short_policy(),
        credentials("OLD-TOKEN", 10_000, Some(11_000)),
    )
    .await;
    fixture
        .wait_status(|status| matches!(status, AuthRefreshStatus::Scheduled { .. }))
        .await;
    let gate = fixture.backend.block_next_refresh();
    fixture
        .backend
        .push(refreshed("RESURRECTED-TOKEN", 10_800, None));
    let engine = fixture.engine.clone();
    let ctx = fixture.context();
    let task = tokio::spawn(async move { engine.refresh_session(&ctx).await });
    fixture.backend.started.notified().await;
    let logout = fixture
        .client
        .call(IpcRequest::Logout)
        .await
        .expect("logout");
    assert!(matches!(logout, IpcResult::LoggedOut { .. }));
    assert_eq!(
        fixture.engine.auth_refresh_status(),
        AuthRefreshStatus::Idle
    );
    gate.add_permits(1);
    let result = task.await.expect("refresh join");
    assert!(matches!(result, Err(EngineError::LoginRequired(_))));
    assert_eq!(fixture.backend.calls(), 1);
    assert!(fixture.store.load_credentials().unwrap().is_none());
    let reopened =
        ProfileStateStore::open(&fixture.paths, Arc::new(FastKeyProvider)).expect("reopen store");
    assert!(reopened.load_credentials().unwrap().is_none());
    let error = fixture
        .engine
        .refresh_session(&fixture.context())
        .await
        .expect_err("logged out refresh");
    assert!(matches!(error, EngineError::LoginRequired(_)));
    assert_eq!(fixture.backend.calls(), 1);
    scan_tree_for_secrets(
        &fixture.paths.profile_state_dir,
        &["RESURRECTED-TOKEN", "OLD-TOKEN"],
    );
    let report = fixture.shutdown().await;
    assert_eq!(report.remaining_tasks, 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn refresh_in_flight_past_expiry_does_not_fail_closed_and_persists_result() {
    let mut fixture = Fixture::start(
        "auth-refresh-inflight-past-expiry",
        10_000,
        short_policy(),
        credentials("OLD-TOKEN", 10_000, Some(11_000)),
    )
    .await;
    fixture
        .wait_status(|status| matches!(status, AuthRefreshStatus::Scheduled { .. }))
        .await;
    let gate = fixture.backend.block_next_refresh();
    fixture
        .backend
        .push(refreshed("RESURRECTED-TOKEN", 11_500, None));
    let engine = fixture.engine.clone();
    let ctx = fixture.context();
    let task = tokio::spawn(async move { engine.refresh_session(&ctx).await });
    fixture.backend.started.notified().await;
    fixture.clock.set(11_500);
    fixture.timer.trigger();
    // The scheduler tick at/after the modeled expiry joins the in-flight
    // refresh instead of failing closed and deleting credentials.
    assert!(
        fixture
            .engine
            .wait_for_auth_refresh_waiters(1, Duration::from_secs(3))
            .await,
        "scheduler must wait on the in-flight refresh after modeled expiry"
    );
    assert_eq!(fixture.backend.calls(), 1);
    assert_eq!(
        fixture
            .store
            .load_credentials()
            .unwrap()
            .unwrap()
            .access_token
            .expose(),
        "OLD-TOKEN"
    );
    gate.add_permits(1);
    let result = task.await.expect("refresh join").expect("refresh succeeds");
    assert_eq!(result.access_token.expose(), "RESURRECTED-TOKEN");
    let healthy = fixture
        .wait_status(|status| matches!(status, AuthRefreshStatus::Healthy { .. }))
        .await;
    assert!(matches!(healthy, AuthRefreshStatus::Healthy { .. }));
    assert_eq!(fixture.backend.calls(), 1);
    assert_eq!(fixture.backend.teardown_calls(), 0);
    assert_eq!(
        fixture
            .store
            .load_credentials()
            .unwrap()
            .unwrap()
            .access_token
            .expose(),
        "RESURRECTED-TOKEN"
    );
    scan_tree_for_secrets(
        &fixture.paths.profile_state_dir,
        &["RESURRECTED-TOKEN", "OLD-TOKEN"],
    );
    let report = fixture.shutdown().await;
    assert_eq!(report.remaining_tasks, 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn refresh_then_new_login_preserves_new_session_credentials() {
    let mut fixture = Fixture::start(
        "auth-refresh-login-race",
        10_000,
        short_policy(),
        credentials("OLD-TOKEN", 10_000, Some(11_000)),
    )
    .await;
    fixture
        .wait_status(|status| matches!(status, AuthRefreshStatus::Scheduled { .. }))
        .await;
    let gate = fixture.backend.block_next_refresh();
    fixture
        .backend
        .push(refreshed("RESURRECTED-OLD-TOKEN", 10_800, None));
    let engine = fixture.engine.clone();
    let ctx = fixture.context();
    let task = tokio::spawn(async move { engine.refresh_session(&ctx).await });
    fixture.backend.started.notified().await;
    let login = fixture
        .client
        .call(IpcRequest::Login {
            user: "@alice:example.org".into(),
            homeserver: None,
            passphrase: None,
            strict_isolation: false,
            device_name: None,
        })
        .await
        .expect("new login");
    assert!(matches!(login, IpcResult::LoginStarted { .. }));
    assert_eq!(
        fixture
            .store
            .load_credentials()
            .unwrap()
            .unwrap()
            .access_token
            .expose(),
        "NEW-LOGIN-TOKEN"
    );
    gate.add_permits(1);
    let result = task
        .await
        .expect("refresh join")
        .expect("superseded refresh returns current login credentials");
    assert_eq!(result.access_token.expose(), "NEW-LOGIN-TOKEN");
    assert_eq!(result.device_id, "DEV2");
    assert_eq!(fixture.backend.calls(), 1);
    assert_eq!(
        fixture
            .store
            .load_credentials()
            .unwrap()
            .unwrap()
            .access_token
            .expose(),
        "NEW-LOGIN-TOKEN"
    );
    let reopened =
        ProfileStateStore::open(&fixture.paths, Arc::new(FastKeyProvider)).expect("reopen store");
    assert_eq!(
        reopened
            .load_credentials()
            .unwrap()
            .unwrap()
            .access_token
            .expose(),
        "NEW-LOGIN-TOKEN"
    );
    scan_tree_for_secrets(
        &fixture.paths.profile_state_dir,
        &["RESURRECTED-OLD-TOKEN", "NEW-LOGIN-TOKEN"],
    );
    let report = fixture.shutdown().await;
    assert_eq!(report.remaining_tasks, 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn direct_refresh_identity_mismatch_fails_closed() {
    let mut fixture = Fixture::start(
        "auth-refresh-identity-mismatch",
        10_000,
        short_policy(),
        credentials("OLD-TOKEN", 10_000, Some(11_000)),
    )
    .await;
    fixture
        .wait_status(|status| matches!(status, AuthRefreshStatus::Scheduled { .. }))
        .await;
    let mut mismatched = credentials("MISMATCHED-TOKEN", 10_800, None);
    mismatched.device_id = "DEV-OTHER".to_owned();
    fixture.backend.push(RefreshOutcome::Refreshed {
        confirmation: LoginConfirmation {
            user_id: "@alice:example.org".into(),
            device_id: "DEV-OTHER".into(),
            is_guest: false,
        },
        credentials: mismatched,
    });
    let error = fixture
        .engine
        .refresh_session(&fixture.context())
        .await
        .expect_err("identity mismatch must fail closed");
    assert!(matches!(error, EngineError::LoginAccountMismatch(_)));
    assert_eq!(fixture.backend.calls(), 1);
    assert!(fixture.backend.teardown_calls() >= 1);
    assert!(fixture.store.load_credentials().unwrap().is_none());
    let status = fixture
        .wait_status(|status| {
            matches!(
                status,
                AuthRefreshStatus::FailedClosed { reason, .. }
                    if reason.contains("changed account or device")
            )
        })
        .await;
    assert!(matches!(status, AuthRefreshStatus::FailedClosed { .. }));
    let error = fixture
        .engine
        .refresh_session(&fixture.context())
        .await
        .expect_err("failed-closed session cannot refresh");
    assert!(matches!(error, EngineError::LoginRequired(_)));
    assert_eq!(fixture.backend.calls(), 1);
    let report = fixture.shutdown().await;
    assert_eq!(report.remaining_tasks, 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn direct_refresh_guest_identity_fails_closed() {
    let mut fixture = Fixture::start(
        "auth-refresh-guest",
        10_000,
        short_policy(),
        credentials("OLD-TOKEN", 10_000, Some(11_000)),
    )
    .await;
    fixture
        .wait_status(|status| matches!(status, AuthRefreshStatus::Scheduled { .. }))
        .await;
    fixture.backend.push(RefreshOutcome::Refreshed {
        confirmation: LoginConfirmation {
            user_id: "@alice:example.org".into(),
            device_id: "DEV1".into(),
            is_guest: true,
        },
        credentials: credentials("GUEST-TOKEN", 10_800, None),
    });
    let error = fixture
        .engine
        .refresh_session(&fixture.context())
        .await
        .expect_err("guest refresh must fail closed");
    assert!(matches!(error, EngineError::LoginAccountMismatch(_)));
    assert_eq!(fixture.backend.calls(), 1);
    assert!(fixture.backend.teardown_calls() >= 1);
    assert!(fixture.store.load_credentials().unwrap().is_none());
    let status = fixture
        .wait_status(|status| {
            matches!(
                status,
                AuthRefreshStatus::FailedClosed { reason, .. } if reason.contains("guest")
            )
        })
        .await;
    assert!(matches!(status, AuthRefreshStatus::FailedClosed { .. }));
    let error = fixture
        .engine
        .refresh_session(&fixture.context())
        .await
        .expect_err("failed-closed session cannot refresh");
    assert!(matches!(error, EngineError::LoginRequired(_)));
    assert_eq!(fixture.backend.calls(), 1);
    let report = fixture.shutdown().await;
    assert_eq!(report.remaining_tasks, 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn direct_refresh_changed_homeserver_fails_closed() {
    let mut fixture = Fixture::start(
        "auth-refresh-homeserver-mismatch",
        10_000,
        short_policy(),
        credentials("OLD-TOKEN", 10_000, Some(11_000)),
    )
    .await;
    fixture
        .wait_status(|status| matches!(status, AuthRefreshStatus::Scheduled { .. }))
        .await;
    let mut mismatched = credentials("CHANGED-HOMESERVER-TOKEN", 10_800, None);
    mismatched.homeserver = "https://other.example.org".to_owned();
    fixture.backend.push(RefreshOutcome::Refreshed {
        confirmation: LoginConfirmation {
            user_id: "@alice:example.org".into(),
            device_id: "DEV1".into(),
            is_guest: false,
        },
        credentials: mismatched,
    });
    let error = fixture
        .engine
        .refresh_session(&fixture.context())
        .await
        .expect_err("homeserver mismatch must fail closed");
    assert!(matches!(error, EngineError::LoginAccountMismatch(_)));
    assert_eq!(fixture.backend.calls(), 1);
    assert!(fixture.backend.teardown_calls() >= 1);
    assert!(fixture.store.load_credentials().unwrap().is_none());
    let status = fixture
        .wait_status(|status| {
            matches!(
                status,
                AuthRefreshStatus::FailedClosed { reason, .. }
                    if reason.contains("homeserver")
            )
        })
        .await;
    assert!(matches!(status, AuthRefreshStatus::FailedClosed { .. }));
    let error = fixture
        .engine
        .refresh_session(&fixture.context())
        .await
        .expect_err("failed-closed session cannot refresh");
    assert!(matches!(error, EngineError::LoginRequired(_)));
    assert_eq!(fixture.backend.calls(), 1);
    let report = fixture.shutdown().await;
    assert_eq!(report.remaining_tasks, 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn direct_refresh_missing_oauth_session_fails_closed() {
    let mut fixture = Fixture::start(
        "auth-refresh-oauth-missing",
        10_000,
        short_policy(),
        credentials("OLD-TOKEN", 10_000, Some(11_000)),
    )
    .await;
    fixture
        .wait_status(|status| matches!(status, AuthRefreshStatus::Scheduled { .. }))
        .await;
    let mut mismatched = credentials("MISSING-OAUTH-TOKEN", 10_800, None);
    mismatched.oauth_session_json = None;
    fixture.backend.push(RefreshOutcome::Refreshed {
        confirmation: LoginConfirmation {
            user_id: "@alice:example.org".into(),
            device_id: "DEV1".into(),
            is_guest: false,
        },
        credentials: mismatched,
    });
    let error = fixture
        .engine
        .refresh_session(&fixture.context())
        .await
        .expect_err("missing OAuth session must fail closed");
    assert!(matches!(error, EngineError::LoginAccountMismatch(_)));
    assert_eq!(fixture.backend.calls(), 1);
    assert!(fixture.backend.teardown_calls() >= 1);
    assert!(fixture.store.load_credentials().unwrap().is_none());
    let status = fixture
        .wait_status(|status| {
            matches!(
                status,
                AuthRefreshStatus::FailedClosed { reason, .. }
                    if reason.contains("OAuth")
            )
        })
        .await;
    assert!(matches!(status, AuthRefreshStatus::FailedClosed { .. }));
    let error = fixture
        .engine
        .refresh_session(&fixture.context())
        .await
        .expect_err("failed-closed session cannot refresh");
    assert!(matches!(error, EngineError::LoginRequired(_)));
    assert_eq!(fixture.backend.calls(), 1);
    let report = fixture.shutdown().await;
    assert_eq!(report.remaining_tasks, 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn direct_refresh_persistence_failure_fails_closed() {
    let env = EngineEnv::new("auth-refresh-persist-fail");
    let paths = env.paths("default");
    let base = env.store(&paths);
    base.save_credentials(&credentials("OLD-TOKEN", 10_000, Some(11_000)))
        .expect("seed credentials");
    let controlled = ControlledStore::new(base.clone());
    controlled.set_fail_credentials_save(true);
    let store: Arc<dyn StateStore> = controlled.clone();
    let clock = TestClock::new(10_000);
    let timer = ManualTimer::new();
    let backend = RefreshBackend::new(OwnIdentity {
        user_id: "@alice:example.org".into(),
        device_id: "DEV1".into(),
        device_key: Some("curve-key-DEV1".into()),
    });
    let engine = Arc::new(RuntimeEngine::with_backends_clock_and_auth_refresh(
        backend.clone(),
        Arc::new(UnavailableRtcBackend),
        clock.clone(),
        timer.clone(),
        short_policy(),
    ));
    let mut status = engine.subscribe_auth_refresh_status();
    let cancel = CancellationToken::new();
    let handle = spawn_engine_daemon(
        DaemonConfig::new(paths.clone()).unwrap(),
        engine.clone(),
        store.clone(),
        cancel.clone(),
    )
    .await;
    let _client = ready_client(&paths).await;
    tokio::time::timeout(
        Duration::from_secs(3),
        status.wait_for(|state| matches!(state, AuthRefreshStatus::Scheduled { .. })),
    )
    .await
    .expect("scheduled timeout")
    .expect("status channel closed");
    backend.push(refreshed("UNSAVED-TOKEN", 10_800, None));
    let ctx = EngineContext {
        profile: "default".into(),
        paths: paths.clone(),
        store: store.clone(),
        connection_id: 1,
        peer_uid: 1000,
        strict_isolation: false,
        local_test_harness: false,
    };
    let error = engine
        .refresh_session(&ctx)
        .await
        .expect_err("persistence failure must fail closed");
    assert!(matches!(error, EngineError::Storage(_)));
    assert_eq!(backend.calls(), 1);
    assert!(backend.teardown_calls() >= 1);
    assert!(store.load_credentials().unwrap().is_none());
    let closed = tokio::time::timeout(
        Duration::from_secs(3),
        status.wait_for(|state| {
            matches!(
                state,
                AuthRefreshStatus::FailedClosed { reason, .. }
                    if reason.contains("could not be persisted")
            )
        }),
    )
    .await
    .expect("failed-closed status timeout")
    .expect("status channel closed")
    .clone();
    assert!(matches!(closed, AuthRefreshStatus::FailedClosed { .. }));
    let error = engine
        .refresh_session(&ctx)
        .await
        .expect_err("failed-closed session cannot refresh");
    assert!(matches!(error, EngineError::LoginRequired(_)));
    assert_eq!(backend.calls(), 1);
    cancel.cancel();
    let report = handle.await.expect("daemon join").expect("daemon exit");
    assert_eq!(report.remaining_tasks, 0);
    let _ = (
        status, engine, store, controlled, timer, backend, clock, env,
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_logout_invalidates_remote_session_once() {
    let mut fixture = Fixture::start(
        "auth-refresh-concurrent-logout",
        10_000,
        short_policy(),
        credentials("OLD-TOKEN", 10_000, Some(11_000)),
    )
    .await;
    fixture
        .wait_status(|status| matches!(status, AuthRefreshStatus::Scheduled { .. }))
        .await;
    fixture.controlled.arm_block_next_delete_credentials();
    let paths1 = fixture.paths.clone();
    let logout1 = tokio::spawn(async move {
        let mut client = ready_client(&paths1).await;
        client.call(IpcRequest::Logout).await
    });
    assert!(
        fixture
            .controlled
            .wait_for_blocked_delete_credentials(Duration::from_secs(3)),
        "first logout credential delete must pause"
    );
    fixture.controlled.arm_block_is_locked_after(0);
    let paths2 = fixture.paths.clone();
    let logout2 = tokio::spawn(async move {
        let mut client = ready_client(&paths2).await;
        client.call(IpcRequest::Logout).await
    });
    assert!(
        fixture
            .engine
            .wait_for_credential_lock_waiter(Duration::from_secs(3))
            .await,
        "second logout must wait on the first clear"
    );
    fixture.controlled.release_blocked_delete_credentials();
    assert!(
        fixture
            .controlled
            .wait_for_blocked_is_locked(Duration::from_secs(3)),
        "second empty logout clear must pause with the advanced epoch"
    );
    fixture.controlled.release_blocked_is_locked();
    let first = logout1
        .await
        .expect("first logout join")
        .expect("first logout");
    match first {
        IpcResult::LoggedOut {
            remote_invalidation_incomplete,
        } => assert!(
            !remote_invalidation_incomplete,
            "first logout must remotely invalidate the cleared session"
        ),
        other => panic!("expected LoggedOut, got {other:?}"),
    }
    let second = logout2
        .await
        .expect("second logout join")
        .expect("second logout");
    assert!(matches!(second, IpcResult::LoggedOut { .. }));
    assert_eq!(
        fixture.backend.logout_calls(),
        1,
        "concurrent logouts must invalidate the remote session exactly once"
    );
    assert!(fixture.backend.own_identity().is_none());
    assert!(
        fixture
            .store
            .load_credentials()
            .expect("load credentials")
            .is_none(),
        "concurrent logouts must leave no stored credentials"
    );
    let devices = fixture
        .client
        .call(IpcRequest::Devices)
        .await
        .expect_err("session remains invalidated after concurrent logouts");
    assert_eq!(devices.code, "LOGIN_REQUIRED");
    let report = fixture.shutdown().await;
    assert_eq!(report.remaining_tasks, 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_fresh_login_survives_logout_credential_delete() {
    let mut fixture = Fixture::start(
        "auth-refresh-login-logout-race",
        10_000,
        short_policy(),
        credentials("OLD-TOKEN", 10_000, Some(11_000)),
    )
    .await;
    fixture
        .wait_status(|status| matches!(status, AuthRefreshStatus::Scheduled { .. }))
        .await;
    fixture.controlled.arm_block_next_delete_credentials();
    let paths = fixture.paths.clone();
    let logout_task = tokio::spawn(async move {
        let mut client = ready_client(&paths).await;
        client.call(IpcRequest::Logout).await
    });
    assert!(
        fixture
            .controlled
            .wait_for_blocked_delete_credentials(Duration::from_secs(3)),
        "logout credential delete must pause"
    );
    let generation_before = fixture.backend.generation();
    let login_paths = fixture.paths.clone();
    let login_task = tokio::spawn(async move {
        let mut client = ready_client(&login_paths).await;
        client
            .call(IpcRequest::Login {
                user: "@alice:example.org".into(),
                homeserver: None,
                passphrase: None,
                strict_isolation: false,
                device_name: None,
            })
            .await
    });
    assert!(
        fixture
            .engine
            .wait_for_credential_lock_waiter(Duration::from_secs(3))
            .await,
        "fresh login must reach credential_lock before logout delete is released"
    );
    fixture.controlled.release_blocked_delete_credentials();
    let logout = logout_task.await.expect("logout join").expect("logout");
    assert!(matches!(logout, IpcResult::LoggedOut { .. }));
    let login = login_task.await.expect("login join").expect("fresh login");
    assert!(matches!(login, IpcResult::LoginStarted { .. }));
    fixture
        .wait_status(|status| matches!(status, AuthRefreshStatus::Scheduled { .. }))
        .await;
    assert!(
        fixture.backend.logout_calls() <= 1,
        "old logout may at most log out the stale session, never the fresh session"
    );
    let live = fixture
        .backend
        .own_identity()
        .expect("fresh backend session must survive logout");
    assert_eq!(live.user_id, "@alice:example.org");
    assert_eq!(live.device_id, "DEV2");
    assert!(fixture.backend.generation() > generation_before);
    let stored = fixture
        .store
        .load_credentials()
        .expect("load credentials")
        .expect("fresh credentials persisted");
    assert_eq!(stored.access_token.expose(), "NEW-LOGIN-TOKEN");
    assert_eq!(stored.device_id, "DEV2");
    assert!(
        fixture
            .store
            .credentials_revoked_reason()
            .expect("marker read")
            .is_none(),
        "logout must not write a revocation marker beside fresh credentials"
    );
    let reopened =
        ProfileStateStore::open(&fixture.paths, Arc::new(FastKeyProvider)).expect("reopen store");
    assert_eq!(
        reopened
            .load_credentials()
            .expect("reopened load")
            .expect("reopened credentials")
            .access_token
            .expose(),
        "NEW-LOGIN-TOKEN"
    );
    let report = fixture.shutdown().await;
    assert_eq!(report.remaining_tasks, 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn failed_logout_delete_does_not_poison_fresh_login() {
    let mut fixture = Fixture::start(
        "auth-refresh-login-logout-delete-fail",
        10_000,
        short_policy(),
        credentials("OLD-TOKEN", 10_000, Some(11_000)),
    )
    .await;
    fixture
        .wait_status(|status| matches!(status, AuthRefreshStatus::Scheduled { .. }))
        .await;
    fixture.controlled.set_fail_delete_credentials(true);
    fixture.controlled.arm_block_next_delete_credentials();
    let paths = fixture.paths.clone();
    let logout_task = tokio::spawn(async move {
        let mut client = ready_client(&paths).await;
        client.call(IpcRequest::Logout).await
    });
    assert!(
        fixture
            .controlled
            .wait_for_blocked_delete_credentials(Duration::from_secs(3)),
        "logout credential delete must pause"
    );
    let generation_before = fixture.backend.generation();
    let login_paths = fixture.paths.clone();
    let login_task = tokio::spawn(async move {
        let mut client = ready_client(&login_paths).await;
        client
            .call(IpcRequest::Login {
                user: "@alice:example.org".into(),
                homeserver: None,
                passphrase: None,
                strict_isolation: false,
                device_name: None,
            })
            .await
    });
    assert!(
        fixture
            .engine
            .wait_for_credential_lock_waiter(Duration::from_secs(3))
            .await,
        "fresh login must reach credential_lock before failed logout delete is released"
    );
    fixture.controlled.release_blocked_delete_credentials();
    let logout_error = logout_task
        .await
        .expect("logout join")
        .expect_err("failed delete must surface");
    assert_eq!(logout_error.code, "STORAGE_FAILURE");
    let login = login_task.await.expect("login join").expect("fresh login");
    assert!(matches!(login, IpcResult::LoginStarted { .. }));
    fixture
        .wait_status(|status| matches!(status, AuthRefreshStatus::Scheduled { .. }))
        .await;
    assert!(
        fixture.backend.logout_calls() <= 1,
        "logout may at most log out the stale session, never repeatedly"
    );
    let live = fixture
        .backend
        .own_identity()
        .expect("fresh backend session must survive failed logout");
    assert_eq!(live.device_id, "DEV2");
    assert!(fixture.backend.generation() > generation_before);
    let stored = fixture
        .store
        .load_credentials()
        .expect("load credentials")
        .expect("fresh credentials persisted");
    assert_eq!(stored.access_token.expose(), "NEW-LOGIN-TOKEN");
    assert!(
        fixture
            .store
            .credentials_revoked_reason()
            .expect("marker read")
            .is_none(),
        "failed delete must not leave a revocation marker beside fresh credentials"
    );
    let reopened =
        ProfileStateStore::open(&fixture.paths, Arc::new(FastKeyProvider)).expect("reopen store");
    assert_eq!(
        reopened
            .load_credentials()
            .expect("reopened load")
            .expect("reopened credentials")
            .access_token
            .expose(),
        "NEW-LOGIN-TOKEN"
    );
    let report = fixture.shutdown().await;
    assert_eq!(report.remaining_tasks, 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_fresh_login_survives_fail_closed_delete() {
    let mut fixture = Fixture::start(
        "auth-refresh-login-failclosed-race",
        10_000,
        short_policy(),
        credentials("OLD-TOKEN", 10_000, Some(11_000)),
    )
    .await;
    fixture
        .wait_status(|status| matches!(status, AuthRefreshStatus::Scheduled { .. }))
        .await;
    fixture.controlled.arm_block_next_delete_credentials();
    fixture.backend.push(RefreshOutcome::Terminal {
        message: "oauth grant revoked".into(),
    });
    let engine = fixture.engine.clone();
    let ctx = fixture.context();
    let refresh_task = tokio::spawn(async move { engine.refresh_session(&ctx).await });
    assert!(
        fixture
            .controlled
            .wait_for_blocked_delete_credentials(Duration::from_secs(3)),
        "fail-closed credential delete must pause"
    );
    let generation_before = fixture.backend.generation();
    let login_paths = fixture.paths.clone();
    let login_task = tokio::spawn(async move {
        let mut client = ready_client(&login_paths).await;
        client
            .call(IpcRequest::Login {
                user: "@alice:example.org".into(),
                homeserver: None,
                passphrase: None,
                strict_isolation: false,
                device_name: None,
            })
            .await
    });
    assert!(
        fixture
            .engine
            .wait_for_credential_lock_waiter(Duration::from_secs(3))
            .await,
        "fresh login must reach credential_lock before fail-closed delete is released"
    );
    fixture.controlled.release_blocked_delete_credentials();
    let refresh_error = refresh_task
        .await
        .expect("refresh join")
        .expect_err("terminal revocation fails closed");
    assert!(matches!(refresh_error, EngineError::LoginRequired(_)));
    let login = login_task.await.expect("login join").expect("fresh login");
    assert!(matches!(login, IpcResult::LoginStarted { .. }));
    fixture
        .wait_status(|status| matches!(status, AuthRefreshStatus::Scheduled { .. }))
        .await;
    assert_eq!(
        fixture.backend.logout_calls(),
        0,
        "fail-closed cleanup must not log out the fresh session"
    );
    assert!(
        fixture.backend.discard_calls() <= 1,
        "fail-closed cleanup may discard only the stale session, never the fresh one"
    );
    let live = fixture
        .backend
        .own_identity()
        .expect("fresh backend session must survive fail-closed cleanup");
    assert_eq!(live.device_id, "DEV2");
    assert!(fixture.backend.generation() > generation_before);
    let stored = fixture
        .store
        .load_credentials()
        .expect("load credentials")
        .expect("fresh credentials persisted");
    assert_eq!(stored.access_token.expose(), "NEW-LOGIN-TOKEN");
    assert!(
        fixture
            .store
            .credentials_revoked_reason()
            .expect("marker read")
            .is_none(),
        "failed-closed delete must not poison fresh credentials"
    );
    fixture
        .wait_status(|status| matches!(status, AuthRefreshStatus::Scheduled { .. }))
        .await;
    // A later terminal fail-closed for the fresh session must remain terminal:
    // the earlier login status reset cannot run later and overwrite it.
    let discards_before = fixture.backend.discard_calls();
    fixture.backend.push(RefreshOutcome::Terminal {
        message: "newer revocation".into(),
    });
    let error = fixture
        .engine
        .refresh_session(&fixture.context())
        .await
        .expect_err("newer terminal revocation fails closed");
    assert!(matches!(error, EngineError::LoginRequired(_)));
    assert!(matches!(
        fixture.engine.auth_refresh_status(),
        AuthRefreshStatus::Revoked { .. }
    ));
    assert_eq!(
        fixture.backend.discard_calls(),
        discards_before + 1,
        "newer terminal cleanup must discard the fresh session once"
    );
    assert!(fixture.backend.own_identity().is_none());
    assert!(fixture.store.load_credentials().unwrap().is_none());
    let report = fixture.shutdown().await;
    assert_eq!(report.remaining_tasks, 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn terminal_refresh_status_resets_after_fresh_login_and_doctor_passes() {
    let mut fixture = Fixture::start(
        "auth-refresh-terminal-reset",
        10_000,
        short_policy(),
        credentials("OLD-TOKEN", 10_000, Some(11_000)),
    )
    .await;
    fixture
        .wait_status(|status| matches!(status, AuthRefreshStatus::Scheduled { .. }))
        .await;
    fixture.backend.push(RefreshOutcome::Terminal {
        message: "oauth grant revoked".into(),
    });
    let error = fixture
        .engine
        .refresh_session(&fixture.context())
        .await
        .expect_err("terminal revocation fails closed");
    assert!(matches!(error, EngineError::LoginRequired(_)));
    assert!(matches!(
        fixture.engine.auth_refresh_status(),
        AuthRefreshStatus::Revoked { .. }
    ));
    let before = fixture
        .client
        .call(IpcRequest::Doctor {
            network: false,
            config_path: None,
        })
        .await
        .expect("doctor before login");
    match before {
        IpcResult::Doctor { checks, .. } => {
            let refresh = checks
                .iter()
                .find(|check| check.name == "auth_refresh")
                .expect("auth_refresh check");
            assert!(!refresh.ok, "terminal status must fail doctor");
            assert!(refresh.detail.contains("login required"));
        }
        other => panic!("expected doctor, got {other:?}"),
    }
    let login = fixture
        .client
        .call(IpcRequest::Login {
            user: "@alice:example.org".into(),
            homeserver: None,
            passphrase: None,
            strict_isolation: false,
            device_name: None,
        })
        .await
        .expect("fresh login");
    assert!(matches!(login, IpcResult::LoginStarted { .. }));
    fixture
        .wait_status(|status| matches!(status, AuthRefreshStatus::Scheduled { .. }))
        .await;
    assert!(!fixture.engine.auth_refresh_status().is_terminal());
    let after = fixture
        .client
        .call(IpcRequest::Doctor {
            network: false,
            config_path: None,
        })
        .await
        .expect("doctor after login");
    match after {
        IpcResult::Doctor { checks, .. } => {
            let refresh = checks
                .iter()
                .find(|check| check.name == "auth_refresh")
                .expect("auth_refresh check");
            assert!(
                refresh.ok,
                "fresh login must reset refresh status: {refresh:?}"
            );
            assert!(!refresh.detail.contains("login required"));
        }
        other => panic!("expected doctor, got {other:?}"),
    }
    let report = fixture.shutdown().await;
    assert_eq!(report.remaining_tasks, 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn scheduler_refresh_waits_for_temporary_unlock_relock_and_persists_after_unlock() {
    let env = EngineEnv::new("auth-refresh-temp-unlock-relock");
    let paths = env.paths("default");
    {
        let provider = Arc::new(UnlockablePassphraseKeyProvider::with_iterations(1));
        let seed = ProfileStateStore::open(&paths, provider).expect("open seed store");
        seed.unlock("passphrase").expect("unlock seed store");
        seed.save_credentials(&credentials("OLD-TOKEN", 10_000, Some(11_000)))
            .expect("seed credentials");
    }
    let provider = Arc::new(UnlockablePassphraseKeyProvider::with_iterations(1));
    let profile_store = ProfileStateStore::open(&paths, provider).expect("reopen store");
    profile_store
        .unlock("passphrase")
        .expect("unlock store for startup");
    let base_store: Arc<dyn StateStore> = Arc::new(profile_store);
    let controlled = ControlledStore::new(base_store);
    let store: Arc<dyn StateStore> = controlled.clone();
    let clock = TestClock::new(10_000);
    let timer = ManualTimer::new();
    let backend = RefreshBackend::new(OwnIdentity {
        user_id: "@alice:example.org".into(),
        device_id: "DEV1".into(),
        device_key: Some("curve-key-DEV1".into()),
    });
    backend.push(refreshed("ROTATED-TOKEN", 10_800, Some(11_800)));
    let engine = Arc::new(RuntimeEngine::with_backends_clock_and_auth_refresh(
        backend.clone(),
        Arc::new(UnavailableRtcBackend),
        clock.clone(),
        timer.clone(),
        short_policy(),
    ));
    let mut status = engine.subscribe_auth_refresh_status();
    let cancel = CancellationToken::new();
    let handle = spawn_engine_daemon(
        DaemonConfig::new(paths.clone()).unwrap(),
        engine.clone(),
        store.clone(),
        cancel.clone(),
    )
    .await;
    let mut client = ready_client(&paths).await;
    tokio::time::timeout(
        Duration::from_secs(3),
        status.wait_for(|state| matches!(state, AuthRefreshStatus::Scheduled { .. })),
    )
    .await
    .expect("scheduled timeout")
    .expect("status channel closed");
    assert_eq!(backend.calls(), 0);

    let locked = client.call(IpcRequest::Lock).await.expect("lock profile");
    assert!(matches!(locked, IpcResult::Locked));
    assert!(store.is_locked(), "lock must relock the profile store");
    assert!(matches!(
        engine.auth_refresh_status(),
        AuthRefreshStatus::Locked
    ));

    let restore_gate =
        backend.block_next_restore_with_failure("restore failed while temporarily unlocked");
    clock.set(10_800);
    let unlock_paths = paths.clone();
    let unlock_task = tokio::spawn(async move {
        let mut client = ready_client(&unlock_paths).await;
        client
            .call(IpcRequest::Unlock {
                passphrase: SecretText::new("passphrase"),
            })
            .await
    });
    tokio::time::timeout(Duration::from_secs(3), backend.restore_started.notified())
        .await
        .expect("unlock restore must start");
    assert!(
        !store.is_locked(),
        "unlock backend restore must run while the store is temporarily unlocked"
    );
    timer.trigger();
    tokio::time::timeout(
        Duration::from_secs(3),
        status.wait_for(|state| matches!(state, AuthRefreshStatus::Refreshing { .. })),
    )
    .await
    .expect("scheduler refresh timeout")
    .expect("status channel closed");
    assert_eq!(
        backend.calls(),
        0,
        "scheduler refresh must wait for the temporary unlock relock instead of rotating credentials against a store that will be relocked"
    );

    restore_gate.add_permits(1);
    let error = unlock_task
        .await
        .expect("unlock join")
        .expect_err("restore failure fails unlock");
    assert_eq!(error.code, "NETWORK_FAILURE");
    assert!(store.is_locked(), "failed unlock must relock the store");
    tokio::time::timeout(
        Duration::from_secs(3),
        status.wait_for(|state| matches!(state, AuthRefreshStatus::Locked)),
    )
    .await
    .expect("locked status timeout")
    .expect("status channel closed");
    assert_eq!(
        backend.calls(),
        0,
        "queued scheduler refresh must observe the relocked store without calling the backend"
    );
    let reopened = ProfileStateStore::open(
        &paths,
        Arc::new(UnlockablePassphraseKeyProvider::with_iterations(1)),
    )
    .expect("reopen locked store");
    reopened
        .unlock("passphrase")
        .expect("unlock verification copy");
    assert_eq!(
        reopened
            .load_credentials()
            .unwrap()
            .expect("old credentials remain")
            .access_token
            .expose(),
        "OLD-TOKEN"
    );
    drop(reopened);

    let unlocked = client
        .call(IpcRequest::Unlock {
            passphrase: SecretText::new("passphrase"),
        })
        .await
        .expect("second unlock succeeds");
    assert!(matches!(
        unlocked,
        IpcResult::Unlocked { user: Some(_), .. }
    ));
    tokio::time::timeout(
        Duration::from_secs(3),
        status.wait_for(|state| matches!(state, AuthRefreshStatus::Healthy { .. })),
    )
    .await
    .expect("refresh healthy timeout")
    .expect("status channel closed");
    assert_eq!(backend.calls(), 1);
    assert_eq!(
        store
            .load_credentials()
            .expect("load store credentials")
            .expect("rotated credentials persisted")
            .access_token
            .expose(),
        "ROTATED-TOKEN"
    );

    let locked = client
        .call(IpcRequest::Lock)
        .await
        .expect("lock after persisted refresh");
    assert!(matches!(locked, IpcResult::Locked));
    let reopened = ProfileStateStore::open(
        &paths,
        Arc::new(UnlockablePassphraseKeyProvider::with_iterations(1)),
    )
    .expect("reopen after locking refreshed profile");
    reopened
        .unlock("passphrase")
        .expect("unlock verification copy");
    assert_eq!(
        reopened
            .load_credentials()
            .unwrap()
            .expect("rotated credentials persist across lock")
            .access_token
            .expose(),
        "ROTATED-TOKEN"
    );
    drop(reopened);

    drop(client);
    cancel.cancel();
    let report = handle.await.expect("daemon join").expect("daemon exit");
    assert_eq!(report.remaining_tasks, 0);
    let _ = (env, controlled, timer, backend, engine, status);
}
