// SPDX-FileCopyrightText: 2026 mxcat contributors
// SPDX-License-Identifier: MPL-2.0

#![allow(dead_code)]

use std::fs;
use std::future::Future;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use mxcat_runtime::{
    ApprovalRequestInfo, ApprovalState, ApprovedDevice, ApproverRecord, ConnectRequest, Daemon,
    DaemonConfig, DaemonError, DaemonExitReport, DeviceInfo, DoctorCheck, EngineCommand,
    EngineContext, EngineFuture, EngineHandler, IcePolicyWire, IpcClient, IpcError, IpcResult,
    JobContext, JobEventSender, JobRole, JobSpec, ListenRequest, ListenerModeWire, PathEnv,
    ProfilePaths, ProfileStateStore, RequestId, RestoredState, SecretKeyProvider, SecretText,
    ServicePolicyRecord, StateStore, StopSelectorWire, StoreError, StoredCredentials,
    wait_for_ready,
};
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;

pub struct TestEnv {
    pub base: PathBuf,
    pub env: PathEnv,
}

impl TestEnv {
    pub fn new() -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let id = NEXT.fetch_add(1, Ordering::Relaxed);
        let base = std::env::temp_dir().join(format!("mxt8-{}-{id}", std::process::id()));
        fs::create_dir_all(&base).expect("create base");
        set_mode(&base, 0o700);
        for name in ["home", "config", "state", "runtime"] {
            let path = base.join(name);
            fs::create_dir_all(&path).expect("create env dir");
            set_mode(&path, 0o700);
        }
        let env = PathEnv {
            home: Some(base.join("home")),
            xdg_config_home: Some(base.join("config")),
            xdg_state_home: Some(base.join("state")),
            xdg_runtime_dir: Some(base.join("runtime")),
        };
        Self { base, env }
    }

    pub fn paths(&self, profile: &str) -> ProfilePaths {
        self.env.resolve(profile).expect("resolve paths")
    }

    pub fn store(&self, paths: &ProfilePaths) -> Arc<dyn StateStore> {
        let store = ProfileStateStore::open(paths, Arc::new(FastKeyProvider)).expect("open store");
        Arc::new(store)
    }

    pub fn profile_store(&self, paths: &ProfilePaths) -> ArrayStore {
        let store = ProfileStateStore::open(paths, Arc::new(FastKeyProvider)).expect("open store");
        ArrayStore { store }
    }
}

impl Drop for TestEnv {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.base);
    }
}

pub struct ArrayStore {
    pub store: ProfileStateStore,
}

impl ArrayStore {
    pub fn arc(self) -> Arc<dyn StateStore> {
        Arc::new(self.store)
    }
}

pub fn set_mode(path: &Path, mode: u32) {
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(path, fs::Permissions::from_mode(mode)).expect("set permissions");
}

pub fn file_mode(path: &Path) -> u32 {
    use std::os::unix::fs::PermissionsExt;
    fs::symlink_metadata(path)
        .expect("metadata")
        .permissions()
        .mode()
        & 0o777
}

#[derive(Clone, Default)]
pub struct FastKeyProvider;

impl SecretKeyProvider for FastKeyProvider {
    fn derive_keys(&self, salt: &[u8; 16], out: &mut [u8; 64]) -> Result<(), StoreError> {
        use sha2::{Digest, Sha256};
        let mut first = Sha256::new();
        first.update(b"mxcat-runtime-test-key");
        first.update(salt);
        let a = first.finalize();
        let mut second = Sha256::new();
        second.update(a);
        second.update(b"second-block");
        let b = second.finalize();
        out[..32].copy_from_slice(&a);
        out[32..].copy_from_slice(&b);
        Ok(())
    }
}

#[derive(Clone, Debug, Default)]
pub struct FailingKeyProvider;

impl SecretKeyProvider for FailingKeyProvider {
    fn derive_keys(&self, _salt: &[u8; 16], _out: &mut [u8; 64]) -> Result<(), StoreError> {
        Err(StoreError::KeyProviderUnavailable("no key material".into()))
    }
}

#[derive(Default)]
pub struct MockData {
    pub restore_calls: usize,
    pub restored: Option<RestoredState>,
    pub commands: Vec<String>,
    pub devices_calls: usize,
    pub started_jobs: Vec<(String, JobRole, String)>,
    pub running_jobs: usize,
    pub max_running_jobs: usize,
    pub shutdown_calls: usize,
    pub logout_replacement: Option<StoredCredentials>,
}

struct MockInner {
    data: Mutex<MockData>,
}

#[derive(Clone)]
pub struct MockEngine {
    inner: Arc<MockInner>,
}

impl Default for MockEngine {
    fn default() -> Self {
        Self::new()
    }
}

impl MockEngine {
    pub fn new() -> Self {
        Self {
            inner: Arc::new(MockInner {
                data: Mutex::new(MockData::default()),
            }),
        }
    }

    pub fn data(&self) -> std::sync::MutexGuard<'_, MockData> {
        self.inner.data.lock().unwrap()
    }

    pub fn restore_calls(&self) -> usize {
        self.data().restore_calls
    }

    pub fn running_jobs(&self) -> usize {
        self.data().running_jobs
    }

    pub fn started_jobs(&self) -> Vec<(String, JobRole, String)> {
        self.data().started_jobs.clone()
    }

    pub fn device_calls(&self) -> usize {
        self.data().devices_calls
    }

    pub fn set_logout_replacement(&self, credentials: StoredCredentials) {
        self.data().logout_replacement = Some(credentials);
    }
}

struct RunningGuard {
    inner: Arc<MockInner>,
}

impl Drop for RunningGuard {
    fn drop(&mut self) {
        let mut data = self.inner.data.lock().unwrap();
        data.running_jobs = data.running_jobs.saturating_sub(1);
    }
}

impl EngineHandler for MockEngine {
    fn restore<'a>(&'a self, state: RestoredState) -> EngineFuture<'a, Result<(), IpcError>> {
        Box::pin(async move {
            let mut data = self.inner.data.lock().unwrap();
            data.restore_calls += 1;
            data.restored = Some(state);
            Ok(())
        })
    }

    fn handle_command<'a>(
        &'a self,
        ctx: &'a EngineContext,
        command: EngineCommand,
    ) -> EngineFuture<'a, Result<IpcResult, IpcError>> {
        Box::pin(async move {
            {
                let mut data = self.inner.data.lock().unwrap();
                data.commands.push(format!("{command:?}"));
                if matches!(command, EngineCommand::Devices) {
                    data.devices_calls += 1;
                }
            }
            match command {
                EngineCommand::Login {
                    user, homeserver, ..
                } => Ok(IpcResult::LoginStarted {
                    scope_warning: Some(mxcat_runtime::SCOPE_WARNING.to_owned()),
                    user,
                    homeserver,
                    state: "pending".into(),
                    method: None,
                    login_id: None,
                    verification_uri: None,
                    verification_uri_complete: None,
                    user_code: None,
                    interval_ms: None,
                    expires_at_ms: None,
                }),
                EngineCommand::Devices => {
                    let approvals = ctx
                        .store
                        .load_approvals()
                        .map_err(|err| IpcError::from_store(&err))?;
                    let devices = approvals
                        .approved_devices
                        .into_iter()
                        .map(|device| DeviceInfo {
                            device_id: device.device_id,
                            label: None,
                            verified: true,
                            approved: true,
                            fingerprint: Some(device.key_fingerprint),
                        })
                        .collect();
                    Ok(IpcResult::Devices { devices })
                }
                EngineCommand::Trust { device } => {
                    let mut approvals = ctx
                        .store
                        .load_approvals()
                        .map_err(|err| IpcError::from_store(&err))?;
                    approvals
                        .approved_devices
                        .retain(|existing| existing.device_id != device);
                    approvals.approved_devices.push(ApprovedDevice {
                        device_id: device.clone(),
                        key_fingerprint: "33".repeat(32),
                        delegated_by: None,
                        approved_at_ms: 1,
                    });
                    ctx.store
                        .save_approvals(&approvals)
                        .map_err(|err| IpcError::from_store(&err))?;
                    Ok(IpcResult::Trusted { device })
                }
                EngineCommand::Revoke { device } => {
                    let mut approvals = ctx
                        .store
                        .load_approvals()
                        .map_err(|err| IpcError::from_store(&err))?;
                    approvals
                        .approved_devices
                        .retain(|existing| existing.device_id != device);
                    ctx.store
                        .save_approvals(&approvals)
                        .map_err(|err| IpcError::from_store(&err))?;
                    Ok(IpcResult::Revoked { device })
                }
                EngineCommand::Discover { .. } => Ok(IpcResult::Discovered {
                    services: Vec::new(),
                }),
                // Test-only custom EngineHandler: the daemon only cancels jobs
                // and delegates Logout. This mock intentionally uses a simple
                // replacement credential or plain delete without the
                // RuntimeEngine's credential lock, backend session guard or
                // durable revocation-marker contract; daemon tests exercise
                // delegation and "no second delete", not engine fail-closed
                // semantics.
                EngineCommand::Logout => {
                    let replacement = self.inner.data.lock().unwrap().logout_replacement.clone();
                    match replacement {
                        Some(credentials) => {
                            ctx.store
                                .save_credentials(&credentials)
                                .map_err(|err| IpcError::from_store(&err))?;
                        }
                        None => {
                            ctx.store
                                .delete_credentials()
                                .map_err(|err| IpcError::from_store(&err))?;
                        }
                    }
                    Ok(IpcResult::LoggedOut {
                        remote_invalidation_incomplete: true,
                    })
                }
                EngineCommand::Doctor { .. } => Ok(IpcResult::Doctor {
                    checks: vec![DoctorCheck {
                        name: "store".into(),
                        ok: true,
                        detail: "ok".into(),
                    }],
                    effective_account: None,
                    privacy_mode: Some("filtered_sync_only".into()),
                    isolation_mode: Some("standard".into()),
                    token_mode: Some("broad_oauth_client_scope".into()),
                }),
                EngineCommand::ApproverAdd { device } => {
                    let mut approvals = ctx
                        .store
                        .load_approvals()
                        .map_err(|err| IpcError::from_store(&err))?;
                    approvals
                        .approvers
                        .retain(|existing| existing.device_id != device);
                    approvals.approvers.push(ApproverRecord {
                        device_id: device.clone(),
                        key_fingerprint: "44".repeat(32),
                        granted_at_ms: 1,
                    });
                    ctx.store
                        .save_approvals(&approvals)
                        .map_err(|err| IpcError::from_store(&err))?;
                    Ok(IpcResult::ApproverAdded { device })
                }
                EngineCommand::ApproverList => {
                    let approvals = ctx
                        .store
                        .load_approvals()
                        .map_err(|err| IpcError::from_store(&err))?;
                    Ok(IpcResult::ApproverList {
                        approvers: approvals
                            .approvers
                            .into_iter()
                            .map(|record| record.device_id)
                            .collect(),
                    })
                }
                EngineCommand::ApproverRemove { device } => {
                    let mut approvals = ctx
                        .store
                        .load_approvals()
                        .map_err(|err| IpcError::from_store(&err))?;
                    approvals
                        .approvers
                        .retain(|existing| existing.device_id != device);
                    ctx.store
                        .save_approvals(&approvals)
                        .map_err(|err| IpcError::from_store(&err))?;
                    Ok(IpcResult::ApproverRemoved { device })
                }
                EngineCommand::RequestAccess { device } => Ok(IpcResult::AccessRequested {
                    request: "req-1".into(),
                    device,
                }),
                EngineCommand::Approvals => Ok(IpcResult::Approvals {
                    requests: Vec::<ApprovalRequestInfo>::new(),
                }),
                EngineCommand::Approve { request } => Ok(IpcResult::Approved { request }),
                EngineCommand::Deny { request } => Ok(IpcResult::Denied { request }),
                EngineCommand::Verify { device } => Ok(IpcResult::VerifyWaiting {
                    device,
                    state: "requested".into(),
                }),
                EngineCommand::VerifyPoll { device, .. } => {
                    Ok(IpcResult::VerifyCompleted { device })
                }
                EngineCommand::VerifyRespond { device, .. } => Ok(IpcResult::VerifyWaiting {
                    device,
                    state: "confirmed".into(),
                }),
                EngineCommand::VerifyCancel { device } => Ok(IpcResult::VerifyCancelled { device }),
                EngineCommand::LoginPoll { login_id } => Ok(IpcResult::LoginPending {
                    login_id,
                    user: "@test:example.org".into(),
                    state: "pending".into(),
                    next_poll_at_ms: 0,
                    interval_ms: 1000,
                    expires_at_ms: 10_000,
                }),
                EngineCommand::LoginCancel { login_id } => {
                    Ok(IpcResult::LoginCancelled { login_id })
                }
                EngineCommand::Unlock { .. } => Ok(IpcResult::Unlocked {
                    user: None,
                    device: None,
                    homeserver: None,
                }),
                _ => Err(IpcError::invalid_request(
                    "mock engine does not implement this command",
                )),
            }
        })
    }

    fn start_job<'a>(
        &'a self,
        _ctx: &'a EngineContext,
        job: JobContext,
        _spec: JobSpec,
        cancel: CancellationToken,
        events: JobEventSender,
    ) -> EngineFuture<'a, Result<(), IpcError>> {
        Box::pin(async move {
            {
                let mut data = self.inner.data.lock().unwrap();
                data.started_jobs
                    .push((job.job_id.clone(), job.role, job.name.clone()));
                data.running_jobs += 1;
                data.max_running_jobs = data.max_running_jobs.max(data.running_jobs);
            }
            let _guard = RunningGuard {
                inner: self.inner.clone(),
            };
            events.state("running");
            cancel.cancelled().await;
            Ok(())
        })
    }

    fn shutdown<'a>(&'a self) -> EngineFuture<'a, ()> {
        Box::pin(async move {
            self.inner.data.lock().unwrap().shutdown_calls += 1;
        })
    }
}

pub fn listen_request(name: &str, target: &str) -> ListenRequest {
    ListenRequest {
        name: name.into(),
        target: target.into(),
        mode: ListenerModeWire::Exclusive,
        max_clients: None,
        heartbeat_ms: 20_000,
        timeout_ms: 120_000,
        handshake_timeout_ms: 30_000,
        ice: IcePolicyWire {
            network_consent: true,
            ..IcePolicyWire::default()
        },
    }
}

pub fn connect_request(name: &str, bind: &str) -> ConnectRequest {
    ConnectRequest {
        name: name.into(),
        bind: Some(bind.into()),
        interface: None,
        port: None,
        allow_from: Vec::new(),
        device: None,
        wait_ms: 0,
        discovery_timeout_ms: 3_000,
        ice: IcePolicyWire {
            network_consent: true,
            ..IcePolicyWire::default()
        },
    }
}

pub fn stop_by_name(name: &str) -> StopSelectorWire {
    StopSelectorWire::Name { name: name.into() }
}

pub fn stop_by_job(job: &str) -> StopSelectorWire {
    StopSelectorWire::Job { job: job.into() }
}

pub async fn spawn_daemon(
    config: DaemonConfig,
    engine: Arc<dyn EngineHandler>,
    store: Arc<dyn StateStore>,
    cancel: CancellationToken,
) -> JoinHandle<Result<DaemonExitReport, DaemonError>> {
    let daemon = Daemon::new(config, engine, store);
    tokio::spawn(async move { daemon.run_until(cancel).await })
}

pub async fn ready_client(paths: &ProfilePaths) -> IpcClient {
    wait_for_ready(paths, Duration::from_secs(2))
        .await
        .expect("daemon ready")
}

pub fn request_id(value: &str) -> RequestId {
    RequestId::new(value).expect("valid request id")
}

pub fn sample_credentials(token: &str) -> StoredCredentials {
    StoredCredentials {
        schema_version: 1,
        user_id: "@test:example.org".into(),
        device_id: "DEVICE1".into(),
        homeserver: "https://matrix.example.org".into(),
        access_token: SecretText::new(token),
        refresh_token: Some(SecretText::new("refresh-secret-value")),
        oauth_session_json: None,
        access_token_expires_at_ms: None,
        saved_at_ms: 1234,
    }
}

pub fn sample_approvals() -> ApprovalState {
    ApprovalState {
        schema_version: mxcat_runtime::APPROVALS_SCHEMA_VERSION,
        approved_devices: vec![ApprovedDevice {
            device_id: "PEER1".into(),
            key_fingerprint: "11".repeat(32),
            delegated_by: None,
            approved_at_ms: 10,
        }],
        approvers: vec![ApproverRecord {
            device_id: "ADMIN1".into(),
            key_fingerprint: "22".repeat(32),
            granted_at_ms: 11,
        }],
    }
}

pub fn sample_policy(service: &str) -> ServicePolicyRecord {
    ServicePolicyRecord {
        schema_version: 1,
        service: service.into(),
        required_method: "device-v1".into(),
        require_verified_device: true,
    }
}

pub async fn wait_until<F: Fn() -> bool>(condition: F) {
    for _ in 0..200 {
        if condition() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    assert!(condition(), "condition did not become true");
}

pub fn yield_future<'a, T: Send + 'a>(
    future: impl Future<Output = T> + Send + 'a,
) -> Pin<Box<dyn Future<Output = T> + Send + 'a>> {
    Box::pin(future)
}
