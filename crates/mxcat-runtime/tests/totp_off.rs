// SPDX-FileCopyrightText: 2026 mxcat contributors
// SPDX-License-Identifier: MPL-2.0

#![cfg(not(feature = "totp-v1"))]

mod engine_common;

use std::fs;
use std::sync::Arc;
use std::time::Duration;

use mxcat_runtime::{
    CREDENTIALS_SCHEMA_VERSION, Daemon, DaemonConfig, FEATURE_AUTHZ_TOTP_V1, IcePolicyWire,
    IpFamilyWire, IpcEvent, IpcRequest, IpcResult, ListenRequest, ListenerModeWire, PathEnv,
    ProductionMatrixBackend, ProfilePaths, ProfileStateStore, RuntimeEngine, SecretKeyProvider,
    SecretText, StateStore, StoredCredentials, TotpRuntimeError, TotpService, TurnModeWire,
    UnlockablePassphraseKeyProvider, WebrtcBackend, wait_for_ready,
};
use tokio_util::sync::CancellationToken;

struct TestEnv {
    base: std::path::PathBuf,
    paths: ProfilePaths,
}

impl TestEnv {
    fn new(label: &str) -> Self {
        let base =
            std::env::temp_dir().join(format!("mxcat-totp-off-{label}-{}", std::process::id()));
        fs::create_dir_all(&base).expect("base");
        for name in ["home", "config", "state", "runtime"] {
            let path = base.join(name);
            fs::create_dir_all(&path).expect("env dir");
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&path, fs::Permissions::from_mode(0o700)).expect("mode");
        }
        let env = PathEnv {
            home: Some(base.join("home")),
            xdg_config_home: Some(base.join("config")),
            xdg_state_home: Some(base.join("state")),
            xdg_runtime_dir: Some(base.join("runtime")),
        };
        let paths = env.resolve("default").expect("paths");
        fs::create_dir_all(&paths.state_root).expect("state root");
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&paths.state_root, fs::Permissions::from_mode(0o700)).expect("mode");
        fs::create_dir_all(&paths.profile_state_dir).expect("profile state");
        fs::set_permissions(&paths.profile_state_dir, fs::Permissions::from_mode(0o700))
            .expect("mode");
        Self { base, paths }
    }
}

impl Drop for TestEnv {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.base);
    }
}

#[test]
fn feature_off_totp_service_fails_closed() {
    assert!(!mxcat_runtime::totp::enabled());
    let env = TestEnv::new("service");
    let service = TotpService::new(env.paths.clone());
    assert_eq!(
        service.unlock("passphrase-not-a-secret").unwrap_err(),
        TotpRuntimeError::Unsupported
    );
    assert_eq!(
        service.init_begin("work", None, None, 1, 0).unwrap_err(),
        TotpRuntimeError::Unsupported
    );
    assert_eq!(
        service.reauthenticate(None).unwrap_err(),
        TotpRuntimeError::Unsupported
    );
    let listing = service.list(&mxcat_runtime::ServicePolicyState::empty(), 0);
    assert_eq!(listing.vault_state, "unsupported");
    assert_eq!(listing.backend, "unavailable");

    let mut policies = mxcat_runtime::ServicePolicyState::empty();
    policies.policies.push(mxcat_runtime::ServicePolicyRecord {
        schema_version: 1,
        service: "sticky".into(),
        required_method: "totp-v1".into(),
        require_verified_device: true,
    });
    let listing = service.list(&policies, 0);
    assert_eq!(listing.vault_state, "unsupported");
    assert_eq!(listing.bindings.len(), 1);
    assert_eq!(listing.bindings[0].state, "unsupported");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn feature_off_daemon_does_not_advertise_or_execute_totp() {
    let env = TestEnv::new("daemon");
    let engine = RuntimeEngine::with_backends(
        Arc::new(ProductionMatrixBackend::new()),
        Arc::new(WebrtcBackend::new()),
    );
    let provider = Arc::new(UnlockablePassphraseKeyProvider::with_iterations(500));
    provider
        .unlock("test-fixture-passphrase-not-a-secret")
        .expect("fixture unlock");
    let store = Arc::new(ProfileStateStore::open(&env.paths, provider).expect("store"));
    store
        .save_credentials(&StoredCredentials {
            schema_version: CREDENTIALS_SCHEMA_VERSION,
            user_id: "@alice:example.org".into(),
            device_id: "DEVICE1".into(),
            homeserver: "https://matrix.example.org".into(),
            access_token: SecretText::new("test-fixture-access-token"),
            refresh_token: None,
            oauth_session_json: None,
            access_token_expires_at_ms: None,
            saved_at_ms: 0,
        })
        .expect("fixture credentials");
    let config = DaemonConfig::new(env.paths.clone()).expect("config");
    let daemon = Daemon::new(config, Arc::new(engine), store);
    let cancel = CancellationToken::new();
    let token = cancel.clone();
    let handle = tokio::spawn(async move { daemon.run_until(token).await });
    let mut client = wait_for_ready(&env.paths, Duration::from_secs(3))
        .await
        .expect("ready");
    match client.call(IpcRequest::Ping).await.expect("ping") {
        IpcResult::Pong {
            supported_features, ..
        } => assert!(
            !supported_features
                .iter()
                .any(|feature| feature == FEATURE_AUTHZ_TOTP_V1),
            "feature-off daemon must not advertise TOTP"
        ),
        other => panic!("unexpected ping: {other:?}"),
    }
    let error = client
        .call(IpcRequest::TotpList)
        .await
        .expect_err("feature-off TOTP request must fail");
    assert!(
        error.code == "UNSUPPORTED_FEATURE" || error.code == "AUTH_UNSUPPORTED",
        "unexpected error: {error:?}"
    );
    let mut client = wait_for_ready(&env.paths, Duration::from_secs(3))
        .await
        .expect("ready again");
    client.call(IpcRequest::Ping).await.expect("still alive");

    // A stored TOTP policy must reject a plain listen fail-closed without
    // rewriting it to device-v1.
    let policies_path = env.paths.profile_state_dir.join("policies.json");
    fs::write(
        &policies_path,
        serde_json::to_vec(&serde_json::json!({
            "schema_version": 1,
            "policies": [{
                "schema_version": 1,
                "service": "sticky",
                "required_method": "totp-v1",
                "require_verified_device": true
            }]
        }))
        .expect("policy JSON"),
    )
    .expect("write stored policy");
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&policies_path, fs::Permissions::from_mode(0o600))
            .expect("policy mode");
    }
    let accepted = client
        .call(IpcRequest::Listen {
            job: ListenRequest {
                name: "sticky".into(),
                target: "127.0.0.1:18080".into(),
                mode: ListenerModeWire::Exclusive,
                max_clients: None,
                heartbeat_ms: 20_000,
                timeout_ms: 120_000,
                handshake_timeout_ms: 30_000,
                ice: IcePolicyWire {
                    stun: Vec::new(),
                    no_stun: true,
                    turn: TurnModeWire::Off,
                    relay_only: false,
                    ip_family: IpFamilyWire::Auto,
                    network_consent: false,
                },
            },
        })
        .await
        .expect("plain listen accepted for async policy resolution");
    let job_id = match accepted {
        IpcResult::JobAccepted { job, .. } => job,
        other => panic!("unexpected listen response: {other:?}"),
    };
    let ended = tokio::time::timeout(Duration::from_secs(3), async {
        loop {
            match client.next_event().await.expect("daemon event") {
                IpcEvent::JobEnded { job, error, .. } if job == job_id => {
                    break error.expect("sticky policy rejection error");
                }
                _ => {}
            }
        }
    })
    .await
    .expect("sticky listener job must end");
    assert_eq!(
        ended.code, "AUTH_UNSUPPORTED",
        "unexpected error: {ended:?}"
    );
    let stored = fs::read_to_string(&policies_path).expect("read stored policy");
    assert!(
        stored.contains("totp-v1"),
        "stored TOTP policy must not be downgraded: {stored}"
    );

    cancel.cancel();
    let _ = handle.await;
}

fn write_off_vault_artifacts(paths: &ProfilePaths) {
    use std::os::unix::fs::PermissionsExt;
    let root = paths.profile_state_dir.join("totp");
    fs::create_dir_all(&root).expect("totp vault dir");
    fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).expect("vault dir mode");
    for (name, content) in [
        (
            "vault-key.vault",
            serde_json::json!({
                "schema_version": 1,
                "generation": 1
            }),
        ),
        (
            "vault-key.vault.meta",
            serde_json::json!({
                "schema_version": 1,
                "artifact": "vault-key",
                "generation": 1
            }),
        ),
        (
            "totp.vault",
            serde_json::json!({
                "schema_version": 1,
                "namespace": "totp",
                "generation": 1,
                "aead": "xchacha20poly1305",
                "nonce": "",
                "ciphertext": ""
            }),
        ),
        (
            "totp.vault.meta",
            serde_json::json!({
                "schema_version": 1,
                "artifact": "totp",
                "generation": 1
            }),
        ),
    ] {
        let path = root.join(name);
        fs::write(
            &path,
            serde_json::to_vec(&content).expect("vault artifact JSON"),
        )
        .expect("write vault artifact");
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).expect("vault file mode");
    }
}

fn write_off_binding_metadata(paths: &ProfilePaths, service: &str) {
    use std::os::unix::fs::PermissionsExt;
    let anchor_root = paths.config_path.parent().expect("config root");
    let dir = anchor_root.join("totp-anchors");
    fs::create_dir_all(&dir).expect("anchor dir");
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).expect("anchor mode");
    let marker_path = dir.join(format!("{}.bindings", paths.profile));
    fs::write(
        &marker_path,
        serde_json::to_vec(&serde_json::json!({
            "schema_version": 1,
            "services": [service]
        }))
        .expect("marker json"),
    )
    .expect("marker write");
    fs::set_permissions(&marker_path, fs::Permissions::from_mode(0o600)).expect("marker mode");
    let anchor_path = dir.join(format!("{}.anchor", paths.profile));
    fs::write(
        &anchor_path,
        serde_json::to_vec(&serde_json::json!({
            "schema_version": 1,
            "installation_id": "0123456789abcdef0123456789abcdef",
            "data_generation": 1,
            "wrapped_generation": 0,
            "proof": {}
        }))
        .expect("anchor json"),
    )
    .expect("anchor write");
    fs::set_permissions(&anchor_path, fs::Permissions::from_mode(0o600)).expect("anchor mode");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn feature_off_matrix_listener_rejects_bound_marker_without_downgrade_write() {
    use engine_common::*;
    use mxcat_runtime::{MatrixBackend, RtcBackend, SecretKeyProvider};
    use tokio_util::sync::CancellationToken;

    for (tag, write_empty_policy) in [("missing", false), ("empty", true)] {
        let env = TestEnv::new(&format!("off-marker-{tag}"));
        let paths = env.paths.clone();
        if write_empty_policy {
            use std::os::unix::fs::PermissionsExt;
            let policies_path = paths.profile_state_dir.join("policies.json");
            fs::write(
                &policies_path,
                serde_json::to_vec(&serde_json::json!({
                    "schema_version": 1,
                    "policies": []
                }))
                .expect("policies json"),
            )
            .expect("empty policy write");
            fs::set_permissions(&policies_path, fs::Permissions::from_mode(0o600))
                .expect("policy mode");
        }
        write_off_binding_metadata(&paths, "foo");
        let policies_path = paths.profile_state_dir.join("policies.json");
        let policy_before = fs::read(&policies_path).ok();

        let provider = Arc::new(UnlockablePassphraseKeyProvider::with_iterations(500));
        provider
            .unlock("off-passphrase-not-a-secret")
            .expect("provider");
        let store = ProfileStateStore::open(&paths, provider).expect("store");
        store
            .save_credentials(&credentials_for("@alice:example.org", "LISTENER1"))
            .expect("credentials");
        store
            .save_approvals(&approvals_for(&[]))
            .expect("approvals");
        let store = ControlledStore::new(Arc::new(store));

        let hub = LoopbackHub::new();
        hub.add_device(
            "@alice:example.org",
            "LISTENER1",
            "curve-key-LISTENER1",
            Some("work"),
            true,
        );
        let backend: Arc<dyn MatrixBackend> = LoopbackBackend::new(
            hub.clone(),
            loopback_identity("@alice:example.org", "LISTENER1", "curve-key-LISTENER1"),
        );
        let rtc: Arc<dyn RtcBackend> = LoopbackRtcBackend::new(hub, "LISTENER1");
        let engine = Arc::new(RuntimeEngine::with_backends(backend, rtc));
        let cancel = CancellationToken::new();
        let handle = spawn_engine_daemon(
            DaemonConfig::new(paths.clone()).expect("config"),
            engine,
            store,
            cancel.clone(),
        )
        .await;
        let mut client = ready_client(&paths).await;
        let target = std::net::TcpListener::bind("127.0.0.1:0").expect("target");
        let target_port = target.local_addr().expect("target addr").port();
        let request = listen_request("foo", &format!("127.0.0.1:{target_port}"), 100, 500, 2_000);
        let job = match client
            .call(IpcRequest::Listen { job: request })
            .await
            .expect("listener request accepted")
        {
            IpcResult::JobAccepted { job, .. } => job,
            other => panic!("unexpected listen result: {other:?}"),
        };
        let error = wait_for_job_ended(&mut client, &job, Duration::from_secs(5))
            .await
            .expect("feature-off bound marker listener must fail");
        assert!(
            matches!(error.code.as_str(), "STORAGE_FAILURE" | "AUTH_UNSUPPORTED"),
            "unexpected error: {error:?}"
        );
        match policy_before {
            Some(before) => {
                assert_eq!(
                    fs::read(&policies_path).expect("policies kept"),
                    before,
                    "failed feature-off listener must not write device-v1"
                );
            }
            None => assert!(
                !policies_path.exists(),
                "failed feature-off listener must not create a device-v1 policy"
            ),
        }
        cancel.cancel();
        let _ = tokio::time::timeout(Duration::from_secs(3), handle).await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn feature_off_matrix_listener_rejects_vault_artifacts_without_marker_anchor() {
    use engine_common::*;
    use mxcat_runtime::{MatrixBackend, RtcBackend, SecretKeyProvider};
    use tokio_util::sync::CancellationToken;

    for (tag, write_device_policy) in [("missing", false), ("device-v1", true)] {
        let env = TestEnv::new(&format!("off-vault-{tag}"));
        let paths = env.paths.clone();
        let policies_path = paths.profile_state_dir.join("policies.json");
        if write_device_policy {
            use std::os::unix::fs::PermissionsExt;
            fs::write(
                &policies_path,
                serde_json::to_vec(&serde_json::json!({
                    "schema_version": 1,
                    "policies": [{
                        "schema_version": 1,
                        "service": "foo",
                        "required_method": "device-v1",
                        "require_verified_device": true
                    }]
                }))
                .expect("policies json"),
            )
            .expect("device policy write");
            fs::set_permissions(&policies_path, fs::Permissions::from_mode(0o600))
                .expect("policy mode");
        }
        write_off_vault_artifacts(&paths);
        let policy_before = fs::read(&policies_path).ok();

        let provider = Arc::new(UnlockablePassphraseKeyProvider::with_iterations(500));
        provider
            .unlock("off-passphrase-not-a-secret")
            .expect("provider");
        let store = ProfileStateStore::open(&paths, provider).expect("store");
        store
            .save_credentials(&credentials_for("@alice:example.org", "LISTENER1"))
            .expect("credentials");
        store
            .save_approvals(&approvals_for(&[]))
            .expect("approvals");
        let store = ControlledStore::new(Arc::new(store));

        let hub = LoopbackHub::new();
        hub.add_device(
            "@alice:example.org",
            "LISTENER1",
            "curve-key-LISTENER1",
            Some("work"),
            true,
        );
        let backend: Arc<dyn MatrixBackend> = LoopbackBackend::new(
            hub.clone(),
            loopback_identity("@alice:example.org", "LISTENER1", "curve-key-LISTENER1"),
        );
        let rtc: Arc<dyn RtcBackend> = LoopbackRtcBackend::new(hub, "LISTENER1");
        let engine = Arc::new(RuntimeEngine::with_backends(backend, rtc));
        let cancel = CancellationToken::new();
        let handle = spawn_engine_daemon(
            DaemonConfig::new(paths.clone()).expect("config"),
            engine,
            store,
            cancel.clone(),
        )
        .await;
        let mut client = ready_client(&paths).await;
        let target = std::net::TcpListener::bind("127.0.0.1:0").expect("target");
        let target_port = target.local_addr().expect("target addr").port();
        let request = listen_request("foo", &format!("127.0.0.1:{target_port}"), 100, 500, 2_000);
        let job = match client
            .call(IpcRequest::Listen { job: request })
            .await
            .expect("listener request accepted")
        {
            IpcResult::JobAccepted { job, .. } => job,
            other => panic!("unexpected listen result: {other:?}"),
        };
        let error = wait_for_job_ended(&mut client, &job, Duration::from_secs(5))
            .await
            .expect("vault artifacts without marker/anchor must fail closed");
        assert!(
            matches!(error.code.as_str(), "STORAGE_FAILURE" | "AUTH_UNSUPPORTED"),
            "unexpected error: {error:?}"
        );
        match policy_before {
            Some(before) => {
                assert_eq!(
                    fs::read(&policies_path).expect("policies kept"),
                    before,
                    "failed feature-off listener must not rewrite the policy"
                );
            }
            None => assert!(
                !policies_path.exists(),
                "failed feature-off listener must not create a device-v1 policy"
            ),
        }
        cancel.cancel();
        let _ = tokio::time::timeout(Duration::from_secs(3), handle).await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn feature_off_listen_totp_without_factor_rejected_when_capability_advertised() {
    let env = TestEnv::new("advertised-totp");
    let engine = RuntimeEngine::with_backends(
        Arc::new(ProductionMatrixBackend::new()),
        Arc::new(WebrtcBackend::new()),
    );
    let provider = Arc::new(UnlockablePassphraseKeyProvider::with_iterations(500));
    provider
        .unlock("test-fixture-passphrase-not-a-secret")
        .expect("fixture unlock");
    let store = Arc::new(ProfileStateStore::open(&env.paths, provider).expect("store"));
    store
        .save_credentials(&StoredCredentials {
            schema_version: CREDENTIALS_SCHEMA_VERSION,
            user_id: "@alice:example.org".into(),
            device_id: "DEVICE1".into(),
            homeserver: "https://matrix.example.org".into(),
            access_token: SecretText::new("test-fixture-access-token"),
            refresh_token: None,
            oauth_session_json: None,
            access_token_expires_at_ms: None,
            saved_at_ms: 0,
        })
        .expect("fixture credentials");
    let config = DaemonConfig::new(env.paths.clone()).expect("config");
    let mut features = config.supported_features.clone();
    features.push(FEATURE_AUTHZ_TOTP_V1.to_owned());
    let config = config.with_supported_features(features);
    let daemon = Daemon::new(config, Arc::new(engine), store);
    let cancel = CancellationToken::new();
    let token = cancel.clone();
    let handle = tokio::spawn(async move { daemon.run_until(token).await });
    let mut client = wait_for_ready(&env.paths, Duration::from_secs(3))
        .await
        .expect("ready");
    match client.call(IpcRequest::Ping).await.expect("ping") {
        IpcResult::Pong {
            supported_features, ..
        } => assert!(
            supported_features
                .iter()
                .any(|feature| feature == FEATURE_AUTHZ_TOTP_V1),
            "test requires an advertised authz.totp-v1 capability"
        ),
        other => panic!("unexpected ping: {other:?}"),
    }
    let policies_path = env.paths.profile_state_dir.join("policies.json");
    let request = ListenRequest {
        name: "solo".into(),
        target: "127.0.0.1:18080".into(),
        mode: ListenerModeWire::Exclusive,
        max_clients: None,
        heartbeat_ms: 20_000,
        timeout_ms: 120_000,
        handshake_timeout_ms: 30_000,
        ice: IcePolicyWire {
            stun: Vec::new(),
            no_stun: true,
            turn: TurnModeWire::Off,
            relay_only: false,
            ip_family: IpFamilyWire::Auto,
            network_consent: false,
        },
    };
    let error = match client
        .call(IpcRequest::ListenTotp {
            job: request,
            factor: None,
        })
        .await
    {
        Ok(IpcResult::JobAccepted { job, .. }) => {
            tokio::time::timeout(Duration::from_secs(3), async {
                loop {
                    match client.next_event().await.expect("daemon event") {
                        IpcEvent::JobEnded {
                            job: ended, error, ..
                        } if ended == job => {
                            break error.expect("feature-off ListenTotp must fail");
                        }
                        _ => {}
                    }
                }
            })
            .await
            .expect("feature-off ListenTotp job must end")
        }
        Err(error) => error,
        Ok(other) => panic!("unexpected ListenTotp result: {other:?}"),
    };
    assert_eq!(
        error.code, "AUTH_UNSUPPORTED",
        "unexpected error: {error:?}"
    );
    assert!(
        !policies_path.exists(),
        "feature-off ListenTotp without factor must not write a device-v1 policy"
    );
    cancel.cancel();
    let _ = handle.await;
}
