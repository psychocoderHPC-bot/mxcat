// SPDX-FileCopyrightText: 2026 mxcat contributors
// SPDX-License-Identifier: MPL-2.0

#![cfg(not(feature = "totp-v1"))]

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
