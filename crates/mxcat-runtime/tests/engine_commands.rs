// SPDX-FileCopyrightText: 2026 mxcat contributors
// SPDX-License-Identifier: MPL-2.0

mod engine_common;

use std::sync::Arc;
use std::time::Duration;

use engine_common::*;
use mxcat_runtime::{
    ApprovalState, ControlError, ControlMessage, DaemonConfig, EngineHandler, IpcRequest,
    IpcResult, ProfileStateStore, RestoredState, RuntimeEngine, ServicePolicyRecord,
    ServicePolicyState, StateStore,
};
use tokio_util::sync::CancellationToken;

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn command_dispatch_identity_devices_trust_approver_doctor_logout() {
    let env = EngineEnv::new("commands");
    let hub = LoopbackHub::new();
    let admin_key = "curve-key-ADMIN1";
    let peer_key = "test-fixture-peer-one";
    let unverified_key = "test-fixture-unverified";
    hub.add_device(
        "@alice:example.org",
        "ADMIN1",
        admin_key,
        Some("admin"),
        true,
    );
    hub.add_device("@alice:example.org", "PEER1", peer_key, Some("peer"), true);
    hub.add_device(
        "@alice:example.org",
        "UNVERIFIED1",
        unverified_key,
        Some("new"),
        false,
    );
    let peer_fp = short_key_fingerprint(peer_key);
    let paths = env.paths("admin");
    {
        let store = env.store(&paths);
        store
            .save_credentials(&credentials_for("@alice:example.org", "ADMIN1"))
            .unwrap();
    }
    let engine = Arc::new(RuntimeEngine::with_backends(
        LoopbackBackend::new(
            hub.clone(),
            loopback_identity("@alice:example.org", "ADMIN1", admin_key),
        ),
        LoopbackRtcBackend::new(hub.clone(), "ADMIN1"),
    ));
    let cancel = CancellationToken::new();
    let handle = spawn_engine_daemon(
        DaemonConfig::new(paths.clone()).unwrap(),
        engine.clone(),
        env.store(&paths),
        cancel.clone(),
    )
    .await;
    let mut client = ready_client(&paths).await;

    let pong = client.call(IpcRequest::Ping).await.unwrap();
    match pong {
        IpcResult::Pong {
            protocol,
            supported_features,
            ..
        } => {
            assert_eq!(protocol, 1);
            assert!(supported_features.iter().any(|f| f == "forwarding.v1"));
            assert!(supported_features.iter().any(|f| f == "authz.device-v1"));
        }
        other => panic!("expected pong, got {other:?}"),
    }
    let completions = client
        .call(IpcRequest::Completions {
            shell: "bash".into(),
        })
        .await
        .unwrap_err();
    assert_eq!(completions.code, "INVALID_REQUEST");
    assert_eq!(completions.exit_code(), 2);

    let bad_login = client
        .call(IpcRequest::Login {
            user: "@alice:example.org".into(),
            homeserver: Some("http://insecure.example.org".into()),
            passphrase: None,
            strict_isolation: false,
            device_name: None,
        })
        .await
        .unwrap_err();
    assert_eq!(bad_login.code, "INVALID_REQUEST");
    assert_eq!(bad_login.exit_code(), 2);
    let login = client
        .call(IpcRequest::Login {
            user: "@alice:example.org".into(),
            homeserver: None,
            passphrase: None,
            strict_isolation: false,
            device_name: None,
        })
        .await
        .unwrap();
    assert!(matches!(login, IpcResult::LoginStarted { .. }));
    let mismatch = client
        .call(IpcRequest::Login {
            user: "@other:example.org".into(),
            homeserver: None,
            passphrase: None,
            strict_isolation: false,
            device_name: None,
        })
        .await
        .unwrap_err();
    assert_eq!(mismatch.code, "ACCOUNT_MISMATCH");
    assert_eq!(mismatch.exit_code(), 2);

    let devices = client.call(IpcRequest::Devices).await.unwrap();
    match devices {
        IpcResult::Devices { devices } => {
            assert_eq!(devices.len(), 3);
            assert!(devices.iter().all(|device| !device.approved));
            assert!(
                devices
                    .iter()
                    .find(|device| device.device_id == "PEER1")
                    .is_some_and(|device| device.verified && device.fingerprint.is_some())
            );
            assert!(
                devices
                    .iter()
                    .find(|device| device.device_id == "UNVERIFIED1")
                    .is_some_and(|device| !device.verified)
            );
        }
        other => panic!("expected devices, got {other:?}"),
    }

    let trusted = client
        .call(IpcRequest::Trust {
            device: "PEER1".into(),
        })
        .await
        .unwrap();
    assert!(matches!(trusted, IpcResult::Trusted { .. }));
    let unverified = client
        .call(IpcRequest::Trust {
            device: "UNVERIFIED1".into(),
        })
        .await
        .unwrap_err();
    assert_eq!(unverified.code, "TRUST_REQUIRED");
    assert_eq!(unverified.exit_code(), 3);
    let unknown = client
        .call(IpcRequest::Trust {
            device: "MISSING".into(),
        })
        .await
        .unwrap_err();
    assert_eq!(unknown.code, "TRUST_REQUIRED");
    // The current device is rejected explicitly even when its own profile
    // reports it Matrix-verified.
    let own_trust = client
        .call(IpcRequest::Trust {
            device: "ADMIN1".into(),
        })
        .await
        .unwrap_err();
    assert_eq!(own_trust.code, "INVALID_REQUEST");
    assert_eq!(own_trust.exit_code(), 2);
    assert!(
        own_trust
            .message
            .contains("cannot trust the current device itself")
    );

    match client.call(IpcRequest::Devices).await.unwrap() {
        IpcResult::Devices { devices } => {
            let peer = devices
                .iter()
                .find(|device| device.device_id == "PEER1")
                .unwrap();
            assert!(peer.approved);
            assert_eq!(peer.fingerprint.as_deref(), Some(peer_fp.as_str()));
        }
        other => panic!("expected devices, got {other:?}"),
    }

    let approver_untrusted = client
        .call(IpcRequest::ApproverAdd {
            device: "UNVERIFIED1".into(),
        })
        .await
        .unwrap_err();
    assert_eq!(approver_untrusted.code, "TRUST_REQUIRED");
    client
        .call(IpcRequest::ApproverAdd {
            device: "PEER1".into(),
        })
        .await
        .unwrap();
    match client.call(IpcRequest::ApproverList).await.unwrap() {
        IpcResult::ApproverList { approvers } => assert_eq!(approvers, vec!["PEER1".to_owned()]),
        other => panic!("expected approver list, got {other:?}"),
    }
    client
        .call(IpcRequest::ApproverRemove {
            device: "PEER1".into(),
        })
        .await
        .unwrap();
    match client.call(IpcRequest::ApproverList).await.unwrap() {
        IpcResult::ApproverList { approvers } => assert!(approvers.is_empty()),
        other => panic!("expected approver list, got {other:?}"),
    }

    match client
        .call(IpcRequest::Doctor {
            network: false,
            config_path: None,
        })
        .await
        .unwrap()
    {
        IpcResult::Doctor {
            checks,
            effective_account,
            privacy_mode,
            isolation_mode,
            token_mode,
        } => {
            assert!(checks.iter().all(|check| check.ok), "{checks:?}");
            assert!(checks.iter().any(|check| check.name == "credentials"));
            assert!(checks.iter().any(|check| check.name == "network"));
            let account = checks
                .iter()
                .find(|check| check.name == "account")
                .expect("account check");
            assert!(account.detail.contains("@alice:example.org"));
            assert!(account.detail.contains("device ADMIN1"));
            let privacy = checks
                .iter()
                .find(|check| check.name == "privacy_mode")
                .expect("privacy check");
            assert!(privacy.detail.contains("filtered_sync_only"));
            assert!(privacy.detail.contains("server_enforced_isolation=false"));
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
            let token = checks
                .iter()
                .find(|check| check.name == "token_mode")
                .expect("token check");
            assert!(token.detail.contains("broad_oauth_client_scope"));
            assert!(token.detail.contains("urn:matrix:client:api:*"));
            assert_eq!(effective_account.as_deref(), Some("@alice:example.org"));
            assert_eq!(privacy_mode.as_deref(), Some("filtered_sync_only"));
            assert_eq!(isolation_mode.as_deref(), Some("standard"));
            assert_eq!(token_mode.as_deref(), Some("broad_oauth_client_scope"));
        }
        other => panic!("expected doctor, got {other:?}"),
    }
    match client
        .call(IpcRequest::Doctor {
            network: true,
            config_path: None,
        })
        .await
        .unwrap()
    {
        IpcResult::Doctor { checks, .. } => {
            let network = checks
                .iter()
                .find(|check| check.name == "network")
                .expect("network check");
            assert!(network.ok);
            assert!(network.detail.contains("loopback"));
        }
        other => panic!("expected doctor, got {other:?}"),
    }

    // Revoke removes local approval without touching remote identity.
    client
        .call(IpcRequest::Revoke {
            device: "PEER1".into(),
        })
        .await
        .unwrap();
    match client.call(IpcRequest::Devices).await.unwrap() {
        IpcResult::Devices { devices } => {
            let peer = devices
                .iter()
                .find(|device| device.device_id == "PEER1")
                .unwrap();
            assert!(!peer.approved);
        }
        other => panic!("expected devices, got {other:?}"),
    }
    // Trust again so logout can verify approvals are retained.
    client
        .call(IpcRequest::Trust {
            device: "PEER1".into(),
        })
        .await
        .unwrap();
    let logout = client.call(IpcRequest::Logout).await.unwrap();
    match logout {
        IpcResult::LoggedOut {
            remote_invalidation_incomplete,
        } => assert!(!remote_invalidation_incomplete),
        other => panic!("expected logged out, got {other:?}"),
    }
    let reopened = ProfileStateStore::open(&paths, Arc::new(FastKeyProvider)).unwrap();
    assert!(reopened.load_credentials().unwrap().is_none());
    let approvals = reopened.load_approvals().unwrap();
    assert!(
        approvals
            .approved_devices
            .iter()
            .any(|device| device.device_id == "PEER1")
    );
    match client
        .call(IpcRequest::Doctor {
            network: false,
            config_path: None,
        })
        .await
        .unwrap()
    {
        IpcResult::Doctor {
            checks,
            effective_account,
            ..
        } => {
            let credentials = checks
                .iter()
                .find(|check| check.name == "credentials")
                .unwrap();
            assert!(credentials.detail.contains("not logged in"));
            let account = checks.iter().find(|check| check.name == "account").unwrap();
            assert!(account.detail.contains("none (not logged in)"));
            assert!(effective_account.is_none());
        }
        other => panic!("expected doctor, got {other:?}"),
    }
    cancel.cancel();
    let report = handle.await.unwrap().unwrap();
    assert_eq!(report.remaining_tasks, 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn own_device_stays_unverified_until_cross_signed_and_is_never_trusted() {
    let env = EngineEnv::new("own-cross-signing");
    let hub = LoopbackHub::new();
    let own_key = "test-fixture-own-one";
    let peer_key = "test-fixture-peer-one";
    // The SDK reports an own device as locally trusted before cross-signing;
    // mxcat must map that state to verified=false.
    hub.add_device("@alice:example.org", "OWN1", own_key, Some("mxcat"), false);
    hub.add_device("@alice:example.org", "PEER1", peer_key, Some("peer"), true);
    let paths = env.paths("own");
    {
        let store = env.store(&paths);
        store
            .save_credentials(&credentials_for("@alice:example.org", "OWN1"))
            .unwrap();
    }
    let engine = Arc::new(RuntimeEngine::with_backends(
        LoopbackBackend::new(
            hub.clone(),
            loopback_identity("@alice:example.org", "OWN1", own_key),
        ),
        LoopbackRtcBackend::new(hub.clone(), "OWN1"),
    ));
    let cancel = CancellationToken::new();
    let handle = spawn_engine_daemon(
        DaemonConfig::new(paths.clone()).unwrap(),
        engine,
        env.store(&paths),
        cancel.clone(),
    )
    .await;
    let mut client = ready_client(&paths).await;

    let assert_own = |devices: Vec<mxcat_runtime::DeviceInfo>, verified: bool| {
        let own = devices
            .iter()
            .find(|device| device.device_id == "OWN1")
            .expect("own device listed");
        assert_eq!(own.verified, verified);
        assert!(!own.approved, "own device must never be approved");
    };
    match client.call(IpcRequest::Devices).await.unwrap() {
        IpcResult::Devices { devices } => assert_own(devices, false),
        other => panic!("expected devices, got {other:?}"),
    }

    let own_trust = client
        .call(IpcRequest::Trust {
            device: "OWN1".into(),
        })
        .await
        .unwrap_err();
    assert_eq!(own_trust.code, "INVALID_REQUEST");
    assert_eq!(own_trust.exit_code(), 2);
    assert!(
        own_trust
            .message
            .contains("cannot trust the current device itself")
    );
    // Approver and enrollment roles fail closed for the unverified self.
    let own_approver = client
        .call(IpcRequest::ApproverAdd {
            device: "OWN1".into(),
        })
        .await
        .unwrap_err();
    assert_eq!(own_approver.code, "TRUST_REQUIRED");
    let own_access = client
        .call(IpcRequest::RequestAccess {
            device: "OWN1".into(),
        })
        .await
        .unwrap_err();
    assert_eq!(own_access.code, "TRUST_REQUIRED");

    // After the owner cross-signed this device and our own identity is
    // verified, the directory reports the own device as verified, but local
    // self-trust remains rejected.
    hub.set_cross_signed_by_owner("OWN1", true);
    hub.set_verified("OWN1", true);
    match client.call(IpcRequest::Devices).await.unwrap() {
        IpcResult::Devices { devices } => assert_own(devices, true),
        other => panic!("expected devices, got {other:?}"),
    }
    let own_trust = client
        .call(IpcRequest::Trust {
            device: "OWN1".into(),
        })
        .await
        .unwrap_err();
    assert_eq!(own_trust.code, "INVALID_REQUEST");
    let own_access = client
        .call(IpcRequest::RequestAccess {
            device: "OWN1".into(),
        })
        .await
        .unwrap_err();
    assert_eq!(own_access.code, "TRUST_REQUIRED");

    cancel.cancel();
    let report = handle.await.unwrap().unwrap();
    assert_eq!(report.remaining_tasks, 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn delegated_enrollment_request_approve_deny() {
    let env = EngineEnv::new("enrollment");
    let hub = LoopbackHub::new();
    let listener_key = "curve-key-LISTENER1";
    let connector_key = "curve-key-CONNECTOR1";
    hub.add_device("@alice:example.org", "LISTENER1", listener_key, None, true);
    hub.add_device(
        "@alice:example.org",
        "CONNECTOR1",
        connector_key,
        None,
        true,
    );
    let listener_paths = env.paths("listener");
    let connector_paths = env.paths("connector");
    let listener_fp = key_fingerprint(listener_key);
    {
        let store = env.store(&listener_paths);
        store
            .save_credentials(&credentials_for("@alice:example.org", "LISTENER1"))
            .unwrap();
        store.save_approvals(&ApprovalState::empty()).unwrap();
    }
    {
        let store = env.store(&connector_paths);
        store
            .save_credentials(&credentials_for("@alice:example.org", "CONNECTOR1"))
            .unwrap();
        store
            .save_approvals(&approvals_for(&[("LISTENER1", &listener_fp)]))
            .unwrap();
    }
    let listener_engine = Arc::new(RuntimeEngine::with_backends(
        LoopbackBackend::new(
            hub.clone(),
            loopback_identity("@alice:example.org", "LISTENER1", listener_key),
        ),
        LoopbackRtcBackend::new(hub.clone(), "LISTENER1"),
    ));
    let connector_engine = Arc::new(RuntimeEngine::with_backends(
        LoopbackBackend::new(
            hub.clone(),
            loopback_identity("@alice:example.org", "CONNECTOR1", connector_key),
        ),
        LoopbackRtcBackend::new(hub.clone(), "CONNECTOR1"),
    ));
    let listener_cancel = CancellationToken::new();
    let connector_cancel = CancellationToken::new();
    let listener_handle = spawn_engine_daemon(
        DaemonConfig::new(listener_paths.clone()).unwrap(),
        listener_engine,
        env.store(&listener_paths),
        listener_cancel.clone(),
    )
    .await;
    let connector_handle = spawn_engine_daemon(
        DaemonConfig::new(connector_paths.clone()).unwrap(),
        connector_engine,
        env.store(&connector_paths),
        connector_cancel.clone(),
    )
    .await;
    let mut listener_client = ready_client(&listener_paths).await;
    let mut connector_client = ready_client(&connector_paths).await;

    let requested = connector_client
        .call(IpcRequest::RequestAccess {
            device: "LISTENER1".into(),
        })
        .await
        .unwrap();
    let IpcResult::AccessRequested { request, .. } = requested else {
        panic!("expected AccessRequested");
    };
    let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    let first_request = loop {
        if let IpcResult::Approvals { requests } =
            listener_client.call(IpcRequest::Approvals).await.unwrap()
            && let Some(request) = requests.into_iter().next()
        {
            break request;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "approval request not created"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    };
    assert_eq!(first_request.request, request);
    assert_eq!(first_request.device, "CONNECTOR1");
    assert!(first_request.expires_in_ms.is_some());
    // Listener self-approval must reject an unverified requester, as reported
    // for a same-account device without cross-signing verification.
    hub.set_verified("CONNECTOR1", false);
    let unverified_requester = listener_client
        .call(IpcRequest::Approve {
            request: first_request.request.clone(),
        })
        .await
        .unwrap_err();
    assert_eq!(unverified_requester.code, "AUTH_DENIED");
    assert!(
        unverified_requester
            .message
            .contains("no longer Matrix-verified")
    );
    hub.set_verified("CONNECTOR1", true);
    listener_client
        .call(IpcRequest::Approve {
            request: first_request.request.clone(),
        })
        .await
        .unwrap();
    match listener_client.call(IpcRequest::Devices).await.unwrap() {
        IpcResult::Devices { devices } => {
            let approved = devices
                .iter()
                .find(|device| device.device_id == "CONNECTOR1")
                .unwrap();
            assert!(approved.approved);
        }
        other => panic!("expected devices, got {other:?}"),
    }

    connector_client
        .call(IpcRequest::RequestAccess {
            device: "LISTENER1".into(),
        })
        .await
        .unwrap();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    let second_request = loop {
        if let IpcResult::Approvals { requests } =
            listener_client.call(IpcRequest::Approvals).await.unwrap()
            && let Some(request) = requests.into_iter().next()
        {
            break request;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "second approval request not created"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    };
    listener_client
        .call(IpcRequest::Deny {
            request: second_request.request,
        })
        .await
        .unwrap();
    match listener_client.call(IpcRequest::Approvals).await.unwrap() {
        IpcResult::Approvals { requests } => assert!(requests.is_empty()),
        other => panic!("expected approvals, got {other:?}"),
    }
    let store = ProfileStateStore::open(&listener_paths, Arc::new(FastKeyProvider)).unwrap();
    assert_eq!(
        store
            .load_approvals()
            .unwrap()
            .approved_devices
            .iter()
            .filter(|device| device.device_id == "CONNECTOR1")
            .count(),
        1
    );

    listener_cancel.cancel();
    connector_cancel.cancel();
    assert_eq!(listener_handle.await.unwrap().unwrap().remaining_tasks, 0);
    assert_eq!(connector_handle.await.unwrap().unwrap().remaining_tasks, 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn restart_restores_approvals_not_sessions_and_profile_isolated() {
    let env = EngineEnv::new("restore");
    let hub = LoopbackHub::new();
    let admin_key = "curve-key-ADMIN1";
    let peer_key = "test-fixture-peer-one";
    let peer2_key = "test-fixture-peer-two";
    let other_key = "test-fixture-other";
    hub.add_device("@alice:example.org", "ADMIN1", admin_key, None, true);
    hub.add_device("@alice:example.org", "PEER1", peer_key, None, true);
    hub.add_device("@alice:example.org", "PEER2", peer2_key, None, true);
    hub.add_device("@alice:example.org", "OTHER1", other_key, None, true);
    let peer_fp = key_fingerprint(peer_key);
    let peer2_fp = key_fingerprint(peer2_key);
    let paths_a = env.paths("alpha");
    let paths_b = env.paths("beta");
    {
        let store = env.store(&paths_a);
        store
            .save_credentials(&credentials_for("@alice:example.org", "ADMIN1"))
            .unwrap();
        store
            .save_approvals(&approvals_for(&[("PEER1", &peer_fp)]))
            .unwrap();
        store.save_service_policy(&device_v1_policy("foo")).unwrap();
    }
    {
        let store = env.store(&paths_b);
        store
            .save_credentials(&credentials_for("@alice:example.org", "OTHER1"))
            .unwrap();
        store
            .save_approvals(&approvals_for(&[("PEER2", &peer2_fp)]))
            .unwrap();
    }
    let cancel_a = CancellationToken::new();
    let engine_a = Arc::new(RuntimeEngine::with_backends(
        LoopbackBackend::new(
            hub.clone(),
            loopback_identity("@alice:example.org", "ADMIN1", admin_key),
        ),
        LoopbackRtcBackend::new(hub.clone(), "ADMIN1"),
    ));
    let handle_a = spawn_engine_daemon(
        DaemonConfig::new(paths_a.clone()).unwrap(),
        engine_a,
        env.store(&paths_a),
        cancel_a.clone(),
    )
    .await;
    let mut client_a = ready_client(&paths_a).await;
    match client_a
        .call(IpcRequest::Listen {
            job: listen_request("foo", "127.0.0.1:4096", 100, 500, 2_000),
        })
        .await
        .unwrap()
    {
        IpcResult::JobAccepted { .. } => {}
        other => panic!("expected accepted, got {other:?}"),
    }
    let _ = wait_for_job_state(&mut client_a, "listening").await;
    cancel_a.cancel();
    assert_eq!(handle_a.await.unwrap().unwrap().remaining_tasks, 0);

    // Files contain state only, never sessions or jobs.
    for entry in std::fs::read_dir(&paths_a.profile_state_dir).unwrap() {
        let name = entry.unwrap().file_name().to_string_lossy().into_owned();
        assert!(!name.contains("session") && !name.contains("job"), "{name}");
    }
    let stored = ProfileStateStore::open(&paths_a, Arc::new(FastKeyProvider)).unwrap();
    assert!(stored.load_credentials().unwrap().is_some());
    assert_eq!(stored.load_approvals().unwrap().approved_devices.len(), 1);
    assert_eq!(stored.load_service_policies().unwrap().policies.len(), 1);

    let cancel_a2 = CancellationToken::new();
    let engine_a2 = Arc::new(RuntimeEngine::with_backends(
        LoopbackBackend::new(
            hub.clone(),
            loopback_identity("@alice:example.org", "ADMIN1", admin_key),
        ),
        LoopbackRtcBackend::new(hub.clone(), "ADMIN1"),
    ));
    let handle_a2 = spawn_engine_daemon(
        DaemonConfig::new(paths_a.clone()).unwrap(),
        engine_a2,
        env.store(&paths_a),
        cancel_a2.clone(),
    )
    .await;
    let mut client_a2 = ready_client(&paths_a).await;
    assert!(status_jobs(&mut client_a2).await.is_empty());
    match client_a2.call(IpcRequest::Devices).await.unwrap() {
        IpcResult::Devices { devices } => {
            let peer1 = devices
                .iter()
                .find(|device| device.device_id == "PEER1")
                .unwrap();
            assert!(peer1.approved);
            let peer2 = devices
                .iter()
                .find(|device| device.device_id == "PEER2")
                .unwrap();
            assert!(!peer2.approved);
        }
        other => panic!("expected devices, got {other:?}"),
    }
    cancel_a2.cancel();
    assert_eq!(handle_a2.await.unwrap().unwrap().remaining_tasks, 0);

    // A second profile has separate credentials and approvals.
    let cancel_b = CancellationToken::new();
    let engine_b = Arc::new(RuntimeEngine::with_backends(
        LoopbackBackend::new(
            hub.clone(),
            loopback_identity("@alice:example.org", "OTHER1", other_key),
        ),
        LoopbackRtcBackend::new(hub.clone(), "OTHER1"),
    ));
    let handle_b = spawn_engine_daemon(
        DaemonConfig::new(paths_b.clone()).unwrap(),
        engine_b,
        env.store(&paths_b),
        cancel_b.clone(),
    )
    .await;
    let mut client_b = ready_client(&paths_b).await;
    match client_b.call(IpcRequest::Devices).await.unwrap() {
        IpcResult::Devices { devices } => {
            let peer2 = devices
                .iter()
                .find(|device| device.device_id == "PEER2")
                .unwrap();
            assert!(peer2.approved);
            let peer1 = devices
                .iter()
                .find(|device| device.device_id == "PEER1")
                .unwrap();
            assert!(!peer1.approved);
        }
        other => panic!("expected devices, got {other:?}"),
    }
    cancel_b.cancel();
    assert_eq!(handle_b.await.unwrap().unwrap().remaining_tasks, 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn restore_removes_reset_approver_derived_grant_on_disk_memory_and_backend() {
    use mxcat_runtime::store::{
        ApprovedDevice, ApproverRecord, DeviceTrustRecord, DeviceTrustState,
    };

    let env = EngineEnv::new("restore-derived");
    let hub = LoopbackHub::new();
    let user = "@alice:example.org";
    let listener_key = "curve-key-LISTENER1";
    let admin_key = "curve-key-ADMIN1";
    let derived_key = "test-fixture-derived";
    let keep_key = "test-fixture-keep";
    let approver_key = "curve-key-APPROVER2";
    hub.add_device(user, "LISTENER1", listener_key, Some("listener"), true);
    hub.add_device(user, "ADMIN1", admin_key, Some("admin"), true);
    hub.add_device(user, "DERIVED1", derived_key, Some("derived"), true);
    hub.add_device(user, "KEEP1", keep_key, Some("keep"), true);
    hub.add_device(user, "APPROVER2", approver_key, Some("approver"), true);
    let paths = env.paths("listener");
    {
        let store = env.store(&paths);
        store
            .save_credentials(&credentials_for(user, "LISTENER1"))
            .unwrap();
        store
            .save_device_trust(&DeviceTrustState {
                schema_version: 1,
                devices: vec![DeviceTrustRecord {
                    device_id: "ADMIN1".into(),
                    key: Some(admin_key.into()),
                    verified: false,
                    verification_reset: true,
                }],
            })
            .unwrap();
        store
            .save_approvals(&ApprovalState {
                schema_version: mxcat_runtime::APPROVALS_SCHEMA_VERSION,
                approved_devices: vec![
                    ApprovedDevice {
                        device_id: "DERIVED1".into(),
                        key_fingerprint: key_fingerprint(derived_key),
                        delegated_by: Some("ADMIN1".into()),
                        approved_at_ms: 10,
                    },
                    ApprovedDevice {
                        device_id: "KEEP1".into(),
                        key_fingerprint: key_fingerprint(keep_key),
                        delegated_by: None,
                        approved_at_ms: 10,
                    },
                    ApprovedDevice {
                        device_id: "APPROVER2".into(),
                        key_fingerprint: key_fingerprint(approver_key),
                        delegated_by: None,
                        approved_at_ms: 10,
                    },
                ],
                approvers: vec![
                    ApproverRecord {
                        device_id: "ADMIN1".into(),
                        key_fingerprint: key_fingerprint(admin_key),
                        granted_at_ms: 10,
                    },
                    ApproverRecord {
                        device_id: "APPROVER2".into(),
                        key_fingerprint: key_fingerprint(approver_key),
                        granted_at_ms: 10,
                    },
                ],
            })
            .unwrap();
    }
    let cancel = CancellationToken::new();
    let engine = Arc::new(RuntimeEngine::with_backends(
        LoopbackBackend::new(
            hub.clone(),
            loopback_identity(user, "LISTENER1", listener_key),
        ),
        LoopbackRtcBackend::new(hub.clone(), "LISTENER1"),
    ));
    let handle = spawn_engine_daemon(
        DaemonConfig::new(paths.clone()).unwrap(),
        engine,
        env.store(&paths),
        cancel.clone(),
    )
    .await;
    let mut client = ready_client(&paths).await;

    let disk = env.store(&paths).load_approvals().unwrap();
    assert_eq!(
        disk.approved_devices
            .iter()
            .map(|device| device.device_id.as_str())
            .collect::<Vec<_>>(),
        vec!["KEEP1", "APPROVER2"]
    );
    assert_eq!(
        disk.approvers
            .iter()
            .map(|approver| approver.device_id.as_str())
            .collect::<Vec<_>>(),
        vec!["APPROVER2"]
    );
    let synced = hub
        .approvals_synced_to("LISTENER1")
        .expect("restore synchronizes sanitized approvals");
    assert_eq!(
        synced
            .approved_devices
            .iter()
            .map(|device| device.device_id.as_str())
            .collect::<Vec<_>>(),
        vec!["KEEP1", "APPROVER2"]
    );
    assert_eq!(
        synced
            .approvers
            .iter()
            .map(|approver| approver.device_id.as_str())
            .collect::<Vec<_>>(),
        vec!["APPROVER2"]
    );
    assert!(
        env.store(&paths)
            .load_device_trust()
            .unwrap()
            .is_reset("ADMIN1")
    );
    match client.call(IpcRequest::Devices).await.unwrap() {
        IpcResult::Devices { devices } => {
            let derived = devices
                .iter()
                .find(|device| device.device_id == "DERIVED1")
                .expect("derived device listed");
            assert!(!derived.approved, "derived grant must be gone in memory");
            let keep = devices
                .iter()
                .find(|device| device.device_id == "KEEP1")
                .expect("keep device listed");
            assert!(keep.approved);
        }
        other => panic!("expected devices, got {other:?}"),
    }
    cancel.cancel();
    let report = handle.await.unwrap().unwrap();
    assert_eq!(report.remaining_tasks, 0);
    let _ = env;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn totp_policy_and_reserved_control_fail_closed() {
    let env = EngineEnv::new("policy");
    let hub = LoopbackHub::new();
    let key = "curve-key-ADMIN1";
    hub.add_device("@alice:example.org", "ADMIN1", key, None, true);
    let engine = RuntimeEngine::with_backends(
        LoopbackBackend::new(
            hub.clone(),
            loopback_identity("@alice:example.org", "ADMIN1", key),
        ),
        LoopbackRtcBackend::new(hub.clone(), "ADMIN1"),
    );
    let state = RestoredState {
        credentials: None,
        account_binding: None,
        approvals: ApprovalState::empty(),
        policies: ServicePolicyState {
            schema_version: 1,
            policies: vec![ServicePolicyRecord {
                schema_version: 1,
                service: "foo".into(),
                required_method: "totp-v1".into(),
                require_verified_device: true,
            }],
        },
        audit_log: mxcat_runtime::store::AuditLog::empty(),
        device_trust: mxcat_runtime::DeviceTrustState::empty(),
    };
    #[cfg(not(feature = "totp-v1"))]
    {
        let error = engine.restore(state).await.unwrap_err();
        assert_eq!(error.code, "AUTH_UNSUPPORTED");
        assert_eq!(error.exit_code(), 10);
    }
    #[cfg(feature = "totp-v1")]
    {
        engine
            .restore(state)
            .await
            .expect("feature-on TOTP policy restores");
    }

    assert_eq!(
        ControlMessage::decode(br#"{"type":"AUTH_CHALLENGE"}"#),
        Err(ControlError::ReservedAuthMessage)
    );
    assert_eq!(
        ControlMessage::decode(br#"{"type":"AUTH_RESPONSE"}"#),
        Err(ControlError::ReservedAuthMessage)
    );
    assert_eq!(
        ControlMessage::decode(br#"{"type":"UNKNOWN"}"#),
        Err(ControlError::UnknownType)
    );
    let _ = env;
}

#[test]
fn default_runtime_features_link_production_backends() {
    const {
        assert!(mxcat_matrix::PRODUCTION_MATRIX);
        assert!(mxcat_rtc::PRODUCTION_WEBRTC);
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn production_engine_without_live_session_fails_live_calls_cleanly() {
    let env = EngineEnv::new("production");
    let paths = env.paths("prod");
    {
        let store = env.store(&paths);
        store
            .save_credentials(&credentials_for("@alice:example.org", "PROD1"))
            .unwrap();
    }
    let engine = Arc::new(RuntimeEngine::production());
    let cancel = CancellationToken::new();
    let handle = spawn_engine_daemon(
        DaemonConfig::new(paths.clone()).unwrap(),
        engine,
        env.store(&paths),
        cancel.clone(),
    )
    .await;
    let mut client = ready_client(&paths).await;
    let error = client.call(IpcRequest::Devices).await.unwrap_err();
    assert_eq!(error.code, "MATRIX_BACKEND_UNAVAILABLE");
    assert_eq!(error.exit_code(), 7);
    match client
        .call(IpcRequest::Doctor {
            network: true,
            config_path: None,
        })
        .await
        .unwrap()
    {
        IpcResult::Doctor { checks, .. } => {
            let network = checks
                .iter()
                .find(|check| check.name == "network")
                .expect("network check");
            assert!(!network.ok);
            assert!(network.detail.contains("unavailable"));
        }
        other => panic!("expected doctor, got {other:?}"),
    }
    match client.call(IpcRequest::Logout).await.unwrap() {
        IpcResult::LoggedOut {
            remote_invalidation_incomplete,
        } => assert!(remote_invalidation_incomplete),
        other => panic!("expected logged out, got {other:?}"),
    }
    cancel.cancel();
    assert_eq!(handle.await.unwrap().unwrap().remaining_tasks, 0);
}
