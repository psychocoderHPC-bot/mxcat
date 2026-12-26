// SPDX-FileCopyrightText: 2026 mxcat contributors
// SPDX-License-Identifier: MPL-2.0

mod engine_common;

use std::sync::Arc;
use std::time::Duration;

use engine_common::*;
use mxcat_runtime::{
    ApprovalState, ApprovedDevice, ApproverRecord, DEFAULT_SUPPORTED_FEATURES, DaemonConfig,
    DaemonError, DaemonExitReport, FEATURE_FORWARDING_V1, FEATURE_VERIFY_SAS_V1,
    IPC_PROTOCOL_VERSION, IpcClient, IpcRequest, IpcResult, RequestFrame, RequestId, RuntimeEngine,
    SasEmojiInfo, VerificationCancelKind, VerificationStatus,
};
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;

const USER: &str = "@alice:example.org";
const OWN: &str = "MXCAT1";
const OWN_KEY: &str = "curve-key-MXCAT1";

struct VerifyEnv {
    env: EngineEnv,
    hub: Arc<LoopbackHub>,
    backend: Arc<LoopbackBackend>,
    engine: Arc<RuntimeEngine>,
    controlled: Option<Arc<ControlledStore>>,
    cancel: CancellationToken,
    handle: JoinHandle<Result<DaemonExitReport, DaemonError>>,
    client: IpcClient,
}

impl VerifyEnv {
    async fn new(label: &str, timeout: Duration) -> Self {
        Self::new_inner(label, timeout, false, |_| {}).await
    }

    async fn new_with<F>(label: &str, timeout: Duration, seed: F) -> Self
    where
        F: FnOnce(&dyn mxcat_runtime::StateStore),
    {
        Self::new_inner(label, timeout, false, seed).await
    }

    async fn new_controlled_with<F>(label: &str, timeout: Duration, seed: F) -> Self
    where
        F: FnOnce(&dyn mxcat_runtime::StateStore),
    {
        Self::new_inner(label, timeout, true, seed).await
    }

    async fn new_inner<F>(label: &str, timeout: Duration, controlled_store: bool, seed: F) -> Self
    where
        F: FnOnce(&dyn mxcat_runtime::StateStore),
    {
        let env = EngineEnv::new(label);
        let hub = LoopbackHub::new();
        hub.add_device(USER, OWN, OWN_KEY, Some("mxcat"), true);
        hub.add_device(
            USER,
            "ELEMENT1",
            "curve-key-ELEMENT1",
            Some("element"),
            true,
        );
        hub.add_device(
            USER,
            "ELEMENT2",
            "curve-key-ELEMENT2",
            Some("element2"),
            true,
        );
        hub.add_device(
            USER,
            "UNVERIFIED1",
            "curve-key-UNVERIFIED1",
            Some("new"),
            false,
        );
        hub.add_device(
            USER,
            "CROSSSIGNED1",
            "curve-key-CROSSSIGNED1",
            Some("element-current"),
            false,
        );
        hub.set_cross_signed_by_owner("CROSSSIGNED1", true);
        let paths = env.paths("verify");
        let base_store = {
            let store = env.store(&paths);
            store.save_credentials(&credentials_for(USER, OWN)).unwrap();
            seed(store.as_ref());
            store
        };
        let (store, controlled): (
            Arc<dyn mxcat_runtime::StateStore>,
            Option<Arc<ControlledStore>>,
        ) = if controlled_store {
            let controlled = ControlledStore::new(base_store);
            let store: Arc<dyn mxcat_runtime::StateStore> = controlled.clone();
            (store, Some(controlled))
        } else {
            (base_store, None)
        };
        let backend = LoopbackBackend::new(hub.clone(), loopback_identity(USER, OWN, OWN_KEY));
        let engine = Arc::new(RuntimeEngine::with_backends_verification_timeout(
            backend.clone(),
            LoopbackRtcBackend::new(hub.clone(), OWN),
            timeout,
        ));
        let cancel = CancellationToken::new();
        let handle = spawn_engine_daemon(
            DaemonConfig::new(paths.clone()).unwrap(),
            engine.clone(),
            store,
            cancel.clone(),
        )
        .await;
        let client = ready_client(&paths).await;
        Self {
            env,
            hub,
            backend,
            engine,
            controlled,
            cancel,
            handle,
            client,
        }
    }

    async fn shutdown(self) {
        let _keep = &self.env;
        self.cancel.cancel();
        let report = self.handle.await.unwrap().unwrap();
        assert_eq!(report.remaining_tasks, 0);
    }
}

async fn wait_for_prompt(client: &mut IpcClient, device: &str) -> (Vec<SasEmojiInfo>, Vec<u16>) {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    loop {
        match client
            .call(IpcRequest::VerifyPoll {
                device: device.to_owned(),
                include_symbols: true,
            })
            .await
        {
            Ok(IpcResult::VerifyPrompt {
                emojis, decimals, ..
            }) => return (emojis, decimals),
            Ok(IpcResult::VerifyWaiting { .. }) => {}
            Ok(other) => panic!("unexpected verification poll result: {other:?}"),
            Err(error) => panic!("verification poll failed: {error}"),
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "timed out waiting for SAS prompt"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

async fn wait_for_verify_error_ignoring_prompt(
    client: &mut IpcClient,
    device: &str,
) -> mxcat_runtime::IpcError {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    loop {
        match client
            .call(IpcRequest::VerifyPoll {
                device: device.to_owned(),
                include_symbols: false,
            })
            .await
        {
            Ok(IpcResult::VerifyWaiting { .. })
            | Ok(IpcResult::VerifyPromptReady { .. })
            | Ok(IpcResult::VerifyPrompt { .. }) => {}
            Ok(other) => panic!("unexpected verification poll result: {other:?}"),
            Err(error) => return error,
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "timed out waiting for verification poll error"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

async fn wait_for_poll_error(client: &mut IpcClient, device: &str) -> mxcat_runtime::IpcError {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    loop {
        match client
            .call(IpcRequest::VerifyPoll {
                device: device.to_owned(),
                include_symbols: true,
            })
            .await
        {
            Ok(IpcResult::VerifyWaiting { .. }) => {}
            Ok(other) => panic!("unexpected verification poll result: {other:?}"),
            Err(error) => return error,
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "timed out waiting for verification poll error"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn successful_sas_prompt_requires_explicit_confirm_and_refreshes_devices() {
    let mut runtime = VerifyEnv::new("verify-success", Duration::from_secs(30)).await;
    runtime.hub.script_verification_polls(
        "ELEMENT1",
        vec![
            VerificationStatus::Accepted,
            VerificationStatus::Prompt(sample_sas_prompt()),
        ],
    );
    let start = runtime
        .client
        .call(IpcRequest::Verify {
            device: "ELEMENT1".into(),
        })
        .await
        .unwrap();
    assert!(matches!(
        start,
        IpcResult::VerifyWaiting { ref state, .. } if state == "requested"
    ));
    let (emojis, decimals) = wait_for_prompt(&mut runtime.client, "ELEMENT1").await;
    assert_eq!(emojis.len(), 7);
    assert_eq!(emojis[0].symbol, "🐶");
    assert_eq!(emojis[6].description, "Elephant");
    assert_eq!(decimals, vec![12345, 54321, 11111]);
    assert_eq!(runtime.hub.verification_confirm_calls("ELEMENT1"), 0);
    assert_eq!(runtime.hub.verification_mismatch_calls("ELEMENT1"), 0);

    // The driver keeps polling the prompt; it must never auto-confirm.
    tokio::time::sleep(Duration::from_millis(150)).await;
    assert_eq!(runtime.hub.verification_confirm_calls("ELEMENT1"), 0);
    let ready = runtime
        .client
        .call(IpcRequest::VerifyPoll {
            device: "ELEMENT1".into(),
            include_symbols: false,
        })
        .await
        .unwrap();
    assert!(matches!(
        ready,
        IpcResult::VerifyPromptReady { ref device } if device == "ELEMENT1"
    ));

    let refreshes_before = runtime.hub.list_devices_calls();
    let response = runtime
        .client
        .call(IpcRequest::VerifyRespond {
            device: "ELEMENT1".into(),
            confirm: true,
        })
        .await
        .unwrap();
    assert!(matches!(
        response,
        IpcResult::VerifyCompleted { ref device } if device == "ELEMENT1"
    ));
    assert_eq!(runtime.hub.verification_confirm_calls("ELEMENT1"), 1);
    assert_eq!(runtime.hub.verification_mismatch_calls("ELEMENT1"), 0);
    assert!(
        runtime.hub.list_devices_calls() > refreshes_before,
        "device directory must be refreshed after verification completes"
    );
    let store = runtime.env.store(&runtime.env.paths("verify"));
    let trust = store.load_device_trust().unwrap();
    let record = trust.get("ELEMENT1").expect("persisted trust record");
    assert!(record.verified);
    assert!(!record.verification_reset);
    assert_eq!(runtime.hub.active_verification_count(), 0);
    let cleared = runtime
        .client
        .call(IpcRequest::VerifyPoll {
            device: "ELEMENT1".into(),
            include_symbols: false,
        })
        .await
        .expect_err("completed verification must clear the active entry");
    assert_eq!(cleared.code, "NOT_FOUND");
    runtime.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn blocked_mark_device_verified_releases_gate_and_rejects_stale_completion() {
    let mut runtime = VerifyEnv::new("verify-mark-gate", Duration::from_secs(30)).await;
    runtime.client.call(IpcRequest::Devices).await.unwrap();
    runtime
        .client
        .call(IpcRequest::Trust {
            device: "ELEMENT1".into(),
        })
        .await
        .expect("verified peer trusted");
    runtime.hub.script_verification_polls(
        "ELEMENT1",
        vec![
            VerificationStatus::Accepted,
            VerificationStatus::Prompt(sample_sas_prompt()),
        ],
    );
    let paths = runtime.env.paths("verify");
    let mut responder = ready_client(&paths).await;
    responder
        .call(IpcRequest::Verify {
            device: "ELEMENT1".into(),
        })
        .await
        .unwrap();
    let _ = wait_for_prompt(&mut responder, "ELEMENT1").await;

    let block = runtime.hub.block_next_mark_device_verified("ELEMENT1");
    let response_task = tokio::spawn(async move {
        responder
            .call(IpcRequest::VerifyRespond {
                device: "ELEMENT1".into(),
                confirm: true,
            })
            .await
    });
    assert!(
        block.wait_entered(Duration::from_secs(3)).await,
        "verification completion must pause inside backend mark_device_verified"
    );

    // The approval gate must be available while the backend mark is blocked.
    let devices = tokio::time::timeout(
        Duration::from_secs(3),
        runtime.client.call(IpcRequest::Devices),
    )
    .await
    .expect("Devices must not stall behind mark_device_verified")
    .expect("Devices must complete while mark_device_verified is blocked");
    assert!(matches!(devices, IpcResult::Devices { .. }));

    // A concurrent trust revocation must commit while the backend mark is
    // still blocked, and the stale completion must fail closed after release.
    runtime.hub.deliver_sync_control(
        OWN,
        mxcat_runtime::SyncControl::TrustChanged {
            revoked_devices: vec!["ELEMENT1".into()],
            changed_devices: Vec::new(),
        },
    );
    let store = runtime.env.store(&paths);
    let hub = runtime.hub.clone();
    wait_until(Duration::from_secs(3), || {
        let store = store.clone();
        let hub = hub.clone();
        async move {
            let approvals_revoked = store.load_approvals().is_ok_and(|approvals| {
                approvals
                    .approved_devices
                    .iter()
                    .all(|device| device.device_id != "ELEMENT1")
            });
            let trust_reset = store.load_device_trust().is_ok_and(|trust| {
                trust
                    .get("ELEMENT1")
                    .is_some_and(|record| record.verification_reset && !record.verified)
            });
            let backend_revoked = hub.approvals_synced_to(OWN).is_some_and(|approvals| {
                approvals
                    .approved_devices
                    .iter()
                    .all(|device| device.device_id != "ELEMENT1")
            });
            approvals_revoked && trust_reset && backend_revoked
        }
    })
    .await;

    block.release();
    let error = response_task
        .await
        .unwrap()
        .expect_err("stale verification completion must fail closed");
    assert_eq!(error.code, "TRUST_REQUIRED");
    let approvals = store.load_approvals().unwrap();
    assert!(
        approvals
            .approved_devices
            .iter()
            .all(|device| device.device_id != "ELEMENT1"),
        "stale completion must not restore approval"
    );
    let trust = store.load_device_trust().unwrap();
    let record = trust.get("ELEMENT1").expect("trust record retained");
    assert!(
        record.verification_reset && !record.verified,
        "stale completion must not clear the revocation reset"
    );
    assert_eq!(
        runtime.hub.device_verified("ELEMENT1"),
        Some(false),
        "stale completion must roll back backend verification"
    );
    match runtime.client.call(IpcRequest::Devices).await.unwrap() {
        IpcResult::Devices { devices } => {
            let peer = devices
                .iter()
                .find(|device| device.device_id == "ELEMENT1")
                .expect("peer listed");
            assert!(!peer.verified);
            assert!(!peer.approved);
        }
        other => panic!("unexpected devices result: {other:?}"),
    }
    runtime.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn poisoned_gate_after_mark_rolls_back_backend_verification() {
    let mut runtime = VerifyEnv::new("verify-mark-poison", Duration::from_secs(30)).await;
    runtime.client.call(IpcRequest::Devices).await.unwrap();
    runtime
        .client
        .call(IpcRequest::Trust {
            device: "ELEMENT1".into(),
        })
        .await
        .expect("verified peer trusted");
    runtime.hub.script_verification_polls(
        "ELEMENT1",
        vec![
            VerificationStatus::Accepted,
            VerificationStatus::Prompt(sample_sas_prompt()),
        ],
    );
    let paths = runtime.env.paths("verify");
    let mut responder = ready_client(&paths).await;
    responder
        .call(IpcRequest::Verify {
            device: "ELEMENT1".into(),
        })
        .await
        .unwrap();
    let _ = wait_for_prompt(&mut responder, "ELEMENT1").await;

    let block = runtime.hub.block_next_mark_device_verified("ELEMENT1");
    let response_task = tokio::spawn(async move {
        responder
            .call(IpcRequest::VerifyRespond {
                device: "ELEMENT1".into(),
                confirm: true,
            })
            .await
    });
    assert!(
        block.wait_entered(Duration::from_secs(3)).await,
        "verification completion must pause inside backend mark_device_verified"
    );

    runtime.hub.set_fail_approval_sync(OWN, true);
    runtime.hub.deliver_sync_control(
        OWN,
        mxcat_runtime::SyncControl::TrustChanged {
            revoked_devices: vec!["ELEMENT1".into()],
            changed_devices: Vec::new(),
        },
    );
    let store = runtime.env.store(&paths);
    wait_until(Duration::from_secs(3), || {
        let store = store.clone();
        async move {
            store.load_approvals().is_err_and(|error| {
                matches!(error, mxcat_runtime::StoreError::ApprovalStatePoisoned(_))
            })
        }
    })
    .await;

    block.release();
    let error = response_task
        .await
        .unwrap()
        .expect_err("completion must fail closed after the approval gate is poisoned");
    assert_eq!(error.code, "STORAGE_FAILURE");
    assert_eq!(
        runtime.hub.device_verified("ELEMENT1"),
        Some(false),
        "poisoned gate lock after mark must roll back backend verification"
    );
    let trust = store.load_device_trust().unwrap();
    let record = trust.get("ELEMENT1").expect("trust record retained");
    assert!(
        record.verification_reset && !record.verified,
        "poisoned completion must not restore local trust"
    );
    runtime.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn rollback_skips_replaced_backend_live_session() {
    let mut runtime = VerifyEnv::new("verify-mark-session-change", Duration::from_secs(30)).await;
    runtime.client.call(IpcRequest::Devices).await.unwrap();
    runtime
        .client
        .call(IpcRequest::Trust {
            device: "ELEMENT1".into(),
        })
        .await
        .expect("verified peer trusted");
    runtime.hub.script_verification_polls(
        "ELEMENT1",
        vec![
            VerificationStatus::Accepted,
            VerificationStatus::Prompt(sample_sas_prompt()),
        ],
    );
    let paths = runtime.env.paths("verify");
    let mut responder = ready_client(&paths).await;
    responder
        .call(IpcRequest::Verify {
            device: "ELEMENT1".into(),
        })
        .await
        .unwrap();
    let _ = wait_for_prompt(&mut responder, "ELEMENT1").await;

    let block = runtime.hub.block_next_mark_device_verified("ELEMENT1");
    let response_task = tokio::spawn(async move {
        responder
            .call(IpcRequest::VerifyRespond {
                device: "ELEMENT1".into(),
                confirm: true,
            })
            .await
    });
    assert!(
        block.wait_entered(Duration::from_secs(3)).await,
        "verification completion must pause inside backend mark_device_verified"
    );

    let replacement_generation = runtime.backend.bump_session_generation();
    assert!(replacement_generation > 0);
    runtime.hub.deliver_sync_control(
        OWN,
        mxcat_runtime::SyncControl::TrustChanged {
            revoked_devices: vec!["ELEMENT1".into()],
            changed_devices: Vec::new(),
        },
    );
    let store = runtime.env.store(&paths);
    let hub = runtime.hub.clone();
    wait_until(Duration::from_secs(3), || {
        let store = store.clone();
        let hub = hub.clone();
        async move {
            let approvals_revoked = store.load_approvals().is_ok_and(|approvals| {
                approvals
                    .approved_devices
                    .iter()
                    .all(|device| device.device_id != "ELEMENT1")
            });
            let trust_reset = store.load_device_trust().is_ok_and(|trust| {
                trust
                    .get("ELEMENT1")
                    .is_some_and(|record| record.verification_reset && !record.verified)
            });
            let backend_revoked = hub.approvals_synced_to(OWN).is_some_and(|approvals| {
                approvals
                    .approved_devices
                    .iter()
                    .all(|device| device.device_id != "ELEMENT1")
            });
            approvals_revoked && trust_reset && backend_revoked
        }
    })
    .await;

    block.release();
    let error = response_task
        .await
        .unwrap()
        .expect_err("stale verification completion must fail closed");
    assert_eq!(error.code, "TRUST_REQUIRED");
    assert_eq!(
        runtime.hub.device_verified("ELEMENT1"),
        Some(true),
        "rollback must not mutate verification state through a replaced live session"
    );
    runtime.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn explicit_sas_verification_clears_reset_and_persists() {
    let mut runtime = VerifyEnv::new("verify-explicit-reset", Duration::from_secs(30)).await;
    let rotated_key = "curve-key-ELEMENT1-rotated";
    let rotated_fp = key_fingerprint(rotated_key);
    // Initial sync records the original key and verified state.
    runtime.client.call(IpcRequest::Devices).await.unwrap();
    runtime.hub.set_device_key("ELEMENT1", rotated_key, true);
    match runtime.client.call(IpcRequest::Devices).await.unwrap() {
        IpcResult::Devices { devices } => {
            let peer = devices
                .iter()
                .find(|device| device.device_id == "ELEMENT1")
                .expect("rotated device listed");
            assert_eq!(
                peer.fingerprint.as_deref(),
                Some(short_key_fingerprint(rotated_key).as_str())
            );
        }
        other => panic!("unexpected devices result: {other:?}"),
    }
    let trust_error = runtime
        .client
        .call(IpcRequest::Trust {
            device: "ELEMENT1".into(),
        })
        .await
        .expect_err("key rotation must require fresh verification before trust");
    assert_eq!(trust_error.code, "TRUST_REQUIRED");
    let store = runtime.env.store(&runtime.env.paths("verify"));
    assert!(
        store.load_device_trust().unwrap().is_reset("ELEMENT1"),
        "key rotation must persist Reset"
    );

    runtime.hub.script_verification_polls(
        "ELEMENT1",
        vec![
            VerificationStatus::Accepted,
            VerificationStatus::Prompt(sample_sas_prompt()),
        ],
    );
    runtime
        .client
        .call(IpcRequest::Verify {
            device: "ELEMENT1".into(),
        })
        .await
        .unwrap();
    let _ = wait_for_prompt(&mut runtime.client, "ELEMENT1").await;
    let response = runtime
        .client
        .call(IpcRequest::VerifyRespond {
            device: "ELEMENT1".into(),
            confirm: true,
        })
        .await
        .unwrap();
    assert!(matches!(
        response,
        IpcResult::VerifyCompleted { ref device } if device == "ELEMENT1"
    ));
    let trust_state = store.load_device_trust().unwrap();
    let record = trust_state.get("ELEMENT1").expect("persisted trust record");
    assert!(record.verified);
    assert!(!record.verification_reset);
    assert_eq!(record.key.as_deref(), Some(rotated_key));
    runtime
        .client
        .call(IpcRequest::Trust {
            device: "ELEMENT1".into(),
        })
        .await
        .expect("explicit verification must allow local trust");
    let approvals = store.load_approvals().unwrap();
    assert!(
        approvals.approved_devices.iter().any(|device| {
            device.device_id == "ELEMENT1" && device.key_fingerprint == rotated_fp
        })
    );
    runtime.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_trust_reset_during_sas_rejects_and_keeps_reset_without_backend_mark() {
    let mut runtime =
        VerifyEnv::new("verify-concurrent-trust-reset", Duration::from_secs(30)).await;
    let rotated_key = "curve-key-ELEMENT1-rotated-during-flow";
    runtime.client.call(IpcRequest::Devices).await.unwrap();
    runtime.hub.set_device_key("ELEMENT1", rotated_key, true);
    runtime.client.call(IpcRequest::Devices).await.unwrap();
    let store = runtime.env.store(&runtime.env.paths("verify"));
    assert!(
        store.load_device_trust().unwrap().is_reset("ELEMENT1"),
        "key rotation must establish an existing Reset at flow start"
    );

    runtime.hub.script_verification_polls(
        "ELEMENT1",
        vec![
            VerificationStatus::Accepted,
            VerificationStatus::Prompt(sample_sas_prompt()),
        ],
    );
    runtime
        .client
        .call(IpcRequest::Verify {
            device: "ELEMENT1".into(),
        })
        .await
        .unwrap();
    let _ = wait_for_prompt(&mut runtime.client, "ELEMENT1").await;

    // Reset already existed when the flow started. A later trust loss/reset
    // for the same device key happens while that live SAS flow is watching it.
    runtime.hub.set_verified("ELEMENT1", false);
    assert_eq!(runtime.hub.device_verified("ELEMENT1"), Some(false));
    let error = runtime
        .client
        .call(IpcRequest::VerifyRespond {
            device: "ELEMENT1".into(),
            confirm: true,
        })
        .await
        .expect_err("trust reset during a live SAS flow must reject completion");
    assert_eq!(error.code, "TRUST_REQUIRED");
    assert_eq!(
        runtime.hub.device_verified("ELEMENT1"),
        Some(false),
        "rejected completion must not mark the backend directory verified"
    );

    let trust = store.load_device_trust().unwrap();
    let record = trust.get("ELEMENT1").expect("persisted trust record");
    assert!(
        record.verification_reset,
        "concurrent Reset must be retained"
    );
    assert!(!record.verified);
    assert_eq!(record.key.as_deref(), Some(rotated_key));
    runtime.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn cross_signed_unverified_target_starts_sas_without_auto_confirm_or_access() {
    let mut runtime = VerifyEnv::new("verify-cross-signed", Duration::from_secs(30)).await;
    runtime.hub.script_verification_polls(
        "CROSSSIGNED1",
        vec![
            VerificationStatus::Accepted,
            VerificationStatus::Prompt(sample_sas_prompt()),
        ],
    );
    let start = runtime
        .client
        .call(IpcRequest::Verify {
            device: "CROSSSIGNED1".into(),
        })
        .await
        .unwrap();
    assert!(matches!(
        start,
        IpcResult::VerifyWaiting { ref state, .. } if state == "requested"
    ));
    let (emojis, _decimals) = wait_for_prompt(&mut runtime.client, "CROSSSIGNED1").await;
    assert_eq!(emojis.len(), 7);

    // The SAS prompt must never auto-confirm and must not grant approval.
    tokio::time::sleep(Duration::from_millis(150)).await;
    assert_eq!(runtime.hub.verification_confirm_calls("CROSSSIGNED1"), 0);
    assert_eq!(runtime.hub.verification_mismatch_calls("CROSSSIGNED1"), 0);
    match runtime.client.call(IpcRequest::Devices).await.unwrap() {
        IpcResult::Devices { devices } => {
            let device = devices
                .into_iter()
                .find(|device| device.device_id == "CROSSSIGNED1")
                .expect("cross-signed device listed");
            assert!(!device.verified);
            assert!(!device.approved);
        }
        other => panic!("unexpected devices result: {other:?}"),
    }

    // Once SAS succeeds, the refreshed directory reports verification while
    // local mxcat approval still requires an explicit trust decision.
    runtime.hub.set_verified("CROSSSIGNED1", true);
    let response = runtime
        .client
        .call(IpcRequest::VerifyRespond {
            device: "CROSSSIGNED1".into(),
            confirm: true,
        })
        .await
        .unwrap();
    assert!(matches!(
        response,
        IpcResult::VerifyCompleted { ref device } if device == "CROSSSIGNED1"
    ));
    assert_eq!(runtime.hub.verification_confirm_calls("CROSSSIGNED1"), 1);
    assert_eq!(runtime.hub.verification_mismatch_calls("CROSSSIGNED1"), 0);
    match runtime.client.call(IpcRequest::Devices).await.unwrap() {
        IpcResult::Devices { devices } => {
            let device = devices
                .into_iter()
                .find(|device| device.device_id == "CROSSSIGNED1")
                .expect("cross-signed device listed");
            assert!(device.verified);
            assert!(!device.approved);
        }
        other => panic!("unexpected devices result: {other:?}"),
    }
    runtime.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn mismatch_rejects_and_cancels_without_confirming() {
    let mut runtime = VerifyEnv::new("verify-mismatch", Duration::from_secs(30)).await;
    runtime.hub.script_verification_polls(
        "ELEMENT1",
        vec![VerificationStatus::Prompt(sample_sas_prompt())],
    );
    runtime
        .client
        .call(IpcRequest::Verify {
            device: "ELEMENT1".into(),
        })
        .await
        .unwrap();
    let _ = wait_for_prompt(&mut runtime.client, "ELEMENT1").await;
    let error = runtime
        .client
        .call(IpcRequest::VerifyRespond {
            device: "ELEMENT1".into(),
            confirm: false,
        })
        .await
        .expect_err("mismatch must fail");
    assert_eq!(error.code, "VERIFICATION_MISMATCH");
    assert_eq!(error.exit_code(), 10);
    assert_eq!(runtime.hub.verification_mismatch_calls("ELEMENT1"), 1);
    assert_eq!(runtime.hub.verification_confirm_calls("ELEMENT1"), 0);
    runtime.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn approved_peer_sas_mismatch_revokes_approval_and_persists_reset() {
    let mut runtime = VerifyEnv::new("verify-mismatch-approved", Duration::from_secs(30)).await;
    runtime.client.call(IpcRequest::Devices).await.unwrap();
    runtime
        .client
        .call(IpcRequest::Trust {
            device: "ELEMENT1".into(),
        })
        .await
        .expect("verified peer trusted");
    let store = runtime.env.store(&runtime.env.paths("verify"));
    assert!(
        store
            .load_approvals()
            .unwrap()
            .approved_devices
            .iter()
            .any(|device| device.device_id == "ELEMENT1")
    );

    runtime.hub.script_verification_polls(
        "ELEMENT1",
        vec![VerificationStatus::Prompt(sample_sas_prompt())],
    );
    runtime
        .client
        .call(IpcRequest::Verify {
            device: "ELEMENT1".into(),
        })
        .await
        .unwrap();
    let _ = wait_for_prompt(&mut runtime.client, "ELEMENT1").await;
    let error = runtime
        .client
        .call(IpcRequest::VerifyRespond {
            device: "ELEMENT1".into(),
            confirm: false,
        })
        .await
        .expect_err("mismatch must fail");
    assert_eq!(error.code, "VERIFICATION_MISMATCH");
    assert_eq!(error.exit_code(), 10);

    let approvals = store.load_approvals().unwrap();
    assert!(
        approvals
            .approved_devices
            .iter()
            .all(|device| device.device_id != "ELEMENT1"),
        "failed SAS must remove local approval"
    );
    let trust = store.load_device_trust().unwrap();
    let record = trust.get("ELEMENT1").expect("persisted trust record");
    assert!(record.verification_reset);
    assert!(!record.verified);

    match runtime.client.call(IpcRequest::Devices).await.unwrap() {
        IpcResult::Devices { devices } => {
            let peer = devices
                .iter()
                .find(|device| device.device_id == "ELEMENT1")
                .expect("peer listed");
            assert!(!peer.approved, "failed SAS must not preserve approval");
        }
        other => panic!("unexpected devices result: {other:?}"),
    }
    let trust_error = runtime
        .client
        .call(IpcRequest::Trust {
            device: "ELEMENT1".into(),
        })
        .await
        .expect_err("reset peer requires fresh verification");
    assert_eq!(trust_error.code, "TRUST_REQUIRED");

    let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
    loop {
        let synced = runtime
            .hub
            .approvals_synced_to(OWN)
            .is_some_and(|approvals| {
                approvals
                    .approved_devices
                    .iter()
                    .all(|device| device.device_id != "ELEMENT1")
            });
        if synced {
            break;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "approval removal must sync to the backend"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    runtime.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn remote_cancel_denied_and_timeout_are_propagated() {
    let mut runtime = VerifyEnv::new("verify-cancel", Duration::from_secs(30)).await;
    runtime.hub.script_verification_polls(
        "ELEMENT1",
        vec![VerificationStatus::Cancelled {
            kind: VerificationCancelKind::Denied,
            reason: "denied by the other device".into(),
        }],
    );
    runtime
        .client
        .call(IpcRequest::Verify {
            device: "ELEMENT1".into(),
        })
        .await
        .unwrap();
    let error = wait_for_poll_error(&mut runtime.client, "ELEMENT1").await;
    assert_eq!(error.code, "VERIFICATION_DENIED");
    assert_eq!(error.exit_code(), 10);
    assert_eq!(runtime.hub.verification_confirm_calls("ELEMENT1"), 0);

    runtime.hub.script_verification_polls(
        "ELEMENT2",
        vec![VerificationStatus::Cancelled {
            kind: VerificationCancelKind::User,
            reason: "cancelled by the other device".into(),
        }],
    );
    runtime
        .client
        .call(IpcRequest::Verify {
            device: "ELEMENT2".into(),
        })
        .await
        .unwrap();
    let error = wait_for_poll_error(&mut runtime.client, "ELEMENT2").await;
    assert_eq!(error.code, "VERIFICATION_CANCELLED");
    assert_eq!(error.exit_code(), 10);
    runtime.shutdown().await;

    let mut timeout_runtime = VerifyEnv::new("verify-timeout", Duration::from_millis(150)).await;
    timeout_runtime
        .client
        .call(IpcRequest::Verify {
            device: "ELEMENT1".into(),
        })
        .await
        .unwrap();
    let error = wait_for_poll_error(&mut timeout_runtime.client, "ELEMENT1").await;
    assert_eq!(error.code, "VERIFICATION_TIMEOUT");
    assert_eq!(error.exit_code(), 7);
    let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
    while timeout_runtime.hub.verification_cancel_calls("ELEMENT1") == 0 {
        assert!(
            tokio::time::Instant::now() < deadline,
            "timeout must cancel the backend verification"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    timeout_runtime.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn explicit_cancel_command_stops_active_verification() {
    let mut runtime = VerifyEnv::new("verify-cancel-command", Duration::from_secs(30)).await;
    runtime
        .hub
        .script_verification_polls("ELEMENT1", vec![VerificationStatus::Accepted]);
    runtime
        .client
        .call(IpcRequest::Verify {
            device: "ELEMENT1".into(),
        })
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(120)).await;
    let cancelled = runtime
        .client
        .call(IpcRequest::VerifyCancel {
            device: "ELEMENT1".into(),
        })
        .await
        .unwrap();
    assert!(matches!(
        cancelled,
        IpcResult::VerifyCancelled { ref device } if device == "ELEMENT1"
    ));
    let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
    while runtime.hub.verification_cancel_calls("ELEMENT1") == 0 {
        assert!(
            tokio::time::Instant::now() < deadline,
            "cancel command must cancel the backend verification"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert_eq!(runtime.hub.verification_confirm_calls("ELEMENT1"), 0);
    assert_eq!(runtime.hub.verification_mismatch_calls("ELEMENT1"), 0);
    runtime.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn prompt_state_cancel_and_disconnect_cancel_backend() {
    let mut runtime = VerifyEnv::new("verify-prompt-cancel", Duration::from_secs(30)).await;
    runtime.hub.script_verification_polls(
        "ELEMENT1",
        vec![VerificationStatus::Prompt(sample_sas_prompt())],
    );
    runtime
        .client
        .call(IpcRequest::Verify {
            device: "ELEMENT1".into(),
        })
        .await
        .unwrap();
    let (emojis, _) = wait_for_prompt(&mut runtime.client, "ELEMENT1").await;
    assert_eq!(emojis.len(), 7);
    let cancelled = runtime
        .client
        .call(IpcRequest::VerifyCancel {
            device: "ELEMENT1".into(),
        })
        .await
        .unwrap();
    assert!(matches!(
        cancelled,
        IpcResult::VerifyCancelled { ref device } if device == "ELEMENT1"
    ));
    let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
    while runtime.hub.verification_cancel_calls("ELEMENT1") == 0 {
        assert!(
            tokio::time::Instant::now() < deadline,
            "prompt-state cancel must cancel the backend verification"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert_eq!(runtime.hub.verification_confirm_calls("ELEMENT1"), 0);
    assert_eq!(runtime.hub.verification_mismatch_calls("ELEMENT1"), 0);
    assert_eq!(runtime.hub.active_verification_count(), 0);
    let cleared = runtime
        .client
        .call(IpcRequest::VerifyPoll {
            device: "ELEMENT1".into(),
            include_symbols: false,
        })
        .await
        .expect_err("cancelled prompt-state verification must clear the active entry");
    assert_eq!(cleared.code, "NOT_FOUND");
    runtime.shutdown().await;

    let VerifyEnv {
        env,
        hub,
        backend: _,
        engine: _,
        controlled: _,
        cancel,
        handle,
        mut client,
    } = VerifyEnv::new("verify-prompt-disconnect", Duration::from_secs(30)).await;
    hub.script_verification_polls(
        "ELEMENT1",
        vec![VerificationStatus::Prompt(sample_sas_prompt())],
    );
    client
        .call(IpcRequest::Verify {
            device: "ELEMENT1".into(),
        })
        .await
        .unwrap();
    let _ = wait_for_prompt(&mut client, "ELEMENT1").await;
    drop(client);
    let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    while hub.verification_cancel_calls("ELEMENT1") == 0 {
        assert!(
            tokio::time::Instant::now() < deadline,
            "prompt-state disconnect must cancel the backend verification"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert_eq!(hub.verification_confirm_calls("ELEMENT1"), 0);
    assert_eq!(hub.verification_mismatch_calls("ELEMENT1"), 0);
    assert_eq!(hub.active_verification_count(), 0);
    let _keep = &env;
    cancel.cancel();
    let report = handle.await.unwrap().unwrap();
    assert_eq!(report.remaining_tasks, 0);
    assert!(!report.shutdown_timed_out);
    assert!(report.socket_removed);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn prompt_state_timeout_cancels_backend() {
    let mut runtime = VerifyEnv::new("verify-prompt-timeout", Duration::from_millis(500)).await;
    runtime.hub.script_verification_polls(
        "ELEMENT1",
        vec![VerificationStatus::Prompt(sample_sas_prompt())],
    );
    runtime
        .client
        .call(IpcRequest::Verify {
            device: "ELEMENT1".into(),
        })
        .await
        .unwrap();
    let (emojis, _) = wait_for_prompt(&mut runtime.client, "ELEMENT1").await;
    assert_eq!(emojis.len(), 7);
    let error = wait_for_verify_error_ignoring_prompt(&mut runtime.client, "ELEMENT1").await;
    assert_eq!(error.code, "VERIFICATION_TIMEOUT");
    assert_eq!(error.exit_code(), 7);
    let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
    while runtime.hub.verification_cancel_calls("ELEMENT1") == 0 {
        assert!(
            tokio::time::Instant::now() < deadline,
            "prompt-state timeout must cancel the backend verification"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert_eq!(runtime.hub.verification_confirm_calls("ELEMENT1"), 0);
    assert_eq!(runtime.hub.verification_mismatch_calls("ELEMENT1"), 0);
    assert_eq!(runtime.hub.active_verification_count(), 0);
    runtime.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn wrong_device_verify_respond_cancel_and_poll_are_rejected_without_affecting_active_flow() {
    let mut runtime = VerifyEnv::new("verify-wrong-device-control", Duration::from_secs(30)).await;
    runtime.hub.script_verification_polls(
        "ELEMENT1",
        vec![VerificationStatus::Prompt(sample_sas_prompt())],
    );
    runtime
        .client
        .call(IpcRequest::Verify {
            device: "ELEMENT1".into(),
        })
        .await
        .unwrap();
    let _ = wait_for_prompt(&mut runtime.client, "ELEMENT1").await;

    let error = runtime
        .client
        .call(IpcRequest::VerifyPoll {
            device: "ELEMENT2".into(),
            include_symbols: true,
        })
        .await
        .expect_err("wrong-device poll must be rejected");
    assert_eq!(error.code, "INVALID_REQUEST");
    assert_eq!(error.exit_code(), 2);

    let error = runtime
        .client
        .call(IpcRequest::VerifyCancel {
            device: "ELEMENT2".into(),
        })
        .await
        .expect_err("wrong-device cancel must be rejected");
    assert_eq!(error.code, "INVALID_REQUEST");
    assert_eq!(error.exit_code(), 2);
    assert_eq!(runtime.hub.verification_cancel_calls("ELEMENT1"), 0);
    assert_eq!(runtime.hub.active_verification_count(), 1);

    let error = runtime
        .client
        .call(IpcRequest::VerifyRespond {
            device: "ELEMENT2".into(),
            confirm: true,
        })
        .await
        .expect_err("wrong-device respond must be rejected");
    assert_eq!(error.code, "INVALID_REQUEST");
    assert_eq!(error.exit_code(), 2);
    assert_eq!(runtime.hub.verification_confirm_calls("ELEMENT1"), 0);
    assert_eq!(runtime.hub.verification_confirm_calls("ELEMENT2"), 0);
    assert_eq!(runtime.hub.verification_mismatch_calls("ELEMENT1"), 0);
    assert_eq!(runtime.hub.verification_cancel_calls("ELEMENT1"), 0);
    assert_eq!(runtime.hub.active_verification_count(), 1);

    let _ = wait_for_prompt(&mut runtime.client, "ELEMENT1").await;
    let response = runtime
        .client
        .call(IpcRequest::VerifyRespond {
            device: "ELEMENT1".into(),
            confirm: true,
        })
        .await
        .expect("correct-device confirm must still complete");
    assert!(matches!(
        response,
        IpcResult::VerifyCompleted { ref device } if device == "ELEMENT1"
    ));
    assert_eq!(runtime.hub.verification_confirm_calls("ELEMENT1"), 1);
    assert_eq!(runtime.hub.active_verification_count(), 0);
    runtime.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn pre_prompt_confirm_true_is_rejected_without_retiring_active_flow() {
    let mut runtime = VerifyEnv::new("verify-pre-prompt-confirm", Duration::from_secs(30)).await;
    runtime
        .hub
        .script_verification_polls("ELEMENT1", vec![VerificationStatus::Accepted]);
    runtime
        .client
        .call(IpcRequest::Verify {
            device: "ELEMENT1".into(),
        })
        .await
        .unwrap();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
    while !matches!(
        runtime.hub.verification_status_for("ELEMENT1"),
        Some(VerificationStatus::Accepted)
    ) {
        assert!(
            tokio::time::Instant::now() < deadline,
            "verification did not reach the pre-prompt accepted state"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    let error = runtime
        .client
        .call(IpcRequest::VerifyRespond {
            device: "ELEMENT1".into(),
            confirm: true,
        })
        .await
        .expect_err("confirm before SAS prompt must be rejected");
    assert_eq!(error.code, "VERIFICATION_UNSUPPORTED");
    assert_eq!(error.exit_code(), 10);
    assert_eq!(runtime.hub.verification_confirm_calls("ELEMENT1"), 0);
    assert_eq!(runtime.hub.verification_mismatch_calls("ELEMENT1"), 0);
    assert_eq!(runtime.hub.verification_cancel_calls("ELEMENT1"), 0);
    assert_eq!(runtime.hub.active_verification_count(), 1);
    let still_waiting = runtime
        .client
        .call(IpcRequest::VerifyPoll {
            device: "ELEMENT1".into(),
            include_symbols: false,
        })
        .await
        .expect("rejected pre-prompt confirm must keep the active flow");
    assert!(
        matches!(still_waiting, IpcResult::VerifyWaiting { ref device, .. } if device == "ELEMENT1"),
        "unexpected poll result: {still_waiting:?}"
    );
    let cancelled = runtime
        .client
        .call(IpcRequest::VerifyCancel {
            device: "ELEMENT1".into(),
        })
        .await
        .unwrap();
    assert!(matches!(
        cancelled,
        IpcResult::VerifyCancelled { ref device } if device == "ELEMENT1"
    ));
    let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
    while runtime.hub.verification_cancel_calls("ELEMENT1") == 0 {
        assert!(
            tokio::time::Instant::now() < deadline,
            "cleanup cancel must cancel the backend verification"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert_eq!(runtime.hub.active_verification_count(), 0);
    runtime.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn wrong_device_unsupported_and_denied_start_map_to_stable_errors() {
    let mut runtime = VerifyEnv::new("verify-errors", Duration::from_secs(30)).await;
    let unknown = runtime
        .client
        .call(IpcRequest::Verify {
            device: "UNKNOWN".into(),
        })
        .await
        .expect_err("unknown device");
    assert_eq!(unknown.code, "NOT_FOUND");
    assert_eq!(unknown.exit_code(), 2);

    let own = runtime
        .client
        .call(IpcRequest::Verify { device: OWN.into() })
        .await
        .expect_err("own device");
    assert_eq!(own.code, "INVALID_REQUEST");
    assert_eq!(own.exit_code(), 2);

    let unverified = runtime
        .client
        .call(IpcRequest::Verify {
            device: "UNVERIFIED1".into(),
        })
        .await
        .expect_err("unverified target");
    assert_eq!(unverified.code, "VERIFICATION_DENIED");
    assert_eq!(unverified.exit_code(), 10);

    runtime.hub.set_verification_start_error(
        "ELEMENT1",
        LoopbackVerificationStartError::Unsupported("SAS unsupported".into()),
    );
    let unsupported = runtime
        .client
        .call(IpcRequest::Verify {
            device: "ELEMENT1".into(),
        })
        .await
        .expect_err("unsupported");
    assert_eq!(unsupported.code, "VERIFICATION_UNSUPPORTED");
    assert_eq!(unsupported.exit_code(), 10);

    runtime.hub.set_verification_start_error(
        "ELEMENT2",
        LoopbackVerificationStartError::Denied("request denied".into()),
    );
    let denied = runtime
        .client
        .call(IpcRequest::Verify {
            device: "ELEMENT2".into(),
        })
        .await
        .expect_err("denied");
    assert_eq!(denied.code, "VERIFICATION_DENIED");
    assert_eq!(denied.exit_code(), 10);
    runtime.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn client_disconnect_cancels_active_verification() {
    let VerifyEnv {
        env,
        hub,
        backend: _,
        engine: _,
        controlled: _,
        cancel,
        handle,
        mut client,
    } = VerifyEnv::new("verify-disconnect", Duration::from_secs(30)).await;
    hub.script_verification_polls("ELEMENT1", vec![VerificationStatus::Accepted]);
    client
        .call(IpcRequest::Verify {
            device: "ELEMENT1".into(),
        })
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(150)).await;
    assert_eq!(hub.verification_confirm_calls("ELEMENT1"), 0);
    drop(client);
    let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    while hub.verification_cancel_calls("ELEMENT1") == 0 {
        assert!(
            tokio::time::Instant::now() < deadline,
            "disconnect must cancel active verification"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let _keep = &env;
    cancel.cancel();
    let report = handle.await.unwrap().unwrap();
    assert_eq!(report.remaining_tasks, 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn gated_cancel_and_replacement_ignores_stale_driver_cancellation() {
    let mut runtime = VerifyEnv::new("verify-replace-cancel", Duration::from_secs(30)).await;
    runtime
        .hub
        .script_verification_polls("ELEMENT1", vec![VerificationStatus::Accepted]);
    runtime
        .client
        .call(IpcRequest::Verify {
            device: "ELEMENT1".into(),
        })
        .await
        .unwrap();
    let block = runtime.hub.block_next_verification_cancel("ELEMENT1");
    runtime
        .client
        .call(IpcRequest::VerifyCancel {
            device: "ELEMENT1".into(),
        })
        .await
        .unwrap();
    assert!(
        block.wait_entered(Duration::from_secs(3)).await,
        "old verification driver must reach backend cancellation"
    );

    runtime.hub.script_verification_polls(
        "ELEMENT2",
        vec![VerificationStatus::Prompt(sample_sas_prompt())],
    );
    runtime
        .client
        .call(IpcRequest::Verify {
            device: "ELEMENT2".into(),
        })
        .await
        .unwrap();
    let _ = wait_for_prompt(&mut runtime.client, "ELEMENT2").await;
    block.release();
    tokio::time::sleep(Duration::from_millis(200)).await;

    let ready = runtime
        .client
        .call(IpcRequest::VerifyPoll {
            device: "ELEMENT2".into(),
            include_symbols: false,
        })
        .await
        .unwrap();
    assert!(
        matches!(ready, IpcResult::VerifyPromptReady { ref device } if device == "ELEMENT2"),
        "stale cancellation must not fail the replacement flow: {ready:?}"
    );
    assert_eq!(runtime.hub.verification_cancel_calls("ELEMENT1"), 1);
    let response = runtime
        .client
        .call(IpcRequest::VerifyRespond {
            device: "ELEMENT2".into(),
            confirm: true,
        })
        .await
        .unwrap();
    assert!(matches!(
        response,
        IpcResult::VerifyCompleted { ref device } if device == "ELEMENT2"
    ));
    runtime.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn mismatch_backend_error_cancels_flow_and_clears_active_map() {
    let mut runtime = VerifyEnv::new("verify-mismatch-error", Duration::from_secs(30)).await;
    runtime.hub.script_verification_polls(
        "ELEMENT1",
        vec![VerificationStatus::Prompt(sample_sas_prompt())],
    );
    runtime
        .client
        .call(IpcRequest::Verify {
            device: "ELEMENT1".into(),
        })
        .await
        .unwrap();
    let _ = wait_for_prompt(&mut runtime.client, "ELEMENT1").await;
    runtime
        .hub
        .set_verification_mismatch_error("ELEMENT1", Some("injected mismatch failure"));
    let error = runtime
        .client
        .call(IpcRequest::VerifyRespond {
            device: "ELEMENT1".into(),
            confirm: false,
        })
        .await
        .expect_err("mismatch backend error must fail");
    assert_eq!(error.code, "VERIFICATION_MISMATCH");
    assert_eq!(runtime.hub.verification_mismatch_calls("ELEMENT1"), 1);
    assert!(
        runtime.hub.verification_cancel_calls("ELEMENT1") >= 1,
        "mismatch error must cancel the backend flow"
    );
    assert_eq!(
        runtime.hub.active_verification_count(),
        0,
        "mismatch error must remove the active backend flow"
    );

    runtime
        .hub
        .set_verification_mismatch_error("ELEMENT2", Some("injected pre-prompt mismatch failure"));
    runtime
        .hub
        .script_verification_polls("ELEMENT2", vec![VerificationStatus::Accepted]);
    runtime
        .client
        .call(IpcRequest::Verify {
            device: "ELEMENT2".into(),
        })
        .await
        .unwrap();
    let error = runtime
        .client
        .call(IpcRequest::VerifyRespond {
            device: "ELEMENT2".into(),
            confirm: false,
        })
        .await
        .expect_err("pre-prompt mismatch backend error must fail");
    assert_eq!(error.code, "VERIFICATION_MISMATCH");
    assert_eq!(runtime.hub.verification_mismatch_calls("ELEMENT2"), 1);
    assert!(
        runtime.hub.verification_cancel_calls("ELEMENT2") >= 1,
        "pre-prompt mismatch error must cancel the backend flow"
    );
    assert_eq!(runtime.hub.active_verification_count(), 0);
    runtime.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn key_rotation_between_prompt_and_done_cannot_verify_new_key() {
    let mut runtime = VerifyEnv::new("verify-rotate-during-sas", Duration::from_secs(30)).await;
    runtime.client.call(IpcRequest::Devices).await.unwrap();
    runtime
        .client
        .call(IpcRequest::Trust {
            device: "ELEMENT1".into(),
        })
        .await
        .expect("verified peer trusted before rotation");
    runtime.hub.script_verification_polls(
        "ELEMENT1",
        vec![VerificationStatus::Prompt(sample_sas_prompt())],
    );
    runtime
        .client
        .call(IpcRequest::Verify {
            device: "ELEMENT1".into(),
        })
        .await
        .unwrap();
    let _ = wait_for_prompt(&mut runtime.client, "ELEMENT1").await;

    let rotated_key = "curve-key-ELEMENT1-rotated-during-sas";
    runtime.hub.set_device_key("ELEMENT1", rotated_key, false);
    let error = runtime
        .client
        .call(IpcRequest::VerifyRespond {
            device: "ELEMENT1".into(),
            confirm: true,
        })
        .await
        .expect_err("rotated key must fail completion");
    assert_eq!(error.code, "TRUST_REQUIRED");
    assert_eq!(error.exit_code(), 3);
    let cleared = runtime
        .client
        .call(IpcRequest::VerifyPoll {
            device: "ELEMENT1".into(),
            include_symbols: false,
        })
        .await
        .expect_err("failed completion must clear the active entry");
    assert_eq!(cleared.code, "NOT_FOUND");

    let store = runtime.env.store(&runtime.env.paths("verify"));
    let trust = store.load_device_trust().unwrap();
    let record = trust.get("ELEMENT1").expect("persisted trust record");
    assert_eq!(record.key.as_deref(), Some(rotated_key));
    assert!(!record.verified, "rotated key must not become verified");
    assert!(record.verification_reset);
    let approvals = store.load_approvals().unwrap();
    assert!(
        approvals
            .approved_devices
            .iter()
            .all(|device| device.device_id != "ELEMENT1"),
        "key rotation during SAS must remove the old-key approval"
    );
    let trust_error = runtime
        .client
        .call(IpcRequest::Trust {
            device: "ELEMENT1".into(),
        })
        .await
        .expect_err("rotated key must require fresh verification");
    assert_eq!(trust_error.code, "TRUST_REQUIRED");
    match runtime.client.call(IpcRequest::Devices).await.unwrap() {
        IpcResult::Devices { devices } => {
            let peer = devices
                .iter()
                .find(|device| device.device_id == "ELEMENT1")
                .expect("peer listed");
            assert!(!peer.verified);
            assert!(!peer.approved);
            assert_eq!(
                peer.fingerprint.as_deref(),
                Some(short_key_fingerprint(rotated_key).as_str())
            );
        }
        other => panic!("unexpected devices result: {other:?}"),
    }
    runtime.shutdown().await;
}

fn seed_approver_with_derived_grant(store: &dyn mxcat_runtime::StateStore) {
    let element1 = key_fingerprint("curve-key-ELEMENT1");
    let element2 = key_fingerprint("curve-key-ELEMENT2");
    store
        .save_approvals(&ApprovalState {
            schema_version: mxcat_runtime::APPROVALS_SCHEMA_VERSION,
            approved_devices: vec![
                ApprovedDevice {
                    device_id: "ELEMENT1".into(),
                    key_fingerprint: element1.clone(),
                    delegated_by: None,
                    approved_at_ms: 10,
                },
                ApprovedDevice {
                    device_id: "ELEMENT2".into(),
                    key_fingerprint: element2,
                    delegated_by: Some("ELEMENT1".into()),
                    approved_at_ms: 11,
                },
            ],
            approvers: vec![ApproverRecord {
                device_id: "ELEMENT1".into(),
                key_fingerprint: element1,
                granted_at_ms: 10,
            }],
        })
        .unwrap();
}

async fn assert_approver_failure_revoked(runtime: &mut VerifyEnv) {
    let store = runtime.env.store(&runtime.env.paths("verify"));
    let approvals = store.load_approvals().unwrap();
    assert!(
        approvals
            .approved_devices
            .iter()
            .all(|device| device.device_id != "ELEMENT1" && device.device_id != "ELEMENT2"),
        "failed verification must remove the approver and derived grants"
    );
    assert!(
        approvals.approvers.is_empty(),
        "failed verification must remove approver authority"
    );
    let trust = store.load_device_trust().unwrap();
    let record = trust.get("ELEMENT1").expect("persisted trust record");
    assert!(!record.verified);
    assert!(record.verification_reset);
    let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
    loop {
        let synced =
            runtime
                .hub
                .approvals_synced_to(OWN)
                .is_some_and(|approvals| {
                    approvals.approved_devices.iter().all(|device| {
                        device.device_id != "ELEMENT1" && device.device_id != "ELEMENT2"
                    }) && approvals.approvers.is_empty()
                });
        if synced {
            break;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "failed verification revocation must sync to the backend"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let trust_error = runtime
        .client
        .call(IpcRequest::Trust {
            device: "ELEMENT1".into(),
        })
        .await
        .expect_err("failed verification must keep the target Reset");
    assert_eq!(trust_error.code, "TRUST_REQUIRED");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn approved_peer_start_time_denial_revokes_approver_and_derived_grant() {
    let mut runtime = VerifyEnv::new_with(
        "verify-start-denied-approved",
        Duration::from_secs(30),
        seed_approver_with_derived_grant,
    )
    .await;
    runtime.client.call(IpcRequest::Devices).await.unwrap();
    runtime.hub.set_verification_start_error(
        "ELEMENT1",
        LoopbackVerificationStartError::Denied("request denied".into()),
    );
    let error = runtime
        .client
        .call(IpcRequest::Verify {
            device: "ELEMENT1".into(),
        })
        .await
        .expect_err("start-time denial must fail");
    assert_eq!(error.code, "VERIFICATION_DENIED");
    assert_approver_failure_revoked(&mut runtime).await;
    runtime.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn approved_peer_poll_cancelled_denied_revokes_approver_and_derived_grant() {
    let mut runtime = VerifyEnv::new_with(
        "verify-poll-denied-approved",
        Duration::from_secs(30),
        seed_approver_with_derived_grant,
    )
    .await;
    runtime.client.call(IpcRequest::Devices).await.unwrap();
    runtime.hub.script_verification_polls(
        "ELEMENT1",
        vec![VerificationStatus::Cancelled {
            kind: VerificationCancelKind::Denied,
            reason: "denied by the other device".into(),
        }],
    );
    runtime
        .client
        .call(IpcRequest::Verify {
            device: "ELEMENT1".into(),
        })
        .await
        .unwrap();
    let error = wait_for_poll_error(&mut runtime.client, "ELEMENT1").await;
    assert_eq!(error.code, "VERIFICATION_DENIED");
    assert_approver_failure_revoked(&mut runtime).await;
    runtime.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn immediate_done_confirmation_returns_completed_persists_and_clears_entry() {
    let mut runtime = VerifyEnv::new("verify-immediate-done", Duration::from_secs(30)).await;
    runtime.hub.script_verification_polls(
        "ELEMENT1",
        vec![VerificationStatus::Prompt(sample_sas_prompt())],
    );
    runtime
        .client
        .call(IpcRequest::Verify {
            device: "ELEMENT1".into(),
        })
        .await
        .unwrap();
    let _ = wait_for_prompt(&mut runtime.client, "ELEMENT1").await;
    let response = runtime
        .client
        .call(IpcRequest::VerifyRespond {
            device: "ELEMENT1".into(),
            confirm: true,
        })
        .await
        .expect("immediate done confirm must complete");
    assert!(matches!(
        response,
        IpcResult::VerifyCompleted { ref device } if device == "ELEMENT1"
    ));
    let store = runtime.env.store(&runtime.env.paths("verify"));
    let trust = store.load_device_trust().unwrap();
    let record = trust.get("ELEMENT1").expect("persisted trust record");
    assert!(record.verified);
    assert!(!record.verification_reset);
    assert_eq!(
        record.key.as_deref(),
        Some("curve-key-ELEMENT1"),
        "verified key must match the flow-start key binding"
    );
    assert_eq!(runtime.hub.active_verification_count(), 0);
    let cleared = runtime
        .client
        .call(IpcRequest::VerifyPoll {
            device: "ELEMENT1".into(),
            include_symbols: false,
        })
        .await
        .expect_err("completed verification must clear the active entry");
    assert_eq!(cleared.code, "NOT_FOUND");
    runtime.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn injected_refresh_error_during_done_completion_clears_active_entry() {
    let mut runtime = VerifyEnv::new("verify-done-refresh-error", Duration::from_secs(30)).await;
    runtime.hub.script_verification_polls(
        "ELEMENT1",
        vec![VerificationStatus::Prompt(sample_sas_prompt())],
    );
    runtime
        .client
        .call(IpcRequest::Verify {
            device: "ELEMENT1".into(),
        })
        .await
        .unwrap();
    let _ = wait_for_prompt(&mut runtime.client, "ELEMENT1").await;
    runtime
        .hub
        .set_list_devices_error(OWN, Some("injected refresh failure"));
    let error = runtime
        .client
        .call(IpcRequest::VerifyRespond {
            device: "ELEMENT1".into(),
            confirm: true,
        })
        .await
        .expect_err("refresh error must fail completion");
    assert_eq!(error.code, "MATRIX_BACKEND_FAILURE");
    assert_eq!(runtime.hub.active_verification_count(), 0);
    let cleared = runtime
        .client
        .call(IpcRequest::VerifyPoll {
            device: "ELEMENT1".into(),
            include_symbols: false,
        })
        .await
        .expect_err("failed completion must clear the active entry");
    assert_eq!(cleared.code, "NOT_FOUND");
    runtime.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn already_verified_target_unrelated_trust_epoch_bump_keeps_backend_and_approval() {
    let mut runtime = VerifyEnv::new("verify-unrelated-epoch", Duration::from_secs(30)).await;
    runtime.client.call(IpcRequest::Devices).await.unwrap();
    runtime
        .client
        .call(IpcRequest::Trust {
            device: "ELEMENT1".into(),
        })
        .await
        .expect("verified peer trusted");
    runtime.hub.script_verification_polls(
        "ELEMENT1",
        vec![
            VerificationStatus::Accepted,
            VerificationStatus::Prompt(sample_sas_prompt()),
        ],
    );
    let paths = runtime.env.paths("verify");
    let mut responder = ready_client(&paths).await;
    responder
        .call(IpcRequest::Verify {
            device: "ELEMENT1".into(),
        })
        .await
        .unwrap();
    let _ = wait_for_prompt(&mut responder, "ELEMENT1").await;

    let block = runtime.hub.block_next_mark_device_verified("ELEMENT1");
    let response_task = tokio::spawn(async move {
        responder
            .call(IpcRequest::VerifyRespond {
                device: "ELEMENT1".into(),
                confirm: true,
            })
            .await
    });
    assert!(
        block.wait_entered(Duration::from_secs(3)).await,
        "verification completion must pause inside backend mark_device_verified"
    );

    // Trusting another device bumps the shared trust epoch while the target
    // mark is in flight, making this completion stale.
    let unrelated = runtime
        .client
        .call(IpcRequest::Trust {
            device: "ELEMENT2".into(),
        })
        .await
        .expect("unrelated device trust must commit while mark is blocked");
    assert!(matches!(
        unrelated,
        IpcResult::Trusted { ref device } if device == "ELEMENT2"
    ));
    block.release();
    let error = response_task
        .await
        .unwrap()
        .expect_err("stale completion must fail closed");
    assert_eq!(error.code, "TRUST_REQUIRED");

    assert_eq!(
        runtime.hub.device_verified("ELEMENT1"),
        Some(true),
        "already-verified target must not be reset by an unrelated trust change"
    );
    let store = runtime.env.store(&paths);
    let trust = store.load_device_trust().unwrap();
    let record = trust.get("ELEMENT1").expect("target trust record retained");
    assert!(record.verified && !record.verification_reset);
    let approvals = store.load_approvals().unwrap();
    assert!(
        approvals
            .approved_devices
            .iter()
            .any(|device| device.device_id == "ELEMENT1"),
        "target approval must be preserved"
    );
    match runtime.client.call(IpcRequest::Devices).await.unwrap() {
        IpcResult::Devices { devices } => {
            let target = devices
                .iter()
                .find(|device| device.device_id == "ELEMENT1")
                .expect("target listed");
            assert!(target.verified);
            assert!(target.approved);
        }
        other => panic!("unexpected devices result: {other:?}"),
    }
    runtime.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn dropped_verification_completion_does_not_reset_already_verified_target() {
    let mut runtime =
        VerifyEnv::new_controlled_with("verify-drop-approved", Duration::from_secs(30), |_| {})
            .await;
    runtime.client.call(IpcRequest::Devices).await.unwrap();
    runtime
        .client
        .call(IpcRequest::Trust {
            device: "ELEMENT1".into(),
        })
        .await
        .expect("verified peer trusted");
    runtime.hub.script_verification_polls(
        "ELEMENT1",
        vec![
            VerificationStatus::Accepted,
            VerificationStatus::Prompt(sample_sas_prompt()),
        ],
    );
    let paths = runtime.env.paths("verify");
    let mut responder = ready_client(&paths).await;
    responder
        .call(IpcRequest::Verify {
            device: "ELEMENT1".into(),
        })
        .await
        .unwrap();
    let _ = wait_for_prompt(&mut responder, "ELEMENT1").await;

    let block = runtime.hub.block_next_mark_device_verified("ELEMENT1");
    let response_task = tokio::spawn(async move {
        responder
            .call(IpcRequest::VerifyRespond {
                device: "ELEMENT1".into(),
                confirm: true,
            })
            .await
    });
    assert!(
        block.wait_entered(Duration::from_secs(3)).await,
        "verification completion must pause inside backend mark_device_verified"
    );

    let controlled = runtime.controlled.as_ref().expect("controlled store");
    controlled.arm_block_next_approval_save();
    let gate_paths = paths.clone();
    let gate_task = tokio::spawn(async move {
        let mut client = ready_client(&gate_paths).await;
        client
            .call(IpcRequest::Trust {
                device: "ELEMENT2".into(),
            })
            .await
    });
    assert!(
        controlled.wait_for_blocked_approval_save(Duration::from_secs(3)),
        "unrelated trust must hold the approval gate"
    );
    let closed_before = runtime.engine.connection_closed_count();
    block.release();
    assert!(
        runtime
            .engine
            .wait_for_approval_gate_waiter(Duration::from_secs(3))
            .await,
        "completion must wait on the approval gate after marking the target"
    );

    response_task.abort();
    let _ = response_task.await;
    let engine = runtime.engine.clone();
    wait_until(Duration::from_secs(3), || {
        let engine = engine.clone();
        async move { engine.connection_closed_count() > closed_before }
    })
    .await;
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert_eq!(
        runtime.hub.device_verified("ELEMENT1"),
        Some(true),
        "dropped completion must not reset an already-verified target"
    );
    let store = runtime.env.store(&paths);
    let approvals = store.load_approvals().unwrap();
    assert!(
        approvals
            .approved_devices
            .iter()
            .any(|device| device.device_id == "ELEMENT1"),
        "dropped completion must preserve target approval"
    );

    controlled.release_blocked_approval_save();
    gate_task
        .await
        .unwrap()
        .expect("unrelated trust completes after release");
    runtime.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn save_device_trust_failure_preserves_already_verified_target() {
    let mut runtime = VerifyEnv::new_controlled_with(
        "verify-save-trust-fail",
        Duration::from_secs(30),
        |store| {
            store
                .save_device_trust(&mxcat_runtime::DeviceTrustState {
                    schema_version: 1,
                    devices: vec![mxcat_runtime::DeviceTrustRecord {
                        device_id: "ELEMENT1".into(),
                        key: Some("curve-key-ELEMENT1".into()),
                        verified: false,
                        verification_reset: true,
                    }],
                })
                .unwrap();
        },
    )
    .await;
    runtime.hub.script_verification_polls(
        "ELEMENT1",
        vec![
            VerificationStatus::Accepted,
            VerificationStatus::Prompt(sample_sas_prompt()),
        ],
    );
    runtime
        .client
        .call(IpcRequest::Verify {
            device: "ELEMENT1".into(),
        })
        .await
        .unwrap();
    let _ = wait_for_prompt(&mut runtime.client, "ELEMENT1").await;
    runtime
        .controlled
        .as_ref()
        .expect("controlled store")
        .set_fail_device_trust_save(true);
    let error = runtime
        .client
        .call(IpcRequest::VerifyRespond {
            device: "ELEMENT1".into(),
            confirm: true,
        })
        .await
        .expect_err("device trust persistence failure must fail closed");
    assert_eq!(error.code, "STORAGE_FAILURE");
    assert_eq!(
        runtime.hub.device_verified("ELEMENT1"),
        Some(true),
        "save failure must not reset an already-verified target"
    );
    runtime.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn save_device_trust_failure_restores_unverified_target() {
    let mut runtime = VerifyEnv::new_controlled_with(
        "verify-save-trust-restore",
        Duration::from_secs(30),
        |_| {},
    )
    .await;
    runtime.hub.script_verification_polls(
        "CROSSSIGNED1",
        vec![
            VerificationStatus::Accepted,
            VerificationStatus::Prompt(sample_sas_prompt()),
        ],
    );
    runtime
        .client
        .call(IpcRequest::Verify {
            device: "CROSSSIGNED1".into(),
        })
        .await
        .unwrap();
    let _ = wait_for_prompt(&mut runtime.client, "CROSSSIGNED1").await;
    runtime
        .controlled
        .as_ref()
        .expect("controlled store")
        .set_fail_device_trust_save(true);
    let error = runtime
        .client
        .call(IpcRequest::VerifyRespond {
            device: "CROSSSIGNED1".into(),
            confirm: true,
        })
        .await
        .expect_err("device trust persistence failure must fail closed");
    assert_eq!(error.code, "STORAGE_FAILURE");
    assert_eq!(
        runtime.hub.device_verified("CROSSSIGNED1"),
        Some(false),
        "failed completion must restore the target's unverified pre-state"
    );
    runtime.shutdown().await;
}

#[test]
fn verify_ipc_requires_capability_feature_and_protocol() {
    let supported: Vec<String> = DEFAULT_SUPPORTED_FEATURES
        .iter()
        .map(|feature| (*feature).to_owned())
        .collect();
    assert!(
        supported
            .iter()
            .any(|feature| feature == FEATURE_VERIFY_SAS_V1)
    );
    let frame = RequestFrame::new(
        RequestId::generate(),
        IpcRequest::Verify {
            device: "ELEMENT1".into(),
        },
    );
    assert!(
        frame
            .required_features
            .iter()
            .any(|feature| feature == FEATURE_VERIFY_SAS_V1)
    );
    frame.validate_protocol(&supported).unwrap();
    let unsupported = frame
        .validate_protocol(&[FEATURE_FORWARDING_V1.to_owned()])
        .expect_err("feature missing from daemon");
    assert_eq!(unsupported.code, "UNSUPPORTED_FEATURE");
    assert_eq!(unsupported.exit_code(), 10);

    let missing = RequestFrame {
        protocol: IPC_PROTOCOL_VERSION,
        id: RequestId::generate(),
        required_features: Vec::new(),
        request: IpcRequest::VerifyPoll {
            device: "ELEMENT1".into(),
            include_symbols: false,
        },
    };
    let error = missing
        .validate_protocol(&supported)
        .expect_err("missing mandatory feature");
    assert_eq!(error.code, "MISSING_REQUIRED_FEATURE");
    assert_eq!(error.exit_code(), 10);

    let missing_feature_value = serde_json::json!({
        "protocol": 1,
        "id": "req-verify",
        "required_features": ["verify.sas.v1"],
        "request": {"op": "verify_poll", "device": "ELEMENT1"}
    });
    let parsed: RequestFrame = serde_json::from_value(missing_feature_value).unwrap();
    assert!(matches!(
        parsed.request,
        IpcRequest::VerifyPoll {
            include_symbols: false,
            ..
        }
    ));
}
