// SPDX-FileCopyrightText: 2026 mxcat contributors
// SPDX-License-Identifier: MPL-2.0

mod engine_common;

use std::sync::Arc;
use std::time::Duration;

use engine_common::*;
use mxcat_protocol::{
    DeviceId as ProtoDeviceId, DurationMs, EnrollmentKind, EnrollmentMessage, Message, MessageId,
    PeerKey, TimestampMs,
};
use mxcat_runtime::store::{AUDIT_FILE, ApprovedDevice, AuditDecision, AuditLog};
use mxcat_runtime::{
    ApprovalRequestInfo, DaemonConfig, DaemonError, DaemonExitReport, EngineError, IpcClient,
    IpcRequest, IpcResult, MatrixBackend, ProductionMatrixBackend, ProfilePaths, ProfileStateStore,
    RuntimeEngine, SecretText, StateStore, UnlockablePassphraseKeyProvider,
};
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;

const USER: &str = "@alice:example.org";
const NEW_KEY: &str = "curve-key-NEW-secret";
const WORK_KEY: &str = "curve-key-WORK-secret";
const ADMIN_KEY: &str = "curve-key-ADMIN-secret";
const SPOOF_KEY: &str = "curve-key-SPOOF-secret";
const ENROLL_TTL_MS: u64 = 120_000;

struct DeviceRuntime {
    paths: ProfilePaths,
    cancel: CancellationToken,
    handle: JoinHandle<Result<DaemonExitReport, DaemonError>>,
    client: IpcClient,
    store: Arc<dyn StateStore>,
    controlled: Arc<ControlledStore>,
    engine: Arc<RuntimeEngine>,
}

struct Trio {
    env: EngineEnv,
    hub: Arc<LoopbackHub>,
    new: DeviceRuntime,
    work: DeviceRuntime,
    admin: DeviceRuntime,
}

impl Trio {
    async fn shutdown(self) {
        let _keep_env = &self.env;
        for device in [self.new, self.work, self.admin] {
            device.cancel.cancel();
            let report = device.handle.await.unwrap().unwrap();
            assert_eq!(report.remaining_tasks, 0);
        }
    }
}

async fn spawn_device(
    env: &EngineEnv,
    hub: &Arc<LoopbackHub>,
    profile: &str,
    device: &str,
    key: &str,
) -> DeviceRuntime {
    let paths = env.paths(profile);
    let store = env.store(&paths);
    spawn_device_with_store(hub, paths, device, key, store).await
}

async fn spawn_device_with_store(
    hub: &Arc<LoopbackHub>,
    paths: ProfilePaths,
    device: &str,
    key: &str,
    store: Arc<dyn StateStore>,
) -> DeviceRuntime {
    let controlled = ControlledStore::new(store);
    let store: Arc<dyn StateStore> = controlled.clone();
    let engine = Arc::new(RuntimeEngine::with_backends(
        LoopbackBackend::new(hub.clone(), loopback_identity(USER, device, key)),
        LoopbackRtcBackend::new(hub.clone(), device),
    ));
    let cancel = CancellationToken::new();
    let runtime_engine = engine.clone();
    let handle = spawn_engine_daemon(
        DaemonConfig::new(paths.clone()).unwrap(),
        engine,
        store.clone(),
        cancel.clone(),
    )
    .await;
    let client = ready_client(&paths).await;
    DeviceRuntime {
        paths,
        cancel,
        handle,
        client,
        store,
        controlled,
        engine: runtime_engine,
    }
}

async fn setup_trio(remote_approver: bool) -> Trio {
    let env = EngineEnv::new("enroll");
    let hub = LoopbackHub::new();
    hub.add_device(USER, "NEW", NEW_KEY, Some("new"), true);
    hub.add_device(USER, "WORK", WORK_KEY, Some("work"), true);
    hub.add_device(USER, "ADMIN", ADMIN_KEY, Some("admin"), true);
    // Display label mimics ADMIN but device id is SPOOF.
    hub.add_device(USER, "SPOOF", SPOOF_KEY, Some("ADMIN"), true);
    let new_fp = key_fingerprint(NEW_KEY);
    let work_fp = key_fingerprint(WORK_KEY);
    let admin_fp = key_fingerprint(ADMIN_KEY);

    let new_paths = env.paths("new");
    {
        let store = env.store(&new_paths);
        store
            .save_credentials(&credentials_for(USER, "NEW"))
            .unwrap();
        store
            .save_approvals(&approvals_for(&[("WORK", &work_fp)]))
            .unwrap();
    }
    let admin_paths = env.paths("admin");
    {
        let store = env.store(&admin_paths);
        store
            .save_credentials(&credentials_for(USER, "ADMIN"))
            .unwrap();
        store
            .save_approvals(&approvals_for(&[("WORK", &work_fp)]))
            .unwrap();
    }
    let work_paths = env.paths("work");
    {
        let store = env.store(&work_paths);
        store
            .save_credentials(&credentials_for(USER, "WORK"))
            .unwrap();
        let approvals = if remote_approver {
            approvals_and_approvers(&[("ADMIN", &admin_fp)], &[("ADMIN", &admin_fp)])
        } else {
            approvals_for(&[])
        };
        store.save_approvals(&approvals).unwrap();
    }
    let _ = new_fp;
    let mut new = spawn_device(&env, &hub, "new", "NEW", NEW_KEY).await;
    let mut work = spawn_device(&env, &hub, "work", "WORK", WORK_KEY).await;
    let mut admin = spawn_device(&env, &hub, "admin", "ADMIN", ADMIN_KEY).await;
    // Populate each profile's authenticated device directory so approval
    // prompts can display the locally known device label and fingerprint.
    for device in [&mut new, &mut work, &mut admin] {
        device.client.call(IpcRequest::Devices).await.unwrap();
    }
    Trio {
        env,
        hub,
        new,
        work,
        admin,
    }
}

async fn wait_for_approval(
    client: &mut IpcClient,
    device: &str,
    request: Option<&str>,
) -> ApprovalRequestInfo {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    loop {
        if let IpcResult::Approvals { requests } = client.call(IpcRequest::Approvals).await.unwrap()
            && let Some(found) = requests.into_iter().find(|entry| {
                entry.device == device
                    && request.is_none_or(|request_id| entry.request == request_id)
            })
        {
            return found;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "timed out waiting for approval prompt on {device}"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

async fn wait_until_approvals_empty(client: &mut IpcClient) {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    loop {
        if let IpcResult::Approvals { requests } = client.call(IpcRequest::Approvals).await.unwrap()
            && requests.is_empty()
        {
            return;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "timed out waiting for approvals to clear"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

async fn wait_until_grant(
    store: &Arc<dyn StateStore>,
    device: &str,
    approver: &str,
) -> ApprovedDevice {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    loop {
        if let Ok(approvals) = store.load_approvals()
            && let Some(found) = approvals.approved_devices.into_iter().find(|entry| {
                entry.device_id == device && entry.delegated_by.as_deref() == Some(approver)
            })
        {
            return found;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "timed out waiting for delegated grant"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

async fn wait_until_terminal_audit(store: &Arc<dyn StateStore>, request_id: &str) -> AuditLog {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    loop {
        if let Ok(log) = store.load_audit_log()
            && log.records.iter().any(|record| {
                record.request_id.as_deref() == Some(request_id)
                    && matches!(
                        record.decision,
                        AuditDecision::Approved | AuditDecision::Denied
                    )
            })
        {
            return log;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "timed out waiting for terminal audit decision"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

async fn wait_for_enrollment_events(engine: &RuntimeEngine, at_least: u64) {
    wait_until(Duration::from_secs(3), || async {
        engine.enrollment_events_processed() >= at_least
    })
    .await;
}

async fn wait_for_enrollment_decisions_to_settle(engine: &RuntimeEngine) {
    let scheduled = engine.enrollment_decision_fetches();
    wait_until(Duration::from_secs(3), || async {
        engine.enrollment_decisions_processed() >= scheduled
    })
    .await;
}

async fn request_new_access(trio: &mut Trio) -> ApprovalRequestInfo {
    let requested = trio
        .new
        .client
        .call(IpcRequest::RequestAccess {
            device: "WORK".into(),
        })
        .await
        .unwrap();
    let IpcResult::AccessRequested { request, .. } = requested else {
        panic!("expected AccessRequested");
    };
    let prompt = wait_for_approval(&mut trio.admin.client, "NEW", None).await;
    assert_eq!(
        prompt.request, request,
        "CLI-printed request id must equal the approver-visible canonical id"
    );
    prompt
}

fn proto_device(value: &str) -> ProtoDeviceId {
    ProtoDeviceId::new(value).unwrap()
}

fn proto_id(byte: u8) -> MessageId {
    MessageId::new(&hex::encode([byte; 16])).unwrap()
}

fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis() as u64
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn remote_approver_flow_over_encrypted_enrollment_events() {
    let mut trio = setup_trio(true).await;

    // An unapproved verified device cannot be added as an approver on WORK.
    let err = trio
        .work
        .client
        .call(IpcRequest::ApproverAdd {
            device: "NEW".into(),
        })
        .await
        .unwrap_err();
    assert_eq!(err.code, "TRUST_REQUIRED");

    let admin_prompt = request_new_access(&mut trio).await;
    let phrase = admin_prompt
        .confirmation_phrase
        .clone()
        .expect("approver prompt phrase");
    let work_pending =
        wait_for_approval(&mut trio.work.client, "NEW", Some(&admin_prompt.request)).await;
    let new_prompt =
        wait_for_approval(&mut trio.new.client, "WORK", Some(&admin_prompt.request)).await;
    assert_eq!(
        work_pending.confirmation_phrase.as_deref(),
        Some(phrase.as_str())
    );
    assert_eq!(
        new_prompt.confirmation_phrase.as_deref(),
        Some(phrase.as_str())
    );
    assert_eq!(admin_prompt.account.as_deref(), Some(USER));
    assert_eq!(admin_prompt.device_label.as_deref(), Some("new"));
    assert_eq!(
        admin_prompt.fingerprint.as_deref(),
        Some(short_key_fingerprint(NEW_KEY).as_str())
    );
    assert!(admin_prompt.expires_in_ms.is_some());
    assert_eq!(work_pending.account.as_deref(), Some(USER));
    assert_eq!(work_pending.device_label.as_deref(), Some("new"));
    assert_eq!(
        work_pending.fingerprint.as_deref(),
        Some(short_key_fingerprint(NEW_KEY).as_str())
    );
    assert_eq!(new_prompt.account.as_deref(), Some(USER));
    assert_eq!(new_prompt.device_label.as_deref(), Some("work"));
    assert_eq!(
        new_prompt.fingerprint.as_deref(),
        Some(short_key_fingerprint(WORK_KEY).as_str())
    );
    assert!(new_prompt.expires_in_ms.is_some());

    // Separate encrypted challenge events go to requester and approver with
    // the same bindings and phrase, but distinct logical message ids.
    let sent = trio.hub.sent_enrollments();
    let to_new: Vec<_> = sent
        .iter()
        .filter(|(sender, recipient, message)| {
            sender == "WORK"
                && recipient == "NEW"
                && message.kind == EnrollmentKind::EnrollmentChallenge
        })
        .collect();
    let to_admin: Vec<_> = sent
        .iter()
        .filter(|(sender, recipient, message)| {
            sender == "WORK"
                && recipient == "ADMIN"
                && message.kind == EnrollmentKind::EnrollmentChallenge
        })
        .collect();
    assert_eq!(to_new.len(), 1);
    assert_eq!(to_admin.len(), 1);
    assert_eq!(to_new[0].2.request_id, to_admin[0].2.request_id);
    assert_eq!(to_new[0].2.challenge, to_admin[0].2.challenge);
    assert_eq!(
        to_new[0].2.confirmation_phrase,
        to_admin[0].2.confirmation_phrase
    );
    assert_ne!(to_new[0].2.id, to_admin[0].2.id);
    assert_eq!(to_new[0].2.to.as_str(), "NEW");
    assert_eq!(to_admin[0].2.to.as_str(), "ADMIN");
    assert_eq!(
        to_new[0].2.requester_device.as_ref().unwrap().as_str(),
        "NEW"
    );
    assert_eq!(to_new[0].2.approver.as_ref().unwrap().as_str(), "ADMIN");
    for (sender, recipient, _) in &sent {
        assert!(*recipient != "*" && recipient != "AllDevices");
        if *sender == "WORK" {
            assert_ne!(*recipient, "WORK");
        }
    }

    // Delegated approval must reject an unverified requester, as seen for a
    // same-account device whose own profile only has SDK local self-trust.
    trio.hub.set_verified("NEW", false);
    let unverified_requester = trio
        .admin
        .client
        .call(IpcRequest::Approve {
            request: admin_prompt.request.clone(),
        })
        .await
        .unwrap_err();
    assert_eq!(unverified_requester.code, "AUTH_DENIED");
    assert!(
        unverified_requester
            .message
            .contains("no longer Matrix-verified")
    );
    trio.hub.set_verified("NEW", true);

    trio.admin
        .client
        .call(IpcRequest::Approve {
            request: admin_prompt.request.clone(),
        })
        .await
        .unwrap();
    let grant = wait_until_grant(&trio.work.store, "NEW", "ADMIN").await;
    assert_eq!(grant.key_fingerprint, key_fingerprint(NEW_KEY));
    wait_until_approvals_empty(&mut trio.new.client).await;

    // Non-transitive: approving NEW does not make NEW an approver on WORK.
    match trio
        .work
        .client
        .call(IpcRequest::ApproverList)
        .await
        .unwrap()
    {
        IpcResult::ApproverList { approvers } => assert_eq!(approvers, vec!["ADMIN".to_owned()]),
        other => panic!("expected approver list, got {other:?}"),
    }
    // A delegated peer grant must never become approver authority.
    let delegated_approver = trio
        .work
        .client
        .call(IpcRequest::ApproverAdd {
            device: "NEW".into(),
        })
        .await
        .unwrap_err();
    assert_eq!(delegated_approver.code, "TRUST_REQUIRED");
    match trio
        .work
        .client
        .call(IpcRequest::ApproverList)
        .await
        .unwrap()
    {
        IpcResult::ApproverList { approvers } => assert_eq!(approvers, vec!["ADMIN".to_owned()]),
        other => panic!("expected approver list, got {other:?}"),
    }

    let work_audit = trio.work.store.load_audit_log().unwrap();
    let approved = work_audit
        .records
        .iter()
        .find(|record| {
            record.decision == AuditDecision::Approved
                && record.requester_device.as_deref() == Some("NEW")
        })
        .expect("approved audit record");
    assert_eq!(approved.actor_device, "ADMIN");
    assert_eq!(approved.approver_device.as_deref(), Some("ADMIN"));
    assert_eq!(approved.listener_device.as_deref(), Some("WORK"));
    assert_eq!(
        approved.request_id.as_deref(),
        Some(admin_prompt.request.as_str())
    );
    assert!(approved.challenge_id.is_some());
    assert!(
        trio.admin
            .store
            .load_audit_log()
            .unwrap()
            .records
            .iter()
            .any(|record| record.decision == AuditDecision::Approved
                && record.requester_device.as_deref() == Some("NEW"))
    );

    let audit_text =
        std::fs::read_to_string(trio.work.paths.profile_state_dir.join(AUDIT_FILE)).unwrap();
    for secret in [
        NEW_KEY,
        WORK_KEY,
        ADMIN_KEY,
        "access-NEW",
        "refresh-NEW",
        "access-WORK",
        "refresh-WORK",
        "\"sdp\"",
        "\"payload\"",
        "access_token",
        "oauth",
    ] {
        assert!(!audit_text.contains(secret), "audit leaked {secret}");
    }
    assert!(!audit_text.contains("\"key\""));
    trio.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn deny_approve_race_and_replay_are_single_use() {
    let mut trio = setup_trio(true).await;
    let admin_prompt = request_new_access(&mut trio).await;
    let request_id = admin_prompt.request.clone();
    let mut admin_client_2 = ready_client(&trio.admin.paths).await;
    let (approve_result, deny_result) = tokio::join!(
        trio.admin.client.call(IpcRequest::Approve {
            request: request_id.clone(),
        }),
        admin_client_2.call(IpcRequest::Deny {
            request: request_id.clone(),
        })
    );
    let approve_won = approve_result.is_ok();
    assert_ne!(
        approve_won,
        deny_result.is_ok(),
        "exactly one terminal decision must win"
    );

    let work_audit = wait_until_terminal_audit(&trio.work.store, &request_id).await;
    let decision = if approve_won {
        AuditDecision::Approved
    } else {
        AuditDecision::Denied
    };
    assert_eq!(
        work_audit
            .records
            .iter()
            .filter(|record| {
                record.request_id.as_deref() == Some(request_id.as_str())
                    && matches!(
                        record.decision,
                        AuditDecision::Approved | AuditDecision::Denied
                    )
            })
            .count(),
        1
    );
    assert!(work_audit.records.iter().any(|record| {
        record.request_id.as_deref() == Some(request_id.as_str()) && record.decision == decision
    }));

    let sent = trio.hub.sent_enrollments();
    let decision_message = sent
        .iter()
        .find(|(sender, recipient, message)| {
            sender == "ADMIN"
                && recipient == "WORK"
                && matches!(
                    message.kind,
                    EnrollmentKind::EnrollmentApproval | EnrollmentKind::EnrollmentDenial
                )
        })
        .expect("decision sent")
        .2
        .clone();
    assert_eq!(
        decision_message.kind,
        if approve_won {
            EnrollmentKind::EnrollmentApproval
        } else {
            EnrollmentKind::EnrollmentDenial
        }
    );
    // Replay with the same id and with a fresh logical id: no second effect.
    let inbound_before = trio.work.engine.enrollment_events_processed();
    trio.hub
        .deliver_enrollment_message("ADMIN", "WORK", decision_message.clone())
        .unwrap();
    let mut replay_new_id = decision_message;
    replay_new_id.id = proto_id(0xaa);
    trio.hub
        .deliver_enrollment_message("ADMIN", "WORK", replay_new_id)
        .unwrap();
    wait_for_enrollment_events(trio.work.engine.as_ref(), inbound_before + 2).await;
    wait_for_enrollment_decisions_to_settle(trio.work.engine.as_ref()).await;
    let after = trio.work.store.load_audit_log().unwrap();
    assert_eq!(
        after
            .records
            .iter()
            .filter(|record| {
                record.request_id.as_deref() == Some(request_id.as_str())
                    && matches!(
                        record.decision,
                        AuditDecision::Approved | AuditDecision::Denied
                    )
            })
            .count(),
        1
    );
    let approvals = trio.work.store.load_approvals().unwrap();
    let new_grants = approvals
        .approved_devices
        .iter()
        .filter(|entry| entry.device_id == "NEW")
        .count();
    assert_eq!(new_grants, usize::from(approve_won));
    trio.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn enrollment_request_replay_is_rejected_after_restart() {
    let mut trio = setup_trio(true).await;
    let admin_prompt = request_new_access(&mut trio).await;
    let request_id = admin_prompt.request.clone();
    let request_message = trio
        .hub
        .sent_enrollments()
        .into_iter()
        .filter(|(sender, recipient, message)| {
            sender == "NEW"
                && recipient == "WORK"
                && message.kind == EnrollmentKind::EnrollmentRequest
        })
        .map(|(_, _, message)| message)
        .next()
        .expect("enrollment request sent to listener");
    let audit_before = trio.work.store.load_audit_log().unwrap();
    assert_eq!(
        audit_before
            .records
            .iter()
            .filter(|record| {
                record.request_id.as_deref() == Some(request_id.as_str())
                    && record.decision == AuditDecision::Requested
            })
            .count(),
        1
    );

    // Stop and restart the listener on the same profile store. In-memory
    // pending requests and dedup caches are gone; the persisted consumed ID
    // must still reject the captured request.
    let Trio {
        env,
        hub,
        new,
        work,
        admin,
    } = trio;
    work.cancel.cancel();
    let report = work.handle.await.unwrap().unwrap();
    assert_eq!(report.remaining_tasks, 0);
    drop(work.store);
    drop(work.engine);
    let mut restarted = spawn_device(&env, &hub, "work", "WORK", WORK_KEY).await;

    let inbound_before = restarted.engine.enrollment_events_processed();
    hub.deliver_enrollment_message("NEW", "WORK", request_message)
        .expect("replay delivered to restarted listener");
    wait_for_enrollment_events(restarted.engine.as_ref(), inbound_before + 1).await;
    wait_for_enrollment_decisions_to_settle(restarted.engine.as_ref()).await;

    let audit_after = restarted.store.load_audit_log().unwrap();
    assert_eq!(
        audit_after
            .records
            .iter()
            .filter(|record| {
                record.request_id.as_deref() == Some(request_id.as_str())
                    && record.decision == AuditDecision::Requested
            })
            .count(),
        1,
        "replayed enrollment request must not recreate pending/audit after restart"
    );
    match restarted.client.call(IpcRequest::Approvals).await.unwrap() {
        IpcResult::Approvals { requests } => {
            assert!(
                requests.is_empty(),
                "replayed request recreated pending state"
            );
        }
        other => panic!("expected Approvals result, got {other:?}"),
    }
    let replay_file = restarted
        .paths
        .profile_state_dir
        .join(mxcat_runtime::ENROLLMENT_REPLAY_FILE);
    assert!(replay_file.is_file());

    restarted.cancel.cancel();
    let report = restarted.handle.await.unwrap().unwrap();
    assert_eq!(report.remaining_tasks, 0);
    for device in [new, admin] {
        device.cancel.cancel();
        let report = device.handle.await.unwrap().unwrap();
        assert_eq!(report.remaining_tasks, 0);
    }
    drop(env);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn enrollment_decision_refetches_when_trust_changes_during_device_fetch() {
    let mut trio = setup_trio(true).await;
    let admin_prompt = request_new_access(&mut trio).await;
    let request_id = admin_prompt.request.clone();
    wait_for_approval(&mut trio.work.client, "NEW", Some(&request_id)).await;
    let rotated_spoof_fp = short_key_fingerprint("curve-key-SPOOF-rotated");
    let work_calls_before = trio.hub.list_devices_calls_for("WORK");
    let sync_before = trio.hub.approvals_sync_count("WORK");
    let block = trio.hub.block_next_list_devices("WORK");
    let admin_paths = trio.admin.paths.clone();
    let approve_task = tokio::spawn(async move {
        let mut client = ready_client(&admin_paths).await;
        client
            .call(IpcRequest::Approve {
                request: request_id,
            })
            .await
    });
    assert!(
        block.wait_entered(Duration::from_secs(3)).await,
        "WORK enrollment decision fetch must pause in list_devices"
    );
    trio.hub
        .set_device_key("SPOOF", "curve-key-SPOOF-rotated", false);
    trio.hub.deliver_sync_control(
        "WORK",
        mxcat_runtime::SyncControl::TrustChanged {
            revoked_devices: Vec::new(),
            changed_devices: vec!["SPOOF".into()],
        },
    );
    wait_until(Duration::from_secs(3), || async {
        trio.hub.approvals_sync_count("WORK") > sync_before
    })
    .await;
    block.release();
    let approved = approve_task.await.unwrap().unwrap();
    assert!(matches!(approved, IpcResult::Approved { .. }));
    let grant = wait_until_grant(&trio.work.store, "NEW", "ADMIN").await;
    assert_eq!(grant.key_fingerprint, key_fingerprint(NEW_KEY));
    assert!(
        trio.hub.list_devices_calls_for("WORK") >= work_calls_before + 2,
        "stale enrollment decision snapshot must be refetched instead of applied"
    );
    match trio.work.client.call(IpcRequest::Devices).await.unwrap() {
        IpcResult::Devices { devices } => {
            let spoof = devices
                .iter()
                .find(|device| device.device_id == "SPOOF")
                .expect("spoof listed");
            assert!(!spoof.verified);
            assert_eq!(
                spoof.fingerprint.as_deref(),
                Some(rotated_spoof_fp.as_str())
            );
            let new = devices
                .iter()
                .find(|device| device.device_id == "NEW")
                .expect("new listed");
            assert!(new.approved);
        }
        other => panic!("expected Devices, got {other:?}"),
    }
    let work_audit = trio.work.store.load_audit_log().unwrap();
    assert!(work_audit.records.iter().any(|record| {
        record.decision == AuditDecision::Approved
            && record.request_id.as_deref() == Some(admin_prompt.request.as_str())
    }));
    trio.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn enrollment_decision_stale_retry_exhaustion_drops_without_grant() {
    let mut trio = setup_trio(true).await;
    let admin_prompt = request_new_access(&mut trio).await;
    let request_id = admin_prompt.request.clone();
    wait_for_approval(&mut trio.work.client, "NEW", Some(&request_id)).await;
    let calls_before = trio.hub.list_devices_calls_for("WORK");
    let fetches_before = trio.work.engine.enrollment_decision_fetches();
    let processed_before = trio.work.engine.enrollment_decisions_processed();
    let blocks: Vec<_> = (0..3)
        .map(|_| trio.hub.block_next_list_devices("WORK"))
        .collect();
    let admin_paths = trio.admin.paths.clone();
    let request_for_approve = request_id.clone();
    let approve_task = tokio::spawn(async move {
        let mut client = ready_client(&admin_paths).await;
        client
            .call(IpcRequest::Approve {
                request: request_for_approve,
            })
            .await
    });
    for (attempt, block) in blocks.iter().enumerate() {
        assert!(
            block.wait_entered(Duration::from_secs(3)).await,
            "WORK decision fetch attempt {} must pause in list_devices",
            attempt + 1
        );
        let sync_before = trio.hub.approvals_sync_count("WORK");
        trio.hub.deliver_sync_control(
            "WORK",
            mxcat_runtime::SyncControl::TrustChanged {
                revoked_devices: Vec::new(),
                changed_devices: vec!["SPOOF".into()],
            },
        );
        wait_until(Duration::from_secs(3), || async {
            trio.hub.approvals_sync_count("WORK") > sync_before
        })
        .await;
        block.release();
    }
    let approved = approve_task.await.unwrap().unwrap();
    assert!(matches!(approved, IpcResult::Approved { .. }));
    wait_until(Duration::from_secs(3), || async {
        trio.work.engine.enrollment_decisions_processed() >= processed_before + 3
    })
    .await;
    assert_eq!(
        trio.work.engine.enrollment_decision_fetches(),
        fetches_before + 3,
        "stale enrollment decision must not schedule a fourth fetch attempt"
    );
    let approvals = trio.work.store.load_approvals().unwrap();
    assert!(
        !approvals
            .approved_devices
            .iter()
            .any(|entry| entry.device_id == "NEW"),
        "exhausted stale retries must not persist a grant"
    );
    let audit = trio.work.store.load_audit_log().unwrap();
    assert!(
        !audit.records.iter().any(|record| {
            record.request_id.as_deref() == Some(request_id.as_str())
                && record.decision == AuditDecision::Approved
        }),
        "exhausted stale retries must not audit an approval"
    );
    assert!(
        !trio.hub.sent_enrollments().iter().any(|(_, _, message)| {
            message.kind == EnrollmentKind::EnrollmentConfirmed
                && message.request_id.as_ref().map(|id| id.as_str()) == Some(request_id.as_str())
        }),
        "exhausted stale retries must not send a confirmation"
    );
    match trio.work.client.call(IpcRequest::Approvals).await.unwrap() {
        IpcResult::Approvals { requests } => assert!(
            requests.iter().any(|request| request.request == request_id),
            "dropped stale decision must leave the pending request available"
        ),
        other => panic!("expected approvals, got {other:?}"),
    }
    assert_eq!(trio.hub.list_devices_calls_for("WORK"), calls_before + 3);
    trio.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn approve_after_expiry_during_device_refresh_is_not_found() {
    let mut trio = setup_trio(true).await;
    let _ = request_new_access(&mut trio).await;
    let template = trio
        .hub
        .sent_enrollments()
        .into_iter()
        .find(|(sender, recipient, message)| {
            sender == "WORK"
                && recipient == "ADMIN"
                && message.kind == EnrollmentKind::EnrollmentChallenge
        })
        .expect("approver challenge template")
        .2;
    let request_id = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    let now = now_ms();
    let mut synthetic = template;
    synthetic.id = proto_id(0xE1);
    synthetic.sent_ms = TimestampMs::from_millis(now);
    synthetic.ttl_ms = DurationMs::from_millis(1_000);
    synthetic.request_id =
        Some(mxcat_protocol::RequestId::new(request_id).expect("synthetic enrollment request id"));
    trio.hub
        .deliver_enrollment_message("WORK", "ADMIN", synthetic)
        .expect("synthetic challenge delivered");
    wait_for_approval(&mut trio.admin.client, "NEW", Some(request_id)).await;

    let block = trio.hub.block_next_list_devices("ADMIN");
    let admin_paths = trio.admin.paths.clone();
    let request_for_approve = request_id.to_owned();
    let approve_task = tokio::spawn(async move {
        let mut client = ready_client(&admin_paths).await;
        client
            .call(IpcRequest::Approve {
                request: request_for_approve,
            })
            .await
    });
    assert!(
        block.wait_entered(Duration::from_secs(3)).await,
        "approve must pause in list_devices"
    );
    tokio::time::sleep(Duration::from_millis(1_300)).await;
    block.release();
    let error = approve_task
        .await
        .expect("approve join")
        .expect_err("request expired during device refresh must not approve");
    assert_eq!(error.code, "NOT_FOUND");
    match trio.admin.client.call(IpcRequest::Approvals).await.unwrap() {
        IpcResult::Approvals { requests } => assert!(
            !requests.iter().any(|entry| entry.request == request_id),
            "expired request must be swept from approvals"
        ),
        other => panic!("expected approvals, got {other:?}"),
    }
    let audit = trio.admin.store.load_audit_log().unwrap();
    assert!(
        !audit.records.iter().any(|record| {
            record.request_id.as_deref() == Some(request_id)
                && record.decision == AuditDecision::Approved
        }),
        "expired request must not be audited as approved"
    );
    assert!(
        !trio
            .hub
            .sent_enrollments()
            .iter()
            .any(|(sender, recipient, message)| {
                sender == "ADMIN"
                    && recipient == "WORK"
                    && message.kind == EnrollmentKind::EnrollmentApproval
                    && message.request_id.as_ref().map(|id| id.as_str()) == Some(request_id)
            }),
        "expired request must not send an approval decision"
    );
    trio.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn deny_after_expiry_while_waiting_for_approval_gate_is_not_found() {
    let mut trio = setup_trio(true).await;
    let admin_prompt = request_new_access(&mut trio).await;
    let request_a = admin_prompt.request.clone();
    let template = trio
        .hub
        .sent_enrollments()
        .into_iter()
        .find(|(sender, recipient, message)| {
            sender == "WORK"
                && recipient == "ADMIN"
                && message.kind == EnrollmentKind::EnrollmentChallenge
        })
        .expect("approver challenge template")
        .2;
    let request_b = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
    let now = now_ms();
    let mut synthetic = template;
    synthetic.id = proto_id(0xE2);
    synthetic.sent_ms = TimestampMs::from_millis(now);
    synthetic.ttl_ms = DurationMs::from_millis(2_000);
    synthetic.request_id =
        Some(mxcat_protocol::RequestId::new(request_b).expect("synthetic request id"));
    trio.hub
        .deliver_enrollment_message("WORK", "ADMIN", synthetic)
        .expect("synthetic challenge delivered");
    wait_for_approval(&mut trio.admin.client, "NEW", Some(request_b)).await;

    trio.admin.controlled.arm_block_next_audit_save();
    let admin_paths = trio.admin.paths.clone();
    let deny_a_id = request_a.clone();
    let deny_a = tokio::spawn(async move {
        let mut client = ready_client(&admin_paths).await;
        client.call(IpcRequest::Deny { request: deny_a_id }).await
    });
    assert!(
        trio.admin
            .controlled
            .wait_for_blocked_audit_save(Duration::from_secs(3)),
        "first deny must hold the approval gate while persisting audit"
    );
    let admin_paths = trio.admin.paths.clone();
    let deny_b_id = request_b.to_owned();
    let deny_b = tokio::spawn(async move {
        let mut client = ready_client(&admin_paths).await;
        client.call(IpcRequest::Deny { request: deny_b_id }).await
    });
    assert!(
        trio.admin
            .engine
            .wait_for_approval_gate_waiter(Duration::from_secs(3))
            .await,
        "second deny must queue on the approval gate until expiry"
    );
    tokio::time::sleep(Duration::from_millis(2_300)).await;
    trio.admin.controlled.release_blocked_audit_save();
    let denied_a = tokio::time::timeout(Duration::from_secs(5), deny_a)
        .await
        .expect("first deny join timeout")
        .expect("first deny task")
        .expect("first deny succeeds");
    assert!(matches!(denied_a, IpcResult::Denied { .. }));
    let error_b = tokio::time::timeout(Duration::from_secs(5), deny_b)
        .await
        .expect("second deny join timeout")
        .expect("second deny task")
        .expect_err("expired request must not be denied after gate wait");
    assert_eq!(error_b.code, "NOT_FOUND");
    let audit = trio.admin.store.load_audit_log().unwrap();
    assert!(audit.records.iter().any(|record| {
        record.request_id.as_deref() == Some(request_a.as_str())
            && record.decision == AuditDecision::Denied
    }));
    assert!(
        !audit.records.iter().any(|record| {
            record.request_id.as_deref() == Some(request_b)
                && record.decision == AuditDecision::Denied
        }),
        "expired request must not be audited as denied"
    );
    assert!(
        !trio
            .hub
            .sent_enrollments()
            .iter()
            .any(|(sender, _, message)| {
                sender == "ADMIN"
                    && message.kind == EnrollmentKind::EnrollmentDenial
                    && message.request_id.as_ref().map(|id| id.as_str()) == Some(request_b)
            }),
        "expired request must not send a denial decision"
    );
    match trio.admin.client.call(IpcRequest::Approvals).await.unwrap() {
        IpcResult::Approvals { requests } => assert!(
            !requests.iter().any(|entry| entry.request == request_b),
            "expired request must be swept from approvals"
        ),
        other => panic!("expected approvals, got {other:?}"),
    }
    trio.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn logout_during_held_decision_fetch_never_grants_or_audits() {
    let mut trio = setup_trio(true).await;
    let admin_prompt = request_new_access(&mut trio).await;
    let request_id = admin_prompt.request.clone();
    wait_for_approval(&mut trio.new.client, "WORK", Some(&request_id)).await;
    wait_for_approval(&mut trio.work.client, "NEW", Some(&request_id)).await;
    let unchanged_fetches = trio.work.engine.enrollment_decision_fetches();
    let processed_before = trio.work.engine.enrollment_decisions_processed();
    let block = trio.hub.block_next_list_devices("WORK");
    let admin_paths = trio.admin.paths.clone();
    let request_for_approve = request_id.clone();
    let approve_task = tokio::spawn(async move {
        let mut client = ready_client(&admin_paths).await;
        client
            .call(IpcRequest::Approve {
                request: request_for_approve,
            })
            .await
    });
    assert!(
        block.wait_entered(Duration::from_secs(3)).await,
        "WORK decision fetch must pause before logout"
    );
    let logout = trio.work.client.call(IpcRequest::Logout).await.unwrap();
    assert!(matches!(
        logout,
        IpcResult::LoggedOut {
            remote_invalidation_incomplete: false
        }
    ));
    assert!(
        trio.work.store.load_credentials().unwrap().is_none(),
        "logout must remove stored credentials"
    );
    block.release();
    let approved = approve_task.await.unwrap().unwrap();
    assert!(matches!(approved, IpcResult::Approved { .. }));
    wait_until(Duration::from_secs(3), || async {
        trio.work.engine.enrollment_decisions_processed() > processed_before
    })
    .await;
    assert_eq!(
        trio.work.engine.enrollment_decision_fetches(),
        unchanged_fetches + 1,
        "logout must drop the in-flight decision without scheduling retries"
    );

    let approvals = trio.work.store.load_approvals().unwrap();
    assert!(
        !approvals
            .approved_devices
            .iter()
            .any(|entry| entry.device_id == "NEW"),
        "in-flight decision after logout must not persist a grant"
    );
    let audit = trio.work.store.load_audit_log().unwrap();
    assert!(
        !audit.records.iter().any(|record| {
            record.request_id.as_deref() == Some(request_id.as_str())
                && record.decision == AuditDecision::Approved
        }),
        "in-flight decision after logout must not audit an approval"
    );
    assert!(
        !trio
            .hub
            .sent_enrollments()
            .iter()
            .any(|(sender, recipient, message)| {
                sender == "WORK"
                    && recipient == "NEW"
                    && message.kind == EnrollmentKind::EnrollmentConfirmed
            }),
        "in-flight decision after logout must not send a confirmation"
    );
    match trio.work.client.call(IpcRequest::Approvals).await.unwrap() {
        IpcResult::Approvals { requests } => assert!(
            requests.is_empty(),
            "logout must clear pending enrollment requests and prompts"
        ),
        other => panic!("expected approvals, got {other:?}"),
    }
    trio.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn remote_denial_clears_requester_prompt_and_audits_denied() {
    let mut trio = setup_trio(true).await;
    let admin_prompt = request_new_access(&mut trio).await;
    let request_id = admin_prompt.request.clone();
    wait_for_approval(&mut trio.new.client, "WORK", Some(&request_id)).await;
    trio.admin
        .client
        .call(IpcRequest::Deny {
            request: request_id.clone(),
        })
        .await
        .unwrap();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    loop {
        match trio.new.client.call(IpcRequest::Approvals).await.unwrap() {
            IpcResult::Approvals { requests } if requests.is_empty() => break,
            IpcResult::Approvals { .. } => {}
            other => panic!("expected approvals, got {other:?}"),
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "requester denial must clear the requester prompt"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let contested = wait_until_terminal_audit(&trio.work.store, &request_id).await;
    assert!(contested.records.iter().any(|record| {
        record.request_id.as_deref() == Some(request_id.as_str())
            && record.decision == AuditDecision::Denied
    }));
    assert!(
        !contested.records.iter().any(|record| {
            record.request_id.as_deref() == Some(request_id.as_str())
                && record.decision == AuditDecision::Approved
        }),
        "denial must not audit an approval"
    );
    let requester_audit = wait_until_terminal_audit(&trio.new.store, &request_id).await;
    let denied = requester_audit
        .records
        .iter()
        .find(|record| {
            record.request_id.as_deref() == Some(request_id.as_str())
                && record.decision == AuditDecision::Denied
        })
        .expect("requester must audit the denial");
    assert_eq!(denied.actor_device, "ADMIN");
    assert_eq!(denied.approver_device.as_deref(), Some("ADMIN"));
    assert_eq!(denied.listener_device.as_deref(), Some("WORK"));
    assert!(
        trio.hub
            .sent_enrollments()
            .into_iter()
            .any(|(sender, recipient, message)| sender == "WORK"
                && recipient == "NEW"
                && message.kind == EnrollmentKind::EnrollmentDenial
                && message.approver.as_ref().map(ProtoDeviceId::as_str) == Some("ADMIN")
                && message.requester_device.as_ref().map(ProtoDeviceId::as_str) == Some("NEW")),
        "listener must relay the remote approver's denial to the requester"
    );
    let approvals = trio.work.store.load_approvals().unwrap();
    assert!(
        !approvals
            .approved_devices
            .iter()
            .any(|entry| entry.device_id == "NEW"),
        "denial must not persist a grant"
    );
    trio.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn swapped_requester_key_invalidates_pending_request() {
    let mut trio = setup_trio(true).await;
    let admin_prompt = request_new_access(&mut trio).await;
    wait_for_approval(&mut trio.work.client, "NEW", Some(&admin_prompt.request)).await;

    // Requester key changes after WORK emitted the challenge.
    trio.hub
        .add_device(USER, "NEW", "curve-key-NEW-swapped", Some("new"), true);
    let err = trio
        .admin
        .client
        .call(IpcRequest::Approve {
            request: admin_prompt.request.clone(),
        })
        .await
        .unwrap_err();
    assert_eq!(err.code, "AUTH_DENIED");
    // Even a signed decision with the stale challenge must fail at WORK after
    // refreshing the requester's key state.
    let challenge = trio
        .hub
        .sent_enrollments()
        .into_iter()
        .find(|(sender, recipient, message)| {
            sender == "WORK"
                && recipient == "ADMIN"
                && message.kind == EnrollmentKind::EnrollmentChallenge
                && message.request_id.as_ref().map(|id| id.as_str())
                    == Some(admin_prompt.request.as_str())
        })
        .expect("challenge message")
        .2;
    let now = now_ms();
    let stale_decision = EnrollmentMessage {
        v: 1,
        kind: EnrollmentKind::EnrollmentApproval,
        id: proto_id(0x71),
        to: proto_device("WORK"),
        sent_ms: TimestampMs::from_millis(now),
        ttl_ms: DurationMs::from_millis(ENROLL_TTL_MS),
        request_id: challenge.request_id.clone(),
        instance: challenge.instance.clone(),
        challenge: challenge.challenge.clone(),
        requester_device: challenge.requester_device.clone(),
        requester_key: Some(PeerKey::new(NEW_KEY).unwrap()),
        approver: Some(proto_device("ADMIN")),
        confirmation_phrase: None,
        single_use: Some(true),
    };
    let processed_before = trio.work.engine.enrollment_decisions_processed();
    trio.hub
        .deliver_enrollment_message("ADMIN", "WORK", stale_decision)
        .unwrap();
    wait_until(Duration::from_secs(3), || async {
        trio.work.engine.enrollment_decisions_processed() > processed_before
    })
    .await;
    assert!(
        !trio
            .work
            .store
            .load_approvals()
            .unwrap()
            .approved_devices
            .iter()
            .any(|entry| entry.device_id == "NEW")
    );
    let work_audit = trio.work.store.load_audit_log().unwrap();
    assert!(work_audit.records.iter().any(|record| {
        record.request_id.as_deref() == Some(admin_prompt.request.as_str())
            && record.decision == AuditDecision::Cancelled
    }));
    assert!(!work_audit.records.iter().any(|record| {
        record.request_id.as_deref() == Some(admin_prompt.request.as_str())
            && record.decision == AuditDecision::Approved
    }));
    trio.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn approver_removal_cancels_pending_and_revokes_derived_grants() {
    let mut trio = setup_trio(true).await;
    let first = request_new_access(&mut trio).await;
    trio.admin
        .client
        .call(IpcRequest::Approve {
            request: first.request.clone(),
        })
        .await
        .unwrap();
    wait_until_grant(&trio.work.store, "NEW", "ADMIN").await;

    // Second request stays pending when ADMIN is removed.
    let second = request_new_access(&mut trio).await;
    assert_ne!(first.request, second.request);
    wait_for_approval(&mut trio.work.client, "NEW", Some(&second.request)).await;

    trio.work
        .client
        .call(IpcRequest::ApproverRemove {
            device: "ADMIN".into(),
        })
        .await
        .unwrap();
    match trio
        .work
        .client
        .call(IpcRequest::ApproverList)
        .await
        .unwrap()
    {
        IpcResult::ApproverList { approvers } => assert!(approvers.is_empty()),
        other => panic!("expected approver list, got {other:?}"),
    }
    match trio.work.client.call(IpcRequest::Approvals).await.unwrap() {
        IpcResult::Approvals { requests } => assert!(requests.is_empty()),
        other => panic!("expected approvals, got {other:?}"),
    }
    let approvals = trio.work.store.load_approvals().unwrap();
    assert!(
        !approvals
            .approved_devices
            .iter()
            .any(|entry| entry.device_id == "NEW")
    );
    assert!(approvals.approvers.is_empty());
    let audit = trio.work.store.load_audit_log().unwrap();
    assert!(audit.records.iter().any(|record| {
        record.decision == AuditDecision::ApproverRemoved
            && record.approver_device.as_deref() == Some("ADMIN")
    }));
    assert!(audit.records.iter().any(|record| {
        record.decision == AuditDecision::Cancelled
            && record.request_id.as_deref() == Some(second.request.as_str())
    }));
    assert!(audit.records.iter().any(|record| {
        record.decision == AuditDecision::Revoked
            && record.requester_device.as_deref() == Some("NEW")
    }));

    // ADMIN still holds its stale prompt; its decision must not grant WORK.
    let stale = wait_for_approval(&mut trio.admin.client, "NEW", Some(&second.request)).await;
    assert_eq!(stale.request, second.request);
    let inbound_before = trio.work.engine.enrollment_events_processed();
    let _ = trio
        .admin
        .client
        .call(IpcRequest::Approve {
            request: stale.request.clone(),
        })
        .await;
    wait_for_enrollment_events(trio.work.engine.as_ref(), inbound_before + 1).await;
    wait_for_enrollment_decisions_to_settle(trio.work.engine.as_ref()).await;
    assert!(
        !trio
            .work
            .store
            .load_approvals()
            .unwrap()
            .approved_devices
            .iter()
            .any(|entry| entry.device_id == "NEW")
    );
    assert!(
        !trio
            .work
            .store
            .load_audit_log()
            .unwrap()
            .records
            .iter()
            .any(|record| {
                record.decision == AuditDecision::Approved
                    && record.request_id.as_deref() == Some(second.request.as_str())
            })
    );
    trio.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn trust_change_cancels_pending_and_revokes_derived_grants() {
    let mut trio = setup_trio(true).await;
    let first = request_new_access(&mut trio).await;
    trio.admin
        .client
        .call(IpcRequest::Approve {
            request: first.request.clone(),
        })
        .await
        .unwrap();
    wait_until_grant(&trio.work.store, "NEW", "ADMIN").await;

    let second = request_new_access(&mut trio).await;
    assert_ne!(first.request, second.request);
    wait_for_approval(&mut trio.work.client, "NEW", Some(&second.request)).await;

    trio.hub.deliver_sync_control(
        "WORK",
        mxcat_runtime::SyncControl::TrustChanged {
            revoked_devices: vec!["ADMIN".into()],
            changed_devices: Vec::new(),
        },
    );
    let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    loop {
        let approvals = trio.work.store.load_approvals().unwrap();
        let persisted_ok = !approvals
            .approved_devices
            .iter()
            .any(|entry| entry.device_id == "NEW" || entry.device_id == "ADMIN")
            && approvals.approvers.is_empty();
        let synced_ok = trio.hub.approvals_synced_to("WORK").is_some_and(|synced| {
            !synced
                .approved_devices
                .iter()
                .any(|entry| entry.device_id == "NEW" || entry.device_id == "ADMIN")
                && synced.approvers.is_empty()
        });
        if persisted_ok && synced_ok {
            break;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "trust change must persist and sync derived grant and approver removal"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    match trio.work.client.call(IpcRequest::Approvals).await.unwrap() {
        IpcResult::Approvals { requests } => assert!(requests.is_empty()),
        other => panic!("expected approvals, got {other:?}"),
    }
    match trio
        .work
        .client
        .call(IpcRequest::ApproverList)
        .await
        .unwrap()
    {
        IpcResult::ApproverList { approvers } => assert!(approvers.is_empty()),
        other => panic!("expected approver list, got {other:?}"),
    }
    let audit = trio.work.store.load_audit_log().unwrap();
    assert!(audit.records.iter().any(|record| {
        record.decision == AuditDecision::Cancelled
            && record.request_id.as_deref() == Some(second.request.as_str())
    }));
    assert!(audit.records.iter().any(|record| {
        record.decision == AuditDecision::Revoked
            && record.requester_device.as_deref() == Some("NEW")
    }));
    assert!(audit.records.iter().any(|record| {
        record.decision == AuditDecision::ApproverRemoved
            && record.approver_device.as_deref() == Some("ADMIN")
    }));

    // Both devices remain Matrix-verified, but the removed approval/approver must
    // not be re-applied when the directory is refreshed.
    match trio.work.client.call(IpcRequest::Devices).await.unwrap() {
        IpcResult::Devices { devices } => {
            for device in ["NEW", "ADMIN"] {
                let entry = devices
                    .iter()
                    .find(|entry| entry.device_id == device)
                    .expect("device listed");
                assert!(entry.verified);
                assert!(!entry.approved, "stale approval re-applied for {device}");
            }
        }
        other => panic!("expected devices, got {other:?}"),
    }

    // ADMIN still holds its stale prompt; its decision must not grant WORK.
    let stale = wait_for_approval(&mut trio.admin.client, "NEW", Some(&second.request)).await;
    let inbound_before = trio.work.engine.enrollment_events_processed();
    let _ = trio
        .admin
        .client
        .call(IpcRequest::Approve {
            request: stale.request.clone(),
        })
        .await;
    wait_for_enrollment_events(trio.work.engine.as_ref(), inbound_before + 1).await;
    wait_for_enrollment_decisions_to_settle(trio.work.engine.as_ref()).await;
    assert!(
        !trio
            .work
            .store
            .load_approvals()
            .unwrap()
            .approved_devices
            .iter()
            .any(|entry| entry.device_id == "NEW")
    );
    assert!(
        !trio
            .work
            .store
            .load_audit_log()
            .unwrap()
            .records
            .iter()
            .any(|record| {
                record.decision == AuditDecision::Approved
                    && record.request_id.as_deref() == Some(second.request.as_str())
            })
    );
    trio.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn room_protocol_spoof_label_and_unauthorized_decision_do_not_grant() {
    let mut trio = setup_trio(true).await;
    let admin_prompt = request_new_access(&mut trio).await;
    wait_for_approval(&mut trio.work.client, "NEW", Some(&admin_prompt.request)).await;
    let sent = trio.hub.sent_enrollments();
    let challenge = sent
        .iter()
        .find(|(sender, recipient, message)| {
            sender == "WORK"
                && recipient == "ADMIN"
                && message.kind == EnrollmentKind::EnrollmentChallenge
        })
        .expect("challenge to approver")
        .2
        .clone();
    let now = now_ms();
    let enrollment_before = trio.work.engine.enrollment_events_processed();
    let protocol_before = trio.work.engine.protocol_events_processed();

    // SPOOF has display label ADMIN but is not the named approver device.
    let forged = EnrollmentMessage {
        v: 1,
        kind: EnrollmentKind::EnrollmentApproval,
        id: proto_id(0x91),
        to: proto_device("WORK"),
        sent_ms: TimestampMs::from_millis(now),
        ttl_ms: DurationMs::from_millis(ENROLL_TTL_MS),
        request_id: challenge.request_id.clone(),
        instance: challenge.instance.clone(),
        challenge: challenge.challenge.clone(),
        requester_device: challenge.requester_device.clone(),
        requester_key: challenge.requester_key.clone(),
        approver: Some(proto_device("ADMIN")),
        confirmation_phrase: None,
        single_use: Some(true),
    };
    trio.hub
        .deliver_enrollment_message("SPOOF", "WORK", forged)
        .unwrap();
    let spoof_approver = EnrollmentMessage {
        v: 1,
        kind: EnrollmentKind::EnrollmentApproval,
        id: proto_id(0x92),
        to: proto_device("WORK"),
        sent_ms: TimestampMs::from_millis(now),
        ttl_ms: DurationMs::from_millis(ENROLL_TTL_MS),
        request_id: challenge.request_id.clone(),
        instance: challenge.instance.clone(),
        challenge: challenge.challenge.clone(),
        requester_device: challenge.requester_device.clone(),
        requester_key: challenge.requester_key.clone(),
        approver: Some(proto_device("SPOOF")),
        confirmation_phrase: None,
        single_use: Some(true),
    };
    trio.hub
        .deliver_enrollment_message("SPOOF", "WORK", spoof_approver)
        .unwrap();

    // SPOOF cannot request access naming itself as approver.
    let spoof_request = EnrollmentMessage {
        v: 1,
        kind: EnrollmentKind::EnrollmentRequest,
        id: proto_id(0x94),
        to: proto_device("WORK"),
        sent_ms: TimestampMs::from_millis(now),
        ttl_ms: DurationMs::from_millis(ENROLL_TTL_MS),
        request_id: None,
        instance: None,
        challenge: None,
        requester_device: Some(proto_device("SPOOF")),
        requester_key: Some(PeerKey::new(SPOOF_KEY).unwrap()),
        approver: Some(proto_device("SPOOF")),
        confirmation_phrase: None,
        single_use: Some(true),
    };
    trio.hub
        .deliver_enrollment_message("SPOOF", "WORK", spoof_request)
        .unwrap();

    // Ordinary protocol-family message phrased/close-shaped cannot approve.
    let close = Message::from_json_str(&format!(
        r#"{{"v":1,"kind":"close","id":"{}","to":"WORK","service":"foo","sent_ms":{now},"ttl_ms":30000,"session":"{}"}}"#,
        proto_id(0x95).as_str(),
        hex::encode([0x55u8; 16])
    ))
    .unwrap();
    trio.hub.inject_inbound_event(
        "WORK",
        mxcat_runtime::InboundEvent::Protocol(mxcat_runtime::InboundProtocol {
            sender_device: "SPOOF".into(),
            sender_key: SPOOF_KEY.into(),
            sender_key_fingerprint: key_fingerprint(SPOOF_KEY),
            verified: true,
            approved: true,
            message: close,
        }),
    );

    // Expired enrollment request is ignored even from a verified device.
    let expired = EnrollmentMessage {
        v: 1,
        kind: EnrollmentKind::EnrollmentRequest,
        id: proto_id(0x96),
        to: proto_device("WORK"),
        sent_ms: TimestampMs::from_millis(now.saturating_sub(300_000)),
        ttl_ms: DurationMs::from_millis(ENROLL_TTL_MS),
        request_id: None,
        instance: None,
        challenge: None,
        requester_device: Some(proto_device("NEW")),
        requester_key: Some(PeerKey::new(NEW_KEY).unwrap()),
        approver: Some(proto_device("WORK")),
        confirmation_phrase: None,
        single_use: Some(true),
    };
    trio.hub
        .deliver_enrollment_message("NEW", "WORK", expired)
        .unwrap();

    // A remote approver authority change message is ignored; authority is a
    // local explicit designation only.
    let forged_approver_add = EnrollmentMessage {
        v: 1,
        kind: EnrollmentKind::ApproverAdd,
        id: proto_id(0x97),
        to: proto_device("WORK"),
        sent_ms: TimestampMs::from_millis(now),
        ttl_ms: DurationMs::from_millis(ENROLL_TTL_MS),
        request_id: None,
        instance: None,
        challenge: None,
        requester_device: None,
        requester_key: None,
        approver: Some(proto_device("SPOOF")),
        confirmation_phrase: None,
        single_use: None,
    };
    trio.hub
        .deliver_enrollment_message("ADMIN", "WORK", forged_approver_add)
        .unwrap();

    wait_for_enrollment_events(trio.work.engine.as_ref(), enrollment_before + 5).await;
    wait_until(Duration::from_secs(3), || async {
        trio.work.engine.protocol_events_processed() > protocol_before
    })
    .await;
    wait_for_enrollment_decisions_to_settle(trio.work.engine.as_ref()).await;
    let approvals = trio.work.store.load_approvals().unwrap();
    assert!(
        !approvals
            .approved_devices
            .iter()
            .any(|entry| entry.device_id == "NEW" || entry.device_id == "SPOOF")
    );
    match trio
        .work
        .client
        .call(IpcRequest::ApproverList)
        .await
        .unwrap()
    {
        IpcResult::ApproverList { approvers } => assert_eq!(approvers, vec!["ADMIN".to_owned()]),
        other => panic!("expected approver list, got {other:?}"),
    }
    match trio.work.client.call(IpcRequest::Approvals).await.unwrap() {
        IpcResult::Approvals { requests } => {
            assert_eq!(requests.len(), 1);
            assert_eq!(requests[0].request, admin_prompt.request);
            assert_eq!(requests[0].device, "NEW");
        }
        other => panic!("expected approvals, got {other:?}"),
    }
    trio.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn request_access_rejects_unverified_requester_before_sending() {
    let env = EngineEnv::new("enroll-unverified-requester");
    let hub = LoopbackHub::new();
    hub.add_device(USER, "NEW", NEW_KEY, Some("new"), false);
    hub.add_device(USER, "WORK", WORK_KEY, Some("work"), true);
    let work_fp = key_fingerprint(WORK_KEY);
    let new_paths = env.paths("new");
    {
        let store = env.store(&new_paths);
        store
            .save_credentials(&credentials_for(USER, "NEW"))
            .unwrap();
        store
            .save_approvals(&approvals_for(&[("WORK", &work_fp)]))
            .unwrap();
    }
    let work_paths = env.paths("work");
    {
        let store = env.store(&work_paths);
        store
            .save_credentials(&credentials_for(USER, "WORK"))
            .unwrap();
        store.save_approvals(&approvals_for(&[])).unwrap();
    }
    let mut new = spawn_device(&env, &hub, "new", "NEW", NEW_KEY).await;
    let mut work = spawn_device(&env, &hub, "work", "WORK", WORK_KEY).await;

    let error = new
        .client
        .call(IpcRequest::RequestAccess {
            device: "WORK".into(),
        })
        .await
        .expect_err("unverified requester must fail locally");
    assert_eq!(error.code, "TRUST_REQUIRED");
    assert!(
        error
            .message
            .contains("current device is not Matrix-verified")
    );
    assert!(
        hub.sent_enrollments().is_empty(),
        "unverified requester must not send an enrollment event"
    );

    hub.set_device_key("NEW", "curve-key-NEW-mismatch", true);
    let error = new
        .client
        .call(IpcRequest::RequestAccess {
            device: "WORK".into(),
        })
        .await
        .expect_err("key mismatch must fail locally");
    assert_eq!(error.code, "TRUST_REQUIRED");
    assert!(error.message.contains("key does not match"));
    assert!(
        hub.sent_enrollments().is_empty(),
        "key-mismatched requester must not send an enrollment event"
    );

    hub.set_device_key("NEW", NEW_KEY, true);
    let requested = new
        .client
        .call(IpcRequest::RequestAccess {
            device: "WORK".into(),
        })
        .await
        .expect("verified requester sends access request");
    assert!(matches!(requested, IpcResult::AccessRequested { .. }));
    wait_for_approval(&mut work.client, "NEW", None).await;

    new.cancel.cancel();
    work.cancel.cancel();
    assert_eq!(new.handle.await.unwrap().unwrap().remaining_tasks, 0);
    assert_eq!(work.handle.await.unwrap().unwrap().remaining_tasks, 0);
    let _env = env;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn locked_profile_rejects_enrollment_and_approval_commands_without_side_effects() {
    let env = EngineEnv::new("enroll-lock-guard");
    let hub = LoopbackHub::new();
    let listener_key = "curve-key-LISTENER-LOCK";
    let connector_key = "curve-key-CONNECTOR-LOCK";
    hub.add_device(USER, "LISTENER1", listener_key, Some("listener"), true);
    hub.add_device(USER, "CONNECTOR1", connector_key, Some("connector"), true);
    let listener_fp = key_fingerprint(listener_key);
    let connector_fp = key_fingerprint(connector_key);

    let listener_paths = env.paths("listener");
    let listener_store_impl = ProfileStateStore::open(
        &listener_paths,
        Arc::new(UnlockablePassphraseKeyProvider::with_iterations(1)),
    )
    .expect("open listener store");
    listener_store_impl
        .unlock("lock-guard-passphrase")
        .expect("unlock listener store");
    listener_store_impl
        .save_credentials(&credentials_for(USER, "LISTENER1"))
        .unwrap();
    listener_store_impl
        .save_approvals(&approvals_for(&[("CONNECTOR1", &connector_fp)]))
        .unwrap();
    let listener_store: Arc<dyn StateStore> = Arc::new(listener_store_impl);

    let connector_paths = env.paths("connector");
    {
        let store = env.store(&connector_paths);
        store
            .save_credentials(&credentials_for(USER, "CONNECTOR1"))
            .unwrap();
        store
            .save_approvals(&approvals_for(&[("LISTENER1", &listener_fp)]))
            .unwrap();
    }

    let mut listener = spawn_device_with_store(
        &hub,
        listener_paths,
        "LISTENER1",
        listener_key,
        listener_store.clone(),
    )
    .await;
    let mut connector = spawn_device(&env, &hub, "connector", "CONNECTOR1", connector_key).await;

    let requested = connector
        .client
        .call(IpcRequest::RequestAccess {
            device: "LISTENER1".into(),
        })
        .await
        .unwrap();
    let IpcResult::AccessRequested { request, .. } = requested else {
        panic!("expected AccessRequested");
    };
    let prompt = wait_for_approval(&mut listener.client, "CONNECTOR1", None).await;
    assert_eq!(prompt.request, request);
    wait_until(Duration::from_secs(3), || async {
        let audit_persisted = listener_store.load_audit_log().is_ok_and(|log| {
            log.records.iter().any(|record| {
                record.request_id.as_deref() == Some(request.as_str())
                    && record.decision == AuditDecision::Requested
            })
        });
        let challenge_sent = hub
            .sent_enrollments()
            .iter()
            .any(|(sender, recipient, message)| {
                sender == "LISTENER1"
                    && recipient == "CONNECTOR1"
                    && message.kind == EnrollmentKind::EnrollmentChallenge
            });
        audit_persisted && challenge_sent
    })
    .await;

    let approvals_before = listener_store.load_approvals().unwrap();
    let audit_before = listener_store.load_audit_log().unwrap();
    let list_calls_before = hub.list_devices_calls_for("LISTENER1");
    let sent_before = hub.sent_enrollments().len();
    let synced_before = hub.approvals_synced_to("LISTENER1");

    let locked = listener.client.call(IpcRequest::Lock).await.unwrap();
    assert!(matches!(locked, IpcResult::Locked));
    assert!(listener_store.is_locked());

    for request in [
        IpcRequest::Approve {
            request: prompt.request.clone(),
        },
        IpcRequest::Deny {
            request: prompt.request.clone(),
        },
        IpcRequest::RequestAccess {
            device: "CONNECTOR1".into(),
        },
        IpcRequest::ApproverAdd {
            device: "CONNECTOR1".into(),
        },
        IpcRequest::ApproverRemove {
            device: "CONNECTOR1".into(),
        },
        IpcRequest::ApproverList,
        IpcRequest::Approvals,
        IpcRequest::Revoke {
            device: "CONNECTOR1".into(),
        },
        IpcRequest::Trust {
            device: "CONNECTOR1".into(),
        },
        IpcRequest::Verify {
            device: "CONNECTOR1".into(),
        },
        IpcRequest::VerifyPoll {
            device: "CONNECTOR1".into(),
            include_symbols: true,
        },
        IpcRequest::VerifyRespond {
            device: "CONNECTOR1".into(),
            confirm: true,
        },
        IpcRequest::VerifyCancel {
            device: "CONNECTOR1".into(),
        },
    ] {
        let error = listener
            .client
            .call(request)
            .await
            .expect_err("locked profile command must fail");
        assert_eq!(error.code, "STORE_LOCKED", "unexpected error: {error:?}");
        assert_eq!(error.exit_code(), 3);
    }

    assert!(listener_store.is_locked());
    assert_eq!(listener_store.load_approvals().unwrap(), approvals_before);
    assert_eq!(listener_store.load_audit_log().unwrap(), audit_before);
    assert_eq!(
        hub.list_devices_calls_for("LISTENER1"),
        list_calls_before,
        "locked enrollment/verifier commands must not call backend list_devices"
    );
    assert_eq!(
        hub.sent_enrollments().len(),
        sent_before,
        "locked commands must not send enrollment messages"
    );
    assert_eq!(
        hub.approvals_synced_to("LISTENER1"),
        synced_before,
        "locked commands must not sync approvals to the backend"
    );

    let unlocked = listener
        .client
        .call(IpcRequest::Unlock {
            passphrase: SecretText::new("lock-guard-passphrase"),
        })
        .await
        .expect("unlock listener");
    assert!(matches!(unlocked, IpcResult::Unlocked { .. }));
    match listener.client.call(IpcRequest::Approvals).await.unwrap() {
        IpcResult::Approvals { requests } => {
            assert_eq!(requests.len(), 1);
            assert_eq!(requests[0].request, prompt.request);
            assert_eq!(requests[0].device, "CONNECTOR1");
        }
        other => panic!("expected approvals, got {other:?}"),
    }
    listener
        .client
        .call(IpcRequest::Approve {
            request: prompt.request,
        })
        .await
        .expect("pending request survives failed locked decisions");

    listener.cancel.cancel();
    connector.cancel.cancel();
    assert_eq!(listener.handle.await.unwrap().unwrap().remaining_tasks, 0);
    assert_eq!(connector.handle.await.unwrap().unwrap().remaining_tasks, 0);
    let _env = env;
}

#[allow(clippy::too_many_arguments)]
async fn spawn_unlockable_device(
    env: &EngineEnv,
    hub: &Arc<LoopbackHub>,
    profile: &str,
    device: &str,
    key: &str,
    passphrase: &str,
    peer: &str,
    peer_key: &str,
) -> DeviceRuntime {
    let paths = env.paths(profile);
    let store_impl = ProfileStateStore::open(
        &paths,
        Arc::new(UnlockablePassphraseKeyProvider::with_iterations(1)),
    )
    .expect("open unlockable store");
    store_impl.unlock(passphrase).expect("unlock store");
    store_impl
        .save_credentials(&credentials_for(USER, device))
        .unwrap();
    let peer_fp = key_fingerprint(peer_key);
    store_impl
        .save_approvals(&approvals_for(&[(peer, &peer_fp)]))
        .unwrap();
    let store: Arc<dyn StateStore> = Arc::new(store_impl);
    spawn_device_with_store(hub, paths, device, key, store).await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn lock_waits_for_inflight_request_access_before_locking() {
    let env = EngineEnv::new("enroll-lock-request-access-race");
    let hub = LoopbackHub::new();
    let connector_key = "curve-key-CONNECTOR-RACE";
    let listener_key = "curve-key-LISTENER-RACE";
    hub.add_device(USER, "CONNECTOR1", connector_key, Some("connector"), true);
    hub.add_device(USER, "LISTENER1", listener_key, Some("listener"), true);
    let _listener_inbox = LoopbackBackend::new(
        hub.clone(),
        loopback_identity(USER, "LISTENER1", listener_key),
    );
    let mut connector = spawn_unlockable_device(
        &env,
        &hub,
        "connector",
        "CONNECTOR1",
        connector_key,
        "race-passphrase",
        "LISTENER1",
        listener_key,
    )
    .await;

    let gate = hub.block_next_list_devices("CONNECTOR1");
    let request_paths = connector.paths.clone();
    let request_task = tokio::spawn(async move {
        let mut client = ready_client(&request_paths).await;
        client
            .call(IpcRequest::RequestAccess {
                device: "LISTENER1".into(),
            })
            .await
    });
    assert!(
        gate.wait_entered(Duration::from_secs(3)).await,
        "RequestAccess must pause in backend list_devices"
    );
    let lock_paths = connector.paths.clone();
    let mut lock_task = tokio::spawn(async move {
        let mut client = ready_client(&lock_paths).await;
        client.call(IpcRequest::Lock).await
    });
    assert!(
        tokio::time::timeout(Duration::from_millis(150), &mut lock_task)
            .await
            .is_err(),
        "Lock must wait for the in-flight unlocked command to finish"
    );
    gate.release();
    let requested = request_task
        .await
        .expect("request join")
        .expect("request completes before lock");
    assert!(matches!(requested, IpcResult::AccessRequested { .. }));
    let locked = lock_task.await.expect("lock join").expect("lock result");
    assert!(matches!(locked, IpcResult::Locked));
    assert!(connector.store.is_locked());

    let sent_after_lock = hub.sent_enrollments().len();
    let approvals_after_lock = connector.store.load_approvals().unwrap();
    let audit_after_lock = connector.store.load_audit_log().unwrap();
    assert_eq!(
        sent_after_lock, 1,
        "request access sends before Lock returns"
    );
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert_eq!(hub.sent_enrollments().len(), sent_after_lock);
    assert_eq!(
        connector.store.load_approvals().unwrap(),
        approvals_after_lock
    );
    assert_eq!(connector.store.load_audit_log().unwrap(), audit_after_lock);
    let blocked = connector
        .client
        .call(IpcRequest::RequestAccess {
            device: "LISTENER1".into(),
        })
        .await
        .expect_err("new unlocked command after Lock returns must fail closed");
    assert_eq!(blocked.code, "STORE_LOCKED");

    for device in [connector] {
        device.cancel.cancel();
        assert_eq!(device.handle.await.unwrap().unwrap().remaining_tasks, 0);
    }
    let _env = env;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn lock_waits_for_inflight_approve_verification_before_locking() {
    let env = EngineEnv::new("enroll-lock-approve-race");
    let hub = LoopbackHub::new();
    let listener_key = "curve-key-LISTENER-APPROVE-RACE";
    let connector_key = "curve-key-CONNECTOR-APPROVE-RACE";
    hub.add_device(USER, "LISTENER1", listener_key, Some("listener"), true);
    hub.add_device(USER, "CONNECTOR1", connector_key, Some("connector"), true);
    // Keep the requester's inbox open without a daemon consuming the
    // confirmation asynchronously after Lock returns.
    let _connector_inbox = LoopbackBackend::new(
        hub.clone(),
        loopback_identity(USER, "CONNECTOR1", connector_key),
    );
    let mut listener = spawn_unlockable_device(
        &env,
        &hub,
        "listener",
        "LISTENER1",
        listener_key,
        "approve-passphrase",
        "CONNECTOR1",
        connector_key,
    )
    .await;

    let now = now_ms();
    let request_message = EnrollmentMessage {
        v: 1,
        kind: EnrollmentKind::EnrollmentRequest,
        id: proto_id(0xa1),
        to: proto_device("LISTENER1"),
        sent_ms: TimestampMs::from_millis(now),
        ttl_ms: DurationMs::from_millis(ENROLL_TTL_MS),
        request_id: None,
        instance: None,
        challenge: None,
        requester_device: Some(proto_device("CONNECTOR1")),
        requester_key: Some(PeerKey::new(connector_key).unwrap()),
        approver: Some(proto_device("LISTENER1")),
        confirmation_phrase: None,
        single_use: Some(true),
    };
    hub.deliver_enrollment_message("CONNECTOR1", "LISTENER1", request_message)
        .unwrap();
    let prompt = wait_for_approval(&mut listener.client, "CONNECTOR1", None).await;
    wait_until(Duration::from_secs(3), || async {
        let audit_persisted = listener.store.load_audit_log().is_ok_and(|log| {
            log.records.iter().any(|record| {
                record.request_id.as_deref() == Some(prompt.request.as_str())
                    && record.decision == AuditDecision::Requested
            })
        });
        let challenge_sent = hub
            .sent_enrollments()
            .iter()
            .any(|(sender, recipient, message)| {
                sender == "LISTENER1"
                    && recipient == "CONNECTOR1"
                    && message.kind == EnrollmentKind::EnrollmentChallenge
            });
        audit_persisted && challenge_sent
    })
    .await;

    let gate = hub.block_next_list_devices("LISTENER1");
    let approve_paths = listener.paths.clone();
    let approve_request = prompt.request.clone();
    let approve_task = tokio::spawn(async move {
        let mut client = ready_client(&approve_paths).await;
        client
            .call(IpcRequest::Approve {
                request: approve_request,
            })
            .await
    });
    assert!(
        gate.wait_entered(Duration::from_secs(3)).await,
        "Approve must pause in backend list_devices requester verification"
    );
    let lock_paths = listener.paths.clone();
    let mut lock_task = tokio::spawn(async move {
        let mut client = ready_client(&lock_paths).await;
        client.call(IpcRequest::Lock).await
    });
    assert!(
        tokio::time::timeout(Duration::from_millis(150), &mut lock_task)
            .await
            .is_err(),
        "Lock must wait for the in-flight Approve to finish"
    );
    gate.release();
    let approved = approve_task
        .await
        .expect("approve join")
        .expect("approve completes before lock");
    assert!(matches!(approved, IpcResult::Approved { .. }));
    let locked = lock_task.await.expect("lock join").expect("lock result");
    assert!(matches!(locked, IpcResult::Locked));
    assert!(listener.store.is_locked());

    let sent_after_lock = hub.sent_enrollments().len();
    let approvals_after_lock = listener.store.load_approvals().unwrap();
    let audit_after_lock = listener.store.load_audit_log().unwrap();
    assert!(
        audit_after_lock.records.iter().any(|record| {
            record.request_id.as_deref() == Some(prompt.request.as_str())
                && record.decision == AuditDecision::Approved
        }),
        "approval audit commit must happen before Lock returns"
    );
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert_eq!(hub.sent_enrollments().len(), sent_after_lock);
    assert_eq!(
        listener.store.load_approvals().unwrap(),
        approvals_after_lock
    );
    assert_eq!(listener.store.load_audit_log().unwrap(), audit_after_lock);
    let blocked = listener
        .client
        .call(IpcRequest::Approve {
            request: prompt.request,
        })
        .await
        .expect_err("new unlocked command after Lock returns must fail closed");
    assert_eq!(blocked.code, "STORE_LOCKED");

    listener.cancel.cancel();
    assert_eq!(listener.handle.await.unwrap().unwrap().remaining_tasks, 0);
    let _env = env;
}

#[tokio::test]
async fn live_enrollment_transport_without_attached_session_fails_closed() {
    let backend = ProductionMatrixBackend::new();
    let now = now_ms();
    let message = EnrollmentMessage {
        v: 1,
        kind: EnrollmentKind::EnrollmentRequest,
        id: proto_id(0x77),
        to: proto_device("WORK"),
        sent_ms: TimestampMs::from_millis(now),
        ttl_ms: DurationMs::from_millis(ENROLL_TTL_MS),
        request_id: None,
        instance: None,
        challenge: None,
        requester_device: Some(proto_device("NEW")),
        requester_key: Some(PeerKey::new(NEW_KEY).unwrap()),
        approver: Some(proto_device("ADMIN")),
        confirmation_phrase: None,
        single_use: Some(true),
    };
    let error = backend.send_enrollment("WORK", message).await.unwrap_err();
    assert!(matches!(error, EngineError::BackendUnavailable(_)));
    let error = backend.next_inbound().await.unwrap_err();
    assert!(matches!(error, EngineError::BackendUnavailable(_)));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn revoke_device_cancels_pending_request_and_audits_cancelled() {
    let mut trio = setup_trio(true).await;
    let admin_prompt = request_new_access(&mut trio).await;
    let request_id = admin_prompt.request.clone();
    wait_for_approval(&mut trio.work.client, "NEW", Some(&request_id)).await;

    let revoked = trio
        .work
        .client
        .call(IpcRequest::Revoke {
            device: "NEW".into(),
        })
        .await
        .expect("revoke device with pending request");
    assert!(matches!(revoked, IpcResult::Revoked { .. }));
    match trio.work.client.call(IpcRequest::Approvals).await.unwrap() {
        IpcResult::Approvals { requests } => assert!(
            requests.is_empty(),
            "revoke must cancel pending requests for the revoked device"
        ),
        other => panic!("expected Approvals, got {other:?}"),
    }
    let stale_approve = trio
        .work
        .client
        .call(IpcRequest::Approve {
            request: request_id.clone(),
        })
        .await
        .expect_err("stale approval after revoke must fail");
    assert_eq!(stale_approve.code, "NOT_FOUND");
    let approvals = trio.work.store.load_approvals().unwrap();
    assert!(
        approvals
            .approved_devices
            .iter()
            .all(|entry| entry.device_id != "NEW"),
        "revoked device must not gain approval"
    );
    let audit = trio.work.store.load_audit_log().unwrap();
    assert!(audit.records.iter().any(|record| {
        record.request_id.as_deref() == Some(request_id.as_str())
            && record.decision == AuditDecision::Cancelled
    }));
    trio.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn revoke_approver_cancels_pending_request_for_derived_revoked_device() {
    let mut trio = setup_trio(true).await;
    trio.work
        .client
        .call(IpcRequest::Trust {
            device: "SPOOF".into(),
        })
        .await
        .expect("trust SPOOF on WORK");
    trio.work
        .client
        .call(IpcRequest::ApproverAdd {
            device: "SPOOF".into(),
        })
        .await
        .expect("add SPOOF approver on WORK");

    let spoof_paths = trio.env.paths("spoof");
    {
        let store = trio.env.store(&spoof_paths);
        store
            .save_credentials(&credentials_for(USER, "SPOOF"))
            .unwrap();
        store
            .save_approvals(&approvals_for(&[("WORK", &key_fingerprint(WORK_KEY))]))
            .unwrap();
    }
    let spoof_engine = Arc::new(RuntimeEngine::with_backends(
        LoopbackBackend::new(
            trio.hub.clone(),
            loopback_identity(USER, "SPOOF", SPOOF_KEY),
        ),
        LoopbackRtcBackend::new(trio.hub.clone(), "SPOOF"),
    ));
    let spoof_cancel = CancellationToken::new();
    let spoof_handle = spawn_engine_daemon(
        DaemonConfig::new(spoof_paths.clone()).unwrap(),
        spoof_engine,
        trio.env.store(&spoof_paths),
        spoof_cancel.clone(),
    )
    .await;
    let mut spoof_client = ready_client(&spoof_paths).await;

    let now = now_ms();
    let first = EnrollmentMessage {
        v: 1,
        kind: EnrollmentKind::EnrollmentRequest,
        id: proto_id(0x71),
        to: proto_device("WORK"),
        sent_ms: TimestampMs::from_millis(now),
        ttl_ms: DurationMs::from_millis(ENROLL_TTL_MS),
        request_id: None,
        instance: None,
        challenge: None,
        requester_device: Some(proto_device("NEW")),
        requester_key: Some(PeerKey::new(NEW_KEY).unwrap()),
        approver: Some(proto_device("SPOOF")),
        confirmation_phrase: None,
        single_use: Some(true),
    };
    let first_id = first.id.as_str().to_owned();
    trio.hub
        .deliver_enrollment_message("NEW", "WORK", first)
        .unwrap();
    let spoof_prompt = wait_for_approval(&mut spoof_client, "NEW", Some(&first_id)).await;
    spoof_client
        .call(IpcRequest::Approve {
            request: spoof_prompt.request.clone(),
        })
        .await
        .expect("SPOOF approves NEW");
    wait_until_grant(&trio.work.store, "NEW", "SPOOF").await;

    let second = EnrollmentMessage {
        v: 1,
        kind: EnrollmentKind::EnrollmentRequest,
        id: proto_id(0x72),
        to: proto_device("WORK"),
        sent_ms: TimestampMs::from_millis(now_ms()),
        ttl_ms: DurationMs::from_millis(ENROLL_TTL_MS),
        request_id: None,
        instance: None,
        challenge: None,
        requester_device: Some(proto_device("NEW")),
        requester_key: Some(PeerKey::new(NEW_KEY).unwrap()),
        approver: Some(proto_device("ADMIN")),
        confirmation_phrase: None,
        single_use: Some(true),
    };
    let second_id = second.id.as_str().to_owned();
    trio.hub
        .deliver_enrollment_message("NEW", "WORK", second)
        .unwrap();
    wait_for_approval(&mut trio.work.client, "NEW", Some(&second_id)).await;

    trio.work
        .client
        .call(IpcRequest::Revoke {
            device: "SPOOF".into(),
        })
        .await
        .expect("revoke SPOOF approver");
    match trio.work.client.call(IpcRequest::Approvals).await.unwrap() {
        IpcResult::Approvals { requests } => assert!(
            requests.is_empty(),
            "derived revocation must cancel pending requests for the derived device"
        ),
        other => panic!("expected Approvals, got {other:?}"),
    }
    let stale_approve = trio
        .work
        .client
        .call(IpcRequest::Approve {
            request: second_id.clone(),
        })
        .await
        .expect_err("stale approval for derived-revoked device must fail");
    assert_eq!(stale_approve.code, "NOT_FOUND");
    let approvals = trio.work.store.load_approvals().unwrap();
    assert!(
        approvals
            .approved_devices
            .iter()
            .all(|entry| entry.device_id != "NEW" && entry.device_id != "SPOOF"),
        "derived grant and revoked approver must be removed"
    );
    assert!(
        approvals
            .approvers
            .iter()
            .all(|approver| approver.device_id != "SPOOF"),
        "revoked approver must be removed"
    );
    let audit = trio.work.store.load_audit_log().unwrap();
    assert!(audit.records.iter().any(|record| {
        record.request_id.as_deref() == Some(second_id.as_str())
            && record.decision == AuditDecision::Cancelled
    }));
    assert!(audit.records.iter().any(|record| {
        record.decision == AuditDecision::Revoked
            && record.requester_device.as_deref() == Some("NEW")
    }));

    drop(spoof_client);
    spoof_cancel.cancel();
    let report = spoof_handle.await.unwrap().unwrap();
    assert_eq!(report.remaining_tasks, 0);
    trio.shutdown().await;
}
