// SPDX-FileCopyrightText: 2026 mxcat contributors
// SPDX-License-Identifier: MPL-2.0

use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use mxcat_core::model::{PeerApproval, PeerVerification};
use mxcat_core::{
    AuthorizationMethod, AuthorizedSession, ChallengeId, DeviceId, FactorGeneration, Generation,
    PolicyGeneration, ServiceName, SessionId, TotpAdmissionRecheck, TotpAuthorizer, TotpBinding,
    TotpCode, TotpConnectionId, TotpFactorName, TotpInstallationId, TotpRecheckOutcome,
    TotpResponse, TotpResponseOutcome, TotpVerifier, VerifiedPeer, VerifiedSessionContext,
};
use mxcat_totp::TotpSeed;
use totp_rs::{Algorithm, Builder, Secret};

use super::*;
use crate::store::{PathEnv, SecretText};

static NEXT_ENV: AtomicU64 = AtomicU64::new(0);

struct TestEnv {
    base: PathBuf,
    paths: ProfilePaths,
}

impl TestEnv {
    fn new(label: &str) -> Self {
        let id = NEXT_ENV.fetch_add(1, Ordering::Relaxed);
        let base = std::env::temp_dir().join(format!(
            "mxcat-totp-unit-{label}-{}-{id}",
            std::process::id()
        ));
        fs::create_dir_all(&base).expect("base");
        set_mode(&base, 0o700);
        for name in ["home", "config", "state", "runtime"] {
            let path = base.join(name);
            fs::create_dir_all(&path).expect("env dir");
            set_mode(&path, 0o700);
        }
        let env = PathEnv {
            home: Some(base.join("home")),
            xdg_config_home: Some(base.join("config")),
            xdg_state_home: Some(base.join("state")),
            xdg_runtime_dir: Some(base.join("runtime")),
        };
        let paths = env.resolve("default").expect("paths");
        fs::create_dir_all(&paths.state_root).expect("state root");
        set_mode(&paths.state_root, 0o700);
        fs::create_dir_all(&paths.profile_state_dir).expect("profile dir");
        set_mode(&paths.profile_state_dir, 0o700);
        Self { base, paths }
    }

    fn service(&self) -> TotpService {
        let service = TotpService::new(self.paths.clone());
        service.unlock(TEST_PASSPHRASE).expect("unlock");
        service
    }

    fn profile_paths(&self, profile: &str) -> ProfilePaths {
        let mut paths = self.paths.clone();
        paths.profile = profile.to_owned();
        paths.profile_state_dir = paths.state_root.join(profile);
        paths.runtime_dir = paths.runtime_root.join(profile);
        paths.socket_path = paths.runtime_dir.join("daemon.sock");
        paths.lock_path = paths.runtime_dir.join("daemon.lock");
        fs::create_dir_all(&paths.profile_state_dir).expect("profile dir");
        set_mode(&paths.profile_state_dir, 0o700);
        paths
    }
}

impl Drop for TestEnv {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.base);
    }
}

#[cfg(unix)]
fn set_mode(path: &std::path::Path, mode: u32) {
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(path, fs::Permissions::from_mode(mode)).expect("mode");
}

#[cfg(not(unix))]
fn set_mode(_path: &std::path::Path, _mode: u32) {}

const TEST_PASSPHRASE: &str = "unit-test-passphrase-not-a-secret";

fn code_for(seed: [u8; 20], unix_secs: u64) -> String {
    Builder::new()
        .with_algorithm(Algorithm::SHA1)
        .with_digits(6)
        .with_step_duration(30)
        .with_secret(Secret::new_stack(seed))
        .build()
        .expect("profile")
        .generate(unix_secs)
        .to_string()
}

fn pending_seed(service: &TotpService, enrollment_id: &str) -> [u8; 20] {
    let inner = service.inner.lock().expect("inner");
    *inner.pending.get(enrollment_id).expect("pending").seed
}

fn confirm_new_profile(service: &TotpService, name: &str, unix_secs: u64, conn: u64) -> [u8; 20] {
    let started = service
        .init_begin(name, None, None, conn, 0)
        .expect("init begin");
    let seed = pending_seed(service, &started.enrollment_id);
    let code = SecretText::new(code_for(seed, unix_secs));
    service
        .init_confirm(
            &started.enrollment_id,
            &started.nonce,
            conn,
            &code,
            unix_secs,
            0,
        )
        .expect("confirm");
    seed
}

#[test]
fn enrollment_confirm_consumes_step_rejects_overwrite_and_private_access() {
    let env = TestEnv::new("enroll");
    let service = env.service();
    let started = service
        .init_begin("work", Some("mxcat"), Some("laptop-work"), 11, 0)
        .expect("init begin");
    assert_eq!(started.name, "work");
    let wrong_nonce = "0".repeat(32);
    assert_eq!(
        service
            .enrollment_qr(&started.enrollment_id, &wrong_nonce, 11, 0)
            .unwrap_err(),
        TotpRuntimeError::AdminAuthRequired
    );
    assert_eq!(
        service
            .enrollment_qr(&started.enrollment_id, &started.nonce, 12, 0)
            .unwrap_err(),
        TotpRuntimeError::AdminAuthRequired
    );
    let qr = service
        .enrollment_qr(&started.enrollment_id, &started.nonce, 11, 0)
        .expect("qr");
    assert!(qr.expose().contains('█'));
    assert_eq!(format!("{qr:?}"), "SecretText(<redacted>)");
    let seed = pending_seed(&service, &started.enrollment_id);
    let now = 1_700_000_010u64;
    let code = SecretText::new(code_for(seed, now));
    assert_eq!(
        service
            .init_confirm(&started.enrollment_id, &started.nonce, 99, &code, now, 0)
            .unwrap_err(),
        TotpRuntimeError::AdminAuthRequired
    );
    let profile = service
        .init_confirm(&started.enrollment_id, &started.nonce, 11, &code, now, 0)
        .expect("confirm");
    assert_eq!(profile.generation, 1);
    assert_eq!(
        service
            .init_confirm(&started.enrollment_id, &started.nonce, 11, &code, now, 0)
            .unwrap_err(),
        TotpRuntimeError::EnrollmentFailed
    );
    assert_eq!(
        service.init_begin("work", None, None, 11, 0).unwrap_err(),
        TotpRuntimeError::AlreadyExists
    );
    // Confirmation consumed its step.
    assert_eq!(
        service.verify_and_consume("work", 1, "PEER1", &code_for(seed, now), now, now, 0,),
        FactorVerification::Rejected
    );
    assert_eq!(
        service.verify_and_consume(
            "work",
            1,
            "PEER1",
            &code_for(seed, now + 30),
            now + 30,
            now + 30,
            0,
        ),
        FactorVerification::Approved {
            step: (now + 30) / 30
        }
    );
    // Remove refuses without confirmation and succeeds with a newer code.
    assert_eq!(
        service
            .remove("work", &code, false, now + 60, now + 60, 0)
            .unwrap_err(),
        TotpRuntimeError::InvalidRequest
    );
    let newer = SecretText::new(code_for(seed, now + 60));
    service
        .remove("work", &newer, true, now + 60, now + 60, 0)
        .expect("remove");
    assert_eq!(
        service
            .verify_local("work", &newer, now + 90, now + 90, 0)
            .unwrap_err(),
        TotpRuntimeError::NotFound
    );
}

#[test]
fn invalid_confirmations_discard_pending_and_lock_clears_pending() {
    let env = TestEnv::new("pending");
    let service = env.service();
    let started = service.init_begin("work", None, None, 1, 0).expect("begin");
    let seed = pending_seed(&service, &started.enrollment_id);
    let now = 1_700_000_010u64;
    let valid_codes = [
        code_for(seed, now.saturating_sub(30)),
        code_for(seed, now),
        code_for(seed, now + 30),
    ];
    let wrong_code = (0..1_000_000)
        .map(|value| format!("{value:06}"))
        .find(|candidate| !valid_codes.contains(candidate))
        .expect("unused six-digit code");
    let wrong = SecretText::new(wrong_code);
    for index in 0..2 {
        assert_eq!(
            service
                .init_confirm(
                    &started.enrollment_id,
                    &started.nonce,
                    1,
                    &wrong,
                    1_700_000_010,
                    0
                )
                .unwrap_err(),
            TotpRuntimeError::Denied
        );
        assert!(
            service
                .inner
                .lock()
                .unwrap()
                .pending
                .contains_key(&started.enrollment_id),
            "pending seed survives invalid confirmation {index}"
        );
    }
    assert_eq!(
        service
            .init_confirm(
                &started.enrollment_id,
                &started.nonce,
                1,
                &wrong,
                1_700_000_010,
                0
            )
            .unwrap_err(),
        TotpRuntimeError::Denied
    );
    assert!(
        !service
            .inner
            .lock()
            .unwrap()
            .pending
            .contains_key(&started.enrollment_id)
    );
    assert_eq!(
        service
            .init_confirm(
                &started.enrollment_id,
                &started.nonce,
                1,
                &wrong,
                1_700_000_010,
                0
            )
            .unwrap_err(),
        TotpRuntimeError::EnrollmentFailed
    );
    // Lock discards pending seeds and key material.
    let second = service
        .init_begin("other", None, None, 1, 0)
        .expect("begin");
    service.lock();
    assert!(!service.is_unlocked());
    assert!(service.inner.lock().unwrap().pending.is_empty());
    assert_eq!(
        service
            .enrollment_qr(&second.enrollment_id, &second.nonce, 1, 0)
            .unwrap_err(),
        TotpRuntimeError::EnrollmentFailed
    );
    assert_eq!(
        service
            .init_cancel(&second.enrollment_id, &second.nonce, 1)
            .unwrap_err(),
        TotpRuntimeError::NotFound
    );
}

#[test]
fn sticky_binding_device_default_and_admin_bind_unbind() {
    let env = TestEnv::new("sticky");
    let service = env.service();
    let now = 1_700_000_010u64;
    let _seed = confirm_new_profile(&service, "work", now, 3);
    let service_name = ServiceName::new("opencode").expect("service");
    // Creating a secret does not bind it.
    assert_eq!(
        service
            .resolve_listener(&service_name, None, None, 0)
            .expect("device only"),
        ListenerTotpResolution::DeviceOnly
    );
    let ListenerTotpResolution::Create(binding, policy_generation) = service
        .resolve_listener(&service_name, Some("work"), None, 0)
        .expect("create binding")
    else {
        panic!("expected create");
    };
    assert_eq!(policy_generation, 1);
    assert_eq!(binding.factor().as_str(), "work");
    assert_eq!(
        service
            .resolve_listener(&service_name, None, Some("totp-v1"), 0)
            .expect("sticky"),
        ListenerTotpResolution::UseExisting(binding.clone(), 1)
    );
    let other_seed = confirm_new_profile(&service, "other", now, 3);
    assert_eq!(
        service
            .resolve_listener(&service_name, Some("other"), Some("totp-v1"), 0)
            .unwrap_err(),
        TotpRuntimeError::Denied
    );
    service.check_binding(&binding, 0).expect("binding current");
    service.lock();
    assert_eq!(
        service
            .resolve_listener(&service_name, None, Some("totp-v1"), 0)
            .unwrap_err(),
        TotpRuntimeError::Locked
    );
    assert_eq!(
        service.check_binding(&binding, 0).unwrap_err(),
        TotpRuntimeError::Locked
    );
    service.unlock(TEST_PASSPHRASE).expect("unlock");
    // Explicit admin replacement requires passphrase reauthentication.
    let bad = SecretText::new("wrong-passphrase");
    let good = SecretText::new(TEST_PASSPHRASE);
    assert_eq!(
        service
            .bind_factor(&service_name, "other", Some(&bad), 0)
            .unwrap_err(),
        TotpRuntimeError::AdminAuthRequired
    );
    let (rebound, generation) = service
        .bind_factor(&service_name, "other", Some(&good), 0)
        .expect("rebind");
    assert_eq!(rebound.factor().as_str(), "other");
    assert_eq!(generation, 2);
    // Bound profile cannot be removed.
    let code = SecretText::new(code_for(other_seed, now + 30));
    assert_eq!(
        service
            .remove("other", &code, true, now + 30, now + 30, 0)
            .unwrap_err(),
        TotpRuntimeError::Bound
    );
    assert_eq!(
        service
            .unbind_service(&service_name, Some(&good), false, 0)
            .unwrap_err(),
        TotpRuntimeError::InvalidRequest
    );
    service
        .unbind_service(&service_name, Some(&good), true, 0)
        .expect("unbind");
    assert_eq!(
        service
            .unbind_service(&service_name, Some(&good), true, 0)
            .unwrap_err(),
        TotpRuntimeError::NotFound
    );
    assert_eq!(
        service
            .resolve_listener(&service_name, None, None, 0)
            .expect("device default restored"),
        ListenerTotpResolution::DeviceOnly
    );
}

#[test]
fn locked_vault_and_policy_mismatch_fail_closed_never_device_v1() {
    let env = TestEnv::new("locked-sticky");
    let service = env.service();
    let now = 1_700_000_010u64;
    let _seed = confirm_new_profile(&service, "work", now, 3);
    let service_name = ServiceName::new("opencode").expect("service");
    let other_name = ServiceName::new("other-service").expect("service");
    let _ = service
        .resolve_listener(&service_name, Some("work"), None, 0)
        .expect("create binding");
    // Unlocked policy/binding mismatch fails closed.
    assert_eq!(
        service
            .resolve_listener(&service_name, None, Some("device-v1"), 0)
            .unwrap_err(),
        TotpRuntimeError::Incompatible
    );
    assert_eq!(
        service
            .resolve_listener(&service_name, None, None, 0)
            .unwrap_err(),
        TotpRuntimeError::Incompatible
    );
    // Locked vault: a bound service or missing policy never downgrades.
    service.lock();
    assert_eq!(
        service
            .resolve_listener(&service_name, None, None, 0)
            .unwrap_err(),
        TotpRuntimeError::Locked
    );
    assert_eq!(
        service
            .resolve_listener(&service_name, None, Some("device-v1"), 0)
            .unwrap_err(),
        TotpRuntimeError::Locked
    );
    assert_eq!(
        service
            .resolve_listener(&service_name, None, Some("totp-v1"), 0)
            .unwrap_err(),
        TotpRuntimeError::Locked
    );
    // An explicit device-v1 policy for an unbound service is allowed while
    // locked; a missing policy with an initialized vault fails closed.
    assert_eq!(
        service
            .resolve_listener(&other_name, None, None, 0)
            .unwrap_err(),
        TotpRuntimeError::Locked
    );
    assert_eq!(
        service
            .resolve_listener(&other_name, None, Some("device-v1"), 0)
            .expect("explicit unbound device-v1 policy"),
        ListenerTotpResolution::DeviceOnly
    );
    // Missing marker metadata with existing vault data fails closed.
    let anchor_path = service.inner.lock().unwrap().anchor_path.clone();
    let marker_path = marker_path(&anchor_path);
    let saved_marker = fs::read(&marker_path).expect("marker");
    fs::remove_file(&marker_path).expect("remove marker");
    assert_eq!(
        service
            .resolve_listener(&other_name, None, Some("device-v1"), 0)
            .unwrap_err(),
        TotpRuntimeError::Incompatible
    );
    let saved: BindingMarker = serde_json::from_slice(&saved_marker).expect("marker json");
    write_binding_marker(&anchor_path, &saved).expect("restore marker");
    // Stale anchor generation is detected while locked as well.
    let anchor_bytes = fs::read(&anchor_path).expect("anchor");
    let mut stale: AnchorFile = serde_json::from_slice(&anchor_bytes).expect("anchor file");
    stale.data_generation = stale.data_generation.saturating_add(1);
    stale.proof.generation = stale.data_generation;
    fs::write(&anchor_path, serde_json::to_vec(&stale).unwrap()).expect("write stale anchor");
    assert!(matches!(
        service.resolve_listener(&other_name, None, Some("device-v1"), 0),
        Err(TotpRuntimeError::Incompatible | TotpRuntimeError::Rollback)
    ));
    fs::write(&anchor_path, &anchor_bytes).expect("restore anchor");
    // A completely uninitialized service may still keep the device-only default.
    let env2 = TestEnv::new("uninitialized-locked");
    let fresh = TotpService::new(env2.paths.clone());
    assert_eq!(
        fresh
            .resolve_listener(&service_name, None, None, 0)
            .expect("uninitialized device default"),
        ListenerTotpResolution::DeviceOnly
    );
}

#[test]
fn rotation_switches_generation_and_invalidates_binding() {
    let env = TestEnv::new("rotate");
    let service = env.service();
    let now = 1_700_000_010u64;
    let old_seed = confirm_new_profile(&service, "work", now, 4);
    let service_name = ServiceName::new("opencode").expect("service");
    let initial_binding = match service
        .resolve_listener(&service_name, Some("work"), None, 0)
        .expect("bind")
    {
        ListenerTotpResolution::Create(binding, _) => binding,
        _ => panic!("expected create"),
    };
    let good = SecretText::new(TEST_PASSPHRASE);
    let now_normal_code = SecretText::new(code_for(old_seed, now + 30));
    assert_eq!(
        service
            .rotate_begin(
                "work",
                None,
                None,
                Some(&now_normal_code),
                false,
                false,
                None,
                4,
                now + 30,
                now + 30,
                0,
            )
            .unwrap_err(),
        TotpRuntimeError::AdminAuthRequired
    );
    assert_eq!(
        service
            .rotate_begin(
                "work",
                None,
                None,
                None,
                false,
                false,
                Some(&good),
                4,
                now + 30,
                now + 30,
                0
            )
            .unwrap_err(),
        TotpRuntimeError::InvalidRequest
    );
    assert_eq!(
        service
            .rotate_begin(
                "work",
                None,
                None,
                None,
                true,
                false,
                Some(&good),
                4,
                1,
                now + 30,
                0
            )
            .unwrap_err(),
        TotpRuntimeError::InvalidRequest
    );
    let started = service
        .rotate_begin(
            "work",
            None,
            None,
            None,
            true,
            true,
            Some(&good),
            4,
            1,
            now + 30,
            0,
        )
        .expect("rotate begin");
    assert!(
        started
            .warning
            .as_deref()
            .is_some_and(|warning| warning.contains("recovery"))
    );
    let new_seed = pending_seed(&service, &started.enrollment_id);
    assert_ne!(old_seed, new_seed);
    let new_code = SecretText::new(code_for(new_seed, now + 30));
    let outcome = service
        .rotate_confirm(
            &started.enrollment_id,
            &started.nonce,
            4,
            &new_code,
            now + 30,
            0,
        )
        .expect("rotate confirm");
    assert_eq!(outcome.generation, 2);
    assert_eq!(outcome.invalidated_services, vec!["opencode".to_owned()]);
    assert_eq!(
        service.verify_and_consume(
            "work",
            1,
            "PEER1",
            &code_for(old_seed, now + 60),
            now + 60,
            now + 60,
            0,
        ),
        FactorVerification::Unavailable
    );
    assert_eq!(
        service.verify_and_consume(
            "work",
            2,
            "PEER1",
            &code_for(new_seed, now + 60),
            now + 60,
            now + 60,
            0,
        ),
        FactorVerification::Approved {
            step: (now + 60) / 30
        }
    );
    assert_eq!(
        service
            .resolve_listener(&service_name, None, Some("totp-v1"), 0)
            .expect("sticky"),
        ListenerTotpResolution::UseExisting(
            TotpBinding::new(
                service_name.clone(),
                initial_binding.factor().clone(),
                initial_binding.installation().clone(),
                FactorGeneration::new(2).unwrap(),
                PolicyGeneration::new(2).unwrap(),
            )
            .unwrap(),
            2
        )
    );
}

#[test]
fn replay_rate_cooldown_shared_profile_restart_and_clock_rollback() {
    let env = TestEnv::new("replay");
    let now = 1_700_000_010u64;
    let service = env.service();
    let seed = confirm_new_profile(&service, "work", now, 5);
    let second = TotpService::new(env.paths.clone());
    second.unlock(TEST_PASSPHRASE).expect("unlock second");
    // Two service instances share durable replay state.
    assert_eq!(
        service.verify_and_consume(
            "work",
            1,
            "PEER1",
            &code_for(seed, now + 30),
            now + 30,
            now + 30,
            0,
        ),
        FactorVerification::Approved {
            step: (now + 30) / 30
        }
    );
    assert_eq!(
        second.verify_and_consume(
            "work",
            1,
            "PEER2",
            &code_for(seed, now + 30),
            now + 30,
            now + 30,
            0,
        ),
        FactorVerification::Rejected
    );
    // Clock rollback cannot reuse or go below the high-water mark.
    assert_eq!(
        second.verify_and_consume("work", 1, "PEER2", &code_for(seed, now), now, now, 0,),
        FactorVerification::Rejected
    );
    // Restart preserves high-water and rate state.
    drop(second);
    let restarted = TotpService::new(env.paths.clone());
    restarted.unlock(TEST_PASSPHRASE).expect("unlock restart");
    assert_eq!(
        restarted.verify_and_consume(
            "work",
            1,
            "PEER1",
            &code_for(seed, now + 30),
            now + 30,
            now + 30,
            0,
        ),
        FactorVerification::Rejected
    );
    // Five failures for a peer start a durable cooldown.
    let actual_next = code_for(seed, now + 60);
    let wrong = if actual_next == "000000" {
        "999999"
    } else {
        "000000"
    };
    for attempt in 0..5 {
        let outcome =
            restarted.verify_and_consume("work", 1, "PEER-RATE", wrong, now + 60, now + 60, 0);
        if attempt < 4 {
            assert_eq!(outcome, FactorVerification::Rejected, "attempt {attempt}");
        } else {
            assert_eq!(
                outcome,
                FactorVerification::RateLimited,
                "fifth peer/factor failure must be denied immediately"
            );
        }
    }
    assert_eq!(
        restarted.verify_and_consume("work", 1, "PEER-RATE", &actual_next, now + 60, now + 60, 0,),
        FactorVerification::RateLimited
    );
    // A different peer is not blocked by the peer cooldown.
    assert_eq!(
        restarted.verify_and_consume("work", 1, "PEER-OTHER", &actual_next, now + 60, now + 60, 0,),
        FactorVerification::Approved {
            step: (now + 60) / 30
        }
    );
    restarted.lock();
    assert_eq!(
        restarted.verify_and_consume(
            "work",
            1,
            "PEER2",
            &code_for(seed, now + 90),
            now + 90,
            now + 90,
            0,
        ),
        FactorVerification::Unavailable
    );
}

#[test]
fn backup_rollback_and_corruption_fail_closed() {
    let env = TestEnv::new("rollback");
    let service = env.service();
    let now = 1_700_000_010u64;
    let seed = confirm_new_profile(&service, "work", now, 6);
    let root = service.inner.lock().unwrap().root.clone();
    let vault = root.join("totp.vault");
    let meta = root.join("totp.vault.meta");
    let backup_vault = fs::read(&vault).expect("vault");
    let backup_meta = fs::read(&meta).expect("meta");
    // Second commit advances the marker and anchor.
    assert!(matches!(
        service.verify_and_consume(
            "work",
            1,
            "PEER1",
            &code_for(seed, now + 30),
            now + 30,
            now + 30,
            0,
        ),
        FactorVerification::Approved { .. }
    ));
    // Restoring older vault plus its marker while the separate rollback anchor
    // remains newer must fail closed.
    fs::write(&vault, &backup_vault).expect("restore vault");
    fs::write(&meta, &backup_meta).expect("restore meta");
    let anchor_path = service.inner.lock().unwrap().anchor_path.clone();
    let installation_id = {
        let bytes = fs::read(&anchor_path).expect("anchor");
        let anchor: AnchorFile = serde_json::from_slice(&bytes).expect("anchor json");
        anchor.installation_id
    };
    let binding = TotpBinding::new(
        ServiceName::new("opencode").unwrap(),
        TotpFactorName::new("work").unwrap(),
        TotpInstallationId::new(&installation_id).unwrap(),
        FactorGeneration::new(1).unwrap(),
        PolicyGeneration::new(1).unwrap(),
    )
    .unwrap();
    assert_eq!(
        service.check_binding(&binding, 0).unwrap_err(),
        TotpRuntimeError::Rollback
    );
    let listing = service.list(&ServicePolicyState::empty(), 0);
    assert_eq!(listing.vault_state, "rollback");
    // Direct corruption also fails closed.
    let env2 = TestEnv::new("corrupt");
    let service2 = env2.service();
    let now2 = 1_700_000_010u64;
    let _ = confirm_new_profile(&service2, "work", now2, 6);
    let root2 = service2.inner.lock().unwrap().root.clone();
    fs::write(root2.join("totp.vault"), b"not-an-envelope").expect("corrupt");
    let listing2 = service2.list(&ServicePolicyState::empty(), 0);
    assert_eq!(listing2.vault_state, "corrupt");
    assert!(matches!(
        service2.verify_and_consume("work", 1, "PEER1", "000000", now2 + 30, now2 + 30, 0,),
        FactorVerification::Unavailable
    ));
}

#[test]
fn encrypted_store_permissions_and_secret_hygiene() {
    let env = TestEnv::new("hygiene");
    let service = env.service();
    let now = 1_700_000_010u64;
    let seed = confirm_new_profile(&service, "work", now, 7);
    let qr = {
        let started = service
            .init_begin("second", None, None, 7, 0)
            .expect("begin");
        let qr = service
            .enrollment_qr(&started.enrollment_id, &started.nonce, 7, 0)
            .expect("qr");
        service
            .init_cancel(&started.enrollment_id, &started.nonce, 7)
            .expect("cancel");
        qr
    };
    let root = service.inner.lock().unwrap().root.clone();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(&root).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o700);
    }
    let seed_hex = hex::encode(seed);
    let seed_b32 = data_encoding::BASE32_NOPAD.encode(&seed);
    let code = code_for(seed, now + 30);
    let mut stack = vec![root.clone()];
    while let Some(dir) = stack.pop() {
        for entry in fs::read_dir(&dir).expect("read dir") {
            let entry = entry.expect("entry");
            let path = entry.path();
            let metadata = fs::symlink_metadata(&path).expect("metadata");
            assert!(!metadata.file_type().is_symlink());
            let name = entry.file_name().to_string_lossy().into_owned();
            assert!(!name.contains(&seed_hex));
            assert!(!name.contains(&seed_b32));
            if metadata.is_dir() {
                stack.push(path);
                continue;
            }
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let mode = metadata.permissions().mode() & 0o777;
                assert_eq!(mode, 0o600, "file permissions for {name}");
            }
            let bytes = fs::read(&path).expect("read file");
            let text = String::from_utf8_lossy(&bytes);
            assert!(!text.contains(&seed_hex), "seed hex leaked in {name}");
            assert!(!text.contains(&seed_b32), "seed base32 leaked in {name}");
            assert!(
                !text.contains(TEST_PASSPHRASE),
                "passphrase leaked in {name}"
            );
            assert!(!text.contains(&code), "code leaked in {name}");
            assert!(!text.contains("otpauth://"), "URI leaked in {name}");
        }
    }
    assert!(!format!("{service:?}").contains(&seed_hex));
    assert!(!format!("{qr:?}").contains(&seed_b32));
    assert!(!format!("{:?}", TotpSeed::from_bytes(seed)).contains(&seed_hex));
}

struct TestVerifier<'a> {
    service: &'a TotpService,
    now_unix: u64,
}

impl TotpVerifier for TestVerifier<'_> {
    fn verify_and_consume(
        &mut self,
        request: &mxcat_core::TotpVerificationRequest<'_>,
    ) -> mxcat_core::TotpVerificationOutcome {
        let binding = request.policy_binding();
        match self.service.verify_and_consume(
            binding.factor().as_str(),
            binding.factor_generation().get(),
            request.binding().peer_device().as_str(),
            request.code().expose(),
            self.now_unix,
            self.now_unix,
            0,
        ) {
            FactorVerification::Approved { step } => {
                mxcat_core::TotpVerificationOutcome::Approved {
                    consumed: mxcat_core::TotpConsumedStep::new(step),
                }
            }
            FactorVerification::Rejected => mxcat_core::TotpVerificationOutcome::Rejected,
            FactorVerification::RateLimited => mxcat_core::TotpVerificationOutcome::RateLimited,
            FactorVerification::Unavailable => mxcat_core::TotpVerificationOutcome::Unavailable,
        }
    }
}

struct AlwaysValidRecheck;

impl TotpAdmissionRecheck for AlwaysValidRecheck {
    fn recheck(&mut self, _request: &mxcat_core::TotpRecheckRequest<'_>) -> TotpRecheckOutcome {
        TotpRecheckOutcome::Valid
    }
}

fn verified_peer(device: &str) -> VerifiedPeer {
    VerifiedPeer::from_adapter(
        DeviceId::new(device).unwrap(),
        "curve-key-test-peer",
        PeerVerification::Verified,
        PeerApproval::Approved,
    )
    .unwrap()
}

#[test]
fn authorizer_attempts_retry_duplicates_replay_and_deadline() {
    let env = TestEnv::new("authorizer");
    let service = env.service();
    let now = 1_700_000_010u64;
    let seed = confirm_new_profile(&service, "work", now, 8);
    let service_name = ServiceName::new("opencode").unwrap();
    let _ = service
        .resolve_listener(&service_name, Some("work"), None, 0)
        .expect("bind");
    let peer = verified_peer("PEER1");
    let peer_binding = (peer.device_id().clone(), peer.key_fingerprint().to_owned());
    let mut authorizer = service
        .authorizer_for(&service_name, None, vec![peer_binding], 0)
        .expect("authorizer");
    let session = SessionId::from_bytes([1u8; 16]);
    let generation = Generation::new(1).unwrap();
    let context = VerifiedSessionContext::new(
        session.clone(),
        generation,
        peer.clone(),
        true,
        AuthorizationMethod::TotpV1,
    )
    .unwrap();
    let connection = TotpConnectionId::from_bytes([2u8; 16]);
    let challenge = ChallengeId::from_bytes([3u8; 16]);
    let prompt = authorizer
        .begin(
            context,
            service_name.clone(),
            connection.clone(),
            challenge.clone(),
            mxcat_core::lease::MonotonicMs::from_millis(0),
        )
        .expect("begin");
    assert_eq!(prompt.remaining_ms().as_millis(), 60_000);
    // Attempt 1: wrong code -> retry with a fresh challenge.
    let wrong_code = {
        let real = code_for(seed, now + 30);
        if real == "000000" { "999999" } else { "000000" }.to_owned()
    };
    let response = TotpResponse::new(
        session.clone(),
        challenge.clone(),
        TotpCode::parse(&wrong_code).unwrap(),
    )
    .unwrap();
    let mut verifier = TestVerifier {
        service: &service,
        now_unix: now + 30,
    };
    let mut recheck = AlwaysValidRecheck;
    let outcome = authorizer.respond(
        &response,
        mxcat_core::lease::MonotonicMs::from_millis(1_000),
        &mut verifier,
        &mut recheck,
    );
    let TotpResponseOutcome::Retry {
        remaining_ms,
        attempts_remaining,
        ..
    } = outcome
    else {
        panic!("expected retry, got {outcome:?}");
    };
    assert_eq!(attempts_remaining, 2);
    assert!(remaining_ms.as_millis() > 0 && remaining_ms.as_millis() < 60_000);
    // Duplicate of consumed challenge is rejected.
    let duplicate = authorizer.respond(
        &response,
        mxcat_core::lease::MonotonicMs::from_millis(1_100),
        &mut verifier,
        &mut recheck,
    );
    assert_eq!(
        duplicate,
        TotpResponseOutcome::Rejected(mxcat_core::TotpResponseRejection::OutOfOrder)
    );
    let next_challenge = ChallengeId::from_bytes([4u8; 16]);
    let next = authorizer
        .issue_next_challenge(
            &session,
            next_challenge.clone(),
            mxcat_core::lease::MonotonicMs::from_millis(1_200),
        )
        .expect("next challenge");
    assert!(next.remaining_ms().as_millis() < 60_000);
    // Attempt 2: valid code once -> approved.
    let good_code = code_for(seed, now + 30);
    let good = TotpResponse::new(
        session.clone(),
        next_challenge.clone(),
        TotpCode::parse(&good_code).unwrap(),
    )
    .unwrap();
    let approved = authorizer.respond(
        &good,
        mxcat_core::lease::MonotonicMs::from_millis(1_300),
        &mut verifier,
        &mut recheck,
    );
    assert!(matches!(approved, TotpResponseOutcome::Approved { .. }));
    // Replay in a fresh session is rejected (durable consumption).
    let session2 = SessionId::from_bytes([5u8; 16]);
    let context2 = VerifiedSessionContext::new(
        session2.clone(),
        generation,
        peer,
        true,
        AuthorizationMethod::TotpV1,
    )
    .unwrap();
    let challenge2 = ChallengeId::from_bytes([6u8; 16]);
    authorizer
        .begin(
            context2,
            service_name.clone(),
            connection,
            challenge2.clone(),
            mxcat_core::lease::MonotonicMs::from_millis(2_000),
        )
        .expect("begin2");
    let replay = TotpResponse::new(
        session2.clone(),
        challenge2,
        TotpCode::parse(&good_code).unwrap(),
    )
    .unwrap();
    let denied = authorizer.respond(
        &replay,
        mxcat_core::lease::MonotonicMs::from_millis(2_100),
        &mut verifier,
        &mut recheck,
    );
    // One failed attempt remains in the session budget, so the response is a
    // retry (replay is treated as an ordinary rejection), not approval.
    assert!(matches!(denied, TotpResponseOutcome::Retry { .. }));
    authorizer.cancel(&session2);
    // Three total wrong attempts deny.
    let session3 = SessionId::from_bytes([7u8; 16]);
    let context3 = VerifiedSessionContext::new(
        session3.clone(),
        generation,
        verified_peer("PEER1"),
        true,
        AuthorizationMethod::TotpV1,
    )
    .unwrap();
    let challenge3 = ChallengeId::from_bytes([8u8; 16]);
    authorizer
        .begin(
            context3,
            service_name.clone(),
            TotpConnectionId::from_bytes([9u8; 16]),
            challenge3.clone(),
            mxcat_core::lease::MonotonicMs::from_millis(3_000),
        )
        .expect("begin3");
    let mut current = challenge3;
    for attempt in 0..3 {
        let response = TotpResponse::new(
            session3.clone(),
            current.clone(),
            TotpCode::parse(&wrong_code).unwrap(),
        )
        .unwrap();
        let outcome = authorizer.respond(
            &response,
            mxcat_core::lease::MonotonicMs::from_millis(3_100 + attempt * 100),
            &mut verifier,
            &mut recheck,
        );
        if attempt < 2 {
            assert!(matches!(outcome, TotpResponseOutcome::Retry { .. }));
            current = ChallengeId::from_bytes([10 + attempt as u8; 16]);
            authorizer
                .issue_next_challenge(
                    &session3,
                    current.clone(),
                    mxcat_core::lease::MonotonicMs::from_millis(3_150 + attempt * 100),
                )
                .expect("next");
        } else {
            assert!(matches!(outcome, TotpResponseOutcome::Denied { .. }));
        }
    }
    // Deadline expiry returns generic Denied with Expired cause.
    let session4 = SessionId::from_bytes([12u8; 16]);
    let context4 = VerifiedSessionContext::new(
        session4.clone(),
        generation,
        verified_peer("PEER1"),
        true,
        AuthorizationMethod::TotpV1,
    )
    .unwrap();
    authorizer
        .begin(
            context4,
            service_name,
            TotpConnectionId::from_bytes([13u8; 16]),
            ChallengeId::from_bytes([14u8; 16]),
            mxcat_core::lease::MonotonicMs::from_millis(4_000),
        )
        .expect("begin4");
    let expired = authorizer.expire_due(mxcat_core::lease::MonotonicMs::from_millis(64_000));
    assert_eq!(expired.len(), 1);
    assert_eq!(expired[0].session_id(), &session4);
}

#[test]
fn native_binding_serialization_round_trip_and_schema_rejection() {
    let env = TestEnv::new("schema");
    let service = env.service();
    let _ = confirm_new_profile(&service, "work", 1_700_000_010, 9);
    let installation_id = service
        .read_data(0, |data| data.installation_id.clone())
        .expect("data");
    let binding = TotpBinding::new(
        ServiceName::new("opencode").unwrap(),
        TotpFactorName::new("work").unwrap(),
        TotpInstallationId::new(&installation_id).unwrap(),
        FactorGeneration::new(1).unwrap(),
        PolicyGeneration::new(1).unwrap(),
    )
    .expect("binding");
    assert_eq!(binding.schema_version(), TOTP_POLICY_SCHEMA_VERSION);
    assert_eq!(binding.factor_generation().get(), 1);
    // Corrupting the anchor schema fails closed.
    let anchor_path = service.inner.lock().unwrap().anchor_path.clone();
    let mut anchor: AnchorFile = serde_json::from_slice(&fs::read(&anchor_path).unwrap()).unwrap();
    anchor.schema_version = 99;
    fs::write(&anchor_path, serde_json::to_vec(&anchor).unwrap()).unwrap();
    let listing = service.list(&ServicePolicyState::empty(), 0);
    assert_eq!(listing.vault_state, "corrupt");
}

fn snapshot_tree(root: &std::path::Path) -> Vec<(String, Vec<u8>)> {
    let mut out = Vec::new();
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let Ok(entries) = fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries {
            let entry = entry.expect("entry");
            let path = entry.path();
            let metadata = fs::symlink_metadata(&path).expect("metadata");
            if metadata.is_dir() {
                stack.push(path);
            } else {
                out.push((
                    path.strip_prefix(root)
                        .unwrap()
                        .to_string_lossy()
                        .into_owned(),
                    fs::read(&path).expect("read"),
                ));
            }
        }
    }
    out.sort_by(|a, b| a.0.cmp(&b.0));
    out
}

fn copy_tree(from: &std::path::Path, to: &std::path::Path) {
    let _ = fs::remove_dir_all(to);
    fs::create_dir_all(to).expect("mkdir");
    set_mode(to, 0o700);
    let mut stack = vec![from.to_path_buf()];
    while let Some(dir) = stack.pop() {
        for entry in fs::read_dir(&dir).expect("read dir") {
            let entry = entry.expect("entry");
            let path = entry.path();
            let metadata = fs::symlink_metadata(&path).expect("metadata");
            let rel = path.strip_prefix(from).expect("rel");
            let dest = to.join(rel);
            if metadata.is_dir() {
                fs::create_dir_all(&dest).expect("mkdir");
                set_mode(&dest, 0o700);
                stack.push(path);
            } else {
                fs::write(&dest, fs::read(&path).expect("read")).expect("write");
                set_mode(&dest, 0o600);
            }
        }
    }
}

#[derive(Default)]
struct FakeKeyringState {
    available: bool,
    entries: std::collections::BTreeMap<(String, String), Vec<u8>>,
}

struct FakeKeyringBackend {
    state: std::sync::Mutex<FakeKeyringState>,
    load_barrier: std::sync::Mutex<Option<Arc<std::sync::Barrier>>>,
}

impl FakeKeyringBackend {
    fn new(available: bool) -> Arc<Self> {
        Arc::new(Self {
            state: std::sync::Mutex::new(FakeKeyringState {
                available,
                entries: std::collections::BTreeMap::new(),
            }),
            load_barrier: std::sync::Mutex::new(None),
        })
    }

    fn new_with_load_barrier(available: bool, parties: usize) -> Arc<Self> {
        let backend = Self::new(available);
        *backend.load_barrier.lock().unwrap() = Some(Arc::new(std::sync::Barrier::new(parties)));
        backend
    }

    fn set_available(&self, available: bool) {
        self.state.lock().unwrap().available = available;
    }
}

impl mxcat_totp::VaultKeyStore for FakeKeyringBackend {
    fn is_available(&self) -> bool {
        self.state.lock().unwrap().available
    }

    fn load_key(
        &self,
        service: &str,
        account: &str,
    ) -> Result<Option<zeroize::Zeroizing<Vec<u8>>>, mxcat_totp::VaultError> {
        let loaded = self
            .state
            .lock()
            .unwrap()
            .entries
            .get(&(service.to_string(), account.to_string()))
            .map(|bytes| zeroize::Zeroizing::new(bytes.clone()));
        if loaded.is_none() {
            let barrier = self.load_barrier.lock().unwrap().clone();
            if let Some(barrier) = barrier {
                barrier.wait();
            }
        }
        Ok(loaded)
    }

    fn store_key(
        &self,
        service: &str,
        account: &str,
        key: &[u8],
    ) -> Result<(), mxcat_totp::VaultError> {
        self.state
            .lock()
            .unwrap()
            .entries
            .insert((service.to_string(), account.to_string()), key.to_vec());
        Ok(())
    }

    fn delete_key(&self, service: &str, account: &str) -> Result<(), mxcat_totp::VaultError> {
        self.state
            .lock()
            .unwrap()
            .entries
            .remove(&(service.to_string(), account.to_string()));
        Ok(())
    }
}

impl super::KeyringBackend for FakeKeyringBackend {
    fn selected(&self) -> mxcat_totp::VaultBackend {
        if self.state.lock().unwrap().available {
            mxcat_totp::VaultBackend::SecretService
        } else {
            mxcat_totp::VaultBackend::PassphraseRequired
        }
    }

    fn open_or_create(
        &self,
        service: &str,
        account: &str,
    ) -> Result<mxcat_totp::KeyringVault, mxcat_totp::VaultError> {
        mxcat_totp::KeyringVault::open_or_create_with(self, service, account)
    }

    fn open_existing(
        &self,
        service: &str,
        account: &str,
    ) -> Result<mxcat_totp::KeyringVault, mxcat_totp::VaultError> {
        mxcat_totp::KeyringVault::open_existing_with(self, service, account)
    }
}

#[test]
fn keyring_passphrase_fallback_refuses_and_never_mutates() {
    let env = TestEnv::new("keyring-fallback");
    let now = 1_700_000_010u64;
    let backend = FakeKeyringBackend::new(true);
    let keyring_service = TotpService::new_with_backend(env.paths.clone(), backend.clone());
    keyring_service
        .unlock("unused-passphrase")
        .expect("keyring unlock");
    let seed = confirm_new_profile(&keyring_service, "work", now, 1);
    assert!(
        !env.paths
            .profile_state_dir
            .join("totp/vault-key.vault")
            .exists()
    );
    let snapshot = snapshot_tree(&env.paths.profile_state_dir);
    let keyring_entries = backend.state.lock().unwrap().entries.len();

    backend.set_available(false);
    let fallback = TotpService::new_with_backend(env.paths.clone(), backend.clone());
    assert_eq!(
        fallback.unlock(TEST_PASSPHRASE).unwrap_err(),
        TotpRuntimeError::Incompatible
    );
    assert_eq!(snapshot_tree(&env.paths.profile_state_dir), snapshot);
    assert!(
        !env.paths
            .profile_state_dir
            .join("totp/vault-key.vault")
            .exists()
    );
    assert_eq!(backend.state.lock().unwrap().entries.len(), keyring_entries);

    backend.set_available(true);
    let restored = TotpService::new_with_backend(env.paths.clone(), backend.clone());
    restored
        .unlock("unused-passphrase")
        .expect("keyring recover");
    let code = SecretText::new(code_for(seed, now + 30));
    restored
        .verify_local("work", &code, now + 30, 60, 0)
        .expect("profile still works");
}

#[test]
fn empty_keyring_vault_refuses_passphrase_fallback_and_writes_nothing() {
    let env = TestEnv::new("keyring-empty-fallback");
    let backend = FakeKeyringBackend::new(true);
    let keyring_service = TotpService::new_with_backend(env.paths.clone(), backend.clone());
    keyring_service
        .unlock("unused-passphrase")
        .expect("keyring unlock creates empty vault");
    assert!(
        !env.paths
            .profile_state_dir
            .join("totp/vault-key.vault")
            .exists()
    );
    let config_root = env
        .paths
        .config_path
        .parent()
        .expect("config root")
        .to_path_buf();
    assert!(
        config_root.join("totp-anchors/default.backend").is_file(),
        "keyring backend marker must persist after empty vault initialization"
    );
    let state_snapshot = snapshot_tree(&env.paths.profile_state_dir);
    let config_snapshot = snapshot_tree(&config_root);
    let keyring_entries = backend.state.lock().unwrap().entries.len();

    backend.set_available(false);
    let fallback = TotpService::new_with_backend(env.paths.clone(), backend.clone());
    assert_eq!(
        fallback.unlock(TEST_PASSPHRASE).unwrap_err(),
        TotpRuntimeError::Incompatible
    );
    assert_eq!(snapshot_tree(&env.paths.profile_state_dir), state_snapshot);
    assert_eq!(snapshot_tree(&config_root), config_snapshot);
    assert!(
        !env.paths
            .profile_state_dir
            .join("totp/vault-key.vault")
            .exists()
    );
    assert_eq!(backend.state.lock().unwrap().entries.len(), keyring_entries);
}

#[test]
fn legacy_empty_passphrase_vault_without_marker_migrates_and_deleted_marker_fails() {
    let env = TestEnv::new("legacy-empty-marker");
    let service = env.service();
    let anchor_path = service.inner.lock().unwrap().anchor_path.clone();
    let marker = marker_path(&anchor_path);
    assert!(load_binding_marker(&anchor_path).unwrap().is_some());
    service.lock();
    fs::remove_file(&marker).expect("remove empty marker");

    let reopened = TotpService::new(env.paths.clone());
    reopened
        .unlock(TEST_PASSPHRASE)
        .expect("legacy empty passphrase vault unlocks");
    let healed = load_binding_marker(&anchor_path)
        .expect("marker")
        .expect("empty marker healed");
    assert!(healed.services.is_empty());

    let now = 1_700_000_010u64;
    let _seed = confirm_new_profile(&reopened, "work", now, 1);
    reopened.lock();
    fs::remove_file(&marker).expect("remove marker with data");
    let missing = TotpService::new(env.paths.clone());
    assert_eq!(
        missing.unlock(TEST_PASSPHRASE).unwrap_err(),
        TotpRuntimeError::Incompatible
    );
}

#[test]
fn passphrase_marker_only_partial_state_fails_closed() {
    let env = TestEnv::new("passphrase-marker-only");
    let service = env.service();
    let anchor_path = service.inner.lock().unwrap().anchor_path.clone();
    let root = service.inner.lock().unwrap().root.clone();
    service.lock();
    assert!(load_binding_marker(&anchor_path).unwrap().is_some());
    fs::remove_file(root.join("vault-key.vault")).expect("remove wrapped key");
    fs::remove_file(root.join("vault-key.vault.meta")).expect("remove wrapped key marker");
    let broken = TotpService::new(env.paths.clone());
    assert_eq!(
        broken.unlock(TEST_PASSPHRASE).unwrap_err(),
        TotpRuntimeError::Incompatible
    );
}

#[test]
fn restore_binding_marker_none_fsyncs_parent_and_propagates_sync_failure() {
    let env = TestEnv::new("restore-marker-fsync");
    let service = TotpService::new(env.paths.clone());
    let anchor_path = service.inner.lock().unwrap().anchor_path.clone();
    let parent = anchor_path.parent().expect("anchor parent").to_path_buf();
    ensure_private_dir(&parent).expect("anchor dir");
    let marker = marker_path(&anchor_path);
    let marker_value = BindingMarker {
        schema_version: MARKER_SCHEMA_VERSION,
        services: vec!["opencode".to_owned()],
    };

    write_binding_marker(&anchor_path, &marker_value).expect("write marker");
    let mut failing = |observed: &Path| -> Result<(), TotpRuntimeError> {
        assert_eq!(observed, parent.as_path());
        Err(TotpRuntimeError::Storage)
    };
    assert_eq!(
        restore_binding_marker_with(&anchor_path, None, &mut failing).unwrap_err(),
        TotpRuntimeError::Storage
    );
    assert!(!marker.exists());

    write_binding_marker(&anchor_path, &marker_value).expect("rewrite marker");
    let mut synced = Vec::new();
    let mut recording = |observed: &Path| -> Result<(), TotpRuntimeError> {
        synced.push(observed.to_path_buf());
        Ok(())
    };
    restore_binding_marker_with(&anchor_path, None, &mut recording).expect("remove marker");
    assert_eq!(synced, vec![parent.clone()]);
    assert!(!marker.exists());

    let mut unexpected = |_: &Path| -> Result<(), TotpRuntimeError> {
        panic!("sync must not run when marker is already absent");
    };
    restore_binding_marker_with(&anchor_path, None, &mut unexpected)
        .expect("absent marker is a no-op");

    write_binding_marker(&anchor_path, &marker_value).expect("write marker for real sync");
    restore_binding_marker(&anchor_path, None).expect("real parent sync");
    assert!(!marker.exists());
}

#[test]
fn recovery_confirmation_flag_is_rejected_for_normal_rotation() {
    let env = TestEnv::new("confirm-recovery");
    let service = env.service();
    let now = 1_700_000_010u64;
    let seed = confirm_new_profile(&service, "work", now, 9);
    let good = SecretText::new(TEST_PASSPHRASE);
    let current = SecretText::new(code_for(seed, now + 30));
    assert_eq!(
        service
            .rotate_begin(
                "work",
                None,
                None,
                Some(&current),
                false,
                true,
                Some(&good),
                9,
                now + 30,
                60,
                0,
            )
            .unwrap_err(),
        TotpRuntimeError::InvalidRequest
    );
    assert_eq!(service.pending_count(), 0);
    assert_eq!(
        service
            .rotate_begin(
                "work",
                None,
                None,
                Some(&current),
                true,
                true,
                Some(&good),
                9,
                now + 30,
                60,
                0,
            )
            .unwrap_err(),
        TotpRuntimeError::InvalidRequest
    );
}

#[test]
fn passphrase_vault_refuses_keyring_takeover_and_uninitialized_creates_once() {
    let env = TestEnv::new("passphrase-keyring");
    let now = 1_700_000_010u64;
    let backend = FakeKeyringBackend::new(false);
    let service = TotpService::new_with_backend(env.paths.clone(), backend.clone());
    service
        .unlock(TEST_PASSPHRASE)
        .expect("uninitialized create");
    assert!(
        env.paths
            .profile_state_dir
            .join("totp/vault-key.vault")
            .is_file()
    );
    let seed = confirm_new_profile(&service, "work", now, 2);
    let snapshot = snapshot_tree(&env.paths.profile_state_dir);
    backend.set_available(true);
    let takeover = TotpService::new_with_backend(env.paths.clone(), backend.clone());
    assert_eq!(
        takeover.unlock(TEST_PASSPHRASE).unwrap_err(),
        TotpRuntimeError::Incompatible
    );
    assert_eq!(snapshot_tree(&env.paths.profile_state_dir), snapshot);
    assert!(backend.state.lock().unwrap().entries.is_empty());
    backend.set_available(false);
    let restored = TotpService::new_with_backend(env.paths.clone(), backend);
    restored
        .unlock(TEST_PASSPHRASE)
        .expect("passphrase recover");
    assert!(matches!(
        restored.verify_local(
            "work",
            &SecretText::new(code_for(seed, now + 30)),
            now + 30,
            60,
            0
        ),
        Ok(())
    ));
}

#[test]
fn full_profile_backup_replay_detected_by_external_anchor() {
    let env = TestEnv::new("full-backup");
    let now = 1_700_000_010u64;
    let service = env.service();
    let seed = confirm_new_profile(&service, "work", now, 3);
    let backup = env.base.join("state-backup");
    copy_tree(&env.paths.state_root, &backup);
    assert!(matches!(
        service.verify_local(
            "work",
            &SecretText::new(code_for(seed, now + 30)),
            now + 30,
            60,
            0
        ),
        Ok(())
    ));
    // Restore the whole state root, including the old profile and vault tree;
    // the anchor and binding marker live under the separate config path.
    service.lock();
    copy_tree(&backup, &env.paths.state_root);
    let listed = service.list(&ServicePolicyState::empty(), 0);
    assert_eq!(listed.vault_state, "rollback");
    let replay = TotpService::new(env.paths.clone());
    assert_eq!(
        replay.unlock(TEST_PASSPHRASE).unwrap_err(),
        TotpRuntimeError::Rollback
    );
}

#[test]
fn rate_state_resets_when_clock_origin_rolls_back_in_same_domain() {
    let env = TestEnv::new("rate-origin-rollback");
    let now = 1_700_000_010u64;
    let service = env.service();
    let seed = confirm_new_profile(&service, "work", now, 4);
    let domain = service
        .read_data(0, |data| data.rate_domain.clone())
        .expect("read domain");
    assert!(domain.is_some());
    service
        .transact(0, |_inner, data, _generation, _key| {
            assert_eq!(data.rate_domain, domain);
            data.rate.clear();
            let mut state = mxcat_totp::RateState::new();
            state.last_seen_secs = 1_000_000;
            state.session_attempts = 3;
            state.cooldown_until_secs = Some(1_000_300);
            data.rate.push(super::RateRecord {
                factor: "work".to_owned(),
                generation: 1,
                local_admin: false,
                peer: Some("PEER1".to_owned()),
                state,
            });
            Ok(((), true))
        })
        .expect("persist ahead clock");
    assert_eq!(
        service.verify_and_consume(
            "work",
            1,
            "PEER1",
            &code_for(seed, now + 30),
            now + 30,
            10,
            0
        ),
        FactorVerification::Approved {
            step: (now + 30) / 30
        }
    );
    let (domain_after, rates) = service
        .read_data(0, |data| {
            (
                data.rate_domain.clone(),
                data.rate
                    .iter()
                    .map(|record| record.state.clone())
                    .collect::<Vec<_>>(),
            )
        })
        .expect("read rate state");
    assert_eq!(domain_after, domain);
    assert!(!rates.is_empty());
    assert!(rates.iter().all(|state| state.last_seen_secs == 10));
    assert!(
        rates
            .iter()
            .all(|state| state.cooldown_until_secs.is_none())
    );
}

#[test]
fn rate_clock_uses_injected_monotonic_seconds_not_wall_jumps() {
    let env = TestEnv::new("rate-clock");
    let now = 1_700_000_010u64;
    let service = env.service();
    let seed = confirm_new_profile(&service, "work", now, 4);
    let wrong = {
        let actual = code_for(seed, now + 30);
        if actual == "000000" {
            "999999"
        } else {
            "000000"
        }
        .to_owned()
    };
    let mono = 10_000u64;
    for _ in 0..5 {
        let _ = service.verify_and_consume("work", 1, "PEER1", &wrong, now + 30, mono, mono * 1000);
    }
    // Wall clock jumps forward ten minutes while monotonic advances one second.
    assert_eq!(
        service.verify_and_consume(
            "work",
            1,
            "PEER1",
            &code_for(seed, now + 630),
            now + 630,
            mono + 1,
            (mono + 1) * 1000,
        ),
        FactorVerification::RateLimited
    );
}

#[test]
fn normal_rotation_requires_and_consumes_current_code() {
    let env = TestEnv::new("normal-rotate");
    let now = 1_700_000_010u64;
    let service = env.service();
    let old_seed = confirm_new_profile(&service, "work", now, 5);
    let good = SecretText::new(TEST_PASSPHRASE);
    let missing = service
        .rotate_begin(
            "work",
            None,
            None,
            None,
            false,
            false,
            Some(&good),
            5,
            now + 30,
            60,
            0,
        )
        .unwrap_err();
    assert_eq!(missing, TotpRuntimeError::InvalidRequest);
    let wrong_code = {
        let actual = code_for(old_seed, now + 30);
        if actual == "000000" {
            "999999"
        } else {
            "000000"
        }
        .to_owned()
    };
    assert_eq!(
        service
            .rotate_begin(
                "work",
                None,
                None,
                Some(&SecretText::new(wrong_code)),
                false,
                false,
                Some(&good),
                5,
                now + 30,
                60,
                0,
            )
            .unwrap_err(),
        TotpRuntimeError::Denied
    );
    let started = service
        .rotate_begin(
            "work",
            None,
            None,
            Some(&SecretText::new(code_for(old_seed, now + 30))),
            false,
            false,
            Some(&good),
            5,
            now + 30,
            60,
            0,
        )
        .expect("normal rotation begin");
    assert!(started.warning.is_none());
    let new_seed = pending_seed(&service, &started.enrollment_id);
    let outcome = service
        .rotate_confirm(
            &started.enrollment_id,
            &started.nonce,
            5,
            &SecretText::new(code_for(new_seed, now + 60)),
            now + 60,
            0,
        )
        .expect("rotate confirm");
    assert_eq!(outcome.generation, 2);
    // The old generation and the consumed current step are no longer accepted.
    assert_eq!(
        service.verify_and_consume(
            "work",
            1,
            "PEER1",
            &code_for(old_seed, now + 60),
            now + 60,
            90,
            0,
        ),
        FactorVerification::Unavailable
    );
}

fn differing_step_code(first: [u8; 20], second: [u8; 20], mut step: u64) -> (u64, String) {
    for _ in 0..4 {
        let first_code = code_for(first, step);
        if first_code != code_for(second, step) {
            return (step, first_code);
        }
        step += 30;
    }
    panic!("distinct seeds produced identical codes across test steps");
}

#[test]
fn wrong_and_failed_rotate_confirm_preserve_old_generation() {
    let env = TestEnv::new("rotate-fail-wrong");
    let service = env.service();
    let now = 1_700_000_010u64;
    let old_seed = confirm_new_profile(&service, "work", now, 4);
    let service_name = ServiceName::new("opencode").expect("service");
    let ListenerTotpResolution::Create(initial_binding, initial_policy_generation) = service
        .resolve_listener(&service_name, Some("work"), None, 0)
        .expect("create binding")
    else {
        panic!("expected initial binding creation");
    };
    let good = SecretText::new(TEST_PASSPHRASE);
    let started = service
        .rotate_begin(
            "work",
            None,
            None,
            Some(&SecretText::new(code_for(old_seed, now + 30))),
            false,
            false,
            Some(&good),
            4,
            now + 30,
            now + 30,
            0,
        )
        .expect("normal rotate begin");
    let new_seed = pending_seed(&service, &started.enrollment_id);
    assert_ne!(new_seed, old_seed);
    let new_code = SecretText::new(code_for(new_seed, now + 60));

    // Wrong connection or nonce fails closed without discarding the pending
    // seed or switching the active generation.
    assert_eq!(
        service
            .rotate_confirm(
                &started.enrollment_id,
                &started.nonce,
                99,
                &new_code,
                now + 60,
                0,
            )
            .unwrap_err(),
        TotpRuntimeError::AdminAuthRequired
    );
    let wrong_nonce = if started.nonce == "0".repeat(32) {
        "1".repeat(32)
    } else {
        "0".repeat(32)
    };
    assert_eq!(
        service
            .rotate_confirm(
                &started.enrollment_id,
                &wrong_nonce,
                4,
                &new_code,
                now + 60,
                0,
            )
            .unwrap_err(),
        TotpRuntimeError::AdminAuthRequired
    );
    assert_eq!(service.pending_count(), 1);

    // The old generation still verifies its current step and rejects a code
    // belonging to the staged new seed.
    assert_eq!(
        service.verify_and_consume(
            "work",
            1,
            "PEER1",
            &code_for(old_seed, now + 60),
            now + 60,
            now + 60,
            0,
        ),
        FactorVerification::Approved {
            step: (now + 60) / 30
        }
    );
    let (new_seed_step, new_seed_code) = differing_step_code(new_seed, old_seed, now + 90);
    assert_eq!(
        service.verify_and_consume(
            "work",
            1,
            "PEER-NEW",
            &new_seed_code,
            new_seed_step,
            new_seed_step,
            0,
        ),
        FactorVerification::Rejected
    );

    // Wrong confirmation codes keep failing closed and discard the pending
    // seed after the third invalid confirmation; the old secret remains live.
    let accepted_window_codes = [
        code_for(new_seed, now),
        code_for(new_seed, now + 30),
        code_for(new_seed, now + 60),
        code_for(new_seed, now + 90),
        code_for(new_seed, now + 120),
    ];
    let wrong_new = (0..=999_999u32)
        .map(|value| format!("{value:06}"))
        .find(|candidate| !accepted_window_codes.contains(candidate))
        .expect("a wrong TOTP code exists");
    for _ in 0..3 {
        assert_eq!(
            service
                .rotate_confirm(
                    &started.enrollment_id,
                    &started.nonce,
                    4,
                    &SecretText::new(wrong_new.clone()),
                    now + 60,
                    0,
                )
                .unwrap_err(),
            TotpRuntimeError::Denied
        );
    }
    assert_eq!(service.pending_count(), 0);
    assert_eq!(
        service
            .rotate_confirm(
                &started.enrollment_id,
                &started.nonce,
                4,
                &new_code,
                now + 60,
                0,
            )
            .unwrap_err(),
        TotpRuntimeError::EnrollmentFailed
    );
    assert_eq!(
        service.verify_and_consume(
            "work",
            1,
            "PEER1",
            &code_for(old_seed, now + 90),
            now + 90,
            now + 90,
            0,
        ),
        FactorVerification::Approved {
            step: (now + 90) / 30
        }
    );
    assert_eq!(
        service.resolve_listener(&service_name, None, Some("totp-v1"), 0),
        Ok(ListenerTotpResolution::UseExisting(
            initial_binding,
            initial_policy_generation
        ))
    );
}

#[test]
fn expired_rotate_confirm_preserves_old_generation() {
    let env = TestEnv::new("rotate-fail-expired");
    let service = env.service();
    let now = 1_700_000_010u64;
    let old_seed = confirm_new_profile(&service, "work", now, 4);
    let service_name = ServiceName::new("opencode").expect("service");
    let ListenerTotpResolution::Create(initial_binding, initial_policy_generation) = service
        .resolve_listener(&service_name, Some("work"), None, 0)
        .expect("create binding")
    else {
        panic!("expected initial binding creation");
    };
    let good = SecretText::new(TEST_PASSPHRASE);
    let started = service
        .rotate_begin(
            "work",
            None,
            None,
            None,
            true,
            true,
            Some(&good),
            4,
            1,
            now,
            0,
        )
        .expect("recovery rotate begin");
    let new_seed = pending_seed(&service, &started.enrollment_id);
    assert_ne!(new_seed, old_seed);
    let new_code = SecretText::new(code_for(new_seed, now + 30));
    assert_eq!(
        service
            .rotate_confirm(
                &started.enrollment_id,
                &started.nonce,
                4,
                &new_code,
                now + 30,
                ENROLLMENT_PENDING_TTL_MS + 1,
            )
            .unwrap_err(),
        TotpRuntimeError::EnrollmentFailed
    );
    assert_eq!(service.pending_count(), 0);
    assert_eq!(
        service.verify_and_consume(
            "work",
            1,
            "PEER1",
            &code_for(old_seed, now + 30),
            now + 30,
            now + 30,
            0,
        ),
        FactorVerification::Approved {
            step: (now + 30) / 30
        }
    );
    let (new_seed_step, new_seed_code) = differing_step_code(new_seed, old_seed, now + 60);
    assert_eq!(
        service.verify_and_consume(
            "work",
            1,
            "PEER-NEW",
            &new_seed_code,
            new_seed_step,
            new_seed_step,
            0,
        ),
        FactorVerification::Rejected
    );
    assert_eq!(
        service.resolve_listener(&service_name, None, Some("totp-v1"), 0),
        Ok(ListenerTotpResolution::UseExisting(
            initial_binding,
            initial_policy_generation
        ))
    );
}

#[cfg(unix)]
#[test]
fn persistence_failed_rotate_confirm_preserves_old_generation() {
    if nix::unistd::geteuid().is_root() {
        // Permission-based commit failure cannot be injected as root.
        return;
    }
    let env = TestEnv::new("rotate-fail-persist");
    let service = env.service();
    let now = 1_700_000_010u64;
    let old_seed = confirm_new_profile(&service, "work", now, 4);
    let service_name = ServiceName::new("opencode").expect("service");
    let ListenerTotpResolution::Create(initial_binding, initial_policy_generation) = service
        .resolve_listener(&service_name, Some("work"), None, 0)
        .expect("create binding")
    else {
        panic!("expected initial binding creation");
    };
    let good = SecretText::new(TEST_PASSPHRASE);
    let started = service
        .rotate_begin(
            "work",
            None,
            None,
            None,
            true,
            true,
            Some(&good),
            4,
            1,
            now,
            0,
        )
        .expect("recovery rotate begin");
    let new_seed = pending_seed(&service, &started.enrollment_id);
    let new_code = SecretText::new(code_for(new_seed, now + 30));
    let root = service.inner.lock().expect("inner").root.clone();
    set_mode(&root, 0o500);
    let result = service.rotate_confirm(
        &started.enrollment_id,
        &started.nonce,
        4,
        &new_code,
        now + 30,
        0,
    );
    set_mode(&root, 0o700);
    assert_eq!(result.unwrap_err(), TotpRuntimeError::Storage);
    assert_eq!(service.pending_count(), 0);
    assert_eq!(
        service.verify_and_consume(
            "work",
            1,
            "PEER1",
            &code_for(old_seed, now + 30),
            now + 30,
            now + 30,
            0,
        ),
        FactorVerification::Approved {
            step: (now + 30) / 30
        }
    );
    let (new_seed_step, new_seed_code) = differing_step_code(new_seed, old_seed, now + 60);
    assert_eq!(
        service.verify_and_consume(
            "work",
            1,
            "PEER-NEW",
            &new_seed_code,
            new_seed_step,
            new_seed_step,
            0,
        ),
        FactorVerification::Rejected
    );
    assert_eq!(
        service.resolve_listener(&service_name, None, Some("totp-v1"), 0),
        Ok(ListenerTotpResolution::UseExisting(
            initial_binding,
            initial_policy_generation
        ))
    );
}

#[cfg(unix)]
#[test]
fn anchor_write_failed_rotate_confirm_rolls_back_and_preserves_old_generation() {
    if nix::unistd::geteuid().is_root() {
        // Permission-based anchor failure cannot be injected as root.
        return;
    }
    let env = TestEnv::new("rotate-fail-anchor");
    let service = env.service();
    let now = 1_700_000_010u64;
    let old_seed = confirm_new_profile(&service, "work", now, 4);
    let service_name = ServiceName::new("opencode").expect("service");
    let ListenerTotpResolution::Create(initial_binding, initial_policy_generation) = service
        .resolve_listener(&service_name, Some("work"), None, 0)
        .expect("create binding")
    else {
        panic!("expected initial binding creation");
    };
    let anchor_path = service.inner.lock().expect("inner").anchor_path.clone();
    let anchor_dir = anchor_path.parent().expect("anchor parent").to_path_buf();
    let anchor_bytes = fs::read(&anchor_path).expect("anchor before");
    let good = SecretText::new(TEST_PASSPHRASE);
    let started = service
        .rotate_begin(
            "work",
            None,
            None,
            None,
            true,
            true,
            Some(&good),
            4,
            1,
            now,
            0,
        )
        .expect("recovery rotate begin");
    let new_seed = pending_seed(&service, &started.enrollment_id);
    assert_ne!(new_seed, old_seed);
    let new_code = SecretText::new(code_for(new_seed, now + 30));
    // The vault root stays writable; only the external anchor directory
    // rejects the anchor write after the vault data artifact was committed.
    set_mode(&anchor_dir, 0o500);
    let result = service.rotate_confirm(
        &started.enrollment_id,
        &started.nonce,
        4,
        &new_code,
        now + 30,
        0,
    );
    set_mode(&anchor_dir, 0o700);
    assert_eq!(result.unwrap_err(), TotpRuntimeError::Storage);
    assert_eq!(fs::read(&anchor_path).expect("anchor after"), anchor_bytes);
    assert_eq!(service.pending_count(), 0);
    assert_eq!(
        service.verify_and_consume(
            "work",
            1,
            "PEER1",
            &code_for(old_seed, now + 30),
            now + 30,
            now + 30,
            0,
        ),
        FactorVerification::Approved {
            step: (now + 30) / 30
        }
    );
    let (new_seed_step, new_seed_code) = differing_step_code(new_seed, old_seed, now + 60);
    assert_eq!(
        service.verify_and_consume(
            "work",
            1,
            "PEER-NEW",
            &new_seed_code,
            new_seed_step,
            new_seed_step,
            0,
        ),
        FactorVerification::Rejected
    );
    assert_eq!(
        service.resolve_listener(&service_name, None, Some("totp-v1"), 0),
        Ok(ListenerTotpResolution::UseExisting(
            initial_binding,
            initial_policy_generation
        ))
    );
    let listing = service.list(&ServicePolicyState::empty(), 0);
    assert_eq!(listing.vault_state, "unlocked");
    assert_eq!(listing.profiles.len(), 1);
    assert_eq!(listing.profiles[0].generation, 1);
    assert_eq!(listing.bindings.len(), 1);
    assert_eq!(listing.bindings[0].factor_generation, Some(1));
}

#[cfg(unix)]
#[test]
fn init_begin_commit_failure_discards_pending_seed() {
    if nix::unistd::geteuid().is_root() {
        // Permission-based commit failure cannot be injected as root.
        return;
    }
    let env = TestEnv::new("init-begin-fail");
    let service = env.service();
    let now = 1_700_000_010u64;
    let _base_seed = confirm_new_profile(&service, "base", now, 3);
    // Force rate-domain normalization so a clean init_begin transaction still
    // commits and can fail at both vault and anchor persistence.
    service
        .transact(0, |_inner, data, _generation, _key| {
            data.rate_domain = Some("stale-test-domain".to_owned());
            Ok(((), true))
        })
        .expect("set stale rate domain");
    let (root, anchor_path) = {
        let inner = service.inner.lock().expect("inner");
        (inner.root.clone(), inner.anchor_path.clone())
    };
    let anchor_dir = anchor_path.parent().expect("anchor parent").to_path_buf();

    set_mode(&root, 0o500);
    let result = service.init_begin("work", None, None, 14, 0);
    set_mode(&root, 0o700);
    assert_eq!(result.unwrap_err(), TotpRuntimeError::Storage);
    assert_eq!(service.pending_count(), 0);

    set_mode(&anchor_dir, 0o500);
    let result = service.init_begin("work", None, None, 14, 0);
    set_mode(&anchor_dir, 0o700);
    assert_eq!(result.unwrap_err(), TotpRuntimeError::Storage);
    assert_eq!(service.pending_count(), 0);

    let started = service
        .init_begin("work", None, None, 14, 0)
        .expect("retry after restoring writes");
    assert_eq!(service.pending_count(), 1);
    let seed = pending_seed(&service, &started.enrollment_id);
    let code = SecretText::new(code_for(seed, now + 30));
    let profile = service
        .init_confirm(
            &started.enrollment_id,
            &started.nonce,
            14,
            &code,
            now + 30,
            0,
        )
        .expect("confirm retried enrollment");
    assert_eq!(profile.name, "work");
    assert_eq!(service.pending_count(), 0);
}

#[test]
fn stale_or_forged_anchor_fails_closed_without_auto_rollback() {
    let env = TestEnv::new("stale-anchor-failclosed");
    let service = env.service();
    let now = 1_700_000_010u64;
    let old_seed = confirm_new_profile(&service, "work", now, 4);
    let service_name = ServiceName::new("opencode").expect("service");
    let _ = service
        .resolve_listener(&service_name, Some("work"), None, 0)
        .expect("create binding");
    let anchor_path = service.inner.lock().expect("inner").anchor_path.clone();
    assert!(
        !anchor_path.starts_with(&env.paths.profile_state_dir),
        "anchor must live outside the backed-up profile state tree"
    );
    assert!(
        anchor_path.starts_with(env.paths.config_path.parent().unwrap().join(ANCHOR_DIR)),
        "anchor must live under the separate config path"
    );
    let anchor_before = fs::read(&anchor_path).expect("anchor before");
    let good = SecretText::new(TEST_PASSPHRASE);
    let started = service
        .rotate_begin(
            "work",
            None,
            None,
            None,
            true,
            true,
            Some(&good),
            4,
            1,
            now,
            0,
        )
        .expect("recovery rotate begin");
    let new_seed = pending_seed(&service, &started.enrollment_id);
    let new_code = SecretText::new(code_for(new_seed, now + 30));
    let rotated = service
        .rotate_confirm(
            &started.enrollment_id,
            &started.nonce,
            4,
            &new_code,
            now + 30,
            0,
        )
        .expect("rotate confirm");
    assert_eq!(rotated.generation, 2);
    // Restoring the one-generation-stale external anchor no longer triggers
    // automatic rollback: unlock fails closed and the old secret stays dead.
    service.lock();
    fs::write(&anchor_path, &anchor_before).expect("restore stale anchor");
    let replay = TotpService::new(env.paths.clone());
    assert_eq!(
        replay.unlock(TEST_PASSPHRASE).unwrap_err(),
        TotpRuntimeError::Incompatible
    );
    assert_eq!(
        replay.verify_and_consume(
            "work",
            1,
            "PEER1",
            &code_for(old_seed, now + 60),
            now + 60,
            now + 60,
            0,
        ),
        FactorVerification::Unavailable
    );
    // Missing anchor with existing data also fails closed.
    fs::remove_file(&anchor_path).expect("remove anchor");
    let missing = TotpService::new(env.paths.clone());
    assert_eq!(
        missing.unlock(TEST_PASSPHRASE).unwrap_err(),
        TotpRuntimeError::Rollback
    );
    // Restore the correct anchor, then forge its plaintext generation: the
    // vault-key proof no longer matches and fails closed.
    let service2 = TotpService::new(env.paths.clone());
    // Recover by rewriting the correct newer anchor from a fresh commit path
    // is not possible after fail-closed; exercise forgery on a new env.
    drop(service2);
    let env2 = TestEnv::new("forged-anchor");
    let service3 = env2.service();
    let _ = confirm_new_profile(&service3, "work", now, 4);
    let anchor2 = service3.inner.lock().unwrap().anchor_path.clone();
    let mut file: AnchorFile =
        serde_json::from_slice(&fs::read(&anchor2).expect("anchor bytes")).expect("file");
    file.data_generation = file.data_generation.saturating_add(1);
    fs::write(&anchor2, serde_json::to_vec(&file).expect("forge")).expect("write forged");
    service3.lock();
    let forged = TotpService::new(env2.paths.clone());
    assert_eq!(
        forged.unlock(TEST_PASSPHRASE).unwrap_err(),
        TotpRuntimeError::Storage
    );
    // A key-mismatched anchor copied from another installation fails proof
    // verification.
    let env3 = TestEnv::new("key-mismatch-anchor");
    let service4 = env3.service();
    let _ = confirm_new_profile(&service4, "work", now, 4);
    let anchor3 = service4.inner.lock().unwrap().anchor_path.clone();
    let env4 = TestEnv::new("other-key-anchor");
    let service5 = env4.service();
    let _ = confirm_new_profile(&service5, "work", now, 4);
    let anchor4 = service5.inner.lock().unwrap().anchor_path.clone();
    fs::copy(&anchor3, &anchor4).expect("copy mismatched anchor");
    service5.lock();
    let mismatch = TotpService::new(env4.paths.clone());
    assert_eq!(
        mismatch.unlock(TEST_PASSPHRASE).unwrap_err(),
        TotpRuntimeError::Storage
    );
}

#[test]
fn rate_threshold_failures_deny_immediately_at_fifth_and_tenth() {
    let env = TestEnv::new("rate-thresholds");
    let now = 1_700_000_010u64;
    let service = env.service();
    let seed = confirm_new_profile(&service, "work", now, 4);
    let wrong = {
        let actual = code_for(seed, now + 30);
        if actual == "000000" {
            "999999"
        } else {
            "000000"
        }
        .to_owned()
    };
    // Fifth failure for one peer/factor is denied immediately.
    for attempt in 0..5 {
        let outcome =
            service.verify_and_consume("work", 1, "PEER-FIVE", &wrong, now + 30, now + 30, 0);
        if attempt < 4 {
            assert_eq!(outcome, FactorVerification::Rejected);
        } else {
            assert_eq!(outcome, FactorVerification::RateLimited);
        }
    }
    assert_eq!(
        service.verify_and_consume(
            "work",
            1,
            "PEER-FIVE",
            &code_for(seed, now + 30),
            now + 30,
            now + 30,
            0,
        ),
        FactorVerification::RateLimited
    );

    // Ten factor-wide failures across distinct peers deny at the tenth.
    let env2 = TestEnv::new("rate-factor-threshold");
    let service2 = env2.service();
    let seed2 = confirm_new_profile(&service2, "work", now, 5);
    let wrong2 = {
        let actual = code_for(seed2, now + 30);
        if actual == "000000" {
            "999999"
        } else {
            "000000"
        }
        .to_owned()
    };
    for attempt in 1..=10 {
        let peer = format!("PEER-{attempt}");
        let outcome = service2.verify_and_consume("work", 1, &peer, &wrong2, now + 30, now + 30, 0);
        if attempt < 10 {
            assert_eq!(outcome, FactorVerification::Rejected, "attempt {attempt}");
        } else {
            assert_eq!(
                outcome,
                FactorVerification::RateLimited,
                "tenth factor failure must be denied immediately"
            );
        }
    }
    assert_eq!(
        service2.verify_and_consume(
            "work",
            1,
            "PEER-ELEVEN",
            &code_for(seed2, now + 30),
            now + 30,
            now + 30,
            0,
        ),
        FactorVerification::RateLimited
    );
}

#[allow(clippy::too_many_arguments)]
fn authorizer_denied_without_new_challenge(
    service: &TotpService,
    authorizer: &mut TotpAuthorizer,
    service_name: &ServiceName,
    session: SessionId,
    connection: TotpConnectionId,
    peer: &VerifiedPeer,
    generation: Generation,
    wrong_code: &str,
    start_ms: u64,
) -> TotpResponseOutcome {
    let context = VerifiedSessionContext::new(
        session.clone(),
        generation,
        peer.clone(),
        true,
        AuthorizationMethod::TotpV1,
    )
    .expect("context");
    let mut challenge = ChallengeId::from_bytes([20u8; 16]);
    authorizer
        .begin(
            context,
            service_name.clone(),
            connection,
            challenge.clone(),
            mxcat_core::lease::MonotonicMs::from_millis(start_ms),
        )
        .expect("begin");
    let mut verifier = TestVerifier {
        service,
        now_unix: 1_700_000_040,
    };
    let mut recheck = AlwaysValidRecheck;
    let mut next_challenge = 20u8;
    loop {
        let response = TotpResponse::new(
            session.clone(),
            challenge.clone(),
            TotpCode::parse(wrong_code).expect("code"),
        )
        .expect("response");
        let outcome = authorizer.respond(
            &response,
            mxcat_core::lease::MonotonicMs::from_millis(start_ms + 10),
            &mut verifier,
            &mut recheck,
        );
        match outcome {
            TotpResponseOutcome::Retry { .. } => {
                next_challenge += 1;
                challenge = ChallengeId::from_bytes([next_challenge; 16]);
                authorizer
                    .issue_next_challenge(
                        &session,
                        challenge.clone(),
                        mxcat_core::lease::MonotonicMs::from_millis(start_ms + 20),
                    )
                    .expect("next challenge");
            }
            other => return other,
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn authorizer_single_wrong_attempt(
    service: &TotpService,
    authorizer: &mut TotpAuthorizer,
    service_name: &ServiceName,
    session: SessionId,
    connection: TotpConnectionId,
    peer: &VerifiedPeer,
    generation: Generation,
    challenge_seed: u8,
    wrong_code: &str,
    start_ms: u64,
) -> TotpResponseOutcome {
    let context = VerifiedSessionContext::new(
        session.clone(),
        generation,
        peer.clone(),
        true,
        AuthorizationMethod::TotpV1,
    )
    .expect("context");
    let challenge = ChallengeId::from_bytes([challenge_seed; 16]);
    authorizer
        .begin(
            context,
            service_name.clone(),
            connection,
            challenge.clone(),
            mxcat_core::lease::MonotonicMs::from_millis(start_ms),
        )
        .expect("begin");
    let mut verifier = TestVerifier {
        service,
        now_unix: 1_700_000_040,
    };
    let mut recheck = AlwaysValidRecheck;
    let response = TotpResponse::new(
        session,
        challenge,
        TotpCode::parse(wrong_code).expect("code"),
    )
    .expect("response");
    authorizer.respond(
        &response,
        mxcat_core::lease::MonotonicMs::from_millis(start_ms + 10),
        &mut verifier,
        &mut recheck,
    )
}

#[test]
fn fifth_and_tenth_rate_thresholds_deny_without_new_challenge() {
    let env = TestEnv::new("rate-authorizer");
    let service = env.service();
    let now = 1_700_000_010u64;
    let seed = confirm_new_profile(&service, "work", now, 4);
    let service_name = ServiceName::new("opencode").expect("service");
    let _ = service
        .resolve_listener(&service_name, Some("work"), None, 0)
        .expect("bind");
    let wrong = {
        let actual = code_for(seed, now + 30);
        if actual == "000000" {
            "999999"
        } else {
            "000000"
        }
        .to_owned()
    };
    let peer = verified_peer("PEER1");
    let peer_binding = (peer.device_id().clone(), peer.key_fingerprint().to_owned());
    let mut authorizer = service
        .authorizer_for(&service_name, None, vec![peer_binding], 0)
        .expect("authorizer");
    let generation = Generation::new(1).expect("generation");
    // First session: attempts 1-3 exhaust the per-session budget.
    let first = authorizer_denied_without_new_challenge(
        &service,
        &mut authorizer,
        &service_name,
        SessionId::from_bytes([30u8; 16]),
        TotpConnectionId::from_bytes([40u8; 16]),
        &peer,
        generation,
        &wrong,
        0,
    );
    let TotpResponseOutcome::Denied { cause, .. } = first else {
        panic!("expected attempt exhaustion denial, got {first:?}");
    };
    assert_eq!(cause, mxcat_core::TotpDenialCause::AttemptsExhausted);
    // Second session: attempt 4 retries, attempt 5 crosses the peer/factor
    // threshold and is denied immediately without a fresh challenge.
    let context = VerifiedSessionContext::new(
        SessionId::from_bytes([31u8; 16]),
        generation,
        peer.clone(),
        true,
        AuthorizationMethod::TotpV1,
    )
    .expect("context");
    let session = SessionId::from_bytes([31u8; 16]);
    let mut challenge = ChallengeId::from_bytes([22u8; 16]);
    authorizer
        .begin(
            context,
            service_name.clone(),
            TotpConnectionId::from_bytes([41u8; 16]),
            challenge.clone(),
            mxcat_core::lease::MonotonicMs::from_millis(1_000),
        )
        .expect("begin second session");
    let mut verifier = TestVerifier {
        service: &service,
        now_unix: now + 30,
    };
    let mut recheck = AlwaysValidRecheck;
    let fourth = authorizer.respond(
        &TotpResponse::new(
            session.clone(),
            challenge.clone(),
            TotpCode::parse(&wrong).expect("code"),
        )
        .expect("response"),
        mxcat_core::lease::MonotonicMs::from_millis(1_010),
        &mut verifier,
        &mut recheck,
    );
    assert!(matches!(fourth, TotpResponseOutcome::Retry { .. }));
    challenge = ChallengeId::from_bytes([23u8; 16]);
    authorizer
        .issue_next_challenge(
            &session,
            challenge.clone(),
            mxcat_core::lease::MonotonicMs::from_millis(1_020),
        )
        .expect("next challenge");
    let fifth = authorizer.respond(
        &TotpResponse::new(
            session.clone(),
            challenge.clone(),
            TotpCode::parse(&wrong).expect("code"),
        )
        .expect("response"),
        mxcat_core::lease::MonotonicMs::from_millis(1_030),
        &mut verifier,
        &mut recheck,
    );
    let TotpResponseOutcome::Denied { cause, .. } = fifth else {
        panic!("expected immediate rate-limit denial, got {fifth:?}");
    };
    assert_eq!(cause, mxcat_core::TotpDenialCause::RateLimited);
    assert!(
        authorizer
            .issue_next_challenge(
                &session,
                ChallengeId::from_bytes([24u8; 16]),
                mxcat_core::lease::MonotonicMs::from_millis(1_040),
            )
            .is_err(),
        "rate-limited denial must not leave a session that can issue a new challenge"
    );

    // Tenth factor-wide failure across distinct peers denies immediately.
    let env2 = TestEnv::new("rate-authorizer-factor");
    let service2 = env2.service();
    let seed2 = confirm_new_profile(&service2, "work", now, 5);
    let service_name2 = ServiceName::new("opencode").expect("service");
    let _ = service2
        .resolve_listener(&service_name2, Some("work"), None, 0)
        .expect("bind");
    let wrong2 = {
        let actual = code_for(seed2, now + 30);
        if actual == "000000" {
            "999999"
        } else {
            "000000"
        }
        .to_owned()
    };
    let peers: Vec<VerifiedPeer> = (1..=10)
        .map(|index| verified_peer(&format!("PEER-{index}")))
        .collect();
    let peer_ids: Vec<(DeviceId, String)> = peers
        .iter()
        .map(|item| (item.device_id().clone(), item.key_fingerprint().to_owned()))
        .collect();
    let mut authorizer2 = service2
        .authorizer_for(&service_name2, None, peer_ids, 0)
        .expect("authorizer");
    for (index, peer) in peers.iter().enumerate() {
        let outcome = authorizer_single_wrong_attempt(
            &service2,
            &mut authorizer2,
            &service_name2,
            SessionId::from_bytes([50 + index as u8; 16]),
            TotpConnectionId::from_bytes([70 + index as u8; 16]),
            peer,
            generation,
            30 + index as u8,
            &wrong2,
            1_000 * (index as u64 + 2),
        );
        if index < 9 {
            assert!(
                matches!(outcome, TotpResponseOutcome::Retry { .. }),
                "peer {}: {outcome:?}",
                index + 1
            );
        } else {
            let TotpResponseOutcome::Denied { cause, .. } = outcome else {
                panic!("expected immediate factor-limit denial, got {outcome:?}");
            };
            assert_eq!(cause, mxcat_core::TotpDenialCause::RateLimited);
        }
    }
}

#[test]
fn keyring_admin_paths_fail_closed_and_passphrase_backend_requires_it() {
    let env = TestEnv::new("keyring-admin-reauth");
    let now = 1_700_000_010u64;
    let backend = FakeKeyringBackend::new(true);
    let service = TotpService::new_with_backend(env.paths.clone(), backend.clone());
    service.unlock("unused-matrix-passphrase").expect("unlock");
    let seed = confirm_new_profile(&service, "work", now, 1);
    let service_name = ServiceName::new("opencode").expect("service");
    // Keyring possession alone cannot authorize bind/unbind/recovery.
    assert_eq!(
        service
            .bind_factor(&service_name, "work", None, 0)
            .unwrap_err(),
        TotpRuntimeError::AdminReauthUnsupported
    );
    assert_eq!(
        service
            .rotate_begin("work", None, None, None, true, true, None, 1, 1, now, 0)
            .unwrap_err(),
        TotpRuntimeError::AdminReauthUnsupported
    );
    assert_eq!(
        service
            .unbind_service(&service_name, None, true, 0)
            .unwrap_err(),
        TotpRuntimeError::AdminReauthUnsupported
    );
    // Normal rotation still requires and consumes the current authenticator
    // code and can use the unlocked keyring vault.
    let current = SecretText::new(code_for(seed, now + 30));
    let started = service
        .rotate_begin(
            "work",
            None,
            None,
            Some(&current),
            false,
            false,
            None,
            1,
            now + 30,
            now + 30,
            0,
        )
        .expect("normal keyring rotation requires current code");
    assert!(started.warning.is_none());

    // A passphrase-backed vault still requires a non-empty correct passphrase.
    let env2 = TestEnv::new("passphrase-admin-reauth");
    let backend2 = FakeKeyringBackend::new(false);
    let service2 = TotpService::new_with_backend(env2.paths.clone(), backend2);
    service2.unlock(TEST_PASSPHRASE).expect("unlock");
    let _seed2 = confirm_new_profile(&service2, "work", now, 2);
    let service_name2 = ServiceName::new("opencode").expect("service");
    assert_eq!(
        service2
            .bind_factor(&service_name2, "work", None, 0)
            .unwrap_err(),
        TotpRuntimeError::AdminAuthRequired
    );
    assert_eq!(
        service2
            .bind_factor(&service_name2, "work", Some(&SecretText::new("")), 0)
            .unwrap_err(),
        TotpRuntimeError::AdminAuthRequired
    );
    assert_eq!(
        service2
            .bind_factor(
                &service_name2,
                "work",
                Some(&SecretText::new("wrong-passphrase")),
                0,
            )
            .unwrap_err(),
        TotpRuntimeError::AdminAuthRequired
    );
    assert_eq!(
        service2
            .rotate_begin("work", None, None, None, true, true, None, 2, 1, now, 0,)
            .unwrap_err(),
        TotpRuntimeError::AdminAuthRequired
    );
    assert_eq!(
        service2
            .unbind_service(&service_name2, None, true, 0)
            .unwrap_err(),
        TotpRuntimeError::AdminAuthRequired
    );
    service2
        .bind_factor(
            &service_name2,
            "work",
            Some(&SecretText::new(TEST_PASSPHRASE)),
            0,
        )
        .expect("passphrase bind");
    service2
        .unbind_service(
            &service_name2,
            Some(&SecretText::new(TEST_PASSPHRASE)),
            true,
            0,
        )
        .expect("passphrase unbind");
}

#[test]
fn concurrent_shared_profile_service_instances_accept_one_replay() {
    let env = TestEnv::new("concurrent-replay");
    let now = 1_700_000_010u64;
    let service = env.service();
    let seed = confirm_new_profile(&service, "work", now, 6);
    let paths = env.paths.clone();
    let code = code_for(seed, now + 30);
    let barrier = Arc::new(std::sync::Barrier::new(2));
    let mut handles = Vec::new();
    for _ in 0..2 {
        let paths = paths.clone();
        let code = code.clone();
        let barrier = Arc::clone(&barrier);
        handles.push(std::thread::spawn(move || {
            let service = TotpService::new(paths);
            service.unlock(TEST_PASSPHRASE).expect("unlock");
            barrier.wait();
            service.verify_and_consume("work", 1, "PEER1", &code, now + 30, now + 30, 0)
        }));
    }
    let results: Vec<FactorVerification> = handles
        .into_iter()
        .map(|handle| handle.join().expect("join"))
        .collect();
    assert_eq!(
        results
            .iter()
            .filter(|outcome| matches!(outcome, FactorVerification::Approved { .. }))
            .count(),
        1,
        "exactly one shared-profile instance accepts: {results:?}"
    );
}

#[test]
fn check_binding_rejects_service_factor_generation_and_policy_changes() {
    let env = TestEnv::new("check-binding");
    let now = 1_700_000_010u64;
    let service = env.service();
    let _seed = confirm_new_profile(&service, "work", now, 9);
    let service_name = ServiceName::new("opencode").expect("service");
    let binding = match service
        .resolve_listener(&service_name, Some("work"), None, 0)
        .expect("create binding")
    {
        ListenerTotpResolution::Create(binding, generation) => {
            assert_eq!(generation, 1);
            binding
        }
        other => panic!("unexpected resolution: {other:?}"),
    };
    service.check_binding(&binding, 0).expect("current binding");
    let installation = binding.installation().clone();
    let factor = binding.factor().clone();

    let reauth = SecretText::new(TEST_PASSPHRASE);
    let (new_binding, policy_generation) = service
        .bind_factor(&service_name, "work", Some(&reauth), 0)
        .expect("rebind");
    assert_eq!(policy_generation, 2);
    service
        .check_binding(&new_binding, 0)
        .expect("rebound binding");
    assert_eq!(
        service.check_binding(&binding, 0),
        Err(TotpRuntimeError::Incompatible)
    );

    let stale_factor = TotpBinding::new(
        service_name.clone(),
        factor.clone(),
        installation.clone(),
        FactorGeneration::new(2).unwrap(),
        PolicyGeneration::new(2).unwrap(),
    )
    .unwrap();
    assert_eq!(
        service.check_binding(&stale_factor, 0),
        Err(TotpRuntimeError::SecretMissing)
    );
    let other_factor = TotpBinding::new(
        service_name.clone(),
        TotpFactorName::new("home").unwrap(),
        installation.clone(),
        FactorGeneration::new(1).unwrap(),
        PolicyGeneration::new(2).unwrap(),
    )
    .unwrap();
    assert_eq!(
        service.check_binding(&other_factor, 0),
        Err(TotpRuntimeError::Incompatible)
    );
    let other_service = TotpBinding::new(
        ServiceName::new("other").unwrap(),
        factor.clone(),
        installation.clone(),
        FactorGeneration::new(1).unwrap(),
        PolicyGeneration::new(2).unwrap(),
    )
    .unwrap();
    assert_eq!(
        service.check_binding(&other_service, 0),
        Err(TotpRuntimeError::Incompatible)
    );
    let other_install = TotpBinding::new(
        service_name,
        factor,
        TotpInstallationId::new("other-install").unwrap(),
        FactorGeneration::new(1).unwrap(),
        PolicyGeneration::new(2).unwrap(),
    )
    .unwrap();
    assert_eq!(
        service.check_binding(&other_install, 0),
        Err(TotpRuntimeError::Incompatible)
    );
}

#[test]
fn rate_state_saturation_fails_closed() {
    let env = TestEnv::new("rate-saturation");
    let now = 1_700_000_010u64;
    let service = env.service();
    let seed = confirm_new_profile(&service, "work", now, 11);
    let service_name = ServiceName::new("opencode").expect("service");
    let _ = service
        .resolve_listener(&service_name, Some("work"), None, 0)
        .expect("bind");
    service
        .transact(0, |_inner, data, _generation, _key| {
            data.rate.clear();
            for index in 0..super::MAX_RATE_ENTRIES {
                data.rate.push(super::RateRecord {
                    factor: "work".to_owned(),
                    generation: 1,
                    local_admin: false,
                    peer: Some(format!("PEER-{index}")),
                    state: mxcat_totp::RateState::new(),
                });
            }
            Ok(((), true))
        })
        .expect("fill rate state");
    assert_eq!(
        service
            .read_data(0, |data| data.rate.len())
            .expect("rate len"),
        super::MAX_RATE_ENTRIES
    );
    let wrong = {
        let actual = code_for(seed, now + 30);
        if actual == "000000" {
            "999999"
        } else {
            "000000"
        }
        .to_owned()
    };
    assert_eq!(
        service.verify_and_consume("work", 1, "PEER-NEW", &wrong, now + 30, now + 30, 0),
        FactorVerification::RateLimited
    );
    assert_eq!(
        service
            .read_data(0, |data| data.rate.len())
            .expect("rate len after"),
        super::MAX_RATE_ENTRIES
    );
}

#[test]
fn concurrent_two_profile_keyring_unlocks_use_distinct_keys_and_reopen() {
    let env = TestEnv::new("keyring-two-profiles");
    let paths_a = env.profile_paths("alpha");
    let paths_b = env.profile_paths("beta");
    let now = 1_700_000_010u64;
    let backend = FakeKeyringBackend::new_with_load_barrier(true, 2);
    let barrier = Arc::new(std::sync::Barrier::new(2));
    let mut handles = Vec::new();
    for (paths, conn) in [(paths_a.clone(), 1u64), (paths_b.clone(), 2u64)] {
        let backend = backend.clone();
        let barrier = Arc::clone(&barrier);
        handles.push(std::thread::spawn(move || {
            let service = TotpService::new_with_backend(paths, backend);
            barrier.wait();
            service
                .unlock("unused-profile-passphrase")
                .expect("first keyring unlock");
            confirm_new_profile(&service, "work", now, conn)
        }));
    }
    let seeds: Vec<[u8; 20]> = handles
        .into_iter()
        .map(|handle| handle.join().expect("join"))
        .collect();
    assert_ne!(seeds[0], seeds[1]);
    let key_values: Vec<Vec<u8>> = {
        let state = backend.state.lock().unwrap();
        assert_eq!(
            state.entries.len(),
            2,
            "each profile must have a distinct keyring entry"
        );
        state.entries.values().cloned().collect()
    };
    assert_ne!(
        key_values[0], key_values[1],
        "profiles must not share a key"
    );
    for (paths, seed, conn) in [(paths_a, seeds[0], 1u64), (paths_b, seeds[1], 2u64)] {
        let reopened = TotpService::new_with_backend(paths, backend.clone());
        reopened
            .unlock("unused-profile-passphrase")
            .unwrap_or_else(|error| panic!("reopen profile {conn}: {error:?}"));
        reopened
            .verify_local(
                "work",
                &SecretText::new(code_for(seed, now + 30)),
                now + 30,
                60,
                0,
            )
            .unwrap_or_else(|error| panic!("decrypt profile {conn}: {error:?}"));
    }
}

#[test]
fn concurrent_rotate_confirm_consumes_pending_seed_exactly_once() {
    let env = TestEnv::new("rotate-concurrent");
    let service = Arc::new(env.service());
    let now = 1_700_000_010u64;
    let old_seed = confirm_new_profile(&service, "work", now, 4);
    let service_name = ServiceName::new("opencode").expect("service");
    service
        .resolve_listener(&service_name, Some("work"), None, 0)
        .expect("bind");
    let good = SecretText::new(TEST_PASSPHRASE);
    let started = service
        .rotate_begin(
            "work",
            None,
            None,
            None,
            true,
            true,
            Some(&good),
            4,
            1,
            now,
            0,
        )
        .expect("rotate begin");
    let new_seed = pending_seed(&service, &started.enrollment_id);
    let code = SecretText::new(code_for(new_seed, now + 30));
    let barrier = Arc::new(std::sync::Barrier::new(2));
    let mut handles = Vec::new();
    for _ in 0..2 {
        let service = Arc::clone(&service);
        let barrier = Arc::clone(&barrier);
        let enrollment_id = started.enrollment_id.clone();
        let nonce = started.nonce.clone();
        let code = code.clone();
        handles.push(std::thread::spawn(move || {
            barrier.wait();
            service.rotate_confirm(&enrollment_id, &nonce, 4, &code, now + 30, 0)
        }));
    }
    let results: Vec<Result<TotpRotateOutcome, TotpRuntimeError>> = handles
        .into_iter()
        .map(|handle| handle.join().expect("join"))
        .collect();
    assert_eq!(
        results.iter().filter(|result| result.is_ok()).count(),
        1,
        "exactly one concurrent rotate confirm succeeds: {results:?}"
    );
    assert_eq!(
        results
            .iter()
            .filter(|result| matches!(result, Err(TotpRuntimeError::EnrollmentFailed)))
            .count(),
        1
    );
    assert_eq!(service.pending_count(), 0);
    let listing = service.list(&ServicePolicyState::empty(), 0);
    assert_eq!(listing.profiles.len(), 1);
    assert_eq!(listing.profiles[0].generation, 2);
    assert_eq!(
        service.verify_and_consume(
            "work",
            1,
            "PEER1",
            &code_for(old_seed, now + 60),
            now + 60,
            now + 60,
            0,
        ),
        FactorVerification::Unavailable
    );
    assert!(matches!(
        service.verify_and_consume(
            "work",
            2,
            "PEER1",
            &code_for(new_seed, now + 60),
            now + 60,
            now + 60,
            0,
        ),
        FactorVerification::Approved { .. }
    ));
}

#[test]
fn concurrent_failed_and_successful_binding_keep_committed_marker() {
    let env = TestEnv::new("bind-marker-race");
    let now = 1_700_000_010u64;
    let setup = env.service();
    confirm_new_profile(&setup, "work", now, 1);
    drop(setup);
    let paths = env.paths.clone();
    let barrier = Arc::new(std::sync::Barrier::new(2));
    let iterations = 16u64;
    let fail_paths = paths.clone();
    let fail_barrier = Arc::clone(&barrier);
    let fail_thread = std::thread::spawn(move || {
        let service = TotpService::new(fail_paths);
        service
            .unlock(TEST_PASSPHRASE)
            .expect("unlock failing writer");
        for index in 0..iterations {
            let name = ServiceName::new(&format!("fail-{index}")).expect("service");
            fail_barrier.wait();
            assert_eq!(
                service
                    .resolve_listener(&name, Some("missing"), None, 0)
                    .unwrap_err(),
                TotpRuntimeError::NotFound
            );
        }
    });
    let ok_paths = paths.clone();
    let ok_barrier = Arc::clone(&barrier);
    let ok_thread = std::thread::spawn(move || {
        let service = TotpService::new(ok_paths);
        service
            .unlock(TEST_PASSPHRASE)
            .expect("unlock successful writer");
        for index in 0..iterations {
            let name = ServiceName::new(&format!("ok-{index}")).expect("service");
            ok_barrier.wait();
            match service
                .resolve_listener(&name, Some("work"), None, 0)
                .expect("bind")
            {
                ListenerTotpResolution::Create(_, _) => {}
                other => panic!("unexpected resolution: {other:?}"),
            }
        }
    });
    fail_thread.join().expect("fail thread");
    ok_thread.join().expect("ok thread");
    let anchor_path = paths
        .config_path
        .parent()
        .expect("config parent")
        .join(ANCHOR_DIR)
        .join(format!("{}.anchor", paths.profile));
    let marker = load_binding_marker(&anchor_path)
        .expect("marker")
        .expect("marker exists");
    let mut expected: Vec<String> = (0..iterations).map(|index| format!("ok-{index}")).collect();
    expected.sort();
    assert_eq!(
        marker.services, expected,
        "marker matches committed bindings"
    );
    let service = TotpService::new(paths);
    service.unlock(TEST_PASSPHRASE).expect("unlock reader");
    let listing = service.list(&ServicePolicyState::empty(), 0);
    let mut committed: Vec<String> = listing
        .bindings
        .iter()
        .map(|binding| binding.service.clone())
        .collect();
    committed.sort();
    assert_eq!(committed, expected);
}

#[test]
fn local_admin_rate_key_is_distinct_from_printable_remote_peer_name() {
    assert!(
        DeviceId::new("local-admin").is_ok(),
        "remote DeviceId grammar accepts the legacy local key string"
    );
    let env = TestEnv::new("rate-local-admin");
    let now = 1_700_000_010u64;
    let service = env.service();
    let seed = confirm_new_profile(&service, "work", now, 1);
    let actual = code_for(seed, now + 30);
    let wrong = if actual == "000000" {
        "999999"
    } else {
        "000000"
    };
    for attempt in 0..5 {
        let outcome =
            service.verify_and_consume("work", 1, "local-admin", wrong, now + 30, now + 30, 0);
        if attempt < 4 {
            assert_eq!(outcome, FactorVerification::Rejected, "attempt {attempt}");
        } else {
            assert_eq!(
                outcome,
                FactorVerification::RateLimited,
                "fifth remote failure must rate-limit the peer"
            );
        }
    }
    assert_eq!(
        service.verify_and_consume(
            "work",
            1,
            "local-admin",
            actual.as_str(),
            now + 30,
            now + 30,
            0
        ),
        FactorVerification::RateLimited,
        "remote local-admin peer remains denied during cooldown"
    );
    service
        .verify_local("work", &SecretText::new(actual), now + 30, now + 30, 0)
        .expect("local admin verification must use a distinct typed rate key");
}

#[test]
fn explicit_listener_factor_validates_binding_marker_against_bindings() {
    let env = TestEnv::new("explicit-marker");
    let now = 1_700_000_010u64;
    let service = env.service();
    let _seed = confirm_new_profile(&service, "work", now, 1);
    let bound = ServiceName::new("bound").expect("service");
    let other = ServiceName::new("other").expect("service");
    assert!(matches!(
        service
            .resolve_listener(&bound, Some("work"), None, 0)
            .expect("initial binding"),
        ListenerTotpResolution::Create(_, 1)
    ));
    let anchor_path = service.inner.lock().expect("inner").anchor_path.clone();
    let path = marker_path(&anchor_path);
    let original = fs::read(&path).expect("marker bytes");

    fs::remove_file(&path).expect("remove marker");
    assert_eq!(
        service
            .resolve_listener(&other, Some("work"), None, 0)
            .unwrap_err(),
        TotpRuntimeError::Incompatible
    );
    assert!(
        !path.exists(),
        "failed explicit resolution must not write a pending marker"
    );

    let mut altered: BindingMarker = serde_json::from_slice(&original).expect("marker json");
    altered.services.push("other".to_owned());
    altered.services.sort();
    write_binding_marker(&anchor_path, &altered).expect("write altered marker");
    assert_eq!(
        service
            .resolve_listener(&other, Some("work"), None, 0)
            .unwrap_err(),
        TotpRuntimeError::Incompatible,
        "a marker naming the target without a matching binding must fail"
    );

    let missing_existing = BindingMarker {
        schema_version: 1,
        services: vec!["other".to_owned()],
    };
    write_binding_marker(&anchor_path, &missing_existing).expect("write missing binding marker");
    assert_eq!(
        service
            .resolve_listener(&other, Some("work"), None, 0)
            .unwrap_err(),
        TotpRuntimeError::Incompatible,
        "a marker missing a bound service must fail explicit resolution"
    );

    let restored = BindingMarker {
        schema_version: 1,
        services: vec!["bound".to_owned()],
    };
    write_binding_marker(&anchor_path, &restored).expect("restore marker");
    match service
        .resolve_listener(&other, Some("work"), None, 0)
        .expect("valid explicit binding")
    {
        ListenerTotpResolution::Create(binding, 1) => {
            assert_eq!(binding.service().as_str(), "other");
        }
        other => panic!("unexpected resolution: {other:?}"),
    }
    assert_eq!(
        load_binding_marker(&anchor_path)
            .expect("marker")
            .expect("present")
            .services,
        vec!["bound".to_owned(), "other".to_owned()]
    );
}

#[test]
fn locked_resolution_reads_marker_anchor_and_vault_under_one_profile_lock() {
    use std::sync::{Arc, Barrier};
    use std::time::Duration;

    let env = TestEnv::new("locked-snapshot");
    let now = 1_700_000_010u64;
    let service = Arc::new(env.service());
    let _seed = confirm_new_profile(&service, "work", now, 1);
    let bound = ServiceName::new("bound").expect("service");
    let other = ServiceName::new("other").expect("service");
    let _ = service
        .resolve_listener(&bound, Some("work"), None, 0)
        .expect("bind");
    service.lock();
    let (root, anchor_path) = {
        let inner = service.inner.lock().expect("inner");
        (inner.root.clone(), inner.anchor_path.clone())
    };
    let held_lock = acquire_lock(&root).expect("hold profile lock");
    let start = Arc::new(Barrier::new(2));
    let reader_service = Arc::clone(&service);
    let reader_start = Arc::clone(&start);
    let reader_other = other.clone();
    let reader = std::thread::spawn(move || {
        reader_start.wait();
        reader_service.resolve_listener(&reader_other, None, Some("device-v1"), 0)
    });
    start.wait();
    std::thread::sleep(Duration::from_millis(200));
    let changed = BindingMarker {
        schema_version: 1,
        services: vec!["bound".to_owned(), "other".to_owned()],
    };
    write_binding_marker(&anchor_path, &changed).expect("write marker under lock");
    drop(held_lock);
    assert_eq!(
        reader.join().expect("reader join").unwrap_err(),
        TotpRuntimeError::Locked,
        "locked resolution must observe metadata written under the exclusive lock"
    );
}

#[test]
fn list_backend_tracks_persisted_vault_across_keyring_availability_flips() {
    let now = 1_700_000_010u64;
    let empty = ServicePolicyState::empty();

    // Passphrase vault created while the keyring is unavailable.
    let env = TestEnv::new("list-backend-passphrase");
    let backend = FakeKeyringBackend::new(false);
    let service = TotpService::new_with_backend(env.paths.clone(), backend.clone());
    service.unlock(TEST_PASSPHRASE).expect("passphrase unlock");
    let _seed = confirm_new_profile(&service, "work", now, 1);
    assert_eq!(service.list(&empty, 0).backend, "passphrase");
    backend.set_available(true);
    assert_eq!(service.list(&empty, 0).backend, "passphrase");
    service.lock();
    let locked_passphrase = TotpService::new_with_backend(env.paths.clone(), backend.clone());
    let listing = locked_passphrase.list(&empty, 0);
    assert_eq!(listing.backend, "passphrase");
    assert_eq!(listing.vault_state, "locked");

    // Keyring vault created while the keyring is available.
    let env2 = TestEnv::new("list-backend-keyring");
    let backend2 = FakeKeyringBackend::new(true);
    let keyring = TotpService::new_with_backend(env2.paths.clone(), backend2.clone());
    keyring.unlock("unused-passphrase").expect("keyring unlock");
    let _seed2 = confirm_new_profile(&keyring, "work", now, 2);
    assert_eq!(keyring.list(&empty, 0).backend, "keyring");
    backend2.set_available(false);
    assert_eq!(keyring.list(&empty, 0).backend, "keyring");
    keyring.lock();
    let headless = TotpService::new_with_backend(env2.paths.clone(), backend2.clone());
    let listing = headless.list(&empty, 0);
    assert_eq!(listing.backend, "keyring");
    assert_eq!(listing.vault_state, "locked");

    // The live probe only selects the backend for a completely uninitialized vault.
    let env3 = TestEnv::new("list-backend-uninitialized");
    let available =
        TotpService::new_with_backend(env3.paths.clone(), FakeKeyringBackend::new(true));
    assert_eq!(available.list(&empty, 0).backend, "keyring");
    let unavailable =
        TotpService::new_with_backend(env3.paths.clone(), FakeKeyringBackend::new(false));
    assert_eq!(unavailable.list(&empty, 0).backend, "passphrase");
}

#[test]
fn locked_list_reports_corrupt_anchor_without_data_artifact_as_corrupt() {
    let env = TestEnv::new("list-corrupt-anchor");
    let locked = TotpService::new(env.paths.clone());
    let anchor_path = locked.inner.lock().unwrap().anchor_path.clone();
    let parent = anchor_path.parent().expect("anchor parent");
    ensure_private_dir(parent).expect("anchor dir");
    fs::write(&anchor_path, b"not-an-anchor").expect("corrupt anchor");
    set_mode(&anchor_path, 0o600);
    let listing = locked.list(&ServicePolicyState::empty(), 0);
    assert_eq!(listing.vault_state, "corrupt");
}

#[test]
fn concurrent_rotate_confirm_and_begin_never_stage_after_generation_advances() {
    use std::sync::{Arc, Barrier};
    use std::time::Duration;

    let env = TestEnv::new("rotate-confirm-begin-race");
    let now = 1_700_000_010u64;
    let service = Arc::new(env.service());
    let mut current_seed = confirm_new_profile(&service, "work", now, 4);
    let mut generation = 1u64;
    let mut desired_current_time = now + 60;
    for _iteration in 0..8 {
        let recovery = service
            .rotate_begin(
                "work",
                None,
                None,
                None,
                true,
                true,
                Some(&SecretText::new(TEST_PASSPHRASE)),
                4,
                now,
                now,
                0,
            )
            .expect("recovery rotate begin");
        let staged_seed = pending_seed(&service, &recovery.enrollment_id);
        let (current_time, current_code) =
            differing_step_code(current_seed, staged_seed, desired_current_time);
        let confirm_time = current_time + 30;
        let confirm_code = code_for(staged_seed, confirm_time);
        let barrier = Arc::new(Barrier::new(2));

        let begin_service = Arc::clone(&service);
        let begin_barrier = Arc::clone(&barrier);
        let begin_reauth = SecretText::new(TEST_PASSPHRASE);
        let begin_code = SecretText::new(current_code);
        let begin = std::thread::spawn(move || {
            begin_barrier.wait();
            begin_service.rotate_begin(
                "work",
                None,
                None,
                Some(&begin_code),
                false,
                false,
                Some(&begin_reauth),
                4,
                current_time,
                current_time,
                0,
            )
        });
        let confirm_service = Arc::clone(&service);
        let confirm_barrier = Arc::clone(&barrier);
        let confirm_id = recovery.enrollment_id.clone();
        let confirm_nonce = recovery.nonce.clone();
        let confirm_code = SecretText::new(confirm_code);
        let confirm = std::thread::spawn(move || {
            confirm_barrier.wait();
            confirm_service.rotate_confirm(
                &confirm_id,
                &confirm_nonce,
                4,
                &confirm_code,
                confirm_time,
                0,
            )
        });
        let begin_result = begin.join().expect("begin join");
        let confirm_result = confirm.join().expect("confirm join");
        let outcome = confirm_result.expect("concurrent confirm succeeds");
        assert_eq!(outcome.generation, generation + 1);
        assert!(
            begin_result.is_err(),
            "rotate_begin must not stage a pending seed from a stale generation: {begin_result:?}"
        );
        assert_eq!(service.pending_count(), 0);
        current_seed = staged_seed;
        generation += 1;
        desired_current_time = confirm_time + 30;
        std::thread::sleep(Duration::from_millis(1));
    }
    let listing = service.list(&ServicePolicyState::empty(), 0);
    assert_eq!(listing.profiles[0].generation, generation);
}

fn wait_for_inner_held(service: &TotpService) {
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(3);
    loop {
        if service.inner.try_lock().is_err() {
            return;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "init_begin did not acquire the inner lock before the deadline"
        );
        std::thread::sleep(std::time::Duration::from_millis(1));
    }
}

#[test]
fn init_begin_serializes_with_lock_across_the_profile_lock_boundary() {
    let env = TestEnv::new("init-lock-race");
    let now = 1_700_000_010u64;
    let service = std::sync::Arc::new(env.service());
    let root = service.inner.lock().expect("inner").root.clone();
    let held = acquire_lock(&root).expect("hold profile lock");
    let init_service = std::sync::Arc::clone(&service);
    let init = std::thread::spawn(move || init_service.init_begin("race", None, None, 42, now));
    wait_for_inner_held(&service);
    let lock_service = std::sync::Arc::clone(&service);
    let locker = std::thread::spawn(move || lock_service.lock());
    std::thread::sleep(std::time::Duration::from_millis(20));
    drop(held);
    let started = init.join().expect("init join");
    locker.join().expect("lock join");
    assert!(!service.is_unlocked(), "lock must leave the vault locked");
    assert_eq!(service.pending_count(), 0);
    match started {
        Ok(started) => assert!(
            service
                .enrollment_qr(&started.enrollment_id, &started.nonce, 42, now)
                .is_err()
        ),
        Err(error) => assert_eq!(error, TotpRuntimeError::Locked),
    }
}

#[test]
fn init_begin_serializes_with_purge_connection_across_the_profile_lock_boundary() {
    let env = TestEnv::new("init-purge-race");
    let now = 1_700_000_010u64;
    let service = std::sync::Arc::new(env.service());
    let root = service.inner.lock().expect("inner").root.clone();
    let held = acquire_lock(&root).expect("hold profile lock");
    let init_service = std::sync::Arc::clone(&service);
    let init = std::thread::spawn(move || init_service.init_begin("race", None, None, 77, now));
    wait_for_inner_held(&service);
    let purge_service = std::sync::Arc::clone(&service);
    let purger = std::thread::spawn(move || purge_service.purge_connection(77));
    std::thread::sleep(std::time::Duration::from_millis(20));
    drop(held);
    let started = init
        .join()
        .expect("init join")
        .expect("init_begin succeeds before purge serializes");
    purger.join().expect("purge join");
    assert!(
        service.is_unlocked(),
        "purge_connection must not lock the vault"
    );
    assert_eq!(service.pending_count(), 0);
    assert_eq!(
        service
            .enrollment_qr(&started.enrollment_id, &started.nonce, 77, now)
            .unwrap_err(),
        TotpRuntimeError::EnrollmentFailed
    );
}

#[test]
fn guard_rejects_forged_anchor_proof_after_restoring_pre_binding_state() {
    let env = TestEnv::new("guard-anchor-proof");
    let now = 1_700_000_010u64;
    let service = env.service();
    let _seed = confirm_new_profile(&service, "work", now, 3);
    let anchor_path = service.inner.lock().expect("inner").anchor_path.clone();
    let anchor_dir = anchor_path.parent().expect("anchor dir").to_path_buf();
    let backup = env.base.join("pre-binding-state");
    let anchor_backup = env.base.join("pre-binding-anchors");
    copy_tree(&env.paths.state_root, &backup);
    copy_tree(&anchor_dir, &anchor_backup);
    let bound = ServiceName::new("bound").expect("service");
    let _ = service
        .resolve_listener(&bound, Some("work"), None, 0)
        .expect("bind service");
    let anchor_bytes = fs::read(&anchor_path).expect("anchor bytes");
    let mut forged: AnchorFile = serde_json::from_slice(&anchor_bytes).expect("anchor file");
    assert_eq!(forged.data_generation, 2);
    copy_tree(&backup, &env.paths.state_root);
    copy_tree(&anchor_backup, &anchor_dir);
    forged.data_generation = 1;
    fs::write(
        &anchor_path,
        serde_json::to_vec(&forged).expect("encode forged anchor"),
    )
    .expect("write forged anchor");
    assert_eq!(
        crate::totp::guard_listener_metadata(&env.paths, "bound").unwrap_err(),
        TotpRuntimeError::Storage,
        "stale proof generation must fail closed after restoring pre-binding state"
    );

    // With the proof generation matched to the restored state, the guard
    // baseline accepts; malformed proof envelopes must then fail closed.
    let mut value: serde_json::Value = serde_json::from_slice(&anchor_bytes).expect("anchor json");
    value["data_generation"] = serde_json::json!(1);
    value["proof"]["generation"] = serde_json::json!(1);
    fs::write(
        &anchor_path,
        serde_json::to_vec(&value).expect("encode baseline anchor"),
    )
    .expect("write baseline anchor");
    crate::totp::guard_listener_metadata(&env.paths, "bound")
        .expect("structurally valid anchor baseline");

    let malformed = [serde_json::json!(null)];
    let mut null_proof = value.clone();
    null_proof["proof"] = malformed[0].clone();
    let mut wrong_namespace = value.clone();
    wrong_namespace["proof"]["namespace"] = serde_json::json!("totp");
    let mut wrong_schema = value.clone();
    wrong_schema["proof"]["schema_version"] = serde_json::json!(2);
    let mut wrong_aead = value.clone();
    wrong_aead["proof"]["aead"] = serde_json::json!("aes-gcm");
    let mut short_nonce = value.clone();
    short_nonce["proof"]["nonce"] = serde_json::json!("AAAA");
    let mut missing_ciphertext = value.clone();
    missing_ciphertext["proof"]
        .as_object_mut()
        .expect("proof object")
        .remove("ciphertext");
    for (label, candidate) in [
        ("null proof", null_proof),
        ("wrong namespace", wrong_namespace),
        ("wrong schema", wrong_schema),
        ("wrong aead", wrong_aead),
        ("short nonce", short_nonce),
        ("missing ciphertext", missing_ciphertext),
    ] {
        fs::write(
            &anchor_path,
            serde_json::to_vec(&candidate).expect("encode malformed anchor"),
        )
        .expect("write malformed anchor");
        assert!(
            crate::totp::guard_listener_metadata(&env.paths, "bound").is_err(),
            "guard must reject {label}"
        );
    }
}

#[test]
fn guard_rejects_incomplete_vault_envelopes_and_wrapped_key_backup() {
    let env = TestEnv::new("guard-vault-envelopes");
    let now = 1_700_000_010u64;
    let service = env.service();
    let _seed = confirm_new_profile(&service, "work", now, 3);
    let _ = service
        .resolve_listener(
            &ServiceName::new("bound").expect("service"),
            Some("work"),
            None,
            0,
        )
        .expect("bind service");
    let root = service.inner.lock().expect("inner").root.clone();
    // Use an unbound service so only metadata/artifact validation matters.
    let check = |service: &str| crate::totp::guard_listener_metadata(&env.paths, service);
    check("other").expect("valid vault metadata baseline");

    let data_path = root.join("totp.vault");
    let data_bytes = fs::read(&data_path).expect("data envelope");
    let mut data_value: serde_json::Value = serde_json::from_slice(&data_bytes).expect("data json");
    data_value
        .as_object_mut()
        .expect("data object")
        .remove("ciphertext");
    fs::write(
        &data_path,
        serde_json::to_vec(&data_value).expect("encode data"),
    )
    .expect("write incomplete data envelope");
    assert!(check("other").is_err());
    fs::write(&data_path, &data_bytes).expect("restore data envelope");

    let key_path = root.join("vault-key.vault");
    let key_bytes = fs::read(&key_path).expect("key envelope");
    let mut key_value: serde_json::Value = serde_json::from_slice(&key_bytes).expect("key json");
    key_value
        .as_object_mut()
        .expect("key object")
        .remove("salt");
    fs::write(
        &key_path,
        serde_json::to_vec(&key_value).expect("encode key"),
    )
    .expect("write incomplete key envelope");
    assert!(check("other").is_err());
    fs::write(&key_path, &key_bytes).expect("restore key envelope");
    check("other").expect("restored vault metadata baseline");

    let backup_path = root.join("vault-key.vault.bak");
    fs::write(&backup_path, &key_bytes).expect("write wrapped-key backup");
    set_mode(&backup_path, 0o600);
    assert!(
        check("other").is_err(),
        "guard must reject vault-key.vault.bak like VaultStore"
    );
    fs::remove_file(&backup_path).expect("remove wrapped-key backup");
    check("other").expect("baseline after removing wrapped-key backup");
}

#[allow(clippy::too_many_arguments)]
fn mint_authorizer_capability(
    service: &TotpService,
    authorizer: &mut TotpAuthorizer,
    service_name: &ServiceName,
    peer: &VerifiedPeer,
    seed: [u8; 20],
    now_unix: u64,
    session_seed: u8,
    challenge_seed: u8,
) -> (SessionId, AuthorizedSession) {
    let session = SessionId::from_bytes([session_seed; 16]);
    let context = VerifiedSessionContext::new(
        session.clone(),
        Generation::new(1).expect("generation"),
        peer.clone(),
        true,
        AuthorizationMethod::TotpV1,
    )
    .expect("context");
    let challenge = ChallengeId::from_bytes([challenge_seed; 16]);
    authorizer
        .begin(
            context,
            service_name.clone(),
            TotpConnectionId::from_bytes([challenge_seed.wrapping_add(1); 16]),
            challenge.clone(),
            mxcat_core::lease::MonotonicMs::from_millis(0),
        )
        .expect("begin");
    let mut verifier = TestVerifier { service, now_unix };
    let mut recheck = AlwaysValidRecheck;
    let response = TotpResponse::new(
        session.clone(),
        challenge,
        TotpCode::parse(&code_for(seed, now_unix)).expect("code"),
    )
    .expect("response");
    let outcome = authorizer.respond(
        &response,
        mxcat_core::lease::MonotonicMs::from_millis(10),
        &mut verifier,
        &mut recheck,
    );
    let TotpResponseOutcome::Approved { capability, .. } = outcome else {
        panic!("expected approved mint, got {outcome:?}");
    };
    (session, capability)
}

#[test]
fn authorizer_for_rebind_invalidates_issued_capabilities() {
    let env = TestEnv::new("authorizer-rebind");
    let service = env.service();
    let now = 1_700_000_010u64;
    let seed = confirm_new_profile(&service, "work", now, 8);
    let service_name = ServiceName::new("opencode").expect("service");
    let _ = service
        .resolve_listener(&service_name, Some("work"), None, 0)
        .expect("bind");
    let peer = verified_peer("PEER1");
    let peers = vec![(peer.device_id().clone(), peer.key_fingerprint().to_owned())];
    let mut authorizer = service
        .authorizer_for(&service_name, None, peers.clone(), 0)
        .expect("authorizer");
    let (session, capability) = mint_authorizer_capability(
        &service,
        &mut authorizer,
        &service_name,
        &peer,
        seed,
        now + 30,
        1,
        3,
    );
    assert!(capability.is_live());
    assert!(authorizer.issued_session(&session).is_some());
    // Unchanged policy and binding still reuse the existing authorizer and
    // keep issued capabilities live.
    let authorizer = service
        .authorizer_for(&service_name, Some(authorizer), peers.clone(), 0)
        .expect("reused authorizer");
    assert!(capability.is_live());
    assert!(authorizer.issued_session(&session).is_some());
    // Rebind advances the policy generation and changes the binding.
    let reauth = SecretText::new(TEST_PASSPHRASE);
    let (binding, generation) = service
        .bind_factor(&service_name, "work", Some(&reauth), 0)
        .expect("rebind");
    assert_eq!(generation, 2);
    assert_eq!(binding.policy_generation().get(), 2);
    let rebuilt = service
        .authorizer_for(&service_name, Some(authorizer), peers, 0)
        .expect("rebuilt authorizer");
    assert!(
        !capability.is_live(),
        "old issued capability must be invalidated when the binding changes"
    );
    assert_eq!(rebuilt.live_session_count(), 0);
    assert!(rebuilt.issued_session(&session).is_none());
    assert_eq!(rebuilt.policy_generation().get(), 2);
}

#[test]
fn authorizer_for_early_error_invalidates_existing_capabilities() {
    let env = TestEnv::new("authorizer-early-error");
    let service = env.service();
    let now = 1_700_000_010u64;
    let seed = confirm_new_profile(&service, "work", now, 8);
    let service_name = ServiceName::new("opencode").expect("service");
    let _ = service
        .resolve_listener(&service_name, Some("work"), None, 0)
        .expect("bind");
    let peer = verified_peer("PEER1");
    let peers = vec![(peer.device_id().clone(), peer.key_fingerprint().to_owned())];
    let mut authorizer = service
        .authorizer_for(&service_name, None, peers.clone(), 0)
        .expect("authorizer");
    let (_session, capability) = mint_authorizer_capability(
        &service,
        &mut authorizer,
        &service_name,
        &peer,
        seed,
        now + 30,
        5,
        9,
    );
    assert!(capability.is_live());
    let reauth = SecretText::new(TEST_PASSPHRASE);
    service
        .unbind_service(&service_name, Some(&reauth), true, 0)
        .expect("unbind");
    assert_eq!(
        service
            .authorizer_for(&service_name, Some(authorizer), peers, 0)
            .unwrap_err(),
        TotpRuntimeError::SecretMissing
    );
    assert!(
        !capability.is_live(),
        "early authorizer setup errors must invalidate existing capabilities"
    );
}

#[cfg(unix)]
#[test]
fn private_read_and_lock_reject_descriptor_races() {
    use std::os::unix::fs::symlink;

    use nix::sys::stat::Mode;
    use nix::unistd::mkfifo;

    let env = TestEnv::new("descriptor-private-ops");
    let dir = env.paths.profile_state_dir.clone();
    let file = dir.join("probe");
    let target = dir.join("target");
    fs::write(&file, b"original").expect("write probe");
    set_mode(&file, 0o600);
    fs::write(&target, b"swapped").expect("write target");
    set_mode(&target, 0o600);

    let link = dir.join("link");
    symlink(&file, &link).expect("symlink");
    assert_eq!(
        read_private_file(&link).unwrap_err(),
        TotpRuntimeError::Storage
    );
    let fifo = dir.join("fifo");
    mkfifo(&fifo, Mode::from_bits_truncate(0o600)).expect("fifo");
    assert_eq!(
        read_private_file(&fifo).unwrap_err(),
        TotpRuntimeError::Storage
    );

    let swapped = read_private_file_limited_with(&file, 64, || {
        fs::remove_file(&file).expect("remove original");
        symlink(&target, &file).expect("swap symlink");
    })
    .expect("descriptor read stays valid")
    .expect("present");
    assert_eq!(swapped, b"original");
    assert_eq!(
        read_private_file(&file).unwrap_err(),
        TotpRuntimeError::Storage
    );
    fs::remove_file(&file).expect("remove symlink");
    fs::write(&file, b"original").expect("restore probe");
    set_mode(&file, 0o600);

    let fifo_swapped = read_private_file_limited_with(&file, 64, || {
        fs::remove_file(&file).expect("remove original");
        mkfifo(&file, Mode::from_bits_truncate(0o600)).expect("swap fifo");
    })
    .expect("descriptor read stays valid")
    .expect("present");
    assert_eq!(fifo_swapped, b"original");
    assert_eq!(
        read_private_file(&file).unwrap_err(),
        TotpRuntimeError::Storage
    );
    fs::remove_file(&file).expect("remove fifo");
    fs::write(&file, b"1234").expect("restore probe");
    set_mode(&file, 0o600);

    let growth = read_private_file_limited_with(&file, 4, || {
        use std::io::Write;
        let mut handle = fs::OpenOptions::new()
            .append(true)
            .open(&file)
            .expect("append handle");
        handle
            .write_all(&vec![b'x'; 1024 * 1024])
            .expect("grow file");
    });
    assert_eq!(growth.unwrap_err(), TotpRuntimeError::Storage);

    let root = env.paths.profile_state_dir.join("totp");
    fs::create_dir_all(&root).expect("root");
    set_mode(&root, 0o700);
    let victim = root.join("victim");
    symlink(&victim, root.join(LOCK_FILE)).expect("dangling lock symlink");
    assert_eq!(acquire_lock(&root).unwrap_err(), TotpRuntimeError::Storage);
    assert!(
        !victim.exists(),
        "dangling lock symlink must not create target"
    );
}

#[test]
fn anchor_write_committed_after_sync_failure_does_not_roll_back_data_or_marker() {
    let env = TestEnv::new("anchor-committed");
    let service = env.service();
    let now = 1_700_000_010u64;
    let _seed = confirm_new_profile(&service, "work", now, 1);
    let (root, anchor_path, key) = {
        let mut inner = service.inner.lock().expect("inner");
        (
            inner.root.clone(),
            inner.anchor_path.clone(),
            inner.key.take().expect("unlocked key"),
        )
    };
    let vault = VaultStore::open(&root).expect("vault");
    let _lock = acquire_lock(&root).expect("profile lock");
    let (mut data, generation) =
        load_data_locked(&root, &key, &vault, &anchor_path).expect("initial load");
    assert_eq!(generation, 1);
    data.bindings.push(BindingRecord {
        schema_version: TOTP_POLICY_SCHEMA_VERSION,
        service: "bound".to_owned(),
        factor: "work".to_owned(),
        factor_generation: 1,
        policy_generation: 1,
    });
    let previous_marker = read_private_file(&marker_path(&anchor_path)).expect("marker");
    let expected_marker = serde_json::to_vec(&marker_from_data(&data)).expect("marker bytes");
    assert_ne!(previous_marker.as_deref(), Some(expected_marker.as_slice()));

    test_hooks::fail_next_anchor_write_committed(1);
    let next = commit_data_locked(&anchor_path, &key, &vault, generation, &mut data)
        .expect("committed anchor write counts as success");
    test_hooks::fail_next_anchor_write_committed(0);
    assert_eq!(next, 2);

    let marker = load_binding_marker(&anchor_path)
        .expect("load marker")
        .expect("marker present");
    assert_eq!(marker.services, vec!["bound".to_owned()]);
    let anchor = load_anchor_metadata(&anchor_path)
        .expect("load anchor")
        .expect("anchor present");
    assert_eq!(anchor.data_generation, 2);
    let (reloaded, reloaded_generation) =
        load_data_locked(&root, &key, &vault, &anchor_path).expect("reload next generation");
    assert_eq!(reloaded_generation, 2);
    assert!(reloaded.binding_for_service("bound").is_some());
}

#[test]
fn list_maps_concurrent_lock_to_locked_not_corrupt() {
    use std::sync::{Arc, mpsc};
    use std::time::Duration;

    let env = TestEnv::new("list-lock-race");
    let service = Arc::new(env.service());
    let now = 1_700_000_010u64;
    let _seed = confirm_new_profile(&service, "work", now, 1);
    assert_eq!(
        service.list(&ServicePolicyState::empty(), 0).vault_state,
        "unlocked"
    );
    let (reached_tx, reached_rx) = mpsc::channel();
    let (resume_tx, resume_rx) = mpsc::channel();
    service.set_list_unlocked_hook(move || {
        reached_tx.send(()).expect("reached");
        resume_rx.recv().expect("resume");
    });
    let reader_service = Arc::clone(&service);
    let reader = std::thread::spawn(move || reader_service.list(&ServicePolicyState::empty(), 0));
    reached_rx
        .recv_timeout(Duration::from_secs(5))
        .expect("list reached unlocked snapshot");
    service.lock();
    resume_tx.send(()).expect("resume list");
    let listing = reader.join().expect("join");
    assert_eq!(listing.vault_state, "locked");
}

#[test]
fn locked_list_snapshots_under_profile_lock() {
    use std::sync::{Arc, Barrier, mpsc};
    use std::time::Duration;

    let env = TestEnv::new("list-locked-snapshot");
    let service = Arc::new(env.service());
    let now = 1_700_000_010u64;
    let _seed = confirm_new_profile(&service, "work", now, 1);
    service.lock();
    let root = {
        let inner = service.inner.lock().expect("inner");
        inner.root.clone()
    };
    let held_lock = acquire_lock(&root).expect("hold profile lock");
    let start = Arc::new(Barrier::new(2));
    let (tx, rx) = mpsc::channel();
    let reader_service = Arc::clone(&service);
    let reader_start = Arc::clone(&start);
    let reader = std::thread::spawn(move || {
        reader_start.wait();
        let listing = reader_service.list(&ServicePolicyState::empty(), 0);
        tx.send(listing).ok();
    });
    start.wait();
    assert!(
        rx.recv_timeout(Duration::from_millis(200)).is_err(),
        "locked list must wait for totp.lock before reading artifacts"
    );
    drop(held_lock);
    let listing = rx
        .recv_timeout(Duration::from_secs(5))
        .expect("list completes");
    reader.join().expect("join");
    assert_eq!(listing.vault_state, "locked");
}
