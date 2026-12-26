// SPDX-FileCopyrightText: 2026 mxcat contributors
// SPDX-License-Identifier: MPL-2.0

mod common;

use std::fs;
use std::os::unix::fs::{FileTypeExt, symlink};
use std::os::unix::net::UnixListener as StdUnixListener;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use common::*;
use mxcat_runtime::{
    APPROVALS_FILE, CREDENTIALS_ENTRY, DaemonConfig, DaemonError, DaemonLock, FixedPeerUid,
    IpcServer, IpcServerError, MAX_PRIVATE_STATE_BYTES, POLICIES_FILE, PassphraseKeyProvider,
    PathEnv, ProfileStateStore, StateStore, StoreError, UnlockablePassphraseKeyProvider,
    atomic_write_private, ensure_private_dir, open_private_log_file, validate_profile_name,
};

#[tokio::test]
async fn private_paths_and_file_modes_are_0700_and_0600() {
    let env = TestEnv::new();
    let paths = env.paths("default");
    paths.prepare_runtime().unwrap();
    paths.prepare_state().unwrap();
    assert_eq!(file_mode(&paths.runtime_root), 0o700);
    assert_eq!(file_mode(&paths.runtime_dir), 0o700);
    assert_eq!(file_mode(&paths.state_root), 0o700);
    assert_eq!(file_mode(&paths.profile_state_dir), 0o700);

    let store = ProfileStateStore::open(&paths, Arc::new(FastKeyProvider)).unwrap();
    store
        .save_credentials(&sample_credentials("TOKEN-FOR-MODES"))
        .unwrap();
    store.save_approvals(&sample_approvals()).unwrap();
    store.save_service_policy(&sample_policy("foo")).unwrap();
    let credentials_path = paths.profile_state_dir.join("credentials.enc");
    let approvals_path = paths.profile_state_dir.join(APPROVALS_FILE);
    let policies_path = paths.profile_state_dir.join(POLICIES_FILE);
    assert_eq!(file_mode(&credentials_path), 0o600);
    assert_eq!(file_mode(&approvals_path), 0o600);
    assert_eq!(file_mode(&policies_path), 0o600);

    let log_path = paths.profile_state_dir.join("mxcat.log");
    let _log = open_private_log_file(&log_path).unwrap();
    assert_eq!(file_mode(&log_path), 0o600);

    let uid = mxcat_runtime::current_uid().unwrap();
    let server = IpcServer::bind(&paths.socket_path, uid, Arc::new(FixedPeerUid(uid)))
        .await
        .unwrap();
    assert_eq!(file_mode(&paths.socket_path), 0o600);
    drop(server);

    let lock = DaemonLock::acquire(&paths.lock_path).unwrap();
    assert_eq!(file_mode(&paths.lock_path), 0o600);
    assert!(matches!(
        DaemonLock::acquire(&paths.lock_path),
        Err(DaemonError::AlreadyRunning)
    ));
    drop(lock);
    let _lock = DaemonLock::acquire(&paths.lock_path).unwrap();
}

#[test]
fn runtime_directory_unavailable_or_unsafe_is_refused() {
    let env = TestEnv::new();
    let missing = PathEnv {
        home: env.env.home.clone(),
        xdg_config_home: env.env.xdg_config_home.clone(),
        xdg_state_home: env.env.xdg_state_home.clone(),
        xdg_runtime_dir: None,
    };
    let error = missing.resolve("default").unwrap_err();
    assert!(
        matches!(error, StoreError::EnvironmentUnavailable(ref message) if message.contains("XDG_RUNTIME_DIR"))
    );

    let relative = PathEnv {
        xdg_runtime_dir: Some("relative/runtime".into()),
        ..missing.clone()
    };
    assert!(matches!(
        relative.resolve("default"),
        Err(StoreError::EnvironmentUnavailable(_))
    ));

    let base = env.base.join("runtime");
    let link = env.base.join("runtime-link");
    symlink(&base, &link).unwrap();
    let symlink_env = PathEnv {
        xdg_runtime_dir: Some(link),
        ..env.env.clone()
    };
    let paths = symlink_env.resolve("default").unwrap();
    assert_eq!(paths.prepare_runtime(), Err(StoreError::Symlink));

    set_mode(&base, 0o755);
    let unsafe_env = env.env.clone();
    let paths = unsafe_env.resolve("default").unwrap();
    assert_eq!(paths.prepare_runtime(), Err(StoreError::UnsafePermissions));
    set_mode(&base, 0o700);

    // Profile runtime directory symlink and unsafe mode are refused.
    let paths = env.paths("linked");
    fs::create_dir_all(&paths.runtime_root).unwrap();
    set_mode(&paths.runtime_root, 0o700);
    symlink(env.base.join("elsewhere"), &paths.runtime_dir).unwrap();
    assert_eq!(paths.prepare_runtime(), Err(StoreError::Symlink));

    let paths = env.paths("world");
    fs::create_dir_all(&paths.runtime_root).unwrap();
    set_mode(&paths.runtime_root, 0o700);
    fs::create_dir_all(&paths.runtime_dir).unwrap();
    set_mode(&paths.runtime_dir, 0o755);
    assert_eq!(paths.prepare_runtime(), Err(StoreError::UnsafePermissions));
}

#[test]
fn state_directory_symlinks_and_unsafe_modes_are_refused() {
    let env = TestEnv::new();
    let paths = env.paths("default");
    fs::create_dir_all(&paths.state_root).unwrap();
    set_mode(&paths.state_root, 0o700);
    symlink(env.base.join("state-elsewhere"), &paths.profile_state_dir).unwrap();
    assert_eq!(paths.prepare_state(), Err(StoreError::Symlink));

    let paths = env.paths("unsafe");
    fs::create_dir_all(&paths.state_root).unwrap();
    set_mode(&paths.state_root, 0o755);
    assert_eq!(paths.prepare_state(), Err(StoreError::UnsafePermissions));

    let paths = env.paths("profileunsafe");
    fs::create_dir_all(&paths.profile_state_dir).unwrap();
    set_mode(&paths.state_root, 0o700);
    set_mode(&paths.profile_state_dir, 0o750);
    assert_eq!(paths.prepare_state(), Err(StoreError::UnsafePermissions));
}

#[test]
fn private_directory_creation_rejects_writable_ancestors() {
    let env = TestEnv::new();
    for mode in [0o777, 0o770, 0o702] {
        let ancestor = env.base.join(format!("writable-ancestor-{mode:o}"));
        fs::create_dir(&ancestor).unwrap();
        set_mode(&ancestor, mode);
        let target = ancestor.join("mxcat/profile");
        assert_eq!(
            ensure_private_dir(&target),
            Err(StoreError::UnsafePermissions),
            "ancestor mode {mode:o} must be rejected"
        );
        assert!(!target.exists());
    }

    // A non-writable, user-owned ancestor (0755) still allows private
    // directory creation underneath it.
    let ancestor = env.base.join("readable-ancestor");
    fs::create_dir(&ancestor).unwrap();
    set_mode(&ancestor, 0o755);
    let target = ancestor.join("mxcat/profile");
    ensure_private_dir(&target).unwrap();
    assert_eq!(file_mode(&target), 0o700);
    assert_eq!(file_mode(target.parent().unwrap()), 0o700);
    ensure_private_dir(&target).unwrap();
}

#[test]
fn private_directory_rejects_existing_private_dir_under_writable_ancestor() {
    let env = TestEnv::new();
    for mode in [0o770, 0o777] {
        let share = env.base.join(format!("existing-share-{mode:o}"));
        fs::create_dir(&share).unwrap();
        set_mode(&share, mode);
        let private = share.join("mxcat");
        fs::create_dir(&private).unwrap();
        set_mode(&private, 0o700);
        assert_eq!(
            ensure_private_dir(&private),
            Err(StoreError::UnsafePermissions),
            "existing private directory under writable ancestor mode {mode:o} must be rejected"
        );
        let child = private.join("profile");
        assert_eq!(
            ensure_private_dir(&child),
            Err(StoreError::UnsafePermissions),
            "missing child under writable ancestor mode {mode:o} must be rejected"
        );
        assert!(
            !child.exists(),
            "rejected nested target must not be created"
        );
    }
}

#[test]
fn private_reads_and_logs_reject_writable_ancestors() {
    let env = TestEnv::new();
    let paths = env.paths("writable-ancestor-read");
    let store = ProfileStateStore::open(&paths, Arc::new(FastKeyProvider)).unwrap();
    store.save_approvals(&sample_approvals()).unwrap();
    let log = paths.profile_state_dir.join("mxcat.log");
    let _log = open_private_log_file(&log).unwrap();

    set_mode(&paths.state_root, 0o770);
    assert_eq!(store.load_approvals(), Err(StoreError::UnsafePermissions));
    assert_eq!(
        open_private_log_file(&log).unwrap_err(),
        StoreError::UnsafePermissions
    );
    set_mode(&paths.state_root, 0o700);
    assert!(store.load_approvals().is_ok());
    let _log = open_private_log_file(&log).unwrap();
}

#[test]
fn private_reads_reject_replaced_ancestor_symlink() {
    let env = TestEnv::new();
    let paths = env.paths("ancestor-read");
    let store = ProfileStateStore::open(&paths, Arc::new(FastKeyProvider)).unwrap();
    store.save_approvals(&sample_approvals()).unwrap();

    let real_root = env.base.join("real-state-read");
    fs::rename(&paths.state_root, &real_root).unwrap();
    symlink(&real_root, &paths.state_root).unwrap();
    assert_eq!(store.load_approvals(), Err(StoreError::Symlink));
}

#[test]
fn private_reads_reject_unsafe_parent_permissions() {
    let env = TestEnv::new();
    let paths = env.paths("unsafe-parent-read");
    let store = ProfileStateStore::open(&paths, Arc::new(FastKeyProvider)).unwrap();
    store.save_approvals(&sample_approvals()).unwrap();

    set_mode(&paths.profile_state_dir, 0o777);
    assert_eq!(store.load_approvals(), Err(StoreError::UnsafePermissions));
    set_mode(&paths.profile_state_dir, 0o700);
    assert!(store.load_approvals().is_ok());
}

#[tokio::test]
async fn socket_symlink_and_existing_file_are_refused() {
    let env = TestEnv::new();
    let paths = env.paths("default");
    paths.prepare_runtime().unwrap();
    let uid = mxcat_runtime::current_uid().unwrap();
    let target = env.base.join("target");
    fs::write(&target, b"x").unwrap();
    symlink(&target, &paths.socket_path).unwrap();
    let error = IpcServer::bind(&paths.socket_path, uid, Arc::new(FixedPeerUid(uid)))
        .await
        .unwrap_err();
    assert!(matches!(error, IpcServerError::Symlink));

    fs::remove_file(&paths.socket_path).unwrap();
    fs::write(&paths.socket_path, b"not a socket").unwrap();
    let error = IpcServer::bind(&paths.socket_path, uid, Arc::new(FixedPeerUid(uid)))
        .await
        .unwrap_err();
    assert!(matches!(error, IpcServerError::ExistingPath));
}

#[tokio::test]
async fn stale_socket_is_replaced_privately_and_non_sockets_are_preserved() {
    let env = TestEnv::new();
    let paths = env.paths("default");
    paths.prepare_runtime().unwrap();
    let uid = mxcat_runtime::current_uid().unwrap();
    let socket = &paths.socket_path;

    // A symlink is refused and neither followed nor unlinked.
    let target = env.base.join("target");
    fs::write(&target, b"keep-target").unwrap();
    symlink(&target, socket).unwrap();
    let error = IpcServer::bind(socket, uid, Arc::new(FixedPeerUid(uid)))
        .await
        .unwrap_err();
    assert!(matches!(error, IpcServerError::Symlink));
    assert!(
        fs::symlink_metadata(socket)
            .unwrap()
            .file_type()
            .is_symlink()
    );
    assert_eq!(fs::read(&target).unwrap(), b"keep-target");
    fs::remove_file(socket).unwrap();

    // A regular file is refused and left untouched.
    fs::write(socket, b"not-a-socket").unwrap();
    let error = IpcServer::bind(socket, uid, Arc::new(FixedPeerUid(uid)))
        .await
        .unwrap_err();
    assert!(matches!(error, IpcServerError::ExistingPath));
    assert_eq!(fs::read(socket).unwrap(), b"not-a-socket");
    fs::remove_file(socket).unwrap();

    // A live same-UID socket is still being served and must not be unlinked.
    {
        use std::os::unix::fs::MetadataExt;
        let live = StdUnixListener::bind(socket).unwrap();
        set_mode(socket, 0o600);
        let before = fs::symlink_metadata(socket).unwrap();
        let error = IpcServer::bind(socket, uid, Arc::new(FixedPeerUid(uid)))
            .await
            .unwrap_err();
        assert!(matches!(error, IpcServerError::ExistingPath));
        let after = fs::symlink_metadata(socket).unwrap();
        assert_eq!(before.ino(), after.ino());
        assert_eq!(after.uid(), uid);
        let _connect = std::os::unix::net::UnixStream::connect(socket).unwrap();
        drop(live);
    }
    fs::remove_file(socket).unwrap();

    // A socket left behind by a dropped listener is stale and safely replaced.
    {
        let stale = StdUnixListener::bind(socket).unwrap();
        set_mode(socket, 0o666);
        drop(stale);
    }
    let stale_meta = fs::symlink_metadata(socket).unwrap();
    assert!(stale_meta.file_type().is_socket());
    assert_eq!(file_mode(socket), 0o666);

    let server = IpcServer::bind(socket, uid, Arc::new(FixedPeerUid(uid)))
        .await
        .unwrap();
    assert_eq!(file_mode(socket), 0o600);
    let meta = fs::symlink_metadata(socket).unwrap();
    assert!(meta.file_type().is_socket());
    let connect = tokio::net::UnixStream::connect(socket).await.unwrap();
    let accepted = tokio::time::timeout(Duration::from_secs(2), server.accept_verified())
        .await
        .expect("accept timeout")
        .expect("accept stale-replaced socket");
    drop(accepted);
    drop(connect);
}

#[test]
fn store_files_reject_symlinks_and_unsafe_permissions() {
    let env = TestEnv::new();
    let paths = env.paths("default");
    let store = ProfileStateStore::open(&paths, Arc::new(FastKeyProvider)).unwrap();
    let approvals_path = paths.profile_state_dir.join(APPROVALS_FILE);
    let outside = env.base.join("outside-approvals.json");
    fs::write(&outside, serde_json::to_vec(&sample_approvals()).unwrap()).unwrap();
    set_mode(&outside, 0o600);
    symlink(&outside, &approvals_path).unwrap();
    assert_eq!(store.load_approvals(), Err(StoreError::Symlink));
    let outside_approvals = fs::read(&outside).unwrap();
    let replacement = mxcat_runtime::ApprovalState::empty();
    assert_eq!(store.save_approvals(&replacement), Err(StoreError::Symlink));
    assert_eq!(fs::read(&outside).unwrap(), outside_approvals);
    fs::remove_file(&approvals_path).unwrap();

    fs::write(
        &approvals_path,
        serde_json::to_vec(&sample_approvals()).unwrap(),
    )
    .unwrap();
    set_mode(&approvals_path, 0o644);
    assert_eq!(store.load_approvals(), Err(StoreError::UnsafePermissions));
    set_mode(&approvals_path, 0o600);
    assert!(store.load_approvals().is_ok());

    let policies_path = paths.profile_state_dir.join(POLICIES_FILE);
    let outside_policy = env.base.join("outside-policies.json");
    fs::write(&outside_policy, b"{}").unwrap();
    set_mode(&outside_policy, 0o600);
    symlink(&outside_policy, &policies_path).unwrap();
    assert_eq!(store.load_service_policies(), Err(StoreError::Symlink));
    assert_eq!(
        store.save_service_policy(&sample_policy("write-attempt")),
        Err(StoreError::Symlink)
    );
    assert_eq!(fs::read(&outside_policy).unwrap(), b"{}");
}

#[test]
fn credential_path_anomalies_are_not_masked_as_absent_or_locked() {
    let env = TestEnv::new();
    let paths = env.paths("default");
    let store = ProfileStateStore::open(&paths, Arc::new(FastKeyProvider)).unwrap();
    let credentials_path = paths.profile_state_dir.join("credentials.enc");

    let outside = env.base.join("outside-credentials");
    fs::write(&outside, b"not-credentials").unwrap();
    set_mode(&outside, 0o600);
    symlink(&outside, &credentials_path).unwrap();
    assert_eq!(store.load_credentials(), Err(StoreError::Symlink));
    assert_eq!(store.load_restored(), Err(StoreError::Symlink));
    assert_eq!(fs::read(&outside).unwrap(), b"not-credentials");
    fs::remove_file(&credentials_path).unwrap();

    fs::create_dir(&credentials_path).unwrap();
    set_mode(&credentials_path, 0o700);
    assert_eq!(store.load_credentials(), Err(StoreError::NotRegularFile));
    assert_eq!(store.load_restored(), Err(StoreError::NotRegularFile));
    assert!(credentials_path.is_dir());
}

#[test]
fn save_credentials_rejects_unsupported_schema_without_writing_file() {
    let env = TestEnv::new();
    let paths = env.paths("default");
    let store = ProfileStateStore::open(&paths, Arc::new(FastKeyProvider)).unwrap();
    let credentials_path = paths.profile_state_dir.join("credentials.enc");

    for schema_version in [0, 99] {
        let mut credentials = sample_credentials("UNSUPPORTED-SCHEMA-TOKEN");
        credentials.schema_version = schema_version;
        assert_eq!(
            store.save_credentials(&credentials),
            Err(StoreError::UnsupportedSchema(schema_version))
        );
        assert!(!credentials_path.exists());
    }
}

#[test]
fn log_file_rejects_symlinked_ancestor() {
    let env = TestEnv::new();
    let real_dir = env.base.join("real-log-root");
    let nested = real_dir.join("nested");
    fs::create_dir_all(&nested).unwrap();
    set_mode(&real_dir, 0o700);
    set_mode(&nested, 0o700);
    let link_dir = env.base.join("linked-log-root");
    symlink(&real_dir, &link_dir).unwrap();
    let log = link_dir.join("nested").join("mxcat.log");
    assert_eq!(
        open_private_log_file(&log).unwrap_err(),
        StoreError::Symlink
    );
    assert!(!nested.join("mxcat.log").exists());
}

#[test]
fn log_file_rejects_symlinks_unsafe_modes_and_writable_parent() {
    let env = TestEnv::new();
    let paths = env.paths("default");
    paths.prepare_state().unwrap();
    let dir = paths.profile_state_dir.clone();
    let target = env.base.join("real.log");
    fs::write(&target, b"existing").unwrap();
    set_mode(&target, 0o600);
    let link = dir.join("link.log");
    symlink(&target, &link).unwrap();
    assert_eq!(
        open_private_log_file(&link).unwrap_err(),
        StoreError::Symlink
    );

    let unsafe_file = dir.join("unsafe.log");
    fs::write(&unsafe_file, b"x").unwrap();
    set_mode(&unsafe_file, 0o644);
    assert_eq!(
        open_private_log_file(&unsafe_file).unwrap_err(),
        StoreError::UnsafePermissions
    );

    let created = dir.join("valid.log");
    {
        let mut file = open_private_log_file(&created).unwrap();
        use std::io::Write;
        file.write_all(b"ok\n").unwrap();
    }
    assert_eq!(file_mode(&created), 0o600);

    let writable_dir = dir.join("open-dir");
    fs::create_dir_all(&writable_dir).unwrap();
    set_mode(&writable_dir, 0o777);
    let log = writable_dir.join("mxcat.log");
    assert_eq!(
        open_private_log_file(&log).unwrap_err(),
        StoreError::UnsafePermissions
    );
}

#[test]
fn log_file_rejects_replaced_ancestor_symlink() {
    let env = TestEnv::new();
    let paths = env.paths("ancestor-log");
    paths.prepare_state().unwrap();
    let log = paths.profile_state_dir.join("mxcat.log");

    let real_root = env.base.join("real-state-log");
    fs::rename(&paths.state_root, &real_root).unwrap();
    symlink(&real_root, &paths.state_root).unwrap();
    assert_eq!(
        open_private_log_file(&log).unwrap_err(),
        StoreError::Symlink
    );
}

#[test]
fn corrupt_unknown_and_missing_schema_fields_fail_closed() {
    let env = TestEnv::new();
    let paths = env.paths("default");
    let store = ProfileStateStore::open(&paths, Arc::new(FastKeyProvider)).unwrap();
    assert_eq!(
        store.load_approvals().unwrap(),
        mxcat_runtime::ApprovalState::empty()
    );
    assert!(store.load_credentials().unwrap().is_none());
    assert_eq!(
        store.load_service_policies().unwrap(),
        mxcat_runtime::ServicePolicyState::empty()
    );

    let approvals_path = paths.profile_state_dir.join(APPROVALS_FILE);
    let unsupported = serde_json::json!({
        "schema_version": 99,
        "approved_devices": [],
        "approvers": []
    });
    atomic_write_private(&approvals_path, &serde_json::to_vec(&unsupported).unwrap()).unwrap();
    assert_eq!(
        store.load_approvals(),
        Err(StoreError::UnsupportedSchema(99))
    );

    let legacy_v1 = serde_json::json!({
        "schema_version": 1,
        "approved_devices": [{
            "device_id": "PEER",
            "key_fingerprint": "aaaa-bbbb-cccc",
            "delegated_by": null,
            "approved_at_ms": 1
        }],
        "approvers": [{
            "device_id": "ADMIN",
            "key_fingerprint": "dddd-eeee-ffff",
            "granted_at_ms": 1
        }]
    });
    atomic_write_private(&approvals_path, &serde_json::to_vec(&legacy_v1).unwrap()).unwrap();
    assert_eq!(
        store.load_approvals().unwrap(),
        mxcat_runtime::ApprovalState::empty(),
        "legacy short-fingerprint approvals must be discarded fail-closed"
    );

    let missing_field = serde_json::json!({
        "schema_version": 1,
        "approvers": []
    });
    atomic_write_private(
        &approvals_path,
        &serde_json::to_vec(&missing_field).unwrap(),
    )
    .unwrap();
    assert_eq!(store.load_approvals(), Err(StoreError::Corrupt));

    let unknown_field = serde_json::json!({
        "schema_version": 1,
        "approved_devices": [],
        "approvers": [],
        "extra": true
    });
    atomic_write_private(
        &approvals_path,
        &serde_json::to_vec(&unknown_field).unwrap(),
    )
    .unwrap();
    assert_eq!(store.load_approvals(), Err(StoreError::Corrupt));

    let policies_path = paths.profile_state_dir.join(POLICIES_FILE);
    let bad_policy = serde_json::json!({
        "schema_version": 1,
        "policies": [{
            "schema_version": 1,
            "service": "foo",
            "required_method": "totp-v1",
            "require_verified_device": true
        }]
    });
    atomic_write_private(&policies_path, &serde_json::to_vec(&bad_policy).unwrap()).unwrap();
    #[cfg(not(feature = "totp-v1"))]
    assert_eq!(
        store.load_service_policies(),
        Err(StoreError::UnsupportedPolicy)
    );
    #[cfg(feature = "totp-v1")]
    {
        let loaded = store
            .load_service_policies()
            .expect("feature-on TOTP policy loads");
        assert_eq!(loaded.policies.len(), 1);
        assert_eq!(loaded.policies[0].service, "foo");
        assert_eq!(loaded.policies[0].required_method, "totp-v1");
        assert!(loaded.policies[0].is_totp());
    }

    let bad_policy_schema = serde_json::json!({
        "schema_version": 1,
        "policies": [{
            "schema_version": 7,
            "service": "foo",
            "required_method": "device-v1",
            "require_verified_device": true
        }]
    });
    atomic_write_private(
        &policies_path,
        &serde_json::to_vec(&bad_policy_schema).unwrap(),
    )
    .unwrap();
    assert_eq!(
        store.load_service_policies(),
        Err(StoreError::UnsupportedSchema(7))
    );

    let credentials_path = paths.profile_state_dir.join("credentials.enc");
    atomic_write_private(&credentials_path, b"not an encrypted envelope").unwrap();
    assert_eq!(store.load_credentials(), Err(StoreError::Corrupt));

    let mut bad_approvals = sample_approvals();
    bad_approvals
        .approved_devices
        .push(bad_approvals.approved_devices[0].clone());
    assert_eq!(
        store.save_approvals(&bad_approvals),
        Err(StoreError::InvalidMetadata("approved device"))
    );
    let mut bad_service = sample_policy("foo");
    bad_service.require_verified_device = false;
    assert_eq!(
        store.save_service_policy(&bad_service),
        Err(StoreError::UnsupportedPolicy)
    );
}

#[test]
fn delete_credentials_preserves_locked_file_unless_explicitly_forced() {
    let env = TestEnv::new();
    let paths = env.paths("default");
    let provider = Arc::new(UnlockablePassphraseKeyProvider::with_iterations(1));
    let store = ProfileStateStore::open(&paths, provider).unwrap();
    store.unlock("passphrase").unwrap();
    store
        .save_credentials(&sample_credentials("LOCKED-DELETE-TOKEN"))
        .unwrap();
    let credentials_path = paths.profile_state_dir.join("credentials.enc");
    let before = fs::read(&credentials_path).unwrap();

    store.lock();
    assert!(store.is_locked());
    store.delete_credentials().unwrap();
    assert!(!store.delete_credentials_if_unlocked().unwrap());
    assert_eq!(
        fs::read(&credentials_path).unwrap(),
        before,
        "lock-aware deletion must preserve credentials.enc while locked"
    );
    store.unlock("passphrase").unwrap();
    assert_eq!(
        store
            .load_credentials()
            .unwrap()
            .unwrap()
            .access_token
            .expose(),
        "LOCKED-DELETE-TOKEN"
    );

    store.lock();
    store.delete_credentials_while_locked().unwrap();
    assert!(!credentials_path.exists());
    assert!(!store.is_locked());
}

#[test]
fn credentials_encrypted_and_policy_metadata_is_separate() {
    let env = TestEnv::new();
    let paths = env.paths("default");
    {
        let store = ProfileStateStore::open(&paths, Arc::new(FastKeyProvider)).unwrap();
        let credentials = sample_credentials("SECRET-ACCESS-TOKEN-123");
        let debug = format!("{credentials:?}");
        assert!(!debug.contains("SECRET-ACCESS-TOKEN-123"));
        assert!(!debug.contains("refresh-secret-value"));
        assert!(!format!("{:?}", credentials.access_token).contains("SECRET-ACCESS-TOKEN-123"));
        store.save_credentials(&credentials).unwrap();
        let raw = fs::read(paths.profile_state_dir.join("credentials.enc")).unwrap();
        assert!(
            !raw.windows("SECRET-ACCESS-TOKEN-123".len())
                .any(|w| w == b"SECRET-ACCESS-TOKEN-123")
        );
        assert!(
            !raw.windows("refresh-secret-value".len())
                .any(|w| w == b"refresh-secret-value")
        );
        store.save_approvals(&sample_approvals()).unwrap();
        store.save_service_policy(&sample_policy("foo")).unwrap();
        store.delete_credentials().unwrap();
        assert!(store.load_credentials().unwrap().is_none());
        assert_eq!(store.load_approvals().unwrap().approved_devices.len(), 1);
        assert_eq!(store.load_service_policies().unwrap().policies.len(), 1);
    }
    let reopened = ProfileStateStore::open(&paths, Arc::new(FastKeyProvider)).unwrap();
    assert!(reopened.load_credentials().unwrap().is_none());
    assert_eq!(reopened.load_approvals().unwrap().approvers.len(), 1);
    assert_eq!(reopened.load_service_policies().unwrap().policies.len(), 1);
}

#[test]
fn missing_key_provider_fails_closed_without_plaintext_fallback() {
    let env = TestEnv::new();
    let paths = env.paths("default");
    let store = ProfileStateStore::open(&paths, Arc::new(FailingKeyProvider)).unwrap();
    let credentials = sample_credentials("NO-PLAINTEXT-FALLBACK");
    assert!(matches!(
        store.save_credentials(&credentials),
        Err(StoreError::KeyProviderUnavailable(_))
    ));
    assert!(!paths.profile_state_dir.join("credentials.enc").exists());
    let mut found_plaintext = false;
    if let Ok(entries) = fs::read_dir(&paths.profile_state_dir) {
        for entry in entries.flatten() {
            if let Ok(bytes) = fs::read(entry.path())
                && bytes
                    .windows("NO-PLAINTEXT-FALLBACK".len())
                    .any(|w| w == b"NO-PLAINTEXT-FALLBACK")
            {
                found_plaintext = true;
            }
        }
    }
    assert!(
        !found_plaintext,
        "failing key provider must not write plaintext"
    );

    assert!(matches!(
        PassphraseKeyProvider::new(""),
        Err(StoreError::KeyProviderUnavailable(_))
    ));
    let provider = PassphraseKeyProvider::with_iterations("correct horse", 1).unwrap();
    let store = ProfileStateStore::open(&paths, Arc::new(provider)).unwrap();
    store.save_credentials(&credentials).unwrap();
    let raw = fs::read(paths.profile_state_dir.join("credentials.enc")).unwrap();
    assert!(
        !raw.windows("NO-PLAINTEXT-FALLBACK".len())
            .any(|w| w == b"NO-PLAINTEXT-FALLBACK")
    );
    assert_eq!(
        store
            .load_credentials()
            .unwrap()
            .unwrap()
            .access_token
            .expose(),
        "NO-PLAINTEXT-FALLBACK"
    );
}

#[test]
fn xdg_defaults_and_profile_validation() {
    let env = TestEnv::new();
    let paths = env.paths("default");
    assert_eq!(paths.config_path, env.base.join("config/mxcat/config.toml"));
    let home = env.base.join("home2");
    let runtime = env.base.join("runtime2");
    fs::create_dir_all(&home).unwrap();
    fs::create_dir_all(&runtime).unwrap();
    set_mode(&home, 0o700);
    set_mode(&runtime, 0o700);
    let defaults = PathEnv {
        home: Some(home.clone()),
        xdg_config_home: None,
        xdg_state_home: None,
        xdg_runtime_dir: Some(runtime.clone()),
    };
    let paths = defaults.resolve("work").unwrap();
    assert_eq!(paths.config_path, home.join(".config/mxcat/config.toml"));
    assert_eq!(paths.state_root, home.join(".local/state/mxcat"));
    assert_eq!(
        paths.profile_state_dir,
        home.join(".local/state/mxcat/work")
    );
    assert_eq!(paths.runtime_root, runtime.join("mxcat"));
    assert_eq!(paths.runtime_dir, runtime.join("mxcat/work"));
    paths.prepare_runtime().unwrap();
    paths.prepare_state().unwrap();
    assert_eq!(file_mode(&paths.runtime_dir), 0o700);
    assert_eq!(file_mode(&paths.profile_state_dir), 0o700);
    assert!(validate_profile_name("work-1.a_b").is_ok());
    for bad in ["", "../x", "a/b", ".x", "a b", "x".repeat(64).as_str()] {
        assert!(
            validate_profile_name(bad).is_err(),
            "{bad:?} must be invalid"
        );
    }
    let _ = (CREDENTIALS_ENTRY, DaemonConfig::new(paths).unwrap());
}

#[test]
fn empty_xdg_config_and_state_fall_back_and_relative_bases_are_refused() {
    let env = TestEnv::new();
    let home = env.env.home.as_ref().expect("home").clone();
    let empty = PathEnv {
        home: Some(home.clone()),
        xdg_config_home: Some(PathBuf::new()),
        xdg_state_home: Some(PathBuf::new()),
        xdg_runtime_dir: env.env.xdg_runtime_dir.clone(),
    };
    let paths = empty.resolve("work").unwrap();
    assert_eq!(paths.config_path, home.join(".config/mxcat/config.toml"));
    assert_eq!(paths.state_root, home.join(".local/state/mxcat"));
    assert_eq!(
        paths.profile_state_dir,
        home.join(".local/state/mxcat/work")
    );

    let relative_config = PathEnv {
        xdg_config_home: Some(PathBuf::from("relative/config")),
        ..empty.clone()
    };
    let error = relative_config.resolve("work").unwrap_err();
    assert!(matches!(
        error,
        StoreError::EnvironmentUnavailable(ref message) if message.contains("XDG_CONFIG_HOME")
    ));

    let relative_state = PathEnv {
        xdg_state_home: Some(PathBuf::from("relative/state")),
        ..empty
    };
    let error = relative_state.resolve("work").unwrap_err();
    assert!(matches!(
        error,
        StoreError::EnvironmentUnavailable(ref message) if message.contains("XDG_STATE_HOME")
    ));

    let relative_home = PathEnv {
        home: Some(PathBuf::from("relative/home")),
        xdg_config_home: None,
        xdg_state_home: None,
        xdg_runtime_dir: env.env.xdg_runtime_dir.clone(),
    };
    let error = relative_home.resolve("work").unwrap_err();
    assert!(matches!(
        error,
        StoreError::EnvironmentUnavailable(ref message) if message.contains("HOME")
    ));
}

#[test]
fn device_trust_state_is_versioned_validated_and_restored() {
    use mxcat_runtime::store::{
        DEVICE_TRUST_FILE, DeviceTrustRecord, DeviceTrustState, MAX_DEVICE_TRUST_RECORDS,
        STATE_SCHEMA_VERSION,
    };

    let env = TestEnv::new();
    let paths = env.paths("trust");
    let store = ProfileStateStore::open(&paths, Arc::new(FastKeyProvider)).unwrap();
    let state = DeviceTrustState {
        schema_version: STATE_SCHEMA_VERSION,
        devices: vec![
            DeviceTrustRecord {
                device_id: "PEER".into(),
                key: Some("curve-key-peer".into()),
                verified: true,
                verification_reset: false,
            },
            DeviceTrustRecord {
                device_id: "ROTATED".into(),
                key: Some("curve-key-rotated".into()),
                verified: false,
                verification_reset: true,
            },
        ],
    };
    store.save_device_trust(&state).unwrap();
    let path = paths.profile_state_dir.join(DEVICE_TRUST_FILE);
    assert_eq!(file_mode(&path), 0o600);
    let parsed: serde_json::Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
    assert_eq!(parsed["schema_version"], 1);
    assert_eq!(parsed["devices"][1]["verification_reset"], true);
    assert_eq!(store.load_device_trust().unwrap(), state);
    assert_eq!(store.load_restored().unwrap().device_trust, state);

    let mut bad_schema = state.clone();
    bad_schema.schema_version = 2;
    assert_eq!(
        store.save_device_trust(&bad_schema),
        Err(StoreError::UnsupportedSchema(2))
    );
    let mut bad_key = state.clone();
    bad_key.devices[0].key = Some("bad key".into());
    assert!(matches!(
        store.save_device_trust(&bad_key),
        Err(StoreError::InvalidMetadata(_))
    ));
    let mut duplicate = state.clone();
    duplicate.devices[1].device_id = "PEER".into();
    assert!(matches!(
        store.save_device_trust(&duplicate),
        Err(StoreError::InvalidMetadata(_))
    ));
    let mut unsorted = state.clone();
    unsorted.devices.reverse();
    assert!(matches!(
        store.save_device_trust(&unsorted),
        Err(StoreError::InvalidMetadata(_))
    ));
    let mut oversized = DeviceTrustState::empty();
    for index in 0..=MAX_DEVICE_TRUST_RECORDS {
        oversized.devices.push(DeviceTrustRecord {
            device_id: format!("D{index:05}"),
            key: None,
            verified: false,
            verification_reset: true,
        });
    }
    assert!(matches!(
        store.save_device_trust(&oversized),
        Err(StoreError::InvalidMetadata(_))
    ));
}

#[test]
fn device_trust_upsert_enforces_retention_without_poisoning() {
    use mxcat_runtime::store::{
        APPROVALS_POISON_FILE, DeviceTrustRecord, DeviceTrustState, MAX_DEVICE_TRUST_RECORDS,
    };

    let env = TestEnv::new();
    let paths = env.paths("trust-cap");
    let store = ProfileStateStore::open(&paths, Arc::new(FastKeyProvider)).unwrap();
    let mut state = DeviceTrustState::empty();
    for index in 0..=MAX_DEVICE_TRUST_RECORDS {
        let changed = state.upsert(DeviceTrustRecord {
            device_id: format!("D{index:05}"),
            key: None,
            verified: false,
            verification_reset: true,
        });
        assert_eq!(changed, index < MAX_DEVICE_TRUST_RECORDS);
    }
    assert_eq!(state.devices.len(), MAX_DEVICE_TRUST_RECORDS);
    assert!(state.get("D00000").is_some());
    assert!(
        state
            .get(&format!("D{MAX_DEVICE_TRUST_RECORDS:05}"))
            .is_none()
    );
    // Updating an existing device at the retention cap remains allowed.
    assert!(state.upsert(DeviceTrustRecord {
        device_id: "D00000".into(),
        key: None,
        verified: true,
        verification_reset: false,
    }));
    state.validate().unwrap();
    store.save_device_trust(&state).unwrap();
    assert_eq!(store.load_device_trust().unwrap(), state);
    assert!(store.load_restored().is_ok());
    assert!(!paths.profile_state_dir.join(APPROVALS_POISON_FILE).exists());
}

#[test]
fn device_trust_file_rejects_corrupt_unknown_and_symlink() {
    use mxcat_runtime::store::{
        DEVICE_TRUST_FILE, DeviceTrustRecord, DeviceTrustState, STATE_SCHEMA_VERSION,
    };

    let env = TestEnv::new();
    let paths = env.paths("trust-file");
    let store = ProfileStateStore::open(&paths, Arc::new(FastKeyProvider)).unwrap();
    let valid = DeviceTrustState {
        schema_version: STATE_SCHEMA_VERSION,
        devices: vec![DeviceTrustRecord {
            device_id: "PEER".into(),
            key: Some("curve-key-peer".into()),
            verified: true,
            verification_reset: false,
        }],
    };
    store.save_device_trust(&valid).unwrap();
    let path = paths.profile_state_dir.join(DEVICE_TRUST_FILE);

    atomic_write_private(&path, b"{not-json").unwrap();
    assert_eq!(store.load_device_trust(), Err(StoreError::Corrupt));
    let unknown_field = serde_json::json!({
        "schema_version": STATE_SCHEMA_VERSION,
        "devices": [],
        "extra": true
    });
    atomic_write_private(&path, &serde_json::to_vec(&unknown_field).unwrap()).unwrap();
    assert_eq!(store.load_device_trust(), Err(StoreError::Corrupt));
    let missing_field = serde_json::json!({
        "schema_version": STATE_SCHEMA_VERSION
    });
    atomic_write_private(&path, &serde_json::to_vec(&missing_field).unwrap()).unwrap();
    assert_eq!(store.load_device_trust(), Err(StoreError::Corrupt));
    let bad_key = serde_json::json!({
        "schema_version": STATE_SCHEMA_VERSION,
        "devices": [{
            "device_id": "PEER",
            "key": "bad key",
            "verified": true,
            "verification_reset": false
        }]
    });
    atomic_write_private(&path, &serde_json::to_vec(&bad_key).unwrap()).unwrap();
    assert!(matches!(
        store.load_device_trust(),
        Err(StoreError::InvalidMetadata(_))
    ));

    fs::remove_file(&path).unwrap();
    let outside = env.base.join("outside-device-trust.json");
    fs::write(&outside, serde_json::to_vec(&valid).unwrap()).unwrap();
    set_mode(&outside, 0o600);
    symlink(&outside, &path).unwrap();
    assert_eq!(store.load_device_trust(), Err(StoreError::Symlink));
    assert_eq!(store.load_restored(), Err(StoreError::Symlink));
    assert_eq!(
        fs::read(&outside).unwrap(),
        serde_json::to_vec(&valid).unwrap()
    );
}

#[test]
fn audit_log_is_versioned_bounded_atomic_and_excludes_secrets() {
    use mxcat_runtime::store::{
        AUDIT_FILE, AuditDecision, AuditLog, AuditRecord, MAX_AUDIT_RECORDS,
    };

    let env = TestEnv::new();
    let paths = env.paths("audit");
    let store = ProfileStateStore::open(&paths, Arc::new(FastKeyProvider)).unwrap();
    let record = AuditRecord {
        timestamp_ms: 1_000,
        actor_device: "ADMIN".into(),
        decision: AuditDecision::Approved,
        request_id: Some("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".into()),
        challenge_id: Some("bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb".into()),
        requester_device: Some("NEW".into()),
        approver_device: Some("ADMIN".into()),
        listener_device: Some("WORK".into()),
        boot_generation: Some(42),
    };
    record.validate().unwrap();
    let mut log = AuditLog::empty();
    log.push(record.clone());
    store.save_audit_log(&log).unwrap();
    let path = paths.profile_state_dir.join(AUDIT_FILE);
    assert_eq!(file_mode(&path), 0o600);
    let parsed: serde_json::Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
    assert_eq!(parsed["schema_version"], 1);
    let object = parsed["records"][0].as_object().unwrap();
    for forbidden in [
        "key",
        "key_fingerprint",
        "access_token",
        "refresh_token",
        "sdp",
        "payload",
        "secret",
        "token",
    ] {
        assert!(!object.contains_key(forbidden), "audit field {forbidden}");
    }
    let text = String::from_utf8(fs::read(&path).unwrap()).unwrap();
    for secret in [
        "SECRET-SDP",
        "access-token",
        "refresh-token",
        "curve-key",
        "oauth",
    ] {
        assert!(!text.contains(secret));
    }
    let loaded = store.load_audit_log().unwrap();
    assert_eq!(loaded, log);
    assert_eq!(store.load_restored().unwrap().audit_log, log);

    // Bounded retention drops oldest records.
    let mut bounded = AuditLog::empty();
    for index in 0..(MAX_AUDIT_RECORDS + 5) {
        let mut entry = record.clone();
        entry.timestamp_ms = index as u64;
        bounded.push(entry);
    }
    assert_eq!(bounded.records.len(), MAX_AUDIT_RECORDS);
    assert_eq!(bounded.records.first().unwrap().timestamp_ms, 5);
    assert_eq!(
        bounded.records.last().unwrap().timestamp_ms,
        (MAX_AUDIT_RECORDS + 4) as u64
    );
    store.save_audit_log(&bounded).unwrap();
    assert_eq!(
        store.load_audit_log().unwrap().records.len(),
        MAX_AUDIT_RECORDS
    );

    // Schema and identifier validation fail closed.
    let mut bad = log.clone();
    bad.schema_version = 2;
    assert_eq!(
        store.save_audit_log(&bad),
        Err(StoreError::UnsupportedSchema(2))
    );
    let mut bad_id = log.clone();
    bad_id.records[0].request_id = Some("NOT-HEX".into());
    assert_eq!(
        store.save_audit_log(&bad_id),
        Err(StoreError::InvalidMetadata("audit request id"))
    );
    atomic_write_private(
        &path,
        b"{\"schema_version\":1,\"records\":[{\"unexpected\":1}]}",
    )
    .unwrap();
    assert_eq!(store.load_audit_log(), Err(StoreError::Corrupt));
}

#[test]
fn stale_credential_revocation_marker_recovers_only_when_credentials_file_is_absent() {
    use mxcat_runtime::store::CREDENTIALS_REVOKED_FILE;

    let env = TestEnv::new();
    let paths = env.paths("default");
    let state_dir = paths.profile_state_dir.clone();
    let provider = Arc::new(UnlockablePassphraseKeyProvider::with_iterations(1));
    let store = ProfileStateStore::open(&paths, provider).unwrap();
    store.unlock("passphrase").unwrap();
    let credentials = sample_credentials("STALE-REVOKED-TOKEN");
    let marker_path = state_dir.join(CREDENTIALS_REVOKED_FILE);
    let credentials_path = state_dir.join("credentials.enc");

    // A marker left after the credential file was already removed is stale:
    // there is nothing to restore, so startup and login may clear it.
    store.save_credentials(&credentials).unwrap();
    store.delete_credentials().unwrap();
    store.mark_credentials_revoked("stale marker").unwrap();
    assert!(!credentials_path.exists());
    assert_eq!(file_mode(&marker_path), 0o600);
    let marker_bytes = fs::read(&marker_path).unwrap();
    assert!(
        !marker_bytes
            .windows("STALE-REVOKED-TOKEN".len())
            .any(|window| window == b"STALE-REVOKED-TOKEN")
    );
    assert!(store.load_restored().unwrap().credentials.is_none());
    assert!(!marker_path.exists());
    assert!(store.credentials_revoked_reason().unwrap().is_none());

    store.mark_credentials_revoked("stale marker").unwrap();
    assert!(store.load_credentials().unwrap().is_none());
    assert!(!marker_path.exists());
    store.mark_credentials_revoked("stale marker").unwrap();
    store.unlock("passphrase").unwrap();
    assert!(!marker_path.exists());

    // While the revoked credential file still exists, every path stays
    // fail-closed and the marker is retained.
    store.save_credentials(&credentials).unwrap();
    store
        .mark_credentials_revoked("credential deletion failed")
        .unwrap();
    assert!(matches!(
        store.load_credentials(),
        Err(StoreError::CredentialsRevoked(_))
    ));
    assert!(matches!(
        store.load_restored(),
        Err(StoreError::CredentialsRevoked(_))
    ));
    assert!(matches!(
        store.unlock("passphrase"),
        Err(StoreError::CredentialsRevoked(_))
    ));
    assert!(marker_path.exists() && credentials_path.exists());
    store.delete_credentials().unwrap();
    assert!(!marker_path.exists() && !credentials_path.exists());
    assert!(store.load_restored().unwrap().credentials.is_none());

    // An anomalous credential path keeps the marker fail-closed.
    let outside_credentials = env.base.join("outside-credentials");
    fs::write(&outside_credentials, b"not-credentials").unwrap();
    set_mode(&outside_credentials, 0o600);
    symlink(&outside_credentials, &credentials_path).unwrap();
    store
        .mark_credentials_revoked("credential deletion failed")
        .unwrap();
    assert_eq!(store.load_restored(), Err(StoreError::Symlink));
    assert!(marker_path.exists());
    fs::remove_file(&credentials_path).unwrap();
    fs::remove_file(&marker_path).unwrap();

    // Markers are private regular files: symlinks and unsafe modes fail
    // closed and are never cleared.
    let outside_marker = env.base.join("outside-revoked");
    fs::write(&outside_marker, b"stale marker").unwrap();
    set_mode(&outside_marker, 0o600);
    symlink(&outside_marker, &marker_path).unwrap();
    assert_eq!(store.load_restored(), Err(StoreError::Symlink));
    assert!(
        fs::symlink_metadata(&marker_path)
            .unwrap()
            .file_type()
            .is_symlink()
    );
    assert_eq!(fs::read(&outside_marker).unwrap(), b"stale marker");
    fs::remove_file(&marker_path).unwrap();

    fs::write(&marker_path, b"stale marker").unwrap();
    set_mode(&marker_path, 0o644);
    assert_eq!(store.load_restored(), Err(StoreError::UnsafePermissions));
    assert!(marker_path.exists());
    fs::remove_file(&marker_path).unwrap();

    fs::create_dir(&marker_path).unwrap();
    set_mode(&marker_path, 0o700);
    assert_eq!(store.load_restored(), Err(StoreError::NotRegularFile));
    assert!(marker_path.is_dir());
    fs::remove_dir(&marker_path).unwrap();

    // Marker writes stay private and bounded.
    store.mark_credentials_revoked(&"x".repeat(1024)).unwrap();
    assert_eq!(file_mode(&marker_path), 0o600);
    assert_eq!(fs::read(&marker_path).unwrap().len(), 512);
    store.delete_credentials().unwrap();
    assert!(!marker_path.exists());
}

#[test]
fn credential_revocation_marker_fails_closed_and_clears_on_delete_or_login() {
    let env = TestEnv::new();
    let paths = env.paths("default");
    let store = ProfileStateStore::open(&paths, Arc::new(FastKeyProvider)).unwrap();
    let credentials = sample_credentials("REVOKED-TOKEN");
    store.save_credentials(&credentials).unwrap();
    store
        .mark_credentials_revoked("credential deletion failed")
        .unwrap();
    assert_eq!(
        store.credentials_revoked_reason().unwrap().as_deref(),
        Some("credential deletion failed")
    );
    assert!(matches!(
        store.load_credentials(),
        Err(StoreError::CredentialsRevoked(_))
    ));
    assert!(matches!(
        store.load_restored(),
        Err(StoreError::CredentialsRevoked(_))
    ));
    assert!(matches!(
        store.unlock("passphrase"),
        Err(StoreError::CredentialsRevoked(_))
    ));
    store.delete_credentials().unwrap();
    assert!(store.credentials_revoked_reason().unwrap().is_none());
    assert!(store.load_credentials().unwrap().is_none());

    store.save_credentials(&credentials).unwrap();
    store.mark_credentials_revoked("second failure").unwrap();
    assert!(matches!(
        store.load_credentials(),
        Err(StoreError::CredentialsRevoked(_))
    ));
    store.save_credentials(&credentials).unwrap();
    assert!(store.credentials_revoked_reason().unwrap().is_none());
    assert_eq!(
        store
            .load_credentials()
            .unwrap()
            .unwrap()
            .access_token
            .expose(),
        "REVOKED-TOKEN"
    );
}

#[test]
fn enrollment_replay_state_is_bounded_validated_atomic_and_rejects_symlinks() {
    use mxcat_runtime::store::STATE_SCHEMA_VERSION;
    use mxcat_runtime::{
        ENROLLMENT_REPLAY_FILE, EnrollmentReplayRecord, EnrollmentReplayState,
        MAX_ENROLLMENT_REPLAY_RECORDS,
    };

    let env = TestEnv::new();
    let paths = env.paths("replay");
    let store = ProfileStateStore::open(&paths, Arc::new(FastKeyProvider)).unwrap();
    let valid = EnrollmentReplayState {
        schema_version: STATE_SCHEMA_VERSION,
        entries: vec![EnrollmentReplayRecord {
            sender_device: "PEER".into(),
            sender_key_fingerprint: "fingerprint".into(),
            message_id: "0123456789abcdef0123456789abcdef".into(),
            expires_at_ms: 1_000,
        }],
    };
    store.save_enrollment_replay(&valid).unwrap();
    assert_eq!(store.load_enrollment_replay().unwrap(), valid);
    let path = paths.profile_state_dir.join(ENROLLMENT_REPLAY_FILE);
    assert_eq!(file_mode(&path), 0o600);

    atomic_write_private(&path, b"{not-json").unwrap();
    assert_eq!(store.load_enrollment_replay(), Err(StoreError::Corrupt));

    let unknown = serde_json::json!({
        "schema_version": STATE_SCHEMA_VERSION,
        "entries": [],
        "extra": true
    });
    atomic_write_private(&path, &serde_json::to_vec(&unknown).unwrap()).unwrap();
    assert_eq!(store.load_enrollment_replay(), Err(StoreError::Corrupt));

    let duplicate = EnrollmentReplayState {
        schema_version: STATE_SCHEMA_VERSION,
        entries: vec![valid.entries[0].clone(), valid.entries[0].clone()],
    };
    assert!(matches!(
        store.save_enrollment_replay(&duplicate),
        Err(StoreError::InvalidMetadata(_))
    ));
    let bad_id = EnrollmentReplayState {
        schema_version: STATE_SCHEMA_VERSION,
        entries: vec![EnrollmentReplayRecord {
            message_id: "NOTHEX".into(),
            ..valid.entries[0].clone()
        }],
    };
    assert!(matches!(
        store.save_enrollment_replay(&bad_id),
        Err(StoreError::InvalidMetadata(_))
    ));
    let oversized = EnrollmentReplayState {
        schema_version: STATE_SCHEMA_VERSION,
        entries: (0..=MAX_ENROLLMENT_REPLAY_RECORDS)
            .map(|index| EnrollmentReplayRecord {
                sender_device: format!("PEER{index}"),
                ..valid.entries[0].clone()
            })
            .collect(),
    };
    assert!(matches!(
        store.save_enrollment_replay(&oversized),
        Err(StoreError::InvalidMetadata(_))
    ));

    fs::remove_file(&path).unwrap();
    let outside = env.base.join("outside-replay.json");
    fs::write(&outside, serde_json::to_vec(&valid).unwrap()).unwrap();
    set_mode(&outside, 0o600);
    symlink(&outside, &path).unwrap();
    assert_eq!(store.load_enrollment_replay(), Err(StoreError::Symlink));
    assert_eq!(
        store.save_enrollment_replay(&valid),
        Err(StoreError::Symlink)
    );
    assert_eq!(
        fs::read(&outside).unwrap(),
        serde_json::to_vec(&valid).unwrap()
    );
}

#[test]
fn oversized_private_policy_file_is_rejected_without_full_read() {
    let env = TestEnv::new();
    let paths = env.paths("oversized");
    let store = ProfileStateStore::open(&paths, Arc::new(FastKeyProvider)).unwrap();
    let policies_path = paths.profile_state_dir.join(POLICIES_FILE);
    let valid = serde_json::json!({
        "schema_version": 1,
        "policies": [sample_policy("foo")],
    });
    let mut bytes = serde_json::to_vec(&valid).unwrap();
    assert!(bytes.len() < MAX_PRIVATE_STATE_BYTES as usize);
    // Trailing JSON whitespace keeps the file parseable if it were read in
    // full; the metadata limit must reject it before any read or parse.
    bytes.resize(MAX_PRIVATE_STATE_BYTES as usize + 1, b' ');
    fs::write(&policies_path, &bytes).unwrap();
    set_mode(&policies_path, 0o600);

    assert_eq!(store.load_service_policies(), Err(StoreError::Corrupt));
    assert_eq!(
        fs::metadata(&policies_path).unwrap().len(),
        MAX_PRIVATE_STATE_BYTES + 1
    );
}

#[test]
fn oversized_device_trust_state_is_rejected_on_save_without_replacing_existing() {
    use mxcat_runtime::{DeviceTrustRecord, DeviceTrustState};

    let env = TestEnv::new();
    let paths = env.paths("oversized-save");
    let store = ProfileStateStore::open(&paths, Arc::new(FastKeyProvider)).unwrap();
    let empty = DeviceTrustState::empty();
    store.save_device_trust(&empty).unwrap();

    let devices = (0..4096)
        .map(|index| DeviceTrustRecord {
            device_id: format!("{index:04}-{}", "a".repeat(250)),
            key: None,
            verified: false,
            verification_reset: false,
        })
        .collect();
    let oversized = DeviceTrustState {
        schema_version: empty.schema_version,
        devices,
    };
    oversized.validate().unwrap();
    assert!(serde_json::to_vec(&oversized).unwrap().len() as u64 > MAX_PRIVATE_STATE_BYTES);
    assert!(matches!(
        store.save_device_trust(&oversized),
        Err(StoreError::Io(_))
    ));
    assert_eq!(store.load_device_trust().unwrap(), empty);
}

#[test]
fn forged_short_fingerprint_approvals_and_distinct_keys_are_rejected() {
    use mxcat_matrix::identity::DeviceKey;
    use mxcat_runtime::{APPROVALS_SCHEMA_VERSION, ApprovalState, ApprovedDevice};

    let key_a = DeviceKey::parse("fixture-key-a").expect("key a");
    let key_b = DeviceKey::parse("fixture-key-b").expect("key b");
    assert_ne!(key_a.as_str(), key_b.as_str());
    let forged = ApprovalState {
        schema_version: APPROVALS_SCHEMA_VERSION,
        approved_devices: vec![ApprovedDevice {
            device_id: "PEER".into(),
            key_fingerprint: key_a.short_fingerprint(),
            delegated_by: None,
            approved_at_ms: 1,
        }],
        approvers: Vec::new(),
    };
    assert_eq!(
        forged.validate(),
        Err(StoreError::InvalidMetadata("approved device"))
    );
    let valid = ApprovalState {
        schema_version: APPROVALS_SCHEMA_VERSION,
        approved_devices: vec![ApprovedDevice {
            device_id: "PEER".into(),
            key_fingerprint: key_a.full_fingerprint(),
            delegated_by: None,
            approved_at_ms: 1,
        }],
        approvers: Vec::new(),
    };
    valid.validate().unwrap();
    assert_ne!(key_a.full_fingerprint(), key_b.full_fingerprint());
    assert!(!valid.approved_devices.iter().any(|device| {
        device.key_fingerprint == key_b.full_fingerprint()
            || device.key_fingerprint == key_b.short_fingerprint()
    }));
}
