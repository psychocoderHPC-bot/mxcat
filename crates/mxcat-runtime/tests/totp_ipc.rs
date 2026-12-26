// SPDX-FileCopyrightText: 2026 mxcat contributors
// SPDX-License-Identifier: MPL-2.0

#![cfg(feature = "totp-v1")]

use std::fs;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use mxcat_runtime::{
    AccountBinding, CREDENTIALS_SCHEMA_VERSION, Daemon, DaemonConfig, FEATURE_AUTHZ_TOTP_V1,
    IpcClient, IpcError, IpcRequest, IpcResult, PathEnv, ProductionMatrixBackend, ProfilePaths,
    ProfileStateStore, RuntimeEngine, SecretText, StateStore, StoredCredentials,
    SystemSuspendClock, UnlockablePassphraseKeyProvider, WebrtcBackend, wait_for_ready,
};
use tokio_util::sync::CancellationToken;
use totp_rs::{Algorithm, Builder, Secret};

const PASSPHRASE: &str = "ipc-test-passphrase-not-a-secret";
const BASE_UNIX: u64 = 1_700_000_010;

struct TestEnv {
    base: PathBuf,
    paths: ProfilePaths,
}

impl TestEnv {
    fn new(label: &str) -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let id = NEXT.fetch_add(1, Ordering::Relaxed);
        let base = std::env::temp_dir().join(format!(
            "mxcat-totp-ipc-{label}-{}-{id}",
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
        fs::create_dir_all(&paths.profile_state_dir).expect("profile state");
        set_mode(&paths.profile_state_dir, 0o700);
        Self { base, paths }
    }

    fn store(&self) -> Arc<dyn StateStore> {
        let provider = UnlockablePassphraseKeyProvider::with_iterations(500);
        Arc::new(ProfileStateStore::open(&self.paths, Arc::new(provider)).expect("open store"))
    }
}

impl Drop for TestEnv {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.base);
    }
}

fn set_mode(path: &std::path::Path, mode: u32) {
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(path, fs::Permissions::from_mode(mode)).expect("set mode");
}

#[derive(Clone)]
struct SharedClock(Arc<AtomicU64>);

impl SharedClock {
    fn new(unix_secs: u64) -> Self {
        Self(Arc::new(AtomicU64::new(unix_secs * 1000)))
    }
    fn advance_secs(&self, secs: u64) {
        self.0.fetch_add(secs * 1000, Ordering::SeqCst);
    }
}

impl mxcat_matrix::Clock for SharedClock {
    fn now_ms(&self) -> u64 {
        self.0.load(Ordering::SeqCst)
    }
}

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

fn decode_terminal_qr(text: &str) -> String {
    let lines: Vec<&str> = text.lines().collect();
    assert!(!lines.is_empty(), "empty QR");
    let width = lines[0].chars().count();
    let height = lines.len() * 2;
    let mut bitmap = vec![vec![false; width]; height];
    for (row, line) in lines.iter().enumerate() {
        assert_eq!(line.chars().count(), width, "ragged QR line");
        for (col, ch) in line.chars().enumerate() {
            let (top, bot) = match ch {
                ' ' => (false, false),
                '\u{2584}' => (false, true),
                '\u{2580}' => (true, false),
                '\u{2588}' => (true, true),
                other => panic!("unexpected QR glyph {other:?}"),
            };
            bitmap[row * 2][col] = top;
            bitmap[row * 2 + 1][col] = bot;
        }
    }
    let mut image = rqrr::PreparedImage::prepare_from_bitmap(width, height, |x, y| bitmap[y][x]);
    let grids = image.detect_grids();
    assert_eq!(grids.len(), 1, "one QR grid expected");
    let (_meta, content) = grids[0].decode().expect("decode QR");
    content
}

fn parse_otpauth_secret(uri: &str) -> [u8; 20] {
    assert!(uri.starts_with("otpauth://totp/mxcat:work?"), "{uri}");
    assert!(uri.contains("issuer=mxcat"));
    assert!(uri.contains("algorithm=SHA1"));
    assert!(uri.contains("digits=6"));
    assert!(uri.contains("period=30"));
    let secret = uri
        .split("secret=")
        .nth(1)
        .and_then(|rest| rest.split('&').next())
        .expect("secret parameter");
    let bytes = data_encoding::BASE32_NOPAD
        .decode(secret.as_bytes())
        .expect("base32");
    bytes.try_into().expect("20-byte seed")
}

async fn spawn_env(
    env: &TestEnv,
    clock: SharedClock,
) -> (
    mxcat_runtime::IpcClient,
    CancellationToken,
    tokio::task::JoinHandle<Result<mxcat_runtime::DaemonExitReport, mxcat_runtime::DaemonError>>,
) {
    let (client, cancel, handle, _) =
        spawn_env_with_clocks(env, clock, Arc::new(SystemSuspendClock)).await;
    (client, cancel, handle)
}

async fn spawn_env_with_clocks(
    env: &TestEnv,
    clock: SharedClock,
    monotonic_clock: Arc<dyn mxcat_runtime::SuspendAwareClock>,
) -> (
    mxcat_runtime::IpcClient,
    CancellationToken,
    tokio::task::JoinHandle<Result<mxcat_runtime::DaemonExitReport, mxcat_runtime::DaemonError>>,
    Arc<RuntimeEngine>,
) {
    let engine = Arc::new(RuntimeEngine::with_backends_and_clocks(
        Arc::new(ProductionMatrixBackend::new()),
        Arc::new(WebrtcBackend::new()),
        Arc::new(clock),
        monotonic_clock,
    ));
    let config = DaemonConfig::new(env.paths.clone()).expect("config");
    let daemon = Daemon::new(
        config,
        Arc::clone(&engine) as Arc<dyn mxcat_runtime::EngineHandler>,
        env.store(),
    );
    let cancel = CancellationToken::new();
    let token = cancel.clone();
    let handle = tokio::spawn(async move { daemon.run_until(token).await });
    let client = wait_for_ready(&env.paths, Duration::from_secs(3))
        .await
        .expect("daemon ready");
    (client, cancel, handle, engine)
}

#[derive(Clone)]
struct SharedMonotonic(Arc<AtomicU64>);

impl SharedMonotonic {
    fn new(secs: u64) -> Self {
        Self(Arc::new(AtomicU64::new(secs * 1000)))
    }
    fn advance_secs(&self, secs: u64) {
        self.0.fetch_add(secs * 1000, Ordering::SeqCst);
    }
}

impl mxcat_runtime::SuspendAwareClock for SharedMonotonic {
    fn now_millis(&self) -> u64 {
        self.0.load(Ordering::SeqCst)
    }
}

async fn enroll_profile(client: &mut IpcClient, name: &str, unix_secs: u64) -> ([u8; 20], String) {
    let started = match client
        .call(IpcRequest::TotpInit {
            name: name.into(),
            issuer: None,
            account: None,
        })
        .await
        .expect("init")
    {
        IpcResult::TotpEnrollmentStarted {
            enrollment_id,
            nonce,
            ..
        } => (enrollment_id, nonce),
        other => panic!("unexpected init: {other:?}"),
    };
    let qr = fetch_private_qr(client, &started.0, &started.1)
        .await
        .expect("qr");
    let seed = parse_otpauth_secret(&decode_terminal_qr(&qr));
    client
        .call(IpcRequest::TotpInitConfirm {
            enrollment_id: started.0,
            nonce: started.1,
            code: SecretText::new(code_for(seed, unix_secs)),
        })
        .await
        .expect("confirm");
    (seed, qr)
}

async fn fetch_private_qr(
    client: &mut IpcClient,
    enrollment_id: &str,
    nonce: &str,
) -> Result<String, IpcError> {
    let (result, private) = client
        .call_with_private(IpcRequest::TotpEnrollmentQr {
            enrollment_id: enrollment_id.to_owned(),
            nonce: nonce.to_owned(),
        })
        .await?;
    match &result {
        IpcResult::TotpEnrollmentQr { enrollment_id: ack } => assert_eq!(ack, enrollment_id),
        other => panic!("unexpected QR acknowledgement: {other:?}"),
    }
    let private = private.expect("private QR frame");
    assert_eq!(private.kind(), "totp_enrollment_qr");
    assert_eq!(private.enrollment_id(), enrollment_id);
    assert!(format!("{private:?}").contains("<redacted>"));
    let generic = serde_json::to_string(&result).expect("json result");
    assert!(!generic.contains("otpauth://"), "{generic}");
    assert!(!generic.contains('█'), "{generic}");
    Ok(private.payload().expose().to_owned())
}

fn scan_files(root: &std::path::Path, forbidden: &[String]) {
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        for entry in fs::read_dir(&dir).expect("read dir") {
            let entry = entry.expect("entry");
            let path = entry.path();
            let metadata = fs::symlink_metadata(&path).expect("metadata");
            assert!(!metadata.file_type().is_symlink());
            let name = entry.file_name().to_string_lossy().into_owned();
            for secret in forbidden {
                assert!(!name.contains(secret), "secret leaked in filename {name}");
            }
            if metadata.is_dir() {
                stack.push(path);
                continue;
            }
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(metadata.permissions().mode() & 0o077, 0, "file {name} mode");
            let bytes = fs::read(&path).expect("read");
            let text = String::from_utf8_lossy(&bytes);
            for secret in forbidden {
                assert!(!text.contains(secret), "secret leaked in file {name}");
            }
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn unlock_mismatched_binding_relocks_store_and_totp_vault() {
    let env = TestEnv::new("unlock-mismatch-relock");
    let alice = "@alice:example.org";
    let bob = "@bob:example.org";
    {
        let provider = Arc::new(UnlockablePassphraseKeyProvider::with_iterations(500));
        let seed = ProfileStateStore::open(&env.paths, provider).expect("seed store");
        seed.unlock(PASSPHRASE).expect("unlock seed store");
        seed.save_credentials(&StoredCredentials {
            schema_version: CREDENTIALS_SCHEMA_VERSION,
            user_id: alice.to_owned(),
            device_id: "DEV1".to_owned(),
            homeserver: "https://matrix.example.org".to_owned(),
            access_token: SecretText::new("MISMATCH-SEED-TOKEN"),
            refresh_token: None,
            oauth_session_json: None,
            access_token_expires_at_ms: None,
            saved_at_ms: 1,
        })
        .expect("seed credentials");
        seed.save_account_binding(&AccountBinding::new(bob))
            .expect("seed conflicting binding");
    }
    let clock = SharedClock::new(BASE_UNIX);
    let (mut client, cancel, handle) = spawn_env(&env, clock).await;
    let error = client
        .call(IpcRequest::Unlock {
            passphrase: SecretText::new(PASSPHRASE),
        })
        .await
        .expect_err("mismatched binding must fail unlock");
    assert_eq!(error.code, "ACCOUNT_MISMATCH");
    let devices = client
        .call(IpcRequest::Devices)
        .await
        .expect_err("profile store must be re-locked after mismatch");
    assert_eq!(devices.code, "STORE_LOCKED");
    match client.call(IpcRequest::TotpList).await.expect("list") {
        IpcResult::TotpList { vault_state, .. } => assert_eq!(
            vault_state, "locked",
            "TOTP vault must be re-locked after mismatch"
        ),
        other => panic!("unexpected list result: {other:?}"),
    }
    cancel.cancel();
    let report = handle.await.expect("daemon join").expect("daemon result");
    assert_eq!(report.remaining_tasks, 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn totp_ipc_capability_enrollment_binding_rotation_and_secrets() {
    let env = TestEnv::new("admin");
    let clock = SharedClock::new(BASE_UNIX);
    let (mut client, cancel, handle) = spawn_env(&env, clock.clone()).await;

    match client.call(IpcRequest::Ping).await.expect("ping") {
        IpcResult::Pong {
            supported_features, ..
        } => assert!(
            supported_features
                .iter()
                .any(|feature| feature == FEATURE_AUTHZ_TOTP_V1),
            "missing {FEATURE_AUTHZ_TOTP_V1} capability"
        ),
        other => panic!("unexpected ping result: {other:?}"),
    }
    match client.call(IpcRequest::TotpList).await.expect("list") {
        IpcResult::TotpList {
            vault_state,
            backend,
            ..
        } => {
            assert_eq!(vault_state, "uninitialized");
            assert_eq!(backend, "passphrase");
        }
        other => panic!("unexpected list result: {other:?}"),
    }
    // TOTP operation while locked fails closed.
    let locked = client
        .call(IpcRequest::TotpInit {
            name: "work".into(),
            issuer: None,
            account: None,
        })
        .await
        .expect_err("locked init must fail");
    assert_eq!(locked.code, "STORE_LOCKED");
    client
        .call(IpcRequest::Unlock {
            passphrase: SecretText::new(PASSPHRASE),
        })
        .await
        .expect("unlock");

    // Enrollment: QR access is scoped to the requesting connection and nonce.
    let started = match client
        .call(IpcRequest::TotpInit {
            name: "work".into(),
            issuer: None,
            account: None,
        })
        .await
        .expect("init")
    {
        IpcResult::TotpEnrollmentStarted {
            enrollment_id,
            nonce,
            name,
            expires_in_ms,
            ..
        } => {
            assert_eq!(name, "work");
            assert_eq!(expires_in_ms, 300_000);
            (enrollment_id, nonce)
        }
        other => panic!("unexpected init result: {other:?}"),
    };
    let mut outsider = wait_for_ready(&env.paths, Duration::from_secs(3))
        .await
        .expect("second client");
    let denied = outsider
        .call_with_private(IpcRequest::TotpEnrollmentQr {
            enrollment_id: started.0.clone(),
            nonce: started.1.clone(),
        })
        .await
        .expect_err("cross-connection QR must fail");
    assert_eq!(denied.code, "AUTH_DENIED");
    let denied_nonce = client
        .call_with_private(IpcRequest::TotpEnrollmentQr {
            enrollment_id: started.0.clone(),
            nonce: "0".repeat(32),
        })
        .await
        .expect_err("wrong nonce QR must fail");
    assert_eq!(denied_nonce.code, "AUTH_DENIED");
    let qr_text = fetch_private_qr(&mut client, &started.0, &started.1)
        .await
        .expect("qr");
    let uri = decode_terminal_qr(&qr_text);
    let seed = parse_otpauth_secret(&uri);
    let code = code_for(seed, BASE_UNIX);
    let wrong = if code == "000000" { "999999" } else { "000000" };
    let denied = client
        .call(IpcRequest::TotpInitConfirm {
            enrollment_id: started.0.clone(),
            nonce: started.1.clone(),
            code: SecretText::new(wrong),
        })
        .await
        .expect_err("wrong confirmation must fail");
    assert_eq!(denied.code, "AUTH_DENIED");
    match client
        .call(IpcRequest::TotpInitConfirm {
            enrollment_id: started.0.clone(),
            nonce: started.1.clone(),
            code: SecretText::new(code.clone()),
        })
        .await
        .expect("confirm")
    {
        IpcResult::TotpProfile {
            name, generation, ..
        } => {
            assert_eq!(name, "work");
            assert_eq!(generation, 1);
        }
        other => panic!("unexpected confirm result: {other:?}"),
    }

    // Local verify under replay control consumes the next step.
    clock.advance_secs(30);
    let verify_code = code_for(seed, BASE_UNIX + 30);
    client
        .call(IpcRequest::TotpVerify {
            name: "work".into(),
            code: SecretText::new(verify_code),
        })
        .await
        .expect("verify");
    let replay = client
        .call(IpcRequest::TotpVerify {
            name: "work".into(),
            code: SecretText::new(code_for(seed, BASE_UNIX + 30)),
        })
        .await
        .expect_err("replay must fail");
    assert_eq!(replay.code, "AUTH_DENIED");

    // Explicit bind requires vault passphrase reauthentication.
    let bad = client
        .call(IpcRequest::TotpBind {
            service: "opencode".into(),
            factor: "work".into(),
            reauth: Some(SecretText::new("wrong-passphrase")),
        })
        .await
        .expect_err("wrong reauth must fail");
    assert_eq!(bad.code, "AUTH_DENIED");
    let missing = client
        .call(IpcRequest::TotpBind {
            service: "opencode".into(),
            factor: "work".into(),
            reauth: None,
        })
        .await
        .expect_err("passphrase vault must require reauthentication");
    assert_eq!(missing.code, "AUTH_DENIED");
    match client
        .call(IpcRequest::TotpBind {
            service: "opencode".into(),
            factor: "work".into(),
            reauth: Some(SecretText::new(PASSPHRASE)),
        })
        .await
        .expect("bind")
    {
        IpcResult::TotpBound {
            service,
            factor,
            factor_generation,
            policy_generation,
        } => {
            assert_eq!(service, "opencode");
            assert_eq!(factor, "work");
            assert_eq!(factor_generation, 1);
            assert_eq!(policy_generation, 1);
        }
        other => panic!("unexpected bind result: {other:?}"),
    }
    let policies_text = fs::read_to_string(
        env.paths
            .profile_state_dir
            .join(mxcat_runtime::POLICIES_FILE),
    )
    .expect("policies");
    assert!(policies_text.contains("totp-v1"));
    // Bound profile cannot be removed.
    let bound = client
        .call(IpcRequest::TotpRemove {
            name: "work".into(),
            code: SecretText::new(code_for(seed, BASE_UNIX + 60)),
            confirmed: true,
        })
        .await
        .expect_err("bound remove must fail");
    assert_eq!(bound.code, "INVALID_REQUEST");
    // Unbind requires explicit confirmation.
    let unconfirmed = client
        .call(IpcRequest::TotpUnbind {
            service: "opencode".into(),
            reauth: Some(SecretText::new(PASSPHRASE)),
            confirmed: false,
        })
        .await
        .expect_err("unconfirmed unbind must fail");
    assert_eq!(unconfirmed.code, "INVALID_REQUEST");
    client
        .call(IpcRequest::TotpUnbind {
            service: "opencode".into(),
            reauth: Some(SecretText::new(PASSPHRASE)),
            confirmed: true,
        })
        .await
        .expect("unbind");

    // Normal rotation requires the current code; recovery requires explicit
    // acknowledgement and no current code.
    let missing_current = client
        .call(IpcRequest::TotpRotateBegin {
            name: "work".into(),
            issuer: None,
            account: None,
            current_code: None,
            recovery: false,
            confirm_recovery: false,
            reauth: Some(SecretText::new(PASSPHRASE)),
        })
        .await
        .expect_err("normal rotation without current code must fail");
    assert_eq!(missing_current.code, "INVALID_REQUEST");
    let wrong_current = client
        .call(IpcRequest::TotpRotateBegin {
            name: "work".into(),
            issuer: None,
            account: None,
            current_code: Some(SecretText::new("000000")),
            recovery: false,
            confirm_recovery: false,
            reauth: Some(SecretText::new(PASSPHRASE)),
        })
        .await
        .expect_err("normal rotation with wrong current code must fail");
    assert_eq!(wrong_current.code, "AUTH_DENIED");
    let unconfirmed_recovery = client
        .call(IpcRequest::TotpRotateBegin {
            name: "work".into(),
            issuer: None,
            account: None,
            current_code: None,
            recovery: true,
            confirm_recovery: false,
            reauth: Some(SecretText::new(PASSPHRASE)),
        })
        .await
        .expect_err("recovery without confirmation must fail");
    assert_eq!(unconfirmed_recovery.code, "INVALID_REQUEST");
    let stray_confirmation = client
        .call(IpcRequest::TotpRotateBegin {
            name: "work".into(),
            issuer: None,
            account: None,
            current_code: Some(SecretText::new("000000")),
            recovery: false,
            confirm_recovery: true,
            reauth: Some(SecretText::new(PASSPHRASE)),
        })
        .await
        .expect_err("normal rotation must reject recovery confirmation");
    assert_eq!(stray_confirmation.code, "INVALID_REQUEST");

    // Explicit local recovery rotates generation and invalidates the old seed.
    let rotate = match client
        .call(IpcRequest::TotpRotateBegin {
            name: "work".into(),
            issuer: None,
            account: None,
            current_code: None,
            recovery: true,
            confirm_recovery: true,
            reauth: Some(SecretText::new(PASSPHRASE)),
        })
        .await
        .expect("rotate begin")
    {
        IpcResult::TotpEnrollmentStarted {
            enrollment_id,
            nonce,
            warning,
            ..
        } => {
            assert!(
                warning
                    .as_deref()
                    .is_some_and(|value| value.contains("recovery"))
            );
            (enrollment_id, nonce)
        }
        other => panic!("unexpected rotate result: {other:?}"),
    };
    let new_qr = fetch_private_qr(&mut client, &rotate.0, &rotate.1)
        .await
        .expect("new qr");
    let new_seed = parse_otpauth_secret(&decode_terminal_qr(&new_qr));
    assert_ne!(seed, new_seed);
    let new_code = code_for(new_seed, BASE_UNIX + 60);
    match client
        .call(IpcRequest::TotpRotateConfirm {
            enrollment_id: rotate.0.clone(),
            nonce: rotate.1.clone(),
            code: SecretText::new(new_code),
        })
        .await
        .expect("rotate confirm")
    {
        IpcResult::TotpRotated {
            name, generation, ..
        } => {
            assert_eq!(name, "work");
            assert_eq!(generation, 2);
        }
        other => panic!("unexpected rotate result: {other:?}"),
    }
    let old_code = client
        .call(IpcRequest::TotpVerify {
            name: "work".into(),
            code: SecretText::new(code_for(seed, BASE_UNIX + 60)),
        })
        .await
        .expect_err("old generation code must fail");
    assert_eq!(old_code.code, "AUTH_DENIED");
    clock.advance_secs(30);
    client
        .call(IpcRequest::TotpVerify {
            name: "work".into(),
            code: SecretText::new(code_for(new_seed, BASE_UNIX + 90)),
        })
        .await
        .expect("verify new generation");
    clock.advance_secs(30);
    client
        .call(IpcRequest::TotpRemove {
            name: "work".into(),
            code: SecretText::new(code_for(new_seed, BASE_UNIX + 120)),
            confirmed: true,
        })
        .await
        .expect("remove");

    // Secret hygiene over every stored profile file.
    let seed_hex = hex::encode(seed);
    let seed_b32 = data_encoding::BASE32_NOPAD.encode(&seed);
    let new_seed_hex = hex::encode(new_seed);
    let new_b32 = data_encoding::BASE32_NOPAD.encode(&new_seed);
    let mut forbidden = vec![
        seed_hex,
        seed_b32,
        new_seed_hex,
        new_b32,
        PASSPHRASE.to_owned(),
        "otpauth://".to_owned(),
        code.clone(),
    ];
    // Scan the whole profile state after all secrets were removed.
    forbidden.push(code_for(new_seed, BASE_UNIX + 90));
    scan_files(&env.paths.profile_state_dir, &forbidden);

    cancel.cancel();
    let report = handle.await.expect("join").expect("daemon");
    assert_eq!(report.remaining_tasks, 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn totp_ipc_enrollment_cancel_and_lock_state() {
    let env = TestEnv::new("cancel");
    let clock = SharedClock::new(BASE_UNIX);
    let (mut client, cancel, handle) = spawn_env(&env, clock).await;
    client
        .call(IpcRequest::Unlock {
            passphrase: SecretText::new(PASSPHRASE),
        })
        .await
        .expect("unlock");
    let started = match client
        .call(IpcRequest::TotpInit {
            name: "work".into(),
            issuer: None,
            account: None,
        })
        .await
        .expect("init")
    {
        IpcResult::TotpEnrollmentStarted {
            enrollment_id,
            nonce,
            ..
        } => (enrollment_id, nonce),
        other => panic!("unexpected init: {other:?}"),
    };
    client
        .call(IpcRequest::TotpInitCancel {
            enrollment_id: started.0.clone(),
            nonce: started.1.clone(),
        })
        .await
        .expect("cancel");
    let failed = client
        .call(IpcRequest::TotpInitConfirm {
            enrollment_id: started.0,
            nonce: started.1,
            code: SecretText::new("000000"),
        })
        .await
        .expect_err("cancelled enrollment must fail");
    assert_eq!(failed.code, "AUTH_DENIED");
    client.call(IpcRequest::Lock).await.expect("lock");
    match client.call(IpcRequest::TotpList).await.expect("list") {
        IpcResult::TotpList { vault_state, .. } => assert_eq!(vault_state, "locked"),
        other => panic!("unexpected list: {other:?}"),
    }
    let locked = client
        .call(IpcRequest::TotpVerify {
            name: "work".into(),
            code: SecretText::new("000000"),
        })
        .await
        .expect_err("locked verify must fail");
    assert_eq!(locked.code, "STORE_LOCKED");
    cancel.cancel();
    let _ = handle.await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn totp_ipc_clock_jump_warns_and_monotonic_rate_window_survives() {
    let env = TestEnv::new("clock-jump");
    let wall = SharedClock::new(BASE_UNIX);
    let mono = SharedMonotonic::new(1_000);
    let (mut client, cancel, handle, _engine) =
        spawn_env_with_clocks(&env, wall.clone(), Arc::new(mono.clone())).await;
    client
        .call(IpcRequest::Unlock {
            passphrase: SecretText::new(PASSPHRASE),
        })
        .await
        .expect("unlock");
    let (seed, _qr) = enroll_profile(&mut client, "work", BASE_UNIX).await;
    // Five failures start a five-minute monotonic cooldown.
    wall.advance_secs(30);
    mono.advance_secs(30);
    let actual = code_for(seed, BASE_UNIX + 30);
    let wrong = if actual == "000000" {
        "999999"
    } else {
        "000000"
    };
    for _ in 0..5 {
        let error = client
            .call(IpcRequest::TotpVerify {
                name: "work".into(),
                code: SecretText::new(wrong),
            })
            .await
            .expect_err("wrong code");
        assert_eq!(error.code, "AUTH_DENIED");
    }
    let limited = client
        .call(IpcRequest::TotpVerify {
            name: "work".into(),
            code: SecretText::new(actual),
        })
        .await
        .expect_err("cooldown active");
    assert_eq!(limited.code, "AUTH_DENIED");
    match client.call(IpcRequest::TotpList).await.expect("list") {
        IpcResult::TotpList {
            clock_jump_warning, ..
        } => assert!(clock_jump_warning.is_none()),
        other => panic!("unexpected list: {other:?}"),
    }
    // A large forward wall-clock jump must neither expire the cooldown nor
    // silently reset the TOTP window; it records a local warning.
    wall.advance_secs(600);
    mono.advance_secs(1);
    let still_limited = client
        .call(IpcRequest::TotpVerify {
            name: "work".into(),
            code: SecretText::new(code_for(seed, BASE_UNIX + 630)),
        })
        .await
        .expect_err("monotonic cooldown survives wall jump");
    assert_eq!(still_limited.code, "AUTH_DENIED");
    match client.call(IpcRequest::TotpList).await.expect("list") {
        IpcResult::TotpList {
            clock_jump_warning, ..
        } => assert!(
            clock_jump_warning
                .as_deref()
                .is_some_and(|warning| warning.contains("wall-clock jump"))
        ),
        other => panic!("unexpected list: {other:?}"),
    }
    // Only monotonic time expires the cooldown.
    mono.advance_secs(300);
    client
        .call(IpcRequest::TotpVerify {
            name: "work".into(),
            code: SecretText::new(code_for(seed, BASE_UNIX + 630)),
        })
        .await
        .expect("cooldown expires on monotonic clock");
    cancel.cancel();
    let _ = handle.await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn totp_ipc_list_samples_wall_clock_jump_without_prior_verify() {
    let env = TestEnv::new("clock-jump-list");
    let wall = SharedClock::new(BASE_UNIX);
    let mono = SharedMonotonic::new(3_000);
    let (mut client, cancel, handle, _engine) =
        spawn_env_with_clocks(&env, wall.clone(), Arc::new(mono)).await;
    client
        .call(IpcRequest::Unlock {
            passphrase: SecretText::new(PASSPHRASE),
        })
        .await
        .expect("unlock");
    let _ = enroll_profile(&mut client, "work", BASE_UNIX).await;
    match client.call(IpcRequest::TotpList).await.expect("list") {
        IpcResult::TotpList {
            clock_jump_warning, ..
        } => assert!(clock_jump_warning.is_none()),
        other => panic!("unexpected list: {other:?}"),
    }
    wall.advance_secs(600);
    match client
        .call(IpcRequest::TotpList)
        .await
        .expect("list after jump")
    {
        IpcResult::TotpList {
            clock_jump_warning, ..
        } => assert!(
            clock_jump_warning
                .as_deref()
                .is_some_and(|warning| warning.contains("wall-clock jump")),
            "totp_list must sample the wall-clock jump observation"
        ),
        other => panic!("unexpected list: {other:?}"),
    }
    cancel.cancel();
    let _ = handle.await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn totp_pending_seed_timer_and_connection_close_purge() {
    let env = TestEnv::new("pending-purge");
    let wall = SharedClock::new(BASE_UNIX);
    let mono = SharedMonotonic::new(2_000);
    let (mut client, cancel, handle, engine) =
        spawn_env_with_clocks(&env, wall, Arc::new(mono.clone())).await;
    client
        .call(IpcRequest::Unlock {
            passphrase: SecretText::new(PASSPHRASE),
        })
        .await
        .expect("unlock");
    let started = match client
        .call(IpcRequest::TotpInit {
            name: "work".into(),
            issuer: None,
            account: None,
        })
        .await
        .expect("init")
    {
        IpcResult::TotpEnrollmentStarted {
            enrollment_id,
            nonce,
            ..
        } => (enrollment_id, nonce),
        other => panic!("unexpected init: {other:?}"),
    };
    assert_eq!(engine.pending_totp_enrollments(), 1);
    // The background timer removes the seed after the five-minute TTL even
    // without another TOTP operation.
    mono.advance_secs(301);
    let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    while engine.pending_totp_enrollments() != 0 {
        assert!(
            tokio::time::Instant::now() < deadline,
            "pending seed not purged"
        );
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    let expired = client
        .call_with_private(IpcRequest::TotpEnrollmentQr {
            enrollment_id: started.0.clone(),
            nonce: started.1.clone(),
        })
        .await
        .expect_err("expired pending seed");
    assert_eq!(expired.code, "AUTH_DENIED");

    // Disconnect purges a still-live pending seed for that connection.
    let started2 = match client
        .call(IpcRequest::TotpInit {
            name: "work".into(),
            issuer: None,
            account: None,
        })
        .await
        .expect("init2")
    {
        IpcResult::TotpEnrollmentStarted {
            enrollment_id,
            nonce,
            ..
        } => (enrollment_id, nonce),
        other => panic!("unexpected init: {other:?}"),
    };
    assert_eq!(engine.pending_totp_enrollments(), 1);
    drop(client);
    let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    while engine.pending_totp_enrollments() != 0 {
        assert!(
            tokio::time::Instant::now() < deadline,
            "connection purge missed"
        );
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    let mut fresh = wait_for_ready(&env.paths, Duration::from_secs(3))
        .await
        .expect("fresh client");
    let gone = fresh
        .call_with_private(IpcRequest::TotpEnrollmentQr {
            enrollment_id: started2.0,
            nonce: started2.1,
        })
        .await
        .expect_err("disconnected pending seed");
    assert_eq!(gone.code, "AUTH_DENIED");
    cancel.cancel();
    let _ = handle.await;
}
