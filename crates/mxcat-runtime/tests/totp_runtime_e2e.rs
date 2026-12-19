// SPDX-FileCopyrightText: 2026 mxcat contributors
// SPDX-License-Identifier: MPL-2.0

#![cfg(feature = "totp-v1")]

mod engine_common;

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::time::Duration;

use engine_common::*;
use mxcat_runtime::{
    ConnectRequest, DaemonConfig, DaemonError, DaemonExitReport, IpcClient, IpcEvent, IpcRequest,
    IpcResult, ListenRequest, ListenerModeWire, ProfilePaths, ProfileStateStore, RuntimeEngine,
    SecretKeyProvider, SecretText, StateStore, SuspendAwareClock, UnlockablePassphraseKeyProvider,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;
use totp_rs::{Algorithm, Builder, Secret};

const PASSPHRASE: &str = "e2e-test-passphrase-not-a-secret";
const BASE_UNIX: u64 = 1_700_000_010;

#[derive(Clone)]
struct WallClock(Arc<AtomicU64>);

impl WallClock {
    fn new(unix_secs: u64) -> Self {
        Self(Arc::new(AtomicU64::new(unix_secs * 1000)))
    }
    fn advance_secs(&self, secs: u64) {
        self.0.fetch_add(secs * 1000, Ordering::SeqCst);
    }
}

impl mxcat_matrix::Clock for WallClock {
    fn now_ms(&self) -> u64 {
        self.0.load(Ordering::SeqCst)
    }
}

#[derive(Clone)]
struct MonoClock {
    base: Arc<AtomicU64>,
    origin: std::time::Instant,
}

impl MonoClock {
    fn new(secs: u64) -> Self {
        Self {
            base: Arc::new(AtomicU64::new(secs * 1000)),
            origin: std::time::Instant::now(),
        }
    }
    fn advance_secs(&self, secs: u64) {
        self.base.fetch_add(secs * 1000, Ordering::SeqCst);
    }
}

impl SuspendAwareClock for MonoClock {
    fn now_millis(&self) -> u64 {
        self.base.load(Ordering::SeqCst)
            + u64::try_from(self.origin.elapsed().as_millis()).unwrap_or(0)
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
    let width = lines[0].chars().count();
    let mut bitmap = vec![vec![false; width]; lines.len() * 2];
    for (row, line) in lines.iter().enumerate() {
        for (col, ch) in line.chars().enumerate() {
            let (top, bot) = match ch {
                ' ' => (false, false),
                '\u{2584}' => (false, true),
                '\u{2580}' => (true, false),
                '\u{2588}' => (true, true),
                other => panic!("unexpected glyph {other:?}"),
            };
            bitmap[row * 2][col] = top;
            bitmap[row * 2 + 1][col] = bot;
        }
    }
    let mut image =
        rqrr::PreparedImage::prepare_from_bitmap(width, lines.len() * 2, |x, y| bitmap[y][x]);
    let grids = image.detect_grids();
    assert_eq!(grids.len(), 1);
    grids[0].decode().expect("decode").1
}

fn secret_from_uri(uri: &str) -> [u8; 20] {
    let secret = uri
        .split("secret=")
        .nth(1)
        .and_then(|rest| rest.split('&').next())
        .expect("secret");
    data_encoding::BASE32_NOPAD
        .decode(secret.as_bytes())
        .expect("base32")
        .try_into()
        .expect("seed")
}

fn store_with_credentials(
    paths: &ProfilePaths,
    credentials: mxcat_runtime::StoredCredentials,
    approvals: mxcat_runtime::ApprovalState,
) -> Arc<dyn StateStore> {
    let provider = Arc::new(UnlockablePassphraseKeyProvider::with_iterations(500));
    provider.unlock(PASSPHRASE).expect("fixture unlock");
    let store = ProfileStateStore::open(paths, provider).expect("store");
    store.save_credentials(&credentials).expect("credentials");
    store.save_approvals(&approvals).expect("approvals");
    Arc::new(store)
}

async fn wait_for_totp_challenge(
    client: &mut IpcClient,
    timeout: Duration,
) -> (String, String, String, u64) {
    let deadline = tokio::time::Instant::now() + timeout;
    loop {
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        assert!(!remaining.is_zero(), "timed out waiting for TOTP challenge");
        match tokio::time::timeout(remaining, client.next_event()).await {
            Ok(Ok(IpcEvent::TotpChallenge {
                job,
                service,
                nonce,
                remaining_ms,
                ..
            })) => return (job, service, nonce, remaining_ms),
            Ok(Ok(IpcEvent::JobEnded {
                job,
                error: Some(error),
                ..
            })) => {
                panic!("job {job} ended before TOTP challenge: {error:?}")
            }
            Ok(Ok(_)) => {}
            Ok(Err(error)) => panic!("event error: {error}"),
            Err(_) => panic!("timed out waiting for TOTP challenge"),
        }
    }
}

async fn fetch_private_qr(client: &mut IpcClient, enrollment_id: &str, nonce: &str) -> String {
    let (result, private) = client
        .call_with_private(IpcRequest::TotpEnrollmentQr {
            enrollment_id: enrollment_id.to_owned(),
            nonce: nonce.to_owned(),
        })
        .await
        .expect("private qr");
    assert!(matches!(result, IpcResult::TotpEnrollmentQr { .. }));
    assert!(
        !serde_json::to_string(&result)
            .unwrap()
            .contains("otpauth://")
    );
    private
        .expect("private frame")
        .payload()
        .expose()
        .to_owned()
}

struct Pair {
    env: EngineEnv,
    hub: Arc<LoopbackHub>,
    wall: WallClock,
    mono: MonoClock,
    listener: IpcClient,
    connector: IpcClient,
    listener_cancel: CancellationToken,
    connector_cancel: CancellationToken,
    listener_handle: JoinHandle<Result<DaemonExitReport, DaemonError>>,
    connector_handle: JoinHandle<Result<DaemonExitReport, DaemonError>>,
    seed: [u8; 20],
}

impl Pair {
    async fn new(label: &str) -> Self {
        let env = EngineEnv::new(label);
        let hub = LoopbackHub::new();
        let listener_key = "curve-key-LISTENER1";
        let connector_key = "curve-key-CONNECTOR1";
        hub.add_device(
            "@alice:example.org",
            "LISTENER1",
            listener_key,
            Some("work"),
            true,
        );
        hub.add_device(
            "@alice:example.org",
            "CONNECTOR1",
            connector_key,
            Some("home"),
            true,
        );
        let listener_fp = key_fingerprint(listener_key);
        let connector_fp = key_fingerprint(connector_key);
        let listener_paths = env.paths("listener");
        let connector_paths = env.paths("connector");
        let listener_store = store_with_credentials(
            &listener_paths,
            credentials_for("@alice:example.org", "LISTENER1"),
            approvals_for(&[("CONNECTOR1", &connector_fp)]),
        );
        let connector_store = store_with_credentials(
            &connector_paths,
            credentials_for("@alice:example.org", "CONNECTOR1"),
            approvals_for(&[("LISTENER1", &listener_fp)]),
        );
        let wall = WallClock::new(BASE_UNIX);
        let mono = MonoClock::new(1_000);
        let listener_engine = Arc::new(RuntimeEngine::with_backends_and_clocks(
            LoopbackBackend::new(
                hub.clone(),
                loopback_identity("@alice:example.org", "LISTENER1", listener_key),
            ),
            LoopbackRtcBackend::new(hub.clone(), "LISTENER1"),
            Arc::new(wall.clone()),
            Arc::new(mono.clone()),
        ));
        let connector_engine = Arc::new(RuntimeEngine::with_backends_and_clocks(
            LoopbackBackend::new(
                hub.clone(),
                loopback_identity("@alice:example.org", "CONNECTOR1", connector_key),
            ),
            LoopbackRtcBackend::new(hub.clone(), "CONNECTOR1"),
            Arc::new(wall.clone()),
            Arc::new(mono.clone()),
        ));
        let listener_cancel = CancellationToken::new();
        let connector_cancel = CancellationToken::new();
        let listener_handle = spawn_engine_daemon(
            DaemonConfig::new(listener_paths.clone()).unwrap(),
            listener_engine,
            listener_store,
            listener_cancel.clone(),
        )
        .await;
        let connector_handle = spawn_engine_daemon(
            DaemonConfig::new(connector_paths.clone()).unwrap(),
            connector_engine,
            connector_store,
            connector_cancel.clone(),
        )
        .await;
        let mut listener = ready_client(&listener_paths).await;
        let connector = ready_client(&connector_paths).await;
        listener
            .call(IpcRequest::Unlock {
                passphrase: SecretText::new(PASSPHRASE),
            })
            .await
            .expect("unlock");
        let started = match listener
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
        let qr = fetch_private_qr(&mut listener, &started.0, &started.1).await;
        let seed = secret_from_uri(&decode_terminal_qr(&qr));
        listener
            .call(IpcRequest::TotpInitConfirm {
                enrollment_id: started.0,
                nonce: started.1,
                code: SecretText::new(code_for(seed, BASE_UNIX)),
            })
            .await
            .expect("confirm");
        listener
            .call(IpcRequest::TotpBind {
                service: "foo".into(),
                factor: "work".into(),
                reauth: Some(SecretText::new(PASSPHRASE)),
            })
            .await
            .expect("bind");
        Self {
            env,
            hub,
            wall,
            mono,
            listener,
            connector,
            listener_cancel,
            connector_cancel,
            listener_handle,
            connector_handle,
            seed,
        }
    }

    fn advance(&self, secs: u64) {
        self.wall.advance_secs(secs);
        self.mono.advance_secs(secs);
    }

    fn ice() -> mxcat_runtime::IcePolicyWire {
        mxcat_runtime::IcePolicyWire {
            stun: Vec::new(),
            no_stun: true,
            turn: mxcat_runtime::TurnModeWire::Off,
            relay_only: false,
            ip_family: mxcat_runtime::IpFamilyWire::Auto,
            network_consent: false,
        }
    }

    async fn start_listener(&mut self, target_port: u16) -> String {
        let request = ListenRequest {
            name: "foo".into(),
            target: format!("127.0.0.1:{target_port}"),
            mode: ListenerModeWire::Multi,
            max_clients: Some(4),
            heartbeat_ms: 100,
            timeout_ms: 500,
            handshake_timeout_ms: 2_000,
            ice: Self::ice(),
        };
        listener_start(&mut self.listener, request).await
    }

    async fn start_connect(&mut self, bind_port: u16) -> Result<String, mxcat_runtime::IpcError> {
        let request = ConnectRequest {
            name: "foo".into(),
            bind: Some(format!("127.0.0.1:{bind_port}")),
            interface: None,
            port: None,
            allow_from: Vec::new(),
            device: Some("LISTENER1".into()),
            wait_ms: 2_000,
            discovery_timeout_ms: 1_000,
            ice: Self::ice(),
        };
        match self
            .connector
            .call(IpcRequest::ConnectTotp {
                job: request,
                stdin: true,
            })
            .await?
        {
            IpcResult::JobAccepted { job, .. } => Ok(job),
            other => panic!("unexpected connect: {other:?}"),
        }
    }

    async fn finish(self) {
        self.listener_cancel.cancel();
        self.connector_cancel.cancel();
        let _ = self.listener_handle.await.expect("listener join");
        let _ = self.connector_handle.await.expect("connector join");
        let _ = &self.env;
    }
}

async fn listener_start(client: &mut IpcClient, request: ListenRequest) -> String {
    match client
        .call(IpcRequest::ListenTotp {
            job: request,
            factor: Some("work".into()),
        })
        .await
        .expect("listen")
    {
        IpcResult::JobAccepted { job, .. } => {
            let _ = wait_for_job_state(client, "listening").await;
            job
        }
        other => panic!("unexpected listen: {other:?}"),
    }
}

async fn no_local_listener(port: u16) {
    for _ in 0..20 {
        match tokio::net::TcpStream::connect(("127.0.0.1", port)).await {
            Ok(_) => tokio::time::sleep(Duration::from_millis(25)).await,
            Err(_) => return,
        }
    }
    panic!("connector local TCP listener opened on {port}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn totp_timeout_late_approval_denied_without_tcp() {
    let mut pair = Pair::new("timeout").await;
    let target = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let target_port = target.local_addr().unwrap().port();
    let accepted = Arc::new(AtomicUsize::new(0));
    let counter = accepted.clone();
    let target_task = tokio::spawn(async move {
        while let Ok((mut stream, _)) = target.accept().await {
            counter.fetch_add(1, Ordering::SeqCst);
            tokio::spawn(async move {
                let mut buf = [0u8; 64];
                while let Ok(n) = stream.read(&mut buf).await {
                    if n == 0 || stream.write_all(&buf[..n]).await.is_err() {
                        break;
                    }
                }
            });
        }
    });
    let _listener_job = pair.start_listener(target_port).await;
    let bind_port = free_loopback_port().await;
    let connect_job = pair.start_connect(bind_port).await.expect("connect");
    let (job, _service, nonce, _remaining) =
        wait_for_totp_challenge(&mut pair.connector, Duration::from_secs(5)).await;
    assert_eq!(job, connect_job);
    // Advance both clocks past the 60s absolute authorization deadline.
    pair.advance(61);
    let ended = wait_for_job_ended(&mut pair.connector, &connect_job, Duration::from_secs(5))
        .await
        .expect("job ended after deadline");
    assert_eq!(ended.code, "AUTH_DENIED");
    assert!(
        !ended.message.to_lowercase().contains("reveal")
            && !ended.message.to_lowercase().contains("code"),
        "generic denial message expected: {ended:?}"
    );
    let late = pair
        .connector
        .call(IpcRequest::TotpRespond {
            job: connect_job,
            nonce,
            code: SecretText::new(code_for(pair.seed, BASE_UNIX + 30)),
        })
        .await
        .expect_err("late approval must fail");
    assert_eq!(late.code, "AUTH_DENIED");
    assert_eq!(accepted.load(Ordering::SeqCst), 0, "no TCP before READY");
    no_local_listener(bind_port).await;
    target_task.abort();
    pair.finish().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn totp_three_attempts_exhausted_sends_generic_denied() {
    let mut pair = Pair::new("attempts").await;
    let target = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let target_port = target.local_addr().unwrap().port();
    let _listener_job = pair.start_listener(target_port).await;
    let bind_port = free_loopback_port().await;
    let connect_job = pair.start_connect(bind_port).await.expect("connect");
    let (_, _, nonce1, _) =
        wait_for_totp_challenge(&mut pair.connector, Duration::from_secs(5)).await;
    let real = code_for(pair.seed, BASE_UNIX + 30);
    let wrong = if real == "000000" { "999999" } else { "000000" };
    let mut nonce = nonce1;
    for attempt in 0..3 {
        pair.connector
            .call(IpcRequest::TotpRespond {
                job: connect_job.clone(),
                nonce: nonce.clone(),
                code: SecretText::new(wrong),
            })
            .await
            .expect("respond wrong");
        if attempt < 2 {
            let (_, _, next, _) =
                wait_for_totp_challenge(&mut pair.connector, Duration::from_secs(5)).await;
            assert_ne!(next, nonce);
            nonce = next;
        }
    }
    let ended = wait_for_job_ended(&mut pair.connector, &connect_job, Duration::from_secs(5))
        .await
        .expect("attempt exhaustion ends session");
    assert_eq!(ended.code, "AUTH_DENIED");
    assert_eq!(ended.message, "TOTP authentication denied");
    assert!(!ended.message.contains("attempt"));
    no_local_listener(bind_port).await;
    let _ = target_port;
    pair.finish().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn totp_delivery_failure_keeps_code_consumed() {
    let mut pair = Pair::new("delivery").await;
    let target = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let target_port = target.local_addr().unwrap().port();
    let _listener_job = pair.start_listener(target_port).await;
    pair.advance(30);
    let good = code_for(pair.seed, BASE_UNIX + 30);
    pair.hub.set_drop_ready_control("LISTENER1", true);
    let bind_port = free_loopback_port().await;
    let connect_job = pair.start_connect(bind_port).await.expect("connect");
    let (_, _, nonce, _) =
        wait_for_totp_challenge(&mut pair.connector, Duration::from_secs(5)).await;
    pair.connector
        .call(IpcRequest::TotpRespond {
            job: connect_job.clone(),
            nonce,
            code: SecretText::new(good.clone()),
        })
        .await
        .expect("respond correct");
    // READY is dropped on the listener side; the code was already consumed.
    tokio::time::sleep(Duration::from_millis(150)).await;
    pair.connector
        .call(IpcRequest::Stop {
            selector: mxcat_runtime::StopSelectorWire::Job {
                job: connect_job.clone(),
            },
        })
        .await
        .expect("stop first");
    pair.hub.set_drop_ready_control("LISTENER1", false);
    let bind_port2 = free_loopback_port().await;
    let connect_job2 = pair.start_connect(bind_port2).await.expect("connect2");
    let (_, _, nonce2, _) =
        wait_for_totp_challenge(&mut pair.connector, Duration::from_secs(5)).await;
    pair.connector
        .call(IpcRequest::TotpRespond {
            job: connect_job2.clone(),
            nonce: nonce2.clone(),
            code: SecretText::new(good),
        })
        .await
        .expect("replay respond");
    // Replay is rejected and a fresh challenge is issued, never READY.
    let (job3, _, nonce3, _) =
        wait_for_totp_challenge(&mut pair.connector, Duration::from_secs(5)).await;
    assert_eq!(job3, connect_job2);
    assert_ne!(nonce3, nonce2);
    no_local_listener(bind_port).await;
    no_local_listener(bind_port2).await;
    pair.finish().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn totp_forged_ready_before_challenge_rejected() {
    let mut pair = Pair::new("forged-ready").await;
    let target = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let target_port = target.local_addr().unwrap().port();
    let _listener_job = pair.start_listener(target_port).await;
    pair.hub.set_forge_ready_before_totp("CONNECTOR1", true);
    let bind_port = free_loopback_port().await;
    let connect_job = pair.start_connect(bind_port).await.expect("connect");
    let ended = wait_for_job_ended(&mut pair.connector, &connect_job, Duration::from_secs(5))
        .await
        .expect("forged READY rejected");
    assert!(
        ended.code == "AUTH_DENIED" || ended.code == "NEGOTIATION_FAILED",
        "unexpected error: {ended:?}"
    );
    pair.hub.set_forge_ready_before_totp("CONNECTOR1", false);
    no_local_listener(bind_port).await;
    pair.finish().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn totp_active_session_invalidated_by_rotation_and_revoke() {
    let mut pair = Pair::new("invalidate").await;
    let target = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let target_port = target.local_addr().unwrap().port();
    let _listener_job = pair.start_listener(target_port).await;
    pair.advance(30);
    let bind_port = free_loopback_port().await;
    let connect_job = pair.start_connect(bind_port).await.expect("connect");
    let (_, _, nonce, _) =
        wait_for_totp_challenge(&mut pair.connector, Duration::from_secs(5)).await;
    pair.connector
        .call(IpcRequest::TotpRespond {
            job: connect_job.clone(),
            nonce,
            code: SecretText::new(code_for(pair.seed, BASE_UNIX + 30)),
        })
        .await
        .expect("respond");
    let _ = wait_for_ready_event(&mut pair.connector, "connect").await;

    // Normal rotation requires the current code and invalidates live sessions.
    pair.advance(30);
    let current_code = code_for(pair.seed, BASE_UNIX + 60);
    let started = match pair
        .listener
        .call(IpcRequest::TotpRotateBegin {
            name: "work".into(),
            issuer: None,
            account: None,
            current_code: Some(SecretText::new(current_code)),
            recovery: false,
            confirm_recovery: false,
            reauth: Some(SecretText::new(PASSPHRASE)),
        })
        .await
        .expect("normal rotate begin")
    {
        IpcResult::TotpEnrollmentStarted {
            enrollment_id,
            nonce,
            warning,
            ..
        } => {
            assert!(warning.is_none());
            (enrollment_id, nonce)
        }
        other => panic!("unexpected rotate: {other:?}"),
    };
    let qr = fetch_private_qr(&mut pair.listener, &started.0, &started.1).await;
    let new_seed = secret_from_uri(&decode_terminal_qr(&qr));
    pair.listener
        .call(IpcRequest::TotpRotateConfirm {
            enrollment_id: started.0,
            nonce: started.1,
            code: SecretText::new(code_for(new_seed, BASE_UNIX + 60)),
        })
        .await
        .expect("rotate confirm");
    let ended = wait_for_job_ended(&mut pair.connector, &connect_job, Duration::from_secs(5))
        .await
        .expect("rotation closes active session");
    assert_eq!(ended.code, "NEGOTIATION_FAILED");

    // Reconnect with the rotated secret, then revoke the peer mid-session.
    pair.advance(30);
    let bind_port2 = free_loopback_port().await;
    let connect_job2 = pair.start_connect(bind_port2).await.expect("connect2");
    let (_, _, nonce2, _) =
        wait_for_totp_challenge(&mut pair.connector, Duration::from_secs(5)).await;
    pair.connector
        .call(IpcRequest::TotpRespond {
            job: connect_job2.clone(),
            nonce: nonce2,
            code: SecretText::new(code_for(new_seed, BASE_UNIX + 90)),
        })
        .await
        .expect("respond2");
    let _ = wait_for_ready_event(&mut pair.connector, "connect").await;
    pair.listener
        .call(IpcRequest::Revoke {
            device: "CONNECTOR1".into(),
        })
        .await
        .expect("revoke");
    let ended2 = wait_for_job_ended(&mut pair.connector, &connect_job2, Duration::from_secs(5))
        .await
        .expect("revoke closes active session");
    assert!(
        ended2.code == "AUTH_DENIED"
            || ended2.code == "NEGOTIATION_FAILED"
            || ended2.code == "TERMINAL_FAILURE",
        "unexpected revoke error: {ended2:?}"
    );
    pair.finish().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn totp_lock_closes_active_session_and_locks_vault() {
    let mut pair = Pair::new("lock-active").await;
    let target = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let target_port = target.local_addr().unwrap().port();
    let _listener_job = pair.start_listener(target_port).await;
    pair.advance(30);
    let bind_port = free_loopback_port().await;
    let connect_job = pair.start_connect(bind_port).await.expect("connect");
    let (_, _, nonce, _) =
        wait_for_totp_challenge(&mut pair.connector, Duration::from_secs(5)).await;
    pair.connector
        .call(IpcRequest::TotpRespond {
            job: connect_job.clone(),
            nonce,
            code: SecretText::new(code_for(pair.seed, BASE_UNIX + 30)),
        })
        .await
        .expect("respond");
    let _ = wait_for_ready_event(&mut pair.connector, "connect").await;
    pair.listener.call(IpcRequest::Lock).await.expect("lock");
    let ended = wait_for_job_ended(&mut pair.connector, &connect_job, Duration::from_secs(5))
        .await
        .expect("lock closes active session");
    assert!(!ended.code.is_empty());
    match pair
        .listener
        .call(IpcRequest::TotpList)
        .await
        .expect("list")
    {
        IpcResult::TotpList { vault_state, .. } => assert_eq!(vault_state, "locked"),
        other => panic!("unexpected list: {other:?}"),
    }
    pair.finish().await;
}
