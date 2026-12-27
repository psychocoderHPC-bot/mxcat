// SPDX-FileCopyrightText: 2026 mxcat contributors
// SPDX-License-Identifier: MPL-2.0

#![cfg(feature = "totp-v1")]

mod engine_common;

use std::fs;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::time::Duration;

use engine_common::*;
use mxcat_runtime::{
    ConnectRequest, DaemonConfig, DaemonError, DaemonExitReport, IpcClient, IpcEvent, IpcRequest,
    IpcResult, ListenRequest, ListenerModeWire, ProfilePaths, ProfileStateStore, RuntimeEngine,
    SecretKeyProvider, SecretText, StateStore, SuspendAwareClock, TotpRuntimeError, TotpService,
    UnlockablePassphraseKeyProvider,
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
    listener_store: Arc<ControlledStore>,
    listener_engine: Arc<RuntimeEngine>,
    hub: Arc<LoopbackHub>,
    wall: WallClock,
    listener_mono: MonoClock,
    connector_mono: MonoClock,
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
        let listener_store = ControlledStore::new(store_with_credentials(
            &listener_paths,
            credentials_for("@alice:example.org", "LISTENER1"),
            approvals_for(&[("CONNECTOR1", &connector_fp)]),
        ));
        let connector_store = store_with_credentials(
            &connector_paths,
            credentials_for("@alice:example.org", "CONNECTOR1"),
            approvals_for(&[("LISTENER1", &listener_fp)]),
        );
        let wall = WallClock::new(BASE_UNIX);
        let listener_mono = MonoClock::new(1_000);
        let connector_mono = MonoClock::new(1_000);
        let listener_engine = Arc::new(RuntimeEngine::with_backends_and_clocks(
            LoopbackBackend::new(
                hub.clone(),
                loopback_identity("@alice:example.org", "LISTENER1", listener_key),
            ),
            LoopbackRtcBackend::new(hub.clone(), "LISTENER1"),
            Arc::new(wall.clone()),
            Arc::new(listener_mono.clone()),
        ));
        let connector_engine = Arc::new(RuntimeEngine::with_backends_and_clocks(
            LoopbackBackend::new(
                hub.clone(),
                loopback_identity("@alice:example.org", "CONNECTOR1", connector_key),
            ),
            LoopbackRtcBackend::new(hub.clone(), "CONNECTOR1"),
            Arc::new(wall.clone()),
            Arc::new(connector_mono.clone()),
        ));
        let listener_cancel = CancellationToken::new();
        let connector_cancel = CancellationToken::new();
        let listener_handle = spawn_engine_daemon(
            DaemonConfig::new(listener_paths.clone()).unwrap(),
            listener_engine.clone(),
            listener_store.clone(),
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
            listener_store,
            listener_engine,
            hub,
            wall,
            listener_mono,
            connector_mono,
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
        self.listener_mono.advance_secs(secs);
        self.connector_mono.advance_secs(secs);
    }

    fn advance_listener_monotonic(&self, secs: u64) {
        self.listener_mono.advance_secs(secs);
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
async fn loopback_test_port_allocator_avoids_ephemeral_port_race() {
    let ephemeral = std::fs::read_to_string("/proc/sys/net/ipv4/ip_local_port_range")
        .ok()
        .and_then(|raw| {
            let mut fields = raw.split_whitespace();
            let low: u16 = fields.next()?.parse().ok()?;
            let high: u16 = fields.next()?.parse().ok()?;
            Some((low, high))
        });
    // Hold ephemeral listeners so the kernel keeps allocating from that range
    // while the allocator hands out ports that must survive the same window.
    let mut held_ephemeral = Vec::new();
    for _ in 0..64 {
        held_ephemeral.push(TcpListener::bind("127.0.0.1:0").await.unwrap());
    }
    let mut seen = std::collections::HashSet::new();
    for _ in 0..128 {
        let port = free_loopback_port().await;
        assert!(
            seen.insert(port),
            "allocator returned duplicate loopback port {port}"
        );
        if let Some((low, high)) = ephemeral {
            assert!(
                !(low..=high).contains(&port),
                "allocator returned ephemeral port {port} inside {low}..={high}"
            );
        }
        tokio::task::yield_now().await;
        let listener = TcpListener::bind(("127.0.0.1", port))
            .await
            .unwrap_or_else(|error| {
                panic!("allocated loopback port {port} was claimed before use: {error}")
            });
        drop(listener);
    }
    drop(held_ephemeral);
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
    pair.finish().await;
}

fn latest_session_ids(hub: &LoopbackHub) -> (mxcat_core::SessionId, mxcat_core::AttemptId) {
    for (_, _, message) in hub.sent_protocol().iter().rev() {
        if let (Some(session), Some(attempt)) = (&message.session, &message.attempt) {
            return (
                mxcat_runtime::engine::proto::core_session_id(session).expect("session id"),
                mxcat_runtime::engine::proto::core_attempt_id(attempt).expect("attempt id"),
            );
        }
    }
    panic!("no established session signaling message found");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn totp_denial_with_full_listener_command_queue_sends_auth_denied() {
    let mut pair = Pair::new("denied-full-queue").await;
    // Keep the connector from sending automatic ICE_DONE so the listener
    // session accepts injected candidates for the same ICE batch.
    pair.hub.stall_local_ice_gathering("CONNECTOR1");
    let target = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let target_port = target.local_addr().unwrap().port();
    let _listener_job = pair.start_listener(target_port).await;
    let bind_port = free_loopback_port().await;
    let connect_job = pair.start_connect(bind_port).await.expect("connect");
    let (_, _, _nonce, _) =
        wait_for_totp_challenge(&mut pair.connector, Duration::from_secs(5)).await;

    let hub = Arc::clone(&pair.hub);
    let listener_engine = Arc::clone(&pair.listener_engine);
    let (session_id, attempt_id) = latest_session_ids(&hub);
    let service = mxcat_core::ServiceName::new("foo").expect("service");
    let baseline = listener_engine.protocol_events_processed();
    let candidate_gate = hub.block_next_remote_candidate("LISTENER1");
    let inject_ice = |index: u64| {
        let line = format!(
            "candidate:1 1 udp 2122260223 127.0.0.1 {} typ host",
            44000 + index
        );
        let message = mxcat_runtime::engine::proto::message_ice(
            "CONNECTOR1",
            &service,
            &session_id,
            &attempt_id,
            1,
            &line,
            mxcat_runtime::engine::proto::now_ms(),
        )
        .expect("ice message");
        hub.inject_protocol("CONNECTOR1", "LISTENER1", true, true, message);
    };
    inject_ice(1);
    assert!(
        candidate_gate.wait_entered(Duration::from_secs(3)).await,
        "listener driver never reached the blocked ICE candidate"
    );
    // The first candidate is being processed by the blocked driver; the next
    // 16 fill the bounded command queue exactly, and the remaining four
    // exercise the actor drop path.
    for index in 2..=21 {
        inject_ice(index);
    }
    wait_until(Duration::from_secs(5), || async {
        listener_engine.protocol_events_processed() >= baseline + 21
    })
    .await;

    // Expire only the listener's TOTP deadline while its driver is blocked
    // and the command queue is full. The Status request forces overdue timers
    // to run and finalize the denial before the blocked driver is released.
    pair.advance_listener_monotonic(61);
    let _ = pair
        .listener
        .call(IpcRequest::Status { job: None })
        .await
        .expect("listener status");
    candidate_gate.release();

    let ended = wait_for_job_ended(&mut pair.connector, &connect_job, Duration::from_secs(5))
        .await
        .expect("TOTP denial must end the connect job");
    assert_eq!(
        ended.code, "AUTH_DENIED",
        "denial under a full driver queue must send AUTH_DENIED before close: {ended:?}"
    );
    no_local_listener(bind_port).await;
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

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_lock_and_unlock_never_mix_key_state() {
    let pair = Pair::new("lock-unlock-race").await;
    let paths = pair.env.paths("listener");
    let mut lock_client = ready_client(&paths).await;
    let mut unlock_client = ready_client(&paths).await;

    // Hold Lock inside store.lock() and start Unlock while it is in flight.
    // Lock and Unlock share the lifecycle/credential lock so Unlock must wait
    // instead of interleaving store and TOTP key state.
    pair.listener_store.arm_block_next_store_lock();
    let lock_task = tokio::spawn(async move { lock_client.call(IpcRequest::Lock).await });
    let store = pair.listener_store.clone();
    let blocked = tokio::task::spawn_blocking(move || {
        store.wait_for_blocked_store_lock(Duration::from_secs(5))
    })
    .await
    .expect("wait task");
    assert!(blocked, "lock did not reach store lock");
    let unlock_task = tokio::spawn(async move {
        unlock_client
            .call(IpcRequest::Unlock {
                passphrase: SecretText::new(PASSPHRASE),
            })
            .await
    });
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert!(
        !unlock_task.is_finished(),
        "unlock interleaved with an in-flight lock"
    );
    pair.listener_store.release_blocked_store_lock();
    let locked = lock_task.await.expect("lock task").expect("lock succeeds");
    assert!(matches!(locked, IpcResult::Locked));
    let unlocked = unlock_task
        .await
        .expect("unlock task")
        .expect("unlock succeeds");
    assert!(matches!(unlocked, IpcResult::Unlocked { .. }));

    let mut verifier = ready_client(&paths).await;
    let store_locked = pair.listener_store.is_locked();
    let totp_state = match verifier.call(IpcRequest::TotpList).await.expect("list") {
        IpcResult::TotpList { vault_state, .. } => vault_state,
        other => panic!("unexpected list: {other:?}"),
    };
    assert_eq!(
        store_locked,
        totp_state == "locked",
        "store and TOTP key state diverged: store_locked={store_locked} totp={totp_state}"
    );
    assert!(!store_locked && totp_state == "unlocked");

    // A final Lock must leave neither store nor TOTP key material resident.
    let locked = verifier.call(IpcRequest::Lock).await.expect("final lock");
    assert!(matches!(locked, IpcResult::Locked));
    assert!(pair.listener_store.is_locked());
    match verifier
        .call(IpcRequest::TotpList)
        .await
        .expect("list after lock")
    {
        IpcResult::TotpList { vault_state, .. } => assert_eq!(vault_state, "locked"),
        other => panic!("unexpected list: {other:?}"),
    }
    pair.finish().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_lock_and_listener_start_are_serialized() {
    let pair = Pair::new("lock-start-race").await;
    let paths = pair.env.paths("listener");
    let mut lock_client = ready_client(&paths).await;
    let mut start_client = ready_client(&paths).await;
    let target = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let target_port = target.local_addr().unwrap().port();

    pair.listener_store.arm_block_next_store_lock();
    let lock_task = tokio::spawn(async move { lock_client.call(IpcRequest::Lock).await });
    let store = pair.listener_store.clone();
    let blocked = tokio::task::spawn_blocking(move || {
        store.wait_for_blocked_store_lock(Duration::from_secs(5))
    })
    .await
    .expect("wait task");
    assert!(blocked, "lock did not reach store lock");

    let request = ListenRequest {
        name: "race".into(),
        target: format!("127.0.0.1:{target_port}"),
        mode: ListenerModeWire::Multi,
        max_clients: Some(4),
        heartbeat_ms: 100,
        timeout_ms: 500,
        handshake_timeout_ms: 2_000,
        ice: Pair::ice(),
    };
    let job = match start_client
        .call(IpcRequest::Listen { job: request })
        .await
        .expect("listener request accepted before store lock")
    {
        IpcResult::JobAccepted { job, .. } => job,
        other => panic!("unexpected listen result: {other:?}"),
    };

    pair.listener_store.release_blocked_store_lock();
    let locked = lock_task.await.expect("lock task").expect("lock succeeds");
    assert!(matches!(locked, IpcResult::Locked));
    let ended = wait_for_job_ended(&mut start_client, &job, Duration::from_secs(5))
        .await
        .expect("start after lock must fail");
    assert_eq!(ended.code, "STORE_LOCKED");
    let status = start_client
        .call(IpcRequest::Status { job: None })
        .await
        .expect("status");
    let IpcResult::Status { jobs } = status else {
        panic!("unexpected status result");
    };
    assert!(
        jobs.iter().all(|job| job.state != "listening"),
        "lock left a started listener behind: {jobs:?}"
    );
    assert!(
        pair.listener_store.is_locked(),
        "lock must leave the profile store locked"
    );
    pair.finish().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn stop_does_not_overtake_start_waiting_on_lifecycle_lock() {
    let pair = Pair::new("stop-start-race").await;
    let paths = pair.env.paths("listener");
    let mut binder = ready_client(&paths).await;
    let mut starter = ready_client(&paths).await;
    let mut stopper = ready_client(&paths).await;

    // Pause TotpBind while it holds lifecycle_lock inside policy persistence.
    pair.listener_store.arm_block_next_service_policy_save();
    let mut bind = Box::pin(binder.call(IpcRequest::TotpBind {
        service: "bar".into(),
        factor: "work".into(),
        reauth: Some(SecretText::new(PASSPHRASE)),
    }));
    let early = tokio::time::timeout(Duration::from_millis(400), &mut bind).await;
    assert!(early.is_err(), "bind should pause in policy save");
    let store = pair.listener_store.clone();
    let blocked = tokio::task::spawn_blocking(move || {
        store.wait_for_blocked_service_policy_save(Duration::from_secs(5))
    })
    .await
    .expect("wait task");
    assert!(blocked, "bind did not reach policy save");

    let bind_port = free_loopback_port().await;
    let request = ConnectRequest {
        name: "foo".into(),
        bind: Some(format!("127.0.0.1:{bind_port}")),
        interface: None,
        port: None,
        allow_from: Vec::new(),
        device: Some("CONNECTOR1".into()),
        wait_ms: 2_000,
        discovery_timeout_ms: 1_000,
        ice: Pair::ice(),
    };
    let job = match starter
        .call(IpcRequest::Connect { job: request })
        .await
        .expect("connect accepted")
    {
        IpcResult::JobAccepted { job, .. } => job,
        other => panic!("unexpected connect response: {other:?}"),
    };
    let stop_job = job.clone();
    let stop_task = tokio::spawn(async move {
        stopper
            .call(IpcRequest::Stop {
                selector: mxcat_runtime::StopSelectorWire::Job { job: stop_job },
            })
            .await
    });
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert!(
        !stop_task.is_finished(),
        "Stop returned before the lifecycle lock was released"
    );
    pair.listener_store.release_blocked_service_policy_save();
    let bound = bind.await.expect("bind succeeds");
    assert!(matches!(bound, IpcResult::TotpBound { .. }));
    let stopped = stop_task.await.expect("stop join").expect("stop succeeds");
    assert!(matches!(stopped, IpcResult::Stopped { .. }));
    tokio::time::sleep(Duration::from_millis(100)).await;
    let discoveries = pair
        .hub
        .sent_protocol()
        .into_iter()
        .filter(|(from, to, message)| {
            from == "LISTENER1"
                && to == "CONNECTOR1"
                && message.kind == mxcat_protocol::MessageKind::Discover
        })
        .count();
    assert_eq!(
        discoveries, 0,
        "cancelled start must not send DISCOVER after Stop returned"
    );
    let status = starter
        .call(IpcRequest::Status { job: None })
        .await
        .expect("status");
    if let IpcResult::Status { jobs } = status {
        assert!(
            jobs.iter().all(|job| job.name != "foo"),
            "cancelled start must not leave a connect job: {jobs:?}"
        );
    }
    pair.finish().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn connector_with_stored_totp_policy_connects_to_totp_listener() {
    let mut pair = Pair::new("connector-totp-policy").await;
    pair.connector
        .call(IpcRequest::Unlock {
            passphrase: SecretText::new(PASSPHRASE),
        })
        .await
        .expect("unlock connector");
    let started = match pair
        .connector
        .call(IpcRequest::TotpInit {
            name: "work".into(),
            issuer: None,
            account: None,
        })
        .await
        .expect("connector init")
    {
        IpcResult::TotpEnrollmentStarted {
            enrollment_id,
            nonce,
            ..
        } => (enrollment_id, nonce),
        other => panic!("unexpected connector init: {other:?}"),
    };
    let qr = fetch_private_qr(&mut pair.connector, &started.0, &started.1).await;
    let connector_seed = secret_from_uri(&decode_terminal_qr(&qr));
    pair.connector
        .call(IpcRequest::TotpInitConfirm {
            enrollment_id: started.0,
            nonce: started.1,
            code: SecretText::new(code_for(connector_seed, BASE_UNIX)),
        })
        .await
        .expect("connector confirm");
    pair.connector
        .call(IpcRequest::TotpBind {
            service: "foo".into(),
            factor: "work".into(),
            reauth: Some(SecretText::new(PASSPHRASE)),
        })
        .await
        .expect("connector bind");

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
    pair.finish().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn bind_and_unbind_policy_save_failure_roll_back_atomically() {
    let mut pair = Pair::new("policy-rollback").await;
    // Failed bind policy save rolls back the vault binding and marker.
    pair.listener_store.set_fail_service_policy_save(true);
    let failed = pair
        .listener
        .call(IpcRequest::TotpBind {
            service: "bar".into(),
            factor: "work".into(),
            reauth: Some(SecretText::new(PASSPHRASE)),
        })
        .await
        .unwrap_err();
    assert_eq!(failed.code, "STORAGE_FAILURE");
    pair.listener_store.set_fail_service_policy_save(false);
    let policies = pair.listener_store.load_service_policies().unwrap();
    assert!(
        policies
            .policies
            .iter()
            .all(|record| record.service != "bar"),
        "failed bind must not persist a policy"
    );
    assert!(
        policies
            .policies
            .iter()
            .all(|record| record.service != "bar" || record.is_totp())
    );
    let rebind = pair
        .listener
        .call(IpcRequest::TotpBind {
            service: "bar".into(),
            factor: "work".into(),
            reauth: Some(SecretText::new(PASSPHRASE)),
        })
        .await
        .expect("bind after rollback");
    match rebind {
        IpcResult::TotpBound {
            policy_generation, ..
        } => assert_eq!(policy_generation, 1, "rollback removed the failed binding"),
        other => panic!("unexpected bind result: {other:?}"),
    }
    // Failed unbind policy save restores the previous binding and policy.
    pair.listener_store.set_fail_service_policy_save(true);
    let failed = pair
        .listener
        .call(IpcRequest::TotpUnbind {
            service: "foo".into(),
            reauth: Some(SecretText::new(PASSPHRASE)),
            confirmed: true,
        })
        .await
        .unwrap_err();
    assert_eq!(failed.code, "STORAGE_FAILURE");
    pair.listener_store.set_fail_service_policy_save(false);
    let policies = pair.listener_store.load_service_policies().unwrap();
    assert!(
        policies
            .policies
            .iter()
            .any(|record| record.service == "foo" && record.is_totp()),
        "failed unbind must keep the TOTP policy"
    );
    match pair
        .listener
        .call(IpcRequest::TotpList)
        .await
        .expect("list")
    {
        IpcResult::TotpList { bindings, .. } => {
            let foo = bindings
                .iter()
                .find(|binding| binding.service == "foo")
                .expect("foo binding restored");
            assert_eq!(foo.state, "bound");
            assert_eq!(foo.policy_generation, Some(1));
        }
        other => panic!("unexpected list: {other:?}"),
    }
    pair.listener
        .call(IpcRequest::TotpUnbind {
            service: "foo".into(),
            reauth: Some(SecretText::new(PASSPHRASE)),
            confirmed: true,
        })
        .await
        .expect("unbind after rollback");
    pair.finish().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn active_listener_refuses_bind_and_unbind_without_downgrade() {
    let mut pair = Pair::new("active-bind").await;
    let target = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let target_port = target.local_addr().unwrap().port();
    let _listener_job = pair.start_listener(target_port).await;
    for result in [
        pair.listener
            .call(IpcRequest::TotpBind {
                service: "foo".into(),
                factor: "work".into(),
                reauth: Some(SecretText::new(PASSPHRASE)),
            })
            .await,
        pair.listener
            .call(IpcRequest::TotpUnbind {
                service: "foo".into(),
                reauth: Some(SecretText::new(PASSPHRASE)),
                confirmed: true,
            })
            .await,
    ] {
        let error = result.expect_err("active service must refuse binding mutation");
        assert_eq!(error.code, "INVALID_REQUEST");
    }
    let policies = pair.listener_store.load_service_policies().unwrap();
    assert!(
        policies
            .policies
            .iter()
            .any(|record| record.service == "foo" && record.is_totp()),
        "active listener policy must remain TOTP"
    );
    // The listener remains usable and advertises TOTP: a connector still gets
    // the challenge rather than a device-v1 downgrade.
    let bind_port = free_loopback_port().await;
    let connect_job = pair.start_connect(bind_port).await.expect("connect");
    let (job, _, _, _) = wait_for_totp_challenge(&mut pair.connector, Duration::from_secs(5)).await;
    assert_eq!(job, connect_job);
    pair.finish().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn stored_totp_policy_rejects_device_v1_listen_and_connect() {
    let mut pair = Pair::new("policy-mismatch").await;
    let target = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let target_port = target.local_addr().unwrap().port();
    let request = ListenRequest {
        name: "foo".into(),
        target: format!("127.0.0.1:{target_port}"),
        mode: ListenerModeWire::Multi,
        max_clients: Some(4),
        heartbeat_ms: 100,
        timeout_ms: 500,
        handshake_timeout_ms: 2_000,
        ice: Pair::ice(),
    };
    let paths = pair.env.paths("listener");
    let policies_path = paths.profile_state_dir.join("policies.json");
    let original = fs::read(&policies_path).expect("policies before");
    // A device-v1 policy record alongside a live TOTP binding must fail closed.
    let mismatched = serde_json::json!({
        "schema_version": 1,
        "policies": [{
            "schema_version": 1,
            "service": "foo",
            "required_method": "device-v1",
            "require_verified_device": true
        }]
    });
    async fn assert_listen_fails_closed(client: &mut IpcClient, request: ListenRequest) -> String {
        let response = client
            .call(IpcRequest::Listen { job: request })
            .await
            .expect("listener request admitted");
        match response {
            IpcResult::JobAccepted { job, .. } => {
                let error = wait_for_job_ended(client, &job, Duration::from_secs(5))
                    .await
                    .expect("mismatched listener start must fail");
                error.code
            }
            other => panic!("unexpected listen response: {other:?}"),
        }
    }
    fs::write(&policies_path, serde_json::to_vec(&mismatched).unwrap()).expect("write policy");
    let code = assert_listen_fails_closed(&mut pair.listener, request.clone()).await;
    assert!(
        matches!(code.as_str(), "STORAGE_FAILURE" | "AUTH_UNSUPPORTED"),
        "unexpected error code: {code}"
    );
    // Missing policy with a live binding also fails closed.
    fs::remove_file(&policies_path).expect("remove policy");
    let code = assert_listen_fails_closed(&mut pair.listener, request).await;
    assert!(
        matches!(code.as_str(), "STORAGE_FAILURE" | "AUTH_UNSUPPORTED"),
        "unexpected error code: {code}"
    );
    fs::write(&policies_path, &original).expect("restore policy");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&policies_path, fs::Permissions::from_mode(0o600))
            .expect("policy mode");
    }
    // A plain Connect (without a TOTP response) must still receive the TOTP
    // challenge and never be admitted under device-v1.
    let _listener_job = pair.start_listener(target_port).await;
    let bind_port = free_loopback_port().await;
    let connect = pair
        .connector
        .call(IpcRequest::Connect {
            job: ConnectRequest {
                name: "foo".into(),
                bind: Some(format!("127.0.0.1:{bind_port}")),
                interface: None,
                port: None,
                allow_from: Vec::new(),
                device: Some("LISTENER1".into()),
                wait_ms: 2_000,
                discovery_timeout_ms: 1_000,
                ice: Pair::ice(),
            },
        })
        .await
        .expect("connect accepted");
    let job = match connect {
        IpcResult::JobAccepted { job, .. } => job,
        other => panic!("unexpected connect: {other:?}"),
    };
    let (challenge_job, service, _nonce, _remaining) =
        wait_for_totp_challenge(&mut pair.connector, Duration::from_secs(5)).await;
    assert_eq!(challenge_job, job);
    assert_eq!(service, "foo");
    no_local_listener(bind_port).await;
    let _ = pair
        .connector
        .call(IpcRequest::Stop {
            selector: mxcat_runtime::StopSelectorWire::Job { job },
        })
        .await;
    pair.finish().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn private_totp_response_is_bound_to_job_nonce_and_connection() {
    let mut pair = Pair::new("private-bind").await;
    let target = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let target_port = target.local_addr().unwrap().port();
    let _listener_job = pair.start_listener(target_port).await;
    pair.advance(30);
    let bind_port = free_loopback_port().await;
    let connect_job = pair.start_connect(bind_port).await.expect("connect");
    let (_, _, nonce, _) =
        wait_for_totp_challenge(&mut pair.connector, Duration::from_secs(5)).await;
    let code = SecretText::new(code_for(pair.seed, BASE_UNIX + 30));
    // Wrong job, wrong nonce and another connection are all rejected without
    // consuming the challenge or leaking the code.
    let wrong_job = pair
        .connector
        .call(IpcRequest::TotpRespond {
            job: "bogus".into(),
            nonce: nonce.clone(),
            code: code.clone(),
        })
        .await
        .unwrap_err();
    assert!(matches!(
        wrong_job.code.as_str(),
        "NOT_FOUND" | "AUTH_DENIED"
    ));
    assert!(!wrong_job.message.is_empty());
    let wrong_nonce = pair
        .connector
        .call(IpcRequest::TotpRespond {
            job: connect_job.clone(),
            nonce: "0".repeat(32),
            code: code.clone(),
        })
        .await
        .unwrap_err();
    assert_eq!(wrong_nonce.code, "AUTH_DENIED");
    let other_connection = pair
        .listener
        .call(IpcRequest::TotpRespond {
            job: connect_job.clone(),
            nonce: nonce.clone(),
            code: code.clone(),
        })
        .await
        .unwrap_err();
    assert_eq!(other_connection.code, "AUTH_DENIED");
    pair.connector
        .call(IpcRequest::TotpRespond {
            job: connect_job,
            nonce,
            code,
        })
        .await
        .expect("owner connection with job and nonce succeeds");
    let _ = wait_for_ready_event(&mut pair.connector, "connect").await;
    pair.finish().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn rotation_waits_for_authorization_grant_and_then_invalidates() {
    let mut pair = Pair::new("policy-race").await;
    let target = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let target_port = target.local_addr().unwrap().port();
    let _listener_job = pair.start_listener(target_port).await;
    pair.advance(30);
    // Stage an explicit recovery rotation; confirm will be driven concurrently
    // with a TOTP authorization response.
    let paths = pair.env.paths("listener");
    let mut rotate_client = ready_client(&paths).await;
    let started = match rotate_client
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
            ..
        } => (enrollment_id, nonce),
        other => panic!("unexpected rotate begin: {other:?}"),
    };
    let qr = fetch_private_qr(&mut rotate_client, &started.0, &started.1).await;
    let new_seed = secret_from_uri(&decode_terminal_qr(&qr));
    let new_code = SecretText::new(code_for(new_seed, BASE_UNIX + 30));
    let old_code = SecretText::new(code_for(pair.seed, BASE_UNIX + 30));
    let bind_port = free_loopback_port().await;
    let connect_job = pair.start_connect(bind_port).await.expect("connect");
    let (_, _, nonce, _) =
        wait_for_totp_challenge(&mut pair.connector, Duration::from_secs(5)).await;

    // Pause the actor's post-consume policy recheck inside the store.
    pair.listener_store.arm_block_next_service_policy_load();
    pair.connector
        .call(IpcRequest::TotpRespond {
            job: connect_job.clone(),
            nonce,
            code: old_code,
        })
        .await
        .expect("response queued to connector");
    let store = pair.listener_store.clone();
    let blocked = tokio::task::spawn_blocking(move || {
        store.wait_for_blocked_service_policy_load(Duration::from_secs(5))
    })
    .await
    .expect("wait task");
    assert!(blocked, "recheck did not reach the policy store");
    // Rotation must wait for the authorization policy lock and cannot commit
    // while the actor is between consume and grant/recheck. Run it in its own
    // task because the policy mutex blocks synchronously while held.
    let enrollment_id = started.0.clone();
    let rotate_nonce = started.1.clone();
    let rotate_task = tokio::spawn(async move {
        rotate_client
            .call(IpcRequest::TotpRotateConfirm {
                enrollment_id,
                nonce: rotate_nonce,
                code: new_code,
            })
            .await
    });
    // Avoid the Tokio timer driver while a worker is synchronously blocked on
    // the policy mutex; wait on the OS thread instead.
    std::thread::sleep(Duration::from_millis(250));
    assert!(
        !rotate_task.is_finished(),
        "rotation committed before authorization grant/recheck completed"
    );
    // While paused, the stored binding and policy are still TOTP.
    let policies = pair.listener_store.load_service_policies().unwrap();
    assert!(
        policies
            .policies
            .iter()
            .any(|record| record.service == "foo" && record.is_totp())
    );
    pair.listener_store.release_blocked_service_policy_load();
    let rotated = tokio::time::timeout(Duration::from_secs(5), rotate_task)
        .await
        .expect("rotate_task hung after release")
        .expect("rotation task")
        .expect("rotation completes after grant");
    assert!(matches!(rotated, IpcResult::TotpRotated { .. }));
    // The rotation policy-change notification invalidates the granted session.
    let ended = wait_for_job_ended(&mut pair.connector, &connect_job, Duration::from_secs(5))
        .await
        .expect("rotation closes granted session");
    assert!(
        matches!(
            ended.code.as_str(),
            "AUTH_DENIED" | "NEGOTIATION_FAILED" | "TERMINAL_FAILURE"
        ),
        "unexpected error: {ended:?}"
    );
    pair.finish().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_bind_and_listen_are_serialized_without_downgrade() {
    let pair = Pair::new("bind-listen-race").await;
    let paths = pair.env.paths("listener");
    let mut binder = ready_client(&paths).await;
    let mut starter = ready_client(&paths).await;
    let target = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let target_port = target.local_addr().unwrap().port();
    let request = ListenRequest {
        name: "bar".into(),
        target: format!("127.0.0.1:{target_port}"),
        mode: ListenerModeWire::Multi,
        max_clients: Some(4),
        heartbeat_ms: 100,
        timeout_ms: 500,
        handshake_timeout_ms: 2_000,
        ice: Pair::ice(),
    };
    // Pause bind while it holds the lifecycle lock inside the policy save.
    pair.listener_store.arm_block_next_service_policy_save();
    let mut bind = Box::pin(binder.call(IpcRequest::TotpBind {
        service: "bar".into(),
        factor: "work".into(),
        reauth: Some(SecretText::new(PASSPHRASE)),
    }));
    let early = tokio::time::timeout(Duration::from_millis(400), &mut bind).await;
    assert!(early.is_err(), "bind should pause in policy save");
    let store = pair.listener_store.clone();
    let blocked = tokio::task::spawn_blocking(move || {
        store.wait_for_blocked_service_policy_save(Duration::from_secs(5))
    })
    .await
    .expect("wait task");
    assert!(blocked, "bind did not reach policy save");
    // The daemon accepts the request but start resolution must wait on the
    // lifecycle lock instead of inserting a device-v1 listener while bind is
    // still in flight.
    let listen_result = starter
        .call(IpcRequest::Listen { job: request })
        .await
        .expect("listen request admitted");
    match &listen_result {
        IpcResult::JobAccepted { .. } => {}
        other => panic!("unexpected listen response: {other:?}"),
    }
    let status = starter
        .call(IpcRequest::Status { job: None })
        .await
        .expect("status");
    if let IpcResult::Status { jobs } = status {
        assert!(
            jobs.iter().all(|job| job.state != "listening"),
            "listener became active before the bind transaction completed"
        );
    }
    pair.listener_store.release_blocked_service_policy_save();
    bind.await.expect("bind succeeds");
    let listening_job = wait_for_job_state(&mut starter, "listening").await;
    assert!(!listening_job.is_empty());
    let policies = pair.listener_store.load_service_policies().unwrap();
    assert!(
        policies
            .policies
            .iter()
            .any(|record| record.service == "bar" && record.is_totp()),
        "serialized listener start must observe the TOTP policy, not device-v1"
    );
    // Stop the new listener and verify connector still challenges on TOTP.
    let _ = starter
        .call(IpcRequest::Stop {
            selector: mxcat_runtime::StopSelectorWire::Name { name: "bar".into() },
        })
        .await;
    pair.finish().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_unbind_and_listen_are_serialized_without_stale_totp_listener() {
    let pair = Pair::new("unbind-listen-race").await;
    let paths = pair.env.paths("listener");
    let mut unbinder = ready_client(&paths).await;
    let mut starter = ready_client(&paths).await;
    let target = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let target_port = target.local_addr().unwrap().port();
    let request = ListenRequest {
        name: "foo".into(),
        target: format!("127.0.0.1:{target_port}"),
        mode: ListenerModeWire::Multi,
        max_clients: Some(4),
        heartbeat_ms: 100,
        timeout_ms: 500,
        handshake_timeout_ms: 2_000,
        ice: Pair::ice(),
    };
    // Pause unbind while it holds the lifecycle lock inside the policy save.
    pair.listener_store.arm_block_next_service_policy_save();
    let mut unbind = Box::pin(unbinder.call(IpcRequest::TotpUnbind {
        service: "foo".into(),
        reauth: Some(SecretText::new(PASSPHRASE)),
        confirmed: true,
    }));
    let early = tokio::time::timeout(Duration::from_millis(400), &mut unbind).await;
    assert!(early.is_err(), "unbind should pause in policy save");
    let store = pair.listener_store.clone();
    let blocked = tokio::task::spawn_blocking(move || {
        store.wait_for_blocked_service_policy_save(Duration::from_secs(5))
    })
    .await
    .expect("wait task");
    assert!(blocked, "unbind did not reach policy save");
    let listen_result = starter
        .call(IpcRequest::Listen { job: request })
        .await
        .expect("listen request admitted");
    match &listen_result {
        IpcResult::JobAccepted { .. } => {}
        other => panic!("unexpected listen response: {other:?}"),
    }
    let status = starter
        .call(IpcRequest::Status { job: None })
        .await
        .expect("status");
    if let IpcResult::Status { jobs } = status {
        assert!(
            jobs.iter().all(|job| job.state != "listening"),
            "listener became active before the unbind transaction completed"
        );
    }
    pair.listener_store.release_blocked_service_policy_save();
    let unbound = unbind.await.expect("unbind succeeds");
    assert!(matches!(unbound, IpcResult::TotpUnbound { .. }));
    let listening_job = wait_for_job_state(&mut starter, "listening").await;
    assert!(!listening_job.is_empty());
    let policies = pair.listener_store.load_service_policies().unwrap();
    assert!(
        policies
            .policies
            .iter()
            .any(|record| record.service == "foo" && !record.is_totp()),
        "serialized listener start must observe the device-v1 policy after unbind"
    );
    let _ = starter
        .call(IpcRequest::Stop {
            selector: mxcat_runtime::StopSelectorWire::Name { name: "foo".into() },
        })
        .await;
    pair.finish().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn preexisting_device_v1_listener_refuses_bind_without_downgrade() {
    let mut pair = Pair::new("preexisting-device-listener").await;
    let target = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let target_port = target.local_addr().unwrap().port();
    let request = ListenRequest {
        name: "bar".into(),
        target: format!("127.0.0.1:{target_port}"),
        mode: ListenerModeWire::Multi,
        max_clients: Some(4),
        heartbeat_ms: 100,
        timeout_ms: 500,
        handshake_timeout_ms: 2_000,
        ice: Pair::ice(),
    };
    let accepted = pair
        .listener
        .call(IpcRequest::Listen { job: request })
        .await
        .expect("listen admitted");
    match accepted {
        IpcResult::JobAccepted { .. } => {}
        other => panic!("unexpected listen response: {other:?}"),
    }
    let _ = wait_for_job_state(&mut pair.listener, "listening").await;
    let error = pair
        .listener
        .call(IpcRequest::TotpBind {
            service: "bar".into(),
            factor: "work".into(),
            reauth: Some(SecretText::new(PASSPHRASE)),
        })
        .await
        .expect_err("active device-v1 listener must refuse bind");
    assert_eq!(error.code, "INVALID_REQUEST");
    let policies = pair.listener_store.load_service_policies().unwrap();
    assert!(
        policies
            .policies
            .iter()
            .all(|record| record.service != "bar" || !record.is_totp()),
        "failed bind must not install a TOTP policy for an active listener"
    );
    let _ = pair
        .listener
        .call(IpcRequest::Stop {
            selector: mxcat_runtime::StopSelectorWire::Name { name: "bar".into() },
        })
        .await;
    pair.finish().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn totp_recheck_rejects_changed_approval_fingerprint_between_begin_and_respond() {
    let mut pair = Pair::new("recheck-fingerprint").await;
    let target = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let target_port = target.local_addr().unwrap().port();
    let _listener_job = pair.start_listener(target_port).await;
    pair.advance(30);
    let bind_port = free_loopback_port().await;
    let connect_job = pair.start_connect(bind_port).await.expect("connect");
    let (_, _, nonce, _) =
        wait_for_totp_challenge(&mut pair.connector, Duration::from_secs(5)).await;

    let rotated_key = "curve-key-CONNECTOR1-rotated";
    let rotated_fp = key_fingerprint(rotated_key);
    pair.hub.set_device_key("CONNECTOR1", rotated_key, true);
    pair.listener
        .call(IpcRequest::Trust {
            device: "CONNECTOR1".into(),
        })
        .await
        .expect("re-approve same device id with rotated key");
    let approvals = pair.listener_store.load_approvals().expect("approvals");
    assert!(approvals.approved_devices.iter().any(|device| {
        device.device_id == "CONNECTOR1" && device.key_fingerprint == rotated_fp
    }));

    // Key rotation revokes the active peer session immediately on refresh, so
    // the prompt may already be gone before the response arrives. Accept either
    // an early scoped denial or the TOTP respond-time recheck denial.
    match pair
        .connector
        .call(IpcRequest::TotpRespond {
            job: connect_job.clone(),
            nonce,
            code: SecretText::new(code_for(pair.seed, BASE_UNIX + 30)),
        })
        .await
    {
        Ok(_) => {}
        Err(error) => assert_eq!(error.code, "AUTH_DENIED", "{error:?}"),
    }
    let ended = wait_for_job_ended(&mut pair.connector, &connect_job, Duration::from_secs(5))
        .await
        .expect("approval fingerprint change must deny the session");
    assert!(
        matches!(ended.code.as_str(), "AUTH_DENIED" | "NEGOTIATION_FAILED"),
        "unexpected error: {ended:?}"
    );
    no_local_listener(bind_port).await;
    pair.finish().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn totp_audit_save_failure_poisons_and_fails_closed() {
    let mut pair = Pair::new("audit-save-fail").await;
    let before = pair.listener_store.load_audit_log().unwrap().records.len();
    assert!(before >= 3, "fixture actions must be audited: {before}");
    pair.listener_store.set_fail_audit_save(true);
    let error = pair
        .listener
        .call(IpcRequest::TotpInit {
            name: "audit-fail".into(),
            issuer: None,
            account: None,
        })
        .await
        .expect_err("audit save failure must fail closed");
    assert_eq!(error.code, "STORAGE_FAILURE");
    assert!(
        pair.listener_store
            .approval_poison_reason()
            .expect("poison marker read")
            .is_some(),
        "audit save failure must persist a poison marker"
    );
    assert!(matches!(
        pair.listener_store.load_approvals(),
        Err(mxcat_runtime::StoreError::ApprovalStatePoisoned(_))
    ));
    assert_eq!(
        pair.listener_store.load_audit_log().unwrap().records.len(),
        before,
        "failed audit save must not reset or append the persisted log"
    );
    pair.listener_store.set_fail_audit_save(false);
    let error = pair
        .listener
        .call(IpcRequest::TotpInit {
            name: "after-poison".into(),
            issuer: None,
            account: None,
        })
        .await
        .expect_err("poisoned approval gate must reject later TOTP audit mutations");
    assert_eq!(error.code, "STORAGE_FAILURE");
    pair.finish().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn totp_recheck_rejects_changed_vault_binding_between_begin_and_respond() {
    let mut pair = Pair::new("recheck-binding").await;
    let target = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let target_port = target.local_addr().unwrap().port();
    let _listener_job = pair.start_listener(target_port).await;
    pair.advance(30);
    let bind_port = free_loopback_port().await;
    let connect_job = pair.start_connect(bind_port).await.expect("connect");
    let (_, _, nonce, _) =
        wait_for_totp_challenge(&mut pair.connector, Duration::from_secs(5)).await;

    let paths = pair.env.paths("listener");
    let second = TotpService::new(paths);
    second.unlock(PASSPHRASE).expect("second service unlock");
    let service_name = mxcat_core::ServiceName::new("foo").unwrap();
    let reauth = SecretText::new(PASSPHRASE);
    let (_, policy_generation) = second
        .bind_factor(&service_name, "work", Some(&reauth), 0)
        .expect("out-of-band rebind");
    assert_eq!(policy_generation, 2);

    pair.connector
        .call(IpcRequest::TotpRespond {
            job: connect_job.clone(),
            nonce,
            code: SecretText::new(code_for(pair.seed, BASE_UNIX + 30)),
        })
        .await
        .expect("respond");
    let ended = wait_for_job_ended(&mut pair.connector, &connect_job, Duration::from_secs(5))
        .await
        .expect("binding policy change must deny the session");
    assert!(
        matches!(ended.code.as_str(), "AUTH_DENIED" | "NEGOTIATION_FAILED"),
        "unexpected error: {ended:?}"
    );
    no_local_listener(bind_port).await;
    pair.finish().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn totp_audit_load_failure_poisons_and_preserves_history() {
    let mut pair = Pair::new("audit-load-fail").await;
    let before = pair.listener_store.load_audit_log().unwrap();
    assert!(before.records.len() >= 3);
    pair.listener_store.set_fail_audit_load(true);
    let error = pair
        .listener
        .call(IpcRequest::TotpInit {
            name: "audit-load-fail".into(),
            issuer: None,
            account: None,
        })
        .await
        .expect_err("audit load failure must fail closed");
    assert_eq!(error.code, "STORAGE_FAILURE");
    assert!(
        pair.listener_store
            .approval_poison_reason()
            .expect("poison marker read")
            .is_some(),
        "audit load failure must persist a poison marker"
    );
    assert!(matches!(
        pair.listener_store.load_approvals(),
        Err(mxcat_runtime::StoreError::ApprovalStatePoisoned(_))
    ));
    pair.listener_store.set_fail_audit_load(false);
    let after = pair.listener_store.load_audit_log().unwrap();
    assert_eq!(
        after.records, before.records,
        "failed load must not overwrite audit history"
    );
    pair.finish().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_totp_audit_writes_are_serialized_without_losing_records() {
    let pair = Pair::new("audit-race").await;
    let initial = pair.listener_store.load_audit_log().unwrap();
    assert!(initial.records.len() >= 3);
    pair.advance(30);
    let verify_code = SecretText::new(code_for(pair.seed, BASE_UNIX + 30));
    let paths = pair.env.paths("listener");
    pair.listener_store.arm_block_next_audit_save();
    let mut verify_client = ready_client(&paths).await;
    let mut bind_client = ready_client(&paths).await;
    let mut verify_task = tokio::spawn(async move {
        verify_client
            .call(IpcRequest::TotpVerify {
                name: "work".into(),
                code: verify_code,
            })
            .await
    });
    assert!(
        pair.listener_store
            .wait_for_blocked_audit_save(Duration::from_secs(5)),
        "first TOTP audit write did not reach persistence"
    );
    let bind_task = tokio::spawn(async move {
        bind_client
            .call(IpcRequest::TotpBind {
                service: "audit-race".into(),
                factor: "work".into(),
                reauth: Some(SecretText::new(PASSPHRASE)),
            })
            .await
    });
    assert!(
        pair.listener_engine
            .wait_for_approval_gate_waiter(Duration::from_secs(3))
            .await,
        "second TOTP audit write must queue on the shared approval gate"
    );
    assert!(
        !bind_task.is_finished(),
        "second audit mutation must not persist while the first holds the gate"
    );
    let early = tokio::time::timeout(Duration::from_millis(200), &mut verify_task).await;
    assert!(early.is_err(), "blocked audit save unexpectedly completed");
    pair.listener_store.release_blocked_audit_save();
    verify_task
        .await
        .expect("verify join")
        .expect("verify succeeds");
    bind_task.await.expect("bind join").expect("bind succeeds");
    let after = pair.listener_store.load_audit_log().unwrap();
    assert_eq!(
        after.records.len(),
        initial.records.len() + 2,
        "both serialized TOTP audit records and prior history must persist"
    );
    assert!(after.records.iter().any(|record| {
        record.requester_device.as_deref() == Some("totp:verify")
            && record.decision == mxcat_runtime::store::AuditDecision::Approved
    }));
    assert!(after.records.iter().any(|record| {
        record.requester_device.as_deref() == Some("totp:bind")
            && record.decision == mxcat_runtime::store::AuditDecision::Approved
    }));
    pair.finish().await;
}

async fn start_active_totp_session(pair: &mut Pair, target_port: u16) -> String {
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
    connect_job
}

async fn begin_totp_rotation_with(
    client: &mut IpcClient,
    seed: [u8; 20],
) -> (String, String, [u8; 20]) {
    let current_code = code_for(seed, BASE_UNIX + 60);
    let (enrollment_id, nonce) = match client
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
        .expect("rotate begin")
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
        other => panic!("unexpected rotate begin: {other:?}"),
    };
    let qr = fetch_private_qr(client, &enrollment_id, &nonce).await;
    let new_seed = secret_from_uri(&decode_terminal_qr(&qr));
    (enrollment_id, nonce, new_seed)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn totp_rotation_notifies_policy_change_before_audit_failure() {
    let mut pair = Pair::new("rotate-notify-audit-fail").await;
    let target = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let target_port = target.local_addr().unwrap().port();
    let connect_job = start_active_totp_session(&mut pair, target_port).await;
    pair.advance(30);
    let (enrollment_id, nonce, new_seed) =
        begin_totp_rotation_with(&mut pair.listener, pair.seed).await;
    pair.listener_store.set_fail_audit_save(true);
    let error = pair
        .listener
        .call(IpcRequest::TotpRotateConfirm {
            enrollment_id,
            nonce,
            code: SecretText::new(code_for(new_seed, BASE_UNIX + 60)),
        })
        .await
        .expect_err("audit save failure must be reported");
    assert_eq!(error.code, "STORAGE_FAILURE");
    let ended = wait_for_job_ended(&mut pair.connector, &connect_job, Duration::from_secs(5))
        .await
        .expect("policy change notification must close the active session despite audit failure");
    assert!(
        matches!(ended.code.as_str(), "AUTH_DENIED" | "NEGOTIATION_FAILED"),
        "unexpected error: {ended:?}"
    );
    match pair
        .listener
        .call(IpcRequest::TotpList)
        .await
        .expect("list after audit failure")
    {
        IpcResult::TotpList {
            profiles, bindings, ..
        } => {
            assert_eq!(profiles.len(), 1);
            assert_eq!(profiles[0].generation, 2);
            assert!(
                bindings
                    .iter()
                    .any(|binding| binding.service == "foo"
                        && binding.factor_generation == Some(2)),
                "committed rotation must update the binding generation: {bindings:?}"
            );
        }
        other => panic!("unexpected list: {other:?}"),
    }
    pair.finish().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn totp_rotation_notifies_while_audit_gate_blocked_and_old_generation_denied() {
    let mut pair = Pair::new("rotate-notify-gate").await;
    let target = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let target_port = target.local_addr().unwrap().port();
    let connect_job = start_active_totp_session(&mut pair, target_port).await;
    pair.advance(30);
    let paths = pair.env.paths("listener");
    let mut blocker = ready_client(&paths).await;
    let mut rotate_client = ready_client(&paths).await;
    let (enrollment_id, nonce, new_seed) =
        begin_totp_rotation_with(&mut rotate_client, pair.seed).await;
    let actual = code_for(pair.seed, BASE_UNIX + 60);
    let wrong = if actual == "000000" {
        "999999"
    } else {
        "000000"
    };
    pair.listener_store.arm_block_next_audit_save();
    let verify_task = tokio::spawn(async move {
        blocker
            .call(IpcRequest::TotpVerify {
                name: "work".into(),
                code: SecretText::new(wrong),
            })
            .await
    });
    assert!(
        pair.listener_store
            .wait_for_blocked_audit_save(Duration::from_secs(5)),
        "blocking audit did not reach persistence"
    );
    let rotate_code = SecretText::new(code_for(new_seed, BASE_UNIX + 60));
    let rotate_task = tokio::spawn(async move {
        rotate_client
            .call(IpcRequest::TotpRotateConfirm {
                enrollment_id,
                nonce,
                code: rotate_code,
            })
            .await
    });
    let ended = wait_for_job_ended(&mut pair.connector, &connect_job, Duration::from_secs(5))
        .await
        .expect("policy notification must not wait for the blocked audit gate");
    assert!(
        matches!(ended.code.as_str(), "AUTH_DENIED" | "NEGOTIATION_FAILED"),
        "unexpected error: {ended:?}"
    );
    assert!(
        !rotate_task.is_finished(),
        "rotate confirm must still await the audit gate"
    );
    pair.listener_store.release_blocked_audit_save();
    let _ = verify_task.await.expect("verify join");
    match rotate_task
        .await
        .expect("rotate join")
        .expect("rotate confirm succeeds after gate release")
    {
        IpcResult::TotpRotated { generation, .. } => assert_eq!(generation, 2),
        other => panic!("unexpected rotate result: {other:?}"),
    }
    pair.advance(30);
    let old_denied = pair
        .listener
        .call(IpcRequest::TotpVerify {
            name: "work".into(),
            code: SecretText::new(code_for(pair.seed, BASE_UNIX + 90)),
        })
        .await
        .expect_err("old generation code must be denied");
    assert_eq!(old_denied.code, "AUTH_DENIED");
    assert!(matches!(
        pair.listener
            .call(IpcRequest::TotpVerify {
                name: "work".into(),
                code: SecretText::new(code_for(new_seed, BASE_UNIX + 90)),
            })
            .await
            .expect("new generation verifies"),
        IpcResult::TotpVerified { .. }
    ));
    pair.finish().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn totp_rotation_notifies_after_client_disconnect_while_audit_queued() {
    let mut pair = Pair::new("rotate-notify-disconnect").await;
    let target = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let target_port = target.local_addr().unwrap().port();
    let connect_job = start_active_totp_session(&mut pair, target_port).await;
    pair.advance(30);
    let paths = pair.env.paths("listener");
    let mut blocker = ready_client(&paths).await;
    let mut rotate_client = ready_client(&paths).await;
    let (enrollment_id, nonce, new_seed) =
        begin_totp_rotation_with(&mut rotate_client, pair.seed).await;
    let actual = code_for(pair.seed, BASE_UNIX + 60);
    let wrong = if actual == "000000" {
        "999999"
    } else {
        "000000"
    };
    pair.listener_store.arm_block_next_audit_save();
    let verify_task = tokio::spawn(async move {
        blocker
            .call(IpcRequest::TotpVerify {
                name: "work".into(),
                code: SecretText::new(wrong),
            })
            .await
    });
    assert!(
        pair.listener_store
            .wait_for_blocked_audit_save(Duration::from_secs(5)),
        "blocking audit did not reach persistence"
    );
    let rotate_code = SecretText::new(code_for(new_seed, BASE_UNIX + 60));
    let rotate_task = tokio::spawn(async move {
        rotate_client
            .call(IpcRequest::TotpRotateConfirm {
                enrollment_id,
                nonce,
                code: rotate_code,
            })
            .await
    });
    assert!(
        pair.listener_engine
            .wait_for_approval_gate_waiter(Duration::from_secs(5))
            .await,
        "rotate confirmation did not queue on the approval gate"
    );
    rotate_task.abort();
    let _ = rotate_task.await;
    let ended = wait_for_job_ended(&mut pair.connector, &connect_job, Duration::from_secs(5))
        .await
        .expect("queued notification must fire after client disconnect");
    assert!(
        matches!(ended.code.as_str(), "AUTH_DENIED" | "NEGOTIATION_FAILED"),
        "unexpected error: {ended:?}"
    );
    pair.listener_store.release_blocked_audit_save();
    let _ = verify_task.await.expect("verify join");
    pair.advance(30);
    let old_denied = pair
        .listener
        .call(IpcRequest::TotpVerify {
            name: "work".into(),
            code: SecretText::new(code_for(pair.seed, BASE_UNIX + 90)),
        })
        .await
        .expect_err("old generation code must be denied");
    assert_eq!(old_denied.code, "AUTH_DENIED");
    assert!(matches!(
        pair.listener
            .call(IpcRequest::TotpVerify {
                name: "work".into(),
                code: SecretText::new(code_for(new_seed, BASE_UNIX + 90)),
            })
            .await
            .expect("new generation verifies"),
        IpcResult::TotpVerified { .. }
    ));
    pair.finish().await;
}

#[test]
fn fresh_passphrase_unlock_persists_initialized_empty_marker() {
    let env = EngineEnv::new("fresh-passphrase-marker");
    let paths = env.paths("fresh");
    paths.prepare_state().expect("prepare state");
    let service = TotpService::new(paths.clone());
    service.unlock(PASSPHRASE).expect("fresh unlock");
    let anchor_root = paths.config_path.parent().expect("config root");
    let marker_path = anchor_root
        .join("totp-anchors")
        .join(format!("{}.bindings", paths.profile));
    let marker: serde_json::Value =
        serde_json::from_slice(&fs::read(&marker_path).expect("empty binding marker"))
            .expect("marker json");
    assert_eq!(
        marker["services"].as_array().expect("services array").len(),
        0,
        "fresh vault must persist an empty initialized marker"
    );
    service.lock();
    let listing = service.list(&mxcat_runtime::ServicePolicyState::empty(), 0);
    assert_eq!(listing.vault_state, "locked");
    assert_eq!(listing.backend, "passphrase");
}

#[cfg(unix)]
#[test]
fn failed_rotate_begin_commit_discards_orphan_pending_entry() {
    use std::os::unix::fs::PermissionsExt;
    if nix::unistd::geteuid().is_root() {
        return;
    }
    let env = EngineEnv::new("rotate-begin-commit-failure");
    let paths = env.paths("default");
    paths.prepare_state().expect("prepare state");
    let service = TotpService::new(paths.clone());
    service.unlock(PASSPHRASE).expect("fresh unlock");
    let started = service
        .init_begin("work", None, None, 1, 0)
        .expect("init begin");
    let qr = service
        .enrollment_qr(&started.enrollment_id, &started.nonce, 1, 0)
        .expect("enrollment qr");
    let seed = secret_from_uri(&decode_terminal_qr(qr.expose()));
    service
        .init_confirm(
            &started.enrollment_id,
            &started.nonce,
            1,
            &SecretText::new(code_for(seed, BASE_UNIX)),
            BASE_UNIX,
            0,
        )
        .expect("init confirm");

    let root = paths.profile_state_dir.join("totp");
    let original_mode = fs::metadata(&root)
        .expect("root metadata")
        .permissions()
        .mode()
        & 0o777;
    fs::set_permissions(&root, fs::Permissions::from_mode(0o500)).expect("restrict vault root");
    let good = SecretText::new(PASSPHRASE);
    let current = SecretText::new(code_for(seed, BASE_UNIX + 30));
    let result = service.rotate_begin(
        "work",
        None,
        None,
        Some(&current),
        false,
        false,
        Some(&good),
        2,
        BASE_UNIX + 30,
        BASE_UNIX + 30,
        0,
    );
    fs::set_permissions(&root, fs::Permissions::from_mode(original_mode)).expect("restore mode");
    assert_eq!(result.unwrap_err(), TotpRuntimeError::Storage);
    assert_eq!(
        service.pending_count(),
        0,
        "failed rotate_begin commit must not leave an orphan pending seed"
    );
    let listing = service.list(&mxcat_runtime::ServicePolicyState::empty(), 0);
    assert_eq!(listing.vault_state, "unlocked");
    assert_eq!(listing.profiles.len(), 1);
    assert_eq!(listing.profiles[0].generation, 1);
    service
        .verify_local(
            "work",
            &SecretText::new(code_for(seed, BASE_UNIX + 60)),
            BASE_UNIX + 60,
            BASE_UNIX + 60,
            0,
        )
        .expect("old generation remains usable");
}
