// SPDX-FileCopyrightText: 2026 mxcat contributors
// SPDX-License-Identifier: MPL-2.0

#![cfg(feature = "totp-v1")]

mod engine_common;

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::time::Duration;

use engine_common::*;
use mxcat_runtime::{
    ConnectRequest, DaemonConfig, IpcEvent, IpcRequest, IpcResult, ListenRequest, ListenerModeWire,
    ProfilePaths, ProfileStateStore, RuntimeEngine, SecretKeyProvider, SecretText, StateStore,
    SystemSuspendClock, UnlockablePassphraseKeyProvider,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio_util::sync::CancellationToken;
use totp_rs::{Algorithm, Builder, Secret};

const PASSPHRASE: &str = "handshake-test-passphrase-not-a-secret";
const BASE_UNIX: u64 = 1_700_000_010;

#[derive(Clone)]
struct SharedClock(Arc<AtomicU64>);

impl SharedClock {
    fn new(unix_secs: u64) -> Self {
        Self(Arc::new(AtomicU64::new(unix_secs * 1000)))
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
    let width = lines[0].chars().count();
    let height = lines.len() * 2;
    let mut bitmap = vec![vec![false; width]; height];
    for (row, line) in lines.iter().enumerate() {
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
    assert_eq!(grids.len(), 1);
    grids[0].decode().expect("decode QR").1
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
        .expect("20-byte seed")
}

fn store_with_credentials(
    paths: &ProfilePaths,
    credentials: mxcat_runtime::StoredCredentials,
    approvals: mxcat_runtime::ApprovalState,
) -> Arc<dyn StateStore> {
    let provider = Arc::new(UnlockablePassphraseKeyProvider::with_iterations(500));
    provider
        .unlock(PASSPHRASE)
        .expect("unlock matrix provider for fixture");
    let store = ProfileStateStore::open(paths, provider).expect("open store");
    store.save_credentials(&credentials).expect("credentials");
    store.save_approvals(&approvals).expect("approvals");
    Arc::new(store)
}

async fn wait_for_totp_challenge(
    client: &mut mxcat_runtime::IpcClient,
    timeout: Duration,
) -> (String, String, String, String, u64) {
    let deadline = tokio::time::Instant::now() + timeout;
    loop {
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        assert!(!remaining.is_zero(), "timed out waiting for TOTP challenge");
        match tokio::time::timeout(remaining, client.next_event()).await {
            Ok(Ok(IpcEvent::TotpChallenge {
                job,
                service,
                method,
                nonce,
                remaining_ms,
            })) => return (job, service, method, nonce, remaining_ms),
            Ok(Ok(_)) => {}
            Ok(Err(error)) => panic!("event error: {error}"),
            Err(_) => panic!("timed out waiting for TOTP challenge"),
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn totp_loopback_challenge_retry_ready_replay_and_no_premature_tcp() {
    let env = EngineEnv::new("totp-handshake");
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
    let clock = SharedClock::new(BASE_UNIX);
    let listener_engine = Arc::new(RuntimeEngine::with_backends_and_clocks(
        LoopbackBackend::new(
            hub.clone(),
            loopback_identity("@alice:example.org", "LISTENER1", listener_key),
        ),
        LoopbackRtcBackend::new(hub.clone(), "LISTENER1"),
        Arc::new(clock.clone()),
        Arc::new(SystemSuspendClock),
    ));
    let connector_engine = Arc::new(RuntimeEngine::with_backends_and_clocks(
        LoopbackBackend::new(
            hub.clone(),
            loopback_identity("@alice:example.org", "CONNECTOR1", connector_key),
        ),
        LoopbackRtcBackend::new(hub.clone(), "CONNECTOR1"),
        Arc::new(clock.clone()),
        Arc::new(SystemSuspendClock),
    ));
    let listener_cancel = CancellationToken::new();
    let connector_cancel = CancellationToken::new();
    let listener_handle = spawn_engine_daemon(
        DaemonConfig::new(listener_paths.clone()).expect("config"),
        listener_engine,
        listener_store,
        listener_cancel.clone(),
    )
    .await;
    let connector_handle = spawn_engine_daemon(
        DaemonConfig::new(connector_paths.clone()).expect("config"),
        connector_engine,
        connector_store,
        connector_cancel.clone(),
    )
    .await;
    let mut listener_client = ready_client(&listener_paths).await;
    let mut connector_client = ready_client(&connector_paths).await;

    // Enroll and bind TOTP on the listener profile.
    listener_client
        .call(IpcRequest::Unlock {
            passphrase: SecretText::new(PASSPHRASE),
        })
        .await
        .expect("listener unlock");
    let started = match listener_client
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
    let (qr_result, qr_private) = listener_client
        .call_with_private(IpcRequest::TotpEnrollmentQr {
            enrollment_id: started.0.clone(),
            nonce: started.1.clone(),
        })
        .await
        .expect("qr");
    assert!(matches!(qr_result, IpcResult::TotpEnrollmentQr { .. }));
    assert!(
        !serde_json::to_string(&qr_result)
            .expect("json")
            .contains("otpauth://")
    );
    let qr_text = qr_private
        .expect("private QR frame")
        .payload()
        .expose()
        .to_owned();
    let seed = secret_from_uri(&decode_terminal_qr(&qr_text));
    listener_client
        .call(IpcRequest::TotpInitConfirm {
            enrollment_id: started.0,
            nonce: started.1,
            code: SecretText::new(code_for(seed, BASE_UNIX)),
        })
        .await
        .expect("confirm");
    for service in ["foo", "bar"] {
        listener_client
            .call(IpcRequest::TotpBind {
                service: service.into(),
                factor: "work".into(),
                reauth: Some(SecretText::new(PASSPHRASE)),
            })
            .await
            .expect("bind");
    }

    // Echo target; no connection may arrive before READY.
    let target_listener = TcpListener::bind("127.0.0.1:0").await.expect("target bind");
    let target_port = target_listener.local_addr().unwrap().port();
    let accepted = Arc::new(AtomicUsize::new(0));
    let accepted_task = accepted.clone();
    let target_task = tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = target_listener.accept().await else {
                break;
            };
            accepted_task.fetch_add(1, Ordering::SeqCst);
            tokio::spawn(async move {
                let mut buf = [0u8; 256];
                while let Ok(count) = stream.read(&mut buf).await {
                    if count == 0 {
                        break;
                    }
                    if stream.write_all(&buf[..count]).await.is_err() {
                        break;
                    }
                }
            });
        }
    });

    let listen = ListenRequest {
        name: "foo".into(),
        target: format!("127.0.0.1:{target_port}"),
        mode: ListenerModeWire::Multi,
        max_clients: Some(2),
        heartbeat_ms: 1_000,
        timeout_ms: 10_000,
        handshake_timeout_ms: 30_000,
        ice: mxcat_runtime::IcePolicyWire {
            stun: Vec::new(),
            no_stun: true,
            turn: mxcat_runtime::TurnModeWire::Off,
            relay_only: false,
            ip_family: mxcat_runtime::IpFamilyWire::Auto,
            network_consent: false,
        },
    };
    let ice = listen.ice.clone();
    match listener_client
        .call(IpcRequest::ListenTotp {
            job: listen,
            factor: Some("work".into()),
        })
        .await
        .expect("listen")
    {
        IpcResult::JobAccepted { job, .. } => assert!(!job.is_empty()),
        other => panic!("unexpected listen result: {other:?}"),
    }
    let _ = wait_for_job_state(&mut listener_client, "listening").await;
    let bar_listen = ListenRequest {
        name: "bar".into(),
        target: format!("127.0.0.1:{target_port}"),
        mode: ListenerModeWire::Exclusive,
        max_clients: None,
        heartbeat_ms: 1_000,
        timeout_ms: 10_000,
        handshake_timeout_ms: 30_000,
        ice: ice.clone(),
    };
    listener_client
        .call(IpcRequest::ListenTotp {
            job: bar_listen,
            factor: Some("work".into()),
        })
        .await
        .expect("listen bar");
    let deadline = tokio::time::Instant::now() + Duration::from_secs(20);
    loop {
        let jobs = status_jobs(&mut listener_client).await;
        if jobs
            .iter()
            .any(|job| job.name == "bar" && job.state == "listening")
        {
            break;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "bar listener did not start"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }

    // First connector: wrong code -> fresh challenge -> correct code -> READY.
    let bind_port = free_loopback_port().await;
    let connect = ConnectRequest {
        name: "foo".into(),
        bind: Some(format!("127.0.0.1:{bind_port}")),
        interface: None,
        port: None,
        allow_from: Vec::new(),
        device: Some("LISTENER1".into()),
        wait_ms: 20_000,
        discovery_timeout_ms: 1_000,
        ice: ice.clone(),
    };
    let connect_job = match connector_client
        .call(IpcRequest::ConnectTotp {
            job: connect.clone(),
            stdin: true,
        })
        .await
        .expect("connect")
    {
        IpcResult::JobAccepted { job, .. } => job,
        other => panic!("unexpected connect: {other:?}"),
    };
    let (challenge_job, service, method, nonce1, remaining1) =
        wait_for_totp_challenge(&mut connector_client, Duration::from_secs(20)).await;
    assert_eq!(challenge_job, connect_job);
    assert_eq!(service, "foo");
    assert_eq!(method, "totp-v1");
    assert!(remaining1 > 0 && remaining1 <= 60_000);
    assert_eq!(accepted.load(Ordering::SeqCst), 0, "no TCP before READY");
    let good_code = code_for(seed, BASE_UNIX + 30);
    let wrong_code = if good_code == "000000" {
        "999999"
    } else {
        "000000"
    };
    connector_client
        .call(IpcRequest::TotpRespond {
            job: connect_job.clone(),
            nonce: nonce1.clone(),
            code: SecretText::new(wrong_code),
        })
        .await
        .expect("respond wrong");
    let (job2, _, _, nonce2, remaining2) =
        wait_for_totp_challenge(&mut connector_client, Duration::from_secs(20)).await;
    assert_eq!(job2, connect_job);
    assert_ne!(nonce2, nonce1);
    assert!(remaining2 <= remaining1);
    // Duplicate old nonce is rejected by private IPC scoping.
    let duplicate = connector_client
        .call(IpcRequest::TotpRespond {
            job: connect_job.clone(),
            nonce: nonce1,
            code: SecretText::new(good_code.clone()),
        })
        .await
        .expect_err("duplicate nonce must fail");
    assert_eq!(duplicate.code, "AUTH_DENIED");
    connector_client
        .call(IpcRequest::TotpRespond {
            job: connect_job.clone(),
            nonce: nonce2,
            code: SecretText::new(good_code.clone()),
        })
        .await
        .expect("respond correct");
    let (ready_job, local, peer, _path) =
        wait_for_ready_event(&mut connector_client, "connect").await;
    assert_eq!(ready_job, connect_job);
    assert_eq!(peer.as_deref(), Some("LISTENER1"));
    let local = local.expect("local bind address");
    let mut stream = tokio::net::TcpStream::connect(&local)
        .await
        .expect("connect local");
    stream.write_all(b"hello-totp").await.expect("write");
    let mut reply = [0u8; 32];
    let count = stream.read(&mut reply).await.expect("read");
    assert_eq!(&reply[..count], b"hello-totp");
    assert_eq!(accepted.load(Ordering::SeqCst), 1);

    // Second simultaneous session on the shared profile: replayed code is
    // rejected and produces a fresh challenge instead of READY.
    let bind_port2 = free_loopback_port().await;
    let connect2 = ConnectRequest {
        name: "bar".into(),
        bind: Some(format!("127.0.0.1:{bind_port2}")),
        interface: None,
        port: None,
        allow_from: Vec::new(),
        device: Some("LISTENER1".into()),
        wait_ms: 20_000,
        discovery_timeout_ms: 1_000,
        ice: ice.clone(),
    };
    let connect_job2 = match connector_client
        .call(IpcRequest::ConnectTotp {
            job: connect2,
            stdin: true,
        })
        .await
        .expect("connect2")
    {
        IpcResult::JobAccepted { job, .. } => job,
        other => panic!("unexpected connect2: {other:?}"),
    };
    let (_, _, _, nonce_replay, _) =
        wait_for_totp_challenge(&mut connector_client, Duration::from_secs(20)).await;
    connector_client
        .call(IpcRequest::TotpRespond {
            job: connect_job2.clone(),
            nonce: nonce_replay.clone(),
            code: SecretText::new(good_code.clone()),
        })
        .await
        .expect("replay respond");
    let (job3, _, _, nonce_retry, _) =
        wait_for_totp_challenge(&mut connector_client, Duration::from_secs(20)).await;
    assert_eq!(job3, connect_job2);
    assert!(nonce_retry != nonce_replay);
    // Stop the replay session and first session.
    for job in [connect_job2, connect_job] {
        connector_client
            .call(IpcRequest::Stop {
                selector: mxcat_runtime::StopSelectorWire::Job { job: job.clone() },
            })
            .await
            .unwrap_or_else(|error| panic!("stop {job}: {error:?}"));
    }

    // Device-only client (tampered HELLO method) is rejected without READY/TCP.
    hub.set_tamper_hello_method(Some("device-v1"));
    let accepted_before = accepted.load(Ordering::SeqCst);
    let bind_port3 = free_loopback_port().await;
    let connect3 = ConnectRequest {
        name: "foo".into(),
        bind: Some(format!("127.0.0.1:{bind_port3}")),
        interface: None,
        port: None,
        allow_from: Vec::new(),
        device: Some("LISTENER1".into()),
        wait_ms: 20_000,
        discovery_timeout_ms: 1_000,
        ice,
    };
    let connect_job3 = match connector_client
        .call(IpcRequest::ConnectTotp {
            job: connect3,
            stdin: true,
        })
        .await
        .expect("connect3")
    {
        IpcResult::JobAccepted { job, .. } => job,
        other => panic!("unexpected connect3: {other:?}"),
    };
    let ended = wait_for_job_ended(
        &mut connector_client,
        &connect_job3,
        Duration::from_secs(20),
    )
    .await;
    assert!(ended.is_some(), "device-only method must be rejected");
    assert_eq!(accepted.load(Ordering::SeqCst), accepted_before);
    hub.set_tamper_hello_method(None);

    target_task.abort();
    listener_cancel.cancel();
    connector_cancel.cancel();
    let listener_report = listener_handle.await.unwrap().expect("listener");
    let connector_report = connector_handle.await.unwrap().expect("connector");
    assert_eq!(listener_report.remaining_tasks, 0);
    assert_eq!(connector_report.remaining_tasks, 0);
    let _ = &env;
}
