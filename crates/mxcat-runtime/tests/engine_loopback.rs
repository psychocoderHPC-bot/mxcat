// SPDX-FileCopyrightText: 2026 mxcat contributors
// SPDX-License-Identifier: MPL-2.0

mod engine_common;

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use engine_common::*;
use mxcat_runtime::{
    ConnectRequest, DaemonConfig, IpcRequest, IpcResult, ListenRequest, RuntimeEngine,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio_util::sync::CancellationToken;

struct PairSetup {
    env: EngineEnv,
    hub: Arc<LoopbackHub>,
    listener_paths: mxcat_runtime::ProfilePaths,
    connector_paths: mxcat_runtime::ProfilePaths,
    listener_cancel: CancellationToken,
    connector_cancel: CancellationToken,
    listener_handle: tokio::task::JoinHandle<
        Result<mxcat_runtime::DaemonExitReport, mxcat_runtime::DaemonError>,
    >,
    connector_handle: tokio::task::JoinHandle<
        Result<mxcat_runtime::DaemonExitReport, mxcat_runtime::DaemonError>,
    >,
}

impl PairSetup {
    async fn new(listener_approves_connector: bool) -> Self {
        let env = EngineEnv::new("loopback");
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
        {
            let store = env.store(&listener_paths);
            store
                .save_credentials(&credentials_for("@alice:example.org", "LISTENER1"))
                .unwrap();
            let approvals = if listener_approves_connector {
                approvals_for(&[("CONNECTOR1", &connector_fp)])
            } else {
                approvals_for(&[])
            };
            store.save_approvals(&approvals).unwrap();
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
            listener_engine.clone(),
            env.store(&listener_paths),
            listener_cancel.clone(),
        )
        .await;
        let connector_handle = spawn_engine_daemon(
            DaemonConfig::new(connector_paths.clone()).unwrap(),
            connector_engine.clone(),
            env.store(&connector_paths),
            connector_cancel.clone(),
        )
        .await;
        Self {
            env,
            hub,
            listener_paths,
            connector_paths,
            listener_cancel,
            connector_cancel,
            listener_handle,
            connector_handle,
        }
    }

    async fn listener_client(&self) -> mxcat_runtime::IpcClient {
        ready_client(&self.listener_paths).await
    }

    async fn connector_client(&self) -> mxcat_runtime::IpcClient {
        ready_client(&self.connector_paths).await
    }

    async fn shutdown(self) {
        let _ = &self.env;
        self.listener_cancel.cancel();
        self.connector_cancel.cancel();
        let listener = self.listener_handle.await.unwrap().unwrap();
        let connector = self.connector_handle.await.unwrap().unwrap();
        assert_eq!(listener.remaining_tasks, 0);
        assert_eq!(connector.remaining_tasks, 0);
    }
}

async fn start_listen(
    client: &mut mxcat_runtime::IpcClient,
    target_port: u16,
    heartbeat_ms: u64,
    timeout_ms: u64,
) -> String {
    start_listen_mode(
        client,
        target_port,
        heartbeat_ms,
        timeout_ms,
        mxcat_runtime::ListenerModeWire::Exclusive,
        None,
    )
    .await
}

async fn start_listen_mode(
    client: &mut mxcat_runtime::IpcClient,
    target_port: u16,
    heartbeat_ms: u64,
    timeout_ms: u64,
    mode: mxcat_runtime::ListenerModeWire,
    max_clients: Option<u16>,
) -> String {
    let request = ListenRequest {
        name: "foo".into(),
        target: format!("127.0.0.1:{target_port}"),
        mode,
        max_clients,
        heartbeat_ms,
        timeout_ms,
        handshake_timeout_ms: 2_000,
        ice: mxcat_runtime::IcePolicyWire {
            stun: Vec::new(),
            no_stun: true,
            turn: mxcat_runtime::TurnModeWire::Off,
            relay_only: false,
            ip_family: mxcat_runtime::IpFamilyWire::Auto,
        },
    };
    match client
        .call(IpcRequest::Listen { job: request })
        .await
        .unwrap()
    {
        IpcResult::JobAccepted { job, .. } => job,
        other => panic!("expected JobAccepted, got {other:?}"),
    }
}

fn randomized_payload(seed: u64, len: usize) -> Vec<u8> {
    let mut state = seed;
    let mut output = Vec::with_capacity(len);
    for _ in 0..len {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        output.push((state & 0xff) as u8);
    }
    output
}

async fn tcp_roundtrip(addr: std::net::SocketAddr, payload: Vec<u8>) -> Vec<u8> {
    let mut app =
        tokio::time::timeout(Duration::from_secs(3), tokio::net::TcpStream::connect(addr))
            .await
            .expect("connect timeout")
            .expect("connect local");
    app.write_all(&payload).await.unwrap();
    app.shutdown().await.unwrap();
    let mut response = Vec::new();
    tokio::time::timeout(Duration::from_secs(5), app.read_to_end(&mut response))
        .await
        .expect("roundtrip timeout")
        .expect("roundtrip orderly EOF");
    response
}

async fn start_connect(client: &mut mxcat_runtime::IpcClient, bind_port: u16) -> String {
    let request = ConnectRequest {
        name: "foo".into(),
        bind: Some(format!("127.0.0.1:{bind_port}")),
        interface: None,
        port: None,
        allow_from: Vec::new(),
        device: None,
        wait_ms: 1_000,
        discovery_timeout_ms: 300,
        ice: mxcat_runtime::IcePolicyWire {
            stun: Vec::new(),
            no_stun: true,
            turn: mxcat_runtime::TurnModeWire::Off,
            relay_only: false,
            ip_family: mxcat_runtime::IpFamilyWire::Auto,
        },
    };
    match client
        .call(IpcRequest::Connect { job: request })
        .await
        .unwrap()
    {
        IpcResult::JobAccepted { job, .. } => job,
        other => panic!("expected JobAccepted, got {other:?}"),
    }
}

async fn establish_session(
    listener_client: &mut mxcat_runtime::IpcClient,
    connector_client: &mut mxcat_runtime::IpcClient,
    target_port: u16,
    heartbeat_ms: u64,
    timeout_ms: u64,
) -> (String, std::net::SocketAddr) {
    start_listen(listener_client, target_port, heartbeat_ms, timeout_ms).await;
    let _ = wait_for_job_state(listener_client, "listening").await;
    let bind_port = free_loopback_port().await;
    let connect_job = start_connect(connector_client, bind_port).await;
    let (ready_job, local, peer, path) = wait_for_ready_event(connector_client, "connect").await;
    assert_eq!(ready_job, connect_job);
    assert_eq!(peer.as_deref(), Some("LISTENER1"));
    assert_eq!(path.as_deref(), Some("direct"));
    let local = local.expect("local bind reported");
    let local_addr: std::net::SocketAddr = local.parse().expect("parse local addr");
    (ready_job, local_addr)
}

type EngineDaemonHandle =
    tokio::task::JoinHandle<Result<mxcat_runtime::DaemonExitReport, mxcat_runtime::DaemonError>>;

struct MultiSetup {
    env: EngineEnv,
    listener_paths: mxcat_runtime::ProfilePaths,
    listener_cancel: CancellationToken,
    listener_handle: EngineDaemonHandle,
    connectors: Vec<(
        mxcat_runtime::ProfilePaths,
        CancellationToken,
        EngineDaemonHandle,
    )>,
}

impl MultiSetup {
    async fn new() -> Self {
        let env = EngineEnv::new("loopback-multi");
        let hub = LoopbackHub::new();
        let listener_key = "curve-key-LISTENER1";
        let connector_keys = [
            ("CONNECTOR1", "curve-key-CONNECTOR1"),
            ("CONNECTOR2", "curve-key-CONNECTOR2"),
        ];
        hub.add_device(
            "@alice:example.org",
            "LISTENER1",
            listener_key,
            Some("work"),
            true,
        );
        for (device, key) in connector_keys {
            hub.add_device("@alice:example.org", device, key, Some("home"), true);
        }
        let listener_fp = key_fingerprint(listener_key);
        let connector_fps: Vec<(&str, String)> = connector_keys
            .iter()
            .map(|(device, key)| (*device, key_fingerprint(key)))
            .collect();
        let listener_paths = env.paths("listener");
        {
            let store = env.store(&listener_paths);
            store
                .save_credentials(&credentials_for("@alice:example.org", "LISTENER1"))
                .unwrap();
            let peers: Vec<(&str, &str)> = connector_fps
                .iter()
                .map(|(device, fingerprint)| (*device, fingerprint.as_str()))
                .collect();
            store.save_approvals(&approvals_for(&peers)).unwrap();
        }
        let listener_engine = Arc::new(RuntimeEngine::with_backends(
            LoopbackBackend::new(
                hub.clone(),
                loopback_identity("@alice:example.org", "LISTENER1", listener_key),
            ),
            LoopbackRtcBackend::new(hub.clone(), "LISTENER1"),
        ));
        let listener_cancel = CancellationToken::new();
        let listener_handle = spawn_engine_daemon(
            DaemonConfig::new(listener_paths.clone()).unwrap(),
            listener_engine,
            env.store(&listener_paths),
            listener_cancel.clone(),
        )
        .await;
        let mut connectors = Vec::new();
        for (index, (device, key)) in connector_keys.into_iter().enumerate() {
            let paths = env.paths(&format!("connector-{index}"));
            {
                let store = env.store(&paths);
                store
                    .save_credentials(&credentials_for("@alice:example.org", device))
                    .unwrap();
                store
                    .save_approvals(&approvals_for(&[("LISTENER1", &listener_fp)]))
                    .unwrap();
            }
            let engine = Arc::new(RuntimeEngine::with_backends(
                LoopbackBackend::new(
                    hub.clone(),
                    loopback_identity("@alice:example.org", device, key),
                ),
                LoopbackRtcBackend::new(hub.clone(), device),
            ));
            let cancel = CancellationToken::new();
            let handle = spawn_engine_daemon(
                DaemonConfig::new(paths.clone()).unwrap(),
                engine,
                env.store(&paths),
                cancel.clone(),
            )
            .await;
            connectors.push((paths, cancel, handle));
        }
        Self {
            env,
            listener_paths,
            listener_cancel,
            listener_handle,
            connectors,
        }
    }

    async fn listener_client(&self) -> mxcat_runtime::IpcClient {
        ready_client(&self.listener_paths).await
    }

    async fn connector_client(&self, index: usize) -> mxcat_runtime::IpcClient {
        ready_client(&self.connectors[index].0).await
    }

    async fn shutdown(self) {
        let _ = &self.env;
        self.listener_cancel.cancel();
        for (_, cancel, _) in &self.connectors {
            cancel.cancel();
        }
        let listener = self.listener_handle.await.unwrap().unwrap();
        assert_eq!(listener.remaining_tasks, 0);
        for (_, _, handle) in self.connectors {
            let report = handle.await.unwrap().unwrap();
            assert_eq!(report.remaining_tasks, 0);
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn engine_loopback_e2e_byte_exact_half_close_and_status() {
    let setup = PairSetup::new(true).await;
    let mut listener_client = setup.listener_client().await;
    let mut connector_client = setup.connector_client().await;
    let target_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let target_addr = target_listener.local_addr().unwrap();
    let accepted = Arc::new(AtomicUsize::new(0));
    let accepted_clone = accepted.clone();
    let payloads: Vec<Vec<u8>> = vec![
        vec![0x7f],
        (0..=255u8).cycle().take(16 * 1024 + 1).collect(),
        b"embedded\0zero\0bytes".to_vec(),
    ];
    let expected = payloads.clone();
    let target_task = tokio::spawn(async move {
        for wanted in expected {
            let (mut stream, _) = target_listener.accept().await.unwrap();
            accepted_clone.fetch_add(1, Ordering::SeqCst);
            let mut request = Vec::new();
            stream.read_to_end(&mut request).await.unwrap();
            assert_eq!(request, wanted);
            tokio::time::sleep(Duration::from_millis(80)).await;
            stream.write_all(&request).await.unwrap();
            stream.shutdown().await.unwrap();
        }
    });
    let (_connect_job, local_addr) = establish_session(
        &mut listener_client,
        &mut connector_client,
        target_addr.port(),
        100,
        500,
    )
    .await;
    for wanted in &payloads {
        let mut app = tokio::time::timeout(
            Duration::from_secs(3),
            tokio::net::TcpStream::connect(local_addr),
        )
        .await
        .expect("connect timeout")
        .expect("connect local");
        app.write_all(wanted).await.unwrap();
        app.shutdown().await.unwrap();
        let mut response = Vec::new();
        tokio::time::timeout(Duration::from_secs(3), app.read_to_end(&mut response))
            .await
            .expect("response timeout")
            .unwrap();
        assert_eq!(&response, wanted);
    }
    tokio::time::timeout(Duration::from_secs(3), target_task)
        .await
        .expect("target timeout")
        .unwrap();
    assert_eq!(accepted.load(Ordering::SeqCst), payloads.len());

    let mut connector_stats = None;
    let mut listener_stats = None;
    for _ in 0..100 {
        let c_jobs = status_jobs(&mut connector_client).await;
        let l_jobs = status_jobs(&mut listener_client).await;
        let c = c_jobs.iter().find(|job| job.name == "foo").cloned();
        let l = l_jobs.iter().find(|job| job.name == "foo").cloned();
        if let (Some(c), Some(l)) = (c, l)
            && c.bytes_in > 0
            && l.bytes_out > 0
        {
            connector_stats = Some(c);
            listener_stats = Some(l);
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let connector_stats = connector_stats.expect("connector stats updated");
    let listener_stats = listener_stats.expect("listener stats updated");
    assert!(connector_stats.peer.as_deref() == Some("LISTENER1"));
    assert!(listener_stats.peer.as_deref() == Some("CONNECTOR1"));
    assert!(connector_stats.bytes_in > 0 && connector_stats.bytes_out > 0);
    assert!(listener_stats.bytes_in > 0 && listener_stats.bytes_out > 0);

    let stopped = connector_client
        .call(IpcRequest::Stop {
            selector: mxcat_runtime::StopSelectorWire::Name { name: "foo".into() },
        })
        .await
        .unwrap();
    assert!(matches!(stopped, IpcResult::Stopped { .. }));
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert!(tokio::net::TcpStream::connect(local_addr).await.is_err());
    let _ = listener_client
        .call(IpcRequest::Stop {
            selector: mxcat_runtime::StopSelectorWire::Name { name: "foo".into() },
        })
        .await
        .unwrap();
    setup.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn half_close_reply_after_multiple_heartbeats_keeps_lease_active() {
    let setup = PairSetup::new(true).await;
    let mut listener_client = setup.listener_client().await;
    let mut connector_client = setup.connector_client().await;
    let target_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let target_addr = target_listener.local_addr().unwrap();
    let request = randomized_payload(0x5eed_1234_abcd_ef01, 32 * 1024 + 3);
    let mut reply = randomized_payload(0x0bad_f00d_dead_beef, 48 * 1024 + 7);
    reply[0] = 0;
    reply[1] = 0xff;
    let second_request = b"second-request\0with-zeros".to_vec();
    let second_reply = b"second-reply\0intact".to_vec();
    let expected_request = request.clone();
    let target_reply = reply.clone();
    let target_second_request = second_request.clone();
    let target_second_reply = second_reply.clone();
    let response_delay = Duration::from_millis(700);
    let (eof_tx, eof_rx) = tokio::sync::oneshot::channel();
    let target_task = tokio::spawn(async move {
        let (mut stream, _) = target_listener.accept().await.unwrap();
        let mut received = Vec::new();
        stream.read_to_end(&mut received).await.unwrap();
        assert_eq!(received, expected_request);
        let _ = eof_tx.send(());
        tokio::time::sleep(response_delay).await;
        stream.write_all(&target_reply).await.unwrap();
        stream.shutdown().await.unwrap();

        let (mut stream, _) = target_listener.accept().await.unwrap();
        let mut received = Vec::new();
        stream.read_to_end(&mut received).await.unwrap();
        assert_eq!(received, target_second_request);
        stream.write_all(&target_second_reply).await.unwrap();
        stream.shutdown().await.unwrap();
    });
    let (_connect_job, local_addr) = establish_session(
        &mut listener_client,
        &mut connector_client,
        target_addr.port(),
        100,
        500,
    )
    .await;
    let mut app = tokio::time::timeout(
        Duration::from_secs(3),
        tokio::net::TcpStream::connect(local_addr),
    )
    .await
    .expect("connect timeout")
    .expect("connect local");
    let started = tokio::time::Instant::now();
    app.write_all(&request).await.unwrap();
    app.shutdown().await.unwrap();
    tokio::time::timeout(Duration::from_secs(3), eof_rx)
        .await
        .expect("target observed EOF timeout")
        .expect("eof signal");
    // Wait past the 500 ms lease timeout while the target still withholds the
    // reply. Heartbeats must keep the session active with no early close.
    tokio::time::sleep(Duration::from_millis(550)).await;
    for (label, client) in [
        ("connector", &mut connector_client),
        ("listener", &mut listener_client),
    ] {
        let jobs = status_jobs(client).await;
        let job = jobs
            .iter()
            .find(|job| job.name == "foo")
            .unwrap_or_else(|| panic!("{label} job closed before delayed reply"));
        assert_eq!(job.state, "active", "{label} job state during delay");
    }
    let mut received = Vec::new();
    tokio::time::timeout(Duration::from_secs(5), app.read_to_end(&mut received))
        .await
        .expect("delayed reply timeout")
        .expect("orderly EOF after delayed reply");
    assert_eq!(received, reply, "reply must arrive exactly once and intact");
    assert!(
        started.elapsed() >= Duration::from_millis(650),
        "reply arrived before the delayed response was produced"
    );
    let jobs = status_jobs(&mut connector_client).await;
    assert!(
        jobs.iter()
            .any(|job| job.name == "foo" && job.state == "active"),
        "session lease must remain active after the delayed reply"
    );

    // The same active session still accepts another stream.
    let mut app = tokio::time::timeout(
        Duration::from_secs(3),
        tokio::net::TcpStream::connect(local_addr),
    )
    .await
    .expect("second connect timeout")
    .expect("second connect local");
    app.write_all(&second_request).await.unwrap();
    app.shutdown().await.unwrap();
    let mut second_received = Vec::new();
    tokio::time::timeout(
        Duration::from_secs(3),
        app.read_to_end(&mut second_received),
    )
    .await
    .expect("second reply timeout")
    .unwrap();
    assert_eq!(second_received, second_reply);
    tokio::time::timeout(Duration::from_secs(3), target_task)
        .await
        .expect("target timeout")
        .unwrap();

    let _ = connector_client
        .call(IpcRequest::Stop {
            selector: mxcat_runtime::StopSelectorWire::Name { name: "foo".into() },
        })
        .await
        .unwrap();
    let _ = listener_client
        .call(IpcRequest::Stop {
            selector: mxcat_runtime::StopSelectorWire::Name { name: "foo".into() },
        })
        .await
        .unwrap();
    setup.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn multi_mode_two_connectors_no_cross_delivery_and_disconnect_isolation() {
    let setup = MultiSetup::new().await;
    let mut listener_client = setup.listener_client().await;
    let target_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let target_addr = target_listener.local_addr().unwrap();
    let received = Arc::new(Mutex::new(Vec::<Vec<u8>>::new()));
    let accepted = Arc::new(AtomicUsize::new(0));
    let target_task = {
        let received = received.clone();
        let accepted = accepted.clone();
        tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = target_listener.accept().await else {
                    break;
                };
                accepted.fetch_add(1, Ordering::SeqCst);
                let received = received.clone();
                tokio::spawn(async move {
                    let mut request = Vec::new();
                    stream.read_to_end(&mut request).await.unwrap();
                    stream.write_all(&request).await.unwrap();
                    stream.shutdown().await.unwrap();
                    received.lock().unwrap().push(request);
                });
            }
        })
    };
    start_listen_mode(
        &mut listener_client,
        target_addr.port(),
        100,
        500,
        mxcat_runtime::ListenerModeWire::Multi,
        None,
    )
    .await;
    let _ = wait_for_job_state(&mut listener_client, "listening").await;

    let mut connector1 = setup.connector_client(0).await;
    let mut connector2 = setup.connector_client(1).await;
    let bind_port1 = free_loopback_port().await;
    let job1 = start_connect(&mut connector1, bind_port1).await;
    let (ready1, local1, peer1, path1) = wait_for_ready_event(&mut connector1, "connect").await;
    assert_eq!(ready1, job1);
    assert_eq!(peer1.as_deref(), Some("LISTENER1"));
    assert_eq!(path1.as_deref(), Some("direct"));
    let local1: std::net::SocketAddr = local1.expect("connector1 local").parse().unwrap();
    let bind_port2 = free_loopback_port().await;
    let job2 = start_connect(&mut connector2, bind_port2).await;
    let (ready2, local2, peer2, path2) = wait_for_ready_event(&mut connector2, "connect").await;
    assert_eq!(ready2, job2);
    assert_eq!(peer2.as_deref(), Some("LISTENER1"));
    assert_eq!(path2.as_deref(), Some("direct"));
    let local2: std::net::SocketAddr = local2.expect("connector2 local").parse().unwrap();
    assert_ne!(local1, local2);

    let payload1 = randomized_payload(0x1111_2222_3333_4444, 80 * 1024 + 5);
    let payload2 = randomized_payload(0x9999_aaaa_bbbb_cccc, 48 * 1024 + 11);
    assert_ne!(payload1, payload2);
    let (response1, response2) = tokio::join!(
        tcp_roundtrip(local1, payload1.clone()),
        tcp_roundtrip(local2, payload2.clone()),
    );
    assert_eq!(
        response1, payload1,
        "connector1 payload must not cross over"
    );
    assert_eq!(
        response2, payload2,
        "connector2 payload must not cross over"
    );
    wait_until(Duration::from_secs(3), || {
        let received = received.clone();
        let payload1 = payload1.clone();
        let payload2 = payload2.clone();
        async move {
            let guard = received.lock().unwrap();
            let has1 = guard.iter().any(|entry| entry == &payload1);
            let has2 = guard.iter().any(|entry| entry == &payload2);
            has1 && has2 && guard.len() >= 2
        }
    })
    .await;

    // Keep one connector2 stream open while connector1 disconnects; it must
    // continue both directions afterwards.
    let prefix = b"before-disconnect\0".to_vec();
    let mut suffix = randomized_payload(0xfeed_beef_0102_0304, 24 * 1024 + 9);
    suffix.extend_from_slice(b"tail");
    let mut live_stream = tokio::net::TcpStream::connect(local2).await.unwrap();
    live_stream.write_all(&prefix).await.unwrap();
    wait_until(Duration::from_secs(3), || {
        let accepted = accepted.clone();
        async move { accepted.load(Ordering::SeqCst) >= 3 }
    })
    .await;

    let stopped = connector1
        .call(IpcRequest::Stop {
            selector: mxcat_runtime::StopSelectorWire::Name { name: "foo".into() },
        })
        .await
        .unwrap();
    assert!(matches!(stopped, IpcResult::Stopped { .. }));
    wait_until(Duration::from_secs(3), || async {
        tokio::net::TcpStream::connect(local1).await.is_err()
    })
    .await;
    let connector2_jobs = status_jobs(&mut connector2).await;
    assert!(
        connector2_jobs
            .iter()
            .any(|job| job.name == "foo" && job.state == "active"),
        "connector2 session must stay active after connector1 disconnects"
    );
    let listener_jobs = status_jobs(&mut listener_client).await;
    assert!(
        listener_jobs
            .iter()
            .any(|job| job.name == "foo" && job.state == "active"),
        "multi listener must remain active after one client disconnects"
    );

    live_stream.write_all(&suffix).await.unwrap();
    live_stream.shutdown().await.unwrap();
    let mut live_response = Vec::new();
    tokio::time::timeout(
        Duration::from_secs(5),
        live_stream.read_to_end(&mut live_response),
    )
    .await
    .expect("surviving stream timeout")
    .expect("surviving stream orderly EOF");
    let mut expected_live = prefix;
    expected_live.extend_from_slice(&suffix);
    assert_eq!(live_response, expected_live);

    let payload3 = randomized_payload(0x1234_5678_9abc_def0, 20 * 1024 + 1);
    let response3 = tcp_roundtrip(local2, payload3.clone()).await;
    assert_eq!(response3, payload3);
    wait_until(Duration::from_secs(3), || {
        let received = received.clone();
        let expected_live = expected_live.clone();
        let payload3 = payload3.clone();
        async move {
            let guard = received.lock().unwrap();
            let has_live = guard.iter().any(|entry| entry == &expected_live);
            let has3 = guard.iter().any(|entry| entry == &payload3);
            has_live && has3
        }
    })
    .await;

    let _ = connector2
        .call(IpcRequest::Stop {
            selector: mxcat_runtime::StopSelectorWire::Name { name: "foo".into() },
        })
        .await
        .unwrap();
    let _ = listener_client
        .call(IpcRequest::Stop {
            selector: mxcat_runtime::StopSelectorWire::Name { name: "foo".into() },
        })
        .await
        .unwrap();
    target_task.abort();
    setup.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn listener_survives_disconnect_and_connect_cancels() {
    let setup = PairSetup::new(true).await;
    let mut listener_client = setup.listener_client().await;
    let target_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let target_addr = target_listener.local_addr().unwrap();
    let target_task = tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = target_listener.accept().await else {
                break;
            };
            let mut request = Vec::new();
            let _ = stream.read_to_end(&mut request).await;
            let _ = stream.write_all(&request).await;
            let _ = stream.shutdown().await;
        }
    });
    start_listen(&mut listener_client, target_addr.port(), 100, 500).await;
    let _ = wait_for_job_state(&mut listener_client, "listening").await;

    let mut connector_client = setup.connector_client().await;
    let bind_port = free_loopback_port().await;
    let _first_connect_job = start_connect(&mut connector_client, bind_port).await;
    let (_job, local, _, _) = wait_for_ready_event(&mut connector_client, "connect").await;
    let local_addr: std::net::SocketAddr = local.expect("local").parse().unwrap();
    drop(connector_client);
    let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    loop {
        let jobs = status_jobs(&mut listener_client).await;
        if jobs.iter().any(|job| job.name == "foo") {
            break;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "listener job disappeared"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    wait_until(Duration::from_secs(3), || async {
        tokio::net::TcpStream::connect(local_addr).await.is_err()
    })
    .await;

    // The disconnected client's connect job was cancelled.
    let mut second_client = setup.connector_client().await;
    let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    loop {
        if status_jobs(&mut second_client)
            .await
            .iter()
            .all(|job| job.name != "foo")
        {
            break;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "cancelled connect job lingered"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    // A fresh connect job works against the same persistent listener.
    let second_port = free_loopback_port().await;
    let _second_job = start_connect(&mut second_client, second_port).await;
    let (_job, local, _, _) = wait_for_ready_event(&mut second_client, "connect").await;
    let second_addr: std::net::SocketAddr = local.expect("local").parse().unwrap();
    let mut app = tokio::net::TcpStream::connect(second_addr).await.unwrap();
    app.write_all(b"survives").await.unwrap();
    app.shutdown().await.unwrap();
    let mut response = Vec::new();
    app.read_to_end(&mut response).await.unwrap();
    assert_eq!(response, b"survives");
    let _ = second_client
        .call(IpcRequest::Stop {
            selector: mxcat_runtime::StopSelectorWire::Name { name: "foo".into() },
        })
        .await
        .unwrap();
    let _ = listener_client
        .call(IpcRequest::Stop {
            selector: mxcat_runtime::StopSelectorWire::Name { name: "foo".into() },
        })
        .await
        .unwrap();
    target_task.abort();
    setup.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn revoke_tears_down_active_session_and_persists_revocation() {
    let setup = PairSetup::new(true).await;
    let mut listener_client = setup.listener_client().await;
    let mut connector_client = setup.connector_client().await;
    let target_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let target_addr = target_listener.local_addr().unwrap();
    let target_task = tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = target_listener.accept().await else {
                break;
            };
            let mut buffer = [0u8; 1024];
            while let Ok(count) = stream.read(&mut buffer).await {
                if count == 0 {
                    break;
                }
                let _ = stream.write_all(&buffer[..count]).await;
            }
        }
    });
    let (connect_job, local_addr) = establish_session(
        &mut listener_client,
        &mut connector_client,
        target_addr.port(),
        100,
        500,
    )
    .await;
    let mut app = tokio::net::TcpStream::connect(local_addr).await.unwrap();
    app.write_all(b"held-open").await.unwrap();
    let mut hello = [0u8; 9];
    app.read_exact(&mut hello).await.unwrap();
    assert_eq!(&hello, b"held-open");

    let revoked = listener_client
        .call(IpcRequest::Revoke {
            device: "CONNECTOR1".into(),
        })
        .await
        .unwrap();
    assert!(matches!(revoked, IpcResult::Revoked { .. }));
    let mut trailing = Vec::new();
    tokio::time::timeout(Duration::from_secs(3), app.read_to_end(&mut trailing))
        .await
        .expect("revoked session closes local socket")
        .unwrap();
    assert!(trailing.is_empty());
    let error =
        wait_for_job_ended(&mut connector_client, &connect_job, Duration::from_secs(3)).await;
    assert!(
        error.is_some(),
        "revoked connect job must end with an error"
    );
    let devices = listener_client.call(IpcRequest::Devices).await.unwrap();
    match devices {
        IpcResult::Devices { devices } => {
            let peer = devices
                .iter()
                .find(|device| device.device_id == "CONNECTOR1")
                .expect("peer listed");
            assert!(!peer.approved, "revocation is reflected in device state");
        }
        other => panic!("expected devices, got {other:?}"),
    }
    assert!(
        status_jobs(&mut listener_client)
            .await
            .iter()
            .any(|job| job.name == "foo"),
        "listener job remains after revoking a peer"
    );
    target_task.abort();
    setup.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn heartbeat_lease_deadline_releases_frozen_session() {
    let setup = PairSetup::new(true).await;
    let mut listener_client = setup.listener_client().await;
    let mut connector_client = setup.connector_client().await;
    let target_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let target_addr = target_listener.local_addr().unwrap();
    let target_task = tokio::spawn(async move {
        while let Ok((mut stream, _)) = target_listener.accept().await {
            let mut buffer = [0u8; 1024];
            while let Ok(count) = stream.read(&mut buffer).await {
                if count == 0 {
                    break;
                }
                let _ = stream.write_all(&buffer[..count]).await;
            }
        }
    });
    let (connect_job, local_addr) = establish_session(
        &mut listener_client,
        &mut connector_client,
        target_addr.port(),
        50,
        150,
    )
    .await;
    setup.hub.freeze_control("CONNECTOR1", true);
    let error =
        wait_for_job_ended(&mut connector_client, &connect_job, Duration::from_secs(3)).await;
    assert!(error.is_some(), "frozen session must fail without PONG");
    wait_until(Duration::from_secs(3), || async {
        tokio::net::TcpStream::connect(local_addr).await.is_err()
    })
    .await;
    assert!(
        status_jobs(&mut listener_client)
            .await
            .iter()
            .any(|job| job.name == "foo"),
        "listener stays alive after lease expiry"
    );
    target_task.abort();
    setup.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn unauthorized_peer_and_unknown_method_are_denied_before_tcp() {
    // Unapproved peer: listener has no local approval for CONNECTOR1.
    let setup = PairSetup::new(false).await;
    let mut listener_client = setup.listener_client().await;
    let mut connector_client = setup.connector_client().await;
    let target_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let target_addr = target_listener.local_addr().unwrap();
    let accepted = Arc::new(AtomicUsize::new(0));
    let accepted_clone = accepted.clone();
    let target_task = tokio::spawn(async move {
        while let Ok((_stream, _)) = target_listener.accept().await {
            accepted_clone.fetch_add(1, Ordering::SeqCst);
        }
    });
    start_listen(&mut listener_client, target_addr.port(), 100, 500).await;
    let _ = wait_for_job_state(&mut listener_client, "listening").await;
    let bind_port = free_loopback_port().await;
    let connect_job = start_connect(&mut connector_client, bind_port).await;
    let error =
        wait_for_job_ended(&mut connector_client, &connect_job, Duration::from_secs(4)).await;
    let error = error.expect("unauthorized connect must fail");
    assert_eq!(error.code, "NO_RESPONSE");
    assert_eq!(error.exit_code(), 4);
    assert_eq!(accepted.load(Ordering::SeqCst), 0);
    assert!(
        status_jobs(&mut listener_client)
            .await
            .iter()
            .any(|job| job.name == "foo"),
        "listener survives untrusted discovery probes"
    );
    target_task.abort();
    setup.shutdown().await;

    // Unknown/TOTP HELLO method: authorized peer, but listener policy denies
    // the method before READY or any target connection.
    let setup = PairSetup::new(true).await;
    setup.hub.set_tamper_hello_method(Some("totp-v1"));
    let mut listener_client = setup.listener_client().await;
    let mut connector_client = setup.connector_client().await;
    let target_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let target_addr = target_listener.local_addr().unwrap();
    let accepted = Arc::new(AtomicUsize::new(0));
    let accepted_clone = accepted.clone();
    let target_task = tokio::spawn(async move {
        while let Ok((_stream, _)) = target_listener.accept().await {
            accepted_clone.fetch_add(1, Ordering::SeqCst);
        }
    });
    start_listen(&mut listener_client, target_addr.port(), 100, 500).await;
    let _ = wait_for_job_state(&mut listener_client, "listening").await;
    let bind_port = free_loopback_port().await;
    let connect_job = start_connect(&mut connector_client, bind_port).await;
    let error =
        wait_for_job_ended(&mut connector_client, &connect_job, Duration::from_secs(4)).await;
    assert!(error.is_some(), "unsupported method must not reach READY");
    assert_eq!(accepted.load(Ordering::SeqCst), 0);
    assert!(
        status_jobs(&mut listener_client)
            .await
            .iter()
            .any(|job| job.name == "foo"),
        "listener survives unsupported authorization method"
    );
    target_task.abort();
    setup.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn http_fixture_loads_assets_and_streams_over_loopback_session() {
    let setup = PairSetup::new(true).await;
    let mut listener_client = setup.listener_client().await;
    let mut connector_client = setup.connector_client().await;
    let target_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let target_addr = target_listener.local_addr().unwrap();
    let target_task = tokio::spawn(async move {
        while let Ok((mut stream, _)) = target_listener.accept().await {
            let mut request = Vec::new();
            let mut buffer = [0u8; 1024];
            loop {
                let count = match stream.read(&mut buffer).await {
                    Ok(0) | Err(_) => break,
                    Ok(count) => count,
                };
                request.extend_from_slice(&buffer[..count]);
                if request.windows(4).any(|window| window == b"\r\n\r\n") {
                    break;
                }
            }
            let text = String::from_utf8_lossy(&request);
            let (path, body) = if text.starts_with("GET /index.html") {
                ("/index.html", "mxcat-ok\n")
            } else {
                ("/asset.txt", "asset-body-streamed\n")
            };
            let _ = path;
            let response = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            let _ = stream.write_all(response.as_bytes()).await;
            let _ = stream.shutdown().await;
        }
    });
    let (_connect_job, local_addr) = establish_session(
        &mut listener_client,
        &mut connector_client,
        target_addr.port(),
        100,
        600,
    )
    .await;
    for (path, expected_body) in [
        ("/index.html", "mxcat-ok\n"),
        ("/asset.txt", "asset-body-streamed\n"),
    ] {
        let mut app = tokio::net::TcpStream::connect(local_addr).await.unwrap();
        let request =
            format!("GET {path} HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n");
        app.write_all(request.as_bytes()).await.unwrap();
        let mut response = Vec::new();
        app.read_to_end(&mut response).await.unwrap();
        let response = String::from_utf8(response).unwrap();
        assert!(response.starts_with("HTTP/1.1 200 OK"), "{response}");
        assert!(response.ends_with(expected_body), "{response}");
    }
    let _ = connector_client
        .call(IpcRequest::Stop {
            selector: mxcat_runtime::StopSelectorWire::Name { name: "foo".into() },
        })
        .await
        .unwrap();
    let _ = listener_client
        .call(IpcRequest::Stop {
            selector: mxcat_runtime::StopSelectorWire::Name { name: "foo".into() },
        })
        .await
        .unwrap();
    target_task.abort();
    setup.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn discover_command_reports_named_and_list_offers() {
    let setup = PairSetup::new(true).await;
    let mut listener_client = setup.listener_client().await;
    let mut connector_client = setup.connector_client().await;
    let target_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let target_addr = target_listener.local_addr().unwrap();
    start_listen(&mut listener_client, target_addr.port(), 100, 500).await;
    let _ = wait_for_job_state(&mut listener_client, "listening").await;

    let named = connector_client
        .call(IpcRequest::Discover {
            name: Some("foo".into()),
            discovery_timeout_ms: Some(400),
        })
        .await
        .unwrap();
    match named {
        IpcResult::Discovered { services } => {
            assert_eq!(services.len(), 1);
            let offer = &services[0];
            assert_eq!(offer.service, "foo");
            assert_eq!(offer.device, "LISTENER1");
            assert_eq!(offer.port, target_addr.port());
            assert_eq!(offer.mode, "exclusive");
            assert_eq!(offer.availability, "available");
        }
        other => panic!("expected discovered, got {other:?}"),
    }
    let list = connector_client
        .call(IpcRequest::Discover {
            name: None,
            discovery_timeout_ms: Some(400),
        })
        .await
        .unwrap();
    match list {
        IpcResult::Discovered { services } => {
            assert!(services.iter().any(|offer| offer.service == "foo"));
        }
        other => panic!("expected discovered list, got {other:?}"),
    }
    let _ = listener_client
        .call(IpcRequest::Stop {
            selector: mxcat_runtime::StopSelectorWire::Name { name: "foo".into() },
        })
        .await
        .unwrap();
    setup.shutdown().await;
}
