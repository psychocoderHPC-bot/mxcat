// SPDX-FileCopyrightText: 2026 mxcat contributors
// SPDX-License-Identifier: MPL-2.0

mod engine_common;

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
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
    let request = ListenRequest {
        name: "foo".into(),
        target: format!("127.0.0.1:{target_port}"),
        mode: mxcat_runtime::ListenerModeWire::Exclusive,
        max_clients: None,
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

async fn start_connect(client: &mut mxcat_runtime::IpcClient, bind_port: u16) -> String {
    start_connect_with_wait(client, bind_port, 1_000).await
}

async fn start_connect_with_wait(
    client: &mut mxcat_runtime::IpcClient,
    bind_port: u16,
    wait_ms: u64,
) -> String {
    let request = ConnectRequest {
        name: "foo".into(),
        bind: Some(format!("127.0.0.1:{bind_port}")),
        interface: None,
        port: None,
        allow_from: Vec::new(),
        device: None,
        wait_ms,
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

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn sync_failure_stops_admissions_until_trust_refresh() {
    let setup = PairSetup::new(true).await;
    let mut listener_client = setup.listener_client().await;
    let mut connector_client = setup.connector_client().await;
    let target_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let target_addr = target_listener.local_addr().unwrap();
    let target_task =
        tokio::spawn(async move { while let Ok((_stream, _)) = target_listener.accept().await {} });
    start_listen(&mut listener_client, target_addr.port(), 100, 500).await;
    let _ = wait_for_job_state(&mut listener_client, "listening").await;

    // Stop admissions with a sync failure.
    setup.hub.deliver_sync_control(
        "LISTENER1",
        mxcat_runtime::SyncControl::Failed {
            reason: mxcat_runtime::SyncFailure::Transient("offline".into()),
        },
    );
    tokio::time::sleep(Duration::from_millis(80)).await;
    let bind_port = free_loopback_port().await;
    let failed_job = start_connect_with_wait(&mut connector_client, bind_port, 0).await;
    let error = wait_for_job_ended(&mut connector_client, &failed_job, Duration::from_secs(3))
        .await
        .expect("connect during sync failure must fail");
    assert_eq!(error.code, "BUSY");
    assert_eq!(error.exit_code(), 6);

    // Sync restored alone keeps admissions closed until trust refresh completes.
    setup
        .hub
        .deliver_sync_control("LISTENER1", mxcat_runtime::SyncControl::Restored);
    tokio::time::sleep(Duration::from_millis(80)).await;
    let bind_port = free_loopback_port().await;
    let still_blocked = start_connect_with_wait(&mut connector_client, bind_port, 0).await;
    let error = wait_for_job_ended(
        &mut connector_client,
        &still_blocked,
        Duration::from_secs(3),
    )
    .await
    .expect("connect before trust refresh must fail");
    assert_eq!(error.code, "BUSY");

    // Trust refresh completes and new admissions succeed.
    setup
        .hub
        .deliver_sync_control("LISTENER1", mxcat_runtime::SyncControl::TrustRefreshed);
    tokio::time::sleep(Duration::from_millis(80)).await;
    let bind_port = free_loopback_port().await;
    let _job = start_connect(&mut connector_client, bind_port).await;
    let (_ready_job, _local, peer, _path) =
        wait_for_ready_event(&mut connector_client, "connect").await;
    assert_eq!(peer.as_deref(), Some("LISTENER1"));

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
async fn trust_change_revokes_active_session_and_approval() {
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

    setup.hub.deliver_sync_control(
        "LISTENER1",
        mxcat_runtime::SyncControl::TrustChanged {
            revoked_devices: vec!["CONNECTOR1".into()],
            changed_devices: Vec::new(),
        },
    );
    let mut trailing = Vec::new();
    tokio::time::timeout(Duration::from_secs(3), app.read_to_end(&mut trailing))
        .await
        .expect("trust change tears down local socket")
        .unwrap();
    assert!(trailing.is_empty());
    let _ = wait_for_job_ended(&mut connector_client, &connect_job, Duration::from_secs(3))
        .await
        .expect("trust change ends connector job with error");
    match listener_client.call(IpcRequest::Devices).await.unwrap() {
        IpcResult::Devices { devices } => {
            let peer = devices
                .iter()
                .find(|device| device.device_id == "CONNECTOR1")
                .expect("peer listed");
            assert!(!peer.approved, "trust refresh removed local approval");
        }
        other => panic!("expected devices, got {other:?}"),
    }
    let _ = listener_client
        .call(IpcRequest::Stop {
            selector: mxcat_runtime::StopSelectorWire::Name { name: "foo".into() },
        })
        .await
        .unwrap();
    target_task.abort();
    setup.shutdown().await;
}
