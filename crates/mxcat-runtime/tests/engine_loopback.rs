// SPDX-FileCopyrightText: 2026 mxcat contributors
// SPDX-License-Identifier: MPL-2.0

mod engine_common;

use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use engine_common::*;
use mxcat_matrix::Clock;
use mxcat_runtime::{
    AuthRefreshStatus, ConnectRequest, DaemonConfig, EngineContext, EngineError, IpcRequest,
    IpcResult, ListenRequest, MatrixBackend, RefreshOutcome, RuntimeEngine, SystemClock,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio_util::sync::CancellationToken;

struct PairSetup {
    env: EngineEnv,
    hub: Arc<LoopbackHub>,
    listener_paths: mxcat_runtime::ProfilePaths,
    connector_paths: mxcat_runtime::ProfilePaths,
    listener_engine: Arc<RuntimeEngine>,
    connector_engine: Arc<RuntimeEngine>,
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
        Self::new_with_monotonic_clock(
            listener_approves_connector,
            Arc::new(mxcat_runtime::SystemSuspendClock),
        )
        .await
    }

    async fn new_with_monotonic_clock(
        listener_approves_connector: bool,
        monotonic_clock: Arc<dyn mxcat_runtime::SuspendAwareClock>,
    ) -> Self {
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
        let listener_engine = Arc::new(RuntimeEngine::with_backends_and_clocks(
            LoopbackBackend::new(
                hub.clone(),
                loopback_identity("@alice:example.org", "LISTENER1", listener_key),
            ),
            LoopbackRtcBackend::new(hub.clone(), "LISTENER1"),
            Arc::new(mxcat_runtime::SystemClock),
            monotonic_clock.clone(),
        ));
        let connector_engine = Arc::new(RuntimeEngine::with_backends_and_clocks(
            LoopbackBackend::new(
                hub.clone(),
                loopback_identity("@alice:example.org", "CONNECTOR1", connector_key),
            ),
            LoopbackRtcBackend::new(hub.clone(), "CONNECTOR1"),
            Arc::new(mxcat_runtime::SystemClock),
            monotonic_clock,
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
            listener_engine,
            connector_engine,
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
    start_listen_with_handshake(
        client,
        target_port,
        heartbeat_ms,
        timeout_ms,
        30_000,
        mode,
        max_clients,
    )
    .await
}

async fn start_listen_with_handshake(
    client: &mut mxcat_runtime::IpcClient,
    target_port: u16,
    heartbeat_ms: u64,
    timeout_ms: u64,
    handshake_timeout_ms: u64,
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
        handshake_timeout_ms,
        ice: mxcat_runtime::IcePolicyWire {
            stun: Vec::new(),
            no_stun: true,
            turn: mxcat_runtime::TurnModeWire::Off,
            relay_only: false,
            ip_family: mxcat_runtime::IpFamilyWire::Auto,
            network_consent: false,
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

async fn http_get(addr: std::net::SocketAddr, path: &str) -> (String, Vec<u8>) {
    let mut app =
        tokio::time::timeout(Duration::from_secs(3), tokio::net::TcpStream::connect(addr))
            .await
            .expect("asset connect timeout")
            .expect("asset connect local");
    let request = format!("GET {path} HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n");
    app.write_all(request.as_bytes()).await.unwrap();
    let mut response = Vec::new();
    tokio::time::timeout(Duration::from_secs(5), app.read_to_end(&mut response))
        .await
        .expect("asset response timeout")
        .expect("asset response read");
    let split = response
        .windows(4)
        .position(|window| window == b"\r\n\r\n")
        .expect("HTTP header terminator")
        + 4;
    let headers = String::from_utf8(response[..split].to_vec()).expect("utf8 HTTP headers");
    (headers, response[split..].to_vec())
}

fn decode_chunked(mut body: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    loop {
        let line_end = body
            .windows(2)
            .position(|window| window == b"\r\n")
            .expect("chunk size line terminator");
        let size_text = std::str::from_utf8(&body[..line_end]).expect("chunk size utf8");
        let size = usize::from_str_radix(size_text.trim(), 16).expect("hex chunk size");
        body = &body[line_end + 2..];
        if size == 0 {
            assert_eq!(body, b"\r\n", "missing terminal chunk terminator");
            break;
        }
        assert!(body.len() >= size + 2, "chunk payload truncated");
        out.extend_from_slice(&body[..size]);
        assert_eq!(&body[size..size + 2], b"\r\n", "chunk payload terminator");
        body = &body[size + 2..];
    }
    out
}

fn masked_ws_frame(opcode: u8, payload: &[u8], mask: [u8; 4]) -> Vec<u8> {
    let mut frame = Vec::with_capacity(14 + payload.len());
    frame.push(0x80 | (opcode & 0x0F));
    if payload.len() <= 125 {
        frame.push(0x80 | u8::try_from(payload.len()).expect("short client frame length fits u8"));
    } else if payload.len() <= usize::from(u16::MAX) {
        frame.push(0x80 | 126);
        frame.extend_from_slice(
            &u16::try_from(payload.len())
                .expect("medium client frame length fits u16")
                .to_be_bytes(),
        );
    } else {
        frame.push(0x80 | 127);
        frame.extend_from_slice(
            &u64::try_from(payload.len())
                .expect("client frame length fits u64")
                .to_be_bytes(),
        );
    }
    frame.extend_from_slice(&mask);
    for (index, byte) in payload.iter().enumerate() {
        frame.push(byte ^ mask[index % 4]);
    }
    frame
}

async fn read_ws_server_frame(stream: &mut tokio::net::TcpStream) -> (u8, Vec<u8>) {
    let mut head = [0u8; 2];
    tokio::time::timeout(Duration::from_secs(3), stream.read_exact(&mut head))
        .await
        .expect("WebSocket frame header timeout")
        .expect("WebSocket frame header");
    assert_eq!(head[0] & 0x80, 0x80, "server frame must set FIN");
    assert_eq!(head[0] & 0x70, 0, "server frame RSV bits must be zero");
    assert_eq!(head[1] & 0x80, 0, "server frames must not be masked");
    let opcode = head[0] & 0x0F;
    let payload_len = match head[1] & 0x7F {
        length @ 0..=125 => usize::from(length),
        126 => {
            let mut bytes = [0u8; 2];
            tokio::time::timeout(Duration::from_secs(3), stream.read_exact(&mut bytes))
                .await
                .expect("WebSocket extended length timeout")
                .expect("WebSocket extended length");
            usize::from(u16::from_be_bytes(bytes))
        }
        127 => {
            let mut bytes = [0u8; 8];
            tokio::time::timeout(Duration::from_secs(3), stream.read_exact(&mut bytes))
                .await
                .expect("WebSocket long length timeout")
                .expect("WebSocket long length");
            usize::try_from(u64::from_be_bytes(bytes)).expect("server frame length fits usize")
        }
        _ => unreachable!("7-bit WebSocket length field is at most 127"),
    };
    let mut payload = vec![0u8; payload_len];
    tokio::time::timeout(Duration::from_secs(3), stream.read_exact(&mut payload))
        .await
        .expect("WebSocket payload timeout")
        .expect("WebSocket payload");
    (opcode, payload)
}

async fn websocket_connect(
    addr: std::net::SocketAddr,
    path: &str,
    key: &str,
) -> tokio::net::TcpStream {
    let mut app =
        tokio::time::timeout(Duration::from_secs(3), tokio::net::TcpStream::connect(addr))
            .await
            .expect("WebSocket connect timeout")
            .expect("WebSocket connect local");
    let request = format!(
        "GET {path} HTTP/1.1\r\nHost: 127.0.0.1\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: {key}\r\nSec-WebSocket-Version: 13\r\n\r\n"
    );
    app.write_all(request.as_bytes()).await.unwrap();
    let mut headers = Vec::new();
    let mut byte = [0u8; 1];
    loop {
        tokio::time::timeout(Duration::from_secs(3), app.read_exact(&mut byte))
            .await
            .expect("WebSocket handshake timeout")
            .expect("WebSocket handshake read");
        headers.push(byte[0]);
        if headers.len() >= 4 && headers[headers.len() - 4..] == *b"\r\n\r\n" {
            break;
        }
        assert!(headers.len() < 16 * 1024, "WebSocket handshake too large");
    }
    let text = String::from_utf8(headers).expect("utf8 WebSocket handshake");
    assert!(
        text.starts_with("HTTP/1.1 101 Switching Protocols\r\n"),
        "unexpected WebSocket status: {text}"
    );
    let expected_accept = format!(
        "Sec-WebSocket-Accept: {}\r\n",
        http_ws::websocket_accept(key)
    );
    assert!(
        text.contains(&expected_accept),
        "missing WebSocket accept header: {text}"
    );
    app
}

async fn wait_for_job_streams(
    label: &str,
    client: &mut mxcat_runtime::IpcClient,
    expected: u32,
    timeout: Duration,
) {
    let deadline = tokio::time::Instant::now() + timeout;
    loop {
        let jobs = status_jobs(client).await;
        if let Some(job) = jobs.iter().find(|job| job.name == "foo")
            && job.streams == expected
        {
            return;
        }
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        assert!(
            !remaining.is_zero(),
            "{label}: timed out waiting for {expected} active streams; jobs={jobs:?}"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

async fn wait_for_atomic(label: &str, counter: &AtomicUsize, expected: usize, timeout: Duration) {
    let deadline = tokio::time::Instant::now() + timeout;
    loop {
        let value = counter.load(Ordering::SeqCst);
        if value == expected {
            return;
        }
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        assert!(
            !remaining.is_zero(),
            "{label}: expected {expected}, observed {value}"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

async fn stop_named_job(client: &mut mxcat_runtime::IpcClient) {
    let stopped = client
        .call(IpcRequest::Stop {
            selector: mxcat_runtime::StopSelectorWire::Name { name: "foo".into() },
        })
        .await
        .unwrap();
    assert!(matches!(stopped, IpcResult::Stopped { .. }));
}

struct BlockedTarget {
    addr: std::net::SocketAddr,
    blocked: Arc<AtomicUsize>,
    echoed: Arc<AtomicUsize>,
    blocked_streams: Arc<tokio::sync::Mutex<Vec<tokio::net::TcpStream>>>,
    echo_mode: Arc<AtomicBool>,
    task: tokio::task::JoinHandle<()>,
}

impl BlockedTarget {
    async fn start() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let blocked = Arc::new(AtomicUsize::new(0));
        let echoed = Arc::new(AtomicUsize::new(0));
        let blocked_streams =
            Arc::new(tokio::sync::Mutex::new(Vec::<tokio::net::TcpStream>::new()));
        let echo_mode = Arc::new(AtomicBool::new(false));
        let task = tokio::spawn({
            let blocked = Arc::clone(&blocked);
            let echoed = Arc::clone(&echoed);
            let blocked_streams = Arc::clone(&blocked_streams);
            let echo_mode = Arc::clone(&echo_mode);
            async move {
                let mut echoes = tokio::task::JoinSet::new();
                loop {
                    tokio::select! {
                        biased;
                        accepted = listener.accept() => {
                            let Ok((mut stream, _)) = accepted else { break; };
                            if echo_mode.load(Ordering::SeqCst) {
                                echoed.fetch_add(1, Ordering::SeqCst);
                                echoes.spawn(async move {
                                    let mut buffer = [0u8; 1024];
                                    loop {
                                        match stream.read(&mut buffer).await {
                                            Ok(0) => break,
                                            Ok(count) => {
                                                if stream.write_all(&buffer[..count]).await.is_err() {
                                                    break;
                                                }
                                            }
                                            Err(_) => break,
                                        }
                                    }
                                    let _ = stream.shutdown().await;
                                });
                            } else {
                                blocked.fetch_add(1, Ordering::SeqCst);
                                blocked_streams.lock().await.push(stream);
                            }
                        }
                        Some(_) = echoes.join_next(), if !echoes.is_empty() => {}
                    }
                }
                echoes.abort_all();
            }
        });
        Self {
            addr,
            blocked,
            echoed,
            blocked_streams,
            echo_mode,
            task,
        }
    }

    async fn release_blocked(&self) {
        self.echo_mode.store(true, Ordering::SeqCst);
        self.blocked_streams.lock().await.clear();
    }

    async fn shutdown(self) {
        self.task.abort();
        let _ = self.task.await;
        self.blocked_streams.lock().await.clear();
    }
}

async fn connect_ready(
    client: &mut mxcat_runtime::IpcClient,
    wait_ms: u64,
) -> (String, Option<String>, Option<String>, Option<String>) {
    let outcome = connect_job_with_bind_retry(client, Duration::from_secs(45), |bind| {
        connect_request("foo", bind, wait_ms, 300)
    })
    .await;
    match outcome {
        ConnectAttemptOutcome::Ready {
            job,
            local,
            peer,
            path,
        } => (job, local, peer, path),
        ConnectAttemptOutcome::Ended { job, status, error } => {
            panic!("connect job {job} ended with status {status} before ready event: {error:?}")
        }
    }
}

async fn connect_ended(
    client: &mut mxcat_runtime::IpcClient,
    wait_ms: u64,
    timeout: Duration,
) -> mxcat_runtime::IpcError {
    let outcome = connect_job_with_bind_retry(client, timeout, |bind| {
        connect_request("foo", bind, wait_ms, 300)
    })
    .await;
    match outcome {
        ConnectAttemptOutcome::Ended { job, status, error } => error.unwrap_or_else(|| {
            panic!("connect job {job} ended with status {status} without error")
        }),
        ConnectAttemptOutcome::Ready { job, .. } => {
            panic!("connect job {job} became ready when failure was expected")
        }
    }
}

async fn start_connect_job(client: &mut mxcat_runtime::IpcClient, wait_ms: u64) -> String {
    let bind_port = free_loopback_port().await;
    let request = connect_request("foo", &format!("127.0.0.1:{bind_port}"), wait_ms, 300);
    match client
        .call(IpcRequest::Connect { job: request })
        .await
        .unwrap()
    {
        IpcResult::JobAccepted { job, .. } => job,
        other => panic!("expected JobAccepted, got {other:?}"),
    }
}

async fn connect_ready_after_offer(
    client: &mut mxcat_runtime::IpcClient,
    engine: &RuntimeEngine,
    clock: &ManualSuspendClock,
    wait_ms: u64,
) -> (String, Option<String>, Option<String>, Option<String>) {
    const MAX_ATTEMPTS: usize = 16;
    for attempt in 0..MAX_ATTEMPTS {
        let baseline = engine.protocol_events_processed();
        let job = start_connect_job(client, wait_ms).await;
        wait_until(Duration::from_secs(5), || async {
            engine.protocol_events_processed() > baseline
        })
        .await;
        // Advance exactly once after the connector actor processed the offer;
        // this expires the deterministic discovery collection window while the
        // rest of the handshake stays on a frozen clock.
        clock.advance_ms(300);
        let outcome = wait_for_connect_attempt(client, &job, Duration::from_secs(45)).await;
        match outcome {
            ConnectAttemptOutcome::Ready {
                job,
                local,
                peer,
                path,
            } => return (job, local, peer, path),
            ConnectAttemptOutcome::Ended {
                error: Some(error), ..
            } if error.code == "ADDRESS_IN_USE" && attempt + 1 < MAX_ATTEMPTS => continue,
            ConnectAttemptOutcome::Ended { job, status, error } => {
                panic!("connect job {job} ended with status {status} before ready event: {error:?}")
            }
        }
    }
    unreachable!("connect bind retry attempts exhausted")
}

async fn wait_for_heartbeat_pong(
    label: &str,
    engine: &RuntimeEngine,
    baseline: u64,
    timeout: Duration,
) {
    let deadline = tokio::time::Instant::now() + timeout;
    loop {
        let processed = engine.heartbeat_pongs_processed();
        if processed > baseline {
            return;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "{label}: no heartbeat PONG processed (baseline {baseline}, observed {processed})"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

async fn establish_session_with_manual_clock(
    listener_client: &mut mxcat_runtime::IpcClient,
    connector_client: &mut mxcat_runtime::IpcClient,
    connector_engine: &RuntimeEngine,
    clock: &ManualSuspendClock,
    target_port: u16,
    heartbeat_ms: u64,
    timeout_ms: u64,
) -> (String, std::net::SocketAddr) {
    start_listen(listener_client, target_port, heartbeat_ms, timeout_ms).await;
    let _ = wait_for_job_state(listener_client, "listening").await;
    let (ready_job, local, peer, path) =
        connect_ready_after_offer(connector_client, connector_engine, clock, 60_000).await;
    assert_eq!(peer.as_deref(), Some("LISTENER1"));
    assert_eq!(path.as_deref(), Some("direct"));
    let local = local.expect("local bind reported");
    let local_addr: std::net::SocketAddr = local.parse().expect("parse local addr");
    (ready_job, local_addr)
}

async fn discover_after_offer_with_manual_clock(
    client: &mut mxcat_runtime::IpcClient,
    engine: &RuntimeEngine,
    clock: &ManualSuspendClock,
    service: Option<String>,
    discovery_timeout_ms: u64,
) -> IpcResult {
    let baseline = engine.protocol_events_processed();
    let call = client.call(IpcRequest::Discover {
        name: service,
        discovery_timeout_ms: Some(discovery_timeout_ms),
    });
    let advance = async {
        wait_until(Duration::from_secs(5), || async {
            engine.protocol_events_processed() > baseline
        })
        .await;
        clock.advance_ms(discovery_timeout_ms);
    };
    tokio::time::timeout(Duration::from_secs(5), async {
        let (result, ()) = tokio::join!(call, advance);
        result
    })
    .await
    .expect("discovery stalled under blocked streams")
    .expect("discovery request failed")
}

async fn assert_job_active_streams(
    label: &str,
    client: &mut mxcat_runtime::IpcClient,
    expected_streams: u32,
) {
    let jobs = tokio::time::timeout(Duration::from_secs(1), status_jobs(client))
        .await
        .unwrap_or_else(|_| panic!("{label} status stalled under blocked streams"));
    let job = jobs
        .iter()
        .find(|job| job.name == "foo")
        .unwrap_or_else(|| panic!("{label} job disappeared under blocked load"));
    assert_eq!(
        job.state, "active",
        "{label} lease expired under blocked load"
    );
    assert_eq!(
        job.streams, expected_streams,
        "{label} stream count changed under blocked load"
    );
}

fn record_writer_exit(first_exit: &Mutex<Option<String>>, detail: String) {
    let mut guard = first_exit.lock().expect("writer exit mutex poisoned");
    if guard.is_none() {
        *guard = Some(detail);
    }
}

fn writer_exit_detail(first_exit: &Mutex<Option<String>>) -> String {
    first_exit
        .lock()
        .expect("writer exit mutex poisoned")
        .clone()
        .unwrap_or_else(|| "<no writer exit recorded>".to_owned())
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
    let (ready_job, local, peer, path) = connect_ready(connector_client, 1_000).await;
    assert_eq!(peer.as_deref(), Some("LISTENER1"));
    assert_eq!(path.as_deref(), Some("direct"));
    let local = local.expect("local bind reported");
    let local_addr: std::net::SocketAddr = local.parse().expect("parse local addr");
    (ready_job, local_addr)
}

async fn wait_for_sync_control_processed(engine: &RuntimeEngine, expected: u64) {
    wait_until(Duration::from_secs(3), || async {
        engine.sync_controls_processed() >= expected
    })
    .await;
}

type EngineDaemonHandle =
    tokio::task::JoinHandle<Result<mxcat_runtime::DaemonExitReport, mxcat_runtime::DaemonError>>;

struct MultiSetup {
    env: EngineEnv,
    listener_paths: mxcat_runtime::ProfilePaths,
    listener_cancel: CancellationToken,
    listener_handle: EngineDaemonHandle,
    connector_engines: Vec<Arc<RuntimeEngine>>,
    connectors: Vec<(
        mxcat_runtime::ProfilePaths,
        CancellationToken,
        EngineDaemonHandle,
    )>,
}

impl MultiSetup {
    async fn new() -> Self {
        Self::new_with_monotonic_clock(Arc::new(mxcat_runtime::SystemSuspendClock)).await
    }

    async fn new_with_monotonic_clock(
        monotonic_clock: Arc<dyn mxcat_runtime::SuspendAwareClock>,
    ) -> Self {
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
        let listener_engine = Arc::new(RuntimeEngine::with_backends_and_clocks(
            LoopbackBackend::new(
                hub.clone(),
                loopback_identity("@alice:example.org", "LISTENER1", listener_key),
            ),
            LoopbackRtcBackend::new(hub.clone(), "LISTENER1"),
            Arc::new(mxcat_runtime::SystemClock),
            monotonic_clock.clone(),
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
        let mut connector_engines = Vec::new();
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
            let engine = Arc::new(RuntimeEngine::with_backends_and_clocks(
                LoopbackBackend::new(
                    hub.clone(),
                    loopback_identity("@alice:example.org", device, key),
                ),
                LoopbackRtcBackend::new(hub.clone(), device),
                Arc::new(mxcat_runtime::SystemClock),
                monotonic_clock.clone(),
            ));
            let cancel = CancellationToken::new();
            connector_engines.push(Arc::clone(&engine));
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
            connector_engines,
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

struct ManualSuspendClock {
    now_ms: AtomicU64,
}

impl ManualSuspendClock {
    fn new(now_ms: u64) -> Arc<Self> {
        Arc::new(Self {
            now_ms: AtomicU64::new(now_ms),
        })
    }

    fn advance_ms(&self, delta_ms: u64) -> u64 {
        self.now_ms.fetch_add(delta_ms, Ordering::SeqCst) + delta_ms
    }
}

impl mxcat_runtime::SuspendAwareClock for ManualSuspendClock {
    fn now_millis(&self) -> u64 {
        self.now_ms.load(Ordering::SeqCst)
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn suspend_clock_jump_expires_lease_before_new_admission_and_blocks_stale_io() {
    let clock = ManualSuspendClock::new(10_000_000);
    let setup = MultiSetup::new_with_monotonic_clock(clock.clone()).await;
    let mut listener_client = setup.listener_client().await;
    let target_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let target_addr = target_listener.local_addr().unwrap();
    let target_task = tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = target_listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let mut buffer = [0u8; 1024];
                while let Ok(count) = stream.read(&mut buffer).await {
                    if count == 0 {
                        break;
                    }
                    if stream.write_all(&buffer[..count]).await.is_err() {
                        break;
                    }
                }
                let _ = stream.shutdown().await;
            });
        }
    });
    // Keep the manual clock frozen until the first session is ready; stepping
    // it while discovery is asynchronous can consume the connect budget under
    // load and make this test time out nondeterministically.
    start_listen_with_handshake(
        &mut listener_client,
        target_addr.port(),
        10_000,
        30_000,
        60_000,
        mxcat_runtime::ListenerModeWire::Exclusive,
        None,
    )
    .await;
    let _ = wait_for_job_state(&mut listener_client, "listening").await;

    let mut connector1 = setup.connector_client(0).await;
    let mut connector2 = setup.connector_client(1).await;
    let (job1, local1, peer1, path1) =
        connect_ready_after_offer(&mut connector1, &setup.connector_engines[0], &clock, 60_000)
            .await;
    assert_eq!(peer1.as_deref(), Some("LISTENER1"));
    assert_eq!(path1.as_deref(), Some("direct"));
    let old_addr: std::net::SocketAddr = local1.expect("connector1 local").parse().unwrap();
    let before = b"before-suspend".to_vec();
    assert_eq!(tcp_roundtrip(old_addr, before.clone()).await, before);

    // Open an idle stream that must not forward bytes after the jump.
    let mut stale_stream = tokio::time::timeout(
        Duration::from_secs(3),
        tokio::net::TcpStream::connect(old_addr),
    )
    .await
    .expect("stale stream connect timeout")
    .expect("stale stream connect");
    let before_stream = b"before-stale-stream";
    stale_stream.write_all(before_stream).await.unwrap();
    let mut echoed = [0u8; 19];
    tokio::time::timeout(Duration::from_secs(3), stale_stream.read_exact(&mut echoed))
        .await
        .expect("stale stream echo timeout")
        .expect("stale stream echo read");
    assert_eq!(&echoed, before_stream);

    // Simulate an OS suspend: boottime advances past the heartbeat (10 s),
    // suspect (15 s), and release (30 s) deadlines while tokio timers and wall
    // time do not advance. The next admission must observe the expired
    // exclusive lease before granting work, not return BUSY.
    clock.advance_ms(40_000);

    // Before any new actor message or IPC call, stale stream I/O and a stale
    // local connect must fail closed on the suspend-aware lease deadline.
    let _ = stale_stream.write_all(b"after-jump").await;
    let mut stale_reply = [0u8; 10];
    match tokio::time::timeout(Duration::from_secs(2), stale_stream.read(&mut stale_reply)).await {
        Ok(Ok(0)) | Ok(Err(_)) => {}
        Ok(Ok(count)) => panic!("stale stream forwarded {count} bytes after suspend jump"),
        Err(_) => panic!("stale stream read hung after suspend jump"),
    }
    match tokio::time::timeout(
        Duration::from_secs(2),
        tokio::net::TcpStream::connect(old_addr),
    )
    .await
    {
        Ok(Ok(mut stream)) => {
            let _ = stream.write_all(b"stale-connect").await;
            let mut reply = [0u8; 13];
            match tokio::time::timeout(Duration::from_secs(2), stream.read(&mut reply)).await {
                Ok(Ok(0)) | Ok(Err(_)) => {}
                Ok(Ok(count)) => {
                    panic!("stale connect forwarded {count} bytes after suspend jump")
                }
                Err(_) => panic!("stale connect read hung after suspend jump"),
            }
        }
        Ok(Err(_)) => {}
        Err(_) => panic!("stale connect attempt hung after suspend jump"),
    }

    let (_job2, local2, peer2, path2) =
        connect_ready_after_offer(&mut connector2, &setup.connector_engines[1], &clock, 60_000)
            .await;
    assert_eq!(peer2.as_deref(), Some("LISTENER1"));
    assert_eq!(path2.as_deref(), Some("direct"));
    let new_addr: std::net::SocketAddr = local2.expect("connector2 local").parse().unwrap();
    let after = b"after-resume".to_vec();
    assert_eq!(tcp_roundtrip(new_addr, after.clone()).await, after);

    let old_error = wait_for_job_ended(&mut connector1, &job1, Duration::from_secs(3)).await;
    assert!(
        old_error.is_some(),
        "expired connector session must fail instead of auto-reconnecting"
    );
    wait_until(Duration::from_secs(3), || async {
        tokio::net::TcpStream::connect(old_addr).await.is_err()
    })
    .await;
    assert!(
        status_jobs(&mut connector1)
            .await
            .iter()
            .all(|job| job.name != "foo"),
        "stale connector job must be removed"
    );
    assert!(
        status_jobs(&mut connector2)
            .await
            .iter()
            .any(|job| job.name == "foo" && job.state == "active"),
        "fresh connector session must stay active"
    );
    assert!(
        status_jobs(&mut listener_client)
            .await
            .iter()
            .any(|job| job.name == "foo"),
        "listener stays alive after suspend expiry"
    );

    stop_named_job(&mut connector2).await;
    stop_named_job(&mut listener_client).await;
    target_task.abort();
    setup.shutdown().await;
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
    let (_job1, local1, peer1, path1) = connect_ready(&mut connector1, 1_000).await;
    assert_eq!(peer1.as_deref(), Some("LISTENER1"));
    assert_eq!(path1.as_deref(), Some("direct"));
    let local1: std::net::SocketAddr = local1.expect("connector1 local").parse().unwrap();
    let (_job2, local2, peer2, path2) = connect_ready(&mut connector2, 1_000).await;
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
    let (_first_connect_job, local, _, _) = connect_ready(&mut connector_client, 1_000).await;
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
    let (_second_job, local, _, _) = connect_ready(&mut second_client, 1_000).await;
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

#[derive(Clone, Copy)]
enum FullQueueTeardown {
    Revoke,
    Stop,
    Finish,
}

fn established_connector_session_ids(
    hub: &LoopbackHub,
) -> (mxcat_core::SessionId, mxcat_core::AttemptId) {
    for (_, _, message) in hub.sent_protocol().iter().rev() {
        if let (Some(session), Some(attempt)) = (&message.session, &message.attempt) {
            return (
                mxcat_runtime::engine::proto::core_session_id(session).expect("session id"),
                mxcat_runtime::engine::proto::core_attempt_id(attempt).expect("attempt id"),
            );
        }
    }
    panic!("no established connector signaling message found");
}

async fn run_full_queue_teardown(action: FullQueueTeardown, label: &str) {
    let setup = PairSetup::new(true).await;
    // Keep the listener's candidate pump from sending its automatic ice_done
    // so injected ICE messages are accepted for the established session.
    setup.hub.stall_local_ice_gathering("LISTENER1");
    let mut listener_client = setup.listener_client().await;
    let mut connector_client = setup.connector_client().await;
    let target_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let target_addr = target_listener.local_addr().unwrap();
    let target_task = tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = target_listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let mut buffer = [0u8; 1024];
                while let Ok(count) = stream.read(&mut buffer).await {
                    if count == 0 {
                        break;
                    }
                    if stream.write_all(&buffer[..count]).await.is_err() {
                        break;
                    }
                }
                let _ = stream.shutdown().await;
            });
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
    let mut app = tokio::time::timeout(
        Duration::from_secs(3),
        tokio::net::TcpStream::connect(local_addr),
    )
    .await
    .expect("app connect timeout")
    .expect("app connect local");
    app.write_all(b"held").await.unwrap();
    let mut echo = [0u8; 4];
    tokio::time::timeout(Duration::from_secs(3), app.read_exact(&mut echo))
        .await
        .expect("echo timeout")
        .expect("echo read");
    assert_eq!(&echo, b"held");

    let (session_id, attempt_id) = established_connector_session_ids(&setup.hub);
    let service = mxcat_core::ServiceName::new("foo").expect("service");
    let baseline_applied = setup.hub.remote_candidates_applied("CONNECTOR1");
    let baseline_events = setup.connector_engine.protocol_events_processed();
    let candidate_gate = setup.hub.block_next_remote_candidate("CONNECTOR1");
    let inject_ice = |index: u64| {
        let line = format!(
            "candidate:1 1 udp 2122260223 127.0.0.1 {} typ host",
            43000 + index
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
        setup
            .hub
            .inject_protocol("LISTENER1", "CONNECTOR1", true, true, message);
    };
    inject_ice(1);
    assert!(
        candidate_gate.wait_entered(Duration::from_secs(3)).await,
        "{label}: connector driver never reached the blocked candidate"
    );
    // The first command is being processed by the driver. The next 16 fill
    // the bounded driver queue exactly, and the remaining 4 exercise the
    // actor drop path.
    for index in 2..=21 {
        inject_ice(index);
    }
    wait_until(Duration::from_secs(5), || async {
        setup.connector_engine.protocol_events_processed() >= baseline_events + 21
    })
    .await;

    match action {
        FullQueueTeardown::Revoke => {
            let revoked = connector_client
                .call(IpcRequest::Revoke {
                    device: "LISTENER1".into(),
                })
                .await
                .unwrap();
            assert!(matches!(revoked, IpcResult::Revoked { .. }));
        }
        FullQueueTeardown::Stop => {
            stop_named_job(&mut connector_client).await;
        }
        FullQueueTeardown::Finish => {
            let events = setup.connector_engine.protocol_events_processed();
            let close = mxcat_runtime::engine::proto::message_close(
                "CONNECTOR1",
                &service,
                &session_id,
                mxcat_runtime::engine::proto::now_ms(),
            )
            .expect("close message");
            setup
                .hub
                .inject_protocol("LISTENER1", "CONNECTOR1", true, true, close);
            wait_until(Duration::from_secs(5), || async {
                setup.connector_engine.protocol_events_processed() > events
            })
            .await;
        }
    }

    candidate_gate.release();
    let mut trailing = [0u8; 8];
    match tokio::time::timeout(Duration::from_secs(3), app.read(&mut trailing)).await {
        Ok(Ok(0)) => {}
        Ok(Err(_)) => {}
        Ok(Ok(count)) => panic!("{label}: late stream delivered {count} bytes after teardown"),
        Err(_) => panic!("{label}: driver kept the app stream open after queue-full teardown"),
    }
    let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    loop {
        match tokio::time::timeout(
            Duration::from_millis(200),
            tokio::net::TcpStream::connect(local_addr),
        )
        .await
        {
            Ok(Err(_)) => break,
            Ok(Ok(stream)) => {
                drop(stream);
                assert!(
                    tokio::time::Instant::now() < deadline,
                    "{label}: listener accepted a late stream after queue-full teardown"
                );
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            Err(_) => {
                assert!(
                    tokio::time::Instant::now() < deadline,
                    "{label}: connect probe timed out"
                );
            }
        }
    }
    assert_eq!(
        setup.hub.remote_candidates_applied("CONNECTOR1"),
        baseline_applied + 1,
        "{label}: queued commands were applied after queue-full teardown"
    );
    drop(app);
    drop(connector_client);
    drop(listener_client);
    target_task.abort();
    setup.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn full_queue_revoke_tears_down_connector_driver() {
    run_full_queue_teardown(FullQueueTeardown::Revoke, "revoke").await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn full_queue_stop_tears_down_connector_driver() {
    run_full_queue_teardown(FullQueueTeardown::Stop, "stop").await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn full_queue_finish_job_tears_down_connector_driver() {
    run_full_queue_teardown(FullQueueTeardown::Finish, "finish").await;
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
async fn daemon_cancel_closes_live_session_and_open_app_stream() {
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
            tokio::spawn(async move {
                let mut buffer = [0u8; 1024];
                while let Ok(count) = stream.read(&mut buffer).await {
                    if count == 0 {
                        break;
                    }
                    if stream.write_all(&buffer[..count]).await.is_err() {
                        break;
                    }
                }
                let _ = stream.shutdown().await;
            });
        }
    });
    let (_connect_job, local_addr) = establish_session(
        &mut listener_client,
        &mut connector_client,
        target_addr.port(),
        500,
        5_000,
    )
    .await;
    let mut app = tokio::time::timeout(
        Duration::from_secs(3),
        tokio::net::TcpStream::connect(local_addr),
    )
    .await
    .expect("app connect timeout")
    .expect("app connect local");
    app.write_all(b"held-open").await.unwrap();
    let mut echoed = [0u8; 9];
    tokio::time::timeout(Duration::from_secs(3), app.read_exact(&mut echoed))
        .await
        .expect("echo timeout")
        .expect("echo read");
    assert_eq!(&echoed, b"held-open");
    wait_for_job_streams(
        "connector before daemon cancel",
        &mut connector_client,
        1,
        Duration::from_secs(3),
    )
    .await;
    wait_for_job_streams(
        "listener before daemon cancel",
        &mut listener_client,
        1,
        Duration::from_secs(3),
    )
    .await;

    // Cancel the connector daemon token without issuing Stop.
    setup.connector_cancel.cancel();
    let connector_report = tokio::time::timeout(Duration::from_secs(10), setup.connector_handle)
        .await
        .expect("connector daemon shutdown timeout")
        .expect("connector daemon join")
        .expect("connector daemon shutdown");
    assert_eq!(connector_report.remaining_tasks, 0);

    let mut trailing = Vec::new();
    match tokio::time::timeout(Duration::from_secs(3), app.read_to_end(&mut trailing)).await {
        Ok(Ok(_)) => assert!(
            trailing.is_empty(),
            "daemon cancel forwarded bytes after closing the app stream"
        ),
        Ok(Err(_)) => {}
        Err(_) => panic!("connector daemon cancel must close the local app stream"),
    }
    wait_for_job_streams(
        "listener after connector daemon cancel",
        &mut listener_client,
        0,
        Duration::from_secs(5),
    )
    .await;
    assert!(
        status_jobs(&mut listener_client)
            .await
            .iter()
            .any(|job| job.name == "foo"),
        "listener daemon must remain alive after connector cancellation"
    );

    // Cancel the listener daemon token too; no Stop command was used.
    setup.listener_cancel.cancel();
    let listener_report = tokio::time::timeout(Duration::from_secs(10), setup.listener_handle)
        .await
        .expect("listener daemon shutdown timeout")
        .expect("listener daemon join")
        .expect("listener daemon shutdown");
    assert_eq!(listener_report.remaining_tasks, 0);
    drop(listener_client);
    drop(connector_client);
    target_task.abort();
    let _ = &setup.env;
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
    let error = connect_ended(&mut connector_client, 1_000, Duration::from_secs(4)).await;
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
    let outcome =
        connect_job_with_bind_retry(&mut connector_client, Duration::from_secs(4), |bind| {
            connect_request("foo", bind, 1_000, 300)
        })
        .await;
    match outcome {
        ConnectAttemptOutcome::Ended { error: Some(_), .. } => {}
        ConnectAttemptOutcome::Ended { job, error, .. } => panic!(
            "unsupported method must not reach READY: job {job} ended without error: {error:?}"
        ),
        ConnectAttemptOutcome::Ready { job, .. } => {
            panic!("unsupported method must not reach READY: job {job} became ready")
        }
    }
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
async fn inbound_unapproved_peer_is_denied_despite_local_approval_before_tcp() {
    let setup = PairSetup::new(true).await;
    setup.hub.set_inbound_approval("CONNECTOR1", false);
    let mut listener_client = setup.listener_client().await;
    let mut connector_client = setup.connector_client().await;
    match listener_client.call(IpcRequest::Devices).await.unwrap() {
        IpcResult::Devices { devices } => {
            let peer = devices
                .iter()
                .find(|device| device.device_id == "CONNECTOR1")
                .expect("connector listed on listener");
            assert!(peer.approved, "listener must hold local approval for peer");
        }
        other => panic!("expected devices, got {other:?}"),
    }
    assert!(
        setup
            .hub
            .approvals_synced_to("LISTENER1")
            .is_some_and(|approvals| approvals
                .approved_devices
                .iter()
                .any(|device| device.device_id == "CONNECTOR1")),
        "listener approval must be synced to the backend"
    );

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

    let discovered = connector_client
        .call(IpcRequest::Discover {
            name: Some("foo".into()),
            discovery_timeout_ms: Some(400),
        })
        .await
        .unwrap();
    match discovered {
        IpcResult::Discovered { services } => {
            assert!(
                services.is_empty(),
                "backend-unapproved Discover must not receive an offer: {services:?}"
            );
        }
        other => panic!("expected discovered, got {other:?}"),
    }
    let error = connect_ended(&mut connector_client, 1_000, Duration::from_secs(4)).await;
    assert_eq!(error.code, "NO_RESPONSE");
    assert_eq!(
        accepted.load(Ordering::SeqCst),
        0,
        "backend-unapproved Connect must not reach the target"
    );
    assert!(
        status_jobs(&mut listener_client)
            .await
            .iter()
            .any(|job| job.name == "foo"),
        "listener survives unapproved inbound discovery"
    );
    target_task.abort();
    setup.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn http_fixture_loads_assets_and_streams_over_loopback_session() {
    assert_eq!(
        http_ws::websocket_accept("dGhlIHNhbXBsZSBub25jZQ=="),
        "s3pPLMBiTxaQ9kYGzzhZRbK+xOo="
    );
    let gate = http_ws::StreamGate::new();
    let fixture = http_ws::HttpWsFixture::start(gate.clone()).await;
    let target_port = fixture.addr.port();
    let setup = PairSetup::new(true).await;
    let mut listener_client = setup.listener_client().await;
    let mut connector_client = setup.connector_client().await;
    let (_connect_job, local_addr) = establish_session(
        &mut listener_client,
        &mut connector_client,
        target_port,
        100,
        600,
    )
    .await;

    for (path, content_type, expected_body) in http_ws::ASSETS {
        let (headers, body) = http_get(local_addr, path).await;
        assert!(
            headers.starts_with("HTTP/1.1 200 OK\r\n"),
            "{path}: {headers}"
        );
        assert!(
            headers.contains(&format!("Content-Type: {content_type}\r\n")),
            "{path}: {headers}"
        );
        assert!(
            headers.contains(&format!("Content-Length: {}\r\n", expected_body.len())),
            "{path}: {headers}"
        );
        assert_eq!(body, expected_body, "asset {path} body mismatch");
    }
    assert_eq!(
        fixture.stats.http_requests.load(Ordering::SeqCst),
        http_ws::ASSETS.len()
    );

    // Progressive chunked updates: the first chunk must be observed by the
    // client while the fixture still holds the response open.
    let mut app = tokio::time::timeout(
        Duration::from_secs(3),
        tokio::net::TcpStream::connect(local_addr),
    )
    .await
    .expect("stream connect timeout")
    .expect("stream connect local");
    app.write_all(b"GET /stream HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n")
        .await
        .unwrap();
    let first_chunk = http_ws::STREAM_CHUNKS[0].as_bytes();
    let second_chunk = http_ws::STREAM_CHUNKS[1].as_bytes();
    let mut received = Vec::new();
    let mut scratch = [0u8; 1024];
    while !received
        .windows(first_chunk.len())
        .any(|window| window == first_chunk)
    {
        let count = tokio::time::timeout(Duration::from_secs(3), app.read(&mut scratch))
            .await
            .expect("first stream chunk timeout")
            .expect("first stream chunk read");
        assert!(count > 0, "stream ended before the first chunk arrived");
        received.extend_from_slice(&scratch[..count]);
    }
    assert!(
        !gate.is_released(),
        "gate released before the test observed chunk 1"
    );
    assert_eq!(fixture.stats.stream_requests.load(Ordering::SeqCst), 1);
    assert_eq!(
        fixture.stats.streams_finished.load(Ordering::SeqCst),
        0,
        "response completed before chunk 1 was observed"
    );
    assert!(
        !received
            .windows(second_chunk.len())
            .any(|window| window == second_chunk),
        "second chunk arrived while the response was still gated"
    );
    let first_phase_bytes = received.len();
    assert!(first_phase_bytes > 0);

    gate.release();
    tokio::time::timeout(Duration::from_secs(5), app.read_to_end(&mut received))
        .await
        .expect("stream completion timeout")
        .expect("stream completion read");
    wait_until(Duration::from_secs(3), || async {
        fixture.stats.streams_finished.load(Ordering::SeqCst) == 1
    })
    .await;
    assert_eq!(
        fixture.stats.streams_finished.load(Ordering::SeqCst),
        1,
        "response did not complete after release"
    );
    assert!(
        received.len() > first_phase_bytes,
        "client did not observe incremental bytes after chunk 1"
    );
    let split = received
        .windows(4)
        .position(|window| window == b"\r\n\r\n")
        .expect("stream header terminator")
        + 4;
    let headers = String::from_utf8(received[..split].to_vec()).expect("stream headers utf8");
    assert!(
        headers.starts_with("HTTP/1.1 200 OK\r\n"),
        "unexpected stream status: {headers}"
    );
    assert!(
        headers.contains("Transfer-Encoding: chunked\r\n"),
        "stream response is not chunked: {headers}"
    );
    let body = decode_chunked(&received[split..]);
    let expected_body = http_ws::STREAM_CHUNKS.concat();
    assert_eq!(
        String::from_utf8(body).expect("stream body utf8"),
        expected_body
    );

    stop_named_job(&mut connector_client).await;
    stop_named_job(&mut listener_client).await;
    fixture.shutdown().await;
    setup.shutdown().await;
}

#[tokio::test]
async fn stream_gate_release_before_subscribe_and_request_is_observed() {
    let gate = http_ws::StreamGate::new();
    assert!(!gate.is_released());
    gate.release();
    assert!(
        gate.is_released(),
        "release before any receiver subscribed must not be lost"
    );
    tokio::time::timeout(Duration::from_secs(1), gate.wait())
        .await
        .expect("gate wait must observe an earlier release");

    let fixture = http_ws::HttpWsFixture::start(gate).await;
    let mut stream = tokio::net::TcpStream::connect(fixture.addr)
        .await
        .expect("stream connect");
    stream
        .write_all(b"GET /stream HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n")
        .await
        .unwrap();
    let mut received = Vec::new();
    tokio::time::timeout(Duration::from_secs(3), stream.read_to_end(&mut received))
        .await
        .expect("stream completion timeout")
        .expect("stream completion read");
    wait_until(Duration::from_secs(3), || async {
        fixture.stats.streams_finished.load(Ordering::SeqCst) == 1
    })
    .await;
    let split = received
        .windows(4)
        .position(|window| window == b"\r\n\r\n")
        .expect("stream header terminator")
        + 4;
    assert_eq!(
        String::from_utf8(decode_chunked(&received[split..])).expect("stream body utf8"),
        http_ws::STREAM_CHUNKS.concat()
    );
    assert_eq!(fixture.stats.stream_requests.load(Ordering::SeqCst), 1);
    fixture.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn websocket_echo_tabs_remain_independent_over_loopback_session() {
    let gate = http_ws::StreamGate::new();
    let fixture = http_ws::HttpWsFixture::start(gate.clone()).await;
    let target_port = fixture.addr.port();
    let setup = PairSetup::new(true).await;
    let mut listener_client = setup.listener_client().await;
    let mut connector_client = setup.connector_client().await;
    let (_connect_job, local_addr) = establish_session(
        &mut listener_client,
        &mut connector_client,
        target_port,
        100,
        600,
    )
    .await;

    // Hold a streaming response after its first chunk while other sockets
    // fetch assets and complete WebSocket echo exchanges.
    let mut stream_app = tokio::time::timeout(
        Duration::from_secs(3),
        tokio::net::TcpStream::connect(local_addr),
    )
    .await
    .expect("stream connect timeout")
    .expect("stream connect local");
    stream_app
        .write_all(b"GET /stream HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n")
        .await
        .unwrap();
    let first_chunk = http_ws::STREAM_CHUNKS[0].as_bytes();
    let mut stream_received = Vec::new();
    let mut scratch = [0u8; 1024];
    while !stream_received
        .windows(first_chunk.len())
        .any(|window| window == first_chunk)
    {
        let count = tokio::time::timeout(Duration::from_secs(3), stream_app.read(&mut scratch))
            .await
            .expect("first stream chunk timeout")
            .expect("first stream chunk read");
        assert!(count > 0, "stream ended before the first chunk arrived");
        stream_received.extend_from_slice(&scratch[..count]);
    }
    assert!(!gate.is_released());

    let (asset_headers, asset_body) = http_get(local_addr, "/app.js").await;
    assert!(asset_headers.starts_with("HTTP/1.1 200 OK\r\n"));
    assert_eq!(asset_body, b"console.log('mxcat-stream');\n");
    let (binary_headers, binary_body) = http_get(local_addr, "/binary.bin").await;
    assert!(binary_headers.starts_with("HTTP/1.1 200 OK\r\n"));
    assert_eq!(binary_body, http_ws::ASSETS[3].2);

    let keys = [
        "dGhlIHNhbXBsZSBub25jZQ==",
        "QUJDREVGR0hJSktMTU5PUA==",
        "aGVsbG8td2Vic29ja2V0IQ==",
        "bXhjYXQtdGFiLTAxMjM0NQ==",
    ];
    let barrier = Arc::new(tokio::sync::Barrier::new(keys.len()));
    let mut tabs = Vec::new();
    for (tab, key) in keys.into_iter().enumerate() {
        let barrier = Arc::clone(&barrier);
        tabs.push(tokio::spawn(async move {
            let mut app = websocket_connect(local_addr, "/ws", key).await;
            let _ = barrier.wait().await;
            let mask = [
                0x37u8.wrapping_add(u8::try_from(tab).expect("tab fits u8")),
                0xFA,
                0x21,
                0x3D,
            ];
            for round in 0..3 {
                let payload = format!("tab-{tab}-round-{round}");
                app.write_all(&masked_ws_frame(0x1, payload.as_bytes(), mask))
                    .await
                    .unwrap();
                let (opcode, echo) = read_ws_server_frame(&mut app).await;
                assert_eq!(opcode, 0x1);
                assert_eq!(
                    echo,
                    payload.as_bytes(),
                    "tab {tab} round {round} received another tab's echo"
                );
            }
            let long_payload = format!("tab-{tab}-long-{}", "x".repeat(180));
            app.write_all(&masked_ws_frame(0x1, long_payload.as_bytes(), mask))
                .await
                .unwrap();
            let (opcode, echo) = read_ws_server_frame(&mut app).await;
            assert_eq!(opcode, 0x1);
            assert_eq!(echo, long_payload.as_bytes());
            app.write_all(&masked_ws_frame(0x8, &[0x03, 0xE8], mask))
                .await
                .unwrap();
            let (opcode, close_payload) = read_ws_server_frame(&mut app).await;
            assert_eq!(opcode, 0x8);
            assert_eq!(close_payload.as_slice(), &[0x03, 0xE8]);
        }));
    }
    for tab in tabs {
        tokio::time::timeout(Duration::from_secs(10), tab)
            .await
            .expect("WebSocket tab timeout")
            .expect("WebSocket tab panicked");
    }
    assert!(!gate.is_released());
    assert_eq!(
        fixture.stats.streams_finished.load(Ordering::SeqCst),
        0,
        "paused stream completed while tabs were active"
    );
    assert_eq!(fixture.stats.websocket_upgrades.load(Ordering::SeqCst), 4);
    assert_eq!(
        fixture
            .stats
            .websocket_frames_received
            .load(Ordering::SeqCst),
        20
    );
    assert_eq!(
        fixture.stats.unmasked_client_frames.load(Ordering::SeqCst),
        0,
        "client text/close frames must carry the RFC 6455 mask bit"
    );
    assert_eq!(fixture.stats.http_requests.load(Ordering::SeqCst), 2);

    gate.release();
    tokio::time::timeout(
        Duration::from_secs(5),
        stream_app.read_to_end(&mut stream_received),
    )
    .await
    .expect("paused stream completion timeout")
    .expect("paused stream completion read");
    wait_until(Duration::from_secs(3), || async {
        fixture.stats.streams_finished.load(Ordering::SeqCst) == 1
    })
    .await;
    assert_eq!(fixture.stats.streams_finished.load(Ordering::SeqCst), 1);
    let split = stream_received
        .windows(4)
        .position(|window| window == b"\r\n\r\n")
        .expect("stream header terminator")
        + 4;
    assert_eq!(
        String::from_utf8(decode_chunked(&stream_received[split..])).expect("stream body utf8"),
        http_ws::STREAM_CHUNKS.concat()
    );

    stop_named_job(&mut connector_client).await;
    stop_named_job(&mut listener_client).await;
    fixture.shutdown().await;
    setup.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn load_32_streams_blocked_receiver_keeps_control_responsive_and_cleans_up() {
    const HEARTBEAT_MS: u64 = 100;
    const LEASE_TIMEOUT_MS: u64 = 500;
    const HEARTBEAT_STEPS: u64 = 6;

    let clock = ManualSuspendClock::new(10_000_000);
    let setup = PairSetup::new_with_monotonic_clock(true, clock.clone()).await;
    let target = BlockedTarget::start().await;
    let mut listener_client = setup.listener_client().await;
    let mut connector_client = setup.connector_client().await;
    let (_connect_job, local_addr) = establish_session_with_manual_clock(
        &mut listener_client,
        &mut connector_client,
        &setup.connector_engine,
        clock.as_ref(),
        target.addr.port(),
        HEARTBEAT_MS,
        LEASE_TIMEOUT_MS,
    )
    .await;

    // Align the lease/heartbeat deadlines to a known manual-clock epoch while
    // the session is idle. The manual clock stays frozen after this point, so
    // CI scheduling pauses cannot expire the session between deterministic
    // clock advances.
    let pong_baseline = setup.listener_engine.heartbeat_pongs_processed();
    clock.advance_ms(HEARTBEAT_MS);
    wait_for_heartbeat_pong(
        "initial lease alignment",
        &setup.listener_engine,
        pong_baseline,
        Duration::from_secs(5),
    )
    .await;

    let mut apps = Vec::with_capacity(32);
    for _ in 0..32 {
        let stream = tokio::time::timeout(
            Duration::from_secs(3),
            tokio::net::TcpStream::connect(local_addr),
        )
        .await
        .expect("connect timeout")
        .expect("connect local");
        apps.push(stream);
    }
    wait_for_atomic(
        "target blocked accepts",
        &target.blocked,
        32,
        Duration::from_secs(5),
    )
    .await;
    wait_for_job_streams(
        "connector",
        &mut connector_client,
        32,
        Duration::from_secs(5),
    )
    .await;
    wait_for_job_streams("listener", &mut listener_client, 32, Duration::from_secs(5)).await;

    // The 33rd socket is refused by the connector limit and never dials the
    // target. The exact OPEN_ERR(CloseCode::Limit) wire code is asserted in
    // the mxcat-tcp session limit tests; the runtime loopback harness exposes
    // the local socket closure and active stream count.
    let extra_connect = tokio::time::timeout(
        Duration::from_secs(3),
        tokio::net::TcpStream::connect(local_addr),
    )
    .await
    .expect("33rd connect timeout");
    let refused = match extra_connect {
        Ok(mut extra) => {
            let mut byte = [0u8; 1];
            let result = tokio::time::timeout(Duration::from_secs(2), extra.read(&mut byte))
                .await
                .expect("33rd socket close timeout");
            matches!(result, Ok(0) | Err(_))
        }
        Err(_) => true,
    };
    assert!(
        refused,
        "33rd local socket stayed open beyond the stream limit"
    );
    tokio::time::sleep(Duration::from_millis(150)).await;
    assert_eq!(
        target.blocked.load(Ordering::SeqCst),
        32,
        "the 33rd stream reached the target"
    );
    wait_for_job_streams(
        "connector after refusal",
        &mut connector_client,
        32,
        Duration::from_secs(2),
    )
    .await;
    wait_for_job_streams(
        "listener after refusal",
        &mut listener_client,
        32,
        Duration::from_secs(2),
    )
    .await;

    // Push data toward the blocked receiver. Backpressure must stop accepting
    // more bytes while every writer task remains alive and pending.
    let total_written = Arc::new(AtomicU64::new(0));
    let writers_completed = Arc::new(AtomicUsize::new(0));
    let writers_exited = Arc::new(AtomicUsize::new(0));
    let first_writer_exit = Arc::new(Mutex::new(None::<String>));
    let mut writers = Vec::new();
    for mut app in apps {
        let total_written = Arc::clone(&total_written);
        let writers_completed = Arc::clone(&writers_completed);
        let writers_exited = Arc::clone(&writers_exited);
        let first_writer_exit = Arc::clone(&first_writer_exit);
        writers.push(tokio::spawn(async move {
            let chunk = vec![0xABu8; 16 * 1024];
            let target_bytes = 32 * 1024 * 1024usize;
            let mut written = 0usize;
            while written < target_bytes {
                if let Err(error) = app.write_all(&chunk).await {
                    record_writer_exit(
                        &first_writer_exit,
                        format!("write error: {} ({error})", error.kind()),
                    );
                    writers_exited.fetch_add(1, Ordering::SeqCst);
                    return;
                }
                written += chunk.len();
                total_written.fetch_add(chunk.len() as u64, Ordering::SeqCst);
            }
            record_writer_exit(
                &first_writer_exit,
                format!("writer completed {target_bytes} bytes without receiver progress"),
            );
            writers_completed.fetch_add(1, Ordering::SeqCst);
            writers_exited.fetch_add(1, Ordering::SeqCst);
        }));
    }

    // Verify heartbeat responses keep the lease alive under blocked load by
    // stepping the manual clock one heartbeat interval at a time. Six steps
    // advance past the original 500 ms release deadline; every step requires a
    // processed heartbeat PONG before the clock advances again, so scheduling
    // pauses cannot substitute for real control traffic.
    for step in 1..=HEARTBEAT_STEPS {
        let heartbeat_baseline = setup.listener_engine.heartbeat_pongs_processed();
        clock.advance_ms(HEARTBEAT_MS);
        wait_for_heartbeat_pong(
            &format!("heartbeat refresh step {step} under blocked load"),
            &setup.listener_engine,
            heartbeat_baseline,
            Duration::from_secs(5),
        )
        .await;
    }
    assert_job_active_streams(
        "connector after lease heartbeat crossing",
        &mut connector_client,
        32,
    )
    .await;
    assert_job_active_streams(
        "listener after lease heartbeat crossing",
        &mut listener_client,
        32,
    )
    .await;

    // Discovery offer must remain responsive while streams are blocked. The
    // manual clock advances exactly by the requested discovery window after the
    // connector actor observed the offer, staying below the refreshed release
    // deadline.
    let discovered = discover_after_offer_with_manual_clock(
        &mut connector_client,
        &setup.connector_engine,
        clock.as_ref(),
        Some("foo".into()),
        100,
    )
    .await;
    match discovered {
        IpcResult::Discovered { services } => assert!(
            services
                .iter()
                .any(|offer| offer.service == "foo" && offer.device == "LISTENER1"),
            "discovery offer missing under load: {services:?}"
        ),
        other => panic!("expected discovered, got {other:?}"),
    }

    // Wait for a genuine backpressure plateau. If progress resumes while
    // status polls run (for example, kernel socket buffers drain under a
    // scheduling burst), wait for the next plateau and repeat the control
    // checks instead of treating an early quiet sample as permanent.
    const PLATEAU_SAMPLES: u8 = 5;
    const STATUS_POLLS: usize = 8;
    let quiesce_deadline = tokio::time::Instant::now() + Duration::from_secs(15);
    let stalled_bytes;
    loop {
        let mut last_written = total_written.load(Ordering::SeqCst);
        let mut stable_samples = 0u8;
        loop {
            tokio::time::sleep(Duration::from_millis(120)).await;
            let current = total_written.load(Ordering::SeqCst);
            assert_eq!(
                writers_exited.load(Ordering::SeqCst),
                0,
                "a writer exited while the receiver was blocked (accepted {current} bytes, completed {}, exited {}, first exit: {})",
                writers_completed.load(Ordering::SeqCst),
                writers_exited.load(Ordering::SeqCst),
                writer_exit_detail(&first_writer_exit),
            );
            if current > 0 && current == last_written {
                stable_samples += 1;
                if stable_samples >= PLATEAU_SAMPLES {
                    break;
                }
            } else {
                last_written = current;
                stable_samples = 0;
            }
            assert!(
                tokio::time::Instant::now() < quiesce_deadline,
                "blocked writers did not stabilize: accepted {current} bytes, completed {}, exited {}, target_blocked {}, first exit: {}",
                writers_completed.load(Ordering::SeqCst),
                writers_exited.load(Ordering::SeqCst),
                target.blocked.load(Ordering::SeqCst),
                writer_exit_detail(&first_writer_exit),
            );
        }
        let plateau_bytes = total_written.load(Ordering::SeqCst);
        assert!(
            plateau_bytes > 0,
            "no stream data was accepted before backpressure"
        );
        assert_eq!(
            target.blocked.load(Ordering::SeqCst),
            32,
            "target accepted another stream under blocked load"
        );

        for _ in 0..STATUS_POLLS {
            assert_job_active_streams("connector", &mut connector_client, 32).await;
            assert_job_active_streams("listener", &mut listener_client, 32).await;
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        assert_eq!(
            writers_exited.load(Ordering::SeqCst),
            0,
            "writers progressed while the receiver stayed blocked (accepted {} bytes, completed {}, exited {}, first exit: {})",
            total_written.load(Ordering::SeqCst),
            writers_completed.load(Ordering::SeqCst),
            writers_exited.load(Ordering::SeqCst),
            writer_exit_detail(&first_writer_exit),
        );
        let current = total_written.load(Ordering::SeqCst);
        if current == plateau_bytes {
            stalled_bytes = plateau_bytes;
            break;
        }
        assert!(
            tokio::time::Instant::now() < quiesce_deadline,
            "bytes continued to be accepted under blocked load: plateau {plateau_bytes}, current {current}, completed {}, exited {}, target_blocked {}, first exit: {}",
            writers_completed.load(Ordering::SeqCst),
            writers_exited.load(Ordering::SeqCst),
            target.blocked.load(Ordering::SeqCst),
            writer_exit_detail(&first_writer_exit),
        );
    }
    assert_eq!(
        stalled_bytes,
        total_written.load(Ordering::SeqCst),
        "bytes continued to be accepted under blocked load"
    );
    assert_eq!(
        writers_completed.load(Ordering::SeqCst),
        0,
        "a writer completed while the receiver was blocked"
    );
    assert_eq!(
        writers_exited.load(Ordering::SeqCst),
        0,
        "a writer exited while the receiver was blocked"
    );

    // Close blocked streams and release the target sockets. All stream state
    // must drain and a fresh stream must succeed on the same session.
    for writer in &writers {
        writer.abort();
    }
    for writer in writers {
        let _ = writer.await;
    }
    target.release_blocked().await;
    wait_for_job_streams(
        "connector after drain",
        &mut connector_client,
        0,
        Duration::from_secs(5),
    )
    .await;
    wait_for_job_streams(
        "listener after drain",
        &mut listener_client,
        0,
        Duration::from_secs(5),
    )
    .await;

    let mut reopened = tokio::time::timeout(
        Duration::from_secs(3),
        tokio::net::TcpStream::connect(local_addr),
    )
    .await
    .expect("reopen connect timeout")
    .expect("reopen connect local");
    wait_for_atomic(
        "echo target accept",
        &target.echoed,
        1,
        Duration::from_secs(3),
    )
    .await;
    reopened
        .write_all(b"recovered-after-blocked-load")
        .await
        .unwrap();
    reopened.shutdown().await.unwrap();
    let mut echoed = Vec::new();
    tokio::time::timeout(Duration::from_secs(3), reopened.read_to_end(&mut echoed))
        .await
        .expect("reopen echo timeout")
        .unwrap();
    assert_eq!(echoed, b"recovered-after-blocked-load");
    drop(reopened);
    wait_for_job_streams(
        "connector after reopen",
        &mut connector_client,
        0,
        Duration::from_secs(5),
    )
    .await;
    wait_for_job_streams(
        "listener after reopen",
        &mut listener_client,
        0,
        Duration::from_secs(5),
    )
    .await;
    assert_eq!(target.blocked.load(Ordering::SeqCst), 32);
    assert_eq!(target.echoed.load(Ordering::SeqCst), 1);

    stop_named_job(&mut connector_client).await;
    stop_named_job(&mut listener_client).await;
    wait_until(Duration::from_secs(3), || async {
        tokio::net::TcpStream::connect(local_addr).await.is_err()
    })
    .await;
    target.shutdown().await;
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
    let mut processed = setup.listener_engine.sync_controls_processed();
    setup.hub.deliver_sync_control(
        "LISTENER1",
        mxcat_runtime::SyncControl::Failed {
            reason: mxcat_runtime::SyncFailure::Transient("offline".into()),
        },
    );
    processed += 1;
    wait_for_sync_control_processed(&setup.listener_engine, processed).await;
    let error = connect_ended(&mut connector_client, 0, Duration::from_secs(3)).await;
    assert_eq!(error.code, "BUSY");
    assert_eq!(error.exit_code(), 6);

    // Sync restored alone keeps admissions closed until trust refresh completes.
    setup
        .hub
        .deliver_sync_control("LISTENER1", mxcat_runtime::SyncControl::Restored);
    processed += 1;
    wait_for_sync_control_processed(&setup.listener_engine, processed).await;
    let error = connect_ended(&mut connector_client, 0, Duration::from_secs(3)).await;
    assert_eq!(error.code, "BUSY");

    // Trust refresh completes and new admissions succeed.
    setup
        .hub
        .deliver_sync_control("LISTENER1", mxcat_runtime::SyncControl::TrustRefreshed);
    processed += 1;
    wait_for_sync_control_processed(&setup.listener_engine, processed).await;
    let (_ready_job, _local, peer, _path) = connect_ready(&mut connector_client, 1_000).await;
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
async fn terminal_refresh_failure_tears_down_active_loopback_session_jobs_and_admissions() {
    let env = EngineEnv::new("refresh-failclosed-loopback");
    let hub = LoopbackHub::new();
    let user = "@alice:example.org";
    let listener_key = "curve-key-LISTENER1";
    let connector_key = "curve-key-CONNECTOR1";
    hub.add_device(user, "LISTENER1", listener_key, Some("work"), true);
    hub.add_device(user, "CONNECTOR1", connector_key, Some("home"), true);
    let listener_fp = key_fingerprint(listener_key);
    let connector_fp = key_fingerprint(connector_key);
    let listener_paths = env.paths("listener");
    let connector_paths = env.paths("connector");
    let now = SystemClock.now_ms();
    let seed_credentials = |device: &str| {
        let mut credentials = credentials_for(user, device);
        credentials.saved_at_ms = now;
        credentials.access_token_expires_at_ms = Some(now.saturating_add(3_600_000));
        credentials
    };
    let listener_store = env.store(&listener_paths);
    listener_store
        .save_credentials(&seed_credentials("LISTENER1"))
        .unwrap();
    listener_store
        .save_approvals(&approvals_for(&[("CONNECTOR1", &connector_fp)]))
        .unwrap();
    let connector_store = env.store(&connector_paths);
    connector_store
        .save_credentials(&seed_credentials("CONNECTOR1"))
        .unwrap();
    connector_store
        .save_approvals(&approvals_for(&[("LISTENER1", &listener_fp)]))
        .unwrap();
    let listener_backend = LoopbackBackend::new(
        hub.clone(),
        loopback_identity(user, "LISTENER1", listener_key),
    );
    let connector_backend = LoopbackBackend::new(
        hub.clone(),
        loopback_identity(user, "CONNECTOR1", connector_key),
    );
    let listener_engine = Arc::new(RuntimeEngine::with_backends(
        listener_backend.clone(),
        LoopbackRtcBackend::new(hub.clone(), "LISTENER1"),
    ));
    let connector_engine = Arc::new(RuntimeEngine::with_backends(
        connector_backend,
        LoopbackRtcBackend::new(hub.clone(), "CONNECTOR1"),
    ));
    let mut status = listener_engine.subscribe_auth_refresh_status();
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
    let mut listener_client = ready_client(&listener_paths).await;
    let mut connector_client = ready_client(&connector_paths).await;
    let (port, target_task) = spawn_echo_target().await;
    let (connect_job, local_addr) =
        establish_session(&mut listener_client, &mut connector_client, port, 100, 500).await;
    let mut app = tokio::net::TcpStream::connect(local_addr).await.unwrap();
    app.write_all(b"refresh-failclosed").await.unwrap();
    let mut hello = [0u8; 18];
    app.read_exact(&mut hello).await.unwrap();
    assert_eq!(&hello, b"refresh-failclosed");
    let listener_jobs = status_jobs(&mut listener_client).await;
    assert!(
        listener_jobs
            .iter()
            .any(|job| job.name == "foo" && job.state == "active"),
        "listener job must be active before fail-closed: {listener_jobs:?}"
    );
    let connector_jobs = status_jobs(&mut connector_client).await;
    assert!(
        connector_jobs
            .iter()
            .any(|job| job.name == "foo" && job.state == "active"),
        "connector job must be active before fail-closed: {connector_jobs:?}"
    );

    listener_backend.push_refresh_outcome(RefreshOutcome::Terminal {
        message: "oauth grant revoked".into(),
    });
    let ctx = EngineContext {
        profile: "listener".into(),
        paths: listener_paths.clone(),
        store: listener_store.clone(),
        connection_id: 1,
        peer_uid: 1000,
        strict_isolation: false,
        local_test_harness: false,
    };
    let refresh_engine = listener_engine.clone();
    let refresh_task = tokio::spawn(async move { refresh_engine.refresh_session(&ctx).await });
    let revoked = tokio::time::timeout(
        Duration::from_secs(3),
        status.wait_for(|state| matches!(state, AuthRefreshStatus::Revoked { .. })),
    )
    .await
    .expect("revoked status timeout")
    .expect("refresh status channel closed");
    assert!(matches!(&*revoked, AuthRefreshStatus::Revoked { .. }));
    let refresh_result = refresh_task.await.expect("refresh join");
    assert!(
        matches!(&refresh_result, Err(EngineError::LoginRequired(_))),
        "terminal refresh must require login: {refresh_result:?}"
    );
    assert!(
        listener_engine.own_session_generation().is_none(),
        "fail-closed cleanup must clear the bound session generation"
    );
    assert!(
        listener_backend.live_session().is_none(),
        "fail-closed cleanup must discard the live backend session"
    );
    assert_eq!(
        listener_backend.discard_calls(),
        1,
        "fail-closed cleanup must discard the stale session once"
    );
    assert_eq!(listener_backend.refresh_calls(), 1);
    assert!(listener_store.load_credentials().unwrap().is_none());

    let mut trailing = Vec::new();
    tokio::time::timeout(Duration::from_secs(3), app.read_to_end(&mut trailing))
        .await
        .expect("active socket close timeout")
        .unwrap();
    assert!(trailing.is_empty());
    let job_error =
        wait_for_job_ended(&mut connector_client, &connect_job, Duration::from_secs(3)).await;
    assert!(
        job_error.is_some(),
        "active connector job must end when fail-closed cleanup tears down the session"
    );
    let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    loop {
        let listener_jobs = status_jobs(&mut listener_client).await;
        let connector_jobs = status_jobs(&mut connector_client).await;
        if listener_jobs.is_empty() && connector_jobs.is_empty() {
            break;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "fail-closed cleanup left jobs registered: listener={listener_jobs:?} connector={connector_jobs:?}"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let admission_error = connect_ended(&mut connector_client, 0, Duration::from_secs(3)).await;
    assert!(
        !admission_error.code.is_empty(),
        "new admission after fail-closed teardown must fail"
    );

    target_task.abort();
    drop(app);
    drop(listener_client);
    drop(connector_client);
    listener_cancel.cancel();
    connector_cancel.cancel();
    let listener_report = listener_handle.await.unwrap().unwrap();
    let connector_report = connector_handle.await.unwrap().unwrap();
    assert_eq!(listener_report.remaining_tasks, 0);
    assert_eq!(connector_report.remaining_tasks, 0);
    let _ = env;
}

#[tokio::test]
async fn loopback_rtc_peer_validates_remote_candidate_version_generation_and_policy() {
    use mxcat_runtime::RtcBackend as _;

    let hub = LoopbackHub::new();
    let backend = LoopbackRtcBackend::new(hub.clone(), "PEER1");
    let policy = mxcat_rtc::NetworkPolicy::new(
        mxcat_rtc::StunOption::Disabled,
        mxcat_rtc::TurnMode::Off,
        false,
        mxcat_rtc::IpFamily::V4,
    )
    .unwrap();
    let peer = backend
        .create_session(mxcat_runtime::RtcSessionRequest {
            role: mxcat_runtime::RtcRole::Listener,
            session_id: "candidate-validation".into(),
            generation: mxcat_core::Generation::new(2).unwrap(),
            network_policy: policy,
            network_consent: false,
            limits: mxcat_rtc::SessionLimits::default(),
            turn_credentials: None,
            turn_provider: None,
        })
        .await
        .expect("create loopback peer");
    let candidate = |version, generation: u64, line: &str| mxcat_rtc::RemoteCandidate {
        version,
        generation: mxcat_rtc::Generation::new(generation),
        candidate: mxcat_rtc::CandidateInit {
            candidate: line.into(),
            ..mxcat_rtc::CandidateInit::default()
        },
    };
    let host_line = "candidate:1 1 udp 2122260223 127.0.0.1 40000 typ host";
    let valid = candidate(mxcat_rtc::SIGNAL_VERSION, 2, host_line);
    assert_eq!(
        peer.add_remote_candidate(&valid).await.unwrap(),
        mxcat_rtc::CandidateOutcome::Applied
    );
    assert_eq!(hub.remote_candidates_applied("PEER1"), 1);

    let stale = candidate(mxcat_rtc::SIGNAL_VERSION, 1, host_line);
    assert_eq!(
        peer.add_remote_candidate(&stale).await.unwrap(),
        mxcat_rtc::CandidateOutcome::DroppedStaleGeneration
    );
    let wrong_version = candidate(mxcat_rtc::SIGNAL_VERSION + 1, 2, host_line);
    let error = peer
        .add_remote_candidate(&wrong_version)
        .await
        .expect_err("unsupported candidate version must fail");
    assert!(matches!(error, mxcat_runtime::EngineError::Negotiation(_)));
    let wrong_family = candidate(
        mxcat_rtc::SIGNAL_VERSION,
        2,
        "candidate:1 1 udp 2122260223 fd00::1 40000 typ host",
    );
    assert_eq!(
        peer.add_remote_candidate(&wrong_family).await.unwrap(),
        mxcat_rtc::CandidateOutcome::DroppedPolicy
    );
    assert_eq!(
        hub.remote_candidates_applied("PEER1"),
        1,
        "rejected candidates must not be recorded as applied"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn remote_ice_candidates_are_processed_while_waiting_for_connection() {
    let setup = PairSetup::new(true).await;
    setup
        .hub
        .require_remote_candidate_before_connected("LISTENER1");
    setup
        .hub
        .require_remote_candidate_before_connected("CONNECTOR1");
    setup.hub.emit_local_candidate_events("LISTENER1");
    setup.hub.emit_local_candidate_events("CONNECTOR1");
    let mut listener_client = setup.listener_client().await;
    let mut connector_client = setup.connector_client().await;
    let target_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let target_addr = target_listener.local_addr().unwrap();
    let (_connect_job, _local_addr) = establish_session(
        &mut listener_client,
        &mut connector_client,
        target_addr.port(),
        100,
        500,
    )
    .await;
    assert!(
        setup.hub.remote_candidates_applied("LISTENER1") > 0,
        "listener driver must apply remote candidates received while waiting for connection"
    );
    assert!(
        setup.hub.remote_candidates_applied("CONNECTOR1") > 0,
        "connector driver must apply remote candidates received while waiting for connection"
    );
    stop_named_job(&mut connector_client).await;
    stop_named_job(&mut listener_client).await;
    drop(target_listener);
    setup.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn rtc_path_property_loss_fails_connector_with_no_ice_path() {
    let setup = PairSetup::new(true).await;
    let mut listener_client = setup.listener_client().await;
    let mut connector_client = setup.connector_client().await;
    let target_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let target_addr = target_listener.local_addr().unwrap();
    start_listen(&mut listener_client, target_addr.port(), 100, 500).await;
    let _ = wait_for_job_state(&mut listener_client, "listening").await;
    setup.hub.set_path_kind_error(
        "CONNECTOR1",
        Some("relay-only property lost: selected path is not relayed"),
    );
    let error = connect_ended(&mut connector_client, 1_000, Duration::from_secs(3)).await;
    assert_eq!(error.code, "NO_ICE_PATH");
    assert!(
        error
            .message
            .contains("relay-only property lost: selected path is not relayed"),
        "relay property loss detail must propagate: {}",
        error.message
    );
    setup.hub.set_path_kind_error("CONNECTOR1", None);
    let _ = listener_client
        .call(IpcRequest::Stop {
            selector: mxcat_runtime::StopSelectorWire::Name { name: "foo".into() },
        })
        .await
        .unwrap();
    drop(target_listener);
    setup.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn trust_change_persists_and_stale_approval_is_not_reapplied_after_restart() {
    let env = EngineEnv::new("trust-restart");
    let hub = LoopbackHub::new();
    let user = "@alice:example.org";
    let listener_key = "curve-key-LISTENER1";
    let connector_key = "curve-key-CONNECTOR1";
    hub.add_device(user, "LISTENER1", listener_key, Some("work"), true);
    hub.add_device(user, "CONNECTOR1", connector_key, Some("home"), true);
    let connector_fp = key_fingerprint(connector_key);
    let paths = env.paths("listener");
    {
        let store = env.store(&paths);
        store
            .save_credentials(&credentials_for(user, "LISTENER1"))
            .unwrap();
        store
            .save_approvals(&approvals_for(&[("CONNECTOR1", &connector_fp)]))
            .unwrap();
    }
    let engine = Arc::new(RuntimeEngine::with_backends(
        LoopbackBackend::new(
            hub.clone(),
            loopback_identity(user, "LISTENER1", listener_key),
        ),
        LoopbackRtcBackend::new(hub.clone(), "LISTENER1"),
    ));
    let cancel = CancellationToken::new();
    let handle = spawn_engine_daemon(
        DaemonConfig::new(paths.clone()).unwrap(),
        engine,
        env.store(&paths),
        cancel.clone(),
    )
    .await;
    let client = ready_client(&paths).await;
    hub.deliver_sync_control(
        "LISTENER1",
        mxcat_runtime::SyncControl::TrustChanged {
            revoked_devices: vec!["CONNECTOR1".into()],
            changed_devices: Vec::new(),
        },
    );
    let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    loop {
        let persisted_ok = env
            .store(&paths)
            .load_approvals()
            .unwrap()
            .approved_devices
            .iter()
            .all(|device| device.device_id != "CONNECTOR1");
        let synced_ok = hub
            .approvals_synced_to("LISTENER1")
            .is_some_and(|approvals| {
                approvals
                    .approved_devices
                    .iter()
                    .all(|device| device.device_id != "CONNECTOR1")
            });
        if persisted_ok && synced_ok {
            break;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "trust change approval removal was not persisted and synced"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    cancel.cancel();
    let report = handle.await.unwrap().unwrap();
    assert_eq!(report.remaining_tasks, 0);
    for _ in 0..200 {
        if !paths.socket_path.exists() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }

    // Restart with the same persisted store. CONNECTOR1 is still Matrix-verified
    // with the same key, so a surviving stale approval would be re-applied.
    let restarted_engine = Arc::new(RuntimeEngine::with_backends(
        LoopbackBackend::new(
            hub.clone(),
            loopback_identity(user, "LISTENER1", listener_key),
        ),
        LoopbackRtcBackend::new(hub.clone(), "LISTENER1"),
    ));
    let cancel2 = CancellationToken::new();
    let handle2 = spawn_engine_daemon(
        DaemonConfig::new(paths.clone()).unwrap(),
        restarted_engine,
        env.store(&paths),
        cancel2.clone(),
    )
    .await;
    let mut client2 = ready_client(&paths).await;
    match client2.call(IpcRequest::Devices).await.unwrap() {
        IpcResult::Devices { devices } => {
            let peer = devices
                .iter()
                .find(|device| device.device_id == "CONNECTOR1")
                .expect("peer listed after restart");
            assert!(
                !peer.approved,
                "stale approval must not be re-applied after restart"
            );
        }
        other => panic!("expected devices, got {other:?}"),
    }
    let synced = hub
        .approvals_synced_to("LISTENER1")
        .expect("restarted backend approvals synced");
    assert!(
        synced
            .approved_devices
            .iter()
            .all(|device| device.device_id != "CONNECTOR1")
    );
    drop(client);
    cancel2.cancel();
    let report2 = handle2.await.unwrap().unwrap();
    assert_eq!(report2.remaining_tasks, 0);
    let _ = env;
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
    let persisted = setup
        .env
        .store(&setup.listener_paths)
        .load_approvals()
        .unwrap();
    assert!(
        persisted
            .approved_devices
            .iter()
            .all(|device| device.device_id != "CONNECTOR1"),
        "trust change must persist approval removal"
    );
    let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
    loop {
        let synced = setup
            .hub
            .approvals_synced_to("LISTENER1")
            .is_some_and(|approvals| {
                approvals
                    .approved_devices
                    .iter()
                    .all(|device| device.device_id != "CONNECTOR1")
            });
        if synced {
            break;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "trust change must sync approvals to backend"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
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

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn devices_refresh_revokes_active_session_for_unverified_peer() {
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

    setup.hub.set_verified("CONNECTOR1", false);
    match listener_client.call(IpcRequest::Devices).await.unwrap() {
        IpcResult::Devices { devices } => {
            let peer = devices
                .iter()
                .find(|device| device.device_id == "CONNECTOR1")
                .expect("peer listed");
            assert!(!peer.approved, "devices refresh removed local approval");
        }
        other => panic!("expected devices, got {other:?}"),
    }
    let mut trailing = Vec::new();
    tokio::time::timeout(Duration::from_secs(3), app.read_to_end(&mut trailing))
        .await
        .expect("devices refresh revokes active local socket")
        .unwrap();
    assert!(trailing.is_empty());
    let error =
        wait_for_job_ended(&mut connector_client, &connect_job, Duration::from_secs(3)).await;
    assert!(
        error.is_some(),
        "devices refresh must end the active connector job"
    );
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
async fn devices_refresh_persistence_failure_still_revokes_active_session() {
    #[derive(Clone, Copy)]
    enum Failure {
        Approval,
        Audit,
        Trust,
    }
    for (label, failure) in [
        ("approval", Failure::Approval),
        ("audit", Failure::Audit),
        ("trust", Failure::Trust),
    ] {
        let env = EngineEnv::new(&format!("devices-refresh-persist-fail-{label}"));
        let hub = LoopbackHub::new();
        let user = "@alice:example.org";
        let listener_key = "curve-key-LISTENER1";
        let connector_key = "curve-key-CONNECTOR1";
        hub.add_device(user, "LISTENER1", listener_key, Some("work"), true);
        hub.add_device(user, "CONNECTOR1", connector_key, Some("home"), true);
        let connector_fp = key_fingerprint(connector_key);
        let listener_fp = key_fingerprint(listener_key);
        let listener_paths = env.paths("listener");
        let connector_paths = env.paths("connector");
        let listener_inner = env.store(&listener_paths);
        listener_inner
            .save_credentials(&credentials_for(user, "LISTENER1"))
            .unwrap();
        listener_inner
            .save_approvals(&approvals_for(&[("CONNECTOR1", &connector_fp)]))
            .unwrap();
        let connector_store = env.store(&connector_paths);
        connector_store
            .save_credentials(&credentials_for(user, "CONNECTOR1"))
            .unwrap();
        connector_store
            .save_approvals(&approvals_for(&[("LISTENER1", &listener_fp)]))
            .unwrap();
        let controlled = ControlledStore::new(listener_inner.clone());
        match failure {
            Failure::Approval => controlled.set_fail_approval_save(true),
            Failure::Audit => controlled.set_fail_audit_save(true),
            Failure::Trust => controlled.set_fail_device_trust_save(true),
        }
        let listener_engine = Arc::new(RuntimeEngine::with_backends(
            LoopbackBackend::new(
                hub.clone(),
                loopback_identity(user, "LISTENER1", listener_key),
            ),
            LoopbackRtcBackend::new(hub.clone(), "LISTENER1"),
        ));
        let connector_engine = Arc::new(RuntimeEngine::with_backends(
            LoopbackBackend::new(
                hub.clone(),
                loopback_identity(user, "CONNECTOR1", connector_key),
            ),
            LoopbackRtcBackend::new(hub.clone(), "CONNECTOR1"),
        ));
        let listener_cancel = CancellationToken::new();
        let connector_cancel = CancellationToken::new();
        let listener_handle = spawn_engine_daemon(
            DaemonConfig::new(listener_paths.clone()).unwrap(),
            listener_engine,
            controlled.clone(),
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
        let mut listener_client = ready_client(&listener_paths).await;
        let mut connector_client = ready_client(&connector_paths).await;
        let (port, target_task) = spawn_echo_target().await;
        let (connect_job, local_addr) =
            establish_session(&mut listener_client, &mut connector_client, port, 100, 500).await;
        let mut app = tokio::net::TcpStream::connect(local_addr).await.unwrap();
        app.write_all(b"held-open").await.unwrap();
        let mut hello = [0u8; 9];
        app.read_exact(&mut hello).await.unwrap();
        assert_eq!(&hello, b"held-open");

        hub.set_verified("CONNECTOR1", false);
        let error = listener_client
            .call(IpcRequest::Devices)
            .await
            .expect_err("devices refresh persistence failure must return an error");
        assert_eq!(error.code, "STORAGE_FAILURE", "case {label}");
        assert_eq!(error.exit_code(), 9, "case {label}");
        let mut trailing = Vec::new();
        tokio::time::timeout(Duration::from_secs(3), app.read_to_end(&mut trailing))
            .await
            .unwrap_or_else(|_| {
                panic!("{label} persistence failure must still tear down active local socket")
            })
            .unwrap();
        assert!(trailing.is_empty(), "case {label}");
        let job_error =
            wait_for_job_ended(&mut connector_client, &connect_job, Duration::from_secs(3)).await;
        assert!(
            job_error.is_some(),
            "{label} persistence failure must still end the active connector job"
        );
        stop_named_job(&mut listener_client).await;
        target_task.abort();
        drop(listener_client);
        drop(connector_client);
        listener_cancel.cancel();
        connector_cancel.cancel();
        let _ = listener_handle.await.unwrap().unwrap();
        let _ = connector_handle.await.unwrap().unwrap();
        let _ = env;
    }
}

async fn spawn_listener_daemon(
    env: &EngineEnv,
    hub: &Arc<LoopbackHub>,
    paths: &mxcat_runtime::ProfilePaths,
    user: &str,
    listener_key: &str,
) -> (
    CancellationToken,
    tokio::task::JoinHandle<Result<mxcat_runtime::DaemonExitReport, mxcat_runtime::DaemonError>>,
    mxcat_runtime::IpcClient,
) {
    let engine = Arc::new(RuntimeEngine::with_backends(
        LoopbackBackend::new(
            hub.clone(),
            loopback_identity(user, "LISTENER1", listener_key),
        ),
        LoopbackRtcBackend::new(hub.clone(), "LISTENER1"),
    ));
    let cancel = CancellationToken::new();
    let handle = spawn_engine_daemon(
        DaemonConfig::new(paths.clone()).unwrap(),
        engine,
        env.store(paths),
        cancel.clone(),
    )
    .await;
    let client = ready_client(paths).await;
    (cancel, handle, client)
}

async fn wait_for_socket_removal(paths: &mxcat_runtime::ProfilePaths) {
    for _ in 0..200 {
        if !paths.socket_path.exists() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn removed_device_revokes_approval_and_persists_across_restart() {
    let env = EngineEnv::new("device-removed");
    let hub = LoopbackHub::new();
    let user = "@alice:example.org";
    let listener_key = "curve-key-LISTENER1";
    let connector_key = "curve-key-CONNECTOR1";
    hub.add_device(user, "LISTENER1", listener_key, Some("work"), true);
    hub.add_device(user, "CONNECTOR1", connector_key, Some("home"), true);
    let connector_fp = key_fingerprint(connector_key);
    let paths = env.paths("listener");
    {
        let store = env.store(&paths);
        store
            .save_credentials(&credentials_for(user, "LISTENER1"))
            .unwrap();
        store
            .save_approvals(&approvals_for(&[("CONNECTOR1", &connector_fp)]))
            .unwrap();
    }
    let (cancel, handle, mut client) =
        spawn_listener_daemon(&env, &hub, &paths, user, listener_key).await;
    match client.call(IpcRequest::Devices).await.unwrap() {
        IpcResult::Devices { devices } => {
            let peer = devices
                .iter()
                .find(|device| device.device_id == "CONNECTOR1")
                .expect("peer listed before removal");
            assert!(peer.approved);
        }
        other => panic!("expected devices, got {other:?}"),
    }

    // The device disappears from the authoritative directory (matrix-sdk 0.21
    // DeviceUpdates never reports deletions, so revalidation must catch it).
    hub.remove_device("CONNECTOR1");
    match client.call(IpcRequest::Devices).await.unwrap() {
        IpcResult::Devices { devices } => {
            assert!(
                devices
                    .iter()
                    .all(|device| device.device_id != "CONNECTOR1"),
                "removed device must not be listed from a stale directory"
            );
        }
        other => panic!("expected devices, got {other:?}"),
    }
    let persisted = env.store(&paths).load_approvals().unwrap();
    assert!(
        persisted
            .approved_devices
            .iter()
            .all(|device| device.device_id != "CONNECTOR1"),
        "removed device approval must be removed from persistent state"
    );
    assert!(
        hub.approvals_synced_to("LISTENER1")
            .is_some_and(|approvals| {
                approvals
                    .approved_devices
                    .iter()
                    .all(|device| device.device_id != "CONNECTOR1")
            }),
        "removed device approval must be synced to the backend"
    );

    drop(client);
    cancel.cancel();
    let report = handle.await.unwrap().unwrap();
    assert_eq!(report.remaining_tasks, 0);
    wait_for_socket_removal(&paths).await;

    // Restart with the persisted store; the removed device must stay unapproved.
    let (cancel2, handle2, mut client2) =
        spawn_listener_daemon(&env, &hub, &paths, user, listener_key).await;
    match client2.call(IpcRequest::Devices).await.unwrap() {
        IpcResult::Devices { devices } => {
            assert!(
                devices
                    .iter()
                    .all(|device| device.device_id != "CONNECTOR1")
            );
        }
        other => panic!("expected devices, got {other:?}"),
    }
    let persisted2 = env.store(&paths).load_approvals().unwrap();
    assert!(
        persisted2
            .approved_devices
            .iter()
            .all(|device| device.device_id != "CONNECTOR1"),
        "stale approval must not survive restart"
    );
    assert!(
        hub.approvals_synced_to("LISTENER1")
            .is_some_and(|approvals| {
                approvals
                    .approved_devices
                    .iter()
                    .all(|device| device.device_id != "CONNECTOR1")
            })
    );
    drop(client2);
    cancel2.cancel();
    let report2 = handle2.await.unwrap().unwrap();
    assert_eq!(report2.remaining_tasks, 0);
    let _ = env;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn key_changed_device_revokes_approval_and_persists_across_restart() {
    let env = EngineEnv::new("device-key-change");
    let hub = LoopbackHub::new();
    let user = "@alice:example.org";
    let listener_key = "curve-key-LISTENER1";
    let connector_key = "curve-key-CONNECTOR1";
    let rotated_key = "curve-key-CONNECTOR1-rotated";
    hub.add_device(user, "LISTENER1", listener_key, Some("work"), true);
    hub.add_device(user, "CONNECTOR1", connector_key, Some("home"), true);
    let old_fp = key_fingerprint(connector_key);
    let paths = env.paths("listener");
    {
        let store = env.store(&paths);
        store
            .save_credentials(&credentials_for(user, "LISTENER1"))
            .unwrap();
        store
            .save_approvals(&approvals_for(&[("CONNECTOR1", &old_fp)]))
            .unwrap();
    }
    let (cancel, handle, mut client) =
        spawn_listener_daemon(&env, &hub, &paths, user, listener_key).await;
    match client.call(IpcRequest::Devices).await.unwrap() {
        IpcResult::Devices { devices } => {
            let peer = devices
                .iter()
                .find(|device| device.device_id == "CONNECTOR1")
                .expect("peer listed before key change");
            assert!(peer.approved);
        }
        other => panic!("expected devices, got {other:?}"),
    }

    hub.set_device_key("CONNECTOR1", rotated_key, true);
    match client.call(IpcRequest::Devices).await.unwrap() {
        IpcResult::Devices { devices } => {
            let peer = devices
                .iter()
                .find(|device| device.device_id == "CONNECTOR1")
                .expect("peer listed after key change");
            assert!(
                !peer.approved,
                "key change must revoke local approval even when matrix reports verified"
            );
            assert_eq!(
                peer.fingerprint.as_deref(),
                Some(short_key_fingerprint(rotated_key).as_str())
            );
        }
        other => panic!("expected devices, got {other:?}"),
    }
    let persisted = env.store(&paths).load_approvals().unwrap();
    assert!(
        persisted
            .approved_devices
            .iter()
            .all(|device| device.device_id != "CONNECTOR1"),
        "key change must remove persistent approval"
    );
    drop(client);
    cancel.cancel();
    let report = handle.await.unwrap().unwrap();
    assert_eq!(report.remaining_tasks, 0);
    wait_for_socket_removal(&paths).await;

    // Inject the stale old-fingerprint approval again before restart; the
    // rotated key must still invalidate it instead of re-applying it.
    env.store(&paths)
        .save_approvals(&approvals_for(&[("CONNECTOR1", &old_fp)]))
        .unwrap();
    let (cancel2, handle2, mut client2) =
        spawn_listener_daemon(&env, &hub, &paths, user, listener_key).await;
    match client2.call(IpcRequest::Devices).await.unwrap() {
        IpcResult::Devices { devices } => {
            let peer = devices
                .iter()
                .find(|device| device.device_id == "CONNECTOR1")
                .expect("peer listed after restart");
            assert!(
                !peer.approved,
                "stale approval must not be re-applied to a rotated key after restart"
            );
        }
        other => panic!("expected devices, got {other:?}"),
    }
    let persisted2 = env.store(&paths).load_approvals().unwrap();
    assert!(
        persisted2
            .approved_devices
            .iter()
            .all(|device| device.device_id != "CONNECTOR1"),
        "stale approval for rotated key must not survive restart"
    );
    // The key-rotation Reset must survive restart: a verified snapshot alone
    // must not clear it and allow local trust before fresh SAS verification.
    let trust_error = client2
        .call(IpcRequest::Trust {
            device: "CONNECTOR1".into(),
        })
        .await
        .expect_err("rotated key must require explicit verification after restart");
    assert_eq!(trust_error.code, "TRUST_REQUIRED");
    let trust_state = env.store(&paths).load_device_trust().unwrap();
    assert!(
        trust_state.is_reset("CONNECTOR1"),
        "rotation reset marker must persist across restart"
    );
    drop(client2);
    cancel2.cancel();
    let report2 = handle2.await.unwrap().unwrap();
    assert_eq!(report2.remaining_tasks, 0);
    let _ = env;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_trust_command_cannot_restore_revoked_approval() {
    let env = EngineEnv::new("trust-race");
    let hub = LoopbackHub::new();
    let user = "@alice:example.org";
    let listener_key = "curve-key-LISTENER1";
    let connector_key = "curve-key-CONNECTOR1";
    hub.add_device(user, "LISTENER1", listener_key, Some("work"), true);
    hub.add_device(user, "CONNECTOR1", connector_key, Some("home"), true);
    let paths = env.paths("listener");
    {
        let store = env.store(&paths);
        store
            .save_credentials(&credentials_for(user, "LISTENER1"))
            .unwrap();
    }
    let controlled = ControlledStore::new(env.store(&paths));
    let engine = Arc::new(RuntimeEngine::with_backends(
        LoopbackBackend::new(
            hub.clone(),
            loopback_identity(user, "LISTENER1", listener_key),
        ),
        LoopbackRtcBackend::new(hub.clone(), "LISTENER1"),
    ));
    let engine_handle = Arc::clone(&engine);
    let cancel = CancellationToken::new();
    let handle = spawn_engine_daemon(
        DaemonConfig::new(paths.clone()).unwrap(),
        engine,
        controlled.clone(),
        cancel.clone(),
    )
    .await;
    let client = ready_client(&paths).await;
    controlled.arm_block_next_approval_save();
    let trust_paths = paths.clone();
    let trust_task = tokio::spawn(async move {
        let mut client = ready_client(&trust_paths).await;
        client
            .call(IpcRequest::Trust {
                device: "CONNECTOR1".into(),
            })
            .await
    });
    assert!(
        controlled.wait_for_blocked_approval_save(Duration::from_secs(3)),
        "trust command must reach approval persistence"
    );
    hub.set_device_key("CONNECTOR1", "curve-key-CONNECTOR1-rotated", false);
    hub.deliver_sync_control(
        "LISTENER1",
        mxcat_runtime::SyncControl::TrustChanged {
            revoked_devices: vec!["CONNECTOR1".into()],
            changed_devices: Vec::new(),
        },
    );
    assert!(
        engine_handle
            .wait_for_approval_gate_waiter(Duration::from_secs(3))
            .await,
        "TrustChanged must queue on the approval gate before the blocked save releases"
    );
    controlled.release_blocked_approval_save();
    let trust_result = trust_task.await.unwrap();
    assert!(
        trust_result.is_ok(),
        "trust command should finish cleanly: {trust_result:?}"
    );
    wait_until(Duration::from_secs(3), || async {
        let disk_revoked = env.store(&paths).load_approvals().is_ok_and(|approvals| {
            approvals
                .approved_devices
                .iter()
                .all(|device| device.device_id != "CONNECTOR1")
        });
        let backend_revoked = hub
            .approvals_synced_to("LISTENER1")
            .is_some_and(|approvals| {
                approvals
                    .approved_devices
                    .iter()
                    .all(|device| device.device_id != "CONNECTOR1")
            });
        disk_revoked && backend_revoked
    })
    .await;
    let persisted = env.store(&paths).load_approvals().unwrap();
    assert!(
        persisted
            .approved_devices
            .iter()
            .all(|device| device.device_id != "CONNECTOR1"),
        "stale trust snapshot must not be restored on disk"
    );
    drop(client);
    cancel.cancel();
    let report = handle.await.unwrap().unwrap();
    assert_eq!(report.remaining_tasks, 0);
    wait_for_socket_removal(&paths).await;

    let restarted_engine = Arc::new(RuntimeEngine::with_backends(
        LoopbackBackend::new(
            hub.clone(),
            loopback_identity(user, "LISTENER1", listener_key),
        ),
        LoopbackRtcBackend::new(hub.clone(), "LISTENER1"),
    ));
    let cancel2 = CancellationToken::new();
    let handle2 = spawn_engine_daemon(
        DaemonConfig::new(paths.clone()).unwrap(),
        restarted_engine,
        env.store(&paths),
        cancel2.clone(),
    )
    .await;
    let mut client2 = ready_client(&paths).await;
    match client2.call(IpcRequest::Devices).await.unwrap() {
        IpcResult::Devices { devices } => {
            let peer = devices
                .iter()
                .find(|device| device.device_id == "CONNECTOR1")
                .expect("peer listed after restart");
            assert!(
                !peer.approved,
                "revoked approval must not be restored after restart"
            );
        }
        other => panic!("expected devices, got {other:?}"),
    }
    let synced = hub
        .approvals_synced_to("LISTENER1")
        .expect("backend approvals synced after restart");
    assert!(
        synced
            .approved_devices
            .iter()
            .all(|device| device.device_id != "CONNECTOR1"),
        "backend must not restore the revoked approval after restart"
    );
    drop(client2);
    cancel2.cancel();
    let report2 = handle2.await.unwrap().unwrap();
    assert_eq!(report2.remaining_tasks, 0);
    let _ = env;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn trust_change_persistence_failure_poisons_and_stops_admissions() {
    let env = EngineEnv::new("trust-save-failure");
    let hub = LoopbackHub::new();
    let user = "@alice:example.org";
    let listener_key = "curve-key-LISTENER1";
    let connector_key = "curve-key-CONNECTOR1";
    hub.add_device(user, "LISTENER1", listener_key, Some("work"), true);
    hub.add_device(user, "CONNECTOR1", connector_key, Some("home"), true);
    let connector_fp = key_fingerprint(connector_key);
    let paths = env.paths("listener");
    let inner_store = env.store(&paths);
    inner_store
        .save_credentials(&credentials_for(user, "LISTENER1"))
        .unwrap();
    inner_store
        .save_approvals(&approvals_for(&[("CONNECTOR1", &connector_fp)]))
        .unwrap();
    let controlled = ControlledStore::new(inner_store.clone());
    let engine = Arc::new(RuntimeEngine::with_backends(
        LoopbackBackend::new(
            hub.clone(),
            loopback_identity(user, "LISTENER1", listener_key),
        ),
        LoopbackRtcBackend::new(hub.clone(), "LISTENER1"),
    ));
    let cancel = CancellationToken::new();
    let handle = spawn_engine_daemon(
        DaemonConfig::new(paths.clone()).unwrap(),
        engine,
        controlled.clone(),
        cancel.clone(),
    )
    .await;
    let mut client = ready_client(&paths).await;
    let target_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let target_addr = target_listener.local_addr().unwrap();
    start_listen(&mut client, target_addr.port(), 100, 500).await;
    let _ = wait_for_job_state(&mut client, "listening").await;

    controlled.set_fail_approval_save(true);
    hub.deliver_sync_control(
        "LISTENER1",
        mxcat_runtime::SyncControl::TrustChanged {
            revoked_devices: vec!["CONNECTOR1".into()],
            changed_devices: Vec::new(),
        },
    );
    wait_until(Duration::from_secs(3), || async {
        inner_store
            .approval_poison_reason()
            .is_ok_and(|reason| reason.is_some())
    })
    .await;
    assert!(
        matches!(
            inner_store.load_approvals(),
            Err(mxcat_runtime::StoreError::ApprovalStatePoisoned(_))
        ),
        "failed revocation persistence must leave a durable fail-closed marker"
    );
    let devices_error = client.call(IpcRequest::Devices).await.unwrap_err();
    assert_eq!(devices_error.code, "STORAGE_FAILURE");
    assert_eq!(devices_error.exit_code(), 9);
    assert!(!devices_error.retryable);
    let trust_error = client
        .call(IpcRequest::Trust {
            device: "CONNECTOR1".into(),
        })
        .await
        .unwrap_err();
    assert_eq!(trust_error.code, "STORAGE_FAILURE");
    tokio::time::sleep(Duration::from_millis(100)).await;
    let outcome =
        connect_job_with_bind_retry(&mut client, Duration::from_secs(3), |bind| ConnectRequest {
            name: "poisoned-probe".into(),
            bind: Some(bind.to_owned()),
            interface: None,
            port: None,
            allow_from: Vec::new(),
            device: None,
            wait_ms: 0,
            discovery_timeout_ms: 300,
            ice: mxcat_runtime::IcePolicyWire {
                stun: Vec::new(),
                no_stun: true,
                turn: mxcat_runtime::TurnModeWire::Off,
                relay_only: false,
                ip_family: mxcat_runtime::IpFamilyWire::Auto,
                network_consent: false,
            },
        })
        .await;
    let connect_error = match outcome {
        ConnectAttemptOutcome::Ended {
            error: Some(error), ..
        } => error,
        other => panic!("connect during poisoned approval state must end with error: {other:?}"),
    };
    assert_eq!(connect_error.code, "STORAGE_FAILURE");
    assert!(!connect_error.retryable);
    drop(client);
    cancel.cancel();
    let report = handle.await.unwrap().unwrap();
    assert_eq!(report.remaining_tasks, 0);
    wait_for_socket_removal(&paths).await;

    let restarted_engine = Arc::new(RuntimeEngine::with_backends(
        LoopbackBackend::new(
            hub.clone(),
            loopback_identity(user, "LISTENER1", listener_key),
        ),
        LoopbackRtcBackend::new(hub.clone(), "LISTENER1"),
    ));
    let cancel2 = CancellationToken::new();
    let handle2 = spawn_engine_daemon(
        DaemonConfig::new(paths.clone()).unwrap(),
        restarted_engine,
        env.store(&paths),
        cancel2.clone(),
    )
    .await;
    let startup = handle2.await.unwrap();
    assert!(
        matches!(
            startup,
            Err(mxcat_runtime::DaemonError::Store(
                mxcat_runtime::StoreError::ApprovalStatePoisoned(_)
            ))
        ),
        "restart must fail closed instead of reapplying stale approvals"
    );
    drop(target_listener);
    let _ = env;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn device_trust_persistence_failure_poisons_and_fails_closed() {
    let env = EngineEnv::new("device-trust-poison");
    let hub = LoopbackHub::new();
    let user = "@alice:example.org";
    let listener_key = "curve-key-LISTENER1";
    let connector_key = "curve-key-CONNECTOR1";
    hub.add_device(user, "LISTENER1", listener_key, Some("work"), true);
    hub.add_device(user, "CONNECTOR1", connector_key, Some("home"), true);
    let paths = env.paths("listener");
    let inner_store = env.store(&paths);
    inner_store
        .save_credentials(&credentials_for(user, "LISTENER1"))
        .unwrap();
    let controlled = ControlledStore::new(inner_store.clone());
    controlled.set_fail_device_trust_save(true);
    let engine = Arc::new(RuntimeEngine::with_backends(
        LoopbackBackend::new(
            hub.clone(),
            loopback_identity(user, "LISTENER1", listener_key),
        ),
        LoopbackRtcBackend::new(hub.clone(), "LISTENER1"),
    ));
    let cancel = CancellationToken::new();
    let handle = spawn_engine_daemon(
        DaemonConfig::new(paths.clone()).unwrap(),
        engine,
        controlled.clone(),
        cancel.clone(),
    )
    .await;
    let mut client = ready_client(&paths).await;
    let error = client.call(IpcRequest::Devices).await.unwrap_err();
    assert_eq!(error.code, "STORAGE_FAILURE");
    assert_eq!(error.exit_code(), 9);
    assert!(
        inner_store.approval_poison_reason().unwrap().is_some(),
        "device trust save failure must write the durable fail-closed poison marker"
    );
    assert!(matches!(
        inner_store.load_approvals(),
        Err(mxcat_runtime::StoreError::ApprovalStatePoisoned(_))
    ));
    drop(client);
    cancel.cancel();
    let report = handle.await.unwrap().unwrap();
    assert_eq!(report.remaining_tasks, 0);
    wait_for_socket_removal(&paths).await;

    let restarted = Arc::new(RuntimeEngine::with_backends(
        LoopbackBackend::new(
            hub.clone(),
            loopback_identity(user, "LISTENER1", listener_key),
        ),
        LoopbackRtcBackend::new(hub.clone(), "LISTENER1"),
    ));
    let cancel2 = CancellationToken::new();
    let handle2 = spawn_engine_daemon(
        DaemonConfig::new(paths.clone()).unwrap(),
        restarted,
        env.store(&paths),
        cancel2.clone(),
    )
    .await;
    let startup = handle2.await.unwrap();
    assert!(
        matches!(
            startup,
            Err(mxcat_runtime::DaemonError::Store(
                mxcat_runtime::StoreError::ApprovalStatePoisoned(_)
            ))
        ),
        "restart must fail closed after device trust persistence poison"
    );
    let _ = env;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn pre_connected_ice_failure_maps_to_no_ice_path() {
    let setup = PairSetup::new(true).await;
    let mut listener_client = setup.listener_client().await;
    let mut connector_client = setup.connector_client().await;
    let target_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let target_addr = target_listener.local_addr().unwrap();
    start_listen(&mut listener_client, target_addr.port(), 100, 500).await;
    let _ = wait_for_job_state(&mut listener_client, "listening").await;
    setup.hub.set_wait_connected_no_ice_path(
        "CONNECTOR1",
        Some("ICE connection failed before a verified path was selected"),
    );
    let error = connect_ended(&mut connector_client, 1_000, Duration::from_secs(3)).await;
    assert_eq!(error.code, "NO_ICE_PATH");
    assert!(
        error
            .message
            .contains("ICE connection failed before a verified path was selected"),
        "ICE failure detail must propagate: {}",
        error.message
    );
    let _ = listener_client
        .call(IpcRequest::Stop {
            selector: mxcat_runtime::StopSelectorWire::Name { name: "foo".into() },
        })
        .await
        .unwrap();
    drop(target_listener);
    setup.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn pre_connected_rtc_create_failure_maps_to_no_ice_path() {
    let setup = PairSetup::new(true).await;
    let mut listener_client = setup.listener_client().await;
    let mut connector_client = setup.connector_client().await;
    let target_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let target_addr = target_listener.local_addr().unwrap();
    start_listen(&mut listener_client, target_addr.port(), 100, 500).await;
    let _ = wait_for_job_state(&mut listener_client, "listening").await;
    setup.hub.set_create_session_no_ice_path(
        "CONNECTOR1",
        Some("relay-only requires an effective TURN relay"),
    );
    let error = connect_ended(&mut connector_client, 1_000, Duration::from_secs(3)).await;
    assert_eq!(error.code, "NO_ICE_PATH");
    assert!(
        error
            .message
            .contains("relay-only requires an effective TURN relay"),
        "RTC create failure detail must propagate: {}",
        error.message
    );
    let _ = listener_client
        .call(IpcRequest::Stop {
            selector: mxcat_runtime::StopSelectorWire::Name { name: "foo".into() },
        })
        .await
        .unwrap();
    drop(target_listener);
    setup.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn command_approval_persistence_failure_returns_storage_error() {
    let env = EngineEnv::new("command-save-failure");
    let hub = LoopbackHub::new();
    let user = "@alice:example.org";
    let listener_key = "curve-key-LISTENER1";
    let connector_key = "curve-key-CONNECTOR1";
    hub.add_device(user, "LISTENER1", listener_key, Some("work"), true);
    hub.add_device(user, "CONNECTOR1", connector_key, Some("home"), true);
    let paths = env.paths("listener");
    let inner_store = env.store(&paths);
    inner_store
        .save_credentials(&credentials_for(user, "LISTENER1"))
        .unwrap();
    let controlled = ControlledStore::new(inner_store.clone());
    controlled.set_fail_approval_save(true);
    let engine = Arc::new(RuntimeEngine::with_backends(
        LoopbackBackend::new(
            hub.clone(),
            loopback_identity(user, "LISTENER1", listener_key),
        ),
        LoopbackRtcBackend::new(hub.clone(), "LISTENER1"),
    ));
    let cancel = CancellationToken::new();
    let handle = spawn_engine_daemon(
        DaemonConfig::new(paths.clone()).unwrap(),
        engine,
        controlled.clone(),
        cancel.clone(),
    )
    .await;
    let mut client = ready_client(&paths).await;
    let trust_error = client
        .call(IpcRequest::Trust {
            device: "CONNECTOR1".into(),
        })
        .await
        .unwrap_err();
    assert_eq!(trust_error.code, "STORAGE_FAILURE");
    assert_eq!(trust_error.exit_code(), 9);
    assert!(!trust_error.retryable);
    assert!(
        inner_store
            .approval_poison_reason()
            .is_ok_and(|reason| reason.is_some()),
        "command persistence failure must leave a poison marker"
    );
    let devices_error = client.call(IpcRequest::Devices).await.unwrap_err();
    assert_eq!(devices_error.code, "STORAGE_FAILURE");
    drop(client);
    cancel.cancel();
    let report = handle.await.unwrap().unwrap();
    assert_eq!(report.remaining_tasks, 0);
    wait_for_socket_removal(&paths).await;

    let restarted_engine = Arc::new(RuntimeEngine::with_backends(
        LoopbackBackend::new(
            hub.clone(),
            loopback_identity(user, "LISTENER1", listener_key),
        ),
        LoopbackRtcBackend::new(hub.clone(), "LISTENER1"),
    ));
    let cancel2 = CancellationToken::new();
    let handle2 = spawn_engine_daemon(
        DaemonConfig::new(paths.clone()).unwrap(),
        restarted_engine,
        env.store(&paths),
        cancel2.clone(),
    )
    .await;
    let startup = handle2.await.unwrap();
    assert!(
        matches!(
            startup,
            Err(mxcat_runtime::DaemonError::Store(
                mxcat_runtime::StoreError::ApprovalStatePoisoned(_)
            ))
        ),
        "restart must fail closed after command persistence failure"
    );
    let _ = env;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn trust_change_audit_persistence_failure_poisons_state() {
    let env = EngineEnv::new("trust-audit-failure");
    let hub = LoopbackHub::new();
    let user = "@alice:example.org";
    let listener_key = "curve-key-LISTENER1";
    let connector_key = "curve-key-CONNECTOR1";
    hub.add_device(user, "LISTENER1", listener_key, Some("work"), true);
    hub.add_device(user, "CONNECTOR1", connector_key, Some("home"), true);
    let connector_fp = key_fingerprint(connector_key);
    let paths = env.paths("listener");
    let inner_store = env.store(&paths);
    inner_store
        .save_credentials(&credentials_for(user, "LISTENER1"))
        .unwrap();
    inner_store
        .save_approvals(&approvals_for(&[("CONNECTOR1", &connector_fp)]))
        .unwrap();
    let controlled = ControlledStore::new(inner_store.clone());
    controlled.set_fail_audit_save(true);
    let engine = Arc::new(RuntimeEngine::with_backends(
        LoopbackBackend::new(
            hub.clone(),
            loopback_identity(user, "LISTENER1", listener_key),
        ),
        LoopbackRtcBackend::new(hub.clone(), "LISTENER1"),
    ));
    let cancel = CancellationToken::new();
    let handle = spawn_engine_daemon(
        DaemonConfig::new(paths.clone()).unwrap(),
        engine,
        controlled.clone(),
        cancel.clone(),
    )
    .await;
    let mut client = ready_client(&paths).await;
    hub.deliver_sync_control(
        "LISTENER1",
        mxcat_runtime::SyncControl::TrustChanged {
            revoked_devices: vec!["CONNECTOR1".into()],
            changed_devices: Vec::new(),
        },
    );
    wait_until(Duration::from_secs(3), || async {
        inner_store
            .approval_poison_reason()
            .is_ok_and(|reason| reason.is_some())
    })
    .await;
    let devices_error = client.call(IpcRequest::Devices).await.unwrap_err();
    assert_eq!(devices_error.code, "STORAGE_FAILURE");
    drop(client);
    cancel.cancel();
    let report = handle.await.unwrap().unwrap();
    assert_eq!(report.remaining_tasks, 0);
    wait_for_socket_removal(&paths).await;

    let restarted_engine = Arc::new(RuntimeEngine::with_backends(
        LoopbackBackend::new(
            hub.clone(),
            loopback_identity(user, "LISTENER1", listener_key),
        ),
        LoopbackRtcBackend::new(hub.clone(), "LISTENER1"),
    ));
    let cancel2 = CancellationToken::new();
    let handle2 = spawn_engine_daemon(
        DaemonConfig::new(paths.clone()).unwrap(),
        restarted_engine,
        env.store(&paths),
        cancel2.clone(),
    )
    .await;
    let startup = handle2.await.unwrap();
    assert!(
        matches!(
            startup,
            Err(mxcat_runtime::DaemonError::Store(
                mxcat_runtime::StoreError::ApprovalStatePoisoned(_)
            ))
        ),
        "restart must fail closed after audit persistence failure"
    );
    let _ = env;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn trust_changed_first_cannot_be_undone_by_stale_trust_command() {
    let env = EngineEnv::new("trust-race-changed-first");
    let hub = LoopbackHub::new();
    let user = "@alice:example.org";
    let listener_key = "curve-key-LISTENER1";
    let connector_key = "curve-key-CONNECTOR1";
    let rotated_key = "curve-key-CONNECTOR1-rotated";
    hub.add_device(user, "LISTENER1", listener_key, Some("work"), true);
    hub.add_device(user, "CONNECTOR1", connector_key, Some("home"), true);
    let missing_fp = key_fingerprint("curve-key-MISSING1");
    let paths = env.paths("listener");
    let inner_store = env.store(&paths);
    inner_store
        .save_credentials(&credentials_for(user, "LISTENER1"))
        .unwrap();
    inner_store
        .save_approvals(&approvals_for(&[("MISSING1", &missing_fp)]))
        .unwrap();
    let controlled = ControlledStore::new(inner_store.clone());
    let engine = Arc::new(RuntimeEngine::with_backends(
        LoopbackBackend::new(
            hub.clone(),
            loopback_identity(user, "LISTENER1", listener_key),
        ),
        LoopbackRtcBackend::new(hub.clone(), "LISTENER1"),
    ));
    let engine_handle = Arc::clone(&engine);
    let cancel = CancellationToken::new();
    let handle = spawn_engine_daemon(
        DaemonConfig::new(paths.clone()).unwrap(),
        engine,
        controlled.clone(),
        cancel.clone(),
    )
    .await;
    let mut client = ready_client(&paths).await;

    // Block the trust command while refresh_devices holds the approval gate so
    // its captured directory snapshot is stale when TrustChanged commits first.
    controlled.arm_block_next_approval_save();
    let trust_paths = paths.clone();
    let trust_task = tokio::spawn(async move {
        let mut client = ready_client(&trust_paths).await;
        client
            .call(IpcRequest::Trust {
                device: "CONNECTOR1".into(),
            })
            .await
    });
    assert!(
        controlled.wait_for_blocked_approval_save(Duration::from_secs(3)),
        "trust command must reach refresh approval persistence"
    );
    hub.set_device_key("CONNECTOR1", rotated_key, false);
    hub.deliver_sync_control(
        "LISTENER1",
        mxcat_runtime::SyncControl::TrustChanged {
            revoked_devices: vec!["CONNECTOR1".into()],
            changed_devices: vec!["CONNECTOR1".into()],
        },
    );
    assert!(
        engine_handle
            .wait_for_approval_gate_waiter(Duration::from_secs(3))
            .await,
        "TrustChanged must queue on the approval gate before the blocked save releases"
    );
    controlled.release_blocked_approval_save();
    let trust_result = trust_task.await.unwrap();
    let trust_error = trust_result.expect_err("stale trust snapshot must fail closed");
    assert_eq!(trust_error.code, "TRUST_REQUIRED");

    wait_until(Duration::from_secs(3), || async {
        let disk_revoked = inner_store.load_approvals().is_ok_and(|approvals| {
            approvals
                .approved_devices
                .iter()
                .all(|device| device.device_id != "CONNECTOR1")
        });
        let backend_revoked = hub
            .approvals_synced_to("LISTENER1")
            .is_some_and(|approvals| {
                approvals
                    .approved_devices
                    .iter()
                    .all(|device| device.device_id != "CONNECTOR1")
            });
        disk_revoked && backend_revoked
    })
    .await;
    match client.call(IpcRequest::Devices).await.unwrap() {
        IpcResult::Devices { devices } => {
            let peer = devices
                .iter()
                .find(|device| device.device_id == "CONNECTOR1")
                .expect("peer listed after refresh");
            assert!(
                !peer.approved,
                "stale trust command must not restore approval"
            );
            assert!(
                !peer.verified,
                "stale trust command must not re-mark an unverified/key-changed device verified"
            );
            assert_eq!(
                peer.fingerprint.as_deref(),
                Some(short_key_fingerprint(rotated_key).as_str())
            );
        }
        other => panic!("expected Devices, got {other:?}"),
    }
    let synced = hub
        .approvals_synced_to("LISTENER1")
        .expect("backend approvals synced");
    assert!(
        synced
            .approved_devices
            .iter()
            .all(|device| device.device_id != "CONNECTOR1"),
        "backend must not regain revoked approval"
    );
    drop(client);
    cancel.cancel();
    let report = handle.await.unwrap().unwrap();
    assert_eq!(report.remaining_tasks, 0);
    let _ = env;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn refresh_devices_rejects_stale_epoch_during_list_devices_await() {
    let env = EngineEnv::new("refresh-stale-epoch");
    let hub = LoopbackHub::new();
    let user = "@alice:example.org";
    let listener_key = "curve-key-LISTENER1";
    let connector_key = "curve-key-CONNECTOR1";
    let rotated_key = "curve-key-CONNECTOR1-rotated";
    hub.add_device(user, "LISTENER1", listener_key, Some("work"), true);
    hub.add_device(user, "CONNECTOR1", connector_key, Some("home"), true);
    let connector_fp = key_fingerprint(connector_key);
    let paths = env.paths("listener");
    let inner_store = env.store(&paths);
    inner_store
        .save_credentials(&credentials_for(user, "LISTENER1"))
        .unwrap();
    inner_store
        .save_approvals(&approvals_for(&[("CONNECTOR1", &connector_fp)]))
        .unwrap();
    let engine = Arc::new(RuntimeEngine::with_backends(
        LoopbackBackend::new(
            hub.clone(),
            loopback_identity(user, "LISTENER1", listener_key),
        ),
        LoopbackRtcBackend::new(hub.clone(), "LISTENER1"),
    ));
    let cancel = CancellationToken::new();
    let handle = spawn_engine_daemon(
        DaemonConfig::new(paths.clone()).unwrap(),
        engine,
        inner_store.clone(),
        cancel.clone(),
    )
    .await;
    let mut client = ready_client(&paths).await;

    let block = hub.block_next_list_devices("LISTENER1");
    let paths_for_call = paths.clone();
    let devices_task = tokio::spawn(async move {
        let mut client = ready_client(&paths_for_call).await;
        client.call(IpcRequest::Devices).await
    });
    assert!(
        block.wait_entered(Duration::from_secs(3)).await,
        "Devices refresh must pause inside list_devices"
    );
    hub.set_device_key("CONNECTOR1", rotated_key, false);
    hub.deliver_sync_control(
        "LISTENER1",
        mxcat_runtime::SyncControl::TrustChanged {
            revoked_devices: vec!["CONNECTOR1".into()],
            changed_devices: vec!["CONNECTOR1".into()],
        },
    );
    wait_until(Duration::from_secs(3), || async {
        let disk_revoked = inner_store.load_approvals().is_ok_and(|approvals| {
            approvals
                .approved_devices
                .iter()
                .all(|device| device.device_id != "CONNECTOR1")
        });
        let backend_revoked = hub
            .approvals_synced_to("LISTENER1")
            .is_some_and(|approvals| {
                approvals
                    .approved_devices
                    .iter()
                    .all(|device| device.device_id != "CONNECTOR1")
            });
        disk_revoked && backend_revoked
    })
    .await;
    block.release();
    let error = devices_task
        .await
        .unwrap()
        .expect_err("stale refresh must fail closed");
    assert_eq!(error.code, "TRUST_REQUIRED");

    match client.call(IpcRequest::Devices).await.unwrap() {
        IpcResult::Devices { devices } => {
            let peer = devices
                .iter()
                .find(|device| device.device_id == "CONNECTOR1")
                .expect("peer listed after fresh refresh");
            assert!(!peer.approved);
            assert!(!peer.verified);
            assert_eq!(
                peer.fingerprint.as_deref(),
                Some(short_key_fingerprint(rotated_key).as_str())
            );
        }
        other => panic!("expected Devices, got {other:?}"),
    }
    drop(client);
    cancel.cancel();
    let report = handle.await.unwrap().unwrap();
    assert_eq!(report.remaining_tasks, 0);
    let _ = env;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn trust_changed_first_cannot_be_undone_by_stale_approver_add() {
    let env = EngineEnv::new("approver-add-race");
    let hub = LoopbackHub::new();
    let user = "@alice:example.org";
    let listener_key = "curve-key-LISTENER1";
    let connector_key = "curve-key-CONNECTOR1";
    let spoof_key = "test-fixture-spoof";
    hub.add_device(user, "LISTENER1", listener_key, Some("work"), true);
    hub.add_device(user, "CONNECTOR1", connector_key, Some("home"), true);
    hub.add_device(user, "SPOOF", spoof_key, Some("spoof"), true);
    let connector_fp = key_fingerprint(connector_key);
    let missing_fp = key_fingerprint("curve-key-MISSING1");
    let paths = env.paths("listener");
    let inner_store = env.store(&paths);
    inner_store
        .save_credentials(&credentials_for(user, "LISTENER1"))
        .unwrap();
    inner_store
        .save_approvals(&approvals_for(&[
            ("CONNECTOR1", &connector_fp),
            ("MISSING1", &missing_fp),
        ]))
        .unwrap();
    let controlled = ControlledStore::new(inner_store.clone());
    let engine = Arc::new(RuntimeEngine::with_backends(
        LoopbackBackend::new(
            hub.clone(),
            loopback_identity(user, "LISTENER1", listener_key),
        ),
        LoopbackRtcBackend::new(hub.clone(), "LISTENER1"),
    ));
    let engine_handle = Arc::clone(&engine);
    let cancel = CancellationToken::new();
    let handle = spawn_engine_daemon(
        DaemonConfig::new(paths.clone()).unwrap(),
        engine,
        controlled.clone(),
        cancel.clone(),
    )
    .await;
    let client = ready_client(&paths).await;

    // Block the approver-add refresh while refresh_devices holds the approval
    // gate so its captured directory snapshot is stale when TrustChanged
    // commits first.
    controlled.arm_block_next_approval_save();
    let paths_for_call = paths.clone();
    let add_task = tokio::spawn(async move {
        let mut client = ready_client(&paths_for_call).await;
        client
            .call(IpcRequest::ApproverAdd {
                device: "CONNECTOR1".into(),
            })
            .await
    });
    assert!(
        controlled.wait_for_blocked_approval_save(Duration::from_secs(3)),
        "approver add must reach refresh approval persistence"
    );
    hub.deliver_sync_control(
        "LISTENER1",
        mxcat_runtime::SyncControl::TrustChanged {
            revoked_devices: Vec::new(),
            changed_devices: vec!["SPOOF".into()],
        },
    );
    assert!(
        engine_handle
            .wait_for_approval_gate_waiter(Duration::from_secs(3))
            .await,
        "TrustChanged must queue on the approval gate before releasing approver add"
    );
    controlled.release_blocked_approval_save();
    let error = add_task
        .await
        .unwrap()
        .expect_err("stale approver add snapshot must fail closed");
    assert_eq!(error.code, "TRUST_REQUIRED");
    let approvals = inner_store.load_approvals().unwrap();
    assert!(
        approvals.approvers.is_empty(),
        "stale approver add must not persist an approver"
    );
    let synced = hub
        .approvals_synced_to("LISTENER1")
        .expect("backend approvals synced");
    assert!(
        synced.approvers.is_empty(),
        "stale approver add must not synchronize an approver"
    );
    let audit = inner_store.load_audit_log().unwrap();
    assert!(
        !audit
            .records
            .iter()
            .any(|record| record.decision == mxcat_runtime::store::AuditDecision::ApproverAdded)
    );
    drop(client);
    cancel.cancel();
    let report = handle.await.unwrap().unwrap();
    assert_eq!(report.remaining_tasks, 0);
    let _ = env;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn backend_approval_sync_failure_writes_durable_poison_marker() {
    let env = EngineEnv::new("approval-sync-poison");
    let hub = LoopbackHub::new();
    let user = "@alice:example.org";
    let listener_key = "curve-key-LISTENER1";
    let connector_key = "curve-key-CONNECTOR1";
    hub.add_device(user, "LISTENER1", listener_key, Some("work"), true);
    hub.add_device(user, "CONNECTOR1", connector_key, Some("home"), true);
    let paths = env.paths("listener");
    let inner_store = env.store(&paths);
    inner_store
        .save_credentials(&credentials_for(user, "LISTENER1"))
        .unwrap();
    let controlled = ControlledStore::new(inner_store.clone());
    let engine = Arc::new(RuntimeEngine::with_backends(
        LoopbackBackend::new(
            hub.clone(),
            loopback_identity(user, "LISTENER1", listener_key),
        ),
        LoopbackRtcBackend::new(hub.clone(), "LISTENER1"),
    ));
    let cancel = CancellationToken::new();
    let handle = spawn_engine_daemon(
        DaemonConfig::new(paths.clone()).unwrap(),
        engine,
        controlled,
        cancel.clone(),
    )
    .await;
    let mut client = ready_client(&paths).await;
    hub.set_fail_approval_sync("LISTENER1", true);
    let trust_error = client
        .call(IpcRequest::Trust {
            device: "CONNECTOR1".into(),
        })
        .await
        .unwrap_err();
    assert_eq!(trust_error.code, "STORAGE_FAILURE");
    assert_eq!(trust_error.exit_code(), 9);
    assert!(!trust_error.retryable);
    assert!(
        inner_store
            .approval_poison_reason()
            .is_ok_and(|reason| reason.is_some()),
        "backend sync failure must persist a durable poison marker"
    );
    assert!(
        matches!(
            inner_store.load_approvals(),
            Err(mxcat_runtime::StoreError::ApprovalStatePoisoned(_))
        ),
        "durable poison marker must block approval reads"
    );
    let devices_error = client.call(IpcRequest::Devices).await.unwrap_err();
    assert_eq!(devices_error.code, "STORAGE_FAILURE");
    drop(client);
    cancel.cancel();
    let report = handle.await.unwrap().unwrap();
    assert_eq!(report.remaining_tasks, 0);
    wait_for_socket_removal(&paths).await;

    let restarted_engine = Arc::new(RuntimeEngine::with_backends(
        LoopbackBackend::new(
            hub.clone(),
            loopback_identity(user, "LISTENER1", listener_key),
        ),
        LoopbackRtcBackend::new(hub.clone(), "LISTENER1"),
    ));
    let cancel2 = CancellationToken::new();
    let handle2 = spawn_engine_daemon(
        DaemonConfig::new(paths.clone()).unwrap(),
        restarted_engine,
        env.store(&paths),
        cancel2.clone(),
    )
    .await;
    let startup = handle2.await.unwrap();
    assert!(
        matches!(
            startup,
            Err(mxcat_runtime::DaemonError::Store(
                mxcat_runtime::StoreError::ApprovalStatePoisoned(_)
            ))
        ),
        "restart must fail closed after backend sync poison marker"
    );
    let _ = env;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn genuine_handshake_timeout_maps_to_negotiation_failed() {
    let setup = PairSetup::new(true).await;
    let mut listener_client = setup.listener_client().await;
    let mut connector_client = setup.connector_client().await;
    let target_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let target_addr = target_listener.local_addr().unwrap();
    start_listen_with_handshake(
        &mut listener_client,
        target_addr.port(),
        100,
        500,
        300,
        mxcat_runtime::ListenerModeWire::Exclusive,
        None,
    )
    .await;
    let _ = wait_for_job_state(&mut listener_client, "listening").await;
    setup.hub.stall_wait_connected("CONNECTOR1");
    let error = connect_ended(&mut connector_client, 1_000, Duration::from_secs(3)).await;
    assert_eq!(
        error.code, "NEGOTIATION_FAILED",
        "handshake timeout must not be misclassified as NO_ICE_PATH: {error:?}"
    );
    assert!(
        error.message.contains("handshake timed out"),
        "timeout detail must propagate: {}",
        error.message
    );
    let _ = listener_client
        .call(IpcRequest::Stop {
            selector: mxcat_runtime::StopSelectorWire::Name { name: "foo".into() },
        })
        .await;
    drop(target_listener);
    setup.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn listener_buffers_early_candidates_and_preserves_order() {
    let setup = PairSetup::new(true).await;
    setup
        .hub
        .require_remote_candidate_before_connected("LISTENER1");
    setup
        .hub
        .require_remote_candidate_before_connected("CONNECTOR1");
    setup.hub.emit_local_candidate_events("LISTENER1");
    setup.hub.emit_local_candidate_events("CONNECTOR1");
    setup.hub.emit_multiple_local_candidates("CONNECTOR1");
    setup.hub.defer_rtc_offer_until_ice_done("CONNECTOR1");
    let mut listener_client = setup.listener_client().await;
    let mut connector_client = setup.connector_client().await;
    let target_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let target_addr = target_listener.local_addr().unwrap();
    start_listen(&mut listener_client, target_addr.port(), 100, 500).await;
    let _ = wait_for_job_state(&mut listener_client, "listening").await;
    let (_ready_job, _local, peer, _path) = connect_ready(&mut connector_client, 1_000).await;
    assert_eq!(peer.as_deref(), Some("LISTENER1"));
    let seen = setup.hub.remote_candidates_seen("LISTENER1");
    assert_eq!(
        seen,
        vec![
            "candidate:1 1 udp 2122260223 127.0.0.1 40000 typ host".to_owned(),
            "candidate:1 1 udp 2122260223 127.0.0.1 40001 typ host".to_owned(),
        ],
        "listener must apply early buffered candidates in signaling order"
    );
    assert!(setup.hub.remote_candidates_applied("CONNECTOR1") > 0);
    stop_named_job(&mut connector_client).await;
    stop_named_job(&mut listener_client).await;
    drop(target_listener);
    setup.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn status_reports_observed_local_candidates_with_ip_and_port() {
    let setup = PairSetup::new(true).await;
    setup.hub.emit_local_candidate_events("LISTENER1");
    setup.hub.emit_local_candidate_events("CONNECTOR1");
    let mut listener_client = setup.listener_client().await;
    let mut connector_client = setup.connector_client().await;
    let target_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let target_addr = target_listener.local_addr().unwrap();
    let (_connect_job, _local_addr) = establish_session(
        &mut listener_client,
        &mut connector_client,
        target_addr.port(),
        100,
        500,
    )
    .await;
    let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    loop {
        let jobs = status_jobs(&mut listener_client).await;
        if let Some(job) = jobs.iter().find(|job| job.role == "listener")
            && let Some(candidate) = job.observed_candidates.first()
        {
            assert_eq!(candidate.candidate_type, "host");
            assert_eq!(candidate.address.as_deref(), Some("127.0.0.1"));
            assert_eq!(candidate.port, Some(40000));
            assert_eq!(candidate.protocol.as_deref(), Some("udp"));
            break;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "listener status never reported observed local candidate"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    stop_named_job(&mut connector_client).await;
    stop_named_job(&mut listener_client).await;
    drop(target_listener);
    setup.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn status_redacts_observed_candidates_for_non_owner_connection() {
    let setup = PairSetup::new(true).await;
    setup.hub.emit_local_candidate_events("LISTENER1");
    setup.hub.emit_local_candidate_events("CONNECTOR1");
    let mut listener_client = setup.listener_client().await;
    let mut connector_client = setup.connector_client().await;
    let target_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let target_addr = target_listener.local_addr().unwrap();
    let (_connect_job, _local_addr) = establish_session(
        &mut listener_client,
        &mut connector_client,
        target_addr.port(),
        100,
        500,
    )
    .await;
    let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    let owner_job = loop {
        let jobs = status_jobs(&mut listener_client).await;
        if let Some(job) = jobs.iter().find(|job| job.role == "listener")
            && let Some(candidate) = job.observed_candidates.first()
        {
            assert_eq!(candidate.candidate_type, "host");
            assert_eq!(candidate.address.as_deref(), Some("127.0.0.1"));
            assert_eq!(candidate.port, Some(40000));
            assert_eq!(candidate.protocol.as_deref(), Some("udp"));
            break job.job.clone();
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "owner status never reported observed local candidate"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    };

    // A second same-UID connection sees the job row but not candidate address details.
    let mut observer = setup.listener_client().await;
    let jobs = status_jobs(&mut observer).await;
    let observed = jobs
        .iter()
        .find(|job| job.job == owner_job)
        .expect("non-owner status still lists the job");
    let candidate = observed
        .observed_candidates
        .first()
        .expect("redacted candidate type remains visible");
    assert_eq!(candidate.candidate_type, "host");
    assert_eq!(candidate.address, None);
    assert_eq!(candidate.port, None);
    assert_eq!(candidate.protocol, None);

    // The single-job status selector applies the same owner scoping.
    let selected = match observer
        .call(IpcRequest::Status {
            job: Some(owner_job.clone()),
        })
        .await
        .expect("selected status")
    {
        IpcResult::Status { jobs } => jobs,
        other => panic!("expected status, got {other:?}"),
    };
    let selected = selected.first().expect("selected job row");
    assert_eq!(selected.job, owner_job);
    assert_eq!(selected.observed_candidates[0].address, None);
    assert_eq!(selected.observed_candidates[0].port, None);
    assert_eq!(selected.observed_candidates[0].protocol, None);

    let owner_selected = match listener_client
        .call(IpcRequest::Status {
            job: Some(owner_job),
        })
        .await
        .expect("owner selected status")
    {
        IpcResult::Status { jobs } => jobs,
        other => panic!("expected status, got {other:?}"),
    };
    let owner_candidate = owner_selected[0]
        .observed_candidates
        .first()
        .expect("owner selected candidate");
    assert_eq!(owner_candidate.address.as_deref(), Some("127.0.0.1"));
    assert_eq!(owner_candidate.port, Some(40000));
    assert_eq!(owner_candidate.protocol.as_deref(), Some("udp"));

    stop_named_job(&mut connector_client).await;
    stop_named_job(&mut listener_client).await;
    drop(target_listener);
    setup.shutdown().await;
}

#[cfg(any(target_os = "linux", target_os = "android"))]
fn local_private_ipv4() -> Option<std::net::Ipv4Addr> {
    for ifaddr in nix::ifaddrs::getifaddrs().ok()? {
        let Some(address) = ifaddr.address else {
            continue;
        };
        let Some(v4) = address.as_sockaddr_in() else {
            continue;
        };
        let ip = v4.ip();
        if ip.is_private() && !ip.is_loopback() && !ip.is_link_local() {
            return Some(ip);
        }
    }
    None
}

#[cfg(not(any(target_os = "linux", target_os = "android")))]
fn local_private_ipv4() -> Option<std::net::Ipv4Addr> {
    None
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn lan_warning_must_be_acknowledged_before_connector_binds_and_accepts() {
    let Some(bind_ip) = local_private_ipv4() else {
        eprintln!("SKIP: no local RFC1918 IPv4 interface available for LAN bind ordering test");
        return;
    };
    let setup = PairSetup::new(true).await;
    let mut listener_client = setup.listener_client().await;
    let mut connector_client = setup.connector_client().await;
    let target_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let target_addr = target_listener.local_addr().unwrap();
    start_listen(&mut listener_client, target_addr.port(), 100, 500).await;
    let _ = wait_for_job_state(&mut listener_client, "listening").await;
    let probe = std::net::TcpListener::bind((bind_ip, 0)).expect("probe private bind port");
    let bind_port = probe.local_addr().unwrap().port();
    drop(probe);
    let request = ConnectRequest {
        name: "foo".into(),
        bind: Some(format!("{bind_ip}:{bind_port}")),
        interface: None,
        port: None,
        allow_from: vec![format!("{bind_ip}/32")],
        device: None,
        wait_ms: 2_000,
        discovery_timeout_ms: 300,
        ice: mxcat_runtime::IcePolicyWire {
            stun: Vec::new(),
            no_stun: true,
            turn: mxcat_runtime::TurnModeWire::Off,
            relay_only: false,
            ip_family: mxcat_runtime::IpFamilyWire::Auto,
            network_consent: false,
        },
    };
    let connect_job = match connector_client
        .call(IpcRequest::Connect { job: request })
        .await
        .expect("connect accepted")
    {
        IpcResult::JobAccepted { job, .. } => job,
        other => panic!("expected JobAccepted, got {other:?}"),
    };
    let (effective_bind, warning) = loop {
        let event = tokio::time::timeout(Duration::from_secs(5), connector_client.next_event())
            .await
            .expect("LAN warning timeout")
            .expect("event");
        match event {
            mxcat_runtime::IpcEvent::LanWarning {
                job,
                effective_bind,
                warning,
            } if job == connect_job => break (effective_bind, warning),
            mxcat_runtime::IpcEvent::JobEnded { job, status, error } if job == connect_job => {
                panic!("connect job ended before LAN warning: {status} {error:?}")
            }
            _ => {}
        }
    };
    assert!(
        effective_bind.contains(&format!("{bind_ip}:{bind_port}")),
        "effective bind warning: {effective_bind}"
    );
    assert!(warning.contains("LAN sharing warning"), "{warning}");
    assert!(
        warning.contains(&format!("{bind_ip}:{bind_port}")),
        "{warning}"
    );

    let before_ack = tokio::time::timeout(
        Duration::from_millis(500),
        tokio::net::TcpStream::connect((bind_ip, bind_port)),
    )
    .await;
    assert!(
        matches!(&before_ack, Ok(Err(_))),
        "connector socket must not accept clients before LAN warning acknowledgement: {before_ack:?}"
    );

    match connector_client
        .call(IpcRequest::LanWarningAck {
            job: connect_job.clone(),
        })
        .await
        .expect("LAN warning ack")
    {
        IpcResult::LanWarningAcked { job } => assert_eq!(job, connect_job),
        other => panic!("unexpected ack result: {other:?}"),
    }
    let (ready_job, local, _, _) = wait_for_ready_event(&mut connector_client, "connect").await;
    assert_eq!(ready_job, connect_job);
    assert_eq!(
        local.as_deref(),
        Some(format!("{bind_ip}:{bind_port}").as_str())
    );
    let after_ack = tokio::time::timeout(
        Duration::from_secs(3),
        tokio::net::TcpStream::connect((bind_ip, bind_port)),
    )
    .await
    .expect("connect timeout after ack")
    .expect("connector must accept after LAN warning acknowledgement");
    drop(after_ack);

    stop_named_job(&mut connector_client).await;
    stop_named_job(&mut listener_client).await;
    drop(target_listener);
    setup.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn lan_warning_delayed_ack_past_listener_lease_keeps_session_alive() {
    let Some(bind_ip) = local_private_ipv4() else {
        eprintln!("SKIP: no local RFC1918 IPv4 interface available for delayed LAN warning test");
        return;
    };
    let setup = PairSetup::new(true).await;
    let mut listener_client = setup.listener_client().await;
    let mut connector_client = setup.connector_client().await;
    let target_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let target_addr = target_listener.local_addr().unwrap();
    // 100 ms heartbeat with the minimum 3x = 300 ms listener lease timeout.
    start_listen(&mut listener_client, target_addr.port(), 100, 300).await;
    let _ = wait_for_job_state(&mut listener_client, "listening").await;
    let probe = std::net::TcpListener::bind((bind_ip, 0)).expect("probe private bind port");
    let bind_port = probe.local_addr().unwrap().port();
    drop(probe);
    let request = ConnectRequest {
        name: "foo".into(),
        bind: Some(format!("{bind_ip}:{bind_port}")),
        interface: None,
        port: None,
        allow_from: vec![format!("{bind_ip}/32")],
        device: None,
        wait_ms: 2_000,
        discovery_timeout_ms: 300,
        ice: mxcat_runtime::IcePolicyWire {
            stun: Vec::new(),
            no_stun: true,
            turn: mxcat_runtime::TurnModeWire::Off,
            relay_only: false,
            ip_family: mxcat_runtime::IpFamilyWire::Auto,
            network_consent: false,
        },
    };
    let connect_job = match connector_client
        .call(IpcRequest::Connect { job: request })
        .await
        .expect("connect accepted")
    {
        IpcResult::JobAccepted { job, .. } => job,
        other => panic!("expected JobAccepted, got {other:?}"),
    };
    loop {
        let event = tokio::time::timeout(Duration::from_secs(5), connector_client.next_event())
            .await
            .expect("LAN warning timeout")
            .expect("event");
        match event {
            mxcat_runtime::IpcEvent::LanWarning { job, .. } if job == connect_job => break,
            mxcat_runtime::IpcEvent::JobEnded { job, status, error } if job == connect_job => {
                panic!("connect job ended before LAN warning: {status} {error:?}")
            }
            _ => {}
        }
    }
    // Withhold the acknowledgement past several listener lease timeouts.
    // Answering listener PINGs during this wait must keep the session alive.
    tokio::time::sleep(Duration::from_millis(1_000)).await;
    match connector_client
        .call(IpcRequest::LanWarningAck {
            job: connect_job.clone(),
        })
        .await
        .expect("LAN warning ack")
    {
        IpcResult::LanWarningAcked { job } => assert_eq!(job, connect_job),
        other => panic!("unexpected ack result: {other:?}"),
    }
    let (ready_job, local, _, _) = wait_for_ready_event(&mut connector_client, "connect").await;
    assert_eq!(ready_job, connect_job);
    assert_eq!(
        local.as_deref(),
        Some(format!("{bind_ip}:{bind_port}").as_str())
    );
    let after_ack = tokio::time::timeout(
        Duration::from_secs(3),
        tokio::net::TcpStream::connect((bind_ip, bind_port)),
    )
    .await
    .expect("connect timeout after delayed ack")
    .expect("connector must accept after delayed LAN warning acknowledgement");
    drop(after_ack);
    tokio::time::sleep(Duration::from_millis(700)).await;
    assert!(
        status_jobs(&mut connector_client)
            .await
            .iter()
            .any(|job| job.job == connect_job && job.state == "active"),
        "connector session must stay active past the listener lease timeout"
    );
    let still_active = tokio::time::timeout(
        Duration::from_secs(3),
        tokio::net::TcpStream::connect((bind_ip, bind_port)),
    )
    .await
    .expect("connect timeout after session settle")
    .expect("connector socket must remain open after delayed acknowledgement");

    drop(still_active);
    stop_named_job(&mut connector_client).await;
    stop_named_job(&mut listener_client).await;
    drop(target_listener);
    setup.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn reserve_send_failure_cleans_attempt_and_allows_same_name_retry() {
    let setup = PairSetup::new(true).await;
    let mut listener_client = setup.listener_client().await;
    let mut connector_client = setup.connector_client().await;
    let target_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let target_addr = target_listener.local_addr().unwrap();
    start_listen(&mut listener_client, target_addr.port(), 100, 500).await;
    let _ = wait_for_job_state(&mut listener_client, "listening").await;

    setup.hub.fail_protocol_once("CONNECTOR1", "reserve");
    let error = connect_ended(&mut connector_client, 1_000, Duration::from_secs(4)).await;
    assert_eq!(error.code, "NETWORK_FAILURE");
    assert!(
        status_jobs(&mut connector_client).await.is_empty(),
        "failed reserve must remove the connector job"
    );

    // The failed attempt must not poison the core service-name binding.
    let outcome =
        connect_job_with_bind_retry(&mut connector_client, Duration::from_secs(30), |bind| {
            connect_request("foo", bind, 1_000, 300)
        })
        .await;
    match outcome {
        ConnectAttemptOutcome::Ready { job, peer, .. } => {
            assert!(!job.is_empty());
            assert_eq!(peer.as_deref(), Some("LISTENER1"));
        }
        ConnectAttemptOutcome::Ended { job, status, error } => panic!(
            "retry with the same service name failed: job {job} status {status} error {error:?}"
        ),
    }

    stop_named_job(&mut connector_client).await;
    stop_named_job(&mut listener_client).await;
    drop(target_listener);
    setup.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn sas_mismatch_tears_down_active_session_and_removes_approval() {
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

    setup.hub.script_verification_polls(
        "CONNECTOR1",
        vec![mxcat_runtime::VerificationStatus::Prompt(
            sample_sas_prompt(),
        )],
    );
    listener_client
        .call(IpcRequest::Verify {
            device: "CONNECTOR1".into(),
        })
        .await
        .expect("verification start");
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    loop {
        match listener_client
            .call(IpcRequest::VerifyPoll {
                device: "CONNECTOR1".into(),
                include_symbols: false,
            })
            .await
        {
            Ok(IpcResult::VerifyPromptReady { .. }) => break,
            Ok(IpcResult::VerifyWaiting { .. }) => {}
            Ok(other) => panic!("unexpected verification poll: {other:?}"),
            Err(error) => panic!("verification poll failed: {error:?}"),
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "timed out waiting for SAS prompt"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let mismatch = listener_client
        .call(IpcRequest::VerifyRespond {
            device: "CONNECTOR1".into(),
            confirm: false,
        })
        .await
        .expect_err("SAS mismatch must fail");
    assert_eq!(mismatch.code, "VERIFICATION_MISMATCH");
    assert_eq!(mismatch.exit_code(), 10);

    let mut trailing = Vec::new();
    tokio::time::timeout(Duration::from_secs(3), app.read_to_end(&mut trailing))
        .await
        .expect("SAS mismatch must close the active local socket")
        .unwrap();
    assert!(trailing.is_empty());
    let error =
        wait_for_job_ended(&mut connector_client, &connect_job, Duration::from_secs(3)).await;
    assert!(
        error.is_some(),
        "SAS mismatch must end the active connector job"
    );

    let store = setup.env.store(&setup.listener_paths);
    let approvals = store.load_approvals().unwrap();
    assert!(
        approvals
            .approved_devices
            .iter()
            .all(|device| device.device_id != "CONNECTOR1")
    );
    let trust = store.load_device_trust().unwrap();
    let record = trust.get("CONNECTOR1").expect("persisted trust reset");
    assert!(record.verification_reset);
    assert!(!record.verified);
    let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
    loop {
        let synced = setup
            .hub
            .approvals_synced_to("LISTENER1")
            .is_some_and(|approvals| {
                approvals
                    .approved_devices
                    .iter()
                    .all(|device| device.device_id != "CONNECTOR1")
            });
        if synced {
            break;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "SAS failure approval removal must sync to the backend"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let devices = listener_client.call(IpcRequest::Devices).await.unwrap();
    match devices {
        IpcResult::Devices { devices } => {
            let peer = devices
                .iter()
                .find(|device| device.device_id == "CONNECTOR1")
                .expect("peer listed");
            assert!(!peer.approved, "failed SAS must not preserve approval");
        }
        other => panic!("expected devices, got {other:?}"),
    }
    target_task.abort();
    setup.shutdown().await;
}

async fn wait_for_verify_prompt_ready(client: &mut mxcat_runtime::IpcClient, device: &str) {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    loop {
        match client
            .call(IpcRequest::VerifyPoll {
                device: device.to_owned(),
                include_symbols: false,
            })
            .await
        {
            Ok(IpcResult::VerifyPromptReady { .. }) => return,
            Ok(IpcResult::VerifyWaiting { .. }) => {}
            Ok(other) => panic!("unexpected verification poll result: {other:?}"),
            Err(error) => panic!("verification poll failed: {error:?}"),
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "timed out waiting for SAS prompt"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

async fn wait_for_verify_error(
    client: &mut mxcat_runtime::IpcClient,
    device: &str,
) -> mxcat_runtime::IpcError {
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
            "timed out waiting for verification error"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

async fn spawn_echo_target() -> (u16, tokio::task::JoinHandle<()>) {
    let target_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = target_listener.local_addr().unwrap().port();
    let task = tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = target_listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let mut buffer = [0u8; 1024];
                while let Ok(count) = stream.read(&mut buffer).await {
                    if count == 0 {
                        break;
                    }
                    if stream.write_all(&buffer[..count]).await.is_err() {
                        break;
                    }
                }
            });
        }
    });
    (port, task)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn remote_terminal_sas_failure_revokes_after_client_disconnect_without_poll() {
    for (kind, reason) in [
        (
            mxcat_runtime::VerificationCancelKind::Denied,
            "denied by peer",
        ),
        (
            mxcat_runtime::VerificationCancelKind::Mismatch,
            "peer reported mismatch",
        ),
    ] {
        let setup = PairSetup::new(true).await;
        let mut listener_client = setup.listener_client().await;
        let mut connector_client = setup.connector_client().await;
        let (port, target_task) = spawn_echo_target().await;
        let (connect_job, local_addr) =
            establish_session(&mut listener_client, &mut connector_client, port, 100, 500).await;
        let mut app = tokio::net::TcpStream::connect(local_addr).await.unwrap();
        app.write_all(b"held-open").await.unwrap();
        let mut hello = [0u8; 9];
        app.read_exact(&mut hello).await.unwrap();
        assert_eq!(&hello, b"held-open");

        setup.hub.script_verification_polls(
            "CONNECTOR1",
            vec![mxcat_runtime::VerificationStatus::Cancelled {
                kind,
                reason: reason.into(),
            }],
        );
        listener_client
            .call(IpcRequest::Verify {
                device: "CONNECTOR1".into(),
            })
            .await
            .expect("verification start");
        wait_until(Duration::from_secs(5), || async {
            matches!(
                setup.hub.verification_status_for("CONNECTOR1"),
                Some(mxcat_runtime::VerificationStatus::Cancelled { .. })
            )
        })
        .await;
        tokio::time::sleep(Duration::from_millis(100)).await;
        drop(listener_client);

        let store = setup.env.store(&setup.listener_paths);
        wait_until(Duration::from_secs(3), || async {
            store.load_approvals().is_ok_and(|approvals| {
                approvals
                    .approved_devices
                    .iter()
                    .all(|device| device.device_id != "CONNECTOR1")
            })
        })
        .await;
        wait_until(Duration::from_secs(3), || async {
            store.load_device_trust().is_ok_and(|trust| {
                trust
                    .get("CONNECTOR1")
                    .is_some_and(|record| record.verification_reset && !record.verified)
            })
        })
        .await;
        let trust = store.load_device_trust().unwrap();
        let record = trust.get("CONNECTOR1").expect("persisted trust reset");
        assert!(record.verification_reset);
        assert!(!record.verified);

        let mut trailing = Vec::new();
        tokio::time::timeout(Duration::from_secs(3), app.read_to_end(&mut trailing))
            .await
            .expect("terminal SAS failure must close the active local socket")
            .unwrap();
        assert!(trailing.is_empty());
        let error =
            wait_for_job_ended(&mut connector_client, &connect_job, Duration::from_secs(3)).await;
        assert!(
            error.is_some(),
            "terminal SAS failure must end the active connector job"
        );
        wait_until(Duration::from_secs(2), || async {
            setup
                .hub
                .approvals_synced_to("LISTENER1")
                .is_some_and(|approvals| {
                    approvals
                        .approved_devices
                        .iter()
                        .all(|device| device.device_id != "CONNECTOR1")
                })
        })
        .await;
        target_task.abort();
        drop(connector_client);
        setup.shutdown().await;
    }
}

async fn run_sas_revocation_persistence_failure_case(storage_failure: bool) {
    let env = EngineEnv::new("sas-revoke-failure");
    let hub = LoopbackHub::new();
    let user = "@alice:example.org";
    let listener_key = "curve-key-LISTENER1";
    let connector_key = "curve-key-CONNECTOR1";
    hub.add_device(user, "LISTENER1", listener_key, Some("work"), true);
    hub.add_device(user, "CONNECTOR1", connector_key, Some("home"), true);
    let listener_fp = key_fingerprint(listener_key);
    let connector_fp = key_fingerprint(connector_key);
    let listener_paths = env.paths("listener");
    let connector_paths = env.paths("connector");
    let listener_inner = env.store(&listener_paths);
    listener_inner
        .save_credentials(&credentials_for(user, "LISTENER1"))
        .unwrap();
    listener_inner
        .save_approvals(&approvals_for(&[("CONNECTOR1", &connector_fp)]))
        .unwrap();
    let controlled = ControlledStore::new(listener_inner.clone());
    {
        let store = env.store(&connector_paths);
        store
            .save_credentials(&credentials_for(user, "CONNECTOR1"))
            .unwrap();
        store
            .save_approvals(&approvals_for(&[("LISTENER1", &listener_fp)]))
            .unwrap();
    }
    let listener_engine = Arc::new(RuntimeEngine::with_backends(
        LoopbackBackend::new(
            hub.clone(),
            loopback_identity(user, "LISTENER1", listener_key),
        ),
        LoopbackRtcBackend::new(hub.clone(), "LISTENER1"),
    ));
    let connector_engine = Arc::new(RuntimeEngine::with_backends(
        LoopbackBackend::new(
            hub.clone(),
            loopback_identity(user, "CONNECTOR1", connector_key),
        ),
        LoopbackRtcBackend::new(hub.clone(), "CONNECTOR1"),
    ));
    let listener_cancel = CancellationToken::new();
    let connector_cancel = CancellationToken::new();
    let listener_handle = spawn_engine_daemon(
        DaemonConfig::new(listener_paths.clone()).unwrap(),
        listener_engine,
        controlled.clone(),
        listener_cancel.clone(),
    )
    .await;
    let connector_handle = spawn_engine_daemon(
        DaemonConfig::new(connector_paths.clone()).unwrap(),
        connector_engine,
        env.store(&connector_paths),
        connector_cancel.clone(),
    )
    .await;
    let mut listener_client = ready_client(&listener_paths).await;
    let mut connector_client = ready_client(&connector_paths).await;
    let (port, target_task) = spawn_echo_target().await;
    let (connect_job, local_addr) =
        establish_session(&mut listener_client, &mut connector_client, port, 100, 500).await;
    let mut app = tokio::net::TcpStream::connect(local_addr).await.unwrap();
    app.write_all(b"held-open").await.unwrap();
    let mut hello = [0u8; 9];
    app.read_exact(&mut hello).await.unwrap();
    assert_eq!(&hello, b"held-open");

    hub.script_verification_polls(
        "CONNECTOR1",
        vec![mxcat_runtime::VerificationStatus::Prompt(
            sample_sas_prompt(),
        )],
    );
    listener_client
        .call(IpcRequest::Verify {
            device: "CONNECTOR1".into(),
        })
        .await
        .expect("verification start");
    wait_for_verify_prompt_ready(&mut listener_client, "CONNECTOR1").await;
    if storage_failure {
        controlled.set_fail_approval_save(true);
    } else {
        hub.set_fail_approval_sync("LISTENER1", true);
    }
    let error = listener_client
        .call(IpcRequest::VerifyRespond {
            device: "CONNECTOR1".into(),
            confirm: false,
        })
        .await
        .expect_err("persistence failure must fail verification");
    assert_eq!(error.code, "STORAGE_FAILURE");

    let mut trailing = Vec::new();
    tokio::time::timeout(Duration::from_secs(3), app.read_to_end(&mut trailing))
        .await
        .expect("revocation persistence failure must still close the active socket")
        .unwrap();
    assert!(trailing.is_empty());
    let job_error =
        wait_for_job_ended(&mut connector_client, &connect_job, Duration::from_secs(3)).await;
    assert!(
        job_error.is_some(),
        "revocation persistence failure must still end the active connector job"
    );
    let admission_error = connect_ended(&mut connector_client, 0, Duration::from_secs(3)).await;
    assert!(
        matches!(
            admission_error.code.as_str(),
            "BUSY" | "STORAGE_FAILURE" | "NO_RESPONSE"
        ),
        "failed revocation persistence must stop new admissions: {admission_error:?}"
    );
    assert!(
        listener_inner
            .approval_poison_reason()
            .is_ok_and(|reason| reason.is_some()),
        "approval persistence failure must poison approval state"
    );
    target_task.abort();
    drop(listener_client);
    drop(connector_client);
    listener_cancel.cancel();
    connector_cancel.cancel();
    let listener_report = listener_handle.await.unwrap().unwrap();
    let connector_report = connector_handle.await.unwrap().unwrap();
    assert_eq!(listener_report.remaining_tasks, 0);
    assert_eq!(connector_report.remaining_tasks, 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn sas_revocation_persistence_failure_still_revokes_and_stops_admissions() {
    run_sas_revocation_persistence_failure_case(false).await;
    run_sas_revocation_persistence_failure_case(true).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn approver_sas_denial_revokes_derived_grant_and_active_session() {
    for start_time_denied in [true, false] {
        let env = EngineEnv::new("approver-sas-denied");
        let hub = LoopbackHub::new();
        let listener_key = "curve-key-LISTENER1";
        let connector_key = "curve-key-CONNECTOR1";
        let admin_key = "curve-key-ADMIN1";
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
        hub.add_device(
            "@alice:example.org",
            "ADMIN1",
            admin_key,
            Some("admin"),
            true,
        );
        let listener_fp = key_fingerprint(listener_key);
        let connector_fp = key_fingerprint(connector_key);
        let admin_fp = key_fingerprint(admin_key);
        let listener_paths = env.paths("listener");
        let connector_paths = env.paths("connector");
        {
            let store = env.store(&listener_paths);
            store
                .save_credentials(&credentials_for("@alice:example.org", "LISTENER1"))
                .unwrap();
            store
                .save_approvals(&mxcat_runtime::ApprovalState {
                    schema_version: mxcat_runtime::APPROVALS_SCHEMA_VERSION,
                    approved_devices: vec![
                        mxcat_runtime::ApprovedDevice {
                            device_id: "ADMIN1".into(),
                            key_fingerprint: admin_fp.clone(),
                            delegated_by: None,
                            approved_at_ms: 10,
                        },
                        mxcat_runtime::ApprovedDevice {
                            device_id: "CONNECTOR1".into(),
                            key_fingerprint: connector_fp.clone(),
                            delegated_by: Some("ADMIN1".into()),
                            approved_at_ms: 11,
                        },
                    ],
                    approvers: vec![mxcat_runtime::ApproverRecord {
                        device_id: "ADMIN1".into(),
                        key_fingerprint: admin_fp.clone(),
                        granted_at_ms: 10,
                    }],
                })
                .unwrap();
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
            listener_engine,
            env.store(&listener_paths),
            listener_cancel.clone(),
        )
        .await;
        let connector_handle = spawn_engine_daemon(
            DaemonConfig::new(connector_paths.clone()).unwrap(),
            connector_engine,
            env.store(&connector_paths),
            connector_cancel.clone(),
        )
        .await;
        let mut listener_client = ready_client(&listener_paths).await;
        let mut connector_client = ready_client(&connector_paths).await;
        let (port, target_task) = spawn_echo_target().await;
        let (connect_job, local_addr) =
            establish_session(&mut listener_client, &mut connector_client, port, 100, 500).await;
        let mut app = tokio::net::TcpStream::connect(local_addr).await.unwrap();
        app.write_all(b"held-open").await.unwrap();
        let mut hello = [0u8; 9];
        app.read_exact(&mut hello).await.unwrap();
        assert_eq!(&hello, b"held-open");

        if start_time_denied {
            hub.set_verification_start_error(
                "ADMIN1",
                LoopbackVerificationStartError::Denied("request denied".into()),
            );
            let error = listener_client
                .call(IpcRequest::Verify {
                    device: "ADMIN1".into(),
                })
                .await
                .expect_err("start-time denial must fail");
            assert_eq!(error.code, "VERIFICATION_DENIED");
        } else {
            hub.script_verification_polls(
                "ADMIN1",
                vec![mxcat_runtime::VerificationStatus::Cancelled {
                    kind: mxcat_runtime::VerificationCancelKind::Denied,
                    reason: "denied by peer".into(),
                }],
            );
            listener_client
                .call(IpcRequest::Verify {
                    device: "ADMIN1".into(),
                })
                .await
                .expect("verification start");
            let error = wait_for_verify_error(&mut listener_client, "ADMIN1").await;
            assert_eq!(error.code, "VERIFICATION_DENIED");
        }

        let store = env.store(&listener_paths);
        let approvals = store.load_approvals().unwrap();
        assert!(
            approvals
                .approved_devices
                .iter()
                .all(|device| device.device_id != "ADMIN1" && device.device_id != "CONNECTOR1"),
            "denied SAS must remove approver and derived grants"
        );
        assert!(
            approvals.approvers.is_empty(),
            "denied SAS must remove approver authority"
        );
        let trust = store.load_device_trust().unwrap();
        let record = trust.get("ADMIN1").expect("persisted trust reset");
        assert!(record.verification_reset);
        assert!(!record.verified);

        let mut trailing = Vec::new();
        tokio::time::timeout(Duration::from_secs(3), app.read_to_end(&mut trailing))
            .await
            .expect("derived revocation must close the active local socket")
            .unwrap();
        assert!(trailing.is_empty());
        let job_error =
            wait_for_job_ended(&mut connector_client, &connect_job, Duration::from_secs(3)).await;
        assert!(
            job_error.is_some(),
            "derived revocation must end the active connector job"
        );
        wait_until(Duration::from_secs(2), || async {
            hub.approvals_synced_to("LISTENER1")
                .is_some_and(|approvals| {
                    approvals.approved_devices.iter().all(|device| {
                        device.device_id != "ADMIN1" && device.device_id != "CONNECTOR1"
                    }) && approvals.approvers.is_empty()
                })
        })
        .await;
        target_task.abort();
        drop(listener_client);
        drop(connector_client);
        listener_cancel.cancel();
        connector_cancel.cancel();
        let listener_report = listener_handle.await.unwrap().unwrap();
        let connector_report = connector_handle.await.unwrap().unwrap();
        assert_eq!(listener_report.remaining_tasks, 0);
        assert_eq!(connector_report.remaining_tasks, 0);
        let _ = env;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn revoke_approver_removes_derived_grants_and_active_sessions_without_sync() {
    let env = EngineEnv::new("loopback-revoke-approver");
    let hub = LoopbackHub::new();
    let listener_key = "curve-key-LISTENER1";
    let connector_key = "curve-key-CONNECTOR1";
    let admin_key = "curve-key-ADMIN1";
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
    hub.add_device(
        "@alice:example.org",
        "ADMIN1",
        admin_key,
        Some("admin"),
        true,
    );
    let listener_fp = key_fingerprint(listener_key);
    let connector_fp = key_fingerprint(connector_key);
    let admin_fp = key_fingerprint(admin_key);
    let listener_paths = env.paths("listener");
    let connector_paths = env.paths("connector");
    {
        let store = env.store(&listener_paths);
        store
            .save_credentials(&credentials_for("@alice:example.org", "LISTENER1"))
            .unwrap();
        store
            .save_approvals(&mxcat_runtime::ApprovalState {
                schema_version: mxcat_runtime::APPROVALS_SCHEMA_VERSION,
                approved_devices: vec![
                    mxcat_runtime::ApprovedDevice {
                        device_id: "ADMIN1".into(),
                        key_fingerprint: admin_fp.clone(),
                        delegated_by: None,
                        approved_at_ms: 10,
                    },
                    mxcat_runtime::ApprovedDevice {
                        device_id: "CONNECTOR1".into(),
                        key_fingerprint: connector_fp.clone(),
                        delegated_by: Some("ADMIN1".into()),
                        approved_at_ms: 11,
                    },
                ],
                approvers: vec![mxcat_runtime::ApproverRecord {
                    device_id: "ADMIN1".into(),
                    key_fingerprint: admin_fp.clone(),
                    granted_at_ms: 10,
                }],
            })
            .unwrap();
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
        listener_engine,
        env.store(&listener_paths),
        listener_cancel.clone(),
    )
    .await;
    let connector_handle = spawn_engine_daemon(
        DaemonConfig::new(connector_paths.clone()).unwrap(),
        connector_engine,
        env.store(&connector_paths),
        connector_cancel.clone(),
    )
    .await;
    let mut listener_client = ready_client(&listener_paths).await;
    let mut connector_client = ready_client(&connector_paths).await;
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
            device: "ADMIN1".into(),
        })
        .await
        .expect("revoke approver");
    assert!(matches!(revoked, IpcResult::Revoked { .. }));
    let store = env.store(&listener_paths);
    let approvals = store.load_approvals().unwrap();
    assert!(
        approvals
            .approvers
            .iter()
            .all(|approver| approver.device_id != "ADMIN1"),
        "revoking an approver must remove approver authority"
    );
    assert!(
        approvals
            .approved_devices
            .iter()
            .all(|device| device.device_id != "ADMIN1"
                && device.delegated_by.as_deref() != Some("ADMIN1")),
        "revoking an approver must remove derived grants immediately"
    );
    let mut trailing = Vec::new();
    tokio::time::timeout(Duration::from_secs(3), app.read_to_end(&mut trailing))
        .await
        .expect("derived revocation must close the active local socket")
        .unwrap();
    assert!(trailing.is_empty());
    let error =
        wait_for_job_ended(&mut connector_client, &connect_job, Duration::from_secs(3)).await;
    assert!(
        error.is_some(),
        "derived revocation must end the active connector job"
    );
    let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
    loop {
        let synced =
            hub.approvals_synced_to("LISTENER1")
                .is_some_and(|approvals| {
                    approvals.approved_devices.iter().all(|device| {
                        device.device_id != "CONNECTOR1" && device.device_id != "ADMIN1"
                    }) && approvals.approvers.is_empty()
                });
        if synced {
            break;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "revoking an approver must sync sanitized approvals"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    target_task.abort();
    listener_cancel.cancel();
    connector_cancel.cancel();
    let listener_report = listener_handle.await.unwrap().unwrap();
    let connector_report = connector_handle.await.unwrap().unwrap();
    assert_eq!(listener_report.remaining_tasks, 0);
    assert_eq!(connector_report.remaining_tasks, 0);
    let _ = env;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_connects_to_two_listeners_keep_distinct_sessions() {
    let env = EngineEnv::new("loopback-two-listeners");
    let hub = LoopbackHub::new();
    let listener1_key = "curve-key-LISTENER1";
    let listener2_key = "curve-key-LISTENER2";
    let connector_key = "curve-key-CONNECTOR1";
    for (device, key, label) in [
        ("LISTENER1", listener1_key, "work-one"),
        ("LISTENER2", listener2_key, "work-two"),
        ("CONNECTOR1", connector_key, "home"),
    ] {
        hub.add_device("@alice:example.org", device, key, Some(label), true);
    }
    let listener1_fp = key_fingerprint(listener1_key);
    let listener2_fp = key_fingerprint(listener2_key);
    let connector_fp = key_fingerprint(connector_key);
    let listener1_paths = env.paths("listener-one");
    let listener2_paths = env.paths("listener-two");
    let connector_paths = env.paths("connector");
    {
        let store = env.store(&listener1_paths);
        store
            .save_credentials(&credentials_for("@alice:example.org", "LISTENER1"))
            .unwrap();
        store
            .save_approvals(&approvals_for(&[("CONNECTOR1", &connector_fp)]))
            .unwrap();
    }
    {
        let store = env.store(&listener2_paths);
        store
            .save_credentials(&credentials_for("@alice:example.org", "LISTENER2"))
            .unwrap();
        store
            .save_approvals(&approvals_for(&[("CONNECTOR1", &connector_fp)]))
            .unwrap();
    }
    {
        let store = env.store(&connector_paths);
        store
            .save_credentials(&credentials_for("@alice:example.org", "CONNECTOR1"))
            .unwrap();
        store
            .save_approvals(&approvals_for(&[
                ("LISTENER1", &listener1_fp),
                ("LISTENER2", &listener2_fp),
            ]))
            .unwrap();
    }
    let listener1_engine = Arc::new(RuntimeEngine::with_backends(
        LoopbackBackend::new(
            hub.clone(),
            loopback_identity("@alice:example.org", "LISTENER1", listener1_key),
        ),
        LoopbackRtcBackend::new(hub.clone(), "LISTENER1"),
    ));
    let listener2_engine = Arc::new(RuntimeEngine::with_backends(
        LoopbackBackend::new(
            hub.clone(),
            loopback_identity("@alice:example.org", "LISTENER2", listener2_key),
        ),
        LoopbackRtcBackend::new(hub.clone(), "LISTENER2"),
    ));
    let connector_engine = Arc::new(RuntimeEngine::with_backends(
        LoopbackBackend::new(
            hub.clone(),
            loopback_identity("@alice:example.org", "CONNECTOR1", connector_key),
        ),
        LoopbackRtcBackend::new(hub.clone(), "CONNECTOR1"),
    ));
    let listener1_cancel = CancellationToken::new();
    let listener2_cancel = CancellationToken::new();
    let connector_cancel = CancellationToken::new();
    let listener1_handle = spawn_engine_daemon(
        DaemonConfig::new(listener1_paths.clone()).unwrap(),
        listener1_engine,
        env.store(&listener1_paths),
        listener1_cancel.clone(),
    )
    .await;
    let listener2_handle = spawn_engine_daemon(
        DaemonConfig::new(listener2_paths.clone()).unwrap(),
        listener2_engine,
        env.store(&listener2_paths),
        listener2_cancel.clone(),
    )
    .await;
    let connector_handle = spawn_engine_daemon(
        DaemonConfig::new(connector_paths.clone()).unwrap(),
        connector_engine,
        env.store(&connector_paths),
        connector_cancel.clone(),
    )
    .await;

    let target_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let target_addr = target_listener.local_addr().unwrap();
    let target_task = tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = target_listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let mut buffer = [0u8; 1024];
                loop {
                    match stream.read(&mut buffer).await {
                        Ok(0) | Err(_) => break,
                        Ok(count) => {
                            if stream.write_all(&buffer[..count]).await.is_err() {
                                break;
                            }
                        }
                    }
                }
                let _ = stream.shutdown().await;
            });
        }
    });

    let mut listener1_client = ready_client(&listener1_paths).await;
    let mut listener2_client = ready_client(&listener2_paths).await;
    let mut connector_client = ready_client(&connector_paths).await;
    for (client, service) in [
        (&mut listener1_client, "alpha"),
        (&mut listener2_client, "beta"),
    ] {
        let request = listen_request(
            service,
            &format!("127.0.0.1:{}", target_addr.port()),
            100,
            500,
            30_000,
        );
        match client
            .call(IpcRequest::Listen { job: request })
            .await
            .unwrap()
        {
            IpcResult::JobAccepted { job, .. } => {
                let _ = wait_for_job_state(client, "listening").await;
                assert!(!job.is_empty());
            }
            other => panic!("expected JobAccepted, got {other:?}"),
        }
    }

    for (service, device) in [("alpha", "LISTENER1"), ("beta", "LISTENER2")] {
        let bind_port = free_loopback_port().await;
        let mut request = connect_request(service, &format!("127.0.0.1:{bind_port}"), 1_000, 300);
        request.device = Some(device.to_owned());
        match connector_client
            .call(IpcRequest::Connect { job: request })
            .await
            .unwrap()
        {
            IpcResult::JobAccepted { job, .. } => assert!(!job.is_empty()),
            other => panic!("expected JobAccepted, got {other:?}"),
        }
    }

    let deadline = tokio::time::Instant::now() + Duration::from_secs(20);
    let (alpha_port, beta_port) = loop {
        let jobs = status_jobs(&mut connector_client).await;
        let alpha = jobs
            .iter()
            .find(|job| job.name == "alpha" && job.state == "active");
        let beta = jobs
            .iter()
            .find(|job| job.name == "beta" && job.state == "active");
        if let (Some(alpha), Some(beta)) = (alpha, beta)
            && alpha.peer.as_deref() == Some("LISTENER1")
            && beta.peer.as_deref() == Some("LISTENER2")
            && let (Some(alpha_port), Some(beta_port)) = (alpha.local_port, beta.local_port)
        {
            break (alpha_port, beta_port);
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "both concurrent listener sessions did not become active: {jobs:?}"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    };
    let alpha_addr = std::net::SocketAddr::from(([127, 0, 0, 1], alpha_port));
    let beta_addr = std::net::SocketAddr::from(([127, 0, 0, 1], beta_port));
    let alpha_payload = b"alpha-session-payload".to_vec();
    let beta_payload = b"beta-session-payload".to_vec();
    assert_eq!(
        tcp_roundtrip(alpha_addr, alpha_payload.clone()).await,
        alpha_payload
    );
    assert_eq!(
        tcp_roundtrip(beta_addr, beta_payload.clone()).await,
        beta_payload
    );
    let jobs = status_jobs(&mut connector_client).await;
    assert!(
        jobs.iter()
            .any(|job| job.name == "alpha" && job.state == "active")
    );
    assert!(
        jobs.iter()
            .any(|job| job.name == "beta" && job.state == "active")
    );

    target_task.abort();
    listener1_cancel.cancel();
    listener2_cancel.cancel();
    connector_cancel.cancel();
    let _ = listener1_handle.await.unwrap().unwrap();
    let _ = listener2_handle.await.unwrap().unwrap();
    let _ = connector_handle.await.unwrap().unwrap();
}

fn sent_protocol_matching(
    hub: &LoopbackHub,
    sender: &str,
    recipient: &str,
    kind: mxcat_protocol::MessageKind,
) -> Vec<mxcat_protocol::Message> {
    hub.sent_protocol()
        .into_iter()
        .filter(|(from, to, message)| from == sender && to == recipient && message.kind == kind)
        .map(|(_, _, message)| message)
        .collect()
}

async fn wait_for_sent_protocol(
    hub: &LoopbackHub,
    sender: &str,
    recipient: &str,
    kind: mxcat_protocol::MessageKind,
) -> mxcat_protocol::Message {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    loop {
        if let Some(message) = sent_protocol_matching(hub, sender, recipient, kind)
            .into_iter()
            .next()
        {
            return message;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "timed out waiting for {kind:?} from {sender} to {recipient}"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn duplicate_reserve_before_rtc_offer_reuses_admission_and_grant_session() {
    let setup = PairSetup::new(true).await;
    let mut listener_client = setup.listener_client().await;
    let target_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let target_port = target_listener.local_addr().unwrap().port();
    start_listen(&mut listener_client, target_port, 100, 500).await;
    let _ = wait_for_job_state(&mut listener_client, "listening").await;

    let service = mxcat_core::ServiceName::new("foo").unwrap();
    let hex = mxcat_runtime::engine::proto::random_hex_16().unwrap();
    let request_id = mxcat_core::RequestId::new(&hex).unwrap();
    let discover = mxcat_runtime::engine::proto::message_discover(
        "LISTENER1",
        Some(&service),
        &request_id,
        mxcat_runtime::engine::proto::now_ms(),
    )
    .unwrap();
    setup
        .hub
        .inject_protocol("CONNECTOR1", "LISTENER1", true, true, discover);
    let offer = wait_for_sent_protocol(
        &setup.hub,
        "LISTENER1",
        "CONNECTOR1",
        mxcat_protocol::MessageKind::Offer,
    )
    .await;
    let generation = mxcat_runtime::engine::proto::instance_generation(
        offer.instance.as_ref().expect("offer instance"),
    )
    .unwrap();
    let reserve = mxcat_runtime::engine::proto::message_reserve(
        "LISTENER1",
        &service,
        &request_id,
        generation,
        mxcat_runtime::engine::proto::now_ms(),
    )
    .unwrap();
    setup
        .hub
        .inject_protocol("CONNECTOR1", "LISTENER1", true, true, reserve.clone());
    setup
        .hub
        .inject_protocol("CONNECTOR1", "LISTENER1", true, true, reserve);

    wait_until(Duration::from_secs(3), || async {
        sent_protocol_matching(
            &setup.hub,
            "LISTENER1",
            "CONNECTOR1",
            mxcat_protocol::MessageKind::Grant,
        )
        .len()
            >= 2
    })
    .await;
    let grants = sent_protocol_matching(
        &setup.hub,
        "LISTENER1",
        "CONNECTOR1",
        mxcat_protocol::MessageKind::Grant,
    );
    assert_eq!(grants.len(), 2);
    assert_eq!(grants[0].session, grants[1].session);
    assert!(grants[0].session.is_some());

    stop_named_job(&mut listener_client).await;
    drop(target_listener);
    setup.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn duplicate_reserve_after_rtc_offer_preserves_live_session_driver() {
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
            let mut buffer = [0u8; 256];
            while let Ok(count) = stream.read(&mut buffer).await {
                if count == 0 {
                    break;
                }
                if stream.write_all(&buffer[..count]).await.is_err() {
                    break;
                }
            }
        }
    });
    start_listen(&mut listener_client, target_addr.port(), 100, 500).await;
    let _ = wait_for_job_state(&mut listener_client, "listening").await;
    let bind_port = free_loopback_port().await;
    let request = connect_request("foo", &format!("127.0.0.1:{bind_port}"), 5_000, 2_000);
    let connect_job = match connector_client
        .call(IpcRequest::Connect { job: request })
        .await
        .unwrap()
    {
        IpcResult::JobAccepted { job, .. } => job,
        other => panic!("expected JobAccepted, got {other:?}"),
    };
    let reserve = wait_for_sent_protocol(
        &setup.hub,
        "CONNECTOR1",
        "LISTENER1",
        mxcat_protocol::MessageKind::Reserve,
    )
    .await;
    // The offer event is already queued on the listener actor before this
    // record is observable, so the duplicate RESERVE runs after RTC offer
    // processing attached the listener session driver.
    let _offer = wait_for_sent_protocol(
        &setup.hub,
        "CONNECTOR1",
        "LISTENER1",
        mxcat_protocol::MessageKind::RtcOffer,
    )
    .await;
    setup
        .hub
        .inject_protocol("CONNECTOR1", "LISTENER1", true, true, reserve);
    let outcome =
        wait_for_connect_attempt(&mut connector_client, &connect_job, Duration::from_secs(30))
            .await;
    let local = match outcome {
        ConnectAttemptOutcome::Ready {
            local, peer, path, ..
        } => {
            assert_eq!(peer.as_deref(), Some("LISTENER1"));
            assert_eq!(path.as_deref(), Some("direct"));
            local.expect("local bind")
        }
        ConnectAttemptOutcome::Ended { job, status, error } => {
            panic!("connect job {job} ended with {status}: {error:?}")
        }
    };
    let addr: std::net::SocketAddr = local.parse().expect("local addr");
    assert_eq!(
        tcp_roundtrip(addr, b"after-dup".to_vec()).await,
        b"after-dup"
    );
    stop_named_job(&mut connector_client).await;
    stop_named_job(&mut listener_client).await;
    target_task.abort();
    setup.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn unverified_and_unapproved_grants_do_not_hijack_pending_attempt() {
    let setup = PairSetup::new(true).await;
    let mut listener_client = setup.listener_client().await;
    let mut connector_client = setup.connector_client().await;
    let target_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let target_addr = target_listener.local_addr().unwrap();
    start_listen(&mut listener_client, target_addr.port(), 100, 500).await;
    let _ = wait_for_job_state(&mut listener_client, "listening").await;
    setup.hub.drop_protocol_once("LISTENER1", "grant");
    let bind_port = free_loopback_port().await;
    let request = connect_request("foo", &format!("127.0.0.1:{bind_port}"), 5_000, 2_000);
    let connect_job = match connector_client
        .call(IpcRequest::Connect { job: request })
        .await
        .unwrap()
    {
        IpcResult::JobAccepted { job, .. } => job,
        other => panic!("expected JobAccepted, got {other:?}"),
    };
    // Wait for the connector attempt to reserve, then keep the listener's
    // grant dropped while injecting invalid GRANT messages into the connector.
    let reserve = wait_for_sent_protocol(
        &setup.hub,
        "CONNECTOR1",
        "LISTENER1",
        mxcat_protocol::MessageKind::Reserve,
    )
    .await;
    let service = mxcat_core::ServiceName::new("foo").unwrap();
    let request_id = mxcat_runtime::engine::proto::core_request_id(
        reserve.request_id.as_ref().expect("reserve request_id"),
    )
    .unwrap();
    let generation = mxcat_runtime::engine::proto::instance_generation(
        reserve.instance.as_ref().expect("reserve instance"),
    )
    .unwrap();
    let make_grant = |session_byte: u8, grant_generation: mxcat_core::Generation| {
        let session_id = mxcat_core::SessionId::from_bytes([session_byte; 16]);
        mxcat_runtime::engine::proto::message_grant(
            "CONNECTOR1",
            &service,
            &request_id,
            grant_generation,
            &session_id,
            &mxcat_core::AuthorizationMethod::DeviceV1,
            mxcat_core::DurationMs::from_millis(30_000),
            mxcat_core::DurationMs::from_millis(20_000),
            mxcat_core::DurationMs::from_millis(120_000),
            mxcat_runtime::engine::proto::now_ms(),
        )
        .unwrap()
    };
    let unverified = make_grant(0x11, generation);
    let unapproved = make_grant(0x22, generation);
    let wrong_generation = make_grant(
        0x33,
        mxcat_core::Generation::new(generation.get().saturating_add(1)).unwrap(),
    );
    setup
        .hub
        .inject_protocol("LISTENER1", "CONNECTOR1", false, true, unverified);
    setup
        .hub
        .inject_protocol("LISTENER1", "CONNECTOR1", true, false, unapproved);
    setup
        .hub
        .inject_protocol("LISTENER1", "CONNECTOR1", true, true, wrong_generation);
    tokio::time::sleep(Duration::from_millis(80)).await;
    let jobs = status_jobs(&mut connector_client).await;
    assert!(
        jobs.iter()
            .any(|job| job.job == connect_job && job.state != "active"),
        "invalid grants must not establish the connector session: {jobs:?}"
    );

    // The existing admission re-emits its grant; the real handshake succeeds.
    setup
        .hub
        .inject_protocol("CONNECTOR1", "LISTENER1", true, true, reserve);
    let outcome =
        wait_for_connect_attempt(&mut connector_client, &connect_job, Duration::from_secs(30))
            .await;
    match outcome {
        ConnectAttemptOutcome::Ready { peer, .. } => {
            assert_eq!(peer.as_deref(), Some("LISTENER1"))
        }
        ConnectAttemptOutcome::Ended { job, status, error } => {
            panic!("connect job {job} ended with {status}: {error:?}")
        }
    }
    stop_named_job(&mut connector_client).await;
    stop_named_job(&mut listener_client).await;
    drop(target_listener);
    setup.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn wrong_approved_peer_unsupported_grant_does_not_fail_selected_attempt() {
    let env = EngineEnv::new("loopback-wrong-peer-grant");
    let hub = LoopbackHub::new();
    let listener_key = "curve-key-LISTENER1";
    let other_key = "curve-key-LISTENER2";
    let connector_key = "curve-key-CONNECTOR1";
    for (device, key, label) in [
        ("LISTENER1", listener_key, "work"),
        ("LISTENER2", other_key, "other"),
        ("CONNECTOR1", connector_key, "home"),
    ] {
        hub.add_device("@alice:example.org", device, key, Some(label), true);
    }
    let listener_fp = key_fingerprint(listener_key);
    let other_fp = key_fingerprint(other_key);
    let connector_fp = key_fingerprint(connector_key);
    let listener_paths = env.paths("listener");
    let connector_paths = env.paths("connector");
    {
        let store = env.store(&listener_paths);
        store
            .save_credentials(&credentials_for("@alice:example.org", "LISTENER1"))
            .unwrap();
        store
            .save_approvals(&approvals_for(&[("CONNECTOR1", &connector_fp)]))
            .unwrap();
    }
    {
        let store = env.store(&connector_paths);
        store
            .save_credentials(&credentials_for("@alice:example.org", "CONNECTOR1"))
            .unwrap();
        store
            .save_approvals(&approvals_for(&[
                ("LISTENER1", &listener_fp),
                ("LISTENER2", &other_fp),
            ]))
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
        listener_engine,
        env.store(&listener_paths),
        listener_cancel.clone(),
    )
    .await;
    let connector_handle = spawn_engine_daemon(
        DaemonConfig::new(connector_paths.clone()).unwrap(),
        connector_engine,
        env.store(&connector_paths),
        connector_cancel.clone(),
    )
    .await;
    let mut listener_client = ready_client(&listener_paths).await;
    let mut connector_client = ready_client(&connector_paths).await;
    let target_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let target_port = target_listener.local_addr().unwrap().port();
    start_listen(&mut listener_client, target_port, 100, 500).await;
    let _ = wait_for_job_state(&mut listener_client, "listening").await;
    hub.drop_protocol_once("LISTENER1", "grant");
    let bind_port = free_loopback_port().await;
    let request = connect_request("foo", &format!("127.0.0.1:{bind_port}"), 5_000, 2_000);
    let connect_job = match connector_client
        .call(IpcRequest::Connect { job: request })
        .await
        .unwrap()
    {
        IpcResult::JobAccepted { job, .. } => job,
        other => panic!("expected JobAccepted, got {other:?}"),
    };
    let reserve = wait_for_sent_protocol(
        &hub,
        "CONNECTOR1",
        "LISTENER1",
        mxcat_protocol::MessageKind::Reserve,
    )
    .await;
    let _ = wait_for_job_state(&mut connector_client, "reserving").await;
    let service = mxcat_core::ServiceName::new("foo").unwrap();
    let request_id = mxcat_runtime::engine::proto::core_request_id(
        reserve.request_id.as_ref().expect("reserve request_id"),
    )
    .unwrap();
    let generation = mxcat_runtime::engine::proto::instance_generation(
        reserve.instance.as_ref().expect("reserve instance"),
    )
    .unwrap();
    let wrong_grant = mxcat_runtime::engine::proto::message_grant(
        "CONNECTOR1",
        &service,
        &request_id,
        generation,
        &mxcat_core::SessionId::from_bytes([0x44; 16]),
        &mxcat_core::AuthorizationMethod::TotpV1,
        mxcat_core::DurationMs::from_millis(30_000),
        mxcat_core::DurationMs::from_millis(20_000),
        mxcat_core::DurationMs::from_millis(120_000),
        mxcat_runtime::engine::proto::now_ms(),
    )
    .unwrap();
    hub.inject_protocol("LISTENER2", "CONNECTOR1", true, true, wrong_grant);
    tokio::time::sleep(Duration::from_millis(80)).await;
    assert!(
        sent_protocol_matching(
            &hub,
            "CONNECTOR1",
            "LISTENER1",
            mxcat_protocol::MessageKind::Cancel,
        )
        .is_empty(),
        "wrong approved peer must not cancel the selected peer attempt"
    );
    let jobs = status_jobs(&mut connector_client).await;
    assert!(
        jobs.iter()
            .any(|job| job.job == connect_job && job.state == "reserving"),
        "wrong approved peer grant must not fail the attempt: {jobs:?}"
    );

    // The selected peer re-emits its grant through the existing admission.
    hub.inject_protocol("CONNECTOR1", "LISTENER1", true, true, reserve);
    let outcome =
        wait_for_connect_attempt(&mut connector_client, &connect_job, Duration::from_secs(30))
            .await;
    match outcome {
        ConnectAttemptOutcome::Ready { peer, .. } => {
            assert_eq!(peer.as_deref(), Some("LISTENER1"))
        }
        ConnectAttemptOutcome::Ended { job, status, error } => {
            panic!("connect job {job} ended with {status}: {error:?}")
        }
    }
    stop_named_job(&mut connector_client).await;
    stop_named_job(&mut listener_client).await;
    drop(target_listener);
    listener_cancel.cancel();
    connector_cancel.cancel();
    let listener_report = listener_handle.await.unwrap().unwrap();
    let connector_report = connector_handle.await.unwrap().unwrap();
    assert_eq!(listener_report.remaining_tasks, 0);
    assert_eq!(connector_report.remaining_tasks, 0);
    let _ = env;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn unverified_and_unapproved_offers_are_filtered_from_discovery() {
    let setup = PairSetup::new(true).await;
    let mut listener_client = setup.listener_client().await;
    let mut connector_client = setup.connector_client().await;
    let target_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let target_addr = target_listener.local_addr().unwrap();
    start_listen(&mut listener_client, target_addr.port(), 100, 500).await;
    let _ = wait_for_job_state(&mut listener_client, "listening").await;

    setup.hub.set_verified("LISTENER1", false);
    let unverified = connector_client
        .call(IpcRequest::Discover {
            name: Some("foo".into()),
            discovery_timeout_ms: Some(300),
        })
        .await
        .unwrap();
    match unverified {
        IpcResult::Discovered { services } => {
            assert!(
                services.is_empty(),
                "unverified listener offer must be filtered: {services:?}"
            );
        }
        other => panic!("expected Discovered, got {other:?}"),
    }
    setup.hub.set_verified("LISTENER1", true);
    setup.hub.set_inbound_approval("LISTENER1", false);
    let unapproved = connector_client
        .call(IpcRequest::Discover {
            name: Some("foo".into()),
            discovery_timeout_ms: Some(300),
        })
        .await
        .unwrap();
    match unapproved {
        IpcResult::Discovered { services } => {
            assert!(
                services.is_empty(),
                "unapproved listener offer must be filtered: {services:?}"
            );
        }
        other => panic!("expected Discovered, got {other:?}"),
    }
    stop_named_job(&mut listener_client).await;
    drop(target_listener);
    setup.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn discovery_revocation_purges_pending_offers() {
    let setup = PairSetup::new(true).await;
    let mut listener_client = setup.listener_client().await;
    let mut connector_client = setup.connector_client().await;
    let target_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let target_addr = target_listener.local_addr().unwrap();
    start_listen(&mut listener_client, target_addr.port(), 100, 500).await;
    let _ = wait_for_job_state(&mut listener_client, "listening").await;

    let call = connector_client.call(IpcRequest::Discover {
        name: Some("foo".into()),
        discovery_timeout_ms: Some(1_200),
    });
    let revoke = async {
        let _offer = wait_for_sent_protocol(
            &setup.hub,
            "LISTENER1",
            "CONNECTOR1",
            mxcat_protocol::MessageKind::Offer,
        )
        .await;
        tokio::time::sleep(Duration::from_millis(100)).await;
        setup.hub.deliver_sync_control(
            "CONNECTOR1",
            mxcat_runtime::SyncControl::TrustChanged {
                revoked_devices: vec!["LISTENER1".into()],
                changed_devices: Vec::new(),
            },
        );
        tokio::time::sleep(Duration::from_millis(150)).await;
    };
    let (result, ()) = tokio::join!(call, revoke);
    match result.expect("discover call") {
        IpcResult::Discovered { services } => {
            assert!(
                services.is_empty(),
                "revoked peer's pending offer must be purged: {services:?}"
            );
        }
        other => panic!("expected Discovered, got {other:?}"),
    }
    stop_named_job(&mut listener_client).await;
    drop(target_listener);
    setup.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn discover_rejects_huge_timeout_and_caps_pending_with_disconnect_cleanup() {
    let setup = PairSetup::new(true).await;
    let mut connector_client = setup.connector_client().await;
    for timeout in [u64::MAX, mxcat_runtime::ipc::MAX_DISCOVERY_TIMEOUT_MS + 1] {
        let error = connector_client
            .call(IpcRequest::Discover {
                name: Some("foo".into()),
                discovery_timeout_ms: Some(timeout),
            })
            .await
            .expect_err("huge discovery timeout must be rejected");
        assert_eq!(error.code, "INVALID_REQUEST");
    }

    let mut pending = Vec::new();
    for _ in 0..mxcat_runtime::ipc::MAX_PENDING_DISCOVERIES {
        let paths = setup.connector_paths.clone();
        pending.push(tokio::spawn(async move {
            let mut client = ready_client(&paths).await;
            client
                .call(IpcRequest::Discover {
                    name: Some("foo".into()),
                    discovery_timeout_ms: Some(5_000),
                })
                .await
        }));
    }
    tokio::time::sleep(Duration::from_millis(200)).await;
    let mut overflow_client = setup.connector_client().await;
    let overflow = overflow_client
        .call(IpcRequest::Discover {
            name: Some("foo".into()),
            discovery_timeout_ms: Some(100),
        })
        .await
        .expect_err("pending discovery cap must reject overflow");
    assert_eq!(overflow.code, "BUSY");

    // Abort one queued caller: its connection close must release its pending
    // discovery slot instead of leaving it until the long deadline.
    pending[0].abort();
    let _ = pending.remove(0).await;
    let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    let accepted = loop {
        match overflow_client
            .call(IpcRequest::Discover {
                name: Some("foo".into()),
                discovery_timeout_ms: Some(50),
            })
            .await
        {
            Ok(result) => break result,
            Err(error) if error.code == "BUSY" && tokio::time::Instant::now() < deadline => {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
            Err(error) => panic!("discovery after disconnect cleanup failed: {error:?}"),
        }
    };
    assert!(matches!(accepted, IpcResult::Discovered { .. }));
    for handle in pending {
        handle.abort();
    }
    drop(overflow_client);
    drop(connector_client);
    setup.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn stop_waits_for_actor_teardown_allowing_immediate_same_name_reuse() {
    let setup = PairSetup::new(true).await;
    let mut listener_client = setup.listener_client().await;
    let mut connector_client = setup.connector_client().await;
    let target_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let target_addr = target_listener.local_addr().unwrap();
    let first_listener = start_listen(&mut listener_client, target_addr.port(), 100, 500).await;
    let _ = wait_for_job_state(&mut listener_client, "listening").await;
    stop_named_job(&mut listener_client).await;

    let second_listener = start_listen(&mut listener_client, target_addr.port(), 100, 500).await;
    assert_ne!(first_listener, second_listener);
    let _ = wait_for_job_state(&mut listener_client, "listening").await;
    tokio::time::sleep(Duration::from_millis(80)).await;
    let jobs = status_jobs(&mut listener_client).await;
    assert!(
        jobs.iter()
            .any(|job| job.job == second_listener && job.state == "listening"),
        "stale cancellation must not affect the reused listener job: {jobs:?}"
    );

    let (first_connect, _, _, _) = connect_ready(&mut connector_client, 1_000).await;
    stop_named_job(&mut connector_client).await;
    let (second_connect, local, peer, path) = connect_ready(&mut connector_client, 1_000).await;
    assert_ne!(first_connect, second_connect);
    assert_eq!(peer.as_deref(), Some("LISTENER1"));
    assert_eq!(path.as_deref(), Some("direct"));
    assert!(local.is_some());
    tokio::time::sleep(Duration::from_millis(100)).await;
    let jobs = status_jobs(&mut connector_client).await;
    assert!(
        jobs.iter()
            .any(|job| job.job == second_connect && job.state == "active"),
        "stale cancellation must not affect the reused connector job: {jobs:?}"
    );
    stop_named_job(&mut connector_client).await;
    stop_named_job(&mut listener_client).await;
    drop(target_listener);
    setup.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn poisoned_approval_gate_still_revokes_active_session_on_trust_change() {
    let env = EngineEnv::new("poison-revoke");
    let hub = LoopbackHub::new();
    let user = "@alice:example.org";
    let listener_key = "curve-key-LISTENER1";
    let connector_key = "curve-key-CONNECTOR1";
    hub.add_device(user, "LISTENER1", listener_key, Some("work"), true);
    hub.add_device(user, "CONNECTOR1", connector_key, Some("home"), true);
    let connector_fp = key_fingerprint(connector_key);
    let listener_fp = key_fingerprint(listener_key);
    let listener_paths = env.paths("listener");
    let connector_paths = env.paths("connector");
    let listener_inner = env.store(&listener_paths);
    listener_inner
        .save_credentials(&credentials_for(user, "LISTENER1"))
        .unwrap();
    listener_inner
        .save_approvals(&approvals_for(&[("CONNECTOR1", &connector_fp)]))
        .unwrap();
    let connector_store = env.store(&connector_paths);
    connector_store
        .save_credentials(&credentials_for(user, "CONNECTOR1"))
        .unwrap();
    connector_store
        .save_approvals(&approvals_for(&[("LISTENER1", &listener_fp)]))
        .unwrap();
    let controlled = ControlledStore::new(listener_inner.clone());
    let listener_engine = Arc::new(RuntimeEngine::with_backends(
        LoopbackBackend::new(
            hub.clone(),
            loopback_identity(user, "LISTENER1", listener_key),
        ),
        LoopbackRtcBackend::new(hub.clone(), "LISTENER1"),
    ));
    let connector_engine = Arc::new(RuntimeEngine::with_backends(
        LoopbackBackend::new(
            hub.clone(),
            loopback_identity(user, "CONNECTOR1", connector_key),
        ),
        LoopbackRtcBackend::new(hub.clone(), "CONNECTOR1"),
    ));
    let listener_cancel = CancellationToken::new();
    let connector_cancel = CancellationToken::new();
    let listener_handle = spawn_engine_daemon(
        DaemonConfig::new(listener_paths.clone()).unwrap(),
        listener_engine,
        controlled.clone(),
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
    let mut listener_client = ready_client(&listener_paths).await;
    let mut connector_client = ready_client(&connector_paths).await;
    let target_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let target_addr = target_listener.local_addr().unwrap();
    let target_task = tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = target_listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let mut buffer = [0u8; 1024];
                while let Ok(count) = stream.read(&mut buffer).await {
                    if count == 0 {
                        break;
                    }
                    if stream.write_all(&buffer[..count]).await.is_err() {
                        break;
                    }
                }
                let _ = stream.shutdown().await;
            });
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
    app.write_all(b"held").await.unwrap();
    let mut echo = [0u8; 4];
    app.read_exact(&mut echo).await.unwrap();
    assert_eq!(&echo, b"held");

    controlled.set_fail_approval_save(true);
    let trust_error = listener_client
        .call(IpcRequest::Trust {
            device: "CONNECTOR1".into(),
        })
        .await
        .unwrap_err();
    assert_eq!(trust_error.code, "STORAGE_FAILURE");
    wait_until(Duration::from_secs(3), || async {
        listener_inner
            .approval_poison_reason()
            .is_ok_and(|reason| reason.is_some())
    })
    .await;
    hub.deliver_sync_control(
        "LISTENER1",
        mxcat_runtime::SyncControl::TrustChanged {
            revoked_devices: vec!["CONNECTOR1".into()],
            changed_devices: Vec::new(),
        },
    );
    let mut trailing = Vec::new();
    tokio::time::timeout(Duration::from_secs(3), app.read_to_end(&mut trailing))
        .await
        .expect("poisoned trust change must still tear down local socket")
        .unwrap();
    assert!(trailing.is_empty());
    let _ = wait_for_job_ended(&mut connector_client, &connect_job, Duration::from_secs(3))
        .await
        .expect("poisoned trust change must still end connector job");
    stop_named_job(&mut listener_client).await;
    target_task.abort();
    drop(listener_client);
    drop(connector_client);
    listener_cancel.cancel();
    connector_cancel.cancel();
    let _ = listener_handle.await.unwrap().unwrap();
    let _ = connector_handle.await.unwrap().unwrap();
    let _ = env;
}
