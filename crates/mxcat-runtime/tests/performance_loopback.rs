// SPDX-FileCopyrightText: 2026 mxcat contributors
// SPDX-License-Identifier: MPL-2.0

//! Ignored local loopback performance baseline harness.
//!
//! Run through `scripts/bench-loopback.sh` or directly:
//!
//! ```text
//! cargo test --release -p mxcat-runtime --test performance_loopback \
//!     --all-features --locked -- --ignored --nocapture
//! ```
//!
//! The harness exercises the runtime daemon, IPC, deterministic engine
//! state machine, TCP forwarding and loopback RTC framing with the test-only
//! in-memory signaling and RTC backends from `engine_common`. It makes no
//! Matrix, STUN, TURN or non-loopback network calls. Both daemons and the
//! application client share this single test process, so RSS, CPU and file
//! descriptor high-water marks cover the whole process rather than one
//! endpoint.

mod engine_common;

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use engine_common::*;
use mxcat_runtime::{
    ConnectRequest, DaemonConfig, IpcClient, IpcRequest, IpcResult, ListenRequest, RuntimeEngine,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio_util::sync::CancellationToken;

const SERVICE_NAME: &str = "perf";
const CYCLE_ITERATIONS: usize = 100;
const CYCLE_WARMUP: usize = 3;
const TRANSFER_BYTES: usize = 64 * 1024 * 1024;
const BLOCK_BYTES: usize = 64 * 1024;
const THROUGHPUT_ITERATIONS: usize = 5;
const THROUGHPUT_WARMUP: usize = 1;
const FD_SAMPLE_INTERVAL: Duration = Duration::from_millis(2);
const BENCH_SEED: u64 = 0x6d78_6361_742d_7065;

struct BenchSetup {
    env: EngineEnv,
    listener_client: IpcClient,
    connector_client: IpcClient,
    listener_cancel: CancellationToken,
    connector_cancel: CancellationToken,
    listener_handle: tokio::task::JoinHandle<
        Result<mxcat_runtime::DaemonExitReport, mxcat_runtime::DaemonError>,
    >,
    connector_handle: tokio::task::JoinHandle<
        Result<mxcat_runtime::DaemonExitReport, mxcat_runtime::DaemonError>,
    >,
    target_addr: std::net::SocketAddr,
    target_task: tokio::task::JoinHandle<()>,
}

impl BenchSetup {
    async fn new() -> Self {
        let env = EngineEnv::new("perf-loopback");
        let hub = LoopbackHub::new();
        let listener_key = "curve-key-PERF-LISTENER";
        let connector_key = "curve-key-PERF-CONNECTOR";
        hub.add_device(
            "@perf:example.org",
            "LISTENER1",
            listener_key,
            Some("work"),
            true,
        );
        hub.add_device(
            "@perf:example.org",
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
                .save_credentials(&credentials_for("@perf:example.org", "LISTENER1"))
                .unwrap();
            store
                .save_approvals(&approvals_for(&[("CONNECTOR1", &connector_fp)]))
                .unwrap();
        }
        {
            let store = env.store(&connector_paths);
            store
                .save_credentials(&credentials_for("@perf:example.org", "CONNECTOR1"))
                .unwrap();
            store
                .save_approvals(&approvals_for(&[("LISTENER1", &listener_fp)]))
                .unwrap();
        }
        let listener_engine = Arc::new(RuntimeEngine::with_backends(
            LoopbackBackend::new(
                hub.clone(),
                loopback_identity("@perf:example.org", "LISTENER1", listener_key),
            ),
            LoopbackRtcBackend::new(hub.clone(), "LISTENER1"),
        ));
        let connector_engine = Arc::new(RuntimeEngine::with_backends(
            LoopbackBackend::new(
                hub.clone(),
                loopback_identity("@perf:example.org", "CONNECTOR1", connector_key),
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
        let listener_client = ready_client(&listener_paths).await;
        let connector_client = ready_client(&connector_paths).await;
        let target_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let target_addr = target_listener.local_addr().unwrap();
        let target_task = tokio::spawn(run_target(target_listener));
        Self {
            env,
            listener_client,
            connector_client,
            listener_cancel,
            connector_cancel,
            listener_handle,
            connector_handle,
            target_addr,
            target_task,
        }
    }

    async fn shutdown(self) {
        let _ = &self.env;
        self.target_task.abort();
        let _ = self.target_task.await;
        self.listener_cancel.cancel();
        self.connector_cancel.cancel();
        let listener = self.listener_handle.await.unwrap().unwrap();
        let connector = self.connector_handle.await.unwrap().unwrap();
        for (label, report) in [("listener", listener), ("connector", connector)] {
            assert_eq!(report.remaining_tasks, 0, "{label} leaked tasks");
            assert!(!report.shutdown_timed_out, "{label} shutdown timed out");
            assert!(report.socket_removed, "{label} socket not removed");
            assert!(!report.accept_error, "{label} accept loop failed");
        }
    }
}

fn deterministic_block() -> Vec<u8> {
    let mut state = BENCH_SEED;
    let mut block = vec![0u8; BLOCK_BYTES];
    for slot in &mut block {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        *slot = ((state >> 24) & 0xff) as u8;
    }
    block
}

async fn run_target(listener: TcpListener) {
    let block = Arc::new(deterministic_block());
    loop {
        let Ok((mut stream, _)) = listener.accept().await else {
            break;
        };
        let block = Arc::clone(&block);
        tokio::spawn(async move {
            let mut mode = [0u8; 1];
            if stream.read_exact(&mut mode).await.is_err() {
                return;
            }
            match mode[0] {
                b'P' => {
                    if stream.write_all(b"P").await.is_ok() {
                        let _ = stream.shutdown().await;
                    }
                }
                b'G' => {
                    let blocks = TRANSFER_BYTES / BLOCK_BYTES;
                    for _ in 0..blocks {
                        if stream.write_all(&block).await.is_err() {
                            return;
                        }
                    }
                    let _ = stream.shutdown().await;
                }
                _ => {}
            }
        });
    }
}

fn verify_block_bytes(block: &[u8], mut offset: usize, data: &[u8]) {
    let mut consumed = 0usize;
    while consumed < data.len() {
        let start = offset % block.len();
        let take = (block.len() - start).min(data.len() - consumed);
        assert_eq!(
            &data[consumed..consumed + take],
            &block[start..start + take],
            "received loopback payload differs from deterministic block"
        );
        consumed += take;
        offset = offset.wrapping_add(take);
    }
}

async fn drain_pending(client: &mut IpcClient) {
    while client.try_next_pending_event().is_some() {}
}

async fn stop_job(client: &mut IpcClient, name: &str) {
    let stopped = client
        .call(IpcRequest::Stop {
            selector: mxcat_runtime::StopSelectorWire::Name {
                name: name.to_owned(),
            },
        })
        .await
        .unwrap();
    assert!(matches!(stopped, IpcResult::Stopped { .. }));
    let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    loop {
        let jobs = status_jobs(client).await;
        if jobs.iter().all(|job| job.name != name) {
            drain_pending(client).await;
            return;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "timed out waiting for job {name} removal"
        );
        tokio::time::sleep(Duration::from_millis(1)).await;
    }
}

async fn start_listener(client: &mut IpcClient, target_port: u16) {
    let request = ListenRequest {
        name: SERVICE_NAME.into(),
        target: format!("127.0.0.1:{target_port}"),
        mode: mxcat_runtime::ListenerModeWire::Exclusive,
        max_clients: None,
        heartbeat_ms: 20_000,
        timeout_ms: 120_000,
        handshake_timeout_ms: 30_000,
        ice: mxcat_runtime::IcePolicyWire {
            stun: Vec::new(),
            no_stun: true,
            turn: mxcat_runtime::TurnModeWire::Off,
            relay_only: false,
            ip_family: mxcat_runtime::IpFamilyWire::Ipv4,
            network_consent: false,
        },
    };
    match client
        .call(IpcRequest::Listen { job: request })
        .await
        .unwrap()
    {
        IpcResult::JobAccepted { .. } => {}
        other => panic!("expected listener JobAccepted, got {other:?}"),
    }
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    loop {
        let jobs = status_jobs(client).await;
        if jobs
            .iter()
            .any(|job| job.name == SERVICE_NAME && job.state == "listening")
        {
            drain_pending(client).await;
            return;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "timed out waiting for listener state"
        );
        tokio::time::sleep(Duration::from_millis(1)).await;
    }
}

async fn connect_ready_with_bind_retry(
    client: &mut IpcClient,
    initial_bind_port: u16,
) -> std::net::SocketAddr {
    const MAX_ATTEMPTS: usize = 16;
    let mut bind_port = initial_bind_port;
    for attempt in 0..MAX_ATTEMPTS {
        let request = ConnectRequest {
            name: SERVICE_NAME.into(),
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
                ip_family: mxcat_runtime::IpFamilyWire::Ipv4,
                network_consent: false,
            },
        };
        let job = match client
            .call(IpcRequest::Connect { job: request })
            .await
            .unwrap()
        {
            IpcResult::JobAccepted { job, .. } => job,
            other => panic!("expected connector JobAccepted, got {other:?}"),
        };
        match wait_for_connect_attempt(client, &job, Duration::from_secs(45)).await {
            ConnectAttemptOutcome::Ready {
                local, peer, path, ..
            } => {
                assert_eq!(peer.as_deref(), Some("LISTENER1"));
                assert_eq!(path.as_deref(), Some("direct"));
                return local
                    .expect("local bind reported")
                    .parse()
                    .expect("parse local bind address");
            }
            ConnectAttemptOutcome::Ended {
                job: ended_job,
                status,
                error,
            } => {
                if let Some(error) = &error
                    && error.code == "ADDRESS_IN_USE"
                    && attempt + 1 < MAX_ATTEMPTS
                {
                    bind_port = free_loopback_port().await;
                    continue;
                }
                panic!(
                    "connect job {ended_job} ended with status {status} before ready: {error:?}"
                );
            }
        }
    }
    unreachable!("connect bind retry attempts exhausted")
}

async fn first_byte_roundtrip(addr: std::net::SocketAddr) -> Duration {
    let started = Instant::now();
    let mut app = TcpStream::connect(addr).await.expect("connect local bind");
    let _ = app.set_nodelay(true);
    app.write_all(b"P").await.expect("write probe");
    let mut reply = [0u8; 1];
    app.read_exact(&mut reply).await.expect("read probe reply");
    let elapsed = started.elapsed();
    assert_eq!(reply, *b"P");
    elapsed
}

async fn throughput_roundtrip(addr: std::net::SocketAddr, block: &[u8]) -> (Duration, usize) {
    let mut app = TcpStream::connect(addr).await.expect("connect local bind");
    let _ = app.set_nodelay(true);
    let started = Instant::now();
    app.write_all(b"G").await.expect("write get trigger");
    let mut buffer = vec![0u8; 64 * 1024];
    let mut received = 0usize;
    loop {
        let read = app.read(&mut buffer).await.expect("read transfer chunk");
        if read == 0 {
            break;
        }
        verify_block_bytes(block, received, &buffer[..read]);
        received += read;
        assert!(received <= TRANSFER_BYTES, "received more than workload");
    }
    let elapsed = started.elapsed();
    assert_eq!(received, TRANSFER_BYTES, "transfer byte count changed");
    (elapsed, received)
}

fn percentile(sorted: &[f64], percentile: f64) -> f64 {
    assert!(!sorted.is_empty());
    if sorted.len() == 1 {
        return sorted[0];
    }
    let rank = (percentile / 100.0) * (sorted.len() - 1) as f64;
    let low = rank.floor() as usize;
    let high = rank.ceil() as usize;
    let fraction = rank - low as f64;
    sorted[low] + (sorted[high] - sorted[low]) * fraction
}

fn summarize(label: &str, mut values: Vec<f64>) {
    values.sort_by(|a, b| a.total_cmp(b));
    let mean = values.iter().sum::<f64>() / values.len() as f64;
    let p50 = percentile(&values, 50.0);
    let p95 = percentile(&values, 95.0);
    let min = values[0];
    let max = values[values.len() - 1];
    println!(
        "BENCH_METRIC {label}_p50={p50:.3} {label}_p95={p95:.3} {label}_mean={mean:.3} {label}_min={min:.3} {label}_max={max:.3}"
    );
}

#[derive(Default)]
struct ResourceSamples {
    max_fds: usize,
}

fn status_kb(field: &str) -> Option<u64> {
    let text = std::fs::read_to_string("/proc/self/status").ok()?;
    for line in text.lines() {
        if let Some(rest) = line.strip_prefix(field) {
            let rest = rest.trim_start_matches(':').trim();
            return rest.split_whitespace().next()?.parse().ok();
        }
    }
    None
}

fn fd_count() -> usize {
    let pid = std::process::id();
    let self_fd_dir = format!("/proc/{pid}/fd");
    let Ok(entries) = std::fs::read_dir("/proc/self/fd") else {
        return 0;
    };
    entries
        .filter_map(Result::ok)
        .filter(|entry| {
            // `read_dir` itself holds one descriptor open on the scanned
            // directory; /proc/self/fd lists that descriptor too. Exclude the
            // directory handle so metrics count only application descriptors.
            match std::fs::read_link(entry.path()) {
                Ok(target) => target.to_string_lossy() != self_fd_dir,
                Err(_) => true,
            }
        })
        .count()
}

#[test]
fn fd_count_excludes_scan_directory_descriptor() {
    let scan = std::fs::read_dir("/proc/self/fd").expect("proc fd directory");
    let raw_count = scan.count();
    let counted = fd_count();
    assert!(
        raw_count > 0 && counted > 0,
        "unexpected fd counts raw={raw_count} counted={counted}"
    );
    assert_eq!(
        raw_count,
        counted + 1,
        "fd_count must exclude exactly the scanner directory descriptor"
    );
}

fn cpu_ticks() -> (u64, u64) {
    let Ok(stat) = std::fs::read_to_string("/proc/self/stat") else {
        return (0, 0);
    };
    let Some(close) = stat.rfind(')') else {
        return (0, 0);
    };
    let fields: Vec<&str> = stat[close + 1..].split_whitespace().collect();
    let user = fields.get(11).and_then(|v| v.parse().ok()).unwrap_or(0);
    let sys = fields.get(12).and_then(|v| v.parse().ok()).unwrap_or(0);
    (user, sys)
}

fn clock_ticks_per_second() -> u64 {
    std::env::var("MXCAT_BENCH_CLK_TCK")
        .ok()
        .and_then(|value| value.parse().ok())
        .filter(|value| *value > 0)
        .unwrap_or(100)
}

async fn sample_fds(stop: Arc<AtomicBool>, samples: Arc<Mutex<ResourceSamples>>) {
    while !stop.load(Ordering::Relaxed) {
        let count = fd_count();
        {
            let mut guard = samples.lock().unwrap();
            guard.max_fds = guard.max_fds.max(count);
        }
        tokio::time::sleep(FD_SAMPLE_INTERVAL).await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "manual local loopback performance baseline; run via scripts/bench-loopback.sh"]
async fn performance_loopback_baseline() {
    let mut setup = BenchSetup::new().await;
    let block = deterministic_block();
    let target_port = setup.target_addr.port();

    // Warm up the setup/teardown and transfer code paths before measuring.
    for _ in 0..CYCLE_WARMUP {
        let (_, _, _, _) = run_cycle_measured(
            &mut setup.listener_client,
            &mut setup.connector_client,
            target_port,
        )
        .await;
    }
    {
        start_listener(&mut setup.listener_client, target_port).await;
        let bind_port = free_loopback_port().await;
        let local_addr =
            connect_ready_with_bind_retry(&mut setup.connector_client, bind_port).await;
        for _ in 0..THROUGHPUT_WARMUP {
            let _ = throughput_roundtrip(local_addr, &block).await;
        }
        stop_job(&mut setup.connector_client, SERVICE_NAME).await;
        stop_job(&mut setup.listener_client, SERVICE_NAME).await;
    }

    let phase_started = Instant::now();
    let rss_start_kb = status_kb("VmRSS").unwrap_or(0);
    let fd_start = fd_count();
    let (cpu_user_start, cpu_sys_start) = cpu_ticks();
    let stop_sampler = Arc::new(AtomicBool::new(false));
    let samples = Arc::new(Mutex::new(ResourceSamples { max_fds: fd_start }));
    let sampler = tokio::spawn(sample_fds(stop_sampler.clone(), samples.clone()));

    let mut cycle_ms = Vec::with_capacity(CYCLE_ITERATIONS);
    let mut listen_ms = Vec::with_capacity(CYCLE_ITERATIONS);
    let mut setup_ms = Vec::with_capacity(CYCLE_ITERATIONS);
    let mut first_byte_ms = Vec::with_capacity(CYCLE_ITERATIONS);
    let cycles_started = Instant::now();
    for _ in 0..CYCLE_ITERATIONS {
        let (cycle, listen, setup_elapsed, first_byte) = run_cycle_measured(
            &mut setup.listener_client,
            &mut setup.connector_client,
            target_port,
        )
        .await;
        cycle_ms.push(cycle.as_secs_f64() * 1000.0);
        listen_ms.push(listen.as_secs_f64() * 1000.0);
        setup_ms.push(setup_elapsed.as_secs_f64() * 1000.0);
        first_byte_ms.push(first_byte.as_secs_f64() * 1000.0);
    }
    let cycles_wall = cycles_started.elapsed();

    start_listener(&mut setup.listener_client, target_port).await;
    let bind_port = free_loopback_port().await;
    let local_addr = connect_ready_with_bind_retry(&mut setup.connector_client, bind_port).await;
    let mut throughput_mib_s = Vec::with_capacity(THROUGHPUT_ITERATIONS);
    let mut throughput_wall = Duration::ZERO;
    for _ in 0..THROUGHPUT_ITERATIONS {
        let (elapsed, received) = throughput_roundtrip(local_addr, &block).await;
        let mib = received as f64 / (1024.0 * 1024.0);
        throughput_mib_s.push(mib / elapsed.as_secs_f64());
        throughput_wall += elapsed;
    }
    stop_job(&mut setup.connector_client, SERVICE_NAME).await;
    stop_job(&mut setup.listener_client, SERVICE_NAME).await;

    stop_sampler.store(true, Ordering::Relaxed);
    sampler.await.unwrap();
    let phase_wall = phase_started.elapsed();
    let (cpu_user_end, cpu_sys_end) = cpu_ticks();
    let rss_end_kb = status_kb("VmRSS").unwrap_or(0);
    let rss_hwm_kb = status_kb("VmHWM").unwrap_or(0);
    let fd_end = fd_count();
    let max_fds = samples.lock().unwrap().max_fds;
    let tck = clock_ticks_per_second() as f64;
    let cpu_user_s = (cpu_user_end.saturating_sub(cpu_user_start)) as f64 / tck;
    let cpu_sys_s = (cpu_sys_end.saturating_sub(cpu_sys_start)) as f64 / tck;
    let cpu_cores_avg = (cpu_user_s + cpu_sys_s) / phase_wall.as_secs_f64();

    println!(
        "BENCH_NOTE transport=in-memory-loopback signaling=simulated rtc=simulated matrix=false network=false procs=1 worker_threads=4"
    );
    println!(
        "BENCH_NOTE listener_heartbeat_ms=20000 listener_timeout_ms=120000 handshake_timeout_ms=30000 connect_discovery_timeout_ms=300 connect_wait_ms=1000"
    );
    println!(
        "BENCH_NOTE cycle_warmup={CYCLE_WARMUP} throughput_warmup={THROUGHPUT_WARMUP} target_block_bytes={BLOCK_BYTES} seed=0x{BENCH_SEED:x}"
    );
    println!("BENCH_METRIC cycles={CYCLE_ITERATIONS}");
    println!(
        "BENCH_METRIC cycles_wall_s={:.3} cycle_total_sum_s={:.3}",
        cycles_wall.as_secs_f64(),
        cycle_ms.iter().sum::<f64>() / 1000.0
    );
    summarize("cycle_ms", cycle_ms);
    summarize("listen_start_ms", listen_ms);
    summarize("setup_discovery_ms", setup_ms);
    summarize("first_byte_ms", first_byte_ms);
    println!("BENCH_METRIC transfer_mib=64 throughput_iterations={THROUGHPUT_ITERATIONS}");
    println!(
        "BENCH_METRIC throughput_wall_s={:.3} throughput_mean_mib_s={:.3} throughput_min_mib_s={:.3} throughput_max_mib_s={:.3}",
        throughput_wall.as_secs_f64(),
        throughput_mib_s.iter().sum::<f64>() / throughput_mib_s.len() as f64,
        throughput_mib_s
            .iter()
            .cloned()
            .fold(f64::INFINITY, f64::min),
        throughput_mib_s
            .iter()
            .cloned()
            .fold(f64::NEG_INFINITY, f64::max)
    );
    println!(
        "BENCH_METRIC throughput_iter_mib_s={}",
        throughput_mib_s
            .iter()
            .map(|value| format!("{value:.3}"))
            .collect::<Vec<_>>()
            .join(",")
    );
    println!(
        "BENCH_METRIC phase_wall_s={:.3} rss_start_mib={:.3} rss_end_mib={:.3} rss_hwm_mib={:.3}",
        phase_wall.as_secs_f64(),
        rss_start_kb as f64 / 1024.0,
        rss_end_kb as f64 / 1024.0,
        rss_hwm_kb as f64 / 1024.0
    );
    println!(
        "BENCH_METRIC fd_start={fd_start} fd_end={fd_end} fd_sampled_hwm={max_fds} fd_sample_interval_ms=2"
    );
    println!(
        "BENCH_METRIC clk_tck={tck} cpu_user_s={cpu_user_s:.3} cpu_sys_s={cpu_sys_s:.3} cpu_cores_avg={cpu_cores_avg:.3}"
    );
    println!("BENCH_METRIC result=PASS");

    setup.shutdown().await;
}

async fn run_cycle_measured(
    listener_client: &mut IpcClient,
    connector_client: &mut IpcClient,
    target_port: u16,
) -> (Duration, Duration, Duration, Duration) {
    let cycle_started = Instant::now();
    let listen_started = Instant::now();
    start_listener(listener_client, target_port).await;
    let listen_elapsed = listen_started.elapsed();
    let bind_port = free_loopback_port().await;
    let setup_started = Instant::now();
    let local_addr = connect_ready_with_bind_retry(connector_client, bind_port).await;
    let setup_elapsed = setup_started.elapsed();
    let first_byte_elapsed = first_byte_roundtrip(local_addr).await;
    stop_job(connector_client, SERVICE_NAME).await;
    stop_job(listener_client, SERVICE_NAME).await;
    (
        cycle_started.elapsed(),
        listen_elapsed,
        setup_elapsed,
        first_byte_elapsed,
    )
}
