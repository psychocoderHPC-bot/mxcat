// SPDX-FileCopyrightText: 2026 mxcat contributors
// SPDX-License-Identifier: MPL-2.0

mod engine_common;

use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use engine_common::*;
use mxcat_runtime::{
    ConnectRequest, DaemonConfig, IcePolicyWire, IpFamilyWire, IpcClient, IpcRequest, IpcResult,
    ListenRequest, ListenerModeWire, ProfilePaths, RuntimeEngine, TurnCredentialsLease,
    TurnModeWire,
};
use tokio::net::TcpListener;
use tokio_util::sync::CancellationToken;

const LISTENER: &str = "LISTENER1";
const CONNECTOR: &str = "CONNECTOR1";

struct TestClock {
    now_ms: AtomicU64,
}

impl TestClock {
    fn new(now_ms: u64) -> Arc<Self> {
        Arc::new(Self {
            now_ms: AtomicU64::new(now_ms),
        })
    }

    fn advance(&self, delta_ms: u64) {
        self.now_ms.fetch_add(delta_ms, Ordering::SeqCst);
    }

    fn now_ms(&self) -> u64 {
        self.now_ms.load(Ordering::SeqCst)
    }
}

impl mxcat_matrix::Clock for TestClock {
    fn now_ms(&self) -> u64 {
        self.now_ms.load(Ordering::SeqCst)
    }
}

struct TurnPair {
    env: EngineEnv,
    hub: Arc<LoopbackHub>,
    clock: Arc<TestClock>,
    listener_paths: ProfilePaths,
    connector_paths: ProfilePaths,
    listener_cancel: CancellationToken,
    connector_cancel: CancellationToken,
    listener_handle: tokio::task::JoinHandle<
        Result<mxcat_runtime::DaemonExitReport, mxcat_runtime::DaemonError>,
    >,
    connector_handle: tokio::task::JoinHandle<
        Result<mxcat_runtime::DaemonExitReport, mxcat_runtime::DaemonError>,
    >,
}

async fn start_pair(label: &str, start_ms: u64) -> TurnPair {
    let env = EngineEnv::new(label);
    let hub = LoopbackHub::new();
    let listener_key = "curve-key-LISTENER1";
    let connector_key = "curve-key-CONNECTOR1";
    hub.add_device(
        "@alice:example.org",
        LISTENER,
        listener_key,
        Some("work"),
        true,
    );
    hub.add_device(
        "@alice:example.org",
        CONNECTOR,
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
            .save_credentials(&credentials_for("@alice:example.org", LISTENER))
            .unwrap();
        store
            .save_approvals(&approvals_for(&[(CONNECTOR, &connector_fp)]))
            .unwrap();
    }
    {
        let store = env.store(&connector_paths);
        store
            .save_credentials(&credentials_for("@alice:example.org", CONNECTOR))
            .unwrap();
        store
            .save_approvals(&approvals_for(&[(LISTENER, &listener_fp)]))
            .unwrap();
    }
    let clock = TestClock::new(start_ms);
    let listener_engine = Arc::new(RuntimeEngine::with_backends_and_clock(
        LoopbackBackend::new(
            hub.clone(),
            loopback_identity("@alice:example.org", LISTENER, listener_key),
        ),
        LoopbackRtcBackend::new(hub.clone(), LISTENER),
        clock.clone(),
    ));
    let connector_engine = Arc::new(RuntimeEngine::with_backends_and_clock(
        LoopbackBackend::new(
            hub.clone(),
            loopback_identity("@alice:example.org", CONNECTOR, connector_key),
        ),
        LoopbackRtcBackend::new(hub.clone(), CONNECTOR),
        clock.clone(),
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
    TurnPair {
        env,
        hub,
        clock,
        listener_paths,
        connector_paths,
        listener_cancel,
        connector_cancel,
        listener_handle,
        connector_handle,
    }
}

impl TurnPair {
    async fn listener_client(&self) -> IpcClient {
        ready_client(&self.listener_paths).await
    }

    async fn connector_client(&self) -> IpcClient {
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

fn turn_lease(
    now_ms: u64,
    expires_at_ms: u64,
    refresh_at_ms: u64,
    username: &str,
) -> TurnCredentialsLease {
    let credentials = mxcat_rtc::TurnCredentials::new(
        ["turn:127.0.0.1:3478?transport=udp"],
        username,
        format!("secret-{username}"),
        Duration::from_millis(expires_at_ms.saturating_sub(now_ms).max(1)),
    );
    TurnCredentialsLease::from_deadlines(credentials, now_ms, expires_at_ms, refresh_at_ms)
}

#[test]
fn turn_credentials_lease_debug_redacts_username_and_secrets() {
    let lease = turn_lease(1_000, 61_000, 46_000, "lease-user");
    let debug = format!("{lease:?}");
    assert!(debug.contains("redacted"), "{debug}");
    assert!(!debug.contains("lease-user"), "{debug}");
    assert!(!debug.contains("secret-lease-user"), "{debug}");
    let credentials = mxcat_rtc::TurnCredentials::new(
        ["turn:uri-user:uri-pass@turn.example.org:3478"],
        "lease-user",
        "secret-lease-user",
        Duration::from_secs(60),
    );
    let lease = TurnCredentialsLease::new(credentials, 1_000);
    let debug = format!("{lease:?}");
    assert!(!debug.contains("uri-user"), "{debug}");
    assert!(!debug.contains("uri-pass"), "{debug}");
    assert!(!debug.contains("lease-user"), "{debug}");
    assert!(!debug.contains("secret-lease-user"), "{debug}");
}

fn matrix_stun_ice() -> IcePolicyWire {
    IcePolicyWire {
        stun: vec!["stun:stun.internal.example:3478".to_owned()],
        no_stun: false,
        turn: TurnModeWire::Matrix,
        relay_only: false,
        ip_family: IpFamilyWire::Auto,
        network_consent: true,
    }
}

fn matrix_no_stun_ice() -> IcePolicyWire {
    IcePolicyWire {
        stun: Vec::new(),
        no_stun: true,
        turn: TurnModeWire::Matrix,
        relay_only: false,
        ip_family: IpFamilyWire::Auto,
        network_consent: true,
    }
}

fn matrix_relay_only_ice() -> IcePolicyWire {
    IcePolicyWire {
        stun: Vec::new(),
        no_stun: true,
        turn: TurnModeWire::Matrix,
        relay_only: true,
        ip_family: IpFamilyWire::Auto,
        network_consent: true,
    }
}

fn listener_ice() -> IcePolicyWire {
    IcePolicyWire {
        stun: Vec::new(),
        no_stun: true,
        turn: TurnModeWire::Off,
        relay_only: false,
        ip_family: IpFamilyWire::Auto,
        network_consent: false,
    }
}

async fn start_listen(client: &mut IpcClient, target_port: u16) -> String {
    let request = ListenRequest {
        name: "foo".into(),
        target: format!("127.0.0.1:{target_port}"),
        mode: ListenerModeWire::Exclusive,
        max_clients: None,
        heartbeat_ms: 100,
        timeout_ms: 500,
        handshake_timeout_ms: 2_000,
        ice: listener_ice(),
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

async fn start_connect(client: &mut IpcClient, bind_port: u16, ice: IcePolicyWire) -> String {
    let request = ConnectRequest {
        name: "foo".into(),
        bind: Some(format!("127.0.0.1:{bind_port}")),
        interface: None,
        port: None,
        allow_from: Vec::new(),
        device: None,
        wait_ms: 1_000,
        discovery_timeout_ms: 300,
        ice,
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

async fn establish(
    pair: &TurnPair,
    listener_client: &mut IpcClient,
    connector_client: &mut IpcClient,
    target_port: u16,
    connector_ice: IcePolicyWire,
) -> (String, SocketAddr) {
    start_listen(listener_client, target_port).await;
    let _ = wait_for_job_state(listener_client, "listening").await;
    let bind_port = free_loopback_port().await;
    let connect_job = start_connect(connector_client, bind_port, connector_ice).await;
    let (ready_job, local, peer, _path) = wait_for_ready_event(connector_client, "connect").await;
    assert_eq!(ready_job, connect_job);
    assert_eq!(peer.as_deref(), Some(LISTENER));
    let local_addr: SocketAddr = local.expect("local bind reported").parse().unwrap();
    let _ = pair;
    (connect_job, local_addr)
}

async fn wait_until<F, Fut>(timeout: Duration, mut check: F)
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = bool>,
{
    let deadline = tokio::time::Instant::now() + timeout;
    loop {
        if check().await {
            return;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "timed out waiting for condition"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn turn_refresh_runs_before_expiry_with_injected_clock_and_preserves_local_stun() {
    let t0 = 1_000_000u64;
    let pair = start_pair("turn-refresh", t0).await;
    pair.hub.push_turn_lease(
        CONNECTOR,
        turn_lease(t0, t0 + 120_000, t0 + 90_000, "turn-user-1"),
    );
    pair.hub.push_turn_lease(
        CONNECTOR,
        turn_lease(t0 + 95_000, t0 + 215_000, t0 + 185_000, "turn-user-2"),
    );
    let target_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let target_addr = target_listener.local_addr().unwrap();
    let mut listener_client = pair.listener_client().await;
    let mut connector_client = pair.connector_client().await;
    let (_connect_job, _local_addr) = establish(
        &pair,
        &mut listener_client,
        &mut connector_client,
        target_addr.port(),
        matrix_stun_ice(),
    )
    .await;
    wait_until(Duration::from_secs(3), || async {
        pair.hub.turn_lease_calls(CONNECTOR) == 1
    })
    .await;
    assert_eq!(
        pair.hub.turn_request_stun(CONNECTOR),
        vec!["stun:stun.internal.example:3478".to_owned()],
        "local STUN policy must remain in the RTC request"
    );

    // Advance past refresh_at (t0 + 90 s) but before expiry (t0 + 120 s).
    pair.clock.advance(95_000);
    assert!(pair.clock.now_ms() < t0 + 120_000);
    wait_until(Duration::from_secs(3), || async {
        pair.hub.turn_lease_calls(CONNECTOR) >= 2 && pair.hub.turn_refresh_calls(CONNECTOR) >= 1
    })
    .await;
    assert_eq!(pair.hub.turn_lease_calls(CONNECTOR), 2);
    assert_eq!(
        pair.hub.turn_provider_result(CONNECTOR).as_deref(),
        Some("ok"),
        "refreshed credentials must be accepted before expiry"
    );
    assert!(
        status_jobs(&mut connector_client)
            .await
            .iter()
            .any(|job| job.name == "foo"),
        "connector session remains active after refresh"
    );
    assert_eq!(
        pair.hub.turn_request_stun(CONNECTOR),
        vec!["stun:stun.internal.example:3478".to_owned()]
    );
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
    drop(target_listener);
    let pair = pair;
    pair.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn failed_turn_refresh_warns_and_keeps_matrix_mode_session() {
    let t0 = 2_000_000u64;
    let pair = start_pair("turn-refresh-warn", t0).await;
    pair.hub.push_turn_lease(
        CONNECTOR,
        turn_lease(t0, t0 + 120_000, t0 + 90_000, "turn-user-1"),
    );
    pair.hub.push_turn_error(CONNECTOR, "turn endpoint down");
    let target_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let target_addr = target_listener.local_addr().unwrap();
    let mut listener_client = pair.listener_client().await;
    let mut connector_client = pair.connector_client().await;
    let (_connect_job, _local_addr) = establish(
        &pair,
        &mut listener_client,
        &mut connector_client,
        target_addr.port(),
        matrix_stun_ice(),
    )
    .await;
    wait_until(Duration::from_secs(3), || async {
        pair.hub.turn_lease_calls(CONNECTOR) == 1
    })
    .await;
    pair.clock.advance(95_000);
    wait_until(Duration::from_secs(3), || async {
        pair.hub.turn_lease_calls(CONNECTOR) >= 2
    })
    .await;
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert_eq!(
        pair.hub.turn_refresh_calls(CONNECTOR),
        0,
        "an unexpired lease must not be pushed through a failing peer refresh"
    );
    assert_eq!(
        pair.hub.turn_provider_result(CONNECTOR),
        None,
        "provider credentials must remain untouched while the old lease is valid"
    );
    assert!(
        status_jobs(&mut connector_client)
            .await
            .iter()
            .any(|job| job.name == "foo"),
        "turn=matrix warning path must not close the session"
    );
    assert_eq!(
        pair.hub.turn_request_stun(CONNECTOR),
        vec!["stun:stun.internal.example:3478".to_owned()]
    );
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
    drop(target_listener);
    let pair = pair;
    pair.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn transient_turn_refresh_failure_keeps_no_stun_matrix_session_on_valid_lease() {
    let t0 = 2_500_000u64;
    let pair = start_pair("turn-refresh-no-stun", t0).await;
    pair.hub.push_turn_lease(
        CONNECTOR,
        turn_lease(t0, t0 + 120_000, t0 + 90_000, "turn-user-1"),
    );
    pair.hub
        .push_turn_error(CONNECTOR, "transient turn endpoint down");
    let target_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let target_addr = target_listener.local_addr().unwrap();
    let mut listener_client = pair.listener_client().await;
    let mut connector_client = pair.connector_client().await;
    let (_connect_job, _local_addr) = establish(
        &pair,
        &mut listener_client,
        &mut connector_client,
        target_addr.port(),
        matrix_no_stun_ice(),
    )
    .await;
    wait_until(Duration::from_secs(3), || async {
        pair.hub.turn_lease_calls(CONNECTOR) == 1
    })
    .await;
    assert!(pair.hub.turn_request_stun(CONNECTOR).is_empty());
    pair.clock.advance(95_000);
    wait_until(Duration::from_secs(3), || async {
        pair.hub.turn_lease_calls(CONNECTOR) >= 2
    })
    .await;
    tokio::time::sleep(Duration::from_millis(150)).await;
    assert_eq!(pair.hub.turn_refresh_calls(CONNECTOR), 0);
    assert_eq!(pair.hub.turn_provider_result(CONNECTOR), None);
    assert!(
        status_jobs(&mut connector_client)
            .await
            .iter()
            .any(|job| job.name == "foo"),
        "a transient refresh failure before lease expiry must keep the no-STUN session alive"
    );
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
    drop(target_listener);
    let pair = pair;
    pair.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn expired_turn_lease_refresh_is_rejected_before_allocation() {
    let t0 = 3_000_000u64;
    let pair = start_pair("turn-refresh-expired", t0).await;
    pair.hub.push_turn_lease(
        CONNECTOR,
        turn_lease(t0, t0 + 120_000, t0 + 90_000, "turn-user-1"),
    );
    // The refresh response is already expired at the time it is consumed.
    pair.hub.push_turn_lease(
        CONNECTOR,
        turn_lease(t0 + 90_000, t0 + 94_000, t0 + 93_000, "turn-user-expired"),
    );
    let target_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let target_addr = target_listener.local_addr().unwrap();
    let mut listener_client = pair.listener_client().await;
    let mut connector_client = pair.connector_client().await;
    let (_connect_job, _local_addr) = establish(
        &pair,
        &mut listener_client,
        &mut connector_client,
        target_addr.port(),
        matrix_stun_ice(),
    )
    .await;
    wait_until(Duration::from_secs(3), || async {
        pair.hub.turn_lease_calls(CONNECTOR) == 1
    })
    .await;
    pair.clock.advance(95_000);
    wait_until(Duration::from_secs(3), || async {
        pair.hub.turn_lease_calls(CONNECTOR) >= 2 && pair.hub.turn_refresh_calls(CONNECTOR) >= 1
    })
    .await;
    let detail = pair
        .hub
        .turn_provider_result(CONNECTOR)
        .expect("provider refresh result recorded");
    assert!(
        detail.contains("expired"),
        "expired refresh credentials must be rejected: {detail}"
    );
    assert!(
        status_jobs(&mut connector_client)
            .await
            .iter()
            .any(|job| job.name == "foo"),
        "matrix mode keeps direct candidates after rejecting expired TURN"
    );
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
    drop(target_listener);
    let pair = pair;
    pair.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn relay_only_turn_refresh_failure_fails_closed() {
    let t0 = 4_000_000u64;
    let pair = start_pair("turn-refresh-relay", t0).await;
    pair.hub.push_turn_lease(
        CONNECTOR,
        turn_lease(t0, t0 + 120_000, t0 + 90_000, "turn-user-1"),
    );
    pair.hub.push_turn_error(CONNECTOR, "relay unavailable");
    let target_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let target_addr = target_listener.local_addr().unwrap();
    let mut listener_client = pair.listener_client().await;
    let mut connector_client = pair.connector_client().await;
    let (connect_job, _local_addr) = establish(
        &pair,
        &mut listener_client,
        &mut connector_client,
        target_addr.port(),
        matrix_relay_only_ice(),
    )
    .await;
    wait_until(Duration::from_secs(3), || async {
        pair.hub.turn_lease_calls(CONNECTOR) == 1
    })
    .await;
    pair.clock.advance(95_000);
    wait_until(Duration::from_secs(3), || async {
        pair.hub.turn_refresh_calls(CONNECTOR) >= 1
    })
    .await;
    let error = wait_for_job_ended(&mut connector_client, &connect_job, Duration::from_secs(3))
        .await
        .expect("relay-only refresh failure must close the session");
    assert_eq!(error.code, "NEGOTIATION_FAILED");
    let detail = pair
        .hub
        .turn_provider_result(CONNECTOR)
        .expect("provider refresh result recorded");
    assert!(
        detail.contains("relay unavailable"),
        "relay-only failure must propagate credentials loss: {detail}"
    );
    let _ = listener_client
        .call(IpcRequest::Stop {
            selector: mxcat_runtime::StopSelectorWire::Name { name: "foo".into() },
        })
        .await
        .unwrap();
    drop(target_listener);
    let pair = pair;
    pair.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn relay_only_turn_fetch_failure_at_allocation_maps_to_no_ice_path() {
    let t0 = 5_000_000u64;
    let pair = start_pair("turn-alloc-fetch", t0).await;
    pair.hub
        .push_turn_error(CONNECTOR, "turn endpoint unavailable");
    let target_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let target_addr = target_listener.local_addr().unwrap();
    let mut listener_client = pair.listener_client().await;
    let mut connector_client = pair.connector_client().await;
    start_listen(&mut listener_client, target_addr.port()).await;
    let _ = wait_for_job_state(&mut listener_client, "listening").await;
    let bind_port = free_loopback_port().await;
    let connect_job =
        start_connect(&mut connector_client, bind_port, matrix_relay_only_ice()).await;
    let error = wait_for_job_ended(&mut connector_client, &connect_job, Duration::from_secs(3))
        .await
        .expect("allocation-time relay-only TURN failure must end the connector job");
    assert_eq!(error.code, "NO_ICE_PATH");
    assert!(
        error.message.contains("relay-only") && error.message.contains("turn endpoint unavailable"),
        "allocation-time TURN failure detail must propagate: {}",
        error.message
    );
    let _ = listener_client
        .call(IpcRequest::Stop {
            selector: mxcat_runtime::StopSelectorWire::Name { name: "foo".into() },
        })
        .await
        .unwrap();
    drop(target_listener);
    pair.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn relay_only_expired_turn_lease_at_allocation_maps_to_no_ice_path() {
    let t0 = 6_000_000u64;
    let pair = start_pair("turn-alloc-expired", t0).await;
    pair.hub
        .push_turn_lease(CONNECTOR, turn_lease(t0, t0, t0, "turn-user-expired"));
    let target_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let target_addr = target_listener.local_addr().unwrap();
    let mut listener_client = pair.listener_client().await;
    let mut connector_client = pair.connector_client().await;
    start_listen(&mut listener_client, target_addr.port()).await;
    let _ = wait_for_job_state(&mut listener_client, "listening").await;
    let bind_port = free_loopback_port().await;
    let connect_job =
        start_connect(&mut connector_client, bind_port, matrix_relay_only_ice()).await;
    let error = wait_for_job_ended(&mut connector_client, &connect_job, Duration::from_secs(3))
        .await
        .expect("expired relay-only lease at allocation must end the connector job");
    assert_eq!(error.code, "NO_ICE_PATH");
    assert!(
        error.message.contains("expired"),
        "expired allocation detail must propagate: {}",
        error.message
    );
    let _ = listener_client
        .call(IpcRequest::Stop {
            selector: mxcat_runtime::StopSelectorWire::Name { name: "foo".into() },
        })
        .await
        .unwrap();
    drop(target_listener);
    pair.shutdown().await;
}

#[test]
fn matrix_and_rtc_turn_parsers_accept_mixed_case_scheme_and_transport() {
    let wire = mxcat_matrix::turn::TurnServerWire {
        username: "turn-user".to_owned(),
        password: "turn-secret".to_owned(),
        uris: vec![
            "TURN:relay.example.org:3478?TRANSPORT=UDP".to_owned(),
            "Turn:relay.example.org:3478?Transport=Tcp".to_owned(),
        ],
        ttl: 600,
    };
    let matrix = mxcat_matrix::turn::TurnCredentials::from_wire(wire).unwrap();
    assert_eq!(matrix.uris().len(), 2);
    let rtc_credentials = mxcat_rtc::TurnCredentials::new(
        matrix.uris().iter().map(|uri| uri.as_str().to_owned()),
        matrix.username(),
        matrix.password(),
        Duration::from_millis(matrix.ttl_ms()),
    );
    let policy = mxcat_rtc::NetworkPolicy::new(
        mxcat_rtc::StunOption::Disabled,
        mxcat_rtc::TurnMode::Matrix,
        false,
        mxcat_rtc::IpFamily::Any,
    )
    .unwrap();
    let validated = policy
        .validate_turn_credentials(&rtc_credentials)
        .expect("RTC policy must accept the same mixed-case URI grammar as Matrix");
    assert_eq!(
        validated.uris(),
        vec![
            "TURN:relay.example.org:3478?TRANSPORT=UDP",
            "Turn:relay.example.org:3478?Transport=Tcp"
        ]
    );
    assert!(!validated.has_tls());

    // Matrix may receive a TLS URI from a homeserver, but the pinned RTC
    // backend rejects it explicitly instead of accepting and skipping it.
    let matrix_tls =
        mxcat_matrix::turn::TurnUri::parse("turns:relay.example.org:5349?transport=tcp")
            .expect("Matrix parser accepts TLS URI syntax");
    assert!(matrix_tls.tls_required());
    let tls_credentials = mxcat_rtc::TurnCredentials::new(
        ["turns:relay.example.org:5349?transport=tcp"],
        "turn-user",
        "turn-secret",
        Duration::from_secs(300),
    );
    assert!(matches!(
        policy.validate_turn_credentials(&tls_credentials),
        Err(mxcat_rtc::PolicyError::TurnTlsUnsupported(_))
    ));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn initial_relay_only_turn_policy_failures_map_to_no_ice_path_across_crates() {
    use mxcat_runtime::RtcBackend as _;
    for uri in [
        "turns:relay.example.org:5349?transport=tcp",
        "https://relay.example.org:3478",
    ] {
        let policy = mxcat_rtc::NetworkPolicy::new(
            mxcat_rtc::StunOption::Disabled,
            mxcat_rtc::TurnMode::Matrix,
            true,
            mxcat_rtc::IpFamily::Any,
        )
        .unwrap();
        let request = mxcat_runtime::RtcSessionRequest {
            role: mxcat_runtime::RtcRole::Listener,
            session_id: "turn-policy-map".to_owned(),
            generation: mxcat_core::Generation::new(1).unwrap(),
            network_policy: policy,
            network_consent: true,
            limits: mxcat_rtc::SessionLimits::default(),
            turn_credentials: Some(mxcat_rtc::TurnCredentials::new(
                [uri],
                "turn-user",
                "turn-secret",
                Duration::from_secs(300),
            )),
            turn_provider: None,
        };
        let error = mxcat_runtime::WebrtcBackend::new()
            .create_session(request)
            .await
            .err()
            .unwrap_or_else(|| panic!("{uri} must fail initial relay-only allocation"));
        assert!(
            matches!(error, mxcat_runtime::EngineError::NoIcePath(_)),
            "{uri} must map to NO_ICE_PATH, got {error:?}"
        );
    }
}
