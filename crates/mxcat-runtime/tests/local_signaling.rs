// SPDX-FileCopyrightText: 2026 mxcat contributors
// SPDX-License-Identifier: MPL-2.0

#![cfg(feature = "local-signaling")]

mod common;

mod lab {
    use std::fs;
    use std::io::Write;
    use std::os::unix::fs::PermissionsExt;
    use std::path::{Path, PathBuf};
    use std::sync::atomic::{AtomicU64, Ordering};

    use rcgen::{
        BasicConstraints, CertificateParams, DnType, ExtendedKeyUsagePurpose, IsCa, Issuer,
        KeyPair, KeyUsagePurpose, date_time_ymd,
    };

    pub struct TempDir {
        path: PathBuf,
    }

    impl TempDir {
        pub fn new(tag: &str) -> Self {
            static NEXT: AtomicU64 = AtomicU64::new(0);
            let id = NEXT.fetch_add(1, Ordering::Relaxed);
            let path = std::env::temp_dir().join(format!(
                "mxcat-runtime-local-{tag}-{}-{id}",
                std::process::id()
            ));
            fs::create_dir(&path).expect("create temp dir");
            fs::set_permissions(&path, fs::Permissions::from_mode(0o700)).expect("chmod temp dir");
            Self { path }
        }
        pub fn path(&self) -> &Path {
            &self.path
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.path);
        }
    }

    struct TestCa {
        cert_pem: String,
        issuer: Issuer<'static, KeyPair>,
    }

    impl TestCa {
        fn new() -> Self {
            let mut params = CertificateParams::new(Vec::<String>::new()).expect("ca params");
            params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
            params
                .distinguished_name
                .push(DnType::CommonName, "mxcat disposable test CA");
            params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
            params.not_before = date_time_ymd(2020, 1, 1);
            params.not_after = date_time_ymd(2090, 1, 1);
            let key = KeyPair::generate().expect("ca key");
            let cert = params.self_signed(&key).expect("ca cert");
            let cert_pem = cert.pem();
            let issuer = Issuer::new(params, key);
            Self { cert_pem, issuer }
        }

        fn write_identity(
            &self,
            dir: &Path,
            san: &str,
            usage: ExtendedKeyUsagePurpose,
            peer_names: &[&str],
        ) -> PathBuf {
            let mut params = CertificateParams::new(vec![san.to_owned()]).expect("leaf params");
            params.distinguished_name.push(DnType::CommonName, san);
            params.is_ca = IsCa::NoCa;
            params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
            params.extended_key_usages = vec![usage];
            params.use_authority_key_identifier_extension = true;
            params.not_before = date_time_ymd(2020, 1, 1);
            params.not_after = date_time_ymd(2090, 1, 1);
            let key = KeyPair::generate().expect("leaf key");
            let cert = params.signed_by(&key, &self.issuer).expect("leaf cert");
            fs::create_dir_all(dir).expect("create identity dir");
            fs::set_permissions(dir, fs::Permissions::from_mode(0o700))
                .expect("chmod identity dir");
            write_file(&dir.join("ca.pem"), self.cert_pem.as_bytes());
            write_file(&dir.join("cert.pem"), cert.pem().as_bytes());
            write_file(&dir.join("key.pem"), key.serialize_pem().as_bytes());
            let mut peer_text = String::new();
            for name in peer_names {
                peer_text.push_str(name);
                peer_text.push('\n');
            }
            write_file(&dir.join("peer-name"), peer_text.as_bytes());
            dir.to_path_buf()
        }
    }

    fn write_file(path: &Path, bytes: &[u8]) {
        let mut file = fs::OpenOptions::new()
            .create(true)
            .truncate(true)
            .write(true)
            .open(path)
            .expect("open fixture file");
        file.write_all(bytes).expect("write fixture file");
        fs::set_permissions(path, fs::Permissions::from_mode(0o600)).expect("chmod fixture file");
    }

    pub struct Lab {
        _temp: TempDir,
        pub listener_dir: PathBuf,
        pub connector_dir: PathBuf,
        pub listener_san: String,
        pub connector_san: String,
    }

    impl Lab {
        pub fn new() -> Self {
            let ca = TestCa::new();
            let temp = TempDir::new("lab");
            let root = temp.path().to_path_buf();
            let listener_san = "listener.mxcat.test".to_owned();
            let connector_san = "connector.mxcat.test".to_owned();
            let listener_dir = root.join("listener");
            let connector_dir = root.join("connector");
            ca.write_identity(
                &listener_dir,
                &listener_san,
                ExtendedKeyUsagePurpose::ServerAuth,
                &[&connector_san],
            );
            ca.write_identity(
                &connector_dir,
                &connector_san,
                ExtendedKeyUsagePurpose::ClientAuth,
                &[&listener_san],
            );
            Self {
                _temp: temp,
                listener_dir,
                connector_dir,
                listener_san,
                connector_san,
            }
        }
    }
}

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use mxcat_runtime::{
    DaemonConfig, IcePolicyWire, IpFamilyWire, IpcClient, IpcError, IpcEvent, IpcRequest,
    IpcResult, JobInfo, ListenerModeWire, LocalConnectRequest, LocalListenRequest,
    LocalSignalingSpecWire, RuntimeEngine, StopSelectorWire, TurnModeWire,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;

fn host_only() -> IcePolicyWire {
    IcePolicyWire {
        stun: Vec::new(),
        no_stun: true,
        turn: TurnModeWire::Off,
        relay_only: false,
        ip_family: IpFamilyWire::Auto,
        network_consent: false,
    }
}

fn direct_signal(
    listener: bool,
    bind: Option<String>,
    peer: Option<String>,
    ice_interface: Option<&str>,
    identity_dir: &std::path::Path,
    test_loopback: bool,
) -> LocalSignalingSpecWire {
    LocalSignalingSpecWire::Direct {
        signal_bind: bind,
        peer,
        ice_interface: ice_interface.map(str::to_owned),
        identity_dir: identity_dir.to_string_lossy().into_owned(),
        startup_timeout_ms: if listener { None } else { Some(5_000) },
        local_subnets: Vec::new(),
        remote_subnets: Vec::new(),
        test_loopback,
        test_harness: true,
    }
}

fn local_listen(
    _identity_dir: &std::path::Path,
    signaling: LocalSignalingSpecWire,
    target_port: u16,
) -> LocalListenRequest {
    LocalListenRequest {
        name: "foo".into(),
        target: format!("127.0.0.1:{target_port}"),
        mode: ListenerModeWire::Exclusive,
        max_clients: None,
        heartbeat_ms: 20_000,
        timeout_ms: 120_000,
        handshake_timeout_ms: 30_000,
        ice: host_only(),
        signaling,
        authorization_method: None,
    }
}

fn local_connect(
    identity_dir: &std::path::Path,
    signaling: LocalSignalingSpecWire,
    bind: Option<String>,
) -> LocalConnectRequest {
    let _ = identity_dir;
    LocalConnectRequest {
        name: "foo".into(),
        bind,
        interface: None,
        port: None,
        allow_from: Vec::new(),
        device: None,
        wait_ms: 0,
        discovery_timeout_ms: 1_000,
        ice: host_only(),
        signaling,
        authorization_method: None,
    }
}

fn free_port() -> u16 {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind ephemeral");
    listener.local_addr().expect("addr").port()
}

async fn spawn_echo_target() -> (u16, CancellationToken, JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind echo");
    let port = listener.local_addr().expect("echo addr").port();
    let cancel = CancellationToken::new();
    let token = cancel.clone();
    let task = tokio::spawn(async move {
        loop {
            let accepted = tokio::select! {
                () = token.cancelled() => break,
                result = listener.accept() => result,
            };
            let Ok((mut socket, _)) = accepted else {
                break;
            };
            tokio::spawn(async move {
                let mut buffer = [0u8; 4096];
                loop {
                    match socket.read(&mut buffer).await {
                        Ok(0) => break,
                        Ok(n) => {
                            if socket.write_all(&buffer[..n]).await.is_err() {
                                break;
                            }
                        }
                        Err(_) => break,
                    }
                }
                let _ = socket.shutdown().await;
            });
        }
    });
    (port, cancel, task)
}

struct DaemonHandle {
    client: IpcClient,
    cancel: CancellationToken,
    task: JoinHandle<Result<mxcat_runtime::DaemonExitReport, mxcat_runtime::DaemonError>>,
}

impl DaemonHandle {
    async fn start(env: &common::TestEnv, profile: &str) -> Self {
        let paths = env.paths(profile);
        let store = env.store(&paths);
        let engine = Arc::new(RuntimeEngine::production());
        let config = DaemonConfig::new(paths.clone()).expect("daemon config");
        let cancel = CancellationToken::new();
        let task = common::spawn_daemon(config, engine, store, cancel.clone()).await;
        let client = common::ready_client(&paths).await;
        Self {
            client,
            cancel,
            task,
        }
    }

    async fn shutdown(self) {
        self.cancel.cancel();
        let _ = tokio::time::timeout(Duration::from_secs(3), self.task).await;
    }

    async fn call(&mut self, request: IpcRequest) -> Result<IpcResult, IpcError> {
        self.client.call(request).await
    }

    async fn jobs(&mut self) -> Vec<JobInfo> {
        match self.client.call(IpcRequest::Status { job: None }).await {
            Ok(IpcResult::Status { jobs }) => jobs,
            other => panic!("unexpected status response: {other:?}"),
        }
    }

    async fn wait_job<F>(&mut self, job_id: &str, predicate: F) -> JobInfo
    where
        F: Fn(&JobInfo) -> bool,
    {
        for _ in 0..300 {
            let jobs = self.jobs().await;
            if let Some(job) = jobs.into_iter().find(|job| job.job == job_id)
                && predicate(&job)
            {
                return job;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        panic!("job {job_id} did not reach expected state");
    }

    async fn wait_job_gone(&mut self, job_id: &str) {
        for _ in 0..300 {
            let jobs = self.jobs().await;
            if !jobs.iter().any(|job| job.job == job_id) {
                return;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        panic!("job {job_id} was not removed");
    }
}

fn accepted_job(result: Result<IpcResult, IpcError>) -> String {
    match result.expect("job accepted") {
        IpcResult::JobAccepted { job, .. } => job,
        other => panic!("unexpected job result: {other:?}"),
    }
}

async fn wait_ended_error(client: &mut IpcClient, timeout: Duration) -> IpcError {
    tokio::time::timeout(timeout, async {
        loop {
            match client.next_event().await.expect("event stream") {
                IpcEvent::JobEnded {
                    error: Some(error), ..
                } => return error,
                IpcEvent::JobEnded { error: None, .. } => {
                    panic!("job ended without expected error")
                }
                _ => {}
            }
        }
    })
    .await
    .expect("timed out waiting for job failure")
}

async fn echo_roundtrip(port: u16, payload: &[u8]) {
    let mut stream = TcpStream::connect(("127.0.0.1", port))
        .await
        .expect("connect downstream");
    stream.write_all(payload).await.expect("write payload");
    stream.shutdown().await.expect("half-close");
    let mut received = Vec::new();
    stream.read_to_end(&mut received).await.expect("read echo");
    assert_eq!(received, payload);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn local_direct_loopback_forwarding_status_redaction_and_reconnect() {
    let lab = lab::Lab::new();
    let env = common::TestEnv::new();
    let (target_port, target_cancel, target_task) = spawn_echo_target().await;
    let mut listener_daemon = DaemonHandle::start(&env, "local-listener").await;
    let mut connector_daemon = DaemonHandle::start(&env, "local-connector").await;

    let listen_request = local_listen(
        &lab.listener_dir,
        direct_signal(
            true,
            Some("127.0.0.1:0".into()),
            None,
            Some("lo"),
            &lab.listener_dir,
            true,
        ),
        target_port,
    );
    let listener_job = accepted_job(
        listener_daemon
            .call(IpcRequest::LocalListen {
                job: listen_request,
            })
            .await,
    );
    let listener_status = listener_daemon
        .wait_job(&listener_job, |job| {
            job.state == "listening" && job.signaling_endpoint.is_some()
        })
        .await;
    assert_eq!(listener_status.backend.as_deref(), Some("direct"));
    assert_eq!(listener_status.principal_kind.as_deref(), Some("local"));
    let listener_addr: SocketAddr = listener_status
        .signaling_endpoint
        .as_ref()
        .expect("owner sees signaling endpoint")
        .parse()
        .expect("listener signaling endpoint");
    assert_ne!(listener_addr.port(), 0);

    let discover = connector_daemon
        .call(IpcRequest::LocalDiscover {
            name: "foo".into(),
            signaling: direct_signal(
                false,
                None,
                Some(listener_addr.to_string()),
                None,
                &lab.connector_dir,
                true,
            ),
        })
        .await
        .expect("local direct discovery");
    match discover {
        IpcResult::Discovered { services } => {
            assert_eq!(services.len(), 1);
            assert_eq!(services[0].service, "foo");
            assert_eq!(services[0].port, target_port);
            assert_eq!(services[0].mode, "exclusive");
            assert_eq!(services[0].availability, "available");
            assert_eq!(services[0].device, lab.listener_san);
        }
        other => panic!("unexpected discover result: {other:?}"),
    }
    let listener_idle = listener_daemon.jobs().await;
    assert_eq!(listener_idle[0].accepted, Some(0));
    assert_eq!(listener_idle[0].sessions, Some(0));

    let downstream_port = free_port();
    let connect_request = local_connect(
        &lab.connector_dir,
        direct_signal(
            false,
            None,
            Some(listener_addr.to_string()),
            Some("lo"),
            &lab.connector_dir,
            true,
        ),
        Some(format!("127.0.0.1:{downstream_port}")),
    );
    let connector_job = accepted_job(
        connector_daemon
            .call(IpcRequest::LocalConnect {
                job: connect_request.clone(),
            })
            .await,
    );
    let connector_status = connector_daemon
        .wait_job(&connector_job, |job| job.state == "active")
        .await;
    assert_eq!(connector_status.backend.as_deref(), Some("direct"));
    assert_eq!(connector_status.principal_kind.as_deref(), Some("local"));
    assert!(connector_status.signaling_endpoint.is_some());
    let expected_bind = format!("127.0.0.1:{downstream_port}");
    assert_eq!(
        connector_status.effective_tcp_bind.as_deref(),
        Some(expected_bind.as_str())
    );
    assert_eq!(
        connector_status.selected_pair_local_type.as_deref(),
        Some("host")
    );
    assert_eq!(
        connector_status.selected_pair_remote_type.as_deref(),
        Some("host")
    );
    assert!(
        connector_status
            .ice_interfaces
            .iter()
            .any(|name| name == "lo")
    );

    let payload: Vec<u8> = (0..64 * 1024).map(|index| (index % 251) as u8).collect();
    echo_roundtrip(downstream_port, &payload).await;

    let listener_active = listener_daemon
        .wait_job(&listener_job, |job| {
            job.sessions == Some(1)
                && job.accepted.unwrap_or(0) >= 1
                && job.open_requests.unwrap_or(0) >= 1
                && job.target_dials.unwrap_or(0) >= 1
        })
        .await;
    assert_eq!(
        listener_active.peer.as_deref(),
        Some(lab.connector_san.as_str())
    );
    assert_eq!(
        listener_active.selected_pair_local_type.as_deref(),
        Some("host")
    );
    assert_eq!(
        listener_active.selected_pair_remote_type.as_deref(),
        Some("host")
    );
    assert_eq!(
        listener_active.selected_pair_local_interface.as_deref(),
        Some("lo")
    );
    let connector_traffic = connector_daemon
        .wait_job(&connector_job, |job| job.accepted.unwrap_or(0) >= 1)
        .await;
    assert_eq!(connector_traffic.denied, Some(0));

    // Non-owner same-profile status redacts local/remote addresses while
    // retaining counter and interface metadata.
    let mut observer = IpcClient::connect(&env.paths("local-connector").socket_path)
        .await
        .expect("observer connect");
    let observed = match observer
        .call(IpcRequest::Status {
            job: Some(connector_job.clone()),
        })
        .await
        .expect("observer status")
    {
        IpcResult::Status { mut jobs } => jobs.remove(0),
        other => panic!("unexpected status: {other:?}"),
    };
    assert_eq!(observed.backend.as_deref(), Some("direct"));
    assert!(observed.signaling_endpoint.is_none());
    assert!(observed.effective_tcp_bind.is_none());
    assert!(observed.selected_pair_local_address.is_none());
    assert!(observed.selected_pair_remote_address.is_none());
    assert_eq!(observed.selected_pair_local_type.as_deref(), Some("host"));
    assert_eq!(observed.accepted, connector_traffic.accepted);
    let serialized = serde_json::to_string(&observed).expect("status json");
    assert!(!serialized.contains("PRIVATE KEY"));
    assert!(!serialized.contains("v=0"));
    assert!(!serialized.contains("a=candidate"));
    assert!(!serialized.contains(&format!("127.0.0.1:{downstream_port}")));

    // Stop the connector; listener returns to waiting and accepts a new peer.
    connector_daemon
        .call(IpcRequest::Stop {
            selector: StopSelectorWire::Job {
                job: connector_job.clone(),
            },
        })
        .await
        .expect("stop connector");
    connector_daemon.wait_job_gone(&connector_job).await;
    listener_daemon
        .wait_job(&listener_job, |job| {
            job.state == "listening" && job.sessions == Some(0)
        })
        .await;

    let reconnect = local_connect(
        &lab.connector_dir,
        direct_signal(
            false,
            None,
            Some(listener_addr.to_string()),
            Some("lo"),
            &lab.connector_dir,
            true,
        ),
        Some(format!("127.0.0.1:{}", free_port())),
    );
    let reconnect_job = accepted_job(
        connector_daemon
            .call(IpcRequest::LocalConnect { job: reconnect })
            .await,
    );
    connector_daemon
        .wait_job(&reconnect_job, |job| job.state == "active")
        .await;
    listener_daemon
        .wait_job(&listener_job, |job| job.sessions == Some(1))
        .await;
    connector_daemon
        .call(IpcRequest::Stop {
            selector: StopSelectorWire::Job {
                job: reconnect_job.clone(),
            },
        })
        .await
        .expect("stop reconnect");
    connector_daemon.wait_job_gone(&reconnect_job).await;

    listener_daemon
        .call(IpcRequest::Stop {
            selector: StopSelectorWire::Name { name: "foo".into() },
        })
        .await
        .expect("stop listener");
    listener_daemon.wait_job_gone(&listener_job).await;
    assert!(listener_daemon.jobs().await.is_empty());

    listener_daemon.shutdown().await;
    connector_daemon.shutdown().await;
    target_cancel.cancel();
    let _ = target_task.await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn local_direct_discovery_only_listener_and_ice_required() {
    let lab = lab::Lab::new();
    let env = common::TestEnv::new();
    let (target_port, target_cancel, target_task) = spawn_echo_target().await;
    let mut listener_daemon = DaemonHandle::start(&env, "local-discovery-listener").await;
    let mut client_daemon = DaemonHandle::start(&env, "local-discovery-client").await;

    let listener_job = accepted_job(
        listener_daemon
            .call(IpcRequest::LocalListen {
                job: local_listen(
                    &lab.listener_dir,
                    direct_signal(
                        true,
                        Some("127.0.0.1:0".into()),
                        None,
                        None,
                        &lab.listener_dir,
                        true,
                    ),
                    target_port,
                ),
            })
            .await,
    );
    let listener_status = listener_daemon
        .wait_job(&listener_job, |job| job.signaling_endpoint.is_some())
        .await;
    let addr: SocketAddr = listener_status.signaling_endpoint.unwrap().parse().unwrap();

    let discover = client_daemon
        .call(IpcRequest::LocalDiscover {
            name: "foo".into(),
            signaling: direct_signal(
                false,
                None,
                Some(addr.to_string()),
                None,
                &lab.connector_dir,
                true,
            ),
        })
        .await
        .expect("discovery-only listener still serves discovery");
    match discover {
        IpcResult::Discovered { services } => assert_eq!(services.len(), 1),
        other => panic!("unexpected discover result: {other:?}"),
    }

    // Connector missing --ice-interface fails before any reservation.
    let mut missing_ice = local_connect(
        &lab.connector_dir,
        direct_signal(
            false,
            None,
            Some(addr.to_string()),
            None,
            &lab.connector_dir,
            true,
        ),
        Some(format!("127.0.0.1:{}", free_port())),
    );
    if let LocalSignalingSpecWire::Direct { ice_interface, .. } = &mut missing_ice.signaling {
        *ice_interface = None;
    }
    let error = client_daemon
        .call(IpcRequest::LocalConnect { job: missing_ice })
        .await
        .expect_err("missing ICE interface must fail");
    assert_eq!(error.code, "ICE_INTERFACE_REQUIRED");

    // A full connector with an ICE interface gets ICE_INTERFACE_REQUIRED when
    // the discovery-only listener rejects its reservation.
    let reserve_attempt = local_connect(
        &lab.connector_dir,
        direct_signal(
            false,
            None,
            Some(addr.to_string()),
            Some("lo"),
            &lab.connector_dir,
            true,
        ),
        Some(format!("127.0.0.1:{}", free_port())),
    );
    let _ = accepted_job(
        client_daemon
            .call(IpcRequest::LocalConnect {
                job: reserve_attempt,
            })
            .await,
    );
    let error = wait_ended_error(&mut client_daemon.client, Duration::from_secs(5)).await;
    assert_eq!(error.code, "ICE_INTERFACE_REQUIRED");
    let still = listener_daemon.jobs().await;
    assert_eq!(still[0].state, "listening");
    assert_eq!(still[0].accepted, Some(0));

    listener_daemon
        .call(IpcRequest::Stop {
            selector: StopSelectorWire::Name { name: "foo".into() },
        })
        .await
        .expect("stop listener");
    listener_daemon.wait_job_gone(&listener_job).await;
    listener_daemon.shutdown().await;
    client_daemon.shutdown().await;
    target_cancel.cancel();
    let _ = target_task.await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn local_mdns_policy_error_and_stored_matrix_policy_rejection() {
    let lab = lab::Lab::new();
    let env = common::TestEnv::new();
    let mut daemon = DaemonHandle::start(&env, "local-policy").await;

    let mdns = LocalSignalingSpecWire::Mdns {
        signal_interface: "lo".into(),
        signal_port: None,
        ice_interface: None,
        identity_dir: lab.connector_dir.to_string_lossy().into_owned(),
        startup_timeout_ms: Some(500),
        lab_subnet: None,
        local_subnets: Vec::new(),
        remote_subnets: Vec::new(),
        test_loopback: false,
        test_harness: false,
    };
    let error = daemon
        .call(IpcRequest::LocalDiscover {
            name: "foo".into(),
            signaling: mdns.clone(),
        })
        .await
        .expect_err("loopback mDNS interface must fail closed");
    assert_eq!(error.code, "LOCAL_POLICY_UNSUPPORTED");
    assert!(error.message.contains("direct") || error.message.contains("interface"));

    // A stored Matrix service policy must not be weakened or substituted.
    let paths = env.paths("local-policy");
    let store = env.store(&paths);
    store
        .save_service_policy(&common::sample_policy("foo"))
        .expect("save matrix policy");
    let error = daemon
        .call(IpcRequest::LocalListen {
            job: local_listen(
                &lab.listener_dir,
                direct_signal(
                    true,
                    Some("127.0.0.1:19000".into()),
                    None,
                    Some("lo"),
                    &lab.listener_dir,
                    true,
                ),
                18080,
            ),
        })
        .await
        .expect_err("existing Matrix policy must reject local listener");
    assert_eq!(error.code, "LOCAL_POLICY_UNSUPPORTED");

    // Request-level policy rejections surface as typed IPC errors.
    let mut relay = local_listen(
        &lab.listener_dir,
        direct_signal(
            true,
            Some("127.0.0.1:19000".into()),
            None,
            Some("lo"),
            &lab.listener_dir,
            true,
        ),
        18080,
    );
    relay.ice.turn = TurnModeWire::Matrix;
    relay.ice.relay_only = true;
    let error = daemon
        .call(IpcRequest::LocalListen { job: relay })
        .await
        .expect_err("relay-only is unsupported");
    assert_eq!(error.code, "LOCAL_POLICY_UNSUPPORTED");

    let mut matrix = local_listen(&lab.listener_dir, LocalSignalingSpecWire::Matrix, 18080);
    matrix.heartbeat_ms = 20_000;
    let error = daemon
        .call(IpcRequest::LocalListen { job: matrix })
        .await
        .expect_err("Matrix mode is rejected for local request");
    assert_eq!(error.code, "LOCAL_POLICY_UNSUPPORTED");

    let mut totp = local_listen(
        &lab.listener_dir,
        direct_signal(
            true,
            Some("127.0.0.1:19000".into()),
            None,
            Some("lo"),
            &lab.listener_dir,
            true,
        ),
        18080,
    );
    totp.authorization_method = Some("totp-v1".into());
    let error = daemon
        .call(IpcRequest::LocalListen { job: totp })
        .await
        .expect_err("reserved TOTP method is unsupported");
    assert_eq!(error.code, "AUTH_UNSUPPORTED");

    daemon.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn local_mode_runs_with_locked_store_and_no_matrix_credentials_access() {
    use mxcat_runtime::{ProfileStateStore, StateStore, UnlockablePassphraseKeyProvider};

    let lab = lab::Lab::new();
    let env = common::TestEnv::new();
    let (target_port, target_cancel, target_task) = spawn_echo_target().await;

    // Seed encrypted Matrix credentials, then reopen the profile with a locked
    // key provider so any normal Matrix listen/connect would return STORE_LOCKED.
    let locked_paths = env.paths("local-locked");
    {
        let provider = Arc::new(UnlockablePassphraseKeyProvider::with_iterations(1));
        let store = ProfileStateStore::open(&locked_paths, provider.clone()).expect("seed store");
        store.unlock("test-passphrase").expect("unlock seed");
        store
            .save_credentials(&common::sample_credentials("locked-token"))
            .expect("seed credentials");
    }
    let locked_store: Arc<dyn StateStore> = Arc::new(
        ProfileStateStore::open(
            &locked_paths,
            Arc::new(UnlockablePassphraseKeyProvider::with_iterations(1)),
        )
        .expect("reopen locked store"),
    );
    assert!(locked_store.is_locked(), "seeded profile must be locked");
    let engine = Arc::new(RuntimeEngine::production());
    let config = DaemonConfig::new(locked_paths.clone()).expect("config");
    let cancel = CancellationToken::new();
    let daemon_task = common::spawn_daemon(config, engine, locked_store, cancel.clone()).await;
    let mut listener_client = common::ready_client(&locked_paths).await;

    let listener_job = accepted_job(
        listener_client
            .call(IpcRequest::LocalListen {
                job: local_listen(
                    &lab.listener_dir,
                    direct_signal(
                        true,
                        Some("127.0.0.1:0".into()),
                        None,
                        Some("lo"),
                        &lab.listener_dir,
                        true,
                    ),
                    target_port,
                ),
            })
            .await,
    );
    let mut listener_status = None;
    for _ in 0..300 {
        if let Ok(IpcResult::Status { jobs }) =
            listener_client.call(IpcRequest::Status { job: None }).await
            && let Some(job) = jobs.into_iter().find(|job| job.job == listener_job)
            && job.signaling_endpoint.is_some()
        {
            listener_status = Some(job);
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let listener_addr: SocketAddr = listener_status
        .expect("locked profile local listener bound")
        .signaling_endpoint
        .unwrap()
        .parse()
        .unwrap();

    let mut connector_daemon = DaemonHandle::start(&env, "local-locked-connector").await;
    let downstream_port = free_port();
    let connector_job = accepted_job(
        connector_daemon
            .call(IpcRequest::LocalConnect {
                job: local_connect(
                    &lab.connector_dir,
                    direct_signal(
                        false,
                        None,
                        Some(listener_addr.to_string()),
                        Some("lo"),
                        &lab.connector_dir,
                        true,
                    ),
                    Some(format!("127.0.0.1:{downstream_port}")),
                ),
            })
            .await,
    );
    connector_daemon
        .wait_job(&connector_job, |job| job.state == "active")
        .await;
    echo_roundtrip(downstream_port, b"locked-store-local-ok\0\xff").await;

    listener_client
        .call(IpcRequest::Stop {
            selector: StopSelectorWire::Name { name: "foo".into() },
        })
        .await
        .expect("stop locked listener");
    connector_daemon
        .call(IpcRequest::Stop {
            selector: StopSelectorWire::Job { job: connector_job },
        })
        .await
        .expect("stop locked connector");
    connector_daemon.shutdown().await;
    cancel.cancel();
    let _ = tokio::time::timeout(Duration::from_secs(3), daemon_task).await;
    target_cancel.cancel();
    let _ = target_task.await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn local_remote_subnet_policy_violation_rejects_peer_and_listener_stays_available() {
    let lab = lab::Lab::new();
    let env = common::TestEnv::new();
    let (target_port, target_cancel, target_task) = spawn_echo_target().await;
    let mut listener_daemon = DaemonHandle::start(&env, "local-subnet-listener").await;
    let mut connector_daemon = DaemonHandle::start(&env, "local-subnet-connector").await;

    let mut signaling = direct_signal(
        true,
        Some("127.0.0.1:0".into()),
        None,
        Some("lo"),
        &lab.listener_dir,
        true,
    );
    if let LocalSignalingSpecWire::Direct { remote_subnets, .. } = &mut signaling {
        remote_subnets.push("127.0.0.2/32".into());
    }
    let listener_job = accepted_job(
        listener_daemon
            .call(IpcRequest::LocalListen {
                job: local_listen(&lab.listener_dir, signaling, target_port),
            })
            .await,
    );
    let listener_status = listener_daemon
        .wait_job(&listener_job, |job| job.signaling_endpoint.is_some())
        .await;
    let addr: SocketAddr = listener_status.signaling_endpoint.unwrap().parse().unwrap();

    let connect = local_connect(
        &lab.connector_dir,
        direct_signal(
            false,
            None,
            Some(addr.to_string()),
            Some("lo"),
            &lab.connector_dir,
            true,
        ),
        Some(format!("127.0.0.1:{}", free_port())),
    );
    let _ = accepted_job(
        connector_daemon
            .call(IpcRequest::LocalConnect { job: connect })
            .await,
    );
    // The listener rejects the loopback candidate outside its configured
    // remote subnet and records LOCAL_POLICY_VIOLATION while staying available.
    let rejected = listener_daemon
        .wait_job(&listener_job, |job| {
            job.last_error_code.as_deref() == Some("LOCAL_POLICY_VIOLATION")
        })
        .await;
    assert_eq!(rejected.state, "listening");
    assert_eq!(rejected.sessions, Some(0));

    listener_daemon
        .call(IpcRequest::Stop {
            selector: StopSelectorWire::Name { name: "foo".into() },
        })
        .await
        .expect("stop listener");
    listener_daemon.shutdown().await;
    connector_daemon.shutdown().await;
    target_cancel.cancel();
    let _ = target_task.await;
}
