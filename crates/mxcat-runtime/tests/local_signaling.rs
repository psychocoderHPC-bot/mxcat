// SPDX-FileCopyrightText: 2026 mxcat contributors
// SPDX-License-Identifier: MPL-2.0

#![cfg(feature = "local-signaling")]
#![cfg_attr(not(feature = "webrtc-backend"), allow(dead_code, unused_imports))]

mod common;
mod engine_common;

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

#[cfg(target_os = "linux")]
use std::net::Ipv4Addr;
use std::net::SocketAddr;
use std::sync::Arc;
#[cfg(target_os = "linux")]
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use mxcat_runtime::{
    DaemonConfig, FEATURE_FORWARDING_V1, FEATURE_LOCAL_SIGNALING_V1, IcePolicyWire, IpFamilyWire,
    IpcClient, IpcError, IpcEvent, IpcRequest, IpcResponse, IpcResult, JobInfo, ListenerModeWire,
    LocalConnectRequest, LocalListenRequest, LocalSignalingSpecWire, ResponseFrame, RuntimeEngine,
    ServerFrame, StopSelectorWire, TurnModeWire, write_frame_body,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UnixStream};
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
    _test_loopback: bool,
) -> LocalSignalingSpecWire {
    LocalSignalingSpecWire::Direct {
        signal_bind: bind,
        peer,
        ice_interface: ice_interface.map(str::to_owned),
        identity_dir: identity_dir.to_string_lossy().into_owned(),
        startup_timeout_ms: if listener { None } else { Some(30_000) },
        local_subnets: Vec::new(),
        remote_subnets: Vec::new(),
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

fn local_listen_with_timing(
    signaling: LocalSignalingSpecWire,
    target_port: u16,
    heartbeat_ms: u64,
    timeout_ms: u64,
    handshake_timeout_ms: u64,
) -> LocalListenRequest {
    let mut request = local_listen(std::path::Path::new("."), signaling, target_port);
    request.heartbeat_ms = heartbeat_ms;
    request.timeout_ms = timeout_ms;
    request.handshake_timeout_ms = handshake_timeout_ms;
    request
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
    engine_common::allocate_loopback_port()
}

#[cfg(target_os = "linux")]
static MDNS_TEST_SERIAL: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

#[cfg(target_os = "linux")]
fn mdns_available_interface() -> Option<(String, Ipv4Addr)> {
    let mut interfaces: Vec<String> = std::fs::read_dir("/sys/class/net")
        .ok()?
        .filter_map(|entry| entry.ok())
        .filter_map(|entry| entry.file_name().into_string().ok())
        .collect();
    interfaces.sort();
    for name in interfaces {
        if let Ok(ip) = mxcat_local::interface_ipv4(&name) {
            return Some((name, ip));
        }
    }
    None
}

#[cfg(target_os = "linux")]
fn mdns_test_interface() -> (String, Ipv4Addr) {
    mdns_available_interface()
        .expect("no multicast-capable private IPv4 interface is available for mDNS fixture")
}

#[cfg(target_os = "linux")]
fn subnet24(ip: Ipv4Addr) -> String {
    let octets = ip.octets();
    format!("{}.{}.{}.0/24", octets[0], octets[1], octets[2])
}

#[cfg(target_os = "linux")]
fn mdns_spec(
    interface: &str,
    ice_interface: Option<&str>,
    signaling_port: Option<u16>,
    identity_dir: &std::path::Path,
    startup_timeout_ms: Option<u64>,
    lab_subnet: Option<String>,
) -> LocalSignalingSpecWire {
    LocalSignalingSpecWire::Mdns {
        signal_interface: interface.to_owned(),
        signal_port: signaling_port,
        ice_interface: ice_interface.map(str::to_owned),
        identity_dir: identity_dir.to_string_lossy().into_owned(),
        startup_timeout_ms,
        lab_subnet,
        local_subnets: Vec::new(),
        remote_subnets: Vec::new(),
    }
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

fn write_local_vault_artifacts(paths: &mxcat_runtime::ProfilePaths) {
    use std::os::unix::fs::PermissionsExt;
    let root = paths.profile_state_dir.join("totp");
    std::fs::create_dir_all(&root).expect("totp vault dir");
    std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o700))
        .expect("vault dir mode");
    for (name, content) in [
        (
            "totp.vault",
            serde_json::json!({
                "schema_version": 1,
                "namespace": "totp",
                "generation": 1,
                "aead": "xchacha20poly1305",
                "nonce": "",
                "ciphertext": ""
            }),
        ),
        (
            "totp.vault.meta",
            serde_json::json!({
                "schema_version": 1,
                "artifact": "totp",
                "generation": 1
            }),
        ),
    ] {
        let path = root.join(name);
        std::fs::write(
            &path,
            serde_json::to_vec(&content).expect("vault artifact JSON"),
        )
        .expect("write vault artifact");
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600))
            .expect("vault file mode");
    }
}

fn write_totp_binding_metadata(paths: &mxcat_runtime::ProfilePaths, service: &str) {
    use std::os::unix::fs::PermissionsExt;
    let anchor_root = paths.config_path.parent().expect("config root");
    let dir = anchor_root.join("totp-anchors");
    std::fs::create_dir_all(&dir).expect("anchor dir");
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).expect("anchor mode");
    let marker = serde_json::json!({"schema_version": 1, "services": [service]});
    let marker_path = dir.join(format!("{}.bindings", paths.profile));
    std::fs::write(
        &marker_path,
        serde_json::to_vec(&marker).expect("marker json"),
    )
    .expect("marker write");
    std::fs::set_permissions(&marker_path, std::fs::Permissions::from_mode(0o600))
        .expect("marker mode");
    let anchor = serde_json::json!({
        "schema_version": 1,
        "installation_id": "0123456789abcdef0123456789abcdef",
        "data_generation": 1,
        "wrapped_generation": 0,
        "proof": {}
    });
    let anchor_path = dir.join(format!("{}.anchor", paths.profile));
    std::fs::write(
        &anchor_path,
        serde_json::to_vec(&anchor).expect("anchor json"),
    )
    .expect("anchor write");
    std::fs::set_permissions(&anchor_path, std::fs::Permissions::from_mode(0o600))
        .expect("anchor mode");
}

struct DaemonHandle {
    client: IpcClient,
    cancel: CancellationToken,
    task: JoinHandle<Result<mxcat_runtime::DaemonExitReport, mxcat_runtime::DaemonError>>,
}

impl DaemonHandle {
    async fn start(env: &common::TestEnv, profile: &str) -> Self {
        Self::start_with_harness(env, profile, true).await
    }

    async fn start_production(env: &common::TestEnv, profile: &str) -> Self {
        Self::start_with_harness(env, profile, false).await
    }

    async fn start_with_harness(env: &common::TestEnv, profile: &str, harness: bool) -> Self {
        let paths = env.paths(profile);
        Self::start_with_store(env, profile, env.store(&paths), harness).await
    }

    async fn start_with_store(
        env: &common::TestEnv,
        profile: &str,
        store: Arc<dyn mxcat_runtime::StateStore>,
        harness: bool,
    ) -> Self {
        let paths = env.paths(profile);
        let engine = Arc::new(RuntimeEngine::production());
        let config = DaemonConfig::new(paths.clone())
            .expect("daemon config")
            .with_local_test_harness(harness);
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
        let _ = self.shutdown_report().await;
    }

    async fn shutdown_report(self) -> Option<mxcat_runtime::DaemonExitReport> {
        self.cancel.cancel();
        match tokio::time::timeout(Duration::from_secs(3), self.task).await {
            Ok(Ok(Ok(report))) => Some(report),
            _ => None,
        }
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
        for _ in 0..3000 {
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

fn runtime_grant_frame(auth_method: Option<mxcat_local::LocalAuthMethod>) -> serde_json::Value {
    let service = mxcat_protocol::ServiceName::new("foo").expect("service");
    let mut grant = mxcat_local::Envelope::new(mxcat_local::EnvelopeKind::Grant, service)
        .expect("grant envelope");
    grant.request_id = Some(
        mxcat_protocol::RequestId::new("11111111111111111111111111111111").expect("request id"),
    );
    grant.instance = Some(mxcat_local::fresh_instance_id().expect("instance id"));
    grant.attempt = Some(mxcat_local::fresh_attempt_id().expect("attempt id"));
    grant.session = Some(mxcat_local::fresh_session_id().expect("session id"));
    grant.auth_method = auth_method;
    grant.handshake_limit_ms = Some(mxcat_protocol::DurationMs::from_millis(30_000));
    grant.heartbeat_ms = Some(mxcat_protocol::DurationMs::from_millis(20_000));
    grant.lease_timeout_ms = Some(mxcat_protocol::DurationMs::from_millis(120_000));
    serde_json::to_value(&grant).expect("grant json")
}

async fn spawn_method_scripted_server(
    lab: &lab::Lab,
    foreign_method: &'static str,
) -> (SocketAddr, JoinHandle<()>) {
    let identity = mxcat_local::Identity::load(&lab.listener_dir).expect("listener identity");
    let acceptor = mxcat_local::tls::build_server_tls(&identity).expect("server tls");
    let names = vec![lab.connector_san.clone()];
    let raw = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind scripted");
    let address = raw.local_addr().expect("scripted addr");
    let handle = tokio::spawn(async move {
        let (tcp, _) = raw.accept().await.expect("accept connector");
        let (mut stream, _) = mxcat_local::tls::accept_tls(&acceptor, tcp, &names)
            .await
            .expect("accept tls");
        let payload = mxcat_local::read_frame(&mut stream)
            .await
            .expect("discover frame");
        let discover = mxcat_local::decode_envelope(&payload).expect("discover envelope");
        assert_eq!(discover.kind, mxcat_local::EnvelopeKind::Discover);
        let service = discover.service.clone();
        let mut offer =
            mxcat_local::Envelope::new(mxcat_local::EnvelopeKind::Offer, service.clone())
                .expect("offer envelope");
        offer.request_id = Some(mxcat_protocol::RequestId::from(discover.id.clone()));
        offer.instance = Some(mxcat_local::fresh_instance_id().expect("offer instance"));
        offer.port = Some(mxcat_protocol::Port::new(18080).expect("offer port"));
        offer.mode = Some(mxcat_protocol::ServiceMode::Exclusive);
        offer.availability = Some(mxcat_protocol::Availability::Available);
        let offer_bytes = mxcat_local::encode_envelope(&offer).expect("offer bytes");
        mxcat_local::write_frame(&mut stream, &offer_bytes)
            .await
            .expect("offer frame");
        let payload = mxcat_local::read_frame(&mut stream)
            .await
            .expect("reserve frame");
        let reserve = mxcat_local::decode_envelope(&payload).expect("reserve envelope");
        assert_eq!(reserve.kind, mxcat_local::EnvelopeKind::Reserve);
        let mut grant = mxcat_local::Envelope::new(mxcat_local::EnvelopeKind::Grant, service)
            .expect("grant envelope");
        grant.request_id = Some(mxcat_protocol::RequestId::from(reserve.id.clone()));
        grant.instance = reserve.instance.clone();
        grant.attempt = reserve.attempt.clone();
        grant.session = Some(mxcat_local::fresh_session_id().expect("grant session"));
        grant.auth_method = Some(mxcat_local::LocalAuthMethod::CertificateV1);
        grant.handshake_limit_ms = Some(mxcat_protocol::DurationMs::from_millis(30_000));
        grant.heartbeat_ms = Some(mxcat_protocol::DurationMs::from_millis(20_000));
        grant.lease_timeout_ms = Some(mxcat_protocol::DurationMs::from_millis(120_000));
        let mut value = serde_json::to_value(&grant).expect("grant json");
        value["auth_method"] = serde_json::Value::String(foreign_method.to_owned());
        mxcat_local::write_frame(
            &mut stream,
            serde_json::to_string(&value).unwrap().as_bytes(),
        )
        .await
        .expect("bad grant frame");
        let _ = stream.shutdown().await;
    });
    (address, handle)
}

#[derive(Clone, Copy)]
enum ScriptedConnectOutcome {
    PeerReset,
    MalformedFrame,
}

async fn spawn_connect_scripted_server(
    lab: &lab::Lab,
    outcome: ScriptedConnectOutcome,
) -> (SocketAddr, JoinHandle<()>) {
    let identity = mxcat_local::Identity::load(&lab.listener_dir).expect("listener identity");
    let acceptor = mxcat_local::tls::build_server_tls(&identity).expect("server tls");
    let names = vec![lab.connector_san.clone()];
    let raw = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind scripted");
    let address = raw.local_addr().expect("scripted addr");
    let handle = tokio::spawn(async move {
        let (tcp, _) = raw.accept().await.expect("accept connector");
        if matches!(outcome, ScriptedConnectOutcome::PeerReset) {
            let linger = nix::libc::linger {
                l_onoff: 1,
                l_linger: 0,
            };
            nix::sys::socket::setsockopt(&tcp, nix::sys::socket::sockopt::Linger, &linger)
                .expect("set SO_LINGER abortive close");
        }
        let (mut stream, _) = mxcat_local::tls::accept_tls(&acceptor, tcp, &names)
            .await
            .expect("accept tls");
        let payload = mxcat_local::read_frame(&mut stream)
            .await
            .expect("discover frame");
        let discover = mxcat_local::decode_envelope(&payload).expect("discover envelope");
        assert_eq!(discover.kind, mxcat_local::EnvelopeKind::Discover);
        let service = discover.service.clone();
        match outcome {
            ScriptedConnectOutcome::MalformedFrame => {
                // Valid length prefix with invalid UTF-8: real frame corruption.
                mxcat_local::write_frame(&mut stream, &[0xff, 0xfe])
                    .await
                    .expect("malformed frame");
                let _ = stream.shutdown().await;
            }
            ScriptedConnectOutcome::PeerReset => {
                let mut offer =
                    mxcat_local::Envelope::new(mxcat_local::EnvelopeKind::Offer, service.clone())
                        .expect("offer envelope");
                offer.request_id = Some(mxcat_protocol::RequestId::from(discover.id.clone()));
                offer.instance = Some(mxcat_local::fresh_instance_id().expect("offer instance"));
                offer.port = Some(mxcat_protocol::Port::new(18080).expect("offer port"));
                offer.mode = Some(mxcat_protocol::ServiceMode::Exclusive);
                offer.availability = Some(mxcat_protocol::Availability::Available);
                let offer_bytes = mxcat_local::encode_envelope(&offer).expect("offer bytes");
                mxcat_local::write_frame(&mut stream, &offer_bytes)
                    .await
                    .expect("offer frame");
                let payload = mxcat_local::read_frame(&mut stream)
                    .await
                    .expect("reserve frame");
                let reserve = mxcat_local::decode_envelope(&payload).expect("reserve envelope");
                assert_eq!(reserve.kind, mxcat_local::EnvelopeKind::Reserve);
                let mut grant =
                    mxcat_local::Envelope::new(mxcat_local::EnvelopeKind::Grant, service)
                        .expect("grant envelope");
                grant.request_id = Some(mxcat_protocol::RequestId::from(reserve.id.clone()));
                grant.instance = reserve.instance.clone();
                grant.attempt = reserve.attempt.clone();
                grant.session = Some(mxcat_local::fresh_session_id().expect("grant session"));
                grant.auth_method = Some(mxcat_local::LocalAuthMethod::CertificateV1);
                grant.handshake_limit_ms = Some(mxcat_protocol::DurationMs::from_millis(30_000));
                grant.heartbeat_ms = Some(mxcat_protocol::DurationMs::from_millis(20_000));
                grant.lease_timeout_ms = Some(mxcat_protocol::DurationMs::from_millis(120_000));
                let grant_bytes = mxcat_local::encode_envelope(&grant).expect("grant bytes");
                mxcat_local::write_frame(&mut stream, &grant_bytes)
                    .await
                    .expect("grant frame");
                // Wait until the connector has left the grant handshake and is
                // using the established session, then reset the TCP stream.
                let _ = mxcat_local::read_frame(&mut stream)
                    .await
                    .expect("post-grant signaling frame");
                drop(stream);
            }
        }
    });
    (address, handle)
}

#[cfg(feature = "webrtc-backend")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn runtime_grant_frame_uses_local_mtls_v1_and_rejects_foreign_methods() {
    let lab = lab::Lab::new();
    let env = common::TestEnv::new();
    let (target_port, target_cancel, target_task) = spawn_echo_target().await;

    // Positive: full runtime listener emits the exact local-mtls-v1 Grant frame.
    let mut listener_daemon = DaemonHandle::start(&env, "local-grant-listener").await;
    let listen = local_listen(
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
            .call(IpcRequest::LocalListen { job: listen })
            .await,
    );
    let status = listener_daemon
        .wait_job(&listener_job, |job| job.signaling_endpoint.is_some())
        .await;
    let addr: SocketAddr = status.signaling_endpoint.unwrap().parse().unwrap();

    let identity = mxcat_local::Identity::load(&lab.connector_dir).expect("connector identity");
    let (connector, server_name, expected) =
        mxcat_local::tls::build_client_tls(&identity).expect("client tls");
    let tcp = TcpStream::connect(addr).await.expect("raw connect");
    let (stream, peer) = mxcat_local::tls::connect_tls(&connector, &server_name, &expected, tcp)
        .await
        .expect("raw tls");
    let mut channel = mxcat_local::SignalChannel::new(stream, peer).expect("signal channel");
    let service = mxcat_protocol::ServiceName::new("foo").expect("service");
    let discover = mxcat_local::Envelope::discover(service.clone()).expect("discover");
    channel.send(&discover).await.expect("send discover");
    let offer = channel.recv().await.expect("recv offer");
    assert_eq!(offer.kind, mxcat_local::EnvelopeKind::Offer);
    let mut reserve =
        mxcat_local::Envelope::new(mxcat_local::EnvelopeKind::Reserve, service).expect("reserve");
    reserve.request_id = Some(mxcat_protocol::RequestId::from(offer.id.clone()));
    reserve.instance = offer.instance.clone();
    reserve.attempt = Some(mxcat_local::fresh_attempt_id().expect("attempt"));
    channel.send(&reserve).await.expect("send reserve");
    let grant = channel.recv().await.expect("recv grant");
    assert_eq!(grant.kind, mxcat_local::EnvelopeKind::Grant);
    assert_eq!(
        grant.auth_method,
        Some(mxcat_local::LocalAuthMethod::CertificateV1)
    );
    assert_eq!(
        serde_json::to_value(&grant).unwrap()["auth_method"],
        "local-mtls-v1"
    );
    assert_eq!(
        mxcat_local::LocalAuthMethod::CertificateV1.as_str(),
        "local-mtls-v1"
    );
    drop(channel);
    let _ = listener_daemon
        .call(IpcRequest::Stop {
            selector: StopSelectorWire::Name { name: "foo".into() },
        })
        .await;
    listener_daemon.shutdown().await;

    // Negative: a full runtime connector rejects device-v1 and totp-v1 Grants.
    let mut client_daemon = DaemonHandle::start(&env, "local-grant-connector").await;
    let valid = runtime_grant_frame(Some(mxcat_local::LocalAuthMethod::CertificateV1));
    assert_eq!(valid["auth_method"], "local-mtls-v1");
    for foreign in ["device-v1", "totp-v1"] {
        assert!(mxcat_local::LocalAuthMethod::parse(foreign).is_err());
        let (bad_addr, server_task) = spawn_method_scripted_server(&lab, foreign).await;
        let connect = local_connect(
            &lab.connector_dir,
            direct_signal(
                false,
                None,
                Some(bad_addr.to_string()),
                Some("lo"),
                &lab.connector_dir,
                true,
            ),
            Some(format!("127.0.0.1:{}", free_port())),
        );
        let _ = accepted_job(
            client_daemon
                .call(IpcRequest::LocalConnect { job: connect })
                .await,
        );
        let error = wait_ended_error(&mut client_daemon.client, Duration::from_secs(5)).await;
        assert_eq!(error.code, "PROTOCOL_ERROR", "{foreign}: {error:?}");
        let _ = tokio::time::timeout(Duration::from_secs(2), server_task).await;
    }
    client_daemon.shutdown().await;
    target_cancel.cancel();
    let _ = target_task.await;
}

#[cfg(feature = "webrtc-backend")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn local_connect_peer_reset_is_negotiation_and_malformed_frame_is_protocol() {
    let lab = lab::Lab::new();
    let env = common::TestEnv::new();
    let mut daemon = DaemonHandle::start(&env, "local-reset-vs-malformed").await;

    // A peer reset after grant closes the established signaling stream with
    // ConnectionReset/UnexpectedEof; that is a closed peer, not frame
    // corruption, and must map to NEGOTIATION_FAILED.
    let (reset_addr, reset_server) =
        spawn_connect_scripted_server(&lab, ScriptedConnectOutcome::PeerReset).await;
    let reset_connect = local_connect(
        &lab.connector_dir,
        direct_signal(
            false,
            None,
            Some(reset_addr.to_string()),
            Some("lo"),
            &lab.connector_dir,
            true,
        ),
        Some(format!("127.0.0.1:{}", free_port())),
    );
    let _reset_job = accepted_job(
        daemon
            .call(IpcRequest::LocalConnect { job: reset_connect })
            .await,
    );
    let error = wait_ended_error(&mut daemon.client, Duration::from_secs(5)).await;
    assert_eq!(error.code, "NEGOTIATION_FAILED", "peer reset: {error:?}");
    assert!(
        error.message.contains("connection closed"),
        "peer reset message: {}",
        error.message
    );
    let _ = tokio::time::timeout(Duration::from_secs(2), reset_server)
        .await
        .expect("reset scripted server done");

    // A malformed frame is real frame corruption and must stay PROTOCOL_ERROR.
    let (malformed_addr, malformed_server) =
        spawn_connect_scripted_server(&lab, ScriptedConnectOutcome::MalformedFrame).await;
    let malformed_connect = local_connect(
        &lab.connector_dir,
        direct_signal(
            false,
            None,
            Some(malformed_addr.to_string()),
            Some("lo"),
            &lab.connector_dir,
            true,
        ),
        Some(format!("127.0.0.1:{}", free_port())),
    );
    let _malformed_job = accepted_job(
        daemon
            .call(IpcRequest::LocalConnect {
                job: malformed_connect,
            })
            .await,
    );
    let error = wait_ended_error(&mut daemon.client, Duration::from_secs(5)).await;
    assert_eq!(error.code, "PROTOCOL_ERROR", "malformed frame: {error:?}");
    let _ = tokio::time::timeout(Duration::from_secs(2), malformed_server)
        .await
        .expect("malformed scripted server done");

    daemon.shutdown().await;
}

#[cfg(feature = "webrtc-backend")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn active_local_session_bound_cancel_transitions_cleanly_without_negotiation_failure() {
    let lab = lab::Lab::new();
    let env = common::TestEnv::new();
    let (target_port, target_cancel, target_task) = spawn_echo_target().await;
    let mut listener_daemon = DaemonHandle::start(&env, "local-cancel-listener").await;
    let mut connector_daemon = DaemonHandle::start(&env, "local-cancel-connector").await;

    let listener_job = accepted_job(
        listener_daemon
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
    let listener_status = listener_daemon
        .wait_job(&listener_job, |job| job.signaling_endpoint.is_some())
        .await;
    let listener_addr: SocketAddr = listener_status
        .signaling_endpoint
        .expect("listener signaling endpoint")
        .parse()
        .expect("listener signaling address");

    // Terminate both TLS legs on loopback so the test can inject a valid
    // session-bound cancel envelope into the otherwise opaque active session.
    let listener_identity =
        mxcat_local::Identity::load(&lab.listener_dir).expect("listener identity");
    let acceptor = mxcat_local::tls::build_server_tls(&listener_identity).expect("server tls");
    let connector_identity =
        mxcat_local::Identity::load(&lab.connector_dir).expect("connector identity");
    let (client_tls, server_name, expected_listener) =
        mxcat_local::tls::build_client_tls(&connector_identity).expect("client tls");
    let connector_names = vec![lab.connector_san.clone()];
    let proxy_listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind signaling relay");
    let proxy_addr = proxy_listener.local_addr().expect("relay address");
    let (inject_tx, mut inject_rx) = tokio::sync::mpsc::channel::<()>(1);
    let proxy = tokio::spawn(async move {
        let (tcp, _) = proxy_listener.accept().await.map_err(|e| e.to_string())?;
        let (connector_stream, _) = mxcat_local::tls::accept_tls(&acceptor, tcp, &connector_names)
            .await
            .map_err(|e| e.to_string())?;
        let listener_tcp = TcpStream::connect(listener_addr)
            .await
            .map_err(|e| e.to_string())?;
        let (listener_stream, _) = mxcat_local::tls::connect_tls(
            &client_tls,
            &server_name,
            &expected_listener,
            listener_tcp,
        )
        .await
        .map_err(|e| e.to_string())?;
        let (mut connector_read, mut connector_write) = tokio::io::split(connector_stream);
        let (mut listener_read, mut listener_write) = tokio::io::split(listener_stream);
        let mut binding: Option<(mxcat_protocol::ServiceName, mxcat_protocol::AttemptId)> = None;
        let mut injected = false;
        loop {
            tokio::select! {
                biased;
                trigger = inject_rx.recv(), if !injected => {
                    if trigger.is_none() {
                        return Ok(());
                    }
                    let (service, attempt) = binding.clone().ok_or_else(|| {
                        "relay observed no session attempt binding".to_owned()
                    })?;
                    let mut cancel =
                        mxcat_local::Envelope::new(mxcat_local::EnvelopeKind::Cancel, service)
                            .map_err(|e| e.to_string())?;
                    cancel.attempt = Some(attempt);
                    let payload =
                        mxcat_local::encode_envelope(&cancel).map_err(|e| e.to_string())?;
                    mxcat_local::write_frame(&mut connector_write, &payload)
                        .await
                        .map_err(|e| e.to_string())?;
                    mxcat_local::write_frame(&mut listener_write, &payload)
                        .await
                        .map_err(|e| e.to_string())?;
                    injected = true;
                }
                payload = mxcat_local::read_frame(&mut connector_read) => {
                    let payload = match payload {
                        Ok(payload) => payload,
                        Err(mxcat_local::FrameError::UnexpectedEof) => return Ok(()),
                        Err(error) => return Err(error.to_string()),
                    };
                    let envelope =
                        mxcat_local::decode_envelope(&payload).map_err(|e| e.to_string())?;
                    if let Some(attempt) = &envelope.attempt {
                        binding = Some((envelope.service.clone(), attempt.clone()));
                    }
                    mxcat_local::write_frame(&mut listener_write, &payload)
                        .await
                        .map_err(|e| e.to_string())?;
                }
                payload = mxcat_local::read_frame(&mut listener_read) => {
                    let payload = match payload {
                        Ok(payload) => payload,
                        Err(mxcat_local::FrameError::UnexpectedEof) => return Ok(()),
                        Err(error) => return Err(error.to_string()),
                    };
                    let envelope =
                        mxcat_local::decode_envelope(&payload).map_err(|e| e.to_string())?;
                    if let Some(attempt) = &envelope.attempt {
                        binding = Some((envelope.service.clone(), attempt.clone()));
                    }
                    mxcat_local::write_frame(&mut connector_write, &payload)
                        .await
                        .map_err(|e| e.to_string())?;
                }
            }
        }
    });

    let connect = local_connect(
        &lab.connector_dir,
        direct_signal(
            false,
            None,
            Some(proxy_addr.to_string()),
            Some("lo"),
            &lab.connector_dir,
            true,
        ),
        Some(format!("127.0.0.1:{}", free_port())),
    );
    let connector_job = accepted_job(
        connector_daemon
            .call(IpcRequest::LocalConnect { job: connect })
            .await,
    );
    connector_daemon
        .wait_job(&connector_job, |job| job.state == "active")
        .await;
    listener_daemon
        .wait_job(&listener_job, |job| {
            job.state == "active" && job.sessions == Some(1)
        })
        .await;

    inject_tx
        .send(())
        .await
        .expect("trigger bound cancel injection");
    let connector_end = tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            match connector_daemon
                .client
                .next_event()
                .await
                .expect("connector event")
            {
                IpcEvent::JobEnded { job, error, .. } if job == connector_job => break error,
                _ => {}
            }
        }
    })
    .await
    .expect("connector job did not end after bound cancel");
    assert!(
        connector_end.is_none(),
        "bound cancel must end the connector job cleanly: {connector_end:?}"
    );

    let listener_after = tokio::time::timeout(
        Duration::from_secs(5),
        listener_daemon.wait_job(&listener_job, |job| {
            job.state == "listening" && job.sessions == Some(0) && job.accepted == Some(1)
        }),
    )
    .await
    .expect("listener did not return to listening after bound cancel");
    assert_ne!(
        listener_after.last_error_code.as_deref(),
        Some("NEGOTIATION_FAILED"),
        "bound cancel produced a spurious negotiation failure"
    );

    // Exclusive capacity release: after the cancelled session cleanup, a
    // fresh authenticated probe must observe Available and obtain a Grant.
    let probe_identity =
        mxcat_local::Identity::load(&lab.connector_dir).expect("probe connector identity");
    let (probe_tls, probe_server_name, probe_expected) =
        mxcat_local::tls::build_client_tls(&probe_identity).expect("probe client tls");
    let probe_tcp = TcpStream::connect(listener_addr)
        .await
        .expect("capacity probe connect");
    let (probe_stream, probe_peer) =
        mxcat_local::tls::connect_tls(&probe_tls, &probe_server_name, &probe_expected, probe_tcp)
            .await
            .expect("capacity probe tls");
    let mut probe =
        mxcat_local::SignalChannel::new(probe_stream, probe_peer).expect("probe signal channel");
    let probe_service = mxcat_protocol::ServiceName::new("foo").expect("probe service");
    let probe_discover =
        mxcat_local::Envelope::discover(probe_service.clone()).expect("probe discover");
    probe
        .send(&probe_discover)
        .await
        .expect("probe send discover");
    let probe_offer = probe.recv().await.expect("probe recv offer");
    assert_eq!(
        probe_offer.availability,
        Some(mxcat_protocol::Availability::Available),
        "cancelled listener session must release exclusive capacity"
    );
    let mut probe_reserve =
        mxcat_local::Envelope::new(mxcat_local::EnvelopeKind::Reserve, probe_service)
            .expect("probe reserve");
    probe_reserve.request_id = Some(mxcat_protocol::RequestId::from(probe_offer.id.clone()));
    probe_reserve.instance = probe_offer.instance.clone();
    probe_reserve.attempt = Some(mxcat_local::fresh_attempt_id().expect("probe attempt"));
    probe
        .send(&probe_reserve)
        .await
        .expect("probe send reserve");
    let probe_grant = probe.recv().await.expect("probe recv grant");
    assert_eq!(
        probe_grant.kind,
        mxcat_local::EnvelopeKind::Grant,
        "released capacity must admit a new exclusive session"
    );
    drop(probe);

    listener_daemon
        .call(IpcRequest::Stop {
            selector: StopSelectorWire::Name { name: "foo".into() },
        })
        .await
        .expect("stop listener");
    listener_daemon.wait_job_gone(&listener_job).await;
    proxy.abort();
    let _ = proxy.await;
    listener_daemon.shutdown().await;
    connector_daemon.shutdown().await;
    target_cancel.cancel();
    let _ = target_task.await;
}

#[cfg(feature = "webrtc-backend")]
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
            assert_eq!(services[0].principal_kind.as_deref(), Some("local"));
            let expected_fingerprint = mxcat_local::Identity::load(&lab.listener_dir)
                .expect("listener identity")
                .fingerprint()
                .to_hex();
            assert_eq!(
                services[0].principal_fingerprint.as_deref(),
                Some(expected_fingerprint.as_str())
            );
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
    assert!(matches!(
        connector_status.selected_pair_remote_type.as_deref(),
        Some("host" | "prflx")
    ));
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
    assert!(matches!(
        listener_active.selected_pair_remote_type.as_deref(),
        Some("host" | "prflx")
    ));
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
    #[cfg(feature = "webrtc-backend")]
    {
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
    }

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
    };
    let error = daemon
        .call(IpcRequest::LocalDiscover {
            name: "foo".into(),
            signaling: mdns.clone(),
        })
        .await
        .expect_err("loopback mDNS interface must fail closed");
    #[cfg(target_os = "linux")]
    {
        assert_eq!(error.code, "LOCAL_POLICY_UNSUPPORTED");
        assert!(error.message.contains("direct") || error.message.contains("interface"));
    }
    #[cfg(not(target_os = "linux"))]
    {
        assert_eq!(error.code, "LOCAL_SIGNALING_UNSUPPORTED");
        assert!(error.message.contains("Linux"));
    }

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
    let recovery = error.recovery.as_deref().unwrap_or_default();
    assert!(
        recovery.contains("local-mtls-v1"),
        "local TOTP IPC recovery must mention local-mtls-v1: {recovery}"
    );

    let mapped =
        mxcat_runtime::EngineError::AuthUnsupported("local TOTP rejected".into()).to_ipc_error();
    assert_eq!(mapped.code, "AUTH_UNSUPPORTED");
    let mapped_recovery = mapped.recovery.as_deref().unwrap_or_default();
    assert!(
        mapped_recovery.contains("local-mtls-v1"),
        "engine AuthUnsupported recovery must mention local-mtls-v1: {mapped_recovery}"
    );

    daemon.shutdown().await;
}

#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn mdns_lab_subnet_outside_signal_interface_rejected_before_browse() {
    let Some((interface, interface_ip)) = mdns_available_interface() else {
        return;
    };
    let lab = lab::Lab::new();
    let env = common::TestEnv::new();
    let mut daemon = DaemonHandle::start_production(&env, "mdns-subnet-outside").await;
    let octets = interface_ip.octets();
    let outside_subnet = if octets[0] == 10 && octets[1] == 99 {
        "10.98.0.0/24".to_owned()
    } else {
        "10.99.0.0/24".to_owned()
    };
    let error = daemon
        .call(IpcRequest::LocalDiscover {
            name: "foo".into(),
            signaling: mdns_spec(
                &interface,
                None,
                None,
                &lab.connector_dir,
                Some(1_000),
                Some(outside_subnet),
            ),
        })
        .await
        .expect_err("lab subnet outside signal interface must be rejected");
    assert_eq!(error.code, "LOCAL_POLICY_UNSUPPORTED", "{error:?}");
    assert!(error.message.contains("does not contain"), "{error:?}");
    daemon.shutdown().await;
}

#[cfg(feature = "webrtc-backend")]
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
    let config = DaemonConfig::new(locked_paths.clone())
        .expect("config")
        .with_local_test_harness(true);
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

    // Stop the connector while the listener is still alive; stopping the
    // listener first can tear down the active session and let the connector
    // job finish and leave the registry before a Stop(Job) request arrives.
    connector_daemon
        .call(IpcRequest::Stop {
            selector: StopSelectorWire::Job {
                job: connector_job.clone(),
            },
        })
        .await
        .expect("stop locked connector");
    connector_daemon.wait_job_gone(&connector_job).await;
    listener_client
        .call(IpcRequest::Stop {
            selector: StopSelectorWire::Name { name: "foo".into() },
        })
        .await
        .expect("stop locked listener");
    connector_daemon.shutdown().await;
    cancel.cancel();
    let _ = tokio::time::timeout(Duration::from_secs(3), daemon_task).await;
    target_cancel.cancel();
    let _ = target_task.await;
}

#[cfg(feature = "webrtc-backend")]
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
    assert_eq!(rejected.accepted, Some(0));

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

#[cfg(feature = "webrtc-backend")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn production_daemon_rejects_test_harness_fields_loopback_policy_and_port_zero() {
    let lab = lab::Lab::new();
    let env = common::TestEnv::new();
    let (target_port, target_cancel, target_task) = spawn_echo_target().await;
    let mut daemon = DaemonHandle::start_production(&env, "local-production-policy").await;
    let paths = env.paths("local-production-policy");

    // A raw production IPC frame carrying client-controlled test harness fields
    // is rejected as an unknown/malformed frame.
    let mut job = local_listen(
        &lab.listener_dir,
        direct_signal(
            true,
            Some("127.0.0.1:0".into()),
            None,
            Some("lo"),
            &lab.listener_dir,
            false,
        ),
        target_port,
    );
    job.heartbeat_ms = 20_000;
    let mut request = serde_json::to_value(IpcRequest::LocalListen { job }).expect("request json");
    let signaling = request
        .get_mut("job")
        .and_then(|job| job.get_mut("signaling"))
        .expect("signaling object");
    signaling["test_loopback"] = serde_json::Value::Bool(true);
    signaling["test_harness"] = serde_json::Value::Bool(true);
    let frame = serde_json::json!({
        "protocol": 1,
        "id": "req-test-fields",
        "required_features": [FEATURE_FORWARDING_V1, FEATURE_LOCAL_SIGNALING_V1],
        "request": request,
    });
    let mut raw = UnixStream::connect(&paths.socket_path)
        .await
        .expect("raw connect");
    write_frame_body(&mut raw, &serde_json::to_vec(&frame).expect("frame json"))
        .await
        .expect("write raw frame");
    let mut raw_client = IpcClient::from_stream(raw);
    match raw_client
        .recv_server_frame()
        .await
        .expect("malformed response")
    {
        ServerFrame::Response(ResponseFrame {
            response: IpcResponse::Error { error },
            ..
        }) => assert_eq!(error.code, "MALFORMED_FRAME"),
        other => panic!("expected malformed frame error, got {other:?}"),
    }

    // Port zero is rejected by production validation (no client opt-in).
    let port_zero = local_listen(
        &lab.listener_dir,
        direct_signal(
            true,
            Some("127.0.0.1:0".into()),
            None,
            Some("lo"),
            &lab.listener_dir,
            false,
        ),
        target_port,
    );
    let error = daemon
        .call(IpcRequest::LocalListen { job: port_zero })
        .await
        .expect_err("production port zero must fail");
    assert_eq!(error.code, "INVALID_SPEC");
    assert!(error.message.contains("port 0"));

    // A nonzero loopback bind is accepted by syntax validation, then the runtime
    // rejects the loopback ICE interface without binding or testing loopback RTC.
    let loopback = local_listen(
        &lab.listener_dir,
        direct_signal(
            true,
            Some("127.0.0.1:19000".into()),
            None,
            Some("lo"),
            &lab.listener_dir,
            false,
        ),
        target_port,
    );
    let job_id = accepted_job(daemon.call(IpcRequest::LocalListen { job: loopback }).await);
    let error = wait_ended_error(&mut daemon.client, Duration::from_secs(5)).await;
    assert_eq!(error.code, "LOCAL_POLICY_UNSUPPORTED");
    assert!(error.message.contains("eligible private IPv4"));
    daemon.wait_job_gone(&job_id).await;

    daemon.shutdown().await;
    target_cancel.cancel();
    let _ = target_task.await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn discovery_only_listener_bounds_pending_connections_and_cleans_up() {
    let lab = lab::Lab::new();
    let env = common::TestEnv::new();
    let (target_port, target_cancel, target_task) = spawn_echo_target().await;
    let mut daemon = DaemonHandle::start(&env, "local-discovery-bounds").await;

    let request = local_listen_with_timing(
        direct_signal(
            true,
            Some("127.0.0.1:0".into()),
            None,
            None,
            &lab.listener_dir,
            true,
        ),
        target_port,
        100,
        300,
        400,
    );
    let job_id = accepted_job(daemon.call(IpcRequest::LocalListen { job: request }).await);
    let status = daemon
        .wait_job(&job_id, |job| job.signaling_endpoint.is_some())
        .await;
    let addr: SocketAddr = status.signaling_endpoint.unwrap().parse().unwrap();

    // Open more raw TCP connections than the pending TLS handshake cap without
    // completing TLS. Excess connections must be dropped promptly.
    let mut connections = Vec::new();
    for _ in 0..24 {
        connections.push(TcpStream::connect(addr).await.expect("raw connect"));
    }
    tokio::time::sleep(Duration::from_millis(120)).await;
    let mut closed = 0usize;
    for stream in &mut connections {
        let mut byte = [0u8; 1];
        match stream.try_read(&mut byte) {
            Ok(0) => closed += 1,
            Err(error) if error.kind() == std::io::ErrorKind::ConnectionReset => closed += 1,
            Ok(_) => {}
            Err(_) => {}
        }
    }
    assert!(
        closed >= 1,
        "excess pending connections must be rejected and closed"
    );
    let status = daemon
        .wait_job(&job_id, |job| job.denied.unwrap_or(0) >= 1)
        .await;
    assert_eq!(status.state, "listening");

    // Shutdown cancels pending TLS handshakes and releases the port promptly
    // instead of detaching tasks after a fixed 2s wait.
    let started = std::time::Instant::now();
    daemon
        .call(IpcRequest::Stop {
            selector: StopSelectorWire::Job {
                job: job_id.clone(),
            },
        })
        .await
        .expect("stop discovery-only listener");
    daemon.wait_job_gone(&job_id).await;
    let elapsed = started.elapsed();
    assert!(
        elapsed < Duration::from_secs(1),
        "discovery-only shutdown took {elapsed:?}"
    );
    drop(connections);

    // Running a second cycle on the same address verifies bind release.
    let follow_up = local_listen_with_timing(
        direct_signal(
            true,
            Some(addr.to_string()),
            None,
            None,
            &lab.listener_dir,
            true,
        ),
        target_port,
        100,
        300,
        400,
    );
    let follow_up_job = accepted_job(
        daemon
            .call(IpcRequest::LocalListen { job: follow_up })
            .await,
    );
    let status = daemon
        .wait_job(&follow_up_job, |job| job.signaling_endpoint.is_some())
        .await;
    assert_eq!(
        status.signaling_endpoint.as_deref(),
        Some(addr.to_string().as_str())
    );
    let started = std::time::Instant::now();
    daemon
        .call(IpcRequest::Stop {
            selector: StopSelectorWire::Job {
                job: follow_up_job.clone(),
            },
        })
        .await
        .expect("stop follow-up listener");
    daemon.wait_job_gone(&follow_up_job).await;
    assert!(started.elapsed() < Duration::from_secs(1));

    daemon.shutdown().await;
    target_cancel.cancel();
    let _ = target_task.await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn stop_cancels_authenticated_discovery_only_connection_tasks() {
    let lab = lab::Lab::new();
    let env = common::TestEnv::new();
    let (target_port, target_cancel, target_task) = spawn_echo_target().await;
    let mut daemon = DaemonHandle::start(&env, "local-discovery-cancel").await;
    let listen = local_listen_with_timing(
        direct_signal(
            true,
            Some("127.0.0.1:0".into()),
            None,
            None,
            &lab.listener_dir,
            true,
        ),
        target_port,
        100,
        30_000,
        30_000,
    );
    let job = accepted_job(daemon.call(IpcRequest::LocalListen { job: listen }).await);
    let status = daemon
        .wait_job(&job, |job| job.signaling_endpoint.is_some())
        .await;
    let addr: SocketAddr = status.signaling_endpoint.unwrap().parse().unwrap();

    let identity = mxcat_local::Identity::load(&lab.connector_dir).expect("connector identity");
    let (connector, server_name, expected) =
        mxcat_local::tls::build_client_tls(&identity).expect("client tls");
    let tcp = TcpStream::connect(addr).await.expect("raw connect");
    let (stream, peer) = mxcat_local::tls::connect_tls(&connector, &server_name, &expected, tcp)
        .await
        .expect("raw tls");
    let mut channel = mxcat_local::SignalChannel::new(stream, peer).expect("signal channel");
    let service = mxcat_protocol::ServiceName::new("foo").expect("service");
    let discover = mxcat_local::Envelope::discover(service).expect("discover");
    channel.send(&discover).await.expect("send discover");
    let offer = channel.recv().await.expect("recv offer");
    assert_eq!(offer.kind, mxcat_local::EnvelopeKind::Offer);

    daemon
        .call(IpcRequest::Stop {
            selector: StopSelectorWire::Job { job: job.clone() },
        })
        .await
        .expect("stop discovery-only listener");
    daemon.wait_job_gone(&job).await;
    let closed = tokio::time::timeout(Duration::from_secs(2), channel.recv())
        .await
        .expect("authenticated connection must close after Stop");
    assert!(
        closed.is_err(),
        "stopped discovery-only listener still answered: {closed:?}"
    );
    let report = daemon.shutdown_report().await.expect("daemon report");
    assert_eq!(report.remaining_tasks, 0);
    assert!(!report.shutdown_timed_out);

    target_cancel.cancel();
    let _ = target_task.await;
}

#[cfg(feature = "webrtc-backend")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn stop_cancels_full_listener_granted_session_tasks() {
    let lab = lab::Lab::new();
    let env = common::TestEnv::new();
    let (target_port, target_cancel, target_task) = spawn_echo_target().await;
    let mut daemon = DaemonHandle::start(&env, "local-full-cancel").await;
    let listen = local_listen_with_timing(
        direct_signal(
            true,
            Some("127.0.0.1:0".into()),
            None,
            Some("lo"),
            &lab.listener_dir,
            true,
        ),
        target_port,
        20_000,
        120_000,
        30_000,
    );
    let job = accepted_job(daemon.call(IpcRequest::LocalListen { job: listen }).await);
    let status = daemon
        .wait_job(&job, |job| job.signaling_endpoint.is_some())
        .await;
    let addr: SocketAddr = status.signaling_endpoint.unwrap().parse().unwrap();

    let identity = mxcat_local::Identity::load(&lab.connector_dir).expect("connector identity");
    let (connector, server_name, expected) =
        mxcat_local::tls::build_client_tls(&identity).expect("client tls");
    let tcp = TcpStream::connect(addr).await.expect("raw connect");
    let (stream, peer) = mxcat_local::tls::connect_tls(&connector, &server_name, &expected, tcp)
        .await
        .expect("raw tls");
    let mut channel = mxcat_local::SignalChannel::new(stream, peer).expect("signal channel");
    let service = mxcat_protocol::ServiceName::new("foo").expect("service");
    let discover = mxcat_local::Envelope::discover(service.clone()).expect("discover");
    channel.send(&discover).await.expect("send discover");
    let offer = channel.recv().await.expect("recv offer");
    let mut reserve =
        mxcat_local::Envelope::new(mxcat_local::EnvelopeKind::Reserve, service).expect("reserve");
    reserve.request_id = Some(mxcat_protocol::RequestId::from(offer.id.clone()));
    reserve.instance = offer.instance.clone();
    reserve.attempt = Some(mxcat_local::fresh_attempt_id().expect("attempt"));
    channel.send(&reserve).await.expect("send reserve");
    let grant = channel.recv().await.expect("recv grant");
    assert_eq!(grant.kind, mxcat_local::EnvelopeKind::Grant);

    daemon
        .call(IpcRequest::Stop {
            selector: StopSelectorWire::Job { job: job.clone() },
        })
        .await
        .expect("stop full listener");
    daemon.wait_job_gone(&job).await;
    let closed = tokio::time::timeout(Duration::from_secs(2), channel.recv())
        .await
        .expect("granted session must close after Stop");
    if let Ok(envelope) = closed {
        assert!(
            matches!(
                envelope.kind,
                mxcat_local::EnvelopeKind::Close | mxcat_local::EnvelopeKind::Cancel
            ),
            "expected close envelope after Stop, got {envelope:?}"
        );
        let after_close = tokio::time::timeout(Duration::from_secs(2), channel.recv())
            .await
            .expect("listener channel must close after close envelope");
        assert!(
            after_close.is_err(),
            "stopped full listener session still alive after Close: {after_close:?}"
        );
    }
    let report = daemon.shutdown_report().await.expect("daemon report");
    assert_eq!(report.remaining_tasks, 0);
    assert!(!report.shutdown_timed_out);

    target_cancel.cancel();
    let _ = target_task.await;
}

#[cfg(feature = "webrtc-backend")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn configured_listener_timing_applies_to_grant_handshake_heartbeat_and_lease() {
    let lab = lab::Lab::new();
    let env = common::TestEnv::new();
    let (target_port, target_cancel, target_task) = spawn_echo_target().await;
    let mut listener_daemon = DaemonHandle::start(&env, "local-timing-listener").await;
    let mut connector_daemon = DaemonHandle::start(&env, "local-timing-connector").await;

    let listen = local_listen_with_timing(
        direct_signal(
            true,
            Some("127.0.0.1:0".into()),
            None,
            Some("lo"),
            &lab.listener_dir,
            true,
        ),
        target_port,
        100,
        1_000,
        3_000,
    );
    let listener_job = accepted_job(
        listener_daemon
            .call(IpcRequest::LocalListen { job: listen })
            .await,
    );
    let status = listener_daemon
        .wait_job(&listener_job, |job| job.signaling_endpoint.is_some())
        .await;
    let addr: SocketAddr = status.signaling_endpoint.unwrap().parse().unwrap();

    // Raw direct client obtains a grant but never sends an RTC offer. The grant
    // must advertise the configured timing and the listener must enforce the
    // configured 500 ms handshake deadline rather than the 30 s constant.
    let client = mxcat_local::direct::DirectClient::from_identity_dir(&lab.connector_dir)
        .expect("raw direct client");
    let service = mxcat_protocol::ServiceName::new("foo").expect("service name");
    let deadline = tokio::time::Instant::now() + Duration::from_secs(4);
    let raw_session = client
        .connect(addr, &service, deadline)
        .await
        .expect("raw grant");
    let timing = raw_session.timing();
    assert_eq!(timing.handshake_limit_ms, 3_000);
    assert_eq!(timing.heartbeat_ms, 100);
    assert_eq!(timing.lease_timeout_ms, 1_000);
    let started = std::time::Instant::now();
    listener_daemon
        .wait_job(&listener_job, |job| {
            job.last_error_code.as_deref() == Some("NEGOTIATION_FAILED")
        })
        .await;
    assert!(
        started.elapsed() < Duration::from_secs(5),
        "configured handshake timeout was not applied: {:?}",
        started.elapsed()
    );
    drop(raw_session);
    tokio::time::sleep(Duration::from_millis(50)).await;

    // Establish a full session with the same short heartbeat/lease timing.
    // Heartbeats must refresh the configured 150 ms lease; a fixed 20 s
    // heartbeat with a 150 ms lease would expire immediately.
    let downstream_port = free_port();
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
        Some(format!("127.0.0.1:{downstream_port}")),
    );
    let connector_job = accepted_job(
        connector_daemon
            .call(IpcRequest::LocalConnect { job: connect })
            .await,
    );
    connector_daemon
        .wait_job(&connector_job, |job| job.state == "active")
        .await;
    tokio::time::sleep(Duration::from_millis(1_500)).await;
    let connector_status = connector_daemon
        .wait_job(&connector_job, |job| job.state == "active")
        .await;
    assert_eq!(connector_status.sessions, Some(1));
    let listener_status = listener_daemon
        .wait_job(&listener_job, |job| job.sessions == Some(1))
        .await;
    assert_eq!(listener_status.state, "active");
    echo_roundtrip(downstream_port, b"configured-timing").await;

    connector_daemon
        .call(IpcRequest::Stop {
            selector: StopSelectorWire::Job { job: connector_job },
        })
        .await
        .expect("stop connector");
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

#[cfg(feature = "webrtc-backend")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn ready_event_redacts_owner_bind_from_observer_attached_before_ready() {
    let lab = lab::Lab::new();
    let env = common::TestEnv::new();
    let (target_port, target_cancel, target_task) = spawn_echo_target().await;
    let mut listener_daemon = DaemonHandle::start(&env, "local-redact-listener").await;
    let mut connector_one_daemon = DaemonHandle::start(&env, "local-redact-connector-one").await;
    let mut connector_daemon = DaemonHandle::start(&env, "local-redact-connector-two").await;
    let connector_paths = env.paths("local-redact-connector-two");

    let listener_job = accepted_job(
        listener_daemon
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
    let status = listener_daemon
        .wait_job(&listener_job, |job| job.signaling_endpoint.is_some())
        .await;
    let listener_addr: SocketAddr = status.signaling_endpoint.unwrap().parse().unwrap();

    // Occupy the exclusive listener so a second connector stays in busy-wait
    // after JobAccepted, giving the observer a deterministic pre-READY attach.
    let connector_one = accepted_job(
        connector_one_daemon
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
                    Some(format!("127.0.0.1:{}", free_port())),
                ),
            })
            .await,
    );
    connector_one_daemon
        .wait_job(&connector_one, |job| job.state == "active")
        .await;

    let mut observer = IpcClient::connect(&connector_paths.socket_path)
        .await
        .expect("observer connect");
    let second_port = free_port();
    let mut second_request = local_connect(
        &lab.connector_dir,
        direct_signal(
            false,
            None,
            Some(listener_addr.to_string()),
            Some("lo"),
            &lab.connector_dir,
            true,
        ),
        Some(format!("127.0.0.1:{second_port}")),
    );
    // The production listener advertises the documented 5-second busy retry,
    // so the busy-wait budget must exceed one full retry interval.
    second_request.wait_ms = 12_000;
    let connector_two = accepted_job(
        connector_daemon
            .call(IpcRequest::LocalConnect {
                job: second_request,
            })
            .await,
    );
    observer
        .call(IpcRequest::Attach {
            job: connector_two.clone(),
        })
        .await
        .expect("attach before ready");
    tokio::time::sleep(Duration::from_millis(100)).await;

    connector_one_daemon
        .call(IpcRequest::Stop {
            selector: StopSelectorWire::Job {
                job: connector_one.clone(),
            },
        })
        .await
        .expect("stop first connector");
    connector_one_daemon.wait_job_gone(&connector_one).await;
    connector_daemon
        .wait_job(&connector_two, |job| job.state == "active")
        .await;

    let observer_local = tokio::time::timeout(Duration::from_secs(2), async {
        loop {
            match observer.next_event().await.expect("observer event") {
                IpcEvent::Ready { job, local, .. } if job == connector_two => break local,
                _ => {}
            }
        }
    })
    .await
    .expect("observer ready event");
    assert!(
        observer_local.is_none(),
        "observer READY event must redact owner-only local bind address"
    );

    let owner_local = tokio::time::timeout(Duration::from_secs(2), async {
        loop {
            match connector_daemon
                .client
                .next_event()
                .await
                .expect("owner event")
            {
                IpcEvent::Ready { job, local, .. } if job == connector_two => break local,
                _ => {}
            }
        }
    })
    .await
    .expect("owner ready event");
    assert_eq!(
        owner_local.as_deref(),
        Some(format!("127.0.0.1:{second_port}").as_str())
    );

    connector_daemon
        .call(IpcRequest::Stop {
            selector: StopSelectorWire::Job { job: connector_two },
        })
        .await
        .expect("stop second connector");
    listener_daemon
        .call(IpcRequest::Stop {
            selector: StopSelectorWire::Name { name: "foo".into() },
        })
        .await
        .expect("stop listener");
    listener_daemon.shutdown().await;
    connector_one_daemon.shutdown().await;
    connector_daemon.shutdown().await;
    target_cancel.cancel();
    let _ = target_task.await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn daemon_without_local_feature_rejects_discover_and_listen_capabilities() {
    let lab = lab::Lab::new();
    let env = common::TestEnv::new();
    let paths = env.paths("local-capability");
    let store = env.store(&paths);
    let engine = Arc::new(RuntimeEngine::production());
    let config = DaemonConfig::new(paths.clone())
        .expect("daemon config")
        .with_supported_features(vec![FEATURE_FORWARDING_V1.to_owned()]);
    let cancel = CancellationToken::new();
    let daemon = common::spawn_daemon(config, engine, store, cancel.clone()).await;
    let mut client = common::ready_client(&paths).await;

    let discover_signaling = direct_signal(
        false,
        None,
        Some("127.0.0.1:19000".into()),
        None,
        &lab.connector_dir,
        false,
    );
    assert!(
        IpcRequest::LocalDiscover {
            name: "foo".into(),
            signaling: discover_signaling.clone(),
        }
        .mandatory_features()
        .iter()
        .any(|feature| feature == FEATURE_LOCAL_SIGNALING_V1)
    );
    let error = client
        .call(IpcRequest::LocalDiscover {
            name: "foo".into(),
            signaling: discover_signaling,
        })
        .await
        .expect_err("discover must require local capability");
    assert_eq!(error.code, "UNSUPPORTED_FEATURE");

    // The protocol failure closes the connection after the error response.
    let mut client = common::ready_client(&paths).await;
    let listen = IpcRequest::LocalListen {
        job: local_listen(
            &lab.listener_dir,
            direct_signal(
                true,
                Some("127.0.0.1:19000".into()),
                None,
                Some("lo"),
                &lab.listener_dir,
                false,
            ),
            18080,
        ),
    };
    assert!(
        listen
            .mandatory_features()
            .iter()
            .any(|feature| feature == FEATURE_LOCAL_SIGNALING_V1)
    );
    let error = client
        .call(listen)
        .await
        .expect_err("listen must require local capability");
    assert_eq!(error.code, "UNSUPPORTED_FEATURE");

    cancel.cancel();
    let _ = tokio::time::timeout(Duration::from_secs(3), daemon).await;
}

#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires a multicast-capable private IPv4 interface and working mDNS sockets"]
async fn mdns_runtime_advertise_discover_auth_ambiguity_and_cleanup() {
    let _serial = MDNS_TEST_SERIAL.lock().await;
    let (interface, interface_ip) = mdns_test_interface();
    let lab_subnet = subnet24(interface_ip);
    let lab = lab::Lab::new();
    let env = common::TestEnv::new();
    let (target_port, target_cancel, target_task) = spawn_echo_target().await;
    let mut listener_daemon = DaemonHandle::start_production(&env, "mdns-listener").await;
    let mut listener_two_daemon = DaemonHandle::start_production(&env, "mdns-listener-two").await;
    let mut connector_daemon = DaemonHandle::start_production(&env, "mdns-connector").await;

    let listen_request = LocalListenRequest {
        name: "foo".into(),
        target: format!("127.0.0.1:{target_port}"),
        mode: ListenerModeWire::Exclusive,
        max_clients: None,
        heartbeat_ms: 20_000,
        timeout_ms: 120_000,
        handshake_timeout_ms: 30_000,
        ice: host_only(),
        signaling: mdns_spec(
            &interface,
            Some(&interface),
            Some(0),
            &lab.listener_dir,
            None,
            Some(lab_subnet.clone()),
        ),
        authorization_method: None,
    };
    let listener_job = accepted_job(
        listener_daemon
            .call(IpcRequest::LocalListen {
                job: listen_request.clone(),
            })
            .await,
    );
    let status = listener_daemon
        .wait_job(&listener_job, |job| {
            job.state == "listening" && job.signaling_port.is_some()
        })
        .await;
    assert_eq!(status.signal_interface.as_deref(), Some(interface.as_str()));
    let advertised_port = status.signaling_port.expect("mDNS signal port");
    assert_ne!(advertised_port, 0);

    let discover_request = IpcRequest::LocalDiscover {
        name: "foo".into(),
        signaling: mdns_spec(
            &interface,
            None,
            None,
            &lab.connector_dir,
            Some(4_000),
            Some(lab_subnet.clone()),
        ),
    };
    let discovered = connector_daemon
        .call(discover_request.clone())
        .await
        .expect("mDNS discovery");
    match discovered {
        IpcResult::Discovered { services } => {
            assert_eq!(services.len(), 1);
            assert_eq!(services[0].service, "foo");
            assert_eq!(services[0].port, target_port);
            assert_eq!(services[0].device, lab.listener_san);
            assert_eq!(services[0].principal_kind.as_deref(), Some("local"));
            let expected_fingerprint = mxcat_local::Identity::load(&lab.listener_dir)
                .expect("listener identity")
                .fingerprint()
                .to_hex();
            assert_eq!(
                services[0].principal_fingerprint.as_deref(),
                Some(expected_fingerprint.as_str())
            );
        }
        other => panic!("unexpected mDNS discover result: {other:?}"),
    }

    // Full authenticated mDNS-scoped connection and forwarding.
    let downstream_port = free_port();
    let connect_request = local_connect(
        &lab.connector_dir,
        mdns_spec(
            &interface,
            Some(&interface),
            None,
            &lab.connector_dir,
            Some(5_000),
            Some(lab_subnet.clone()),
        ),
        Some(format!("127.0.0.1:{downstream_port}")),
    );
    let connector_job = accepted_job(
        connector_daemon
            .call(IpcRequest::LocalConnect {
                job: connect_request,
            })
            .await,
    );
    loop {
        match tokio::time::timeout(Duration::from_secs(8), connector_daemon.client.next_event())
            .await
        {
            Ok(Ok(IpcEvent::Ready { job, .. })) if job == connector_job => break,
            Ok(Ok(IpcEvent::JobEnded { job, error, .. })) if job == connector_job => {
                panic!("mDNS connector failed: {error:?}");
            }
            Ok(Ok(_)) => continue,
            Ok(Err(error)) => panic!("mDNS connector event error: {error:?}"),
            Err(_) => panic!("timed out waiting for mDNS connector READY"),
        }
    }
    echo_roundtrip(downstream_port, b"mdns-runtime-ok").await;
    connector_daemon
        .call(IpcRequest::Stop {
            selector: StopSelectorWire::Job {
                job: connector_job.clone(),
            },
        })
        .await
        .expect("stop mDNS connector");
    connector_daemon.wait_job_gone(&connector_job).await;

    // Two trusted matching listeners on the same interface are ambiguous.
    let second_job = accepted_job(
        listener_two_daemon
            .call(IpcRequest::LocalListen {
                job: listen_request,
            })
            .await,
    );
    listener_two_daemon
        .wait_job(&second_job, |job| {
            job.state == "listening" && job.signaling_port.is_some()
        })
        .await;
    let error = connector_daemon
        .call(discover_request.clone())
        .await
        .expect_err("two matching mDNS listeners must be ambiguous");
    assert_eq!(error.code, "AMBIGUOUS");

    listener_two_daemon
        .call(IpcRequest::Stop {
            selector: StopSelectorWire::Job {
                job: second_job.clone(),
            },
        })
        .await
        .expect("stop second mDNS listener");
    listener_two_daemon.wait_job_gone(&second_job).await;

    // Cleanup: stopping the remaining listener withdraws the advertisement.
    listener_daemon
        .call(IpcRequest::Stop {
            selector: StopSelectorWire::Name { name: "foo".into() },
        })
        .await
        .expect("stop mDNS listener");
    listener_daemon.wait_job_gone(&listener_job).await;
    listener_daemon.shutdown().await;
    listener_two_daemon.shutdown().await;

    tokio::time::sleep(Duration::from_millis(300)).await;
    let mut cleanup_request = discover_request;
    if let IpcRequest::LocalDiscover {
        ref mut signaling, ..
    } = cleanup_request
        && let LocalSignalingSpecWire::Mdns {
            startup_timeout_ms, ..
        } = signaling
    {
        *startup_timeout_ms = Some(1_200);
    }
    let error = connector_daemon
        .call(cleanup_request)
        .await
        .expect_err("stopped mDNS listener must no longer be discovered");
    assert_eq!(error.code, "NO_RESPONSE");

    connector_daemon.shutdown().await;
    target_cancel.cancel();
    let _ = target_task.await;
}

#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires a multicast-capable private IPv4 interface and working mDNS sockets"]
async fn mdns_lab_subnet_filters_candidates_before_probe_and_keeps_counters() {
    let _serial = MDNS_TEST_SERIAL.lock().await;
    let (interface, interface_ip) = mdns_test_interface();
    let interface_prefix =
        mxcat_local::interface_ipv4_prefix(&interface).expect("interface prefix");
    let lab = lab::Lab::new();
    let env = common::TestEnv::new();
    let mut connector_daemon = DaemonHandle::start_production(&env, "mdns-subnet-connector").await;

    // Fixture: a raw TCP listener that only counts accepted connections.
    let dummy = TcpListener::bind((interface_ip, 0))
        .await
        .expect("bind dummy probe target");
    let dummy_port = dummy.local_addr().expect("dummy addr").port();
    let accepts = Arc::new(AtomicUsize::new(0));
    let accept_counter = accepts.clone();
    let accept_task = tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = dummy.accept().await else {
                break;
            };
            accept_counter.fetch_add(1, Ordering::SeqCst);
            drop(stream);
        }
    });

    // Configure a valid lab subnet containing the interface address, then
    // advertise a synthetic same-link A record outside that subnet. The
    // candidate must be filtered before any TCP/TLS probe.
    let lab_subnet = format!("{interface_ip}/32");
    let host_bits = if interface_prefix.prefix_len >= 32 {
        0
    } else {
        (1u32 << (32 - interface_prefix.prefix_len)) - 1
    };
    let network = u32::from(interface_prefix.network);
    let advertised_outside = (1..=u32::min(host_bits, 64)).find_map(|offset| {
        let candidate = Ipv4Addr::from(network | (offset & host_bits));
        (candidate != interface_ip
            && candidate != interface_prefix.network
            && !candidate.is_broadcast()
            && mxcat_local::is_private_ipv4(candidate))
        .then_some(candidate)
    });
    let Some(advertised_outside) = advertised_outside else {
        accept_task.abort();
        let _ = accept_task.await;
        connector_daemon.shutdown().await;
        return;
    };
    assert!(
        !mxcat_local::mdns::MdnsIpv4Subnet::new(interface_ip, 32)
            .expect("single-address subnet")
            .contains(advertised_outside)
    );

    let outside_advertiser = mxcat_local::mdns::MdnsAdvertiser::fixture_advertise_ipv4(
        &interface,
        advertised_outside,
        mxcat_protocol::Port::new(dummy_port).expect("fixture port"),
    )
    .expect("start outside-subnet A-record fixture");
    let error = connector_daemon
        .call(IpcRequest::LocalDiscover {
            name: "foo".into(),
            signaling: mdns_spec(
                &interface,
                None,
                None,
                &lab.connector_dir,
                Some(2_000),
                Some(lab_subnet),
            ),
        })
        .await
        .expect_err("outside-lab-subnet A record must not produce a trusted match");
    assert_eq!(error.code, "NO_RESPONSE", "{error:?}");
    assert_eq!(
        accepts.load(Ordering::SeqCst),
        0,
        "outside-subnet candidate must not be probed"
    );
    let _ = outside_advertiser.shutdown().await;

    // Positive control: the real interface A record is inside the valid lab
    // subnet and reaches the probe path. Raw TCP cannot complete mTLS.
    let advertiser = mxcat_local::mdns::MdnsAdvertiser::start(
        &interface,
        mxcat_protocol::Port::new(dummy_port).expect("fixture port"),
    )
    .expect("start mDNS fixture advertiser");
    let matching_subnet = format!(
        "{}/{}",
        interface_prefix.network, interface_prefix.prefix_len
    );
    let error = connector_daemon
        .call(IpcRequest::LocalDiscover {
            name: "foo".into(),
            signaling: mdns_spec(
                &interface,
                None,
                None,
                &lab.connector_dir,
                Some(2_000),
                Some(matching_subnet),
            ),
        })
        .await
        .expect_err("raw TCP fixture cannot complete mTLS authentication");
    assert_eq!(error.code, "NO_RESPONSE");
    assert!(
        accepts.load(Ordering::SeqCst) >= 1,
        "matching-subnet candidate should reach the probe path"
    );

    let _ = advertiser.shutdown().await;
    accept_task.abort();
    let _ = accept_task.await;
    connector_daemon.shutdown().await;
}

#[cfg(all(target_os = "linux", feature = "webrtc-backend"))]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires a multicast-capable private IPv4 interface and working mDNS sockets"]
async fn mdns_connector_stop_cancels_inflight_discovery_promptly() {
    let _serial = MDNS_TEST_SERIAL.lock().await;
    let (interface, _interface_ip) = mdns_test_interface();
    let lab = lab::Lab::new();
    let env = common::TestEnv::new();
    let mut connector_daemon = DaemonHandle::start_production(&env, "mdns-cancel-connector").await;
    let downstream_port = free_port();
    let connect = local_connect(
        &lab.connector_dir,
        mdns_spec(
            &interface,
            Some(&interface),
            None,
            &lab.connector_dir,
            Some(30_000),
            None,
        ),
        Some(format!("127.0.0.1:{downstream_port}")),
    );
    let connector_job = accepted_job(
        connector_daemon
            .call(IpcRequest::LocalConnect { job: connect })
            .await,
    );
    connector_daemon
        .wait_job(&connector_job, |job| job.state == "discovering")
        .await;
    tokio::time::sleep(Duration::from_millis(150)).await;
    let started = std::time::Instant::now();
    connector_daemon
        .call(IpcRequest::Stop {
            selector: StopSelectorWire::Job {
                job: connector_job.clone(),
            },
        })
        .await
        .expect("stop in-flight mDNS discovery");
    connector_daemon.wait_job_gone(&connector_job).await;
    let elapsed = started.elapsed();
    assert!(
        elapsed < Duration::from_secs(1),
        "in-flight mDNS discovery cancellation took {elapsed:?}"
    );
    connector_daemon.shutdown().await;
}

#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires a multicast-capable private IPv4 interface and working mDNS sockets"]
async fn mdns_connector_first_listener_appearing_after_half_startup_succeeds() {
    let _serial = MDNS_TEST_SERIAL.lock().await;
    let (interface, _interface_ip) = mdns_test_interface();
    let lab = lab::Lab::new();
    let env = common::TestEnv::new();
    let (target_port, target_cancel, target_task) = spawn_echo_target().await;
    let mut connector_daemon = DaemonHandle::start_production(&env, "mdns-late-connector").await;
    let downstream_port = free_port();
    let startup_ms = 5_000;
    // Both peers omit lab_subnet; discovery must derive the interface subnet.
    let connect = local_connect(
        &lab.connector_dir,
        mdns_spec(
            &interface,
            Some(&interface),
            None,
            &lab.connector_dir,
            Some(startup_ms),
            None,
        ),
        Some(format!("127.0.0.1:{downstream_port}")),
    );
    let connector_job = accepted_job(
        connector_daemon
            .call(IpcRequest::LocalConnect { job: connect })
            .await,
    );

    // Listener appears after startup/2 but within the full startup window,
    // leaving time for mDNS probing/announcement before the deadline.
    tokio::time::sleep(Duration::from_millis(3_000)).await;
    let mut listener_daemon = DaemonHandle::start_production(&env, "mdns-late-listener").await;
    let listen_request = LocalListenRequest {
        name: "foo".into(),
        target: format!("127.0.0.1:{target_port}"),
        mode: ListenerModeWire::Exclusive,
        max_clients: None,
        heartbeat_ms: 20_000,
        timeout_ms: 120_000,
        handshake_timeout_ms: 30_000,
        ice: host_only(),
        signaling: mdns_spec(
            &interface,
            Some(&interface),
            Some(0),
            &lab.listener_dir,
            None,
            None,
        ),
        authorization_method: None,
    };
    let listener_job = accepted_job(
        listener_daemon
            .call(IpcRequest::LocalListen {
                job: listen_request,
            })
            .await,
    );
    let status = listener_daemon
        .wait_job(&listener_job, |job| {
            job.state == "listening" && job.signaling_port.is_some()
        })
        .await;
    assert_eq!(status.signal_interface.as_deref(), Some(interface.as_str()));

    loop {
        match tokio::time::timeout(Duration::from_secs(9), connector_daemon.client.next_event())
            .await
        {
            Ok(Ok(IpcEvent::Ready { job, .. })) if job == connector_job => break,
            Ok(Ok(IpcEvent::JobEnded { job, error, .. })) if job == connector_job => {
                panic!("late-arriving mDNS listener was not reachable: {error:?}");
            }
            Ok(Ok(_)) => continue,
            Ok(Err(error)) => panic!("mDNS connector event error: {error:?}"),
            Err(_) => panic!("timed out waiting for mDNS connector READY"),
        }
    }
    echo_roundtrip(downstream_port, b"mdns-late-ok").await;

    connector_daemon
        .call(IpcRequest::Stop {
            selector: StopSelectorWire::Job {
                job: connector_job.clone(),
            },
        })
        .await
        .expect("stop late mDNS connector");
    connector_daemon.wait_job_gone(&connector_job).await;
    listener_daemon
        .call(IpcRequest::Stop {
            selector: StopSelectorWire::Name { name: "foo".into() },
        })
        .await
        .expect("stop late mDNS listener");
    listener_daemon.wait_job_gone(&listener_job).await;
    listener_daemon.shutdown().await;
    connector_daemon.shutdown().await;
    target_cancel.cancel();
    let _ = target_task.await;
}

#[cfg(feature = "webrtc-backend")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn direct_startup_timeout_and_bind_conflict_map_to_typed_errors() {
    let lab = lab::Lab::new();
    let env = common::TestEnv::new();
    let mut daemon = DaemonHandle::start(&env, "local-timeout-bind").await;

    // An endpoint that is not listening yields transient connection-refused
    // failures until the configured short startup deadline expires. Keep the
    // socket bound without listening so parallel tests cannot claim the port
    // and answer with a typed auth error instead of refusing the connection.
    let placeholder_socket = tokio::net::TcpSocket::new_v4().expect("placeholder socket");
    placeholder_socket
        .bind("127.0.0.1:0".parse().expect("placeholder bind addr"))
        .expect("bind placeholder");
    let placeholder_addr = format!(
        "127.0.0.1:{}",
        placeholder_socket
            .local_addr()
            .expect("placeholder addr")
            .port()
    );
    let mut signaling = direct_signal(
        false,
        None,
        Some(placeholder_addr),
        Some("lo"),
        &lab.connector_dir,
        true,
    );
    if let LocalSignalingSpecWire::Direct {
        startup_timeout_ms, ..
    } = &mut signaling
    {
        *startup_timeout_ms = Some(350);
    }
    let connect = local_connect(
        &lab.connector_dir,
        signaling,
        Some(format!("127.0.0.1:{}", free_port())),
    );
    let _job = accepted_job(daemon.call(IpcRequest::LocalConnect { job: connect }).await);
    let started = std::time::Instant::now();
    let error = wait_ended_error(&mut daemon.client, Duration::from_secs(3)).await;
    assert_eq!(error.code, "NO_RESPONSE");
    assert!(started.elapsed() < Duration::from_secs(2));
    drop(placeholder_socket);

    // A bind conflict maps to LOCAL_SOCKET_FAILURE instead of retrying forever
    // or leaking a job.
    let occupied = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind occupied");
    let occupied_port = occupied.local_addr().expect("occupied addr").port();
    let listen = local_listen(
        &lab.listener_dir,
        direct_signal(
            true,
            Some(format!("127.0.0.1:{occupied_port}")),
            None,
            Some("lo"),
            &lab.listener_dir,
            true,
        ),
        18080,
    );
    let _job = accepted_job(daemon.call(IpcRequest::LocalListen { job: listen }).await);
    let error = wait_ended_error(&mut daemon.client, Duration::from_secs(3)).await;
    assert_eq!(error.code, "LOCAL_SOCKET_FAILURE");
    assert!(error.message.contains("address already in use"));

    // A discovery-only direct listener must map bind conflicts to the same
    // LOCAL_SOCKET_FAILURE class.
    let discovery_only = local_listen(
        &lab.listener_dir,
        direct_signal(
            true,
            Some(format!("127.0.0.1:{occupied_port}")),
            None,
            None,
            &lab.listener_dir,
            true,
        ),
        18080,
    );
    let _job = accepted_job(
        daemon
            .call(IpcRequest::LocalListen {
                job: discovery_only,
            })
            .await,
    );
    let error = wait_ended_error(&mut daemon.client, Duration::from_secs(3)).await;
    assert_eq!(error.code, "LOCAL_SOCKET_FAILURE");
    assert!(error.message.contains("address already in use"));
    drop(occupied);

    daemon.shutdown().await;
}

#[cfg(feature = "webrtc-backend")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn busy_wait_budget_maps_to_busy_when_occupied_listener_stops() {
    let lab = lab::Lab::new();
    let env = common::TestEnv::new();
    let (target_port, target_cancel, target_task) = spawn_echo_target().await;
    let mut listener_daemon = DaemonHandle::start(&env, "local-busy-budget-listener").await;
    let mut connector_daemon = DaemonHandle::start(&env, "local-busy-budget-connector").await;

    let listener_job = accepted_job(
        listener_daemon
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
    let status = listener_daemon
        .wait_job(&listener_job, |job| job.signaling_endpoint.is_some())
        .await;
    let addr: SocketAddr = status.signaling_endpoint.unwrap().parse().unwrap();

    let raw_client = mxcat_local::direct::DirectClient::from_identity_dir(&lab.connector_dir)
        .expect("raw direct client");
    let service = mxcat_protocol::ServiceName::new("foo").expect("service name");
    let raw_session = raw_client
        .connect(
            addr,
            &service,
            tokio::time::Instant::now() + Duration::from_secs(2),
        )
        .await
        .expect("occupy exclusive listener");

    let busy_started = std::time::Instant::now();
    let busy = raw_client
        .connect(
            addr,
            &service,
            tokio::time::Instant::now() + Duration::from_secs(2),
        )
        .await
        .expect_err("busy production listener must refuse second session");
    assert_eq!(
        busy,
        mxcat_local::LocalError::Busy {
            retry_after_ms: mxcat_local::DEFAULT_BUSY_RETRY_MS
        }
    );
    assert!(
        busy_started.elapsed() < Duration::from_secs(1),
        "busy response was delayed: {:?}",
        busy_started.elapsed()
    );

    let mut connect = local_connect(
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
    connect.wait_ms = 1_800;
    if let LocalSignalingSpecWire::Direct {
        startup_timeout_ms, ..
    } = &mut connect.signaling
    {
        *startup_timeout_ms = Some(6_000);
    }
    let started = std::time::Instant::now();
    let connector_job = accepted_job(
        connector_daemon
            .call(IpcRequest::LocalConnect { job: connect })
            .await,
    );

    tokio::time::sleep(Duration::from_millis(500)).await;
    listener_daemon
        .call(IpcRequest::Stop {
            selector: StopSelectorWire::Name { name: "foo".into() },
        })
        .await
        .expect("stop occupied listener");
    listener_daemon.wait_job_gone(&listener_job).await;
    drop(raw_session);
    let error = tokio::time::timeout(Duration::from_secs(8), async {
        loop {
            match connector_daemon
                .client
                .next_event()
                .await
                .expect("connector event")
            {
                IpcEvent::JobEnded {
                    job,
                    error: Some(error),
                    ..
                } if job == connector_job => break error,
                IpcEvent::JobEnded {
                    job, error: None, ..
                } if job == connector_job => panic!("busy wait job ended without error"),
                _ => {}
            }
        }
    })
    .await
    .expect("timed out waiting for busy-wait job");
    assert_eq!(error.code, "BUSY", "{error:?}");
    assert!(
        started.elapsed() < Duration::from_secs(3),
        "busy wait exceeded configured budget: {:?}",
        started.elapsed()
    );
    listener_daemon.shutdown().await;
    connector_daemon.shutdown().await;
    target_cancel.cancel();
    let _ = target_task.await;
}

#[cfg(feature = "webrtc-backend")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn direct_busy_wait_budget_starts_when_busy_response_appears() {
    let lab = lab::Lab::new();
    let env = common::TestEnv::new();
    let mut connector_daemon = DaemonHandle::start(&env, "local-busy-late-budget").await;
    let identity = mxcat_local::Identity::load(&lab.listener_dir).expect("listener identity");
    let acceptor = mxcat_local::tls::build_server_tls(&identity).expect("server tls");
    let names = vec![lab.connector_san.clone()];
    let raw = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind scripted busy server");
    let addr = raw.local_addr().expect("scripted addr");
    let server = tokio::spawn(async move {
        let (tcp, _) = raw.accept().await.expect("accept connector");
        // The busy endpoint appears/answers only after the configured busy
        // wait window has already elapsed since the connector started.
        tokio::time::sleep(Duration::from_millis(700)).await;
        let (mut stream, _) = mxcat_local::tls::accept_tls(&acceptor, tcp, &names)
            .await
            .expect("accept tls");
        let payload = mxcat_local::read_frame(&mut stream)
            .await
            .expect("discover frame");
        let discover = mxcat_local::decode_envelope(&payload).expect("discover envelope");
        let mut busy =
            mxcat_local::Envelope::new(mxcat_local::EnvelopeKind::Busy, discover.service.clone())
                .expect("busy envelope");
        busy.request_id = Some(mxcat_protocol::RequestId::from(discover.id.clone()));
        busy.instance = Some(mxcat_local::fresh_instance_id().expect("instance"));
        busy.reason = Some(mxcat_protocol::RefusalReason::Busy);
        busy.retry_after_ms = Some(mxcat_protocol::DurationMs::from_millis(5_000));
        let bytes = mxcat_local::encode_envelope(&busy).expect("busy bytes");
        mxcat_local::write_frame(&mut stream, &bytes)
            .await
            .expect("busy frame");
        let _ = stream.shutdown().await;
    });

    let mut connect = local_connect(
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
    connect.wait_ms = 500;
    if let LocalSignalingSpecWire::Direct {
        startup_timeout_ms, ..
    } = &mut connect.signaling
    {
        *startup_timeout_ms = Some(4_000);
    }
    let started = std::time::Instant::now();
    let connector_job = accepted_job(
        connector_daemon
            .call(IpcRequest::LocalConnect { job: connect })
            .await,
    );
    let error = tokio::time::timeout(Duration::from_secs(6), async {
        loop {
            match connector_daemon
                .client
                .next_event()
                .await
                .expect("connector event")
            {
                IpcEvent::JobEnded {
                    job,
                    error: Some(error),
                    ..
                } if job == connector_job => break error,
                IpcEvent::JobEnded {
                    job, error: None, ..
                } if job == connector_job => panic!("busy wait job ended without error"),
                _ => {}
            }
        }
    })
    .await
    .expect("timed out waiting for busy-wait job");
    let elapsed = started.elapsed();
    assert_eq!(error.code, "BUSY", "{error:?}");
    // Busy response at ~700ms + full 500ms configured busy wait.
    assert!(
        elapsed >= Duration::from_millis(1_050),
        "busy wait budget started before the busy endpoint appeared: {elapsed:?}"
    );
    assert!(
        elapsed < Duration::from_secs(4),
        "busy wait exceeded configured budget: {elapsed:?}"
    );
    let _ = tokio::time::timeout(Duration::from_secs(2), server).await;
    connector_daemon.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn local_listener_rejects_bound_totp_marker_with_missing_or_empty_policy() {
    use std::os::unix::fs::PermissionsExt;

    let lab = lab::Lab::new();
    let env = common::TestEnv::new();
    let (target_port, target_cancel, target_task) = spawn_echo_target().await;

    for (tag, write_empty_policy) in [("marker-missing", false), ("marker-empty", true)] {
        let profile = format!("local-{tag}");
        let paths = env.paths(&profile);
        if write_empty_policy {
            std::fs::create_dir_all(&paths.profile_state_dir).expect("profile state dir");
            std::fs::set_permissions(
                &paths.profile_state_dir,
                std::fs::Permissions::from_mode(0o700),
            )
            .expect("profile state mode");
            let policies_path = paths.profile_state_dir.join("policies.json");
            std::fs::write(
                &policies_path,
                serde_json::to_vec(&serde_json::json!({"schema_version": 1, "policies": []}))
                    .expect("policies json"),
            )
            .expect("empty policy write");
            std::fs::set_permissions(&policies_path, std::fs::Permissions::from_mode(0o600))
                .expect("policy mode");
        }
        write_totp_binding_metadata(&paths, "foo");
        let mut daemon = DaemonHandle::start(&env, &profile).await;
        let error = daemon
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
            .await
            .expect_err("bound TOTP marker must reject local listener");
        assert_eq!(error.code, "LOCAL_POLICY_UNSUPPORTED", "{error:?}");
        if write_empty_policy {
            let policies = std::fs::read_to_string(paths.profile_state_dir.join("policies.json"))
                .expect("policies unchanged");
            let parsed: serde_json::Value = serde_json::from_str(&policies).expect("json");
            assert_eq!(parsed["policies"].as_array().expect("array").len(), 0);
        }
        daemon.shutdown().await;
    }
    target_cancel.cancel();
    let _ = target_task.await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn local_listener_rejects_vault_artifacts_without_marker_anchor_and_policy() {
    use std::os::unix::fs::PermissionsExt;

    let lab = lab::Lab::new();
    let env = common::TestEnv::new();
    let (target_port, target_cancel, target_task) = spawn_echo_target().await;

    for (tag, write_empty_policy) in [("vault-missing", false), ("vault-empty", true)] {
        let profile = format!("local-{tag}");
        let paths = env.paths(&profile);
        paths.prepare_state().expect("prepare profile state");
        let policies_path = paths.profile_state_dir.join("policies.json");
        if write_empty_policy {
            std::fs::write(
                &policies_path,
                serde_json::to_vec(&serde_json::json!({"schema_version": 1, "policies": []}))
                    .expect("policies json"),
            )
            .expect("empty policy write");
            std::fs::set_permissions(&policies_path, std::fs::Permissions::from_mode(0o600))
                .expect("policy mode");
        }
        write_local_vault_artifacts(&paths);
        let policy_before = std::fs::read(&policies_path).ok();
        let mut daemon = DaemonHandle::start(&env, &profile).await;
        let error = daemon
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
            .await
            .expect_err("vault artifacts without marker/anchor must reject local listener");
        assert_eq!(error.code, "LOCAL_POLICY_UNSUPPORTED", "{error:?}");
        match policy_before {
            Some(before) => assert_eq!(
                std::fs::read(&policies_path).expect("policies kept"),
                before,
                "failed local listener must not rewrite policies"
            ),
            None => assert!(
                !policies_path.exists(),
                "failed local listener must not create a policy"
            ),
        }
        daemon.shutdown().await;
    }
    target_cancel.cancel();
    let _ = target_task.await;
}

#[cfg(not(feature = "webrtc-backend"))]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn local_without_webrtc_backend_rejects_full_sessions_before_listening() {
    let lab = lab::Lab::new();
    let env = common::TestEnv::new();
    let (target_port, target_cancel, target_task) = spawn_echo_target().await;
    let mut daemon = DaemonHandle::start(&env, "local-no-webrtc").await;

    let listen = local_listen(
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
    let error = daemon
        .call(IpcRequest::LocalListen { job: listen })
        .await
        .expect_err("full local listen requires the webrtc-backend feature");
    assert_eq!(error.code, "LOCAL_SIGNALING_UNSUPPORTED", "{error:?}");
    assert!(error.message.contains("webrtc-backend"), "{error:?}");
    assert!(
        daemon.jobs().await.is_empty(),
        "rejected full listener must not create a job before listening"
    );

    let connect = local_connect(
        &lab.connector_dir,
        direct_signal(
            false,
            None,
            Some("127.0.0.1:19000".into()),
            Some("lo"),
            &lab.connector_dir,
            true,
        ),
        Some(format!("127.0.0.1:{}", free_port())),
    );
    let error = daemon
        .call(IpcRequest::LocalConnect { job: connect })
        .await
        .expect_err("full local connect requires the webrtc-backend feature");
    assert_eq!(error.code, "LOCAL_SIGNALING_UNSUPPORTED", "{error:?}");
    assert!(
        daemon.jobs().await.is_empty(),
        "rejected full connector must not create a job"
    );

    // Discovery-only direct listeners still work without the WebRTC backend.
    let discovery = local_listen(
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
    );
    let job = accepted_job(
        daemon
            .call(IpcRequest::LocalListen { job: discovery })
            .await,
    );
    let status = daemon
        .wait_job(&job, |job| job.signaling_endpoint.is_some())
        .await;
    assert_eq!(status.state, "listening");
    daemon
        .call(IpcRequest::Stop {
            selector: StopSelectorWire::Job { job: job.clone() },
        })
        .await
        .expect("stop discovery-only listener");
    daemon.wait_job_gone(&job).await;
    daemon.shutdown().await;
    target_cancel.cancel();
    let _ = target_task.await;
}

#[cfg(feature = "totp-v1")]
fn local_totp_code_for(seed: [u8; 20], unix_secs: u64) -> String {
    use totp_rs::{Algorithm, Builder, Secret};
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

#[cfg(feature = "totp-v1")]
fn local_decode_terminal_qr(text: &str) -> String {
    let lines: Vec<&str> = text.lines().collect();
    assert!(!lines.is_empty(), "empty QR");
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
    assert_eq!(grids.len(), 1, "one QR grid expected");
    grids[0].decode().expect("decode QR").1
}

#[cfg(feature = "totp-v1")]
fn local_secret_from_uri(uri: &str) -> [u8; 20] {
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

#[cfg(feature = "totp-v1")]
async fn local_fetch_private_qr(
    client: &mut IpcClient,
    enrollment_id: &str,
    nonce: &str,
) -> String {
    let (result, private) = client
        .call_with_private(IpcRequest::TotpEnrollmentQr {
            enrollment_id: enrollment_id.to_owned(),
            nonce: nonce.to_owned(),
        })
        .await
        .expect("private qr");
    assert!(matches!(result, IpcResult::TotpEnrollmentQr { .. }));
    private
        .expect("private frame")
        .payload()
        .expose()
        .to_owned()
}

#[cfg(all(feature = "totp-v1", feature = "webrtc-backend"))]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn local_listen_and_totp_bind_are_serialized() {
    use mxcat_runtime::{SecretKeyProvider, SecretText, StateStore};

    const PASSPHRASE: &str = "local-race-passphrase-not-a-secret";
    let lab = lab::Lab::new();
    let env = common::TestEnv::new();
    let (target_port, target_cancel, target_task) = spawn_echo_target().await;
    let profile = "local-totp-race";
    let paths = env.paths(profile);
    let provider = Arc::new(mxcat_runtime::UnlockablePassphraseKeyProvider::with_iterations(500));
    provider.unlock(PASSPHRASE).expect("provider unlock");
    let profile_store = mxcat_runtime::ProfileStateStore::open(&paths, provider).expect("store");
    let store = engine_common::ControlledStore::new(Arc::new(profile_store));
    let mut daemon = DaemonHandle::start_with_store(&env, profile, store.clone(), true).await;
    daemon
        .call(IpcRequest::Unlock {
            passphrase: SecretText::new(PASSPHRASE),
        })
        .await
        .expect("unlock");
    let started = match daemon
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
    let qr = local_fetch_private_qr(&mut daemon.client, &started.0, &started.1).await;
    let seed = local_secret_from_uri(&local_decode_terminal_qr(&qr));
    let now_unix = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("time")
        .as_secs();
    daemon
        .call(IpcRequest::TotpInitConfirm {
            enrollment_id: started.0,
            nonce: started.1,
            code: SecretText::new(local_totp_code_for(seed, now_unix)),
        })
        .await
        .expect("confirm");

    // Bind wins the lifecycle lock and pauses in policy persistence. The
    // local listener request fails closed either at the metadata guard or
    // when start resolution re-reads the committed TOTP policy.
    store.arm_block_next_service_policy_save();
    let mut binder = common::ready_client(&paths).await;
    let bind_task = tokio::spawn(async move {
        binder
            .call(IpcRequest::TotpBind {
                service: "foo".into(),
                factor: "work".into(),
                reauth: Some(SecretText::new(PASSPHRASE)),
            })
            .await
    });
    let blocked_store = store.clone();
    let blocked = tokio::task::spawn_blocking(move || {
        blocked_store.wait_for_blocked_service_policy_save(Duration::from_secs(5))
    })
    .await
    .expect("wait save");
    assert!(blocked, "bind did not reach policy save");
    let foo_request = local_listen(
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
    let foo_listen = daemon
        .call(IpcRequest::LocalListen { job: foo_request })
        .await;
    store.release_blocked_service_policy_save();
    bind_task.await.expect("bind task").expect("bind succeeds");
    match foo_listen {
        Err(error) => assert_eq!(error.code, "LOCAL_POLICY_UNSUPPORTED", "{error:?}"),
        Ok(IpcResult::JobAccepted { .. }) => {
            let error = wait_ended_error(&mut daemon.client, Duration::from_secs(5)).await;
            assert_eq!(error.code, "LOCAL_POLICY_UNSUPPORTED", "{error:?}");
        }
        Ok(other) => panic!("unexpected local listen result: {other:?}"),
    }
    let policies = store.load_service_policies().expect("policies");
    assert!(
        policies
            .policies
            .iter()
            .any(|record| record.service == "foo" && record.is_totp()),
        "bind policy must remain authoritative"
    );

    // Local listener wins the lifecycle lock and pauses in policy validation.
    // Bind waits on the same lock, then observes the active local service and
    // fails without changing the final policy.
    store.arm_block_service_policy_load_after(1);
    let mut bar_request = local_listen(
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
    bar_request.name = "bar".into();
    let bar_job = accepted_job(
        daemon
            .call(IpcRequest::LocalListen { job: bar_request })
            .await,
    );
    let blocked_store = store.clone();
    let blocked = tokio::task::spawn_blocking(move || {
        blocked_store.wait_for_blocked_service_policy_load(Duration::from_secs(5))
    })
    .await
    .expect("wait load");
    assert!(blocked, "local validation did not reach policy load");
    let mut binder = common::ready_client(&paths).await;
    let bind_task = tokio::spawn(async move {
        binder
            .call(IpcRequest::TotpBind {
                service: "bar".into(),
                factor: "work".into(),
                reauth: Some(SecretText::new(PASSPHRASE)),
            })
            .await
    });
    store.release_blocked_service_policy_load();
    let bind_error = bind_task
        .await
        .expect("bind task")
        .expect_err("bind must fail while local service is active");
    assert_eq!(bind_error.code, "INVALID_REQUEST", "{bind_error:?}");
    daemon
        .wait_job(&bar_job, |job| job.state == "listening")
        .await;
    let policies = store.load_service_policies().expect("policies");
    assert!(
        policies
            .policies
            .iter()
            .all(|record| record.service != "bar"),
        "failed bind must not add a bar policy"
    );
    daemon
        .call(IpcRequest::Stop {
            selector: StopSelectorWire::Name { name: "bar".into() },
        })
        .await
        .expect("stop bar");
    daemon.shutdown().await;
    target_cancel.cancel();
    let _ = target_task.await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn active_session_split_frame_receive_is_cancellation_safe() {
    use mxcat_local::direct::{DirectListener, ListenerConfig, ServiceConfig};

    let lab = lab::Lab::new();
    let service = mxcat_protocol::ServiceName::new("foo").expect("service name");
    let mut listener = DirectListener::bind(ListenerConfig::new(
        &lab.listener_dir,
        "127.0.0.1:0".parse().expect("bind addr"),
        ServiceConfig::new(
            service.clone(),
            mxcat_protocol::Port::new(18080).expect("port"),
            mxcat_protocol::ServiceMode::Exclusive,
        ),
    ))
    .await
    .expect("direct listener");
    let address = listener.local_addr();

    let identity = mxcat_local::Identity::load(&lab.connector_dir).expect("connector identity");
    let (connector, server_name, expected) =
        mxcat_local::tls::build_client_tls(&identity).expect("client tls");
    let tcp = TcpStream::connect(address).await.expect("raw connect");
    let (mut stream, _peer) =
        mxcat_local::tls::connect_tls(&connector, &server_name, &expected, tcp)
            .await
            .expect("raw tls");

    let discover = mxcat_local::Envelope::discover(service.clone()).expect("discover");
    let discover_bytes = mxcat_local::encode_envelope(&discover).expect("discover bytes");
    mxcat_local::write_frame(&mut stream, &discover_bytes)
        .await
        .expect("discover frame");
    let offer_payload = mxcat_local::read_frame(&mut stream)
        .await
        .expect("offer frame");
    let offer = mxcat_local::decode_envelope(&offer_payload).expect("offer envelope");
    let mut reserve =
        mxcat_local::Envelope::new(mxcat_local::EnvelopeKind::Reserve, service.clone())
            .expect("reserve envelope");
    reserve.request_id = Some(mxcat_protocol::RequestId::from(offer.id.clone()));
    reserve.instance = offer.instance.clone();
    reserve.attempt = Some(mxcat_local::fresh_attempt_id().expect("attempt"));
    let reserve_bytes = mxcat_local::encode_envelope(&reserve).expect("reserve bytes");
    mxcat_local::write_frame(&mut stream, &reserve_bytes)
        .await
        .expect("reserve frame");
    let grant_payload = mxcat_local::read_frame(&mut stream)
        .await
        .expect("grant frame");
    let grant = mxcat_local::decode_envelope(&grant_payload).expect("grant envelope");
    assert_eq!(grant.kind, mxcat_local::EnvelopeKind::Grant);

    let mut session = tokio::time::timeout(Duration::from_secs(2), listener.accept_session())
        .await
        .expect("accept timeout")
        .expect("accept session");

    let fingerprint = mxcat_protocol::DtlsFingerprint::new(
        mxcat_protocol::FingerprintAlgorithm::Sha256,
        &(0..32).map(|_| "AB").collect::<Vec<_>>().join(":"),
    )
    .expect("fingerprint");
    let mut first =
        mxcat_local::Envelope::new(mxcat_local::EnvelopeKind::RtcOffer, service.clone())
            .expect("offer envelope");
    first.session = Some(session.session_id().clone());
    first.attempt = Some(session.attempt_id().clone());
    first.dtls_fingerprints = Some(vec![fingerprint]);
    first.sdp = Some(mxcat_protocol::SdpText::new("v=0\r\ns=mxcat\r\n").expect("sdp"));
    let first_payload = mxcat_local::encode_envelope(&first).expect("encode first");
    let mut frame = Vec::with_capacity(4 + first_payload.len());
    frame.extend_from_slice(&(u32::try_from(first_payload.len()).expect("len")).to_be_bytes());
    frame.extend_from_slice(&first_payload);
    let (prefix, body) = frame.split_at(4);
    let prefix = prefix.to_vec();
    let body = body.to_vec();

    let mut second =
        mxcat_local::Envelope::new(mxcat_local::EnvelopeKind::IceDone, service.clone())
            .expect("ice done envelope");
    second.session = Some(session.session_id().clone());
    second.attempt = Some(session.attempt_id().clone());
    second.ice_generation = Some(mxcat_protocol::IceGeneration::new(1));
    let second_payload = mxcat_local::encode_envelope(&second).expect("encode second");
    let writer = tokio::spawn(async move {
        stream.write_all(&prefix).await.expect("prefix write");
        stream.flush().await.expect("prefix flush");
        tokio::time::sleep(Duration::from_millis(150)).await;
        stream.write_all(&body).await.expect("body write");
        stream.flush().await.expect("body flush");
        mxcat_local::write_frame(&mut stream, &second_payload)
            .await
            .expect("second frame");
        stream
    });

    let mut next_tick = tokio::time::Instant::now() + Duration::from_millis(40);
    let mut ticks = 0u32;
    let received = loop {
        tokio::select! {
            biased;
            _ = tokio::time::sleep_until(next_tick) => {
                next_tick += Duration::from_millis(40);
                ticks += 1;
                assert!(ticks < 100, "split frame did not complete");
            }
            result = session.recv() => break result.expect("fragmented offer must parse"),
        }
    };
    assert_eq!(received.kind, mxcat_local::EnvelopeKind::RtcOffer);
    assert!(ticks >= 1, "40ms stats tick must race the partial frame");
    let next = session
        .recv()
        .await
        .expect("next envelope after split frame");
    assert_eq!(next.kind, mxcat_local::EnvelopeKind::IceDone);
    assert!(
        !session.is_closed(),
        "session must stay active after split frame"
    );
    assert_eq!(listener.status().active_sessions, 1);

    let _stream = tokio::time::timeout(Duration::from_secs(2), writer)
        .await
        .expect("writer completion")
        .expect("writer task");
    let _ = session.close().await;
    listener.shutdown().await;
}

#[test]
fn local_signaling_wire_enforces_startup_timeout_range() {
    for timeout in [99u64, 3_600_001, u64::MAX] {
        let direct = LocalSignalingSpecWire::Direct {
            signal_bind: None,
            peer: Some("127.0.0.1:19000".into()),
            ice_interface: Some("lo".into()),
            identity_dir: "/tmp/mxcat-local-timeout-identity".into(),
            startup_timeout_ms: Some(timeout),
            local_subnets: Vec::new(),
            remote_subnets: Vec::new(),
        };
        let error = mxcat_runtime::validate_local_discover("foo", &direct)
            .expect_err("out-of-range direct startup timeout");
        assert_eq!(error.code, "INVALID_SPEC", "{timeout}");
        let mdns = LocalSignalingSpecWire::Mdns {
            signal_interface: "lo".into(),
            signal_port: None,
            ice_interface: None,
            identity_dir: "/tmp/mxcat-local-timeout-identity".into(),
            startup_timeout_ms: Some(timeout),
            lab_subnet: None,
            local_subnets: Vec::new(),
            remote_subnets: Vec::new(),
        };
        let error = mxcat_runtime::validate_local_discover("foo", &mdns)
            .expect_err("out-of-range mdns startup timeout");
        assert_eq!(error.code, "INVALID_SPEC", "{timeout}");
    }
    for timeout in [100u64, 3_600_000] {
        let direct = LocalSignalingSpecWire::Direct {
            signal_bind: None,
            peer: Some("127.0.0.1:19000".into()),
            ice_interface: Some("lo".into()),
            identity_dir: "/tmp/mxcat-local-timeout-identity".into(),
            startup_timeout_ms: Some(timeout),
            local_subnets: Vec::new(),
            remote_subnets: Vec::new(),
        };
        mxcat_runtime::validate_local_discover("foo", &direct).expect("inclusive direct bound");
        let mdns = LocalSignalingSpecWire::Mdns {
            signal_interface: "lo".into(),
            signal_port: None,
            ice_interface: None,
            identity_dir: "/tmp/mxcat-local-timeout-identity".into(),
            startup_timeout_ms: Some(timeout),
            lab_subnet: None,
            local_subnets: Vec::new(),
            remote_subnets: Vec::new(),
        };
        mxcat_runtime::validate_local_discover("foo", &mdns).expect("inclusive mdns bound");
    }
}
