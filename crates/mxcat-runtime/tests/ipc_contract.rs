// SPDX-FileCopyrightText: 2026 mxcat contributors
// SPDX-License-Identifier: MPL-2.0

mod common;

use std::fs;
use std::os::unix::net::UnixListener as StdUnixListener;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use common::*;
use mxcat_core::{CoreError, ErrorCode};
use mxcat_runtime::{
    ConnectRequest, DaemonConfig, DaemonExitReason, DaemonExitReport, FEATURE_FORWARDING_V1,
    FEATURE_LOGIN_DEVICE_CODE_V1, FixedPeerUid, FrameReadError, IcePolicyWire, IpcClient, IpcError,
    IpcRequest, IpcResponse, IpcResult, LinuxPeerUid, MAX_IPC_FRAME_BYTES, PRIVATE_REQUEST_MAGIC,
    PeerUidSource, PrivateRequestFrame, RequestFrame, ResponseFrame, SecretText, ServerFrame,
    WirePath, decode_client_request_frame, decode_frame, encode_frame, read_frame_bytes,
    write_frame_body,
};
use mxcat_tcp::TcpError;
use tokio::io::AsyncWriteExt;
use tokio::net::UnixStream;

struct SequencedPeerUid {
    expected: u32,
    calls: AtomicUsize,
}

impl PeerUidSource for SequencedPeerUid {
    fn peer_uid(&self, _stream: &UnixStream) -> Result<u32, String> {
        match self.calls.fetch_add(1, Ordering::SeqCst) {
            0 => Ok(self.expected.wrapping_add(1)),
            1 => Err("peer credentials unavailable".into()),
            _ => Ok(self.expected),
        }
    }
}

async fn shutdown_daemon(
    handle: tokio::task::JoinHandle<Result<DaemonExitReport, mxcat_runtime::DaemonError>>,
    cancel: tokio_util::sync::CancellationToken,
) -> DaemonExitReport {
    cancel.cancel();
    let report = tokio::time::timeout(Duration::from_secs(3), handle)
        .await
        .expect("daemon shutdown timeout")
        .expect("daemon join")
        .expect("clean daemon exit");
    assert_eq!(report.reason, DaemonExitReason::ShutdownRequested);
    assert_eq!(report.remaining_tasks, 0);
    assert!(!report.shutdown_timed_out);
    assert!(report.socket_removed);
    assert!(!report.accept_error);
    report
}

async fn connect_raw_when_bound(socket_path: &std::path::Path) -> UnixStream {
    for _ in 0..200 {
        if let Ok(stream) = UnixStream::connect(socket_path).await {
            return stream;
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    panic!("socket bound");
}

async fn assert_peer_dropped(mut stream: UnixStream, label: &str) {
    let frame = RequestFrame::new(request_id(label), IpcRequest::Devices);
    let _ = write_frame_body(&mut stream, &serde_json::to_vec(&frame).unwrap()).await;
    let mut buffer = [0u8; 1];
    let read = tokio::time::timeout(
        Duration::from_millis(500),
        tokio::io::AsyncReadExt::read(&mut stream, &mut buffer),
    )
    .await;
    assert!(
        matches!(read, Ok(Ok(0)) | Ok(Err(_))),
        "{label} peer must be dropped, got {read:?}"
    );
}

#[tokio::test]
async fn frame_size_malformed_and_unknown_fields_rejected() {
    let huge = "x".repeat(MAX_IPC_FRAME_BYTES + 1);
    let error = encode_frame(&serde_json::Value::String(huge)).expect_err("oversized encode");
    assert_eq!(error.code, "OVERSIZED_FRAME");
    assert_eq!(error.exit_code(), 2);

    let mut header = Vec::new();
    header.extend_from_slice(&((MAX_IPC_FRAME_BYTES + 1) as u32).to_be_bytes());
    let error = decode_frame::<RequestFrame>(&header).expect_err("oversized decode");
    assert_eq!(error.code, "OVERSIZED_FRAME");

    let (mut client, mut server) = tokio::io::duplex(64);
    client.write_all(&header).await.unwrap();
    let read_error = read_frame_bytes(&mut server)
        .await
        .expect_err("oversized read");
    assert!(matches!(read_error, FrameReadError::Oversized { .. }));

    let zero = [0u8; 4];
    let mut zero_wire = Vec::new();
    zero_wire.extend_from_slice(&zero);
    let error = decode_frame::<RequestFrame>(&zero_wire).expect_err("empty frame");
    assert_eq!(error.code, "MALFORMED_FRAME");

    let body = b"not-json";
    let mut malformed = Vec::new();
    malformed.extend_from_slice(&(body.len() as u32).to_be_bytes());
    malformed.extend_from_slice(body);
    let error = decode_frame::<RequestFrame>(&malformed).expect_err("malformed json");
    assert_eq!(error.code, "MALFORMED_FRAME");

    let unknown_field = serde_json::json!({
        "protocol": 1,
        "id": "req-1",
        "required_features": [],
        "request": {"op": "ping"},
        "extra": true
    });
    let error = encode_frame(&unknown_field).and_then(|wire| decode_frame::<RequestFrame>(&wire));
    assert!(error.is_err(), "unknown envelope field must be rejected");

    let unknown_request_field = serde_json::json!({
        "protocol": 1,
        "id": "req-2",
        "required_features": [],
        "request": {"op": "ping", "extra": 1}
    });
    let error =
        encode_frame(&unknown_request_field).and_then(|wire| decode_frame::<RequestFrame>(&wire));
    assert!(error.is_err(), "unknown request field must be rejected");
}

#[tokio::test]
async fn version_feature_and_missing_feature_fail_closed() {
    let env = TestEnv::new();
    let paths = env.paths("default");
    let config = DaemonConfig::new(paths.clone())
        .unwrap()
        .with_supported_features(vec![FEATURE_FORWARDING_V1.to_owned()])
        .with_peer_uid_source(std::sync::Arc::new(FixedPeerUid(
            mxcat_runtime::current_uid().unwrap(),
        )));
    let engine = std::sync::Arc::new(MockEngine::new());
    let store = env.store(&paths);
    let cancel = tokio_util::sync::CancellationToken::new();
    let handle = spawn_daemon(config, engine.clone(), store, cancel.clone()).await;
    let mut client = ready_client(&paths).await;

    let pong = client.call(IpcRequest::Ping).await.expect("ping");
    assert!(matches!(pong, IpcResult::Pong { .. }));

    let mut raw = UnixStream::connect(&paths.socket_path).await.unwrap();
    let wrong_version = RequestFrame {
        protocol: 2,
        id: request_id("version"),
        required_features: Vec::new(),
        request: IpcRequest::Ping,
    };
    write_frame_body(&mut raw, &serde_json::to_vec(&wrong_version).unwrap())
        .await
        .unwrap();
    let mut client_raw = IpcClient::from_stream(raw);
    let response = client_raw
        .recv_server_frame()
        .await
        .expect("version response");
    match response {
        ServerFrame::Response(ResponseFrame {
            response: IpcResponse::Error { error },
            ..
        }) => {
            assert_eq!(error.code, "IPC_VERSION_MISMATCH");
            assert_eq!(error.exit_status, 10);
        }
        other => panic!("expected version error, got {other:?}"),
    }

    let listen = IpcRequest::Listen {
        job: listen_request("foo", "127.0.0.1:4096"),
    };
    let error = client
        .call(listen.clone())
        .await
        .expect_err("feature unsupported");
    assert_eq!(error.code, "UNSUPPORTED_FEATURE");
    assert_eq!(error.exit_status, 10);

    // An old-style client omitting required features for a protected job is
    // rejected before the engine can see it.
    let mut raw = UnixStream::connect(&paths.socket_path).await.unwrap();
    let old_style = RequestFrame {
        protocol: 1,
        id: request_id("old-style"),
        required_features: Vec::new(),
        request: listen,
    };
    write_frame_body(&mut raw, &serde_json::to_vec(&old_style).unwrap())
        .await
        .unwrap();
    let mut client_raw = IpcClient::from_stream(raw);
    let response = client_raw
        .recv_server_frame()
        .await
        .expect("missing feature response");
    match response {
        ServerFrame::Response(ResponseFrame {
            response: IpcResponse::Error { error },
            ..
        }) => {
            assert_eq!(error.code, "MISSING_REQUIRED_FEATURE");
            assert_eq!(error.exit_status, 10);
        }
        other => panic!("expected missing feature error, got {other:?}"),
    }
    assert!(engine.started_jobs().is_empty());

    // Unknown required feature fails closed as well.
    let mut raw = UnixStream::connect(&paths.socket_path).await.unwrap();
    let unknown_feature = RequestFrame {
        protocol: 1,
        id: request_id("future-feature"),
        required_features: vec!["future.feature".to_owned()],
        request: IpcRequest::Ping,
    };
    write_frame_body(&mut raw, &serde_json::to_vec(&unknown_feature).unwrap())
        .await
        .unwrap();
    let mut client_raw = IpcClient::from_stream(raw);
    let response = client_raw
        .recv_server_frame()
        .await
        .expect("unknown feature response");
    match response {
        ServerFrame::Response(ResponseFrame {
            response: IpcResponse::Error { error },
            ..
        }) => assert_eq!(error.code, "UNSUPPORTED_FEATURE"),
        other => panic!("expected unsupported feature error, got {other:?}"),
    }

    let _ = shutdown_daemon(handle, cancel).await;
}

#[tokio::test]
async fn private_request_envelope_is_validated_before_wire_dispatch() {
    let env = TestEnv::new();
    let paths = env.paths("default");
    let config = DaemonConfig::new(paths.clone())
        .unwrap()
        .with_peer_uid_source(Arc::new(FixedPeerUid(
            mxcat_runtime::current_uid().unwrap(),
        )));
    let engine = Arc::new(MockEngine::new());
    let store = env.store(&paths);
    let cancel = tokio_util::sync::CancellationToken::new();
    let handle = spawn_daemon(config, engine.clone(), store, cancel.clone()).await;
    let mut client = ready_client(&paths).await;

    let secret = SecretText::new("SYNTHETIC-PRIVATE-SECRET");
    let wrong_protocol = RequestFrame {
        protocol: 2,
        id: request_id("private-v2"),
        required_features: vec![FEATURE_LOGIN_DEVICE_CODE_V1.to_owned()],
        request: IpcRequest::Unlock {
            passphrase: secret.clone(),
        },
    };
    let error = client
        .send_request(&wrong_protocol)
        .await
        .expect_err("wrong protocol must be rejected");
    assert_eq!(error.code, "IPC_VERSION_MISMATCH");

    let missing_feature = RequestFrame {
        protocol: 1,
        id: request_id("private-missing-feature"),
        required_features: Vec::new(),
        request: IpcRequest::Unlock {
            passphrase: secret.clone(),
        },
    };
    let error = client
        .send_request(&missing_feature)
        .await
        .expect_err("missing mandatory feature must be rejected");
    assert_eq!(error.code, "MISSING_REQUIRED_FEATURE");

    let extra_feature = RequestFrame {
        protocol: 1,
        id: request_id("private-extra-feature"),
        required_features: vec![
            FEATURE_LOGIN_DEVICE_CODE_V1.to_owned(),
            FEATURE_FORWARDING_V1.to_owned(),
        ],
        request: IpcRequest::Unlock {
            passphrase: secret.clone(),
        },
    };
    let error = client
        .send_request(&extra_feature)
        .await
        .expect_err("non-mandatory feature must be rejected");
    assert_eq!(error.code, "INVALID_REQUEST");

    assert!(
        engine.data().commands.is_empty(),
        "invalid private envelopes must not reach server dispatch"
    );
    let pong = client
        .call(IpcRequest::Ping)
        .await
        .expect("connection usable");
    assert!(matches!(pong, IpcResult::Pong { .. }));
    assert!(
        engine
            .data()
            .commands
            .iter()
            .all(|command| !command.contains("Unlock"))
    );

    let _ = shutdown_daemon(handle, cancel).await;
}

#[tokio::test]
async fn public_read_frame_bytes_returns_zeroizing_storage_for_private_login() {
    let login = IpcRequest::Login {
        user: "@alice:example.org".into(),
        homeserver: None,
        passphrase: Some(SecretText::new("SYNTHETIC-READ-SECRET")),
        strict_isolation: true,
        device_name: Some("mxcat@laptop".into()),
    };
    let id = request_id("private-login-read");
    let private = PrivateRequestFrame::new(id.clone(), login.clone()).expect("private frame");
    let body = private.encode_body().expect("encode private login");
    let (mut writer, mut reader) = tokio::io::duplex(4096);
    write_frame_body(&mut writer, &body)
        .await
        .expect("write private login");
    drop(writer);
    let received: zeroize::Zeroizing<Vec<u8>> = read_frame_bytes(&mut reader)
        .await
        .expect("read private login");
    let frame = decode_client_request_frame(&received).expect("decode private login");
    assert_eq!(frame.protocol, mxcat_runtime::IPC_PROTOCOL_VERSION);
    assert_eq!(frame.id, id);
    assert_eq!(frame.request, login);
}

#[tokio::test]
async fn malformed_and_oversized_wire_frames_get_errors_without_panic() {
    let env = TestEnv::new();
    let paths = env.paths("default");
    let config = DaemonConfig::new(paths.clone())
        .unwrap()
        .with_peer_uid_source(std::sync::Arc::new(FixedPeerUid(
            mxcat_runtime::current_uid().unwrap(),
        )));
    let engine = std::sync::Arc::new(MockEngine::new());
    let store = env.store(&paths);
    let cancel = tokio_util::sync::CancellationToken::new();
    let handle = spawn_daemon(config, engine, store, cancel.clone()).await;
    let _client = ready_client(&paths).await;

    let mut raw = UnixStream::connect(&paths.socket_path).await.unwrap();
    let body = b"broken";
    raw.write_all(&(body.len() as u32).to_be_bytes())
        .await
        .unwrap();
    raw.write_all(body).await.unwrap();
    let mut client = IpcClient::from_stream(raw);
    let frame = client
        .recv_server_frame()
        .await
        .expect("malformed response");
    match frame {
        ServerFrame::Response(ResponseFrame {
            response: IpcResponse::Error { error },
            ..
        }) => assert_eq!(error.code, "MALFORMED_FRAME"),
        other => panic!("expected malformed error, got {other:?}"),
    }

    let mut raw = UnixStream::connect(&paths.socket_path).await.unwrap();
    raw.write_all(&((MAX_IPC_FRAME_BYTES + 1) as u32).to_be_bytes())
        .await
        .unwrap();
    let mut client = IpcClient::from_stream(raw);
    let frame = tokio::time::timeout(Duration::from_secs(2), client.recv_server_frame())
        .await
        .expect("response timeout")
        .expect("oversized response");
    match frame {
        ServerFrame::Response(ResponseFrame {
            response: IpcResponse::Error { error },
            ..
        }) => assert_eq!(error.code, "OVERSIZED_FRAME"),
        other => panic!("expected oversized error, got {other:?}"),
    }

    let _ = shutdown_daemon(handle, cancel).await;
}

#[tokio::test]
async fn duplicate_request_id_is_rejected_without_re_execution() {
    let env = TestEnv::new();
    let paths = env.paths("default");
    let config = DaemonConfig::new(paths.clone()).unwrap();
    let engine = std::sync::Arc::new(MockEngine::new());
    let store = env.store(&paths);
    let cancel = tokio_util::sync::CancellationToken::new();
    let handle = spawn_daemon(config, engine.clone(), store, cancel.clone()).await;
    let mut client = ready_client(&paths).await;

    let frame = RequestFrame::new(request_id("dev-1"), IpcRequest::Devices);
    client.send_request(&frame).await.unwrap();
    match client.recv_server_frame().await.unwrap() {
        ServerFrame::Response(ResponseFrame {
            response:
                IpcResponse::Ok {
                    result: IpcResult::Devices { .. },
                },
            ..
        }) => {}
        other => panic!("expected devices result, got {other:?}"),
    }
    client.send_request(&frame).await.unwrap();
    match client.recv_server_frame().await.unwrap() {
        ServerFrame::Response(ResponseFrame {
            response: IpcResponse::Error { error },
            id,
            ..
        }) => {
            assert_eq!(id.as_str(), "dev-1");
            assert_eq!(error.code, "DUPLICATE_REQUEST_ID");
            assert_eq!(error.exit_code(), 2);
        }
        other => panic!("expected duplicate error, got {other:?}"),
    }
    assert_eq!(engine.device_calls(), 1, "duplicate must not re-execute");
    let result = client
        .call_with_id(request_id("dev-2"), IpcRequest::Devices)
        .await
        .expect("fresh id works");
    assert!(matches!(result, IpcResult::Devices { .. }));
    assert_eq!(engine.device_calls(), 2);

    let _ = shutdown_daemon(handle, cancel).await;
}

#[tokio::test]
async fn peer_uid_accept_and_reject_via_injected_credentials() {
    let uid = mxcat_runtime::current_uid().unwrap();

    // Real Linux SO_PEERCRED path accepts the same user.
    let env = TestEnv::new();
    let paths = env.paths("default");
    let config = DaemonConfig::new(paths.clone()).unwrap();
    let engine = std::sync::Arc::new(MockEngine::new());
    let store = env.store(&paths);
    let cancel = tokio_util::sync::CancellationToken::new();
    let handle = spawn_daemon(config, engine, store, cancel.clone()).await;
    let mut client = ready_client(&paths).await;
    assert!(matches!(
        client.call(IpcRequest::Ping).await.unwrap(),
        IpcResult::Pong { .. }
    ));
    assert!(
        matches!(LinuxPeerUid.peer_uid(&UnixStream::connect(&paths.socket_path).await.unwrap()), Ok(found) if found == uid)
    );
    let report = shutdown_daemon(handle, cancel).await;
    assert_eq!(report.reason, DaemonExitReason::ShutdownRequested);

    // Sequenced credentials: foreign UID, credential error, then the expected
    // UID. Both rejected peers must be dropped before the daemon accepts Ping.
    let env = TestEnv::new();
    let paths = env.paths("default");
    let sequenced = Arc::new(SequencedPeerUid {
        expected: uid,
        calls: AtomicUsize::new(0),
    });
    let config = DaemonConfig::new(paths.clone())
        .unwrap()
        .with_peer_uid_source(sequenced.clone());
    let engine = std::sync::Arc::new(MockEngine::new());
    let store = env.store(&paths);
    let cancel = tokio_util::sync::CancellationToken::new();
    let handle = spawn_daemon(config, engine.clone(), store, cancel.clone()).await;

    // The daemon binds asynchronously; the first successful connect consumes
    // the foreign-UID rejection branch.
    let foreign = connect_raw_when_bound(&paths.socket_path).await;
    assert_peer_dropped(foreign, "foreign-uid").await;
    assert_eq!(engine.device_calls(), 0);

    let unverified = UnixStream::connect(&paths.socket_path)
        .await
        .expect("second peer connection");
    assert_peer_dropped(unverified, "credential-error").await;
    assert_eq!(engine.device_calls(), 0);
    assert_eq!(sequenced.calls.load(Ordering::SeqCst), 2);

    let mut client = IpcClient::connect(&paths.socket_path)
        .await
        .expect("expected peer accepted");
    let pong = client
        .call(IpcRequest::Ping)
        .await
        .expect("expected peer ping");
    assert!(matches!(pong, IpcResult::Pong { .. }));
    assert_eq!(sequenced.calls.load(Ordering::SeqCst), 3);
    assert!(engine.started_jobs().is_empty());
    drop(client);

    let report = shutdown_daemon(handle, cancel).await;
    assert_eq!(report.reason, DaemonExitReason::ShutdownRequested);
    assert_eq!(report.remaining_tasks, 0);
    assert!(!report.shutdown_timed_out);
    assert!(report.socket_removed);
}

#[tokio::test]
async fn wire_path_preserves_non_utf8_bytes_explicitly() {
    use std::ffi::OsString;
    use std::os::unix::ffi::OsStringExt;

    let original = PathBuf::from(OsString::from_vec(b"logs/\xff\xfe-data.txt".to_vec()));
    let wire = WirePath::from_path(&original).unwrap();
    assert!(wire.is_lossy_encoded());
    assert!(wire.text.contains('\u{fffd}'));
    assert!(wire.raw_hex.is_some());
    assert_eq!(wire.to_path_buf().unwrap(), original);

    let request = IpcRequest::Doctor {
        network: false,
        config_path: Some(wire.clone()),
    };
    let frame = RequestFrame::new(request_id("doctor-path"), request);
    let encoded = encode_frame(&frame).unwrap();
    let decoded: RequestFrame = decode_frame(&encoded).unwrap();
    assert_eq!(decoded, frame);

    let invalid = WirePath {
        text: "bad".into(),
        raw_hex: Some("abc".into()),
    };
    assert!(invalid.to_path_buf().is_err());
    let nul = WirePath {
        text: "bad".into(),
        raw_hex: Some("00".into()),
    };
    assert!(nul.to_path_buf().is_err());
}

fn connect_request_for_policy(
    bind: Option<&str>,
    interface: Option<&str>,
    allow_from: &[&str],
) -> ConnectRequest {
    ConnectRequest {
        name: "foo".into(),
        bind: bind.map(str::to_owned),
        interface: interface.map(str::to_owned),
        port: (bind.is_none() && interface.is_none()).then_some(18080),
        allow_from: allow_from.iter().map(|value| (*value).to_owned()).collect(),
        device: None,
        wait_ms: 0,
        discovery_timeout_ms: 3_000,
        ice: IcePolicyWire {
            network_consent: true,
            ..IcePolicyWire::default()
        },
    }
}

#[test]
fn connect_request_source_policy_uses_stable_tcp_codes() {
    let cases = [
        (
            connect_request_for_policy(Some("192.168.50.10:18080"), None, &[]),
            "SOURCE_POLICY_REQUIRED",
            "explicit non-loopback bind without allow_from",
        ),
        (
            connect_request_for_policy(None, Some("enp3s0"), &[]),
            "SOURCE_POLICY_REQUIRED",
            "interface bind without allow_from",
        ),
        (
            connect_request_for_policy(Some("127.0.0.1:18080"), None, &["192.168.50.21/32"]),
            "INVALID_ENDPOINT",
            "explicit loopback bind with allow_from",
        ),
        (
            connect_request_for_policy(None, Some("lo"), &["192.168.50.21/32"]),
            "INVALID_ENDPOINT",
            "loopback interface with allow_from",
        ),
        (
            connect_request_for_policy(Some("192.168.50.10:18080"), None, &["fd00::/8"]),
            "INVALID_ENDPOINT",
            "explicit bind family mismatch",
        ),
        (
            connect_request_for_policy(None, Some("enp3s0"), &["fd00::/8"]),
            "INVALID_ENDPOINT",
            "interface bind family mismatch",
        ),
    ];
    for (request, expected_code, label) in cases {
        let error = request.validate().expect_err(label);
        assert_eq!(error.code, expected_code, "{label}: {error:?}");
        assert_eq!(error.exit_code(), 2, "{label}");
    }

    connect_request_for_policy(None, Some("lo"), &[])
        .validate()
        .expect("loopback interface with implicit policy validates");
    connect_request_for_policy(Some("192.168.50.10:18080"), None, &["192.168.50.21/32"])
        .validate()
        .expect("explicit non-loopback bind with matching allow_from validates");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn connect_source_policy_errors_are_returned_before_engine_dispatch() {
    let env = TestEnv::new();
    let paths = env.paths("default");
    let config = DaemonConfig::new(paths.clone())
        .unwrap()
        .with_peer_uid_source(std::sync::Arc::new(FixedPeerUid(
            mxcat_runtime::current_uid().unwrap(),
        )));
    let engine = std::sync::Arc::new(MockEngine::new());
    let store = env.store(&paths);
    let cancel = tokio_util::sync::CancellationToken::new();
    let handle = spawn_daemon(config, engine.clone(), store, cancel.clone()).await;
    let mut client = ready_client(&paths).await;

    let request = connect_request_for_policy(None, Some("enp3s0"), &[]);
    let error = client
        .call(IpcRequest::Connect { job: request })
        .await
        .expect_err("missing source policy must be rejected");
    assert_eq!(error.code, "SOURCE_POLICY_REQUIRED");
    assert_eq!(error.exit_code(), 2);
    assert!(engine.started_jobs().is_empty());

    let request = connect_request_for_policy(None, Some("lo"), &["fd00::/8"]);
    let error = client
        .call(IpcRequest::Connect { job: request })
        .await
        .expect_err("loopback interface allow_from must be rejected");
    assert_eq!(error.code, "INVALID_ENDPOINT");
    assert!(engine.started_jobs().is_empty());

    let _ = shutdown_daemon(handle, cancel).await;
}

#[test]
fn error_mapping_uses_core_and_tcp_exit_codes() {
    let core = CoreError::new(ErrorCode::AuthDenied, "denied");
    let ipc = IpcError::from_core(&core);
    assert_eq!(ipc.code, "AUTH_DENIED");
    assert_eq!(ipc.exit_code(), 10);
    assert!(!ipc.retryable);
    assert!(ipc.recovery.is_some());

    let tcp_bind = TcpError::AddressInUse("in use".into());
    let ipc = IpcError::from_tcp(&tcp_bind);
    assert_eq!(ipc.code, "ADDRESS_IN_USE");
    assert_eq!(ipc.exit_code(), 8);
    assert_eq!(mxcat_runtime::exit_code_for_tcp(&tcp_bind), 8);

    let tcp_interface = TcpError::BindAddressRequired("interface has no address".into());
    assert_eq!(
        tcp_interface.exit_status(),
        mxcat_core::ExitStatus::LocalSocket
    );
    let ipc = IpcError::from_tcp(&tcp_interface);
    assert_eq!(ipc.code, "BIND_ADDRESS_REQUIRED");
    assert_eq!(ipc.exit_status, 8);
    assert_eq!(ipc.exit_code(), 8);
    assert_eq!(mxcat_runtime::exit_code_for_tcp(&tcp_interface), 8);

    let tcp_invalid = TcpError::InvalidEndpoint("bad".into());
    let ipc = IpcError::from_tcp(&tcp_invalid);
    assert_eq!(ipc.exit_code(), 2);
    assert_eq!(mxcat_runtime::exit_code_for_core(&core), 10);
    assert_eq!(
        mxcat_runtime::exit_code_for_status(mxcat_core::ExitStatus::Ambiguous),
        5
    );
}

#[test]
fn privacy_doctor_and_approval_ipc_contract_fields() {
    let login = IpcRequest::Login {
        user: "@you:example.org".into(),
        homeserver: None,
        passphrase: None,
        strict_isolation: true,
        device_name: Some("mxcat@laptop".into()),
    };
    let frame = RequestFrame::new(request_id("privacy-login"), login.clone());
    let encoded = encode_frame(&frame).expect("encode login");
    let decoded: RequestFrame = decode_frame(&encoded).expect("decode login");
    assert_eq!(decoded, frame);

    // Legacy login frames without the field remain canonical at default false.
    let legacy = serde_json::json!({
        "protocol": 1,
        "id": "legacy-login",
        "required_features": ["login.device-code.v1"],
        "request": {"op": "login", "user": "@you:example.org"}
    });
    let legacy_wire = encode_frame(&legacy).expect("encode legacy");
    let legacy_decoded: RequestFrame = decode_frame(&legacy_wire).expect("decode legacy");
    match legacy_decoded.request {
        IpcRequest::Login {
            strict_isolation,
            device_name,
            ..
        } => {
            assert!(!strict_isolation);
            assert!(device_name.is_none());
        }
        other => panic!("expected login, got {other:?}"),
    }

    // A valid bounded name passes validation; invalid names fail closed with
    // the typed invalid-request error.
    let mut valid_name = login.clone();
    if let IpcRequest::Login { device_name, .. } = &mut valid_name {
        *device_name = Some("mxcat@work laptop".into());
    }
    valid_name.validate().expect("valid device name");
    let mut invalid_names = Vec::new();
    for name in ["", " leading", "trailing ", "line\nbreak", &"x".repeat(101)] {
        let mut request = login.clone();
        if let IpcRequest::Login { device_name, .. } = &mut request {
            *device_name = Some(name.to_owned());
        }
        invalid_names.push(request.validate().expect_err(name));
    }
    for error in invalid_names {
        assert_eq!(error.code, "INVALID_REQUEST");
        assert_eq!(error.exit_code(), 2);
    }

    let started = IpcResult::LoginStarted {
        scope_warning: Some(mxcat_runtime::SCOPE_WARNING.to_owned()),
        user: "@you:example.org".into(),
        homeserver: Some("https://matrix.example.org".into()),
        state: "device_code_pending".into(),
        method: Some("device_code".into()),
        login_id: Some("login-1".into()),
        verification_uri: Some("https://verify.example/device".into()),
        verification_uri_complete: None,
        user_code: Some("ABCD-1234".into()),
        interval_ms: Some(5_000),
        expires_at_ms: Some(10_000),
    };
    let started_json = serde_json::to_value(&started).expect("login started json");
    assert_eq!(started_json["scope_warning"], mxcat_runtime::SCOPE_WARNING);

    let approval = mxcat_runtime::ApprovalRequestInfo {
        request: "req-1".into(),
        account: Some("@you:example.org".into()),
        device_label: Some("mxcat@laptop".into()),
        device: "DEVICE1".into(),
        fingerprint: Some("ABCD 1234".into()),
        expires_in_ms: Some(60_000),
        confirmation_phrase: Some("WORD-WORD-WORD-WORD".into()),
    };
    let approval_json = serde_json::to_value(&approval).expect("approval json");
    assert_eq!(approval_json["account"], "@you:example.org");
    assert_eq!(approval_json["device_label"], "mxcat@laptop");
    assert_eq!(approval_json["device"], "DEVICE1");
    assert_eq!(approval_json["fingerprint"], "ABCD 1234");
    assert_eq!(approval_json["expires_in_ms"], 60_000);
    let approval_body = serde_json::to_vec(&approval).expect("approval body");
    let parsed: mxcat_runtime::ApprovalRequestInfo =
        mxcat_runtime::ipc::parse_strict(&approval_body).expect("strict approval");
    assert_eq!(parsed, approval);

    let doctor = IpcResult::Doctor {
        checks: vec![mxcat_runtime::DoctorCheck {
            name: "privacy_mode".into(),
            ok: true,
            detail: "filtered_sync_only".into(),
        }],
        effective_account: Some("@you:example.org".into()),
        privacy_mode: Some("filtered_sync_only".into()),
        isolation_mode: Some("standard".into()),
        token_mode: Some("broad_oauth_client_scope".into()),
    };
    let doctor_json = serde_json::to_value(&doctor).expect("doctor json");
    assert_eq!(doctor_json["effective_account"], "@you:example.org");
    assert_eq!(doctor_json["privacy_mode"], "filtered_sync_only");
    assert_eq!(doctor_json["isolation_mode"], "standard");
    assert_eq!(doctor_json["token_mode"], "broad_oauth_client_scope");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn generic_json_secret_requests_are_rejected_by_the_daemon() {
    let env = TestEnv::new();
    let paths = env.paths("default");
    let config = DaemonConfig::new(paths.clone())
        .unwrap()
        .with_peer_uid_source(std::sync::Arc::new(FixedPeerUid(
            mxcat_runtime::current_uid().unwrap(),
        )));
    let engine = std::sync::Arc::new(MockEngine::new());
    let store = env.store(&paths);
    let cancel = tokio_util::sync::CancellationToken::new();
    let handle = spawn_daemon(config, engine, store, cancel.clone()).await;
    let _client = ready_client(&paths).await;

    for (id, body) in [
        (
            "json-login-no-passphrase",
            r#"{"protocol":1,"id":"json-login-no-passphrase","required_features":["login.device-code.v1"],"request":{"op":"login","user":"@you:example.org"}}"#,
        ),
        (
            "json-login-inline-passphrase",
            r#"{"protocol":1,"id":"json-login-inline-passphrase","required_features":["login.device-code.v1"],"request":{"op":"login","user":"@you:example.org","passphrase":"SYNTHETIC-PASSPHRASE"}}"#,
        ),
        (
            "json-totp-code",
            r#"{"protocol":1,"id":"json-totp-code","required_features":["authz.totp-v1"],"request":{"op":"totp_verify","name":"work","code":"012345"}}"#,
        ),
    ] {
        let mut stream = UnixStream::connect(&paths.socket_path).await.unwrap();
        write_frame_body(&mut stream, body.as_bytes())
            .await
            .unwrap();
        let response_body = read_frame_bytes(&mut stream).await.unwrap();
        let text = String::from_utf8_lossy(&response_body);
        assert!(
            text.contains("INVALID_REQUEST") || text.contains("MALFORMED_FRAME"),
            "request {id} was not rejected: {text}"
        );
        assert!(!text.contains("SYNTHETIC-PASSPHRASE"));
        assert!(!text.contains("012345"));
    }
    let _ = shutdown_daemon(handle, cancel).await;
}

#[tokio::test]
async fn client_rejects_unsafe_socket_identity_before_writing() {
    let env = TestEnv::new();
    let paths = env.paths("default");
    paths.prepare_runtime().unwrap();
    let uid = mxcat_runtime::current_uid().unwrap();

    // A world-accessible socket is refused before the client connects.
    let listener = StdUnixListener::bind(&paths.socket_path).unwrap();
    listener.set_nonblocking(true).unwrap();
    set_mode(&paths.socket_path, 0o666);
    let error = IpcClient::connect(&paths.socket_path)
        .await
        .expect_err("0666 socket must be rejected");
    assert_eq!(error.code, "IPC_FAILURE");
    assert_eq!(
        listener.accept().unwrap_err().kind(),
        std::io::ErrorKind::WouldBlock,
        "unsafe socket must not receive a connection"
    );
    drop(listener);
    fs::remove_file(&paths.socket_path).unwrap();

    // A shared/permissive XDG runtime base is refused even with private
    // profile directories and a private socket.
    let listener = StdUnixListener::bind(&paths.socket_path).unwrap();
    set_mode(&paths.socket_path, 0o600);
    set_mode(&paths.runtime_base, 0o755);
    let error = IpcClient::connect(&paths.socket_path)
        .await
        .expect_err("shared runtime base must be rejected");
    assert_eq!(error.code, "IPC_FAILURE");
    assert!(!error.retryable);
    set_mode(&paths.runtime_base, 0o700);
    drop(listener);
    fs::remove_file(&paths.socket_path).unwrap();

    // Owner and peer credential mismatches are rejected fail-closed, while
    // the legitimate same-user path still connects.
    let listener = StdUnixListener::bind(&paths.socket_path).unwrap();
    set_mode(&paths.socket_path, 0o600);
    let error = IpcClient::connect_with_security(
        &paths.socket_path,
        uid,
        Arc::new(FixedPeerUid(uid.wrapping_add(1))),
    )
    .await
    .expect_err("foreign peer uid must be rejected");
    assert_eq!(error.code, "IPC_FAILURE");
    assert!(!error.retryable);
    let error = IpcClient::connect_with_security(
        &paths.socket_path,
        uid.wrapping_add(1),
        Arc::new(FixedPeerUid(uid.wrapping_add(1))),
    )
    .await
    .expect_err("foreign socket owner must be rejected");
    assert_eq!(error.code, "IPC_FAILURE");
    assert!(!error.retryable);
    assert!(
        error.message.contains("socket is owned by another user"),
        "foreign socket owner must hit the socket ownership check: {error:?}"
    );
    let _client =
        IpcClient::connect_with_security(&paths.socket_path, uid, Arc::new(FixedPeerUid(uid)))
            .await
            .expect("same-uid socket connects");
    drop(listener);
    fs::remove_file(&paths.socket_path).unwrap();
}

#[test]
fn wire_path_round_trips_invalid_bytes_near_limit() {
    use std::ffi::OsString;
    use std::os::unix::ffi::OsStringExt;

    let original = PathBuf::from(OsString::from_vec(vec![0xff; 1366]));
    let wire = WirePath::from_path(&original).unwrap();
    assert!(wire.is_lossy_encoded());
    assert!(wire.text.len() > mxcat_runtime::ipc::MAX_WIRE_PATH_BYTES);
    assert_eq!(wire.to_path_buf().unwrap(), original);

    let request = IpcRequest::Doctor {
        network: false,
        config_path: Some(wire),
    };
    let frame = RequestFrame::new(request_id("doctor-invalid-limit"), request);
    let encoded = encode_frame(&frame).unwrap();
    let decoded: RequestFrame = decode_frame(&encoded).unwrap();
    assert_eq!(decoded, frame);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn private_version_mismatch_preserves_request_id_and_surfaces_error() {
    let env = TestEnv::new();
    let paths = env.paths("default");
    let config = DaemonConfig::new(paths.clone())
        .unwrap()
        .with_peer_uid_source(Arc::new(FixedPeerUid(
            mxcat_runtime::current_uid().unwrap(),
        )));
    let engine = Arc::new(MockEngine::new());
    let store = env.store(&paths);
    let cancel = tokio_util::sync::CancellationToken::new();
    let handle = spawn_daemon(config, engine, store, cancel.clone()).await;
    let _client = ready_client(&paths).await;

    let id = request_id("private-version-mismatch");
    let private = PrivateRequestFrame::new(
        id.clone(),
        IpcRequest::Unlock {
            passphrase: mxcat_runtime::SecretText::new("SYNTHETIC-VERSION-SECRET"),
        },
    )
    .unwrap();
    let mut body = (*private.encode_body().unwrap()).clone();
    let version_offset = PRIVATE_REQUEST_MAGIC.len();
    body[version_offset..version_offset + 2].copy_from_slice(&2u16.to_be_bytes());
    let mut stream = UnixStream::connect(&paths.socket_path).await.unwrap();
    write_frame_body(&mut stream, &body).await.unwrap();
    let mut client = IpcClient::from_stream(stream);
    match client.recv_server_frame().await.unwrap() {
        ServerFrame::Response(ResponseFrame {
            id: response_id,
            response: IpcResponse::Error { error },
            ..
        }) => {
            assert_eq!(response_id, id);
            assert_eq!(error.code, "IPC_VERSION_MISMATCH");
        }
        other => panic!("expected version mismatch response, got {other:?}"),
    }

    // The client also surfaces IPC_VERSION_MISMATCH if a peer uses the
    // synthetic invalid id for a version-mismatch error response.
    let (client_stream, mut server_stream) = UnixStream::pair().unwrap();
    let server = tokio::spawn(async move {
        let _ = read_frame_bytes(&mut server_stream).await.unwrap();
        let response = ResponseFrame {
            protocol: mxcat_runtime::IPC_PROTOCOL_VERSION,
            id: mxcat_runtime::RequestId::new("invalid").unwrap(),
            response: IpcResponse::Error {
                error: IpcError::version_mismatch(),
            },
        };
        write_frame_body(&mut server_stream, &serde_json::to_vec(&response).unwrap())
            .await
            .unwrap();
    });
    let mut synthetic_client = IpcClient::from_stream(client_stream);
    let error = synthetic_client
        .call_with_id(request_id("client-version-mismatch"), IpcRequest::Ping)
        .await
        .unwrap_err();
    assert_eq!(error.code, "IPC_VERSION_MISMATCH");
    server.await.unwrap();

    let _ = shutdown_daemon(handle, cancel).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn connect_if_running_handles_absent_stale_unsafe_and_live_daemon() {
    let env = TestEnv::new();
    let paths = env.paths("default");

    // Missing runtime directories/socket mean no running daemon.
    let absent = IpcClient::connect_if_running(&paths.socket_path)
        .await
        .expect("absent socket");
    assert!(absent.is_none());
    assert!(!paths.runtime_dir.exists());

    // A stale socket file with no accepting process is also treated as absent.
    paths.prepare_runtime().unwrap();
    let stale = StdUnixListener::bind(&paths.socket_path).unwrap();
    set_mode(&paths.socket_path, 0o600);
    drop(stale);
    assert!(paths.socket_path.exists());
    assert!(
        IpcClient::connect_if_running(&paths.socket_path)
            .await
            .expect("stale socket")
            .is_none()
    );
    fs::remove_file(&paths.socket_path).unwrap();

    // Unsafe socket permissions stay fail-closed instead of looking absent.
    let unsafe_listener = StdUnixListener::bind(&paths.socket_path).unwrap();
    set_mode(&paths.socket_path, 0o666);
    let error = IpcClient::connect_if_running(&paths.socket_path)
        .await
        .expect_err("unsafe socket must fail");
    assert_eq!(error.code, "IPC_FAILURE");
    assert!(
        error.message.contains("permissions"),
        "unexpected error: {}",
        error.message
    );
    drop(unsafe_listener);
    fs::remove_file(&paths.socket_path).unwrap();

    // A live daemon returns a connected client that can complete a request.
    let config = DaemonConfig::new(paths.clone())
        .unwrap()
        .with_peer_uid_source(std::sync::Arc::new(FixedPeerUid(
            mxcat_runtime::current_uid().unwrap(),
        )));
    let engine = std::sync::Arc::new(MockEngine::new());
    let store = env.store(&paths);
    let cancel = tokio_util::sync::CancellationToken::new();
    let handle = spawn_daemon(config, engine, store, cancel.clone()).await;
    let _ready = ready_client(&paths).await;
    let mut client = IpcClient::connect_if_running(&paths.socket_path)
        .await
        .expect("live connect")
        .expect("running daemon");
    let pong = client.call(IpcRequest::Ping).await.expect("ping");
    assert!(matches!(pong, IpcResult::Pong { .. }));
    let _ = shutdown_daemon(handle, cancel).await;
}

#[test]
fn totp_request_nonce_fields_match_ipc_schema_and_private_frames() {
    let enrollment_id = "e".repeat(32);
    let nonce = "d".repeat(32);
    let qr = IpcRequest::TotpEnrollmentQr {
        enrollment_id: enrollment_id.clone(),
        nonce: nonce.clone(),
    };
    let qr_json = serde_json::to_value(&qr).expect("serialize enrollment qr request");
    assert_eq!(qr_json["op"], "totp_enrollment_qr");
    assert_eq!(qr_json["enrollment_id"], enrollment_id);
    assert_eq!(qr_json["nonce"], nonce);

    let cancel = IpcRequest::TotpInitCancel {
        enrollment_id: enrollment_id.clone(),
        nonce: nonce.clone(),
    };
    let cancel_json = serde_json::to_value(&cancel).expect("serialize enrollment cancel request");
    assert_eq!(cancel_json["op"], "totp_init_cancel");
    assert_eq!(cancel_json["enrollment_id"], enrollment_id);
    assert_eq!(cancel_json["nonce"], nonce);

    let confirm = IpcRequest::TotpInitConfirm {
        enrollment_id: enrollment_id.clone(),
        nonce: nonce.clone(),
        code: mxcat_runtime::SecretText::new("012345"),
    };
    let rotate = IpcRequest::TotpRotateConfirm {
        enrollment_id,
        nonce: nonce.clone(),
        code: mxcat_runtime::SecretText::new("012345"),
    };
    let respond = IpcRequest::TotpRespond {
        job: "c1".into(),
        nonce: nonce.clone(),
        code: mxcat_runtime::SecretText::new("012345"),
    };
    for (label, request) in [
        ("init-confirm", confirm),
        ("rotate-confirm", rotate),
        ("respond", respond),
    ] {
        assert!(request.requires_private_transport(), "{label}");
        let id = request_id(&format!("nonce-{label}"));
        let frame = PrivateRequestFrame::new(id.clone(), request.clone()).expect("private frame");
        let body = frame.encode_body().expect("encode private frame");
        let decoded = PrivateRequestFrame::decode_body(&body).expect("decode private frame");
        assert_eq!(decoded.request_id(), &id, "{label}");
        assert_eq!(decoded.request(), &request, "{label}");
        let json = serde_json::to_value(&request).expect("serialize request metadata");
        let serialized = json.to_string();
        assert!(!serialized.contains("012345"), "{label} JSON leaked code");
        assert_eq!(json["nonce"], nonce, "{label} nonce field");
    }
}
