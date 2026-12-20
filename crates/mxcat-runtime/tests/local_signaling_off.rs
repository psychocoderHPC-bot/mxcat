// SPDX-FileCopyrightText: 2026 mxcat contributors
// SPDX-License-Identifier: MPL-2.0

#![cfg(not(feature = "local-signaling"))]

mod common;

use std::sync::Arc;
use std::time::Duration;

use mxcat_runtime::{
    DaemonConfig, FEATURE_LOCAL_SIGNALING_V1, IpcRequest, IpcResult, ListenerModeWire,
    LocalListenRequest, LocalSignalingSpecWire, RuntimeEngine,
};

#[test]
fn local_signaling_wire_json_carries_identity_dir_path_as_configuration() {
    let signaling = LocalSignalingSpecWire::Direct {
        signal_bind: None,
        peer: Some("127.0.0.1:19000".into()),
        ice_interface: Some("lo".into()),
        identity_dir: "/home/owner/private/mxcat-identity".into(),
        startup_timeout_ms: Some(1_000),
        local_subnets: Vec::new(),
        remote_subnets: Vec::new(),
    };
    let request = IpcRequest::LocalDiscover {
        name: "foo".into(),
        signaling,
    };
    let json = serde_json::to_string(&request).expect("serialize local request");
    assert!(
        json.contains("\"identity_dir\":\"/home/owner/private/mxcat-identity\""),
        "{json}"
    );
    assert!(!json.contains("BEGIN PRIVATE KEY"), "{json}");
}
use tokio_util::sync::CancellationToken;

#[tokio::test]
async fn feature_off_rejects_local_commands_with_typed_error() {
    let env = common::TestEnv::new();
    let paths = env.paths("local-off");
    let store = env.store(&paths);
    let engine = Arc::new(RuntimeEngine::production());
    let config = DaemonConfig::new(paths.clone()).expect("daemon config");
    let cancel = CancellationToken::new();
    let daemon = common::spawn_daemon(config, engine, store, cancel.clone()).await;
    let mut client = common::ready_client(&paths).await;

    let signaling = LocalSignalingSpecWire::Direct {
        signal_bind: None,
        peer: Some("127.0.0.1:19000".into()),
        ice_interface: Some("lo".into()),
        identity_dir: "/tmp/mxcat-local-test-identity".into(),
        startup_timeout_ms: Some(1_000),
        local_subnets: Vec::new(),
        remote_subnets: Vec::new(),
    };
    let error = client
        .call(IpcRequest::LocalDiscover {
            name: "foo".into(),
            signaling: signaling.clone(),
        })
        .await
        .expect_err("feature-off local discover must fail");
    assert!(
        error.code == "UNSUPPORTED_FEATURE" || error.code == "LOCAL_SIGNALING_UNSUPPORTED",
        "unexpected error: {error:?}"
    );
    assert!(error.message.contains("signaling.local.v1") || error.message.contains("not enabled"));
    let mut client = common::ready_client(&paths).await;

    let connect = mxcat_runtime::LocalConnectRequest {
        name: "foo".into(),
        bind: Some("127.0.0.1:28080".into()),
        interface: None,
        port: None,
        allow_from: Vec::new(),
        device: None,
        wait_ms: 0,
        discovery_timeout_ms: 1_000,
        ice: mxcat_runtime::IcePolicyWire {
            no_stun: true,
            turn: mxcat_runtime::TurnModeWire::Off,
            ..mxcat_runtime::IcePolicyWire::default()
        },
        signaling: LocalSignalingSpecWire::Direct {
            signal_bind: None,
            peer: Some("127.0.0.1:19000".into()),
            ice_interface: Some("lo".into()),
            identity_dir: "/tmp/mxcat-local-test-identity".into(),
            startup_timeout_ms: Some(1_000),
            local_subnets: Vec::new(),
            remote_subnets: Vec::new(),
        },
        authorization_method: None,
    };
    let error = client
        .call(IpcRequest::LocalConnect {
            job: connect.clone(),
        })
        .await
        .expect_err("feature-off local connect must fail");
    assert!(
        error.code == "UNSUPPORTED_FEATURE" || error.code == "LOCAL_SIGNALING_UNSUPPORTED",
        "unexpected error: {error:?}"
    );
    let mut client = common::ready_client(&paths).await;

    let listen_signaling = LocalSignalingSpecWire::Direct {
        signal_bind: Some("127.0.0.1:19000".into()),
        peer: None,
        ice_interface: Some("lo".into()),
        identity_dir: "/tmp/mxcat-local-test-identity".into(),
        startup_timeout_ms: None,
        local_subnets: Vec::new(),
        remote_subnets: Vec::new(),
    };
    let listen = LocalListenRequest {
        name: "foo".into(),
        target: "127.0.0.1:18080".into(),
        mode: ListenerModeWire::Exclusive,
        max_clients: None,
        heartbeat_ms: 20_000,
        timeout_ms: 120_000,
        handshake_timeout_ms: 30_000,
        ice: connect.ice.clone(),
        signaling: listen_signaling,
        authorization_method: None,
    };
    for request in [
        IpcRequest::LocalDiscover {
            name: "foo".into(),
            signaling: signaling.clone(),
        },
        IpcRequest::LocalConnect {
            job: connect.clone(),
        },
        IpcRequest::LocalListen {
            job: listen.clone(),
        },
    ] {
        assert!(
            request
                .mandatory_features()
                .iter()
                .any(|feature| feature == FEATURE_LOCAL_SIGNALING_V1),
            "local request must mandate signaling.local.v1"
        );
        assert!(
            request.validate().is_ok(),
            "feature-off wire validation stays local"
        );
    }
    let error = client
        .call(IpcRequest::LocalListen { job: listen })
        .await
        .expect_err("feature-off local listen must fail");
    assert!(
        error.code == "UNSUPPORTED_FEATURE" || error.code == "LOCAL_SIGNALING_UNSUPPORTED",
        "unexpected error: {error:?}"
    );
    let mut client = common::ready_client(&paths).await;

    let pong = client.call(IpcRequest::Ping).await.expect("ping");
    match pong {
        IpcResult::Pong {
            supported_features, ..
        } => assert!(
            !supported_features
                .iter()
                .any(|feature| feature == FEATURE_LOCAL_SIGNALING_V1),
            "feature-off daemon must not advertise local signaling"
        ),
        other => panic!("unexpected ping result: {other:?}"),
    }

    cancel.cancel();
    let _ = tokio::time::timeout(Duration::from_secs(2), daemon).await;
}

#[test]
fn local_discover_wire_enforces_startup_timeout_range() {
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
