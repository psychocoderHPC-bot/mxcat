// SPDX-FileCopyrightText: 2026 mxcat contributors
// SPDX-License-Identifier: MPL-2.0

#![cfg(not(feature = "local-signaling"))]

mod common;

use std::sync::Arc;
use std::time::Duration;

use mxcat_runtime::{DaemonConfig, IpcRequest, LocalSignalingSpecWire, RuntimeEngine};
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
        test_loopback: true,
        test_harness: true,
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
            test_loopback: true,
            test_harness: true,
        },
        authorization_method: None,
    };
    let error = client
        .call(IpcRequest::LocalConnect { job: connect })
        .await
        .expect_err("feature-off local connect must fail");
    assert!(
        error.code == "UNSUPPORTED_FEATURE" || error.code == "LOCAL_SIGNALING_UNSUPPORTED",
        "unexpected error: {error:?}"
    );

    cancel.cancel();
    let _ = tokio::time::timeout(Duration::from_secs(2), daemon).await;
}
