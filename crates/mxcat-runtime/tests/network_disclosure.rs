// SPDX-FileCopyrightText: 2026 mxcat contributors
// SPDX-License-Identifier: MPL-2.0

mod common;

use std::sync::Arc;

use common::*;
use mxcat_runtime::{
    DaemonConfig, FixedPeerUid, IcePolicyWire, IpFamilyWire, IpcRequest, IpcResult, ListenRequest,
    ProfileStateStore, RequestFrame, StateStore, TurnModeWire, UnlockablePassphraseKeyProvider,
    decode_frame, encode_frame, network_disclosure_for_wire,
};
use tokio_util::sync::CancellationToken;

fn host_only_ice() -> IcePolicyWire {
    IcePolicyWire {
        stun: Vec::new(),
        no_stun: true,
        turn: TurnModeWire::Off,
        relay_only: false,
        ip_family: IpFamilyWire::Auto,
        network_consent: false,
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn daemon_requires_disclosure_before_starting_stun_turn_jobs() {
    let env = TestEnv::new();
    let paths = env.paths("default");
    let config = DaemonConfig::new(paths.clone())
        .unwrap()
        .with_peer_uid_source(Arc::new(FixedPeerUid(
            mxcat_runtime::current_uid().unwrap(),
        )));
    let engine = Arc::new(MockEngine::new());
    let store = env.store(&paths);
    let cancel = CancellationToken::new();
    let handle = spawn_daemon(
        config,
        engine.clone() as Arc<dyn mxcat_runtime::EngineHandler>,
        store,
        cancel.clone(),
    )
    .await;
    let mut client = ready_client(&paths).await;

    // Default STUN without confirmation returns the disclosure and starts nothing.
    let mut request = listen_request("foo", "127.0.0.1:4096");
    request.ice = IcePolicyWire::default();
    let result = client
        .call(IpcRequest::Listen {
            job: request.clone(),
        })
        .await
        .expect("listen");
    let disclosure = match result {
        IpcResult::NetworkDisclosureRequired { disclosure } => disclosure,
        other => panic!("expected disclosure requirement, got {other:?}"),
    };
    assert_eq!(disclosure.stun_hosts, vec!["stun:stun.cloudflare.com:3478"]);
    assert_eq!(disclosure.turn_mode, TurnModeWire::Off);
    assert!(disclosure.contacts_external);
    assert!(disclosure.requires_confirmation());
    let rendered = disclosure.render_text();
    assert!(
        rendered.contains("stun:stun.cloudflare.com:3478"),
        "{rendered}"
    );
    assert!(rendered.contains("public source IP address"), "{rendered}");
    assert!(rendered.contains("source UDP port"), "{rendered}");
    assert!(rendered.contains("request timing"), "{rendered}");
    assert!(
        rendered.contains("refusal starts no network gathering"),
        "{rendered}"
    );
    assert!(engine.started_jobs().is_empty());
    match client
        .call(IpcRequest::Status { job: None })
        .await
        .expect("status")
    {
        IpcResult::Status { jobs } => assert!(jobs.is_empty()),
        other => panic!("expected status, got {other:?}"),
    }

    // Configured replacement STUN host and Matrix TURN are rendered before any job exists.
    let mut connect = connect_request("foo", "127.0.0.1:8080");
    connect.ice = IcePolicyWire {
        stun: vec!["stun:stun.internal.example:3478".to_owned()],
        no_stun: false,
        turn: TurnModeWire::Matrix,
        relay_only: false,
        ip_family: IpFamilyWire::Auto,
        network_consent: false,
    };
    let result = client
        .call(IpcRequest::Connect { job: connect })
        .await
        .expect("connect");
    let disclosure = match result {
        IpcResult::NetworkDisclosureRequired { disclosure } => disclosure,
        other => panic!("expected disclosure requirement, got {other:?}"),
    };
    assert_eq!(
        disclosure.stun_hosts,
        vec!["stun:stun.internal.example:3478"]
    );
    assert_eq!(disclosure.turn_mode, TurnModeWire::Matrix);
    let rendered = disclosure.render_text();
    assert!(
        rendered.contains("stun:stun.internal.example:3478"),
        "{rendered}"
    );
    assert!(!rendered.contains("stun.cloudflare.com"), "{rendered}");
    assert!(
        rendered.contains("homeserver-provided Matrix relay"),
        "{rendered}"
    );
    assert!(
        rendered.contains("GET /_matrix/client/v3/voip/turnServer"),
        "{rendered}"
    );
    assert!(
        rendered.contains("relayed traffic volume and endpoints"),
        "{rendered}"
    );
    assert!(engine.started_jobs().is_empty());

    // Explicit confirmation lets the same request start the job.
    let mut consented = request.clone();
    consented.ice.network_consent = true;
    let result = client
        .call(IpcRequest::Listen { job: consented })
        .await
        .expect("consented listen");
    assert!(matches!(result, IpcResult::JobAccepted { .. }));
    wait_until(|| !engine.started_jobs().is_empty()).await;
    let _ = client
        .call(IpcRequest::Stop {
            selector: stop_by_name("foo"),
        })
        .await
        .expect("stop listener");

    // Host-only policy contacts no external host and remains usable non-interactively.
    let mut host_only = listen_request("bar", "127.0.0.1:4097");
    host_only.ice = host_only_ice();
    let result = client
        .call(IpcRequest::Listen { job: host_only })
        .await
        .expect("host-only listen");
    assert!(matches!(result, IpcResult::JobAccepted { .. }));

    cancel.cancel();
    let _ = handle.await.expect("daemon join");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn locked_store_requests_disclosure_before_unlock_or_backend_start() {
    let env = TestEnv::new();
    let paths = env.paths("default");
    let seed = ProfileStateStore::open(
        &paths,
        Arc::new(UnlockablePassphraseKeyProvider::with_iterations(1)),
    )
    .expect("seed store");
    seed.unlock("locked-test-passphrase").expect("unlock seed");
    seed.save_credentials(&sample_credentials("ACCESS-TOKEN-LOCKED"))
        .expect("save credentials");
    drop(seed);
    let locked = ProfileStateStore::open(
        &paths,
        Arc::new(UnlockablePassphraseKeyProvider::with_iterations(1)),
    )
    .expect("reopen locked");
    assert!(locked.is_locked());
    let store: Arc<dyn StateStore> = Arc::new(locked);
    let config = DaemonConfig::new(paths.clone())
        .unwrap()
        .with_peer_uid_source(Arc::new(FixedPeerUid(
            mxcat_runtime::current_uid().unwrap(),
        )));
    let engine = Arc::new(MockEngine::new());
    let cancel = CancellationToken::new();
    let handle = spawn_daemon(
        config,
        engine.clone() as Arc<dyn mxcat_runtime::EngineHandler>,
        store.clone(),
        cancel.clone(),
    )
    .await;
    let mut client = ready_client(&paths).await;

    // External STUN/TURN policy on a locked store returns the disclosure first:
    // no STORE_LOCKED unlock prompt, Matrix restore, or backend job occurs.
    let mut external = listen_request("foo", "127.0.0.1:4096");
    external.ice = IcePolicyWire::default();
    let result = client
        .call(IpcRequest::Listen {
            job: external.clone(),
        })
        .await
        .expect("external listen");
    let disclosure = match result {
        IpcResult::NetworkDisclosureRequired { disclosure } => disclosure,
        other => panic!("expected disclosure before lock check, got {other:?}"),
    };
    assert!(disclosure.requires_confirmation());
    assert_eq!(disclosure.stun_hosts, vec!["stun:stun.cloudflare.com:3478"]);
    assert!(store.is_locked());
    assert!(engine.started_jobs().is_empty());
    assert_eq!(engine.running_jobs(), 0);
    let commands = engine.data().commands.clone();
    assert!(
        !commands.iter().any(|command| command.starts_with("Unlock")),
        "disclosure must be returned before any unlock command: {commands:?}"
    );

    // Host-only policy needs no consent and keeps the prior locked-store flow.
    let mut host_only = listen_request("bar", "127.0.0.1:4097");
    host_only.ice = host_only_ice();
    let locked_error = client
        .call(IpcRequest::Listen { job: host_only })
        .await
        .expect_err("host-only locked listen");
    assert_eq!(locked_error.code, "STORE_LOCKED");
    assert!(store.is_locked());

    // Explicit consent does not unlock by itself; the store lock still gates the job.
    let mut consented = external;
    consented.ice.network_consent = true;
    let locked_error = client
        .call(IpcRequest::Listen { job: consented })
        .await
        .expect_err("consented locked listen");
    assert_eq!(locked_error.code, "STORE_LOCKED");
    assert!(store.is_locked());
    assert!(engine.started_jobs().is_empty());
    assert_eq!(engine.running_jobs(), 0);
    let commands = engine.data().commands.clone();
    assert!(
        !commands.iter().any(|command| command.starts_with("Unlock")),
        "no unlock command may be issued before consent/unlock: {commands:?}"
    );

    cancel.cancel();
    let _ = handle.await.expect("daemon join");
}

#[test]
fn disclosure_wire_and_old_frames_stay_compatible() {
    let ice = IcePolicyWire::default();
    let disclosure = network_disclosure_for_wire(&ice).expect("disclosure");
    assert_eq!(disclosure.stun_hosts, vec!["stun:stun.cloudflare.com:3478"]);
    assert!(disclosure.contacts_external);

    let request = ListenRequest {
        name: "foo".into(),
        target: "127.0.0.1:4096".into(),
        mode: mxcat_runtime::ListenerModeWire::Exclusive,
        max_clients: None,
        heartbeat_ms: 20_000,
        timeout_ms: 120_000,
        handshake_timeout_ms: 30_000,
        ice,
    };
    let frame = RequestFrame::new(
        mxcat_runtime::RequestId::new("legacy-frame").unwrap(),
        IpcRequest::Listen { job: request },
    );
    let wire = encode_frame(&frame).expect("encode frame");
    let body = &wire[4..];
    let text = std::str::from_utf8(body).expect("json");
    assert!(!text.contains("network_consent"), "{text}");
    let decoded = decode_frame::<RequestFrame>(&wire).expect("decode legacy frame");
    assert_eq!(decoded, frame);
}
