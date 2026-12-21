// SPDX-FileCopyrightText: 2026 mxcat contributors
// SPDX-License-Identifier: MPL-2.0

//! Session-level connector -> listener -> target forwarding, half-close,
//! session-loss cleanup, bind-address removal and shared-grant coverage.

#![forbid(unsafe_code)]

mod session_common;

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use mxcat_tcp::{
    BoxFuture, ConnectorListener, ConnectorOptions, ConnectorSession, InterfaceLookup,
    ListenerSession, MemoryTransport, SessionConfig, SessionError, SessionExpiry,
    SessionStopReason, StreamChannel, StreamTransport, TransportError,
};
use session_common::{
    TestLookup, authorized_session, hash_bytes, loopback_bind, loopback_interface_bind,
    pin_literal_target, pseudo_random, wait_for,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio_util::sync::CancellationToken;

async fn connect_with_timeout(addr: std::net::SocketAddr) -> TcpStream {
    tokio::time::timeout(Duration::from_secs(2), TcpStream::connect(addr))
        .await
        .expect("local connect timed out")
        .expect("local connect failed")
}

fn fast_config() -> SessionConfig {
    SessionConfig {
        open_deadline: Duration::from_secs(2),
        monitor_interval: Duration::from_millis(10),
        ..SessionConfig::default()
    }
}

#[tokio::test]
async fn connector_listener_target_is_byte_exact_with_half_close_delayed_reverse() {
    let target_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind target");
    let target_addr = target_listener.local_addr().expect("target address");

    let (connector_transport, listener_transport) = MemoryTransport::pair();
    let connector_transport = Arc::new(connector_transport);
    let listener_transport = Arc::new(listener_transport);
    let (auth, _, generation) = authorized_session(1, 1);
    let (listener_auth, _, _) = authorized_session(2, 1);
    let local_listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind connector listener");
    let connector_listener = ConnectorListener::from_tokio(local_listener, loopback_bind(40000));
    let lookup = Arc::new(TestLookup::loopback());
    let options = ConnectorOptions::new(fast_config())
        .with_interface_lookup(Arc::clone(&lookup) as Arc<dyn mxcat_tcp::InterfaceLookup>);
    let connector_connector = ConnectorSession::new(
        Arc::clone(&connector_transport) as Arc<dyn StreamTransport>,
        connector_listener,
        auth,
        generation,
        options,
    )
    .expect("connector session");
    let pin = pin_literal_target(target_addr, generation, Duration::from_secs(5));
    let connector_session = ListenerSession::new(
        Arc::clone(&listener_transport) as Arc<dyn StreamTransport>,
        listener_auth,
        generation,
        loopback_bind(40001),
        pin,
        "127.0.0.1".parse().expect("loopback IP"),
        fast_config(),
    )
    .expect("listener session");
    let local_addr = connector_connector.local_addr();

    let payloads = [
        vec![0x7Fu8],
        (0..=255u8).cycle().take(16 * 1024 + 1).collect::<Vec<u8>>(),
        pseudo_random(200 * 1024, 0x1234_5678_9abc_def0),
    ];
    let expected = payloads.to_vec();
    let target_task = tokio::spawn(async move {
        for wanted in expected {
            let (mut stream, _) = target_listener.accept().await.expect("target accept");
            let mut request = Vec::new();
            stream.read_to_end(&mut request).await.expect("target read");
            assert_eq!(request.len(), wanted.len(), "request length changed");
            assert_eq!(
                hash_bytes(&request),
                hash_bytes(&wanted),
                "request hash changed"
            );
            assert_eq!(request, wanted, "request bytes changed");
            tokio::time::sleep(Duration::from_millis(150)).await;
            stream.write_all(&request).await.expect("target write");
            stream.shutdown().await.expect("target shutdown");
        }
    });

    for (index, payload) in payloads.iter().enumerate() {
        let mut app = connect_with_timeout(local_addr).await;
        app.set_nodelay(true).ok();
        app.write_all(payload).await.expect("app write");
        app.shutdown().await.expect("app half-close");
        let mut response = Vec::new();
        app.read_to_end(&mut response)
            .await
            .expect("app read response");
        assert_eq!(response.len(), payload.len(), "case {index} length changed");
        assert_eq!(
            hash_bytes(&response),
            hash_bytes(payload),
            "case {index} hash changed"
        );
        assert_eq!(response, *payload, "case {index} bytes changed");
    }

    tokio::time::timeout(Duration::from_secs(3), target_task)
        .await
        .expect("target task timed out")
        .expect("target task panicked");
    tokio::time::timeout(Duration::from_secs(3), connector_connector.wait_idle())
        .await
        .expect("connector idle timed out");
    tokio::time::timeout(Duration::from_secs(3), connector_session.wait_idle())
        .await
        .expect("listener idle timed out");

    assert_eq!(connector_connector.active_streams(), 0);
    assert_eq!(connector_session.active_streams(), 0);
    assert_eq!(connector_connector.session_reserved_bytes(), 0);
    assert_eq!(connector_session.session_reserved_bytes(), 0);
    assert_eq!(connector_transport.opened_ids(), vec![1, 2, 3]);
    assert_eq!(connector_connector.tracked_tasks(), 0);
    assert_eq!(connector_session.tracked_tasks(), 0);

    connector_connector.shutdown().await;
    connector_session.shutdown().await;
}

#[tokio::test]
async fn session_loss_closes_listener_and_streams_and_releases_budget() {
    let target_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind target");
    let target_addr = target_listener.local_addr().expect("target address");
    let (connector_transport, listener_transport) = MemoryTransport::pair();
    let connector_transport = Arc::new(connector_transport);
    let listener_transport = Arc::new(listener_transport);
    let (connector_auth, _, generation) = authorized_session(3, 1);
    let (listener_auth, _, _) = authorized_session(4, 1);
    let local_listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind connector listener");
    let connector_listener = ConnectorListener::from_tokio(local_listener, loopback_bind(40002));
    let lookup = Arc::new(TestLookup::loopback());
    let connector = ConnectorSession::new(
        Arc::clone(&connector_transport) as Arc<dyn StreamTransport>,
        connector_listener,
        connector_auth.clone(),
        generation,
        ConnectorOptions::new(fast_config())
            .with_interface_lookup(Arc::clone(&lookup) as Arc<dyn mxcat_tcp::InterfaceLookup>),
    )
    .expect("connector session");
    let local_addr = connector.local_addr();
    let pin = pin_literal_target(target_addr, generation, Duration::from_secs(5));
    let listener = ListenerSession::new(
        Arc::clone(&listener_transport) as Arc<dyn StreamTransport>,
        listener_auth.clone(),
        generation,
        loopback_bind(40003),
        pin,
        "127.0.0.1".parse().expect("loopback IP"),
        fast_config(),
    )
    .expect("listener session");

    let target_task = tokio::spawn(async move {
        let (mut stream, _) = target_listener.accept().await.expect("target accept");
        let mut head = [0u8; 4];
        stream
            .read_exact(&mut head)
            .await
            .expect("target read head");
        let mut rest = Vec::new();
        let _ = stream.read_to_end(&mut rest).await;
    });

    let mut app = connect_with_timeout(local_addr).await;
    app.write_all(b"hold").await.expect("app write");
    wait_for("connector active stream", Duration::from_secs(2), || {
        connector.active_streams() == 1
    })
    .await;
    wait_for("listener active stream", Duration::from_secs(2), || {
        listener.active_streams() == 1
    })
    .await;
    assert_eq!(
        connector.session_reserved_bytes(),
        mxcat_tcp::INITIAL_RECEIVE_WINDOW as usize
    );
    assert_eq!(
        listener.session_reserved_bytes(),
        mxcat_tcp::INITIAL_RECEIVE_WINDOW as usize
    );

    connector_auth.invalidate();
    listener_auth.invalidate();

    let connector_reason = tokio::time::timeout(Duration::from_secs(2), connector.wait_stopped())
        .await
        .expect("connector stop timed out");
    assert_eq!(connector_reason, SessionStopReason::SessionLost);
    let listener_reason = tokio::time::timeout(Duration::from_secs(2), listener.wait_stopped())
        .await
        .expect("listener stop timed out");
    assert!(
        matches!(
            listener_reason,
            SessionStopReason::SessionLost | SessionStopReason::TransportClosed
        ),
        "unexpected listener stop reason: {listener_reason:?}"
    );

    tokio::time::timeout(Duration::from_secs(3), connector.shutdown())
        .await
        .expect("connector shutdown timed out");
    tokio::time::timeout(Duration::from_secs(3), listener.shutdown())
        .await
        .expect("listener shutdown timed out");
    assert_eq!(connector.active_streams(), 0);
    assert_eq!(listener.active_streams(), 0);
    assert_eq!(connector.session_reserved_bytes(), 0);
    assert_eq!(listener.session_reserved_bytes(), 0);
    assert_eq!(connector.daemon_reserved_bytes(), 0);
    assert_eq!(listener.daemon_reserved_bytes(), 0);
    assert_eq!(connector.tracked_tasks(), 0);
    assert_eq!(listener.tracked_tasks(), 0);

    let mut byte = [0u8; 1];
    let app_result = tokio::time::timeout(Duration::from_secs(2), app.read(&mut byte))
        .await
        .expect("app read timed out");
    assert!(
        matches!(app_result, Ok(0) | Err(_)),
        "local socket stayed open after session loss"
    );
    tokio::time::timeout(Duration::from_secs(2), target_task)
        .await
        .expect("target task timed out")
        .expect("target task panicked");

    let connect_result =
        tokio::time::timeout(Duration::from_secs(1), TcpStream::connect(local_addr))
            .await
            .expect("connect attempt timed out");
    assert!(
        connect_result.is_err(),
        "listener socket accepted after session loss"
    );
}

#[test]
fn test_lookup_interface_addresses_are_name_scoped() {
    let lookup = TestLookup::with_addresses(&["192.168.50.10"]);
    lookup.set_interface("lan0", &["192.168.50.11"]);
    assert_eq!(
        lookup.interface_addresses("lan0").unwrap(),
        vec!["192.168.50.11".parse::<std::net::IpAddr>().unwrap()]
    );
    assert!(lookup.interface_addresses("lan1").unwrap().is_empty());
    assert_eq!(
        lookup.local_addresses().unwrap(),
        vec!["192.168.50.10".parse::<std::net::IpAddr>().unwrap()]
    );
}

#[tokio::test]
async fn bound_address_check_failure_stops_connector_and_streams() {
    let target_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind target");
    let target_addr = target_listener.local_addr().expect("target address");
    let (connector_transport, listener_transport) = MemoryTransport::pair();
    let connector_transport = Arc::new(connector_transport);
    let listener_transport = Arc::new(listener_transport);
    let (connector_auth, _, generation) = authorized_session(7, 1);
    let (listener_auth, _, _) = authorized_session(8, 1);
    let lookup = Arc::new(TestLookup::loopback());
    let local_listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind connector listener");
    let connector_listener = ConnectorListener::from_tokio(local_listener, loopback_bind(40006));
    let connector = ConnectorSession::new(
        Arc::clone(&connector_transport) as Arc<dyn StreamTransport>,
        connector_listener,
        connector_auth,
        generation,
        ConnectorOptions::new(fast_config())
            .with_interface_lookup(Arc::clone(&lookup) as Arc<dyn mxcat_tcp::InterfaceLookup>),
    )
    .expect("connector session");
    let local_addr = connector.local_addr();
    let pin = pin_literal_target(target_addr, generation, Duration::from_secs(5));
    let listener = ListenerSession::new(
        Arc::clone(&listener_transport) as Arc<dyn StreamTransport>,
        listener_auth,
        generation,
        loopback_bind(40007),
        pin,
        "127.0.0.1".parse().expect("loopback IP"),
        fast_config(),
    )
    .expect("listener session");

    let target_task = tokio::spawn(async move {
        let (mut stream, _) = target_listener.accept().await.expect("target accept");
        let mut buf = [0u8; 1];
        stream.read_exact(&mut buf).await.expect("target read");
        let mut rest = Vec::new();
        let _ = stream.read_to_end(&mut rest).await;
    });

    let mut app = connect_with_timeout(local_addr).await;
    app.write_all(b"x").await.expect("app write");
    wait_for("active stream", Duration::from_secs(2), || {
        connector.active_streams() == 1 && listener.active_streams() == 1
    })
    .await;

    lookup.set_failing(true);
    let reason = tokio::time::timeout(Duration::from_secs(2), connector.wait_stopped())
        .await
        .expect("address check failure stop timed out");
    assert_eq!(reason, SessionStopReason::AddressCheckFailed);
    connector.shutdown().await;
    listener.shutdown().await;

    assert_eq!(
        connector.stop_reason(),
        Some(SessionStopReason::AddressCheckFailed)
    );
    assert_eq!(connector.active_streams(), 0);
    assert_eq!(listener.active_streams(), 0);
    assert_eq!(connector.session_reserved_bytes(), 0);
    assert_eq!(listener.session_reserved_bytes(), 0);
    assert_eq!(connector.tracked_tasks(), 0);
    assert_eq!(listener.tracked_tasks(), 0);

    let mut byte = [0u8; 1];
    let app_result = tokio::time::timeout(Duration::from_secs(2), app.read(&mut byte))
        .await
        .expect("app read timed out");
    assert!(matches!(app_result, Ok(0) | Err(_)));
    tokio::time::timeout(Duration::from_secs(2), target_task)
        .await
        .expect("target task timed out")
        .expect("target task panicked");
    let connect_result =
        tokio::time::timeout(Duration::from_secs(1), TcpStream::connect(local_addr))
            .await
            .expect("connect attempt timed out");
    assert!(
        connect_result.is_err(),
        "listener accepted after address check failure"
    );
}

#[tokio::test]
async fn bound_address_removal_stops_listener_and_streams() {
    let target_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind target");
    let target_addr = target_listener.local_addr().expect("target address");
    let (connector_transport, listener_transport) = MemoryTransport::pair();
    let connector_transport = Arc::new(connector_transport);
    let listener_transport = Arc::new(listener_transport);
    let (connector_auth, _, generation) = authorized_session(5, 1);
    let (listener_auth, _, _) = authorized_session(6, 1);
    let lookup = Arc::new(TestLookup::loopback());
    let local_listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind connector listener");
    let connector_listener =
        ConnectorListener::from_tokio(local_listener, loopback_interface_bind(40004));
    let connector = ConnectorSession::new(
        Arc::clone(&connector_transport) as Arc<dyn StreamTransport>,
        connector_listener,
        connector_auth,
        generation,
        ConnectorOptions::new(fast_config())
            .with_interface_lookup(Arc::clone(&lookup) as Arc<dyn mxcat_tcp::InterfaceLookup>),
    )
    .expect("connector session");
    let local_addr = connector.local_addr();
    let pin = pin_literal_target(target_addr, generation, Duration::from_secs(5));
    let listener = ListenerSession::new(
        Arc::clone(&listener_transport) as Arc<dyn StreamTransport>,
        listener_auth,
        generation,
        loopback_bind(40005),
        pin,
        "127.0.0.1".parse().expect("loopback IP"),
        fast_config(),
    )
    .expect("listener session");

    let target_task = tokio::spawn(async move {
        let (mut stream, _) = target_listener.accept().await.expect("target accept");
        let mut buf = [0u8; 1];
        stream.read_exact(&mut buf).await.expect("target read");
        let mut rest = Vec::new();
        let _ = stream.read_to_end(&mut rest).await;
    });

    let mut app = connect_with_timeout(local_addr).await;
    app.write_all(b"x").await.expect("app write");
    wait_for("active stream", Duration::from_secs(2), || {
        connector.active_streams() == 1 && listener.active_streams() == 1
    })
    .await;

    lookup.set_present(false);
    let reason = tokio::time::timeout(Duration::from_secs(2), connector.wait_stopped())
        .await
        .expect("address removal stop timed out");
    assert_eq!(reason, SessionStopReason::AddressRemoved);
    connector.shutdown().await;
    listener.shutdown().await;

    assert_eq!(
        connector.stop_reason(),
        Some(SessionStopReason::AddressRemoved)
    );
    assert_eq!(connector.active_streams(), 0);
    assert_eq!(listener.active_streams(), 0);
    assert_eq!(connector.session_reserved_bytes(), 0);
    assert_eq!(listener.session_reserved_bytes(), 0);
    assert_eq!(connector.tracked_tasks(), 0);
    assert_eq!(listener.tracked_tasks(), 0);

    let mut byte = [0u8; 1];
    let app_result = tokio::time::timeout(Duration::from_secs(2), app.read(&mut byte))
        .await
        .expect("app read timed out");
    assert!(matches!(app_result, Ok(0) | Err(_)));
    tokio::time::timeout(Duration::from_secs(2), target_task)
        .await
        .expect("target task timed out")
        .expect("target task panicked");
    let connect_result =
        tokio::time::timeout(Duration::from_secs(1), TcpStream::connect(local_addr))
            .await
            .expect("connect attempt timed out");
    assert!(
        connect_result.is_err(),
        "listener accepted after address removal"
    );
}

#[tokio::test]
async fn multiple_downstream_sockets_share_one_grant_e08() {
    let target_listener = Arc::new(TcpListener::bind("127.0.0.1:0").await.expect("bind target"));
    let target_addr = target_listener.local_addr().expect("target address");
    let (connector_transport, listener_transport) = MemoryTransport::pair();
    let connector_transport = Arc::new(connector_transport);
    let listener_transport = Arc::new(listener_transport);
    let (connector_auth, _, generation) = authorized_session(7, 1);
    let (listener_auth, _, _) = authorized_session(8, 1);
    let lookup = Arc::new(TestLookup::loopback());
    let local_listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind connector listener");
    let connector_listener = ConnectorListener::from_tokio(local_listener, loopback_bind(40006));
    let connector = ConnectorSession::new(
        Arc::clone(&connector_transport) as Arc<dyn StreamTransport>,
        connector_listener,
        connector_auth,
        generation,
        ConnectorOptions::new(fast_config())
            .with_interface_lookup(Arc::clone(&lookup) as Arc<dyn mxcat_tcp::InterfaceLookup>),
    )
    .expect("connector session");
    let local_addr = connector.local_addr();
    let pin = pin_literal_target(target_addr, generation, Duration::from_secs(5));
    let listener = ListenerSession::new(
        Arc::clone(&listener_transport) as Arc<dyn StreamTransport>,
        listener_auth,
        generation,
        loopback_bind(40007),
        pin,
        "127.0.0.1".parse().expect("loopback IP"),
        fast_config(),
    )
    .expect("listener session");

    let target_accept = Arc::clone(&target_listener);
    let target_task = tokio::spawn(async move {
        let mut workers = Vec::new();
        for _ in 0..3 {
            let (mut stream, _) = target_accept.accept().await.expect("target accept");
            workers.push(tokio::spawn(async move {
                let mut buf = [0u8; 64];
                let mut got = 0usize;
                while got < buf.len() {
                    let n = match stream.read(&mut buf[got..]).await {
                        Ok(0) => break,
                        Ok(n) => n,
                        Err(_) => break,
                    };
                    got += n;
                    if got == buf.len() {
                        break;
                    }
                }
                if got > 0 {
                    let _ = stream.write_all(&buf[..got]).await;
                }
                let _ = stream.shutdown().await;
            }));
        }
        for worker in workers {
            let _ = worker.await;
        }
    });

    let payloads = [
        b"alpha".to_vec(),
        b"bravo-payload".to_vec(),
        b"charlie".to_vec(),
    ];
    let mut clients = Vec::new();
    for payload in payloads.clone() {
        clients.push(tokio::spawn(async move {
            let mut app = connect_with_timeout(local_addr).await;
            app.write_all(&payload).await.expect("client write");
            app.shutdown().await.expect("client half-close");
            let mut response = Vec::new();
            app.read_to_end(&mut response).await.expect("client read");
            assert_eq!(response, payload);
        }));
    }
    for client in clients {
        tokio::time::timeout(Duration::from_secs(3), client)
            .await
            .expect("client timed out")
            .expect("client panicked");
    }
    tokio::time::timeout(Duration::from_secs(3), target_task)
        .await
        .expect("target task timed out")
        .expect("target task panicked");
    tokio::time::timeout(Duration::from_secs(3), connector.wait_idle())
        .await
        .expect("connector idle timed out");
    tokio::time::timeout(Duration::from_secs(3), listener.wait_idle())
        .await
        .expect("listener idle timed out");

    let ids = connector_transport.opened_ids();
    assert_eq!(ids.len(), 3, "one grant must carry all downstream streams");
    let mut unique = ids.clone();
    unique.sort_unstable();
    unique.dedup();
    assert_eq!(unique.len(), 3, "stream identifiers must be unique");
    assert_eq!(connector.active_streams(), 0);
    assert_eq!(listener.active_streams(), 0);
    assert_eq!(connector.session_reserved_bytes(), 0);
    assert_eq!(listener.session_reserved_bytes(), 0);
    connector.shutdown().await;
    listener.shutdown().await;
}

#[tokio::test]
async fn connector_session_requires_live_matching_generation() {
    let (connector_transport, _listener_transport) = MemoryTransport::pair();
    let connector_transport = Arc::new(connector_transport);
    let (auth, _, generation) = authorized_session(9, 2);
    let local_listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind connector listener");
    let listener = ConnectorListener::from_tokio(local_listener, loopback_bind(40008));
    let wrong_generation = mxcat_core::Generation::new(3).expect("generation");
    let result = ConnectorSession::new(
        Arc::clone(&connector_transport) as Arc<dyn StreamTransport>,
        listener,
        auth.clone(),
        wrong_generation,
        ConnectorOptions::default(),
    );
    assert!(matches!(result, Err(SessionError::Unauthorized)));
    assert_eq!(connector_transport.open_count(), 0);

    auth.invalidate();
    let local_listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind connector listener");
    let listener = ConnectorListener::from_tokio(local_listener, loopback_bind(40009));
    let result = ConnectorSession::new(
        Arc::clone(&connector_transport) as Arc<dyn StreamTransport>,
        listener,
        auth,
        generation,
        ConnectorOptions::default(),
    );
    assert!(matches!(result, Err(SessionError::Unauthorized)));
    assert_eq!(connector_transport.open_count(), 0);
}

struct ToggleExpiry {
    expired: AtomicBool,
}

impl ToggleExpiry {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            expired: AtomicBool::new(false),
        })
    }

    fn expire(&self) {
        self.expired.store(true, Ordering::SeqCst);
    }
}

impl SessionExpiry for ToggleExpiry {
    fn is_expired(&self) -> bool {
        self.expired.load(Ordering::SeqCst)
    }
}

struct GuardedStack {
    connector: ConnectorSession,
    listener: ListenerSession,
    local_addr: std::net::SocketAddr,
    connector_guard: Arc<ToggleExpiry>,
    listener_guard: Arc<ToggleExpiry>,
    target_task: tokio::task::JoinHandle<()>,
}

impl GuardedStack {
    async fn start(seed: u8) -> Self {
        let target_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind target");
        let target_addr = target_listener.local_addr().expect("target address");
        let target_task = tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = target_listener.accept().await else {
                    break;
                };
                tokio::spawn(async move {
                    let mut buf = [0u8; 256];
                    loop {
                        match stream.read(&mut buf).await {
                            Ok(0) | Err(_) => break,
                            Ok(count) => {
                                if stream.write_all(&buf[..count]).await.is_err() {
                                    break;
                                }
                            }
                        }
                    }
                });
            }
        });
        let (connector_transport, listener_transport) = MemoryTransport::pair();
        let connector_transport = Arc::new(connector_transport);
        let listener_transport = Arc::new(listener_transport);
        let (connector_auth, _, generation) = authorized_session(seed, 1);
        let (listener_auth, _, _) = authorized_session(seed.wrapping_add(1), 1);
        let connector_guard = ToggleExpiry::new();
        let listener_guard = ToggleExpiry::new();
        let lookup = Arc::new(TestLookup::loopback());
        let local_listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind connector listener");
        let connector_listener =
            ConnectorListener::from_tokio(local_listener, loopback_bind(40100));
        let connector = ConnectorSession::new(
            Arc::clone(&connector_transport) as Arc<dyn StreamTransport>,
            connector_listener,
            connector_auth,
            generation,
            ConnectorOptions::new(fast_config())
                .with_interface_lookup(Arc::clone(&lookup) as Arc<dyn mxcat_tcp::InterfaceLookup>)
                .with_expiry_guard(Arc::clone(&connector_guard) as Arc<dyn SessionExpiry>),
        )
        .expect("connector session");
        let local_addr = connector.local_addr();
        let pin = pin_literal_target(target_addr, generation, Duration::from_secs(5));
        let listener = ListenerSession::new_with_expiry(
            Arc::clone(&listener_transport) as Arc<dyn StreamTransport>,
            listener_auth,
            generation,
            loopback_bind(40101),
            pin,
            "127.0.0.1".parse().expect("loopback IP"),
            fast_config(),
            Some(Arc::clone(&listener_guard) as Arc<dyn SessionExpiry>),
        )
        .expect("listener session");
        Self {
            connector,
            listener,
            local_addr,
            connector_guard,
            listener_guard,
            target_task,
        }
    }

    async fn shutdown(self) {
        self.connector.shutdown().await;
        self.listener.shutdown().await;
        self.target_task.abort();
    }
}

async fn assert_no_stale_echo(mut stream: TcpStream, payload: &[u8]) {
    let _ = stream.write_all(payload).await;
    let mut reply = vec![0u8; payload.len()];
    match tokio::time::timeout(Duration::from_secs(2), stream.read(&mut reply)).await {
        Ok(Ok(0)) | Ok(Err(_)) => {}
        Ok(Ok(count)) => panic!("stale I/O forwarded {count} bytes after expiry"),
        Err(_) => panic!("stale I/O read hung after expiry"),
    }
}

#[tokio::test]
async fn connector_expiry_guard_blocks_stale_accept_before_invalidation() {
    let stack = GuardedStack::start(30).await;
    stack.connector_guard.expire();
    if let Ok(stream) =
        tokio::time::timeout(Duration::from_secs(1), TcpStream::connect(stack.local_addr))
            .await
            .expect("stale connect timed out")
    {
        assert_no_stale_echo(stream, b"stale-accept").await;
    }
    let reason = tokio::time::timeout(Duration::from_secs(2), stack.connector.wait_stopped())
        .await
        .expect("connector stop timed out");
    assert_eq!(reason, SessionStopReason::SessionLost);
    stack.shutdown().await;
}

#[tokio::test]
async fn expiry_guards_block_existing_stream_forwarding() {
    let stack = GuardedStack::start(32).await;
    let mut stream = connect_with_timeout(stack.local_addr).await;
    stream.write_all(b"before-expiry").await.expect("app write");
    let mut echo = [0u8; 13];
    stream.read_exact(&mut echo).await.expect("app read");
    assert_eq!(&echo, b"before-expiry");

    stack.connector_guard.expire();
    assert_no_stale_echo(stream, b"stale-stream").await;
    let reason = tokio::time::timeout(Duration::from_secs(2), stack.connector.wait_stopped())
        .await
        .expect("connector stop timed out");
    assert_eq!(reason, SessionStopReason::SessionLost);
    stack.shutdown().await;

    let listener_stack = GuardedStack::start(34).await;
    let mut stream = connect_with_timeout(listener_stack.local_addr).await;
    stream.write_all(b"before-expiry").await.expect("app write");
    let mut echo = [0u8; 13];
    stream.read_exact(&mut echo).await.expect("app read");
    assert_eq!(&echo, b"before-expiry");

    listener_stack.listener_guard.expire();
    assert_no_stale_echo(stream, b"stale-listener").await;
    let reason = tokio::time::timeout(
        Duration::from_secs(2),
        listener_stack.listener.wait_stopped(),
    )
    .await
    .expect("listener stop timed out");
    assert_eq!(reason, SessionStopReason::SessionLost);
    listener_stack.shutdown().await;
}

struct ChannelTokenTransport {
    inner: Arc<MemoryTransport>,
    channel_tokens: std::sync::Mutex<Vec<CancellationToken>>,
}

impl ChannelTokenTransport {
    fn new(inner: MemoryTransport) -> Self {
        Self {
            inner: Arc::new(inner),
            channel_tokens: std::sync::Mutex::new(Vec::new()),
        }
    }

    fn wrap(&self, channel: StreamChannel) -> StreamChannel {
        let id = channel.id();
        let label = channel.label().to_owned();
        let (sender, receiver) = channel.into_io();
        let closed = CancellationToken::new();
        self.channel_tokens
            .lock()
            .expect("channel token mutex poisoned")
            .push(closed.clone());
        StreamChannel::new(id, label, sender, receiver, closed)
    }

    fn token(&self, index: usize) -> CancellationToken {
        self.channel_tokens
            .lock()
            .expect("channel token mutex poisoned")[index]
            .clone()
    }
}

impl StreamTransport for ChannelTokenTransport {
    fn open_stream<'a>(&'a self, id: u64) -> BoxFuture<'a, Result<StreamChannel, TransportError>> {
        Box::pin(async move {
            let channel = self.inner.open_stream(id).await?;
            Ok(self.wrap(channel))
        })
    }

    fn accept_stream<'a>(&'a self) -> BoxFuture<'a, Result<Option<StreamChannel>, TransportError>> {
        Box::pin(async move {
            Ok(self
                .inner
                .accept_stream()
                .await?
                .map(|channel| self.wrap(channel)))
        })
    }

    fn close<'a>(&'a self) -> BoxFuture<'a, ()> {
        Box::pin(async move {
            for token in self
                .channel_tokens
                .lock()
                .expect("channel token mutex poisoned")
                .iter()
            {
                token.cancel();
            }
            self.inner.close().await;
        })
    }
}

async fn run_channel_token_close_case(seed: u8, port_base: u16, close_connector: bool) {
    let target_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind target");
    let target_addr = target_listener.local_addr().expect("target address");
    let target_task = tokio::spawn(async move {
        let (mut stream, _) = target_listener.accept().await.expect("target accept");
        let mut request = [0u8; 4];
        stream.read_exact(&mut request).await.expect("target read");
        stream.write_all(&request).await.expect("target echo");
        let mut rest = Vec::new();
        let _ = stream.read_to_end(&mut rest).await;
    });

    let (connector_inner, listener_inner) = MemoryTransport::pair();
    let connector_transport = Arc::new(ChannelTokenTransport::new(connector_inner));
    let listener_transport = Arc::new(ChannelTokenTransport::new(listener_inner));
    let (connector_auth, _, generation) = authorized_session(seed, 1);
    let (listener_auth, _, _) = authorized_session(seed.wrapping_add(1), 1);
    let lookup = Arc::new(TestLookup::loopback());
    let local_listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind connector listener");
    let connector = ConnectorSession::new(
        Arc::clone(&connector_transport) as Arc<dyn StreamTransport>,
        ConnectorListener::from_tokio(local_listener, loopback_bind(port_base)),
        connector_auth,
        generation,
        ConnectorOptions::new(fast_config())
            .with_interface_lookup(Arc::clone(&lookup) as Arc<dyn mxcat_tcp::InterfaceLookup>),
    )
    .expect("connector session");
    let local_addr = connector.local_addr();
    let pin = pin_literal_target(target_addr, generation, Duration::from_secs(5));
    let listener = ListenerSession::new(
        Arc::clone(&listener_transport) as Arc<dyn StreamTransport>,
        listener_auth,
        generation,
        loopback_bind(port_base + 1),
        pin,
        "127.0.0.1".parse().expect("loopback IP"),
        fast_config(),
    )
    .expect("listener session");

    let mut app = connect_with_timeout(local_addr).await;
    app.write_all(b"ping").await.expect("app write");
    let mut reply = [0u8; 4];
    app.read_exact(&mut reply).await.expect("app read echo");
    assert_eq!(&reply, b"ping");
    wait_for("connector active stream", Duration::from_secs(2), || {
        connector.active_streams() == 1
    })
    .await;
    wait_for("listener active stream", Duration::from_secs(2), || {
        listener.active_streams() == 1
    })
    .await;

    if close_connector {
        connector_transport.token(0).cancel();
    } else {
        listener_transport.token(0).cancel();
    }
    wait_for("connector stream released", Duration::from_secs(3), || {
        connector.active_streams() == 0
    })
    .await;
    wait_for("listener stream released", Duration::from_secs(3), || {
        listener.active_streams() == 0
    })
    .await;
    wait_for("connector budget released", Duration::from_secs(3), || {
        connector.session_reserved_bytes() == 0
    })
    .await;
    wait_for("listener budget released", Duration::from_secs(3), || {
        listener.session_reserved_bytes() == 0
    })
    .await;
    let mut byte = [0u8; 1];
    let read_result = tokio::time::timeout(Duration::from_secs(2), app.read(&mut byte))
        .await
        .expect("app read timed out after channel close");
    assert!(
        matches!(read_result, Ok(0) | Err(_)),
        "local socket stayed open after channel closure"
    );
    tokio::time::timeout(Duration::from_secs(2), target_task)
        .await
        .expect("target task timed out")
        .expect("target task panicked");
    tokio::time::timeout(Duration::from_secs(3), connector.shutdown())
        .await
        .expect("connector shutdown timed out");
    tokio::time::timeout(Duration::from_secs(3), listener.shutdown())
        .await
        .expect("listener shutdown timed out");
    assert_eq!(connector.tracked_tasks(), 0);
    assert_eq!(listener.tracked_tasks(), 0);
}

#[tokio::test]
async fn channel_closed_token_cancels_active_forwarding_and_releases_budget() {
    run_channel_token_close_case(70, 40300, true).await;
    run_channel_token_close_case(72, 40302, false).await;
}
