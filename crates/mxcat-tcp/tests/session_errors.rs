// SPDX-FileCopyrightText: 2026 mxcat contributors
// SPDX-License-Identifier: MPL-2.0

//! Session error-path coverage: T15 target down/timeout/late restart and local
//! port in use, E05 source filtering, listener OPEN validation, authorization
//! rechecks and queue-budget refusal.

#![forbid(unsafe_code)]

mod session_common;

use std::sync::Arc;
use std::time::{Duration, Instant};

use mxcat_protocol::codec::{CloseCode, Frame};
use mxcat_tcp::{
    BoxFuture, ConnectorListener, ConnectorOptions, ConnectorSession, INITIAL_RECEIVE_WINDOW,
    InterfaceLookup, ListenerSession, MemoryTransport, SessionConfig, SessionError, SessionExpiry,
    SessionStopReason, StreamChannel, StreamConfig, StreamTransport, TcpErrorCode, TransportError,
    parse_bind_endpoint, prepare_bind, stream_label,
};
use session_common::{
    TestLookup, ToggleExpiry, authorized_session, loopback_bind, pin_literal_target,
    restricted_bind_denying_loopback, wait_for,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Notify;

fn fast_config() -> SessionConfig {
    SessionConfig {
        open_deadline: Duration::from_secs(2),
        monitor_interval: Duration::from_millis(10),
        ..SessionConfig::default()
    }
}

async fn connect_local(addr: std::net::SocketAddr) -> TcpStream {
    tokio::time::timeout(Duration::from_secs(2), TcpStream::connect(addr))
        .await
        .expect("local connect timed out")
        .expect("local connect failed")
}

async fn echo_target(listener: TcpListener) {
    loop {
        let (mut stream, _) = match listener.accept().await {
            Ok(value) => value,
            Err(_) => return,
        };
        tokio::spawn(async move {
            let mut buf = [0u8; 1024];
            loop {
                match stream.read(&mut buf).await {
                    Ok(0) => break,
                    Ok(n) => {
                        if stream.write_all(&buf[..n]).await.is_err() {
                            break;
                        }
                    }
                    Err(_) => break,
                }
            }
            let _ = stream.shutdown().await;
        });
    }
}

async fn assert_no_target_connection(listener: &TcpListener) {
    match tokio::time::timeout(Duration::from_millis(100), listener.accept()).await {
        Err(_) => {}
        Ok(Ok((_stream, peer))) => panic!("unexpected target connection from {peer}"),
        Ok(Err(error)) => panic!("target listener failed: {error}"),
    }
}

async fn raw_open(transport: &MemoryTransport, id: u64) -> mxcat_tcp::StreamChannel {
    let channel = transport.open_stream(id).await.expect("open raw stream");
    assert_eq!(channel.label(), stream_label(id));
    channel
        .send(Frame::Open {
            receive_credit: INITIAL_RECEIVE_WINDOW,
        })
        .await
        .expect("send OPEN");
    channel
}

async fn recv_frame(channel: &mut mxcat_tcp::StreamChannel) -> Frame {
    tokio::time::timeout(Duration::from_secs(2), channel.recv())
        .await
        .expect("frame recv timeout")
        .expect("frame recv error")
        .expect("frame missing")
}

#[tokio::test]
async fn t15_target_down_refused_then_late_restart_next_stream_works() {
    let target_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind target");
    let target_addr = target_listener.local_addr().expect("target address");
    drop(target_listener);

    let (connector_transport, listener_transport) = MemoryTransport::pair();
    let connector_transport = Arc::new(connector_transport);
    let listener_transport = Arc::new(listener_transport);
    let (_, _, generation) = authorized_session(31, 1);
    let (listener_auth, _, _) = authorized_session(32, 1);
    let pin = pin_literal_target(target_addr, generation, Duration::from_secs(1));
    let listener = ListenerSession::new(
        Arc::clone(&listener_transport) as Arc<dyn StreamTransport>,
        listener_auth,
        generation,
        loopback_bind(42000),
        pin,
        "127.0.0.1".parse().expect("loopback IP"),
        fast_config(),
    )
    .expect("listener session");

    let mut down = raw_open(&connector_transport, 1).await;
    assert_eq!(
        recv_frame(&mut down).await,
        Frame::OpenErr(CloseCode::Refused)
    );
    let _ = down.close().await;
    wait_for("refused stream cleanup", Duration::from_secs(2), || {
        listener.active_streams() == 0
    })
    .await;

    let restart_listener = TcpListener::bind(target_addr)
        .await
        .expect("restart target on same address");
    let target_task = tokio::spawn(echo_target(restart_listener));
    let mut recovered = raw_open(&connector_transport, 2).await;
    assert_eq!(
        recv_frame(&mut recovered).await,
        Frame::OpenOk {
            receive_credit: INITIAL_RECEIVE_WINDOW
        }
    );
    recovered
        .send(Frame::Data(b"late".to_vec()))
        .await
        .expect("send DATA");
    recovered.send(Frame::Fin).await.expect("send FIN");
    let mut saw_data = false;
    let mut saw_fin = false;
    let mut sent_fin_ack = false;
    while !saw_data || !saw_fin {
        match recv_frame(&mut recovered).await {
            Frame::Data(payload) => {
                assert_eq!(payload, b"late");
                saw_data = true;
            }
            Frame::Fin => {
                saw_fin = true;
                if !sent_fin_ack {
                    recovered.send(Frame::FinAck).await.expect("send FIN_ACK");
                    sent_fin_ack = true;
                }
            }
            Frame::FinAck | Frame::WindowUpdate { .. } => {}
            Frame::OpenOk { .. } | Frame::OpenErr(_) | Frame::Reset(_) => {
                panic!("unexpected frame after recovery")
            }
            Frame::Open { .. } => panic!("unexpected OPEN after recovery"),
        }
    }
    let _ = recovered.close().await;
    tokio::time::timeout(Duration::from_secs(3), listener.wait_idle())
        .await
        .expect("listener idle timeout");
    listener.shutdown().await;
    assert_eq!(listener.active_streams(), 0);
    assert_eq!(listener.session_reserved_bytes(), 0);
    assert_eq!(listener.tracked_tasks(), 0);
    target_task.abort();
    let _ = target_task.await;
}

#[tokio::test]
async fn t15_connector_closes_local_socket_on_open_err_and_recovers() {
    let target_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind target");
    let target_addr = target_listener.local_addr().expect("target address");
    drop(target_listener);

    let (connector_transport, listener_transport) = MemoryTransport::pair();
    let connector_transport = Arc::new(connector_transport);
    let listener_transport = Arc::new(listener_transport);
    let (connector_auth, _, generation) = authorized_session(33, 1);
    let (listener_auth, _, _) = authorized_session(34, 1);
    let lookup = Arc::new(TestLookup::loopback());
    let local_listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind connector listener");
    let connector = ConnectorSession::new(
        Arc::clone(&connector_transport) as Arc<dyn StreamTransport>,
        ConnectorListener::from_tokio(local_listener, loopback_bind(42001)),
        connector_auth,
        generation,
        ConnectorOptions::new(fast_config())
            .with_interface_lookup(Arc::clone(&lookup) as Arc<dyn InterfaceLookup>),
    )
    .expect("connector session");
    let local_addr = connector.local_addr();
    let pin = pin_literal_target(target_addr, generation, Duration::from_secs(1));
    let listener = ListenerSession::new(
        Arc::clone(&listener_transport) as Arc<dyn StreamTransport>,
        listener_auth,
        generation,
        loopback_bind(42002),
        pin,
        "127.0.0.1".parse().expect("loopback IP"),
        fast_config(),
    )
    .expect("listener session");

    let mut failing = connect_local(local_addr).await;
    let mut byte = [0u8; 1];
    let result = tokio::time::timeout(Duration::from_secs(2), failing.read(&mut byte))
        .await
        .expect("refused local socket read timeout");
    assert!(matches!(result, Ok(0) | Err(_)));
    drop(failing);

    let restart_listener = TcpListener::bind(target_addr)
        .await
        .expect("restart target");
    let target_task = tokio::spawn(echo_target(restart_listener));
    let mut ok = connect_local(local_addr).await;
    ok.write_all(b"recovered").await.expect("write recovered");
    ok.shutdown().await.expect("half-close recovered");
    let mut response = Vec::new();
    tokio::time::timeout(Duration::from_secs(3), ok.read_to_end(&mut response))
        .await
        .expect("recovered read timeout")
        .expect("recovered read error");
    assert_eq!(response, b"recovered");
    drop(ok);
    connector.wait_idle().await;
    listener.wait_idle().await;
    connector.shutdown().await;
    listener.shutdown().await;
    assert_eq!(connector.active_streams(), 0);
    assert_eq!(listener.active_streams(), 0);
    assert_eq!(connector.session_reserved_bytes(), 0);
    assert_eq!(listener.session_reserved_bytes(), 0);
    assert_eq!(connector.tracked_tasks(), 0);
    assert_eq!(listener.tracked_tasks(), 0);
    target_task.abort();
    let _ = target_task.await;
}

#[cfg(any(target_os = "linux", target_os = "android"))]
#[tokio::test]
async fn t15_full_backlog_maps_to_open_err_timeout_code_2() {
    let (backlog_listener, addr) = session_common::full_backlog_listener();
    let _filler = std::net::TcpStream::connect(addr).expect("fill listen backlog");
    let (connector_transport, listener_transport) = MemoryTransport::pair();
    let connector_transport = Arc::new(connector_transport);
    let listener_transport = Arc::new(listener_transport);
    let (_, _, generation) = authorized_session(35, 1);
    let (listener_auth, _, _) = authorized_session(36, 1);
    let pin = pin_literal_target(addr, generation, Duration::from_millis(150));
    let listener = ListenerSession::new(
        Arc::clone(&listener_transport) as Arc<dyn StreamTransport>,
        listener_auth,
        generation,
        loopback_bind(42003),
        pin,
        "127.0.0.1".parse().expect("loopback IP"),
        fast_config(),
    )
    .expect("listener session");

    let mut channel = raw_open(&connector_transport, 1).await;
    let reply = tokio::time::timeout(Duration::from_secs(2), channel.recv())
        .await
        .expect("timeout reply timeout")
        .expect("timeout recv error")
        .expect("timeout frame");
    assert_eq!(reply, Frame::OpenErr(CloseCode::Timeout));
    let _ = channel.close().await;
    wait_for("timeout stream cleanup", Duration::from_secs(2), || {
        listener.active_streams() == 0
    })
    .await;
    listener.shutdown().await;
    assert_eq!(listener.active_streams(), 0);
    assert_eq!(listener.session_reserved_bytes(), 0);
    drop(_filler);
    drop(backlog_listener);
}

#[tokio::test]
async fn t15_local_port_in_use_maps_address_in_use() {
    let occupied = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind occupied port");
    let port = occupied.local_addr().expect("occupied address").port();
    let lookup = TestLookup::loopback();
    let bind = parse_bind_endpoint(&format!("127.0.0.1:{port}")).expect("bind spec");
    let effective = prepare_bind(&bind, &[], None, &lookup).expect("effective bind");
    let error = effective
        .bind_listener()
        .expect_err("occupied port must fail");
    assert_eq!(error.code(), TcpErrorCode::AddressInUse);
    assert_eq!(error.code_str(), "ADDRESS_IN_USE");
    drop(occupied);
}

#[tokio::test]
async fn e05_source_denied_produces_no_stream_and_no_target_connection() {
    let target_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind target");
    let target_addr = target_listener.local_addr().expect("target address");
    let (connector_transport, listener_transport) = MemoryTransport::pair();
    let connector_transport = Arc::new(connector_transport);
    let listener_transport = Arc::new(listener_transport);
    let (connector_auth, _, generation) = authorized_session(37, 1);
    let (listener_auth, _, _) = authorized_session(38, 1);
    let lookup = Arc::new(TestLookup::with_addresses(&["192.168.50.10"]));
    let local_listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind connector listener");
    let connector = ConnectorSession::new(
        Arc::clone(&connector_transport) as Arc<dyn StreamTransport>,
        ConnectorListener::from_tokio(local_listener, restricted_bind_denying_loopback()),
        connector_auth,
        generation,
        ConnectorOptions::new(fast_config())
            .with_interface_lookup(Arc::clone(&lookup) as Arc<dyn InterfaceLookup>),
    )
    .expect("connector session");
    let local_addr = connector.local_addr();
    let pin = pin_literal_target(target_addr, generation, Duration::from_secs(5));
    let listener = ListenerSession::new(
        Arc::clone(&listener_transport) as Arc<dyn StreamTransport>,
        listener_auth,
        generation,
        loopback_bind(42004),
        pin,
        "127.0.0.1".parse().expect("loopback IP"),
        fast_config(),
    )
    .expect("listener session");

    let mut denied = connect_local(local_addr).await;
    let mut byte = [0u8; 1];
    let result = tokio::time::timeout(Duration::from_secs(2), denied.read(&mut byte))
        .await
        .expect("denied local socket read timeout");
    assert!(matches!(result, Ok(0) | Err(_)));
    assert_eq!(connector_transport.open_count(), 0);
    assert_eq!(connector.active_streams(), 0);
    assert_no_target_connection(&target_listener).await;

    connector.shutdown().await;
    listener.shutdown().await;
    assert_eq!(connector.active_streams(), 0);
    assert_eq!(listener.active_streams(), 0);
    assert_eq!(connector.tracked_tasks(), 0);
    assert_eq!(listener.tracked_tasks(), 0);
}

#[tokio::test]
async fn listener_source_denied_refuses_without_target_connection() {
    let target_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind target");
    let target_addr = target_listener.local_addr().expect("target address");
    let (connector_transport, listener_transport) = MemoryTransport::pair();
    let connector_transport = Arc::new(connector_transport);
    let listener_transport = Arc::new(listener_transport);
    let (_, _, generation) = authorized_session(39, 1);
    let (listener_auth, _, _) = authorized_session(40, 1);
    let pin = pin_literal_target(target_addr, generation, Duration::from_secs(5));
    let listener = ListenerSession::new(
        Arc::clone(&listener_transport) as Arc<dyn StreamTransport>,
        listener_auth,
        generation,
        loopback_bind(42005),
        pin,
        "192.0.2.44".parse().expect("denied peer IP"),
        fast_config(),
    )
    .expect("listener session");

    let mut channel = raw_open(&connector_transport, 1).await;
    assert_eq!(
        recv_frame(&mut channel).await,
        Frame::OpenErr(CloseCode::Refused)
    );
    let _ = channel.close().await;
    assert_no_target_connection(&target_listener).await;
    wait_for("source denied cleanup", Duration::from_secs(2), || {
        listener.active_streams() == 0
    })
    .await;
    listener.shutdown().await;
    assert_eq!(listener.session_reserved_bytes(), 0);
    assert_eq!(listener.tracked_tasks(), 0);
}

#[tokio::test]
async fn listener_rejects_invalid_open_credit_and_non_open_first_frame() {
    let target_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind target");
    let target_addr = target_listener.local_addr().expect("target address");
    let (connector_transport, listener_transport) = MemoryTransport::pair();
    let connector_transport = Arc::new(connector_transport);
    let listener_transport = Arc::new(listener_transport);
    let (_, _, generation) = authorized_session(41, 1);
    let (listener_auth, _, _) = authorized_session(42, 1);
    let pin = pin_literal_target(target_addr, generation, Duration::from_secs(5));
    let listener = ListenerSession::new(
        Arc::clone(&listener_transport) as Arc<dyn StreamTransport>,
        listener_auth,
        generation,
        loopback_bind(42006),
        pin,
        "127.0.0.1".parse().expect("loopback IP"),
        fast_config(),
    )
    .expect("listener session");

    // Zero credit is a protocol violation (code 4).
    let mut zero = connector_transport.open_stream(1).await.expect("open 1");
    zero.send(Frame::Open { receive_credit: 0 })
        .await
        .expect("send zero credit");
    assert_eq!(
        recv_frame(&mut zero).await,
        Frame::OpenErr(CloseCode::Protocol)
    );
    let _ = zero.close().await;

    // Credit above the protocol ceiling is a limit refusal (code 3).
    let mut oversized = connector_transport.open_stream(2).await.expect("open 2");
    oversized
        .send(Frame::Open {
            receive_credit: u32::MAX,
        })
        .await
        .expect("send oversized credit");
    assert_eq!(
        recv_frame(&mut oversized).await,
        Frame::OpenErr(CloseCode::Limit)
    );
    let _ = oversized.close().await;

    // A non-OPEN first frame is a protocol violation (code 4).
    let mut wrong = connector_transport.open_stream(3).await.expect("open 3");
    wrong
        .send(Frame::Data(vec![1]))
        .await
        .expect("send data first");
    assert_eq!(
        recv_frame(&mut wrong).await,
        Frame::OpenErr(CloseCode::Protocol)
    );
    let _ = wrong.close().await;

    assert_no_target_connection(&target_listener).await;
    wait_for("invalid open cleanup", Duration::from_secs(2), || {
        listener.active_streams() == 0
    })
    .await;
    listener.shutdown().await;
    assert_eq!(listener.session_reserved_bytes(), 0);
    assert_eq!(listener.tracked_tasks(), 0);
}

#[tokio::test]
async fn listener_requires_live_authorization_per_open() {
    let target_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind target");
    let target_addr = target_listener.local_addr().expect("target address");
    let (connector_transport, listener_transport) = MemoryTransport::pair();
    let connector_transport = Arc::new(connector_transport);
    let listener_transport = Arc::new(listener_transport);
    let (_, _, generation) = authorized_session(43, 1);
    let (listener_auth, _, _) = authorized_session(44, 1);
    let pin = pin_literal_target(target_addr, generation, Duration::from_secs(5));
    let mut config = fast_config();
    config.monitor_interval = Duration::from_secs(5);
    let listener = ListenerSession::new(
        Arc::clone(&listener_transport) as Arc<dyn StreamTransport>,
        listener_auth.clone(),
        generation,
        loopback_bind(42007),
        pin,
        "127.0.0.1".parse().expect("loopback IP"),
        config,
    )
    .expect("listener session");
    listener_auth.invalidate();

    let mut channel = raw_open(&connector_transport, 1).await;
    let reply = tokio::time::timeout(Duration::from_secs(2), channel.recv())
        .await
        .expect("unauthorized reply timeout");
    match reply {
        Ok(Some(Frame::OpenErr(CloseCode::Refused))) => {}
        Ok(None) | Err(TransportError::Closed) => {}
        other => panic!("unexpected unauthorized reply: {other:?}"),
    }
    let _ = channel.close().await;
    assert_no_target_connection(&target_listener).await;
    let reason = tokio::time::timeout(Duration::from_secs(2), listener.wait_stopped())
        .await
        .expect("listener stop timeout");
    assert_eq!(reason, SessionStopReason::SessionLost);
    listener.shutdown().await;
    assert_eq!(listener.active_streams(), 0);
    assert_eq!(listener.session_reserved_bytes(), 0);
    assert_eq!(listener.tracked_tasks(), 0);

    // Constructing a listener from an already invalidated session fails.
    let (_connector2, listener2) = MemoryTransport::pair();
    let listener2 = Arc::new(listener2);
    let pin2 = pin_literal_target(target_addr, generation, Duration::from_secs(5));
    let result = ListenerSession::new(
        Arc::clone(&listener2) as Arc<dyn StreamTransport>,
        listener_auth,
        generation,
        loopback_bind(42008),
        pin2,
        "127.0.0.1".parse().expect("loopback IP"),
        fast_config(),
    );
    assert!(matches!(result, Err(SessionError::Unauthorized)));
}

#[tokio::test]
async fn listener_queue_budget_refuses_third_stream_with_code_3() {
    let target_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind target");
    let target_addr = target_listener.local_addr().expect("target address");
    let (connector_transport, listener_transport) = MemoryTransport::pair();
    let connector_transport = Arc::new(connector_transport);
    let listener_transport = Arc::new(listener_transport);
    let (_, _, generation) = authorized_session(45, 1);
    let (listener_auth, _, _) = authorized_session(46, 1);
    let pin = pin_literal_target(target_addr, generation, Duration::from_secs(5));
    let mut config = fast_config();
    let headroom = StreamConfig::default().max_data_payload;
    config.stream = StreamConfig {
        control_reserve: 1024,
        session_queue_limit: 2 * INITIAL_RECEIVE_WINDOW as usize + headroom + 1024,
        ..StreamConfig::default()
    };
    let listener = ListenerSession::new(
        Arc::clone(&listener_transport) as Arc<dyn StreamTransport>,
        listener_auth,
        generation,
        loopback_bind(42009),
        pin,
        "127.0.0.1".parse().expect("loopback IP"),
        config,
    )
    .expect("listener session");

    let (accepted_tx, accepted_rx) = tokio::sync::oneshot::channel();
    let (release_tx, release_rx) = tokio::sync::oneshot::channel::<()>();
    let target_task = tokio::spawn(async move {
        let mut held = Vec::new();
        for _ in 0..2 {
            let (stream, _) = target_listener.accept().await.expect("target accept");
            held.push(stream);
        }
        let _ = accepted_tx.send(());
        let _ = release_rx.await;
        drop(held);
    });

    let mut channels = Vec::new();
    for id in 1..=2u64 {
        let mut channel = raw_open(&connector_transport, id).await;
        assert_eq!(
            recv_frame(&mut channel).await,
            Frame::OpenOk {
                receive_credit: INITIAL_RECEIVE_WINDOW
            }
        );
        channels.push(channel);
    }
    tokio::time::timeout(Duration::from_secs(2), accepted_rx)
        .await
        .expect("target accept timeout")
        .expect("target accept dropped");
    wait_for("two budget streams", Duration::from_secs(2), || {
        listener.active_streams() == 2
    })
    .await;

    let mut third = raw_open(&connector_transport, 3).await;
    assert_eq!(
        recv_frame(&mut third).await,
        Frame::OpenErr(CloseCode::Limit)
    );
    let _ = third.close().await;
    assert_eq!(listener.active_streams(), 2);
    assert_eq!(
        listener.session_reserved_bytes(),
        2 * INITIAL_RECEIVE_WINDOW as usize
    );

    drop(channels);
    let _ = release_tx.send(());
    tokio::time::timeout(Duration::from_secs(3), listener.wait_idle())
        .await
        .expect("listener idle timeout");
    listener.shutdown().await;
    assert_eq!(listener.active_streams(), 0);
    assert_eq!(listener.session_reserved_bytes(), 0);
    assert_eq!(listener.daemon_reserved_bytes(), 0);
    assert_eq!(listener.tracked_tasks(), 0);
    tokio::time::timeout(Duration::from_secs(2), target_task)
        .await
        .expect("target task timeout")
        .expect("target task panicked");
}

#[test]
fn session_config_rejects_queue_limits_without_outbound_headroom() {
    let window = INITIAL_RECEIVE_WINDOW as usize;
    let headroom = StreamConfig::default().max_data_payload;
    let base = SessionConfig {
        stream: StreamConfig {
            control_reserve: 0,
            ..StreamConfig::default()
        },
        ..SessionConfig::default()
    };

    let mut short_session = base.clone();
    short_session.stream.session_queue_limit = window + headroom - 1;
    assert!(matches!(
        short_session.validate(),
        Err(SessionError::InvalidConfig(_))
    ));
    let mut boundary_session = base.clone();
    boundary_session.stream.session_queue_limit = window + headroom;
    boundary_session.validate().expect("session boundary valid");

    let mut short_daemon = base.clone();
    short_daemon.stream.daemon_queue_limit = window + headroom - 1;
    assert!(matches!(
        short_daemon.validate(),
        Err(SessionError::InvalidConfig(_))
    ));
    let mut boundary_daemon = base.clone();
    boundary_daemon.stream.daemon_queue_limit = window + headroom;
    boundary_daemon.validate().expect("daemon boundary valid");

    let mut reserved = base.clone();
    reserved.stream.control_reserve = 1;
    reserved.stream.session_queue_limit = window + headroom;
    reserved.stream.daemon_queue_limit = window + headroom;
    assert!(matches!(
        reserved.validate(),
        Err(SessionError::InvalidConfig(_))
    ));
}

#[test]
fn session_config_rejects_data_capacity_exactly_at_initial_window() {
    let window = INITIAL_RECEIVE_WINDOW as usize;
    let base = SessionConfig {
        stream: StreamConfig {
            control_reserve: 0,
            ..StreamConfig::default()
        },
        ..SessionConfig::default()
    };
    let headroom = base.stream.max_data_payload;

    let mut session = base.clone();
    session.stream.session_queue_limit = window;
    session.stream.daemon_queue_limit = window + headroom;
    assert!(
        matches!(session.validate(), Err(SessionError::InvalidConfig(_))),
        "session data capacity equal to initial window must be rejected"
    );

    let mut daemon = base;
    daemon.stream.session_queue_limit = window + headroom;
    daemon.stream.daemon_queue_limit = window;
    assert!(
        matches!(daemon.validate(), Err(SessionError::InvalidConfig(_))),
        "daemon data capacity equal to initial window must be rejected"
    );
}

#[test]
fn session_config_rejects_overflowing_deadlines() {
    SessionConfig::default()
        .validate()
        .expect("default session config valid");

    let mut overflowing = Duration::from_secs(1);
    while Instant::now().checked_add(overflowing).is_some() {
        match overflowing.checked_mul(2) {
            Some(next) => overflowing = next,
            None => {
                overflowing = Duration::MAX;
                break;
            }
        }
    }
    assert!(
        Instant::now().checked_add(overflowing).is_none(),
        "expected a duration that overflows Instant::checked_add"
    );

    for duration in [Duration::MAX, overflowing] {
        let open = SessionConfig {
            open_deadline: duration,
            ..SessionConfig::default()
        };
        assert!(
            matches!(open.validate(), Err(SessionError::InvalidConfig(_))),
            "open_deadline {duration:?} must be rejected"
        );

        let monitor = SessionConfig {
            monitor_interval: duration,
            ..SessionConfig::default()
        };
        assert!(
            matches!(monitor.validate(), Err(SessionError::InvalidConfig(_))),
            "monitor_interval {duration:?} must be rejected"
        );
    }
}

#[tokio::test]
async fn session_construction_rejects_overflowing_deadlines() {
    let target_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind target");
    let target_addr = target_listener.local_addr().expect("target address");

    for (scope, duration) in [
        ("open_deadline", Duration::MAX),
        ("monitor_interval", Duration::MAX),
    ] {
        let mut config = fast_config();
        if scope == "open_deadline" {
            config.open_deadline = duration;
        } else {
            config.monitor_interval = duration;
        }

        let (_, listener_transport) = MemoryTransport::pair();
        let listener_transport = Arc::new(listener_transport);
        let (_, _, generation) = authorized_session(67, 1);
        let (listener_auth, _, _) = authorized_session(68, 1);
        let pin = pin_literal_target(target_addr, generation, Duration::from_secs(5));
        let error = ListenerSession::new(
            Arc::clone(&listener_transport) as Arc<dyn StreamTransport>,
            listener_auth,
            generation,
            loopback_bind(42022),
            pin,
            "127.0.0.1".parse().expect("loopback IP"),
            config.clone(),
        )
        .err()
        .expect("listener must reject overflowing deadline");
        assert!(
            matches!(error, SessionError::InvalidConfig(_)),
            "listener: {scope}: {error:?}"
        );

        let (connector_transport, _listener_transport) = MemoryTransport::pair();
        let connector_transport = Arc::new(connector_transport);
        let (connector_auth, _, generation) = authorized_session(69, 1);
        let local_listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind connector listener");
        let error = ConnectorSession::new(
            Arc::clone(&connector_transport) as Arc<dyn StreamTransport>,
            ConnectorListener::from_tokio(local_listener, loopback_bind(42023)),
            connector_auth,
            generation,
            ConnectorOptions::new(config),
        )
        .err()
        .expect("connector must reject overflowing deadline");
        assert!(
            matches!(error, SessionError::InvalidConfig(_)),
            "connector: {scope}: {error:?}"
        );
    }
}

#[tokio::test]
async fn session_config_rejects_stream_queue_limit_without_outbound_headroom() {
    let window = INITIAL_RECEIVE_WINDOW as usize;
    let mut config = fast_config();
    config.stream = StreamConfig {
        stream_queue_limit: window - 1,
        ..StreamConfig::default()
    };
    assert!(matches!(
        config.validate(),
        Err(SessionError::InvalidConfig(_))
    ));

    let mut payload_over_stream = config.clone();
    payload_over_stream.stream = StreamConfig {
        initial_receive_window: 16,
        max_data_payload: 32,
        stream_queue_limit: 31,
        control_reserve: 0,
        ..StreamConfig::default()
    };
    assert!(matches!(
        payload_over_stream.validate(),
        Err(SessionError::InvalidConfig(_))
    ));
    payload_over_stream.stream.stream_queue_limit = 32;
    payload_over_stream
        .validate()
        .expect("payload-sized stream queue is valid");

    let mut boundary = config.clone();
    boundary.stream.stream_queue_limit = window;
    boundary.validate().expect("boundary queue limit is valid");

    let target_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind target");
    let target_addr = target_listener.local_addr().expect("target address");
    let (_, listener_transport) = MemoryTransport::pair();
    let listener_transport = Arc::new(listener_transport);
    let (_, _, generation) = authorized_session(47, 1);
    let (listener_auth, _, _) = authorized_session(48, 1);
    let pin = pin_literal_target(target_addr, generation, Duration::from_secs(5));
    let error = ListenerSession::new(
        Arc::clone(&listener_transport) as Arc<dyn StreamTransport>,
        listener_auth,
        generation,
        loopback_bind(42010),
        pin,
        "127.0.0.1".parse().expect("loopback IP"),
        config.clone(),
    )
    .err()
    .expect("listener must reject undersized stream queue limit");
    assert!(matches!(error, SessionError::InvalidConfig(_)));

    let (connector_transport, _listener_transport) = MemoryTransport::pair();
    let connector_transport = Arc::new(connector_transport);
    let (connector_auth, _, generation) = authorized_session(49, 1);
    let local_listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind connector listener");
    let error = ConnectorSession::new(
        Arc::clone(&connector_transport) as Arc<dyn StreamTransport>,
        ConnectorListener::from_tokio(local_listener, loopback_bind(42011)),
        connector_auth,
        generation,
        ConnectorOptions::new(config),
    )
    .err()
    .expect("connector must reject undersized stream queue limit");
    assert!(matches!(error, SessionError::InvalidConfig(_)));

    let (_, listener_transport) = MemoryTransport::pair();
    let listener_transport = Arc::new(listener_transport);
    let (_, _, generation) = authorized_session(60, 1);
    let (listener_auth, _, _) = authorized_session(61, 1);
    let pin = pin_literal_target(target_addr, generation, Duration::from_secs(5));
    let mut short_session = fast_config();
    short_session.stream = StreamConfig {
        control_reserve: 0,
        session_queue_limit: INITIAL_RECEIVE_WINDOW as usize - 1,
        ..StreamConfig::default()
    };
    let error = ListenerSession::new(
        Arc::clone(&listener_transport) as Arc<dyn StreamTransport>,
        listener_auth,
        generation,
        loopback_bind(42017),
        pin,
        "127.0.0.1".parse().expect("loopback IP"),
        short_session,
    )
    .err()
    .expect("listener must reject undersized session queue limit");
    assert!(matches!(error, SessionError::InvalidConfig(_)));

    let (connector_transport, _listener_transport) = MemoryTransport::pair();
    let connector_transport = Arc::new(connector_transport);
    let (connector_auth, _, generation) = authorized_session(62, 1);
    let local_listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind connector listener");
    let mut short_daemon = fast_config();
    short_daemon.stream = StreamConfig {
        control_reserve: 0,
        daemon_queue_limit: INITIAL_RECEIVE_WINDOW as usize - 1,
        ..StreamConfig::default()
    };
    let error = ConnectorSession::new(
        Arc::clone(&connector_transport) as Arc<dyn StreamTransport>,
        ConnectorListener::from_tokio(local_listener, loopback_bind(42018)),
        connector_auth,
        generation,
        ConnectorOptions::new(short_daemon),
    )
    .err()
    .expect("connector must reject undersized daemon queue limit");
    assert!(matches!(error, SessionError::InvalidConfig(_)));
}

struct GatedOpenTransport {
    inner: Arc<MemoryTransport>,
    open_entered: Notify,
    open_release: Notify,
}

impl GatedOpenTransport {
    fn new(inner: Arc<MemoryTransport>) -> Arc<Self> {
        Arc::new(Self {
            inner,
            open_entered: Notify::new(),
            open_release: Notify::new(),
        })
    }
}

impl StreamTransport for GatedOpenTransport {
    fn open_stream<'a>(&'a self, id: u64) -> BoxFuture<'a, Result<StreamChannel, TransportError>> {
        Box::pin(async move {
            self.open_entered.notify_one();
            self.open_release.notified().await;
            self.inner.open_stream(id).await
        })
    }

    fn accept_stream<'a>(&'a self) -> BoxFuture<'a, Result<Option<StreamChannel>, TransportError>> {
        Box::pin(async move { self.inner.accept_stream().await })
    }

    fn close<'a>(&'a self) -> BoxFuture<'a, ()> {
        // Keep the peer endpoint observable until the test inspects the
        // handshake channel; cancellation still stops the accept loop.
        Box::pin(async move {})
    }
}

#[tokio::test]
async fn connector_handshake_expiry_stops_before_sending_open() {
    let (connector_transport, peer_transport) = MemoryTransport::pair();
    let connector_transport = Arc::new(connector_transport);
    let peer_transport = Arc::new(peer_transport);
    let gated = GatedOpenTransport::new(connector_transport);
    let (connector_auth, _, generation) = authorized_session(63, 1);
    let expiry = ToggleExpiry::new();
    let lookup = Arc::new(TestLookup::loopback());
    let local_listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind connector listener");
    let mut config = fast_config();
    config.monitor_interval = Duration::from_secs(5);
    config.open_deadline = Duration::from_secs(5);
    let connector = ConnectorSession::new(
        Arc::clone(&gated) as Arc<dyn StreamTransport>,
        ConnectorListener::from_tokio(local_listener, loopback_bind(42019)),
        connector_auth,
        generation,
        ConnectorOptions::new(config)
            .with_interface_lookup(Arc::clone(&lookup) as Arc<dyn InterfaceLookup>)
            .with_expiry_guard(Arc::clone(&expiry) as Arc<dyn SessionExpiry>),
    )
    .expect("connector session");
    // Let the initial immediate monitor tick run before expiring, so the next
    // 5-second tick cannot race the gated open path.
    tokio::time::sleep(Duration::from_millis(30)).await;
    let local_addr = connector.local_addr();
    let _app = connect_local(local_addr).await;

    tokio::time::timeout(Duration::from_secs(2), gated.open_entered.notified())
        .await
        .expect("open_stream entry timed out");
    expiry.expire();
    gated.open_release.notify_one();

    let mut channel = tokio::time::timeout(Duration::from_secs(2), peer_transport.accept_stream())
        .await
        .expect("peer accept timeout")
        .expect("peer accept error")
        .expect("peer observed no stream channel");
    let frame = tokio::time::timeout(Duration::from_secs(2), channel.recv())
        .await
        .expect("peer recv timeout");
    assert!(
        matches!(frame, Ok(None) | Err(TransportError::Closed)),
        "connector sent a handshake frame after expiry: {frame:?}"
    );
    let reason = tokio::time::timeout(Duration::from_secs(2), connector.wait_stopped())
        .await
        .expect("connector stop timeout");
    assert_eq!(reason, SessionStopReason::SessionLost);
    connector.shutdown().await;
    assert_eq!(connector.active_streams(), 0);
    assert_eq!(connector.session_reserved_bytes(), 0);
    assert_eq!(connector.daemon_reserved_bytes(), 0);
    assert_eq!(connector.tracked_tasks(), 0);
}

#[cfg(any(target_os = "linux", target_os = "android"))]
#[tokio::test]
async fn listener_rechecks_authorization_after_pending_dial_failure() {
    let (backlog_listener, addr) = session_common::full_backlog_listener();
    let _filler = std::net::TcpStream::connect(addr).expect("fill listen backlog");
    let (connector_transport, listener_transport) = MemoryTransport::pair();
    let connector_transport = Arc::new(connector_transport);
    let listener_transport = Arc::new(listener_transport);
    let (_, _, generation) = authorized_session(50, 1);
    let (listener_auth, _, _) = authorized_session(51, 1);
    let pin = pin_literal_target(addr, generation, Duration::from_millis(300));
    let mut config = fast_config();
    config.monitor_interval = Duration::from_secs(5);
    let listener = ListenerSession::new(
        Arc::clone(&listener_transport) as Arc<dyn StreamTransport>,
        listener_auth.clone(),
        generation,
        loopback_bind(42012),
        pin,
        "127.0.0.1".parse().expect("loopback IP"),
        config,
    )
    .expect("listener session");

    let mut channel = raw_open(&connector_transport, 1).await;
    wait_for("listener target dial start", Duration::from_secs(2), || {
        listener.target_dials() == 1
    })
    .await;
    tokio::time::sleep(Duration::from_millis(30)).await;
    listener_auth.invalidate();

    let reply = tokio::time::timeout(Duration::from_secs(2), channel.recv())
        .await
        .expect("listener reply timeout");
    assert!(
        matches!(
            reply,
            Ok(Some(Frame::OpenErr(CloseCode::Refused))) | Ok(None) | Err(TransportError::Closed)
        ),
        "unexpected listener reply after auth loss during dial: {reply:?}"
    );
    let reason = tokio::time::timeout(Duration::from_secs(2), listener.wait_stopped())
        .await
        .expect("listener stop timeout");
    assert_eq!(reason, SessionStopReason::SessionLost);
    let _ = channel.close().await;
    listener.shutdown().await;
    assert_eq!(listener.active_streams(), 0);
    assert_eq!(listener.session_reserved_bytes(), 0);
    assert_eq!(listener.tracked_tasks(), 0);
    drop(_filler);
    drop(backlog_listener);
}

#[cfg(any(target_os = "linux", target_os = "android"))]
#[tokio::test]
async fn listener_expiry_flip_during_pending_dial_rejects_without_open_ok() {
    let (backlog_listener, addr) = session_common::full_backlog_listener();
    let _filler = std::net::TcpStream::connect(addr).expect("fill listen backlog");
    let (connector_transport, listener_transport) = MemoryTransport::pair();
    let connector_transport = Arc::new(connector_transport);
    let listener_transport = Arc::new(listener_transport);
    let (_, _, generation) = authorized_session(52, 1);
    let (listener_auth, _, _) = authorized_session(53, 1);
    let pin = pin_literal_target(addr, generation, Duration::from_millis(300));
    let expiry = ToggleExpiry::new();
    let mut config = fast_config();
    config.monitor_interval = Duration::from_secs(5);
    let listener = ListenerSession::new_with_expiry(
        Arc::clone(&listener_transport) as Arc<dyn StreamTransport>,
        listener_auth,
        generation,
        loopback_bind(42013),
        pin,
        "127.0.0.1".parse().expect("loopback IP"),
        config,
        Some(Arc::clone(&expiry) as Arc<dyn SessionExpiry>),
    )
    .expect("listener session");

    let mut channel = raw_open(&connector_transport, 1).await;
    wait_for("listener target dial start", Duration::from_secs(2), || {
        listener.target_dials() == 1
    })
    .await;
    tokio::time::sleep(Duration::from_millis(30)).await;
    expiry.expire();

    let reply = tokio::time::timeout(Duration::from_secs(2), channel.recv())
        .await
        .expect("listener reply timeout");
    assert!(
        matches!(
            reply,
            Ok(Some(Frame::OpenErr(CloseCode::Refused))) | Ok(None) | Err(TransportError::Closed)
        ),
        "unexpected listener reply after auth loss during dial: {reply:?}"
    );
    let reason = tokio::time::timeout(Duration::from_secs(2), listener.wait_stopped())
        .await
        .expect("listener stop timeout");
    assert_eq!(reason, SessionStopReason::SessionLost);
    let _ = channel.close().await;
    listener.shutdown().await;
    assert_eq!(listener.active_streams(), 0);
    assert_eq!(listener.session_reserved_bytes(), 0);
    assert_eq!(listener.tracked_tasks(), 0);
    drop(_filler);
    drop(backlog_listener);
}

#[tokio::test]
async fn transport_closure_during_connector_open_stops_connector_and_listener() {
    let target_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind target");
    let target_addr = target_listener.local_addr().expect("target address");
    let (connector_transport, listener_transport) = MemoryTransport::pair();
    let connector_transport = Arc::new(connector_transport);
    let listener_transport = Arc::new(listener_transport);
    let (connector_auth, _, generation) = authorized_session(54, 1);
    let (listener_auth, _, _) = authorized_session(55, 1);
    let lookup = Arc::new(TestLookup::loopback());
    let local_listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind connector listener");
    let connector = ConnectorSession::new(
        Arc::clone(&connector_transport) as Arc<dyn StreamTransport>,
        ConnectorListener::from_tokio(local_listener, loopback_bind(42014)),
        connector_auth,
        generation,
        ConnectorOptions::new(fast_config())
            .with_interface_lookup(Arc::clone(&lookup) as Arc<dyn InterfaceLookup>),
    )
    .expect("connector session");
    let local_addr = connector.local_addr();
    let pin = pin_literal_target(target_addr, generation, Duration::from_secs(5));
    let listener = ListenerSession::new(
        Arc::clone(&listener_transport) as Arc<dyn StreamTransport>,
        listener_auth,
        generation,
        loopback_bind(42015),
        pin,
        "127.0.0.1".parse().expect("loopback IP"),
        fast_config(),
    )
    .expect("listener session");

    connector_transport.close().await;
    let _app = connect_local(local_addr).await;

    let connector_reason = tokio::time::timeout(Duration::from_secs(2), connector.wait_stopped())
        .await
        .expect("connector stop timeout");
    assert_eq!(connector_reason, SessionStopReason::TransportClosed);
    let listener_reason = tokio::time::timeout(Duration::from_secs(2), listener.wait_stopped())
        .await
        .expect("listener stop timeout");
    assert_eq!(listener_reason, SessionStopReason::TransportClosed);
    connector.shutdown().await;
    listener.shutdown().await;
    assert_eq!(connector.active_streams(), 0);
    assert_eq!(listener.active_streams(), 0);
    assert_eq!(connector.tracked_tasks(), 0);
    assert_eq!(listener.tracked_tasks(), 0);
    drop(target_listener);
}

#[tokio::test]
async fn connector_rechecks_authorization_after_open_ok() {
    let (connector_transport, peer_transport) = MemoryTransport::pair();
    let connector_transport = Arc::new(connector_transport);
    let peer_transport = Arc::new(peer_transport);
    let (connector_auth, _, generation) = authorized_session(56, 1);
    let lookup = Arc::new(TestLookup::loopback());
    let local_listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind connector listener");
    let mut config = fast_config();
    config.monitor_interval = Duration::from_secs(5);
    let connector = ConnectorSession::new(
        Arc::clone(&connector_transport) as Arc<dyn StreamTransport>,
        ConnectorListener::from_tokio(local_listener, loopback_bind(42016)),
        connector_auth.clone(),
        generation,
        ConnectorOptions::new(config)
            .with_interface_lookup(Arc::clone(&lookup) as Arc<dyn InterfaceLookup>),
    )
    .expect("connector session");
    let local_addr = connector.local_addr();
    // Let the initial immediate monitor tick run so the OpenOk-path recheck is
    // the only authorization check before the next 5-second tick.
    tokio::time::sleep(Duration::from_millis(30)).await;

    let (open_seen_tx, open_seen_rx) = tokio::sync::oneshot::channel();
    let (send_ok_tx, send_ok_rx) = tokio::sync::oneshot::channel::<()>();
    let (release_tx, release_rx) = tokio::sync::oneshot::channel::<()>();
    let peer_task = tokio::spawn(async move {
        let mut channel = peer_transport
            .accept_stream()
            .await
            .expect("accept peer stream")
            .expect("peer stream channel");
        match channel
            .recv()
            .await
            .expect("recv OPEN")
            .expect("OPEN frame")
        {
            Frame::Open { receive_credit } => {
                assert_eq!(receive_credit, INITIAL_RECEIVE_WINDOW);
            }
            other => panic!("unexpected frame during OPEN: {other:?}"),
        }
        open_seen_tx.send(()).expect("signal OPEN observed");
        send_ok_rx.await.expect("wait to send OPEN_OK");
        channel
            .send(Frame::OpenOk {
                receive_credit: INITIAL_RECEIVE_WINDOW,
            })
            .await
            .expect("send OPEN_OK");
        let _ = release_rx.await;
        let _ = channel.close().await;
    });

    let mut app = connect_local(local_addr).await;
    tokio::time::timeout(Duration::from_secs(2), open_seen_rx)
        .await
        .expect("OPEN observed timeout")
        .expect("OPEN observed sender dropped");
    connector_auth.invalidate();
    let _ = send_ok_tx.send(());

    let stop_result = tokio::time::timeout(Duration::from_secs(2), connector.wait_stopped()).await;
    let _ = release_tx.send(());
    peer_task.await.expect("peer task panic");
    let reason = stop_result.expect("connector stop timeout after OpenOk auth loss");
    assert_eq!(reason, SessionStopReason::SessionLost);

    let mut byte = [0u8; 1];
    let app_result = tokio::time::timeout(Duration::from_secs(2), app.read(&mut byte))
        .await
        .expect("local socket read timeout");
    assert!(
        matches!(app_result, Ok(0) | Err(_)),
        "local socket stayed open after OpenOk auth loss"
    );
    connector.shutdown().await;
    assert_eq!(connector.active_streams(), 0);
    assert_eq!(connector.tracked_tasks(), 0);
}

struct GatedCloseTransport {
    inner: Arc<MemoryTransport>,
    close_entered: Notify,
    close_release: Notify,
}

impl GatedCloseTransport {
    fn new(inner: Arc<MemoryTransport>) -> Arc<Self> {
        Arc::new(Self {
            inner,
            close_entered: Notify::new(),
            close_release: Notify::new(),
        })
    }

    fn release(&self) {
        self.close_release.notify_one();
    }

    fn is_closed(&self) -> bool {
        self.inner.is_closed()
    }
}

impl StreamTransport for GatedCloseTransport {
    fn open_stream<'a>(&'a self, id: u64) -> BoxFuture<'a, Result<StreamChannel, TransportError>> {
        Box::pin(async move { self.inner.open_stream(id).await })
    }

    fn accept_stream<'a>(&'a self) -> BoxFuture<'a, Result<Option<StreamChannel>, TransportError>> {
        Box::pin(async move { self.inner.accept_stream().await })
    }

    fn close<'a>(&'a self) -> BoxFuture<'a, ()> {
        Box::pin(async move {
            self.close_entered.notify_one();
            self.close_release.notified().await;
            self.inner.close().await;
        })
    }
}

async fn gated_connector(seed: u8, port: u16) -> (Arc<GatedCloseTransport>, ConnectorSession) {
    let (connector_transport, _peer_transport) = MemoryTransport::pair();
    let gated = GatedCloseTransport::new(Arc::new(connector_transport));
    let (connector_auth, _, generation) = authorized_session(seed, 1);
    let lookup = Arc::new(TestLookup::loopback());
    let local_listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind connector listener");
    let connector = ConnectorSession::new(
        Arc::clone(&gated) as Arc<dyn StreamTransport>,
        ConnectorListener::from_tokio(local_listener, loopback_bind(port)),
        connector_auth,
        generation,
        ConnectorOptions::new(fast_config())
            .with_interface_lookup(Arc::clone(&lookup) as Arc<dyn InterfaceLookup>),
    )
    .expect("connector session");
    (gated, connector)
}

#[tokio::test]
async fn connector_concurrent_shutdown_waits_for_gated_transport_close() {
    let (gate, connector) = gated_connector(64, 42020).await;
    let connector = Arc::new(connector);
    let first = tokio::spawn({
        let connector = Arc::clone(&connector);
        async move { connector.shutdown().await }
    });
    let second = tokio::spawn({
        let connector = Arc::clone(&connector);
        async move { connector.shutdown().await }
    });
    tokio::time::timeout(Duration::from_secs(2), gate.close_entered.notified())
        .await
        .expect("accept loop never reached transport close");
    tokio::time::sleep(Duration::from_millis(30)).await;
    assert!(!first.is_finished(), "first shutdown returned before close");
    assert!(
        !second.is_finished(),
        "concurrent shutdown returned before close"
    );

    gate.release();
    tokio::time::timeout(Duration::from_secs(2), first)
        .await
        .expect("first shutdown timed out")
        .expect("first shutdown task panicked");
    tokio::time::timeout(Duration::from_secs(2), second)
        .await
        .expect("second shutdown timed out")
        .expect("second shutdown task panicked");
    assert!(gate.is_closed(), "transport close did not complete");
    assert_eq!(connector.active_streams(), 0);
    assert_eq!(connector.tracked_tasks(), 0);
}

#[tokio::test]
async fn connector_cancelled_shutdown_does_not_detach_cleanup() {
    let (gate, connector) = gated_connector(65, 42021).await;
    let connector = Arc::new(connector);
    let first = tokio::spawn({
        let connector = Arc::clone(&connector);
        async move { connector.shutdown().await }
    });
    tokio::time::timeout(Duration::from_secs(2), gate.close_entered.notified())
        .await
        .expect("accept loop never reached transport close");
    tokio::time::sleep(Duration::from_millis(30)).await;
    assert!(!first.is_finished(), "first shutdown returned before close");
    first.abort();
    let _ = first.await;

    let second = tokio::spawn({
        let connector = Arc::clone(&connector);
        async move { connector.shutdown().await }
    });
    tokio::time::sleep(Duration::from_millis(30)).await;
    assert!(
        !second.is_finished(),
        "shutdown after a cancelled shutdown returned before cleanup"
    );
    gate.release();
    tokio::time::timeout(Duration::from_secs(2), second)
        .await
        .expect("second shutdown timed out")
        .expect("second shutdown task panicked");
    assert!(gate.is_closed(), "transport close did not complete");
    assert_eq!(connector.active_streams(), 0);
    assert_eq!(connector.tracked_tasks(), 0);
}

#[tokio::test]
async fn connector_shutdown_drops_listener_before_blocked_transport_close() {
    let (gate, connector) = gated_connector(66, 42022).await;
    let local_addr = connector.local_addr();
    let connector = Arc::new(connector);
    let shutdown = tokio::spawn({
        let connector = Arc::clone(&connector);
        async move { connector.shutdown().await }
    });
    tokio::time::timeout(Duration::from_secs(2), gate.close_entered.notified())
        .await
        .expect("accept loop never reached transport close");
    assert!(
        !shutdown.is_finished(),
        "shutdown returned before blocked transport close completed"
    );

    let connect_result =
        tokio::time::timeout(Duration::from_secs(2), TcpStream::connect(local_addr))
            .await
            .expect("local connect attempt timed out");
    assert!(
        connect_result.is_err(),
        "local connect succeeded while transport close was blocked"
    );

    gate.release();
    tokio::time::timeout(Duration::from_secs(2), shutdown)
        .await
        .expect("shutdown timed out")
        .expect("shutdown task panicked");
    assert!(gate.is_closed(), "transport close did not complete");
    assert_eq!(connector.active_streams(), 0);
    assert_eq!(connector.tracked_tasks(), 0);
}

#[cfg(any(target_os = "linux", target_os = "android"))]
#[tokio::test]
async fn listener_open_deadline_bounds_target_dial_and_releases_slot() {
    let (backlog_listener, addr) = session_common::full_backlog_listener();
    backlog_listener
        .set_nonblocking(true)
        .expect("nonblocking backlog listener");
    let backlog_listener = TcpListener::from_std(backlog_listener).expect("tokio backlog listener");
    let _filler = std::net::TcpStream::connect(addr).expect("fill listen backlog");

    let (connector_transport, listener_transport) = MemoryTransport::pair();
    let connector_transport = Arc::new(connector_transport);
    let listener_transport = Arc::new(listener_transport);
    let (connector_auth, _, generation) = authorized_session(65, 1);
    let (listener_auth, _, _) = authorized_session(66, 1);
    let lookup = Arc::new(TestLookup::loopback());
    let local_listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind connector listener");
    let mut config = fast_config();
    config.open_deadline = Duration::from_millis(200);
    let connector = ConnectorSession::new(
        Arc::clone(&connector_transport) as Arc<dyn StreamTransport>,
        ConnectorListener::from_tokio(local_listener, loopback_bind(42020)),
        connector_auth,
        generation,
        ConnectorOptions::new(config.clone())
            .with_interface_lookup(Arc::clone(&lookup) as Arc<dyn InterfaceLookup>),
    )
    .expect("connector session");
    let pin = pin_literal_target(addr, generation, Duration::from_secs(1));
    let listener = ListenerSession::new(
        Arc::clone(&listener_transport) as Arc<dyn StreamTransport>,
        listener_auth,
        generation,
        loopback_bind(42021),
        pin,
        "127.0.0.1".parse().expect("loopback IP"),
        config,
    )
    .expect("listener session");

    // Free the full backlog only after the handshake deadline: an abandoned
    // dial must not connect to the target once capacity opens.
    let release = tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(300)).await;
        let (first, _) = tokio::time::timeout(Duration::from_secs(1), backlog_listener.accept())
            .await
            .expect("filler accept timed out")
            .expect("filler accept failed");
        drop(first);
        match tokio::time::timeout(Duration::from_millis(1200), backlog_listener.accept()).await {
            Err(_) => true,
            Ok(Ok(_)) => false,
            Ok(Err(error)) => panic!("backlog accept failed: {error:?}"),
        }
    });

    let started = Instant::now();
    let mut app = connect_local(connector.local_addr()).await;
    let mut byte = [0u8; 1];
    let app_result = tokio::time::timeout(Duration::from_secs(2), app.read(&mut byte))
        .await
        .expect("connector timeout on local socket");
    let elapsed = started.elapsed();
    assert!(
        matches!(app_result, Ok(0) | Err(_)),
        "local socket stayed open after open timeout: {app_result:?}"
    );
    assert!(
        elapsed >= Duration::from_millis(150),
        "connector timed out too early: {elapsed:?}"
    );
    assert!(
        elapsed < Duration::from_millis(700),
        "connector timeout exceeded listener open_deadline: {elapsed:?}"
    );
    let no_late_target = tokio::time::timeout(Duration::from_secs(3), release)
        .await
        .expect("backlog release task timed out")
        .expect("backlog release task panicked");
    assert!(
        no_late_target,
        "abandoned listener dial connected to the target after the deadline"
    );
    wait_for("listener stream cleanup", Duration::from_secs(2), || {
        listener.active_streams() == 0 && listener.tracked_tasks() == 0
    })
    .await;
    drop(app);
    connector.wait_idle().await;
    listener.wait_idle().await;
    connector.shutdown().await;
    listener.shutdown().await;
    assert_eq!(connector.active_streams(), 0);
    assert_eq!(listener.active_streams(), 0);
    assert_eq!(listener.session_reserved_bytes(), 0);
    assert_eq!(listener.daemon_reserved_bytes(), 0);
    assert_eq!(listener.tracked_tasks(), 0);
    drop(_filler);
}
