// SPDX-FileCopyrightText: 2026 mxcat contributors
// SPDX-License-Identifier: MPL-2.0

//! Session limit, stress, backpressure, rapid reopen, reset isolation and
//! leak-free cleanup coverage (T14).

#![forbid(unsafe_code)]

mod session_common;

use std::sync::Arc;
use std::time::Duration;

use mxcat_protocol::codec::{CloseCode, Frame};
use mxcat_tcp::{
    BoxFuture, ConnectorListener, ConnectorOptions, ConnectorSession, DaemonQueueBudget,
    INITIAL_RECEIVE_WINDOW, InterfaceLookup, ListenerSession, MAX_STREAM_ID, MemoryTransport,
    SessionConfig, StreamChannel, StreamConfig, StreamTransport, TransportError, stream_label,
};
use session_common::{
    ManualTransport, TestLookup, authorized_session, loopback_bind, pin_literal_target, wait_for,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Semaphore, oneshot};

fn fast_config() -> SessionConfig {
    SessionConfig {
        open_deadline: Duration::from_secs(2),
        monitor_interval: Duration::from_millis(10),
        ..SessionConfig::default()
    }
}

struct Stack {
    connector_transport: Arc<MemoryTransport>,
    connector: ConnectorSession,
    listener: ListenerSession,
}

async fn start_stack(target_addr: std::net::SocketAddr, config: SessionConfig) -> Stack {
    let (connector_transport, listener_transport) = MemoryTransport::pair();
    let connector_transport = Arc::new(connector_transport);
    let listener_transport = Arc::new(listener_transport);
    let (connector_auth, _, generation) = authorized_session(21, 1);
    let (listener_auth, _, _) = authorized_session(22, 1);
    let local_listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind connector listener");
    let connector_listener = ConnectorListener::from_tokio(local_listener, loopback_bind(41000));
    let lookup = Arc::new(TestLookup::loopback());
    let connector = ConnectorSession::new(
        Arc::clone(&connector_transport) as Arc<dyn StreamTransport>,
        connector_listener,
        connector_auth.clone(),
        generation,
        ConnectorOptions::new(config.clone())
            .with_interface_lookup(Arc::clone(&lookup) as Arc<dyn InterfaceLookup>),
    )
    .expect("connector session");
    let pin = pin_literal_target(target_addr, generation, Duration::from_secs(5));
    let listener = ListenerSession::new(
        Arc::clone(&listener_transport) as Arc<dyn StreamTransport>,
        listener_auth.clone(),
        generation,
        loopback_bind(41001),
        pin,
        "127.0.0.1".parse().expect("loopback IP"),
        config,
    )
    .expect("listener session");
    let _ = (&connector_auth, &listener_auth, &listener_transport);
    Stack {
        connector_transport,
        connector,
        listener,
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

#[tokio::test]
async fn listener_admits_32_streams_and_refuses_33rd_with_limit_code_3() {
    let target_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind target");
    let target_addr = target_listener.local_addr().expect("target address");
    let (connector_transport, listener_transport) = MemoryTransport::pair();
    let connector_transport = Arc::new(connector_transport);
    let listener_transport = Arc::new(listener_transport);
    let (_, _, generation) = authorized_session(23, 1);
    let (listener_auth, _, _) = authorized_session(24, 1);
    let pin = pin_literal_target(target_addr, generation, Duration::from_secs(5));
    let listener = ListenerSession::new(
        Arc::clone(&listener_transport) as Arc<dyn StreamTransport>,
        listener_auth,
        generation,
        loopback_bind(41002),
        pin,
        "127.0.0.1".parse().expect("loopback IP"),
        fast_config(),
    )
    .expect("listener session");

    let (accepted_tx, accepted_rx) = oneshot::channel();
    let (release_tx, release_rx) = oneshot::channel::<()>();
    let target_task = tokio::spawn(async move {
        let mut held = Vec::new();
        for _ in 0..32 {
            let (stream, _) = target_listener.accept().await.expect("target accept");
            held.push(stream);
        }
        let _ = accepted_tx.send(());
        let _ = release_rx.await;
        drop(held);
    });

    let mut channels = Vec::new();
    for id in 1..=32u64 {
        let mut channel = connector_transport
            .open_stream(id)
            .await
            .expect("open raw stream");
        assert_eq!(channel.label(), stream_label(id));
        channel
            .send(Frame::Open {
                receive_credit: INITIAL_RECEIVE_WINDOW,
            })
            .await
            .expect("send OPEN");
        let reply = tokio::time::timeout(Duration::from_secs(2), channel.recv())
            .await
            .expect("OPEN_OK timeout")
            .expect("channel recv")
            .expect("channel frame");
        assert_eq!(
            reply,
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
    wait_for("32 active listener streams", Duration::from_secs(2), || {
        listener.active_streams() == 32
    })
    .await;
    assert_eq!(
        listener.session_reserved_bytes(),
        32 * INITIAL_RECEIVE_WINDOW as usize
    );

    let mut extra = connector_transport
        .open_stream(33)
        .await
        .expect("open 33rd raw stream");
    extra
        .send(Frame::Open {
            receive_credit: INITIAL_RECEIVE_WINDOW,
        })
        .await
        .expect("send 33rd OPEN");
    let reply = tokio::time::timeout(Duration::from_secs(2), extra.recv())
        .await
        .expect("33rd reply timeout")
        .expect("33rd channel recv")
        .expect("33rd channel frame");
    assert_eq!(reply, Frame::OpenErr(CloseCode::Limit));
    let _ = extra.close().await;
    assert_eq!(listener.active_streams(), 32);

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

#[tokio::test]
async fn connector_enforces_32_open_streams_and_recovers_after_close() {
    let target_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind target");
    let target_addr = target_listener.local_addr().expect("target address");
    let target_task = tokio::spawn(echo_target(target_listener));
    let stack = start_stack(target_addr, fast_config()).await;
    let local_addr = stack.connector.local_addr();

    let mut apps = Vec::new();
    for _ in 0..32 {
        apps.push(connect_local(local_addr).await);
    }
    wait_for(
        "32 active connector streams",
        Duration::from_secs(5),
        || stack.connector.active_streams() == 32,
    )
    .await;
    wait_for("32 active listener streams", Duration::from_secs(5), || {
        stack.listener.active_streams() == 32
    })
    .await;
    assert_eq!(stack.connector_transport.opened_ids().len(), 32);
    assert_eq!(
        stack.connector.session_reserved_bytes(),
        32 * INITIAL_RECEIVE_WINDOW as usize
    );

    // The 33rd local socket is closed locally before opening a stream channel.
    let mut extra = connect_local(local_addr).await;
    let mut one = [0u8; 1];
    let extra_result = tokio::time::timeout(Duration::from_secs(2), extra.read(&mut one))
        .await
        .expect("extra socket read timeout");
    assert!(
        matches!(extra_result, Ok(0) | Err(_)),
        "33rd local socket stayed open: {extra_result:?}"
    );
    drop(extra);
    assert_eq!(stack.connector.active_streams(), 32);
    assert_eq!(stack.connector_transport.opened_ids().len(), 32);

    // Closing one downstream socket frees capacity for a new unique stream.
    drop(apps.pop().expect("one active app"));
    wait_for("connector stream release", Duration::from_secs(3), || {
        stack.connector.active_streams() == 31
    })
    .await;
    wait_for("listener stream release", Duration::from_secs(3), || {
        stack.listener.active_streams() == 31
    })
    .await;

    let mut reopened = connect_local(local_addr).await;
    wait_for("reopened stream active", Duration::from_secs(3), || {
        stack.connector.active_streams() == 32
    })
    .await;
    reopened.write_all(b"reopen").await.expect("reopened write");
    reopened.shutdown().await.expect("reopened half-close");
    let mut echo = Vec::new();
    reopened
        .read_to_end(&mut echo)
        .await
        .expect("reopened read");
    assert_eq!(echo, b"reopen");

    let ids = stack.connector_transport.opened_ids();
    assert_eq!(ids.len(), 33);
    let mut unique = ids.clone();
    unique.sort_unstable();
    unique.dedup();
    assert_eq!(unique.len(), 33, "stream identifiers must never be reused");

    drop(reopened);
    drop(apps);
    tokio::time::timeout(Duration::from_secs(5), stack.connector.wait_idle())
        .await
        .expect("connector idle timeout");
    tokio::time::timeout(Duration::from_secs(5), stack.listener.wait_idle())
        .await
        .expect("listener idle timeout");
    stack.connector.shutdown().await;
    stack.listener.shutdown().await;
    assert_eq!(stack.connector.active_streams(), 0);
    assert_eq!(stack.listener.active_streams(), 0);
    assert_eq!(stack.connector.session_reserved_bytes(), 0);
    assert_eq!(stack.listener.session_reserved_bytes(), 0);
    assert_eq!(stack.connector.tracked_tasks(), 0);
    assert_eq!(stack.listener.tracked_tasks(), 0);
    target_task.abort();
    let _ = target_task.await;
}

#[tokio::test]
async fn blocked_receiver_is_bounded_and_other_streams_progress() {
    let target_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind target");
    let target_addr = target_listener.local_addr().expect("target address");

    let (first_tx, first_rx) = oneshot::channel();
    let (release_tx, release_rx) = oneshot::channel::<()>();
    let target_task = tokio::spawn(async move {
        let (blocked_stream, _) = target_listener.accept().await.expect("accept blocked");
        let _ = first_tx.send(());
        let (mut echo_stream, _) = target_listener.accept().await.expect("accept echo");
        let mut buf = [0u8; 1024];
        loop {
            match echo_stream.read(&mut buf).await {
                Ok(0) => break,
                Ok(n) => {
                    if echo_stream.write_all(&buf[..n]).await.is_err() {
                        break;
                    }
                }
                Err(_) => break,
            }
        }
        let _ = echo_stream.shutdown().await;
        let _ = release_rx.await;
        drop(blocked_stream);
    });

    let stack = start_stack(target_addr, fast_config()).await;
    let local_addr = stack.connector.local_addr();

    let blocked_app = connect_local(local_addr).await;
    tokio::time::timeout(Duration::from_secs(2), first_rx)
        .await
        .expect("first target accept timeout")
        .expect("first target accept dropped");
    let writer = tokio::spawn(async move {
        let mut blocked_app = blocked_app;
        let payload = vec![0xABu8; 16 * 1024 * 1024];
        let _ = blocked_app.write_all(&payload).await;
    });
    tokio::time::sleep(Duration::from_millis(250)).await;
    assert!(
        !writer.is_finished(),
        "blocked receiver must bound in-flight data"
    );

    let mut live_app = connect_local(local_addr).await;
    live_app
        .write_all(b"still-alive")
        .await
        .expect("live write");
    live_app.shutdown().await.expect("live half-close");
    let mut response = Vec::new();
    tokio::time::timeout(Duration::from_secs(3), live_app.read_to_end(&mut response))
        .await
        .expect("live read timeout")
        .expect("live read failed");
    assert_eq!(response, b"still-alive");
    assert!(!stack.listener.is_stopped());

    let _ = release_tx.send(());
    writer.abort();
    let _ = writer.await;
    let _ = tokio::time::timeout(Duration::from_secs(3), stack.connector.wait_idle()).await;
    let _ = tokio::time::timeout(Duration::from_secs(3), stack.listener.wait_idle()).await;
    stack.connector.shutdown().await;
    stack.listener.shutdown().await;
    assert_eq!(stack.connector.active_streams(), 0);
    assert_eq!(stack.listener.active_streams(), 0);
    assert_eq!(stack.connector.session_reserved_bytes(), 0);
    assert_eq!(stack.listener.session_reserved_bytes(), 0);
    assert_eq!(stack.connector.tracked_tasks(), 0);
    assert_eq!(stack.listener.tracked_tasks(), 0);
    tokio::time::timeout(Duration::from_secs(2), target_task)
        .await
        .expect("target task timeout")
        .expect("target task panicked");
}

#[tokio::test]
async fn rapid_close_reopen_uses_unique_ids_and_leaves_no_tasks() {
    let target_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind target");
    let target_addr = target_listener.local_addr().expect("target address");
    let target_task = tokio::spawn(echo_target(target_listener));
    let stack = start_stack(target_addr, fast_config()).await;
    let local_addr = stack.connector.local_addr();

    for index in 0..40u32 {
        let mut app = connect_local(local_addr).await;
        let payload = format!("cycle-{index}");
        app.write_all(payload.as_bytes())
            .await
            .expect("cycle write");
        app.shutdown().await.expect("cycle half-close");
        let mut response = Vec::new();
        tokio::time::timeout(Duration::from_secs(2), app.read_to_end(&mut response))
            .await
            .expect("cycle read timeout")
            .expect("cycle read failed");
        assert_eq!(response, payload.as_bytes());
    }
    tokio::time::timeout(Duration::from_secs(5), stack.connector.wait_idle())
        .await
        .expect("connector idle timeout");
    tokio::time::timeout(Duration::from_secs(5), stack.listener.wait_idle())
        .await
        .expect("listener idle timeout");
    let ids = stack.connector_transport.opened_ids();
    assert_eq!(ids.len(), 40);
    let mut unique = ids.clone();
    unique.sort_unstable();
    unique.dedup();
    assert_eq!(unique.len(), 40, "rapid reopen reused a stream id");

    stack.connector.shutdown().await;
    stack.listener.shutdown().await;
    assert_eq!(stack.connector.active_streams(), 0);
    assert_eq!(stack.listener.active_streams(), 0);
    assert_eq!(stack.connector.session_reserved_bytes(), 0);
    assert_eq!(stack.listener.session_reserved_bytes(), 0);
    assert_eq!(stack.connector.tracked_tasks(), 0);
    assert_eq!(stack.listener.tracked_tasks(), 0);
    target_task.abort();
    let _ = target_task.await;
}

#[tokio::test]
async fn stream_reset_affects_only_its_own_stream() {
    let target_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind target");
    let target_addr = target_listener.local_addr().expect("target address");
    let target_task = tokio::spawn(echo_target(target_listener));
    let (connector_transport, listener_transport) = MemoryTransport::pair();
    let connector_transport = Arc::new(connector_transport);
    let listener_transport = Arc::new(listener_transport);
    let (_, _, generation) = authorized_session(25, 1);
    let (listener_auth, _, _) = authorized_session(26, 1);
    let pin = pin_literal_target(target_addr, generation, Duration::from_secs(5));
    let listener = ListenerSession::new(
        Arc::clone(&listener_transport) as Arc<dyn StreamTransport>,
        listener_auth,
        generation,
        loopback_bind(41003),
        pin,
        "127.0.0.1".parse().expect("loopback IP"),
        fast_config(),
    )
    .expect("listener session");

    let mut first = connector_transport
        .open_stream(1)
        .await
        .expect("open stream 1");
    first
        .send(Frame::Open {
            receive_credit: INITIAL_RECEIVE_WINDOW,
        })
        .await
        .expect("send OPEN 1");
    assert_eq!(
        tokio::time::timeout(Duration::from_secs(2), first.recv())
            .await
            .expect("OPEN_OK 1 timeout")
            .expect("recv 1")
            .expect("frame 1"),
        Frame::OpenOk {
            receive_credit: INITIAL_RECEIVE_WINDOW
        }
    );
    let mut second = connector_transport
        .open_stream(2)
        .await
        .expect("open stream 2");
    second
        .send(Frame::Open {
            receive_credit: INITIAL_RECEIVE_WINDOW,
        })
        .await
        .expect("send OPEN 2");
    assert_eq!(
        tokio::time::timeout(Duration::from_secs(2), second.recv())
            .await
            .expect("OPEN_OK 2 timeout")
            .expect("recv 2")
            .expect("frame 2"),
        Frame::OpenOk {
            receive_credit: INITIAL_RECEIVE_WINDOW
        }
    );
    wait_for("two active streams", Duration::from_secs(2), || {
        listener.active_streams() == 2
    })
    .await;

    first
        .send(Frame::Reset(CloseCode::Refused))
        .await
        .expect("send RESET");
    wait_for("reset release", Duration::from_secs(2), || {
        listener.active_streams() == 1
    })
    .await;
    let _ = first.close().await;
    assert!(!listener.is_stopped());

    second
        .send(Frame::Data(b"hello".to_vec()))
        .await
        .expect("send DATA");
    second.send(Frame::Fin).await.expect("send FIN");
    let expected = b"hello".as_slice();
    let mut received = Vec::new();
    let mut got_fin = false;
    let mut got_fin_ack = false;
    let mut sent_fin_ack = false;
    while !(received.as_slice() == expected && got_fin && got_fin_ack) {
        let frame = tokio::time::timeout(Duration::from_secs(2), second.recv())
            .await
            .expect("second recv timeout")
            .expect("second recv error")
            .expect("second frame");
        match frame {
            Frame::Data(payload) => {
                received.extend_from_slice(&payload);
                assert!(
                    received.len() <= expected.len(),
                    "surviving stream echoed unexpected bytes"
                );
            }
            Frame::Fin => {
                assert!(!got_fin);
                got_fin = true;
                if !sent_fin_ack {
                    second.send(Frame::FinAck).await.expect("send FIN_ACK");
                    sent_fin_ack = true;
                }
            }
            Frame::FinAck => {
                assert!(!got_fin_ack);
                got_fin_ack = true;
            }
            Frame::WindowUpdate { increment } => {
                assert!(increment > 0);
            }
            other => panic!("unexpected frame on surviving stream: {other:?}"),
        }
    }
    assert_eq!(received.as_slice(), expected);
    let _ = second.close().await;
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
async fn manual_transport_duplicate_id_and_invalid_label_are_rejected() {
    let target_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind target");
    let target_addr = target_listener.local_addr().expect("target address");
    let target_task = tokio::spawn(echo_target(target_listener));
    let manual = Arc::new(ManualTransport::new());
    let (_, _, generation) = authorized_session(27, 1);
    let (listener_auth, _, _) = authorized_session(28, 1);
    let pin = pin_literal_target(target_addr, generation, Duration::from_secs(5));
    let listener = ListenerSession::new(
        Arc::clone(&manual) as Arc<dyn StreamTransport>,
        listener_auth,
        generation,
        loopback_bind(41004),
        pin,
        "127.0.0.1".parse().expect("loopback IP"),
        fast_config(),
    )
    .expect("listener session");

    // A channel whose label does not match its id is rejected with code 4.
    let mut bad_label = manual.connect_peer(7, "mxcat.v1.tcp.8".to_owned());
    bad_label
        .send(Frame::Open {
            receive_credit: INITIAL_RECEIVE_WINDOW,
        })
        .await
        .expect("send mismatched OPEN");
    let reply = tokio::time::timeout(Duration::from_secs(2), bad_label.recv())
        .await
        .expect("mislabel reply timeout")
        .expect("mislabel recv")
        .expect("mislabel frame");
    assert_eq!(reply, Frame::OpenErr(CloseCode::Protocol));
    let _ = bad_label.close().await;

    // A stream id above MAX_STREAM_ID is rejected with code 4.
    let oversized_id = MAX_STREAM_ID + 1;
    let mut above_max = manual.connect_peer(oversized_id, stream_label(oversized_id));
    above_max
        .send(Frame::Open {
            receive_credit: INITIAL_RECEIVE_WINDOW,
        })
        .await
        .expect("send above-max OPEN");
    let reply = tokio::time::timeout(Duration::from_secs(2), above_max.recv())
        .await
        .expect("above-max reply timeout")
        .expect("above-max recv")
        .expect("above-max frame");
    assert_eq!(reply, Frame::OpenErr(CloseCode::Protocol));
    let _ = above_max.close().await;

    // First valid stream id 7 is admitted.
    let mut first = manual.connect_peer(7, stream_label(7));
    first
        .send(Frame::Open {
            receive_credit: INITIAL_RECEIVE_WINDOW,
        })
        .await
        .expect("send OPEN");
    assert_eq!(
        tokio::time::timeout(Duration::from_secs(2), first.recv())
            .await
            .expect("OPEN_OK timeout")
            .expect("recv")
            .expect("frame"),
        Frame::OpenOk {
            receive_credit: INITIAL_RECEIVE_WINDOW
        }
    );
    wait_for("one active stream", Duration::from_secs(2), || {
        listener.active_streams() == 1
    })
    .await;

    // A second channel reusing id 7 is rejected with protocol code 4.
    let mut duplicate = manual.connect_peer(7, stream_label(7));
    duplicate
        .send(Frame::Open {
            receive_credit: INITIAL_RECEIVE_WINDOW,
        })
        .await
        .expect("send duplicate OPEN");
    let reply = tokio::time::timeout(Duration::from_secs(2), duplicate.recv())
        .await
        .expect("duplicate reply timeout")
        .expect("duplicate recv")
        .expect("duplicate frame");
    assert_eq!(reply, Frame::OpenErr(CloseCode::Protocol));
    let _ = duplicate.close().await;

    let _ = first.close().await;
    listener.shutdown().await;
    assert_eq!(listener.active_streams(), 0);
    assert_eq!(listener.session_reserved_bytes(), 0);
    assert_eq!(listener.tracked_tasks(), 0);
    target_task.abort();
    let _ = target_task.await;
}

#[tokio::test]
async fn listener_survives_per_channel_invalid_label_errors_and_releases_budget() {
    let target_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind target");
    let target_addr = target_listener.local_addr().expect("target address");
    let target_task = tokio::spawn(echo_target(target_listener));
    let manual = Arc::new(ManualTransport::new());
    let (_, _, generation) = authorized_session(37, 1);
    let (listener_auth, _, _) = authorized_session(38, 1);
    let pin = pin_literal_target(target_addr, generation, Duration::from_secs(5));
    let listener = ListenerSession::new(
        Arc::clone(&manual) as Arc<dyn StreamTransport>,
        listener_auth,
        generation,
        loopback_bind(41005),
        pin,
        "127.0.0.1".parse().expect("loopback IP"),
        fast_config(),
    )
    .expect("listener session");

    // Per-channel invalid-label errors (including an oversize stream id) must
    // not stop the session; the listener keeps accepting later channels.
    manual.inject_error(TransportError::InvalidLabel {
        label: stream_label(MAX_STREAM_ID + 1),
    });
    manual.inject_error(TransportError::InvalidLabel {
        label: "mxcat.v1.tcp.01".to_owned(),
    });
    let mut valid = manual.connect_peer(1, stream_label(1));
    valid
        .send(Frame::Open {
            receive_credit: INITIAL_RECEIVE_WINDOW,
        })
        .await
        .expect("send valid OPEN");
    assert_eq!(
        tokio::time::timeout(Duration::from_secs(2), valid.recv())
            .await
            .expect("OPEN_OK timeout")
            .expect("valid recv")
            .expect("valid frame"),
        Frame::OpenOk {
            receive_credit: INITIAL_RECEIVE_WINDOW
        }
    );
    wait_for(
        "one active stream after rejected channels",
        Duration::from_secs(2),
        || listener.active_streams() == 1,
    )
    .await;
    assert_eq!(
        listener.session_reserved_bytes(),
        INITIAL_RECEIVE_WINDOW as usize
    );
    assert!(!listener.is_stopped());
    assert_eq!(listener.stop_reason(), None);

    let _ = valid.close().await;
    tokio::time::timeout(Duration::from_secs(3), listener.wait_idle())
        .await
        .expect("listener idle timeout");
    assert_eq!(listener.active_streams(), 0);
    assert_eq!(listener.session_reserved_bytes(), 0);
    assert_eq!(listener.daemon_reserved_bytes(), 0);
    assert!(!listener.is_stopped());
    assert_eq!(listener.stop_reason(), None);
    listener.shutdown().await;
    assert_eq!(listener.tracked_tasks(), 0);
    target_task.abort();
    let _ = target_task.await;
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
async fn minimum_valid_config_forwards_stream_without_budget_stall() {
    let target_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind target");
    let target_addr = target_listener.local_addr().expect("target address");
    let window = 16u32;
    let max_data_payload = 8usize;
    let payload = b"twelve bytes".to_vec();
    assert!(payload.len() > max_data_payload);
    assert!(payload.len() <= window as usize);
    let expected = payload.clone();
    let target_task = tokio::spawn(async move {
        let (mut stream, _) = target_listener.accept().await.expect("target accept");
        let mut request = vec![0u8; expected.len()];
        stream.read_exact(&mut request).await.expect("target read");
        assert_eq!(request, expected);
        stream.write_all(&request).await.expect("target write");
        stream.shutdown().await.expect("target shutdown");
    });

    let config = SessionConfig {
        stream: StreamConfig {
            initial_receive_window: window,
            max_data_payload,
            stream_queue_limit: (window as usize).max(max_data_payload),
            session_queue_limit: window as usize + max_data_payload,
            daemon_queue_limit: window as usize + max_data_payload,
            control_reserve: 0,
            ..StreamConfig::default()
        },
        ..fast_config()
    };
    config.validate().expect("minimum valid config");
    let Stack {
        connector,
        listener,
        ..
    } = start_stack(target_addr, config).await;
    let mut app = connect_local(connector.local_addr()).await;
    app.set_nodelay(true).ok();
    app.write_all(&payload).await.expect("app write");
    app.shutdown().await.expect("app half-close");
    let mut response = Vec::new();
    tokio::time::timeout(Duration::from_secs(2), app.read_to_end(&mut response))
        .await
        .expect("app read timeout")
        .expect("app read response");
    assert_eq!(response, payload);
    tokio::time::timeout(Duration::from_secs(2), target_task)
        .await
        .expect("target task timeout")
        .expect("target task panicked");
    tokio::time::timeout(Duration::from_secs(3), connector.wait_idle())
        .await
        .expect("connector idle timeout");
    tokio::time::timeout(Duration::from_secs(3), listener.wait_idle())
        .await
        .expect("listener idle timeout");
    assert_eq!(connector.session_reserved_bytes(), 0);
    assert_eq!(listener.session_reserved_bytes(), 0);
    assert_eq!(connector.daemon_reserved_bytes(), 0);
    assert_eq!(listener.daemon_reserved_bytes(), 0);
    connector.shutdown().await;
    listener.shutdown().await;
}

fn constrained_admission_config(multiplier: usize) -> SessionConfig {
    let window = 16 * 1024;
    let max_data_payload = 16 * 1024;
    SessionConfig {
        stream: StreamConfig {
            initial_receive_window: window as u32,
            max_data_payload,
            stream_queue_limit: max_data_payload,
            session_queue_limit: multiplier * window,
            daemon_queue_limit: multiplier * window,
            control_reserve: 0,
            ..StreamConfig::default()
        },
        ..fast_config()
    }
}

#[tokio::test]
async fn constrained_admission_refuses_stream_that_would_consume_outbound_headroom() {
    let target_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind target");
    let target_addr = target_listener.local_addr().expect("target address");
    let target_task = tokio::spawn(echo_target(target_listener));

    let config = constrained_admission_config(2);
    config.validate().expect("32 KiB admission config");
    let Stack {
        connector,
        listener,
        ..
    } = start_stack(target_addr, config).await;

    let mut first = connect_local(connector.local_addr()).await;
    first.set_nodelay(true).ok();
    first.write_all(b"first-stream").await.expect("first write");
    let mut first_reply = [0u8; 12];
    tokio::time::timeout(Duration::from_secs(2), first.read_exact(&mut first_reply))
        .await
        .expect("first read timeout")
        .expect("first read");
    assert_eq!(&first_reply, b"first-stream");

    let mut refused = connect_local(connector.local_addr()).await;
    let _ = refused.write_all(b"second-stream").await;
    let mut probe = [0u8; 1];
    let refused_read = tokio::time::timeout(Duration::from_secs(2), refused.read(&mut probe))
        .await
        .expect("refused stream close timeout");
    assert!(
        matches!(refused_read, Ok(0) | Err(_)),
        "second admission must be refused instead of consuming outbound headroom"
    );
    wait_for("only one admitted stream", Duration::from_secs(2), || {
        connector.active_streams() == 1
    })
    .await;

    first
        .write_all(b"still-alive!")
        .await
        .expect("first still writes");
    let mut alive_reply = [0u8; 12];
    tokio::time::timeout(Duration::from_secs(2), first.read_exact(&mut alive_reply))
        .await
        .expect("alive read timeout")
        .expect("alive read");
    assert_eq!(&alive_reply, b"still-alive!");

    drop((first, refused));
    tokio::time::timeout(Duration::from_secs(3), connector.wait_idle())
        .await
        .expect("connector idle timeout");
    tokio::time::timeout(Duration::from_secs(3), listener.wait_idle())
        .await
        .expect("listener idle timeout");
    assert_eq!(connector.session_reserved_bytes(), 0);
    assert_eq!(listener.session_reserved_bytes(), 0);
    connector.shutdown().await;
    listener.shutdown().await;
    target_task.abort();
    let _ = target_task.await;
}

#[tokio::test]
async fn two_admitted_streams_progress_with_preserved_outbound_headroom() {
    let target_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind target");
    let target_addr = target_listener.local_addr().expect("target address");
    let target_task = tokio::spawn(echo_target(target_listener));

    let config = constrained_admission_config(3);
    config.validate().expect("48 KiB admission config");
    let Stack {
        connector,
        listener,
        ..
    } = start_stack(target_addr, config).await;

    let mut first = connect_local(connector.local_addr()).await;
    let mut second = connect_local(connector.local_addr()).await;
    first.set_nodelay(true).ok();
    second.set_nodelay(true).ok();
    let first_payload = vec![0x31u8; 128];
    let second_payload = vec![0x32u8; 128];
    first.write_all(&first_payload).await.expect("first write");
    second
        .write_all(&second_payload)
        .await
        .expect("second write");
    let mut first_reply = vec![0u8; first_payload.len()];
    let mut second_reply = vec![0u8; second_payload.len()];
    tokio::time::timeout(Duration::from_secs(2), first.read_exact(&mut first_reply))
        .await
        .expect("first read timeout")
        .expect("first read");
    tokio::time::timeout(Duration::from_secs(2), second.read_exact(&mut second_reply))
        .await
        .expect("second read timeout")
        .expect("second read");
    assert_eq!(first_reply, first_payload);
    assert_eq!(second_reply, second_payload);

    drop((first, second));
    tokio::time::timeout(Duration::from_secs(3), connector.wait_idle())
        .await
        .expect("connector idle timeout");
    tokio::time::timeout(Duration::from_secs(3), listener.wait_idle())
        .await
        .expect("listener idle timeout");
    assert_eq!(connector.session_reserved_bytes(), 0);
    assert_eq!(listener.session_reserved_bytes(), 0);
    connector.shutdown().await;
    listener.shutdown().await;
    target_task.abort();
    let _ = target_task.await;
}

#[tokio::test]
async fn shared_daemon_budget_limits_streams_across_sessions_and_releases() {
    let target_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind target");
    let target_addr = target_listener.local_addr().expect("target address");
    let target_task = tokio::spawn(echo_target(target_listener));

    let width = INITIAL_RECEIVE_WINDOW as usize;
    let stream_config = StreamConfig {
        control_reserve: 0,
        session_queue_limit: 4 * width,
        daemon_queue_limit: 4 * width,
        ..StreamConfig::default()
    };
    let daemon = DaemonQueueBudget::new(&stream_config).expect("shared daemon budget");
    let mut config = fast_config();
    config.stream = stream_config;

    let (connector_a, listener_a) = MemoryTransport::pair();
    let connector_a = Arc::new(connector_a);
    let listener_a = Arc::new(listener_a);
    let (_, _, generation) = authorized_session(61, 1);
    let (auth_a, _, _) = authorized_session(62, 1);
    let pin_a = pin_literal_target(target_addr, generation, Duration::from_secs(5));
    let listener_one = ListenerSession::new_with_expiry_and_daemon_budget(
        Arc::clone(&listener_a) as Arc<dyn StreamTransport>,
        auth_a,
        generation,
        loopback_bind(41010),
        pin_a,
        "127.0.0.1".parse().expect("loopback IP"),
        config.clone(),
        None,
        Some(Arc::clone(&daemon)),
    )
    .expect("first listener session");

    let (connector_b, listener_b) = MemoryTransport::pair();
    let connector_b = Arc::new(connector_b);
    let listener_b = Arc::new(listener_b);
    let (auth_b, _, _) = authorized_session(64, 1);
    let pin_b = pin_literal_target(target_addr, generation, Duration::from_secs(5));
    let listener_two = ListenerSession::new_with_expiry_and_daemon_budget(
        Arc::clone(&listener_b) as Arc<dyn StreamTransport>,
        auth_b,
        generation,
        loopback_bind(41011),
        pin_b,
        "127.0.0.1".parse().expect("loopback IP"),
        config,
        None,
        Some(Arc::clone(&daemon)),
    )
    .expect("second listener session");

    let mut first = raw_open(&connector_a, 1).await;
    assert_eq!(
        recv_frame(&mut first).await,
        Frame::OpenOk {
            receive_credit: INITIAL_RECEIVE_WINDOW
        }
    );
    let mut second = raw_open(&connector_a, 2).await;
    assert_eq!(
        recv_frame(&mut second).await,
        Frame::OpenOk {
            receive_credit: INITIAL_RECEIVE_WINDOW
        }
    );
    wait_for("first session two streams", Duration::from_secs(2), || {
        listener_one.active_streams() == 2
    })
    .await;
    assert_eq!(listener_one.session_reserved_bytes(), 2 * width);
    assert_eq!(listener_one.daemon_reserved_bytes(), 2 * width);

    let mut third = raw_open(&connector_b, 1).await;
    assert_eq!(
        recv_frame(&mut third).await,
        Frame::OpenOk {
            receive_credit: INITIAL_RECEIVE_WINDOW
        }
    );
    wait_for("second session one stream", Duration::from_secs(2), || {
        listener_two.active_streams() == 1
    })
    .await;
    assert_eq!(listener_two.session_reserved_bytes(), width);
    assert_eq!(listener_one.daemon_reserved_bytes(), 3 * width);
    assert_eq!(listener_two.daemon_reserved_bytes(), 3 * width);
    assert_eq!(daemon.used(), 3 * width);

    // The second session has its own session budget available, but the shared
    // daemon aggregate is exhausted, so its next stream is refused.
    let mut refused = raw_open(&connector_b, 2).await;
    assert_eq!(
        recv_frame(&mut refused).await,
        Frame::OpenErr(CloseCode::Limit)
    );
    let _ = refused.close().await;
    assert_eq!(listener_two.active_streams(), 1);

    // Reset releases the shared reservation and admits the queued stream.
    first
        .send(Frame::Reset(CloseCode::Refused))
        .await
        .expect("send RESET");
    wait_for(
        "first session stream release",
        Duration::from_secs(2),
        || listener_one.active_streams() == 1,
    )
    .await;
    wait_for("shared daemon release", Duration::from_secs(2), || {
        daemon.used() == 2 * width
    })
    .await;
    assert_eq!(listener_one.daemon_reserved_bytes(), 2 * width);

    let mut fourth = raw_open(&connector_b, 3).await;
    assert_eq!(
        recv_frame(&mut fourth).await,
        Frame::OpenOk {
            receive_credit: INITIAL_RECEIVE_WINDOW
        }
    );
    wait_for("second session two streams", Duration::from_secs(2), || {
        listener_two.active_streams() == 2
    })
    .await;
    assert_eq!(daemon.used(), 3 * width);

    listener_one.shutdown().await;
    listener_two.shutdown().await;
    assert_eq!(listener_one.active_streams(), 0);
    assert_eq!(listener_two.active_streams(), 0);
    assert_eq!(listener_one.session_reserved_bytes(), 0);
    assert_eq!(listener_two.session_reserved_bytes(), 0);
    assert_eq!(listener_one.daemon_reserved_bytes(), 0);
    assert_eq!(listener_two.daemon_reserved_bytes(), 0);
    assert_eq!(daemon.used(), 0);
    assert_eq!(listener_one.tracked_tasks(), 0);
    assert_eq!(listener_two.tracked_tasks(), 0);
    drop((first, second, third, fourth));
    target_task.abort();
    let _ = target_task.await;
}

struct GatedCloseTransport {
    inner: Arc<ManualTransport>,
    close_entered: Arc<Semaphore>,
    close_release: Arc<Semaphore>,
}

impl StreamTransport for GatedCloseTransport {
    fn open_stream<'a>(&'a self, id: u64) -> BoxFuture<'a, Result<StreamChannel, TransportError>> {
        self.inner.open_stream(id)
    }

    fn accept_stream<'a>(&'a self) -> BoxFuture<'a, Result<Option<StreamChannel>, TransportError>> {
        self.inner.accept_stream()
    }

    fn close<'a>(&'a self) -> BoxFuture<'a, ()> {
        Box::pin(async move {
            self.close_entered.add_permits(1);
            let _ = self.close_release.acquire().await;
            self.inner.close().await;
        })
    }
}

async fn start_gated_listener(
    config: SessionConfig,
) -> (ListenerSession, Arc<Semaphore>, Arc<Semaphore>) {
    let inner = Arc::new(ManualTransport::new());
    let close_entered = Arc::new(Semaphore::new(0));
    let close_release = Arc::new(Semaphore::new(0));
    let transport = Arc::new(GatedCloseTransport {
        inner,
        close_entered: Arc::clone(&close_entered),
        close_release: Arc::clone(&close_release),
    });
    let (listener_auth, _, generation) = authorized_session(22, 1);
    let target = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind target listener");
    let target_addr = target.local_addr().expect("target address");
    let pin = pin_literal_target(target_addr, generation, Duration::from_secs(5));
    let listener = ListenerSession::new(
        transport as Arc<dyn StreamTransport>,
        listener_auth,
        generation,
        loopback_bind(41001),
        pin,
        "127.0.0.1".parse().expect("loopback IP"),
        config,
    )
    .expect("listener session");
    (listener, close_entered, close_release)
}

#[tokio::test]
async fn listener_shutdown_waits_for_cleanup_for_every_concurrent_caller() {
    let (listener, close_entered, close_release) = start_gated_listener(fast_config()).await;
    let listener = Arc::new(listener);
    let first_listener = Arc::clone(&listener);
    let first = tokio::spawn(async move { first_listener.shutdown().await });

    let _ = close_entered.acquire().await.expect("close enter permit");
    let second_listener = Arc::clone(&listener);
    let mut second = Box::pin(tokio::spawn(
        async move { second_listener.shutdown().await },
    ));
    assert!(
        tokio::time::timeout(Duration::from_millis(100), &mut second)
            .await
            .is_err(),
        "second shutdown returned before accept cleanup finished"
    );
    assert!(
        !first.is_finished(),
        "first shutdown returned before accept cleanup finished"
    );

    close_release.add_permits(1);
    tokio::time::timeout(Duration::from_secs(2), first)
        .await
        .expect("first shutdown timeout")
        .expect("first shutdown task panicked");
    tokio::time::timeout(Duration::from_secs(2), second)
        .await
        .expect("second shutdown timeout")
        .expect("second shutdown task panicked");
    assert_eq!(listener.tracked_tasks(), 0);
    assert!(listener.is_stopped());
}

#[tokio::test]
async fn listener_shutdown_retains_handles_when_caller_is_cancelled() {
    let (listener, close_entered, close_release) = start_gated_listener(fast_config()).await;
    let listener = Arc::new(listener);
    let first_listener = Arc::clone(&listener);
    let mut first = Box::pin(tokio::spawn(async move { first_listener.shutdown().await }));

    let _ = close_entered.acquire().await.expect("close enter permit");
    first.as_mut().abort();
    let _ = first.await;

    let second_listener = Arc::clone(&listener);
    let mut second = Box::pin(tokio::spawn(
        async move { second_listener.shutdown().await },
    ));
    assert!(
        tokio::time::timeout(Duration::from_millis(100), &mut second)
            .await
            .is_err(),
        "shutdown after cancelled caller returned before accept cleanup finished"
    );

    close_release.add_permits(1);
    tokio::time::timeout(Duration::from_secs(2), second)
        .await
        .expect("second shutdown timeout")
        .expect("second shutdown task panicked");
    assert_eq!(listener.tracked_tasks(), 0);
    assert!(listener.is_stopped());
}
