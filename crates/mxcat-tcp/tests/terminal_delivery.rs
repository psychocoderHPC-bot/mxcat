// SPDX-FileCopyrightText: 2026 mxcat contributors
// SPDX-License-Identifier: MPL-2.0

//! Terminal-frame delivery tests over a transport writer that selects on its
//! closure token before its outbound queue, mirroring the production RTC
//! bridge ordering.

#![forbid(unsafe_code)]

mod session_common;

use std::sync::Arc;
use std::time::Duration;

use mxcat_protocol::codec::{CloseCode, Frame};
use mxcat_tcp::{
    BoxFuture, ConnectorListener, ConnectorOptions, ConnectorSession, INITIAL_RECEIVE_WINDOW,
    InterfaceLookup, ListenerSession, SessionConfig, SessionStopReason, StreamChannel,
    StreamTransport, TransportError, stream_label,
};
use session_common::{
    TestLookup, ToggleExpiry, authorized_session, loopback_bind, pin_literal_target,
};
use tokio::io::AsyncReadExt;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Mutex as AsyncMutex, mpsc};
use tokio_util::sync::CancellationToken;

fn fast_config() -> SessionConfig {
    SessionConfig {
        open_deadline: Duration::from_secs(2),
        monitor_interval: Duration::from_millis(10),
        ..SessionConfig::default()
    }
}

struct FakeEndpoint {
    inbox: AsyncMutex<mpsc::Receiver<StreamChannel>>,
    remote_inbox: mpsc::Sender<StreamChannel>,
    closed: CancellationToken,
    remote_closed: CancellationToken,
}

struct FakeTransport {
    inner: Arc<FakeEndpoint>,
}

impl FakeTransport {
    fn pair() -> (Self, Self) {
        let (a_in_tx, a_in_rx) = mpsc::channel(8);
        let (b_in_tx, b_in_rx) = mpsc::channel(8);
        let a_closed = CancellationToken::new();
        let b_closed = CancellationToken::new();
        let a = Self {
            inner: Arc::new(FakeEndpoint {
                inbox: AsyncMutex::new(a_in_rx),
                remote_inbox: b_in_tx,
                closed: a_closed.clone(),
                remote_closed: b_closed.clone(),
            }),
        };
        let b = Self {
            inner: Arc::new(FakeEndpoint {
                inbox: AsyncMutex::new(b_in_rx),
                remote_inbox: a_in_tx,
                closed: b_closed,
                remote_closed: a_closed,
            }),
        };
        (a, b)
    }
}

fn spawn_writer(
    closed: CancellationToken,
    drained: CancellationToken,
    mut out_rx: mpsc::Receiver<Frame>,
    peer_tx: mpsc::Sender<Frame>,
) {
    tokio::spawn(async move {
        loop {
            let frame = tokio::select! {
                biased;
                () = closed.cancelled() => break,
                received = out_rx.recv() => match received {
                    Some(frame) => frame,
                    None => break,
                },
            };
            let sent = tokio::select! {
                biased;
                () = closed.cancelled() => false,
                result = peer_tx.send(frame) => result.is_ok(),
            };
            if !sent {
                break;
            }
        }
        closed.cancel();
        drop(peer_tx);
        drained.cancel();
    });
}

fn channel_pair(
    id: u64,
    local_parent: CancellationToken,
    remote_parent: CancellationToken,
) -> (StreamChannel, StreamChannel) {
    let label = stream_label(id);
    let (local_tx, local_rx) = mpsc::channel(64);
    let (peer_tx, peer_rx) = mpsc::channel(64);
    let (to_local_tx, to_local_rx) = mpsc::channel(64);
    let (to_peer_tx, to_peer_rx) = mpsc::channel(64);
    let local_closed = local_parent.child_token();
    let peer_closed = remote_parent.child_token();
    let local_drained = CancellationToken::new();
    let peer_drained = CancellationToken::new();
    spawn_writer(
        local_closed.clone(),
        local_drained.clone(),
        local_rx,
        to_peer_tx,
    );
    spawn_writer(
        peer_closed.clone(),
        peer_drained.clone(),
        peer_rx,
        to_local_tx,
    );
    let local = StreamChannel::new(id, label.clone(), local_tx, to_local_rx, local_closed)
        .with_drain_complete(local_drained);
    let peer = StreamChannel::new(id, label, peer_tx, to_peer_rx, peer_closed)
        .with_drain_complete(peer_drained);
    (local, peer)
}

impl StreamTransport for FakeTransport {
    fn open_stream<'a>(&'a self, id: u64) -> BoxFuture<'a, Result<StreamChannel, TransportError>> {
        Box::pin(async move {
            if self.inner.closed.is_cancelled() {
                return Err(TransportError::Closed);
            }
            let (local, remote) = channel_pair(
                id,
                self.inner.closed.clone(),
                self.inner.remote_closed.clone(),
            );
            tokio::select! {
                biased;
                () = self.inner.closed.cancelled() => Err(TransportError::Closed),
                result = self.inner.remote_inbox.send(remote) => {
                    result.map_err(|_| TransportError::Closed)?;
                    Ok(local)
                }
            }
        })
    }

    fn accept_stream<'a>(&'a self) -> BoxFuture<'a, Result<Option<StreamChannel>, TransportError>> {
        Box::pin(async move {
            let mut inbox = self.inner.inbox.lock().await;
            tokio::select! {
                biased;
                () = self.inner.closed.cancelled() => Err(TransportError::Closed),
                received = inbox.recv() => Ok(received),
            }
        })
    }

    fn close<'a>(&'a self) -> BoxFuture<'a, ()> {
        Box::pin(async move {
            self.inner.closed.cancel();
        })
    }
}

async fn recv_timeout(channel: &mut StreamChannel) -> Option<Frame> {
    let result = tokio::time::timeout(Duration::from_secs(2), channel.recv())
        .await
        .expect("frame recv timeout");
    match result {
        Ok(Some(frame)) => Some(frame),
        Ok(None) | Err(TransportError::Closed) => None,
        Err(error) => panic!("unexpected recv error: {error}"),
    }
}

async fn assert_frame_then_eof(channel: &mut StreamChannel, expected: Frame) {
    let frame = tokio::time::timeout(Duration::from_secs(2), channel.recv())
        .await
        .expect("terminal frame timeout")
        .expect("terminal frame recv error")
        .expect("terminal frame missing before EOF");
    assert_eq!(frame, expected);
    let eof = tokio::time::timeout(Duration::from_secs(2), channel.recv())
        .await
        .expect("EOF timeout");
    assert!(
        matches!(eof, Ok(None) | Err(TransportError::Closed)),
        "expected EOF after terminal frame, got {eof:?}"
    );
}

async fn connect_local(addr: std::net::SocketAddr) -> TcpStream {
    tokio::time::timeout(Duration::from_secs(2), TcpStream::connect(addr))
        .await
        .expect("local connect timeout")
        .expect("local connect failed")
}

async fn assert_app_closed(app: &mut TcpStream) {
    let mut byte = [0u8; 1];
    let result = tokio::time::timeout(Duration::from_secs(2), app.read(&mut byte))
        .await
        .expect("local socket close timeout");
    assert!(matches!(result, Ok(0) | Err(_)), "local socket stayed open");
}

#[tokio::test]
async fn listener_terminal_open_err_precedes_eof_over_draining_writer() {
    let target_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind target");
    let target_addr = target_listener.local_addr().expect("target address");
    drop(target_listener);

    let (connector_transport, listener_transport) = FakeTransport::pair();
    let listener_transport = Arc::new(listener_transport);
    let (_, _, generation) = authorized_session(81, 1);
    let (listener_auth, _, _) = authorized_session(82, 1);
    let pin = pin_literal_target(target_addr, generation, Duration::from_secs(5));
    let listener = ListenerSession::new(
        Arc::clone(&listener_transport) as Arc<dyn StreamTransport>,
        listener_auth,
        generation,
        loopback_bind(42100),
        pin,
        "127.0.0.1".parse().expect("loopback IP"),
        fast_config(),
    )
    .expect("listener session");

    let mut zero = connector_transport.open_stream(1).await.expect("open 1");
    zero.send(Frame::Open { receive_credit: 0 })
        .await
        .expect("send zero credit");
    assert_frame_then_eof(&mut zero, Frame::OpenErr(CloseCode::Protocol)).await;

    let mut oversized = connector_transport.open_stream(2).await.expect("open 2");
    oversized
        .send(Frame::Open {
            receive_credit: u32::MAX,
        })
        .await
        .expect("send oversized credit");
    assert_frame_then_eof(&mut oversized, Frame::OpenErr(CloseCode::Limit)).await;

    let mut wrong = connector_transport.open_stream(3).await.expect("open 3");
    wrong
        .send(Frame::Data(vec![1]))
        .await
        .expect("send data first");
    assert_frame_then_eof(&mut wrong, Frame::OpenErr(CloseCode::Protocol)).await;

    let mut refused = connector_transport.open_stream(4).await.expect("open 4");
    refused
        .send(Frame::Open {
            receive_credit: INITIAL_RECEIVE_WINDOW,
        })
        .await
        .expect("send valid OPEN");
    assert_frame_then_eof(&mut refused, Frame::OpenErr(CloseCode::Refused)).await;

    listener.wait_idle().await;
    listener.shutdown().await;
    assert_eq!(listener.tracked_tasks(), 0);
}

#[tokio::test]
async fn listener_refusal_with_stop_delivers_open_err_before_transport_close() {
    let target_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind target");
    let target_addr = target_listener.local_addr().expect("target address");
    let (connector_transport, listener_transport) = FakeTransport::pair();
    let listener_transport = Arc::new(listener_transport);
    let (_, _, generation) = authorized_session(83, 1);
    let (listener_auth, _, _) = authorized_session(84, 1);
    let expiry = ToggleExpiry::new();
    let pin = pin_literal_target(target_addr, generation, Duration::from_secs(5));
    let mut config = fast_config();
    config.monitor_interval = Duration::from_secs(5);
    let listener = ListenerSession::new_with_expiry(
        Arc::clone(&listener_transport) as Arc<dyn StreamTransport>,
        listener_auth,
        generation,
        loopback_bind(42101),
        pin,
        "127.0.0.1".parse().expect("loopback IP"),
        config,
        Some(expiry.clone()),
    )
    .expect("listener session");

    expiry.expire();
    let mut refused = connector_transport.open_stream(1).await.expect("open 1");
    assert_frame_then_eof(&mut refused, Frame::OpenErr(CloseCode::Refused)).await;
    let reason = tokio::time::timeout(Duration::from_secs(2), listener.wait_stopped())
        .await
        .expect("listener stop timeout");
    assert_eq!(reason, SessionStopReason::SessionLost);
    listener.shutdown().await;
    assert_eq!(listener.tracked_tasks(), 0);
}

#[tokio::test]
async fn connector_invalid_open_reply_reset_precedes_eof_and_closes_app_socket() {
    let (connector_transport, peer_transport) = FakeTransport::pair();
    let connector_transport = Arc::new(connector_transport);
    let (connector_auth, _, generation) = authorized_session(85, 1);
    let lookup = Arc::new(TestLookup::loopback());
    let local_listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind connector listener");
    let connector = ConnectorSession::new(
        Arc::clone(&connector_transport) as Arc<dyn StreamTransport>,
        ConnectorListener::from_tokio(local_listener, loopback_bind(42102)),
        connector_auth,
        generation,
        ConnectorOptions::new(fast_config())
            .with_interface_lookup(Arc::clone(&lookup) as Arc<dyn InterfaceLookup>),
    )
    .expect("connector session");
    let local_addr = connector.local_addr();

    // Invalid OPEN_OK credit above the protocol window maps to RESET(Limit).
    let mut limited_app = connect_local(local_addr).await;
    let mut limited_peer =
        tokio::time::timeout(Duration::from_secs(2), peer_transport.accept_stream())
            .await
            .expect("accept timeout")
            .expect("accept error")
            .expect("peer stream");
    assert_eq!(
        recv_timeout(&mut limited_peer).await,
        Some(Frame::Open {
            receive_credit: INITIAL_RECEIVE_WINDOW
        })
    );
    limited_peer
        .send(Frame::OpenOk {
            receive_credit: u32::MAX,
        })
        .await
        .expect("send invalid OPEN_OK");
    assert_frame_then_eof(&mut limited_peer, Frame::Reset(CloseCode::Limit)).await;
    assert_app_closed(&mut limited_app).await;

    // An unexpected frame instead of OPEN_OK replies RESET(Protocol).
    let mut wrong_app = connect_local(local_addr).await;
    let mut wrong_peer =
        tokio::time::timeout(Duration::from_secs(2), peer_transport.accept_stream())
            .await
            .expect("accept timeout")
            .expect("accept error")
            .expect("peer stream");
    assert_eq!(
        recv_timeout(&mut wrong_peer).await,
        Some(Frame::Open {
            receive_credit: INITIAL_RECEIVE_WINDOW
        })
    );
    wrong_peer
        .send(Frame::Data(vec![1]))
        .await
        .expect("send unexpected reply");
    assert_frame_then_eof(&mut wrong_peer, Frame::Reset(CloseCode::Protocol)).await;
    assert_app_closed(&mut wrong_app).await;

    // OPEN_ERR(Refused) is consumed as StreamRefused without a RESET reply.
    let mut refused_app = connect_local(local_addr).await;
    let mut refused_peer =
        tokio::time::timeout(Duration::from_secs(2), peer_transport.accept_stream())
            .await
            .expect("accept timeout")
            .expect("accept error")
            .expect("peer stream");
    assert_eq!(
        recv_timeout(&mut refused_peer).await,
        Some(Frame::Open {
            receive_credit: INITIAL_RECEIVE_WINDOW
        })
    );
    refused_peer
        .send(Frame::OpenErr(CloseCode::Refused))
        .await
        .expect("send OPEN_ERR");
    let eof = tokio::time::timeout(Duration::from_secs(2), refused_peer.recv())
        .await
        .expect("refused EOF timeout");
    assert!(
        matches!(eof, Ok(None) | Err(TransportError::Closed)),
        "connector replied after OPEN_ERR: {eof:?}"
    );
    assert_app_closed(&mut refused_app).await;

    connector.wait_idle().await;
    connector.shutdown().await;
    assert_eq!(connector.tracked_tasks(), 0);
}
