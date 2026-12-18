// SPDX-FileCopyrightText: 2026 mxcat contributors
// SPDX-License-Identifier: MPL-2.0

//! Integration coverage for the bidirectional TCP-to-stream forwarder:
//! byte-exact transfer across boundaries and zeros, an 8 MiB hash transfer,
//! delayed reverse responses after half-close, credit flow control in both
//! directions, cancellation and transport closure, RESET and malformed-frame
//! rejection.

#![forbid(unsafe_code)]

use std::net::Ipv4Addr;
use std::time::Duration;

use mxcat_protocol::codec::{CloseCode, Frame, FrameOpcode};
use mxcat_tcp::{ForwardError, StreamConfig, StreamStateError, forward_tcp_stream};
use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

async fn tcp_pair() -> (TcpStream, TcpStream) {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("bind loopback listener");
    let addr = listener.local_addr().expect("listener local address");
    let (connect_result, accept_result) = tokio::join!(TcpStream::connect(addr), listener.accept());
    let client = connect_result.expect("connect loopback client");
    let (server, _peer) = accept_result.expect("accept loopback connection");
    client.set_nodelay(true).ok();
    server.set_nodelay(true).ok();
    (client, server)
}

struct Relay {
    app: TcpStream,
    target: TcpStream,
    local_task: tokio::task::JoinHandle<Result<(), ForwardError>>,
    remote_task: tokio::task::JoinHandle<Result<(), ForwardError>>,
    local_cancel: CancellationToken,
    remote_cancel: CancellationToken,
}

async fn spawn_relay(config: StreamConfig) -> Relay {
    let (app, local_forwarder) = tcp_pair().await;
    let (remote_forwarder, target) = tcp_pair().await;
    let (local_read, local_write) = local_forwarder.into_split();
    let (remote_read, remote_write) = remote_forwarder.into_split();
    let (local_to_remote_tx, local_to_remote_rx) = mpsc::channel(32);
    let (remote_to_local_tx, remote_to_local_rx) = mpsc::channel(32);
    let local_cancel = CancellationToken::new();
    let remote_cancel = CancellationToken::new();
    let local_task = tokio::spawn(forward_tcp_stream(
        local_read,
        local_write,
        remote_to_local_rx,
        local_to_remote_tx,
        config,
        local_cancel.clone(),
    ));
    let remote_task = tokio::spawn(forward_tcp_stream(
        remote_read,
        remote_write,
        local_to_remote_rx,
        remote_to_local_tx,
        config,
        remote_cancel.clone(),
    ));
    Relay {
        app,
        target,
        local_task,
        remote_task,
        local_cancel,
        remote_cancel,
    }
}

async fn finish_task(
    task: tokio::task::JoinHandle<Result<(), ForwardError>>,
    what: &str,
) -> Result<(), ForwardError> {
    let joined = tokio::time::timeout(Duration::from_secs(30), task)
        .await
        .unwrap_or_else(|_| panic!("{what} timed out"))
        .unwrap_or_else(|error| panic!("{what} panicked: {error}"));
    assert!(joined.is_ok(), "{what} failed: {joined:?}");
    joined
}

fn hash_bytes(bytes: &[u8]) -> (u64, u64) {
    let mut first = 0xcbf2_9ce4_8422_2325u64;
    let mut second = 0x8422_2325_cbf2_9ce4u64;
    for &byte in bytes {
        let value = u64::from(byte);
        first ^= value;
        first = first.wrapping_mul(0x0000_0100_0000_01b3);
        second = second.wrapping_add(value).rotate_left(5) ^ first;
    }
    (first ^ bytes.len() as u64, second)
}

fn pseudo_random(len: usize, mut state: u64) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(len);
    for _ in 0..len {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        bytes.push(((state >> 24) & 0xff) as u8);
    }
    bytes
}

async fn echo_case(payload: Vec<u8>, exact: bool) {
    let expected_len = payload.len();
    let expected_hash = hash_bytes(&payload);
    let expected_exact = if exact { Some(payload.clone()) } else { None };
    let target_exact = expected_exact.clone();
    let Relay {
        mut app,
        mut target,
        local_task,
        remote_task,
        local_cancel,
        remote_cancel,
    } = spawn_relay(StreamConfig::default()).await;

    let target_task = tokio::spawn(async move {
        let mut request = Vec::new();
        target
            .read_to_end(&mut request)
            .await
            .expect("target read request");
        assert_eq!(request.len(), expected_len, "request length changed");
        assert_eq!(hash_bytes(&request), expected_hash, "request hash changed");
        if let Some(expected) = target_exact {
            assert_eq!(request, expected, "request bytes changed");
        }
        target
            .write_all(&request)
            .await
            .expect("target write response");
        target.shutdown().await.expect("target shutdown write half");
    });

    app.write_all(&payload).await.expect("app write request");
    app.shutdown().await.expect("app shutdown write half");
    let mut response = Vec::new();
    app.read_to_end(&mut response)
        .await
        .expect("app read response");
    assert_eq!(response.len(), expected_len, "response length changed");
    assert_eq!(
        hash_bytes(&response),
        expected_hash,
        "response hash changed"
    );
    if let Some(expected) = expected_exact {
        assert_eq!(response, expected, "response bytes changed");
    }

    let target_joined = tokio::time::timeout(Duration::from_secs(30), target_task)
        .await
        .expect("target task timed out");
    assert!(target_joined.is_ok(), "target task panicked");
    finish_task(local_task, "local forwarder").await.unwrap();
    finish_task(remote_task, "remote forwarder").await.unwrap();
    assert!(!local_cancel.is_cancelled());
    assert!(!remote_cancel.is_cancelled());
}

#[tokio::test]
async fn relay_is_byte_exact_for_1b_16k_16k_plus_1_and_zeros() {
    let pattern: Vec<u8> = (0..=255u8).cycle().take(16 * 1024 + 1).collect();
    echo_case(vec![0x7F], true).await;
    echo_case(pattern[..16 * 1024].to_vec(), true).await;
    echo_case(pattern.clone(), true).await;
    echo_case(vec![0u8; 4097], true).await;
}

#[tokio::test]
async fn relay_8mib_matches_hash() {
    let payload = pseudo_random(8 * 1024 * 1024, 0x1234_5678_9abc_def0);
    echo_case(payload, false).await;
}

struct SingleForwarder {
    peer_tx: mpsc::Sender<Frame>,
    peer_rx: mpsc::Receiver<Frame>,
    cancel: CancellationToken,
    handle: tokio::task::JoinHandle<Result<(), ForwardError>>,
}

async fn spawn_single_with_tcp(
    config: StreamConfig,
    channel_capacity: usize,
) -> (SingleForwarder, TcpStream) {
    let (client, forwarder_socket) = tcp_pair().await;
    let (read_half, write_half) = forwarder_socket.into_split();
    let (peer_tx, fwd_rx) = mpsc::channel(channel_capacity);
    let (fwd_tx, peer_rx) = mpsc::channel(channel_capacity);
    let cancel = CancellationToken::new();
    let handle = tokio::spawn(forward_tcp_stream(
        read_half,
        write_half,
        fwd_rx,
        fwd_tx,
        config,
        cancel.clone(),
    ));
    (
        SingleForwarder {
            peer_tx,
            peer_rx,
            cancel,
            handle,
        },
        client,
    )
}

async fn spawn_single_with_duplex(
    config: StreamConfig,
    duplex_capacity: usize,
    channel_capacity: usize,
) -> (SingleForwarder, DuplexStream) {
    let (client_io, forwarder_io) = tokio::io::duplex(duplex_capacity);
    let (read_half, write_half) = tokio::io::split(forwarder_io);
    let (peer_tx, fwd_rx) = mpsc::channel(channel_capacity);
    let (fwd_tx, peer_rx) = mpsc::channel(channel_capacity);
    let cancel = CancellationToken::new();
    let handle = tokio::spawn(forward_tcp_stream(
        read_half,
        write_half,
        fwd_rx,
        fwd_tx,
        config,
        cancel.clone(),
    ));
    (
        SingleForwarder {
            peer_tx,
            peer_rx,
            cancel,
            handle,
        },
        client_io,
    )
}

async fn recv_frame(rx: &mut mpsc::Receiver<Frame>) -> Frame {
    tokio::time::timeout(Duration::from_secs(2), rx.recv())
        .await
        .expect("timed out waiting for frame")
        .expect("transport channel closed unexpectedly")
}

async fn expect_no_frame(rx: &mut mpsc::Receiver<Frame>, duration: Duration) {
    assert!(
        tokio::time::timeout(duration, rx.recv()).await.is_err(),
        "received an unexpected frame while the stream should be blocked"
    );
}

#[tokio::test]
async fn sending_respects_window_until_window_update() {
    let config = StreamConfig {
        initial_receive_window: 4,
        ..StreamConfig::default()
    };
    let (mut fwd, mut client) = spawn_single_with_tcp(config, 8).await;
    let request: Vec<u8> = (0u8..10).collect();
    client.write_all(&request).await.expect("write request");
    client.shutdown().await.expect("shutdown client write half");

    let mut received = Vec::new();
    while received.len() < 4 {
        match recv_frame(&mut fwd.peer_rx).await {
            Frame::Data(data) => {
                assert!(!data.is_empty());
                assert!(
                    received.len() + data.len() <= 4,
                    "forwarder sent DATA beyond the peer window"
                );
                received.extend_from_slice(&data);
            }
            other => panic!("unexpected frame while sending: {other:?}"),
        }
    }
    expect_no_frame(&mut fwd.peer_rx, Duration::from_millis(150)).await;

    fwd.peer_tx
        .send(Frame::WindowUpdate { increment: 4 })
        .await
        .expect("send first window update");
    while received.len() < 8 {
        match recv_frame(&mut fwd.peer_rx).await {
            Frame::Data(data) => {
                assert!(!data.is_empty());
                assert!(
                    received.len() + data.len() <= 8,
                    "forwarder sent DATA beyond the replenished window"
                );
                received.extend_from_slice(&data);
            }
            other => panic!("unexpected frame after first update: {other:?}"),
        }
    }
    expect_no_frame(&mut fwd.peer_rx, Duration::from_millis(150)).await;

    fwd.peer_tx
        .send(Frame::WindowUpdate { increment: 4 })
        .await
        .expect("send second window update");
    let mut saw_fin = false;
    while !saw_fin {
        match recv_frame(&mut fwd.peer_rx).await {
            Frame::Data(data) => {
                assert!(!data.is_empty());
                assert!(
                    received.len() + data.len() <= request.len(),
                    "forwarder duplicated bytes"
                );
                received.extend_from_slice(&data);
            }
            Frame::Fin => saw_fin = true,
            other => panic!("unexpected frame before FIN: {other:?}"),
        }
    }
    assert_eq!(received, request);

    fwd.peer_tx
        .send(Frame::FinAck)
        .await
        .expect("ack local FIN");
    fwd.peer_tx.send(Frame::Fin).await.expect("send remote FIN");
    assert_eq!(recv_frame(&mut fwd.peer_rx).await, Frame::FinAck);

    let result = tokio::time::timeout(Duration::from_secs(2), fwd.handle)
        .await
        .expect("forwarder timed out")
        .expect("forwarder task panicked");
    assert!(result.is_ok(), "forwarder failed: {result:?}");

    let mut trailing = Vec::new();
    client
        .read_to_end(&mut trailing)
        .await
        .expect("client reads EOF");
    assert!(trailing.is_empty());
}

#[tokio::test]
async fn window_update_is_sent_only_after_tcp_write_completes() {
    let config = StreamConfig {
        initial_receive_window: 4,
        ..StreamConfig::default()
    };
    let (mut fwd, client_io) = spawn_single_with_duplex(config, 1, 8).await;
    let (mut client_read, mut client_write) = tokio::io::split(client_io);

    fwd.peer_tx
        .send(Frame::Data(vec![0xAA; 4]))
        .await
        .expect("send inbound DATA");
    expect_no_frame(&mut fwd.peer_rx, Duration::from_millis(150)).await;

    let mut buf = [0u8; 4];
    client_read
        .read_exact(&mut buf)
        .await
        .expect("drain blocked TCP write");
    assert_eq!(buf, [0xAA; 4]);
    assert_eq!(
        recv_frame(&mut fwd.peer_rx).await,
        Frame::WindowUpdate { increment: 4 }
    );

    client_write
        .shutdown()
        .await
        .expect("shutdown duplex write half");
    assert_eq!(recv_frame(&mut fwd.peer_rx).await, Frame::Fin);
    fwd.peer_tx
        .send(Frame::FinAck)
        .await
        .expect("ack local FIN");
    fwd.peer_tx.send(Frame::Fin).await.expect("send remote FIN");
    assert_eq!(recv_frame(&mut fwd.peer_rx).await, Frame::FinAck);

    let result = tokio::time::timeout(Duration::from_secs(2), fwd.handle)
        .await
        .expect("forwarder timed out")
        .expect("forwarder task panicked");
    assert!(result.is_ok(), "forwarder failed: {result:?}");

    let mut trailing = Vec::new();
    client_read
        .read_to_end(&mut trailing)
        .await
        .expect("client reads EOF");
    assert!(trailing.is_empty());
}

#[tokio::test]
async fn half_close_keeps_reverse_direction_open_for_delayed_response() {
    let (mut fwd, mut client) = spawn_single_with_tcp(StreamConfig::default(), 8).await;
    client.write_all(b"request").await.expect("write request");
    client.shutdown().await.expect("shutdown client write half");

    let mut request = Vec::new();
    let mut saw_fin = false;
    while !saw_fin {
        match recv_frame(&mut fwd.peer_rx).await {
            Frame::Data(data) => request.extend_from_slice(&data),
            Frame::Fin => saw_fin = true,
            other => panic!("unexpected frame before local FIN: {other:?}"),
        }
    }
    assert_eq!(request, b"request");

    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(
        !fwd.handle.is_finished(),
        "forwarder closed before the reverse response was produced"
    );
    let mut probe = [0u8; 1];
    let probe_result =
        tokio::time::timeout(Duration::from_millis(100), client.read(&mut probe)).await;
    assert!(
        probe_result.is_err(),
        "local TCP write half closed before remote FIN"
    );

    let response = b"delayed-response";
    fwd.peer_tx
        .send(Frame::Data(response.to_vec()))
        .await
        .expect("send delayed response");
    fwd.peer_tx.send(Frame::Fin).await.expect("send remote FIN");
    assert_eq!(
        recv_frame(&mut fwd.peer_rx).await,
        Frame::WindowUpdate {
            increment: response.len() as u32
        }
    );
    assert_eq!(recv_frame(&mut fwd.peer_rx).await, Frame::FinAck);

    let mut received_response = Vec::new();
    client
        .read_to_end(&mut received_response)
        .await
        .expect("client read delayed response");
    assert_eq!(received_response, response);

    fwd.peer_tx
        .send(Frame::FinAck)
        .await
        .expect("ack local FIN");
    let result = tokio::time::timeout(Duration::from_secs(2), fwd.handle)
        .await
        .expect("forwarder timed out")
        .expect("forwarder task panicked");
    assert!(result.is_ok(), "forwarder failed: {result:?}");
}

#[tokio::test]
async fn cancellation_wakes_blocked_forwarder_on_full_transport() {
    let config = StreamConfig {
        initial_receive_window: 4096,
        max_data_payload: 2,
        ..StreamConfig::default()
    };
    let (mut fwd, mut client) = spawn_single_with_tcp(config, 1).await;
    client
        .write_all(&[1u8, 2, 3, 4])
        .await
        .expect("write request");
    client.shutdown().await.expect("shutdown client write half");

    for _ in 0..100 {
        if fwd.peer_rx.len() == 1 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    assert_eq!(fwd.peer_rx.len(), 1, "first DATA frame was not queued");
    tokio::time::sleep(Duration::from_millis(20)).await;

    fwd.cancel.cancel();
    let result = tokio::time::timeout(Duration::from_secs(2), fwd.handle)
        .await
        .expect("cancelled forwarder timed out")
        .expect("forwarder task panicked");
    assert!(matches!(result, Err(ForwardError::Cancelled)));

    match fwd.peer_rx.recv().await {
        Some(Frame::Data(data)) => assert_eq!(data.len(), 2),
        other => panic!("unexpected queued frame: {other:?}"),
    }
    assert!(
        tokio::time::timeout(Duration::from_secs(1), fwd.peer_rx.recv())
            .await
            .expect("transport did not close")
            .is_none(),
        "forwarder emitted another frame after cancellation"
    );
}

#[tokio::test]
async fn cancellation_wakes_idle_forwarder_and_closes_socket() {
    let (fwd, mut client) = spawn_single_with_tcp(StreamConfig::default(), 4).await;
    tokio::time::sleep(Duration::from_millis(20)).await;
    fwd.cancel.cancel();
    let result = tokio::time::timeout(Duration::from_secs(2), fwd.handle)
        .await
        .expect("cancelled forwarder timed out")
        .expect("forwarder task panicked");
    assert!(matches!(result, Err(ForwardError::Cancelled)));
    let mut trailing = Vec::new();
    client
        .read_to_end(&mut trailing)
        .await
        .expect("client sees socket close");
    assert!(trailing.is_empty());
}

#[tokio::test]
async fn closing_transport_ends_forwarder() {
    {
        let (mut fwd, _client) = spawn_single_with_tcp(StreamConfig::default(), 4).await;
        drop(fwd.peer_tx);
        let result = tokio::time::timeout(Duration::from_secs(2), fwd.handle)
            .await
            .expect("forwarder timed out on inbound channel close")
            .expect("forwarder task panicked");
        assert!(matches!(result, Err(ForwardError::TransportClosed)));
        assert!(matches!(
            fwd.peer_rx.try_recv(),
            Err(mpsc::error::TryRecvError::Disconnected)
        ));
    }
    {
        let (fwd, _client) = spawn_single_with_tcp(StreamConfig::default(), 4).await;
        drop(fwd.peer_rx);
        let result = tokio::time::timeout(Duration::from_secs(2), fwd.handle)
            .await
            .expect("forwarder timed out on outbound channel close")
            .expect("forwarder task panicked");
        assert!(matches!(result, Err(ForwardError::TransportClosed)));
    }
}

#[tokio::test]
async fn peer_reset_aborts_both_directions() {
    let (mut fwd, mut client) = spawn_single_with_tcp(StreamConfig::default(), 8).await;
    fwd.peer_tx
        .send(Frame::Reset(CloseCode::Limit))
        .await
        .expect("send RESET");
    let result = tokio::time::timeout(Duration::from_secs(2), fwd.handle)
        .await
        .expect("forwarder timed out on RESET")
        .expect("forwarder task panicked");
    assert!(matches!(result, Err(ForwardError::Reset(CloseCode::Limit))));
    assert!(matches!(
        fwd.peer_rx.try_recv(),
        Err(mpsc::error::TryRecvError::Disconnected)
    ));
    let mut trailing = Vec::new();
    client
        .read_to_end(&mut trailing)
        .await
        .expect("client sees reset teardown");
    assert!(trailing.is_empty());
}

async fn reject_frame(
    frame: Frame,
    config: StreamConfig,
) -> (Result<(), ForwardError>, Option<Frame>) {
    let (
        SingleForwarder {
            peer_tx,
            mut peer_rx,
            cancel: _cancel,
            handle,
        },
        _client,
    ) = spawn_single_with_duplex(config, 64, 8).await;
    peer_tx.send(frame).await.expect("send malformed frame");
    let result = tokio::time::timeout(Duration::from_secs(2), handle)
        .await
        .expect("forwarder timed out on malformed frame")
        .expect("forwarder task panicked");
    let reset_frame = peer_rx.try_recv().ok();
    (result, reset_frame)
}

#[tokio::test]
async fn malformed_and_credit_violating_frames_are_rejected_without_panic() {
    let (result, reset) = reject_frame(Frame::Data(Vec::new()), StreamConfig::default()).await;
    assert!(matches!(result, Err(ForwardError::Protocol(_))));
    assert_eq!(reset, Some(Frame::Reset(CloseCode::Protocol)));

    let (result, reset) = reject_frame(
        Frame::WindowUpdate { increment: 0 },
        StreamConfig::default(),
    )
    .await;
    assert!(matches!(result, Err(ForwardError::Protocol(_))));
    assert_eq!(reset, Some(Frame::Reset(CloseCode::Protocol)));

    let (result, reset) = reject_frame(
        Frame::Open {
            receive_credit: 1024,
        },
        StreamConfig::default(),
    )
    .await;
    assert!(matches!(
        result,
        Err(ForwardError::UnexpectedFrame(FrameOpcode::Open))
    ));
    assert_eq!(reset, Some(Frame::Reset(CloseCode::Protocol)));

    let (result, reset) = reject_frame(
        Frame::Data(vec![0u8; 17]),
        StreamConfig {
            max_data_payload: 16,
            ..StreamConfig::default()
        },
    )
    .await;
    assert!(matches!(result, Err(ForwardError::Protocol(_))));
    assert_eq!(reset, Some(Frame::Reset(CloseCode::Protocol)));

    let (result, reset) = reject_frame(
        Frame::Data(vec![1, 2, 3, 4, 5]),
        StreamConfig {
            initial_receive_window: 4,
            ..StreamConfig::default()
        },
    )
    .await;
    assert!(matches!(
        result,
        Err(ForwardError::State(StreamStateError::WindowExceeded { .. }))
    ));
    assert_eq!(reset, Some(Frame::Reset(CloseCode::Protocol)));

    let (result, reset) = reject_frame(Frame::FinAck, StreamConfig::default()).await;
    assert!(matches!(
        result,
        Err(ForwardError::State(StreamStateError::UnexpectedFinAck))
    ));
    assert_eq!(reset, Some(Frame::Reset(CloseCode::Protocol)));
}
