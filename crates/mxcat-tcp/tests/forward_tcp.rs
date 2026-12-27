// SPDX-FileCopyrightText: 2026 mxcat contributors
// SPDX-License-Identifier: MPL-2.0

//! Integration coverage for the bidirectional TCP-to-stream forwarder:
//! byte-exact transfer across boundaries and zeros, an 8 MiB hash transfer,
//! delayed reverse responses after half-close, credit flow control in both
//! directions, cancellation and transport closure, RESET and malformed-frame
//! rejection.

#![forbid(unsafe_code)]

use std::io;
use std::net::Ipv4Addr;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use mxcat_protocol::codec::{CloseCode, Frame, FrameOpcode};
use mxcat_tcp::{
    DaemonQueueBudget, ForwardError, INITIAL_RECEIVE_WINDOW, SessionQueueBudget, StreamConfig,
    StreamStateError, forward_tcp_stream,
    forward_tcp_stream_with_send_window_and_expiry_and_budget,
};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt, DuplexStream, ReadBuf};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Notify, mpsc};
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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct StreamHash {
    first: u64,
    second: u64,
    len: u64,
}

impl StreamHash {
    fn new() -> Self {
        Self {
            first: 0xcbf2_9ce4_8422_2325u64,
            second: 0x8422_2325_cbf2_9ce4u64,
            len: 0,
        }
    }

    fn update(&mut self, bytes: &[u8]) {
        for &byte in bytes {
            let value = u64::from(byte);
            self.first ^= value;
            self.first = self.first.wrapping_mul(0x0000_0100_0000_01b3);
            self.second = self.second.wrapping_add(value).rotate_left(5) ^ self.first;
        }
        self.len += bytes.len() as u64;
    }

    fn finish(self) -> (u64, u64) {
        (self.first ^ self.len, self.second)
    }
}

fn hash_bytes(bytes: &[u8]) -> (u64, u64) {
    let mut hash = StreamHash::new();
    hash.update(bytes);
    hash.finish()
}

struct DeterministicStream {
    state: u64,
}

impl DeterministicStream {
    fn new(seed: u64) -> Self {
        Self { state: seed }
    }

    fn fill(&mut self, out: &mut [u8]) {
        for slot in out {
            self.state ^= self.state << 13;
            self.state ^= self.state >> 7;
            self.state ^= self.state << 17;
            *slot = ((self.state >> 24) & 0xff) as u8;
        }
    }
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

const T13_TRANSFER_BYTES: usize = 64 * 1024 * 1024;
const T13_CHUNK_BYTES: usize = 64 * 1024;
const T13_SEED: u64 = 0x1313_6433_2026_0a7c;

#[tokio::test]
async fn t13_relay_64mib_byte_exact_with_half_close() {
    // Stream both directions through fixed-size chunks: the target drains the
    // complete request, then sends the response only after request EOF, so the
    // 64 MiB payload never needs to be held in memory on either side.
    let Relay {
        app,
        target,
        local_task,
        remote_task,
        local_cancel,
        remote_cancel,
    } = spawn_relay(StreamConfig::default()).await;
    let (mut app_read, mut app_write) = app.into_split();
    let (mut target_read, mut target_write) = target.into_split();

    let writer = async move {
        let mut generator = DeterministicStream::new(T13_SEED);
        let mut hash = StreamHash::new();
        let mut buf = vec![0u8; T13_CHUNK_BYTES];
        let mut remaining = T13_TRANSFER_BYTES;
        while remaining > 0 {
            let chunk_len = remaining.min(T13_CHUNK_BYTES);
            let chunk = &mut buf[..chunk_len];
            generator.fill(chunk);
            hash.update(chunk);
            app_write.write_all(chunk).await.expect("app write request");
            remaining -= chunk_len;
        }
        app_write.shutdown().await.expect("app shutdown write half");
        hash
    };

    let target_responder = async move {
        let mut request_generator = DeterministicStream::new(T13_SEED);
        let mut request_hash = StreamHash::new();
        let mut buf = vec![0u8; T13_CHUNK_BYTES];
        let mut expected = vec![0u8; T13_CHUNK_BYTES];
        let mut total = 0usize;
        loop {
            let read = target_read
                .read(&mut buf)
                .await
                .expect("target read request");
            if read == 0 {
                break;
            }
            request_generator.fill(&mut expected[..read]);
            assert!(
                buf[..read] == expected[..read],
                "target request bytes differ at offset {total}"
            );
            request_hash.update(&buf[..read]);
            total += read;
            assert!(
                total <= T13_TRANSFER_BYTES,
                "target received more than 64 MiB"
            );
        }
        assert_eq!(total, T13_TRANSFER_BYTES, "target request length changed");

        let mut response_generator = DeterministicStream::new(T13_SEED);
        let mut sent_hash = StreamHash::new();
        let mut remaining = T13_TRANSFER_BYTES;
        while remaining > 0 {
            let chunk_len = remaining.min(T13_CHUNK_BYTES);
            let chunk = &mut buf[..chunk_len];
            response_generator.fill(chunk);
            sent_hash.update(chunk);
            target_write
                .write_all(chunk)
                .await
                .expect("target write response");
            remaining -= chunk_len;
        }
        target_write
            .shutdown()
            .await
            .expect("target shutdown write half");
        (request_hash, sent_hash)
    };

    let app_reader = async move {
        let mut response_generator = DeterministicStream::new(T13_SEED);
        let mut response_hash = StreamHash::new();
        let mut buf = vec![0u8; T13_CHUNK_BYTES];
        let mut expected = vec![0u8; T13_CHUNK_BYTES];
        let mut total = 0usize;
        loop {
            let read = app_read.read(&mut buf).await.expect("app read response");
            if read == 0 {
                break;
            }
            response_generator.fill(&mut expected[..read]);
            assert!(
                buf[..read] == expected[..read],
                "response bytes differ at offset {total}"
            );
            response_hash.update(&buf[..read]);
            total += read;
            assert!(total <= T13_TRANSFER_BYTES, "response exceeded 64 MiB");
        }
        assert_eq!(total, T13_TRANSFER_BYTES, "response length changed");
        response_hash
    };

    let (expected_hash, (request_hash, sent_hash), response_hash) =
        tokio::time::timeout(Duration::from_secs(120), async {
            tokio::join!(writer, target_responder, app_reader)
        })
        .await
        .expect("T13 64 MiB transfer timed out");
    finish_task(local_task, "local forwarder").await.unwrap();
    finish_task(remote_task, "remote forwarder").await.unwrap();
    assert!(!local_cancel.is_cancelled());
    assert!(!remote_cancel.is_cancelled());

    assert_eq!(expected_hash.len, T13_TRANSFER_BYTES as u64);
    assert_eq!(request_hash.len, T13_TRANSFER_BYTES as u64);
    assert_eq!(sent_hash.len, T13_TRANSFER_BYTES as u64);
    assert_eq!(response_hash.len, T13_TRANSFER_BYTES as u64);
    let expected = expected_hash.finish();
    assert_eq!(request_hash.finish(), expected, "request hash changed");
    assert_eq!(sent_hash.finish(), expected, "target response hash changed");
    assert_eq!(response_hash.finish(), expected, "response hash changed");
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
        Some(Frame::Data(data)) => {
            assert!(!data.is_empty() && data.len() <= 2);
            assert_eq!(data, [1, 2, 3, 4][..data.len()]);
        }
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

async fn spawn_blocked_graceful_fin_ack() -> (SingleForwarder, tokio::io::ReadHalf<DuplexStream>) {
    let config = StreamConfig {
        initial_receive_window: 16,
        ..StreamConfig::default()
    };
    let (mut fwd, client_io) = spawn_single_with_duplex(config, 1024, 1).await;
    let (mut client_read, mut client_write) = tokio::io::split(client_io);
    client_write
        .shutdown()
        .await
        .expect("shutdown client write half");
    assert_eq!(recv_frame(&mut fwd.peer_rx).await, Frame::Fin);
    fwd.peer_tx
        .send(Frame::FinAck)
        .await
        .expect("ack local FIN");
    fwd.peer_tx
        .send(Frame::Data(vec![0x42]))
        .await
        .expect("send inbound DATA");
    let mut byte = [0u8; 1];
    client_read
        .read_exact(&mut byte)
        .await
        .expect("read inbound DATA");
    assert_eq!(byte, [0x42]);
    wait_queued_frames(&fwd.peer_rx, 1, "window update fills outbound").await;
    fwd.peer_tx.send(Frame::Fin).await.expect("send remote FIN");
    let mut eof = [0u8; 1];
    let read = tokio::time::timeout(Duration::from_secs(2), client_read.read(&mut eof))
        .await
        .expect("client EOF timed out")
        .expect("read client EOF");
    assert_eq!(read, 0);
    (fwd, client_read)
}

#[tokio::test]
async fn graceful_teardown_flush_is_bounded_when_outbound_full() {
    let (mut fwd, _client_read) = spawn_blocked_graceful_fin_ack().await;
    let result = tokio::time::timeout(Duration::from_secs(1), fwd.handle)
        .await
        .expect("graceful teardown flush hung on full outbound")
        .expect("forwarder task panicked");
    assert!(
        matches!(result, Err(ForwardError::TransportClosed)),
        "unexpected forwarder result: {result:?}"
    );
    assert_eq!(
        recv_frame(&mut fwd.peer_rx).await,
        Frame::WindowUpdate { increment: 1 }
    );
    assert!(
        fwd.peer_rx.recv().await.is_none(),
        "FIN_ACK must not be reported as sent after bounded teardown failure"
    );
}

#[tokio::test]
async fn graceful_teardown_cancel_dropping_fin_ack_returns_cancelled() {
    let (fwd, _client_read) = spawn_blocked_graceful_fin_ack().await;
    let SingleForwarder {
        peer_tx: _peer_tx,
        mut peer_rx,
        cancel,
        handle,
    } = fwd;
    cancel.cancel();
    let result = tokio::time::timeout(Duration::from_secs(1), handle)
        .await
        .expect("cancelled graceful teardown timed out")
        .expect("forwarder task panicked");
    assert!(
        matches!(result, Err(ForwardError::Cancelled)),
        "unexpected forwarder result: {result:?}"
    );
    assert_eq!(
        recv_frame(&mut peer_rx).await,
        Frame::WindowUpdate { increment: 1 }
    );
    assert!(
        peer_rx.recv().await.is_none(),
        "FIN_ACK must not be emitted after cancellation"
    );
}

#[tokio::test]
async fn graceful_teardown_channel_close_dropping_fin_ack_returns_transport_closed() {
    let (fwd, _client_read) = spawn_blocked_graceful_fin_ack().await;
    let SingleForwarder {
        peer_tx: _peer_tx,
        peer_rx,
        cancel: _cancel,
        handle,
    } = fwd;
    drop(peer_rx);
    let result = tokio::time::timeout(Duration::from_secs(1), handle)
        .await
        .expect("closed graceful teardown timed out")
        .expect("forwarder task panicked");
    assert!(
        matches!(result, Err(ForwardError::TransportClosed)),
        "unexpected forwarder result: {result:?}"
    );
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

async fn wait_sender_capacity(sender: &mpsc::Sender<Frame>, expected: usize, what: &str) {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    loop {
        if sender.capacity() == expected {
            return;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "{what}: sender capacity {} never reached {expected}",
            sender.capacity()
        );
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
}

async fn finish_fin_handshake(fwd: &mut SingleForwarder) {
    fwd.peer_tx
        .send(Frame::FinAck)
        .await
        .expect("ack local FIN");
    fwd.peer_tx.send(Frame::Fin).await.expect("send remote FIN");
    assert_eq!(recv_frame(&mut fwd.peer_rx).await, Frame::FinAck);
}

#[tokio::test]
async fn fin_is_emitted_on_local_eof_when_send_window_is_exhausted() {
    let config = StreamConfig {
        initial_receive_window: 4,
        ..StreamConfig::default()
    };
    let (mut fwd, mut client) = spawn_single_with_tcp(config, 8).await;
    let request = vec![0x5Au8; 4];
    client.write_all(&request).await.expect("write request");
    client.shutdown().await.expect("shutdown client write half");

    let mut received = Vec::new();
    let mut saw_fin = false;
    while !saw_fin {
        match recv_frame(&mut fwd.peer_rx).await {
            Frame::Data(data) => {
                assert!(!data.is_empty());
                received.extend_from_slice(&data);
            }
            Frame::Fin => saw_fin = true,
            other => panic!("unexpected frame before FIN: {other:?}"),
        }
    }
    assert_eq!(received, request, "FIN must not require extra credit");

    finish_fin_handshake(&mut fwd).await;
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
async fn peeked_byte_waits_for_credit_without_losing_eof_or_order() {
    let config = StreamConfig {
        initial_receive_window: 4,
        ..StreamConfig::default()
    };
    let (mut fwd, mut client) = spawn_single_with_tcp(config, 8).await;
    let request: Vec<u8> = (0u8..5).collect();
    client.write_all(&request).await.expect("write request");
    client.shutdown().await.expect("shutdown client write half");

    let mut received = Vec::new();
    while received.len() < 4 {
        match recv_frame(&mut fwd.peer_rx).await {
            Frame::Data(data) => {
                assert!(received.len() + data.len() <= 4);
                received.extend_from_slice(&data);
            }
            other => panic!("unexpected frame before window exhaustion: {other:?}"),
        }
    }
    expect_no_frame(&mut fwd.peer_rx, Duration::from_millis(150)).await;

    fwd.peer_tx
        .send(Frame::WindowUpdate { increment: 1 })
        .await
        .expect("send window update");
    let mut saw_fin = false;
    while !saw_fin {
        match recv_frame(&mut fwd.peer_rx).await {
            Frame::Data(data) => {
                assert!(received.len() + data.len() <= request.len());
                received.extend_from_slice(&data);
            }
            Frame::Fin => saw_fin = true,
            other => panic!("unexpected frame after window update: {other:?}"),
        }
    }
    assert_eq!(received, request, "peeked byte must be delivered in order");

    finish_fin_handshake(&mut fwd).await;
    let result = tokio::time::timeout(Duration::from_secs(2), fwd.handle)
        .await
        .expect("forwarder timed out")
        .expect("forwarder task panicked");
    assert!(result.is_ok(), "forwarder failed: {result:?}");
}

#[tokio::test]
async fn short_first_read_byte_is_delivered_once_after_credit_and_fin_order() {
    let config = StreamConfig {
        initial_receive_window: 1,
        ..StreamConfig::default()
    };
    let (mut fwd, client_io) = spawn_single_with_duplex(config, 1, 8).await;
    let writer = tokio::spawn(async move {
        let (_client_read, mut client_write) = tokio::io::split(client_io);
        client_write
            .write_all(&[0x00, 0x81])
            .await
            .expect("write request");
        client_write
            .shutdown()
            .await
            .expect("shutdown client write half");
    });

    assert_eq!(
        recv_frame(&mut fwd.peer_rx).await,
        Frame::Data(vec![0x00]),
        "first truncated byte must be forwarded"
    );
    expect_no_frame(&mut fwd.peer_rx, Duration::from_millis(150)).await;

    fwd.peer_tx
        .send(Frame::WindowUpdate { increment: 1 })
        .await
        .expect("send window update");
    let mut received = Vec::new();
    let mut saw_fin = false;
    while !saw_fin {
        match recv_frame(&mut fwd.peer_rx).await {
            Frame::Data(data) => {
                assert!(!data.is_empty());
                assert!(received.len() + data.len() <= 2);
                received.extend_from_slice(&data);
            }
            Frame::Fin => saw_fin = true,
            other => panic!("unexpected frame after window update: {other:?}"),
        }
    }
    assert_eq!(
        received,
        vec![0x81],
        "peeked byte must follow the first byte"
    );

    finish_fin_handshake(&mut fwd).await;
    let result = tokio::time::timeout(Duration::from_secs(2), fwd.handle)
        .await
        .expect("forwarder timed out")
        .expect("forwarder task panicked");
    assert!(result.is_ok(), "forwarder failed: {result:?}");
    tokio::time::timeout(Duration::from_secs(2), writer)
        .await
        .expect("writer timed out")
        .expect("writer task panicked");
}

async fn wait_queued_frames(rx: &mpsc::Receiver<Frame>, expected: usize, what: &str) {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    loop {
        if rx.len() == expected {
            return;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "{what}: queued frames {} never reached {expected}",
            rx.len()
        );
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
}

#[tokio::test]
async fn queued_data_does_not_block_window_update_or_peer_reset() {
    let channel_capacity = 4usize;
    let config = StreamConfig {
        initial_receive_window: 16,
        max_data_payload: 1,
        ..StreamConfig::default()
    };
    let (mut fwd, client_io) = spawn_single_with_duplex(config, 1024, channel_capacity).await;
    let (mut client_read, mut client_write) = tokio::io::split(client_io);
    client_write
        .write_all(&[0x11u8; 16])
        .await
        .expect("write local data");
    wait_queued_frames(&fwd.peer_rx, channel_capacity - 1, "data queue").await;

    fwd.peer_tx
        .send(Frame::Data(vec![0x22]))
        .await
        .expect("send inbound DATA");
    let mut byte = [0u8; 1];
    tokio::time::timeout(Duration::from_secs(2), client_read.read_exact(&mut byte))
        .await
        .expect("duplex read timed out")
        .expect("read inbound byte");
    assert_eq!(byte, [0x22]);

    for _ in 0..channel_capacity - 1 {
        match recv_frame(&mut fwd.peer_rx).await {
            Frame::Data(data) => assert_eq!(data.len(), 1),
            other => panic!("unexpected frame while draining queued DATA: {other:?}"),
        }
    }
    assert_eq!(
        recv_frame(&mut fwd.peer_rx).await,
        Frame::WindowUpdate { increment: 1 },
        "WINDOW_UPDATE must bypass the full DATA queue"
    );

    fwd.peer_tx
        .send(Frame::Reset(CloseCode::Limit))
        .await
        .expect("send peer RESET");
    let result = tokio::time::timeout(Duration::from_secs(2), fwd.handle)
        .await
        .expect("forwarder timed out reading peer RESET")
        .expect("forwarder task panicked");
    assert!(matches!(result, Err(ForwardError::Reset(CloseCode::Limit))));
}

#[tokio::test]
async fn reset_is_not_dropped_when_data_queue_is_full() {
    let channel_capacity = 4usize;
    let config = StreamConfig {
        initial_receive_window: 16,
        max_data_payload: 1,
        ..StreamConfig::default()
    };
    let (mut fwd, client_io) = spawn_single_with_duplex(config, 1024, channel_capacity).await;
    let (_client_read, mut client_write) = tokio::io::split(client_io);
    client_write
        .write_all(&[0x33u8; 16])
        .await
        .expect("write local data");
    wait_queued_frames(&fwd.peer_rx, channel_capacity - 1, "data queue").await;

    fwd.peer_tx
        .send(Frame::WindowUpdate { increment: 0 })
        .await
        .expect("send malformed frame");
    let result = tokio::time::timeout(Duration::from_secs(2), fwd.handle)
        .await
        .expect("forwarder timed out on malformed frame")
        .expect("forwarder task panicked");
    assert!(matches!(result, Err(ForwardError::Protocol(_))));

    for _ in 0..channel_capacity - 1 {
        match recv_frame(&mut fwd.peer_rx).await {
            Frame::Data(data) => assert_eq!(data.len(), 1),
            other => panic!("unexpected frame while draining queued DATA: {other:?}"),
        }
    }
    assert_eq!(
        recv_frame(&mut fwd.peer_rx).await,
        Frame::Reset(CloseCode::Protocol),
        "RESET must use the reserved control slot instead of being dropped"
    );
    assert!(
        tokio::time::timeout(Duration::from_secs(1), fwd.peer_rx.recv())
            .await
            .expect("transport did not close")
            .is_none()
    );
}

#[tokio::test]
async fn peer_reset_after_fin_is_observed_while_pending_data_blocks_tcp_write() {
    let config = StreamConfig {
        initial_receive_window: 1024,
        max_data_payload: 64,
        ..StreamConfig::default()
    };
    let (fwd, _client_io) = spawn_single_with_duplex(config, 4, 8).await;
    fwd.peer_tx
        .send(Frame::Data(vec![0x5a; 64]))
        .await
        .expect("send inbound DATA");
    fwd.peer_tx
        .send(Frame::Fin)
        .await
        .expect("send inbound FIN");
    fwd.peer_tx
        .send(Frame::Reset(CloseCode::Limit))
        .await
        .expect("send inbound RESET");
    let result = tokio::time::timeout(Duration::from_secs(2), fwd.handle)
        .await
        .expect("forwarder timed out with blocked TCP write and RESET behind FIN")
        .expect("forwarder task panicked");
    assert!(matches!(result, Err(ForwardError::Reset(CloseCode::Limit))));
}

#[tokio::test]
async fn data_after_fin_while_pending_data_blocks_tcp_write_is_rejected() {
    let config = StreamConfig {
        initial_receive_window: 1024,
        max_data_payload: 64,
        ..StreamConfig::default()
    };
    let (mut fwd, _client_io) = spawn_single_with_duplex(config, 4, 8).await;
    fwd.peer_tx
        .send(Frame::Data(vec![0x5a; 64]))
        .await
        .expect("send inbound DATA");
    fwd.peer_tx
        .send(Frame::Fin)
        .await
        .expect("send inbound FIN");
    fwd.peer_tx
        .send(Frame::Data(vec![0x7b]))
        .await
        .expect("send inbound DATA after FIN");
    let result = tokio::time::timeout(Duration::from_secs(2), fwd.handle)
        .await
        .expect("forwarder timed out with blocked TCP write and DATA after FIN")
        .expect("forwarder task panicked");
    assert!(matches!(
        result,
        Err(ForwardError::State(StreamStateError::RemoteDataAfterFin))
    ));
    assert_eq!(
        recv_frame(&mut fwd.peer_rx).await,
        Frame::Reset(CloseCode::Protocol)
    );
}

struct ReadSignaled<R> {
    inner: R,
    entered: Arc<Notify>,
    signaled: bool,
}

impl<R: AsyncRead + Unpin> AsyncRead for ReadSignaled<R> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if !self.signaled {
            self.signaled = true;
            self.entered.notify_one();
        }
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

async fn wait_session_used(session_budget: &SessionQueueBudget, expected: usize, what: &str) {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
    loop {
        if session_budget.session_used() == expected {
            return;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "{what}: session used {} never reached {expected}",
            session_budget.session_used()
        );
        tokio::time::sleep(Duration::from_millis(1)).await;
    }
}

#[tokio::test]
async fn two_forwarders_with_constrained_session_budget_transfer_byte_exact_without_reset() {
    let config = StreamConfig {
        initial_receive_window: 16,
        max_data_payload: 16,
        control_reserve: 0,
        stream_queue_limit: 64,
        session_queue_limit: 48,
        daemon_queue_limit: 128,
        ..StreamConfig::default()
    };
    let daemon = DaemonQueueBudget::new(&config).expect("daemon budget");
    let session_budget = SessionQueueBudget::new(&config, daemon).expect("session budget");
    let _admission_a = session_budget
        .reserve_admission(16, 16)
        .expect("admission A");
    let _admission_b = session_budget
        .reserve_admission(16, 16)
        .expect("admission B");

    let (mut client_a, forwarder_a_io) = tokio::io::duplex(1024);
    let (mut client_b, forwarder_b_io) = tokio::io::duplex(1024);
    let (read_a, write_a) = tokio::io::split(forwarder_a_io);
    let (read_b, write_b) = tokio::io::split(forwarder_b_io);

    let (transport_in_a_tx, transport_in_a) = mpsc::channel::<Frame>(8);
    let (transport_out_a, mut peer_rx_a) = mpsc::channel::<Frame>(1);
    transport_out_a
        .try_send(Frame::WindowUpdate { increment: 1 })
        .expect("prefill A transport");
    let (transport_in_b_tx, transport_in_b) = mpsc::channel::<Frame>(8);
    let (transport_out_b, mut peer_rx_b) = mpsc::channel::<Frame>(8);

    let read_entered_b = Arc::new(Notify::new());
    let cancel_b = CancellationToken::new();
    let forwarder_b = tokio::spawn(forward_tcp_stream_with_send_window_and_expiry_and_budget(
        ReadSignaled {
            inner: read_b,
            entered: Arc::clone(&read_entered_b),
            signaled: false,
        },
        write_b,
        transport_in_b,
        transport_out_b,
        config,
        16,
        cancel_b.clone(),
        None,
        Arc::clone(&session_budget),
    ));
    tokio::time::timeout(Duration::from_secs(2), read_entered_b.notified())
        .await
        .expect("forwarder B never began reading");

    let a_payload: Vec<u8> = (0..16u8).collect();
    let b_payload: Vec<u8> = (100..116u8).collect();
    client_a
        .write_all(&a_payload)
        .await
        .expect("write A payload");
    let cancel_a = CancellationToken::new();
    let forwarder_a = tokio::spawn(forward_tcp_stream_with_send_window_and_expiry_and_budget(
        read_a,
        write_a,
        transport_in_a,
        transport_out_a,
        config,
        16,
        cancel_a.clone(),
        None,
        Arc::clone(&session_budget),
    ));
    wait_session_used(&session_budget, 48, "A reservation held").await;

    client_b
        .write_all(&b_payload)
        .await
        .expect("write B payload");
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert!(
        !forwarder_b.is_finished(),
        "forwarder B must wait for budget instead of failing"
    );
    assert!(
        matches!(peer_rx_b.try_recv(), Err(mpsc::error::TryRecvError::Empty)),
        "forwarder B emitted a frame before budget release"
    );

    assert_eq!(
        recv_frame(&mut peer_rx_a).await,
        Frame::WindowUpdate { increment: 1 }
    );
    match recv_frame(&mut peer_rx_a).await {
        Frame::Data(data) => assert_eq!(data, a_payload),
        other => panic!("unexpected A frame: {other:?}"),
    }
    match recv_frame(&mut peer_rx_b).await {
        Frame::Data(data) => assert_eq!(data, b_payload),
        other => panic!("unexpected B frame: {other:?}"),
    }

    client_a.shutdown().await.expect("shutdown A write half");
    client_b.shutdown().await.expect("shutdown B write half");
    assert_eq!(recv_frame(&mut peer_rx_a).await, Frame::Fin);
    assert_eq!(recv_frame(&mut peer_rx_b).await, Frame::Fin);

    transport_in_a_tx
        .send(Frame::FinAck)
        .await
        .expect("ack A FIN");
    transport_in_a_tx
        .send(Frame::Fin)
        .await
        .expect("send A FIN");
    transport_in_b_tx
        .send(Frame::FinAck)
        .await
        .expect("ack B FIN");
    transport_in_b_tx
        .send(Frame::Fin)
        .await
        .expect("send B FIN");
    assert_eq!(recv_frame(&mut peer_rx_a).await, Frame::FinAck);
    assert_eq!(recv_frame(&mut peer_rx_b).await, Frame::FinAck);

    let result_a = tokio::time::timeout(Duration::from_secs(2), forwarder_a)
        .await
        .expect("forwarder A timed out")
        .expect("forwarder A panicked");
    assert!(result_a.is_ok(), "forwarder A failed: {result_a:?}");
    let result_b = tokio::time::timeout(Duration::from_secs(2), forwarder_b)
        .await
        .expect("forwarder B timed out")
        .expect("forwarder B panicked");
    assert!(result_b.is_ok(), "forwarder B failed: {result_b:?}");
}

async fn run_queued_outbound_reservation_retention(reset: bool) {
    let config = StreamConfig {
        initial_receive_window: 16,
        max_data_payload: 16,
        control_reserve: 0,
        stream_queue_limit: 32,
        session_queue_limit: 48,
        daemon_queue_limit: 48,
        ..StreamConfig::default()
    };
    let daemon = DaemonQueueBudget::new(&config).expect("daemon budget");
    let session_budget = SessionQueueBudget::new(&config, daemon).expect("session budget");
    let admission = session_budget
        .reserve_admission(16, 16)
        .expect("admission reservation");
    assert_eq!(session_budget.session_used(), 16);

    let (mut client, forwarder_io) = tokio::io::duplex(1024);
    let (read_half, write_half) = tokio::io::split(forwarder_io);
    let (transport_in_tx, transport_in) = mpsc::channel::<Frame>(8);
    let (transport_out, mut peer_rx) = mpsc::channel::<Frame>(4);
    let cancel = CancellationToken::new();
    let forwarder = tokio::spawn(forward_tcp_stream_with_send_window_and_expiry_and_budget(
        read_half,
        write_half,
        transport_in,
        transport_out,
        config,
        32,
        cancel.clone(),
        None,
        Arc::clone(&session_budget),
    ));

    client
        .write_all(&[0x42; 32])
        .await
        .expect("write local payload");
    wait_session_used(&session_budget, 48, "two queued frames reserved").await;
    wait_queued_frames(&peer_rx, 2, "both DATA chunks queued").await;
    assert_eq!(peer_rx.len(), 2, "both DATA chunks must be queued");
    assert_eq!(session_budget.session_used(), 48);

    if reset {
        transport_in_tx
            .send(Frame::Reset(CloseCode::LocalIo))
            .await
            .expect("send peer RESET");
    } else {
        cancel.cancel();
    }
    let result = tokio::time::timeout(Duration::from_secs(2), forwarder)
        .await
        .expect("stopped forwarder timed out")
        .expect("forwarder task panicked");
    if reset {
        assert!(matches!(
            result,
            Err(ForwardError::Reset(CloseCode::LocalIo))
        ));
    } else {
        assert!(matches!(result, Err(ForwardError::Cancelled)));
    }
    assert_eq!(
        peer_rx.len(),
        2,
        "queued frames remain in the transport channel after pump exit"
    );

    drop(admission);
    assert_eq!(
        session_budget.session_used(),
        32,
        "cancellation or error must not release budget for queued frames"
    );
    assert_eq!(session_budget.daemon_used(), 32);

    assert_eq!(
        peer_rx.try_recv().expect("first queued frame").opcode(),
        FrameOpcode::Data
    );
    wait_session_used(
        &session_budget,
        16,
        "dequeue releases exactly one frame reservation",
    )
    .await;
    assert_eq!(peer_rx.len(), 1);
    assert_eq!(session_budget.daemon_used(), 16);

    drop(peer_rx);
    wait_session_used(
        &session_budget,
        0,
        "dropping the receiver releases remaining frame reservations",
    )
    .await;
    assert_eq!(session_budget.daemon_used(), 0);
    drop(transport_in_tx);
}

#[tokio::test]
async fn cancelled_forwarder_keeps_queued_outbound_reservations_until_drained() {
    run_queued_outbound_reservation_retention(false).await;
}

#[tokio::test]
async fn errored_forwarder_keeps_queued_outbound_reservations_until_dropped() {
    run_queued_outbound_reservation_retention(true).await;
}

async fn run_teardown_flush_timeout_reservation_retention(drop_receiver: bool) {
    let config = StreamConfig {
        initial_receive_window: 16,
        max_data_payload: 16,
        control_reserve: 0,
        stream_queue_limit: 16,
        session_queue_limit: 32,
        daemon_queue_limit: 32,
        ..StreamConfig::default()
    };
    let daemon = DaemonQueueBudget::new(&config).expect("daemon budget");
    let session_budget = SessionQueueBudget::new(&config, daemon).expect("session budget");
    let admission = session_budget
        .reserve_admission(16, 16)
        .expect("admission reservation");
    assert_eq!(session_budget.session_used(), 16);

    let (mut client, forwarder_io) = tokio::io::duplex(1024);
    let (read_half, write_half) = tokio::io::split(forwarder_io);
    let (transport_in_tx, transport_in) = mpsc::channel::<Frame>(8);
    let (transport_out, mut peer_rx) = mpsc::channel::<Frame>(1);
    let cancel = CancellationToken::new();
    let forwarder = tokio::spawn(forward_tcp_stream_with_send_window_and_expiry_and_budget(
        read_half,
        write_half,
        transport_in,
        transport_out,
        config,
        16,
        cancel.clone(),
        None,
        Arc::clone(&session_budget),
    ));

    client
        .write_all(&[0x55; 16])
        .await
        .expect("write local payload");
    wait_session_used(&session_budget, 32, "queued DATA reservation").await;
    wait_queued_frames(&peer_rx, 1, "queued DATA frame").await;
    assert_eq!(session_budget.session_used(), 32);

    transport_in_tx
        .send(Frame::Open { receive_credit: 16 })
        .await
        .expect("send unexpected OPEN");
    // Hold the receiver past the bounded teardown flush timeout while the
    // forwarder tries to reserve a slot for the protocol RESET.
    tokio::time::sleep(Duration::from_millis(250)).await;
    assert_eq!(
        peer_rx.len(),
        1,
        "receiver held the queued DATA frame beyond the teardown timeout"
    );

    let result = tokio::time::timeout(Duration::from_secs(2), forwarder)
        .await
        .expect("stopped forwarder timed out")
        .expect("forwarder task panicked");
    assert!(result.is_err(), "unexpected forwarder result: {result:?}");
    assert_eq!(
        peer_rx.len(),
        1,
        "queued frame must remain in the transport channel after teardown timeout"
    );
    assert_eq!(
        session_budget.session_used(),
        32,
        "teardown timeout must keep the queued DATA reservation charged"
    );

    drop(admission);
    assert_eq!(session_budget.session_used(), 16);
    assert_eq!(session_budget.daemon_used(), 16);

    if drop_receiver {
        drop(peer_rx);
    } else {
        assert_eq!(
            peer_rx.try_recv().expect("queued DATA frame").opcode(),
            FrameOpcode::Data
        );
    }
    wait_session_used(
        &session_budget,
        0,
        "receiver dequeue or drop releases the timeout-held reservation",
    )
    .await;
    assert_eq!(session_budget.daemon_used(), 0);
    drop(transport_in_tx);
}

#[tokio::test]
async fn teardown_flush_timeout_keeps_queued_reservation_until_dequeue() {
    run_teardown_flush_timeout_reservation_retention(false).await;
}

#[tokio::test]
async fn teardown_flush_timeout_keeps_queued_reservation_until_drop() {
    run_teardown_flush_timeout_reservation_retention(true).await;
}

#[tokio::test]
async fn high_water_drains_bounded_inbound_queue_and_replenishes_after_tcp_writes() {
    let config = StreamConfig::default();
    let chunk = 16 * 1024usize;
    assert_eq!(config.initial_receive_window, INITIAL_RECEIVE_WINDOW);
    // Small duplex buffer stalls the TCP writer while the peer sends four
    // 16 KiB frames (the full 64 KiB initial receive credit).
    let (mut fwd, client_io) = spawn_single_with_duplex(config, 1024, 8).await;
    let (mut client_read, _client_write) = tokio::io::split(client_io);
    for _ in 0..4 {
        fwd.peer_tx
            .send(Frame::Data(vec![0xAB; chunk]))
            .await
            .expect("send inbound DATA");
    }

    // All four frames exceed high water but fit exactly in the advertised
    // receive window, so they are drained into the bounded pending queue
    // instead of staying in the transport channel behind control frames.
    wait_sender_capacity(&fwd.peer_tx, 8, "full receive window drained").await;
    expect_no_frame(&mut fwd.peer_rx, Duration::from_millis(80)).await;

    // Draining TCP lets each chunk complete and return its exact credit.
    let mut written = 0usize;
    for _ in 0..4 {
        let mut buf = vec![0u8; chunk];
        client_read
            .read_exact(&mut buf)
            .await
            .expect("drain tcp frame");
        assert!(buf.iter().all(|byte| *byte == 0xAB));
        written += chunk;
    }
    assert_eq!(written, 4 * chunk);
    let mut credited = 0u32;
    while credited < written as u32 {
        match recv_frame(&mut fwd.peer_rx).await {
            Frame::WindowUpdate { increment } => credited += increment,
            other => panic!("unexpected frame while draining inbound data: {other:?}"),
        }
    }
    assert_eq!(credited, written as u32);

    fwd.cancel.cancel();
    let result = tokio::time::timeout(Duration::from_secs(2), fwd.handle)
        .await
        .expect("cancelled forwarder timed out")
        .expect("forwarder task panicked");
    assert!(matches!(result, Err(ForwardError::Cancelled)));
}

#[tokio::test]
async fn peer_reset_is_observed_after_high_water_without_fin() {
    let config = StreamConfig {
        initial_receive_window: 16,
        max_data_payload: 4,
        ..StreamConfig::default()
    };
    let (fwd, _client_io) = spawn_single_with_duplex(config, 2, 8).await;
    for _ in 0..4 {
        fwd.peer_tx
            .send(Frame::Data(vec![0x5a; 4]))
            .await
            .expect("send inbound DATA");
    }
    fwd.peer_tx
        .send(Frame::Reset(CloseCode::Limit))
        .await
        .expect("send inbound RESET");
    let result = tokio::time::timeout(Duration::from_secs(2), fwd.handle)
        .await
        .expect("forwarder timed out with blocked write and RESET behind DATA")
        .expect("forwarder task panicked");
    assert!(matches!(result, Err(ForwardError::Reset(CloseCode::Limit))));
}

#[tokio::test]
async fn window_update_is_observed_while_reads_paused_unblocks_reverse_direction() {
    let config = StreamConfig {
        initial_receive_window: 16,
        max_data_payload: 4,
        ..StreamConfig::default()
    };
    let (mut fwd, client_io) = spawn_single_with_duplex(config, 2, 16).await;
    let (_client_read, mut client_write) = tokio::io::split(client_io);
    client_write
        .write_all(&[0x77; 16])
        .await
        .expect("write initial local data");
    let mut sent = 0usize;
    while sent < 16 {
        match recv_frame(&mut fwd.peer_rx).await {
            Frame::Data(data) => sent += data.len(),
            other => panic!("unexpected frame before credit exhaustion: {other:?}"),
        }
    }
    let writer = tokio::spawn(async move {
        client_write
            .write_all(&[0x77; 4])
            .await
            .expect("write blocked local data");
        client_write
            .shutdown()
            .await
            .expect("shutdown blocked local write");
    });

    // Fill the inbound receive window past high water while the unread duplex
    // target blocks the TCP writer.
    for _ in 0..4 {
        fwd.peer_tx
            .send(Frame::Data(vec![0x33; 4]))
            .await
            .expect("send inbound DATA");
    }
    wait_sender_capacity(&fwd.peer_tx, 16, "inbound frames drained").await;

    // The reverse direction needs this WINDOW_UPDATE behind the queued DATA.
    fwd.peer_tx
        .send(Frame::WindowUpdate { increment: 4 })
        .await
        .expect("send reverse WINDOW_UPDATE");

    let mut remaining = Vec::new();
    let mut saw_fin = false;
    tokio::time::timeout(Duration::from_secs(2), async {
        while !saw_fin {
            match fwd.peer_rx.recv().await.expect("transport channel closed") {
                Frame::Data(data) => remaining.extend_from_slice(&data),
                Frame::Fin => saw_fin = true,
                Frame::WindowUpdate { .. } => {}
                other => panic!("unexpected reverse frame: {other:?}"),
            }
        }
    })
    .await
    .expect("reverse direction did not make progress");
    assert_eq!(remaining, vec![0x77; 4]);

    tokio::time::timeout(Duration::from_secs(2), writer)
        .await
        .expect("local writer timed out")
        .expect("local writer panicked");
    fwd.cancel.cancel();
    let result = tokio::time::timeout(Duration::from_secs(2), fwd.handle)
        .await
        .expect("cancelled forwarder timed out")
        .expect("forwarder task panicked");
    assert!(matches!(result, Err(ForwardError::Cancelled)));
}
