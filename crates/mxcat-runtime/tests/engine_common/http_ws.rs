// SPDX-FileCopyrightText: 2026 mxcat contributors
// SPDX-License-Identifier: MPL-2.0

//! Deterministic loopback HTTP/WebSocket target fixture for runtime tests.
//!
//! Serves a small set of static assets, one gated chunked streaming response
//! and a minimal RFC 6455 WebSocket text echo endpoint. No external network
//! or browser is used; all sockets bind to IPv4 loopback.

use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;
use tokio::task::{JoinHandle, JoinSet};

/// Chunk payloads sent progressively by `GET /stream`.
pub const STREAM_CHUNKS: [&str; 3] = [
    "data: update-1\n\n",
    "data: update-2\n\n",
    "data: update-3\n\n",
];

/// Static assets served by the fixture: `(path, content-type, body)`.
pub const ASSETS: [(&str, &str, &[u8]); 4] = [
    ("/index.html", "text/plain; charset=utf-8", b"mxcat-ok\n"),
    (
        "/app.js",
        "application/javascript",
        b"console.log('mxcat-stream');\n",
    ),
    (
        "/asset.txt",
        "text/plain; charset=utf-8",
        b"asset-body-streamed\n",
    ),
    ("/binary.bin", "application/octet-stream", &BINARY_ASSET),
];

const BINARY_ASSET: [u8; 256] = binary_pattern();

const fn binary_pattern() -> [u8; 256] {
    let mut bytes = [0u8; 256];
    let mut index = 0usize;
    while index < bytes.len() {
        bytes[index] = index as u8;
        index += 1;
    }
    bytes
}

/// Release gate for the chunked `/stream` response.
///
/// The fixture sends the headers and the first chunk, then waits until the
/// test releases the gate before writing the remaining chunks and the
/// terminal zero-length chunk.
#[derive(Clone)]
pub struct StreamGate {
    tx: Arc<watch::Sender<bool>>,
}

impl StreamGate {
    /// Create a closed gate.
    pub fn new() -> Self {
        let (tx, _rx) = watch::channel(false);
        Self { tx: Arc::new(tx) }
    }

    /// Allow the streaming response to complete.
    pub fn release(&self) {
        self.tx.send_replace(true);
    }

    /// Whether the gate has been released.
    pub fn is_released(&self) -> bool {
        *self.tx.borrow()
    }

    /// Wait until the gate is released.
    pub async fn wait(&self) {
        let mut rx = self.tx.subscribe();
        let _ = rx.wait_for(|released| *released).await;
    }
}

impl Default for StreamGate {
    fn default() -> Self {
        Self::new()
    }
}

/// Observable fixture counters used by assertions.
#[derive(Default)]
pub struct FixtureStats {
    /// Completed non-stream HTTP requests.
    pub http_requests: AtomicUsize,
    /// Requests received on `/stream`.
    pub stream_requests: AtomicUsize,
    /// Chunked streaming responses that wrote the terminal chunk and finished.
    pub streams_finished: AtomicUsize,
    /// Accepted WebSocket upgrade handshakes.
    pub websocket_upgrades: AtomicUsize,
    /// Valid masked client frames processed.
    pub websocket_frames_received: AtomicUsize,
    /// Client frames observed without the mandatory RFC 6455 mask bit.
    pub unmasked_client_frames: AtomicUsize,
}

/// Running HTTP/WebSocket loopback fixture.
pub struct HttpWsFixture {
    /// Bound loopback target address.
    pub addr: SocketAddr,
    /// Fixture counters.
    pub stats: Arc<FixtureStats>,
    /// Gate controlling `/stream` completion.
    pub gate: StreamGate,
    task: JoinHandle<()>,
}

impl HttpWsFixture {
    /// Bind an IPv4 loopback port and start serving.
    pub async fn start(gate: StreamGate) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind web fixture listener");
        let addr = listener.local_addr().expect("web fixture local addr");
        let stats = Arc::new(FixtureStats::default());
        let task_stats = Arc::clone(&stats);
        let task_gate = gate.clone();
        let task = tokio::spawn(async move {
            let mut connections = JoinSet::new();
            loop {
                tokio::select! {
                    biased;
                    accepted = listener.accept() => {
                        let Ok((stream, _)) = accepted else { break; };
                        let stats = Arc::clone(&task_stats);
                        let gate = task_gate.clone();
                        connections.spawn(async move {
                            if let Err(error) = handle_connection(stream, gate, stats).await {
                                eprintln!("http/ws fixture connection error: {error}");
                            }
                        });
                    }
                    Some(_) = connections.join_next(), if !connections.is_empty() => {}
                }
            }
            connections.abort_all();
        });
        Self {
            addr,
            stats,
            gate,
            task,
        }
    }

    /// Stop the accept loop and abort fixture connection tasks.
    pub async fn shutdown(self) {
        self.task.abort();
        let _ = self.task.await;
    }
}

struct HttpRequest {
    method: String,
    path: String,
    headers: Vec<(String, String)>,
}

fn header<'a>(headers: &'a [(String, String)], name: &str) -> Option<&'a str> {
    headers
        .iter()
        .find(|(key, _)| key == name)
        .map(|(_, value)| value.as_str())
}

async fn read_http_request(stream: &mut TcpStream) -> io::Result<HttpRequest> {
    const MAX_HEADER_BYTES: usize = 64 * 1024;
    let mut buffer = Vec::new();
    let mut chunk = [0u8; 1024];
    loop {
        let count = stream.read(&mut chunk).await?;
        if count == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "connection closed before HTTP header completed",
            ));
        }
        buffer.extend_from_slice(&chunk[..count]);
        if buffer.windows(4).any(|window| window == b"\r\n\r\n") {
            break;
        }
        if buffer.len() > MAX_HEADER_BYTES {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "HTTP header exceeds fixture limit",
            ));
        }
    }
    let end = buffer
        .windows(4)
        .position(|window| window == b"\r\n\r\n")
        .expect("header terminator present")
        + 4;
    let text = String::from_utf8_lossy(&buffer[..end]);
    let mut lines = text.split("\r\n");
    let request_line = lines
        .next()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "missing request line"))?;
    let mut parts = request_line.split_whitespace();
    let method = parts
        .next()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "missing method"))?
        .to_owned();
    let path = parts
        .next()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "missing path"))?
        .to_owned();
    let mut headers = Vec::new();
    for line in lines {
        if line.is_empty() {
            break;
        }
        if let Some((name, value)) = line.split_once(':') {
            headers.push((name.trim().to_ascii_lowercase(), value.trim().to_owned()));
        }
    }
    Ok(HttpRequest {
        method,
        path,
        headers,
    })
}

async fn handle_connection(
    mut stream: TcpStream,
    gate: StreamGate,
    stats: Arc<FixtureStats>,
) -> io::Result<()> {
    stream.set_nodelay(true)?;
    let request = read_http_request(&mut stream).await?;
    if request.method != "GET" {
        write_status(
            &mut stream,
            405,
            "Method Not Allowed",
            "method not allowed\n",
        )
        .await?;
        return Ok(());
    }
    if header(&request.headers, "upgrade")
        .is_some_and(|value| value.eq_ignore_ascii_case("websocket"))
    {
        return handle_websocket(stream, &request, &stats).await;
    }
    if request.path == "/stream" {
        return serve_stream(stream, gate, &stats).await;
    }
    if let Some((_, content_type, body)) = ASSETS
        .iter()
        .find(|(path, _, _)| *path == request.path.as_str())
    {
        stats.http_requests.fetch_add(1, Ordering::SeqCst);
        return serve_asset(stream, content_type, body).await;
    }
    write_status(&mut stream, 404, "Not Found", "not found\n").await
}

async fn write_status(
    stream: &mut TcpStream,
    code: u16,
    reason: &str,
    body: &str,
) -> io::Result<()> {
    let response = format!(
        "HTTP/1.1 {code} {reason}\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    stream.write_all(response.as_bytes()).await?;
    stream.shutdown().await
}

async fn serve_asset(stream: TcpStream, content_type: &str, body: &[u8]) -> io::Result<()> {
    let mut stream = stream;
    let headers = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    stream.write_all(headers.as_bytes()).await?;
    stream.write_all(body).await?;
    stream.shutdown().await
}

async fn write_chunk(stream: &mut TcpStream, payload: &str) -> io::Result<()> {
    let header = format!("{:x}\r\n", payload.len());
    stream.write_all(header.as_bytes()).await?;
    stream.write_all(payload.as_bytes()).await?;
    stream.write_all(b"\r\n").await
}

async fn serve_stream(
    mut stream: TcpStream,
    gate: StreamGate,
    stats: &FixtureStats,
) -> io::Result<()> {
    stats.stream_requests.fetch_add(1, Ordering::SeqCst);
    stream
        .write_all(
            b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nCache-Control: no-cache\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n",
        )
        .await?;
    write_chunk(&mut stream, STREAM_CHUNKS[0]).await?;
    gate.wait().await;
    write_chunk(&mut stream, STREAM_CHUNKS[1]).await?;
    write_chunk(&mut stream, STREAM_CHUNKS[2]).await?;
    stream.write_all(b"0\r\n\r\n").await?;
    stats.streams_finished.fetch_add(1, Ordering::SeqCst);
    stream.shutdown().await?;
    Ok(())
}

async fn handle_websocket(
    mut stream: TcpStream,
    request: &HttpRequest,
    stats: &FixtureStats,
) -> io::Result<()> {
    let connection_ok = header(&request.headers, "connection").is_some_and(|value| {
        value
            .split(',')
            .any(|token| token.trim().eq_ignore_ascii_case("upgrade"))
    });
    let version_ok =
        header(&request.headers, "sec-websocket-version").is_some_and(|value| value.trim() == "13");
    let key = header(&request.headers, "sec-websocket-key")
        .map(str::trim)
        .filter(|value| !value.is_empty());
    let Some(key) = key else {
        write_status(&mut stream, 400, "Bad Request", "missing websocket key\n").await?;
        return Ok(());
    };
    if !connection_ok || !version_ok {
        write_status(
            &mut stream,
            400,
            "Bad Request",
            "invalid websocket handshake\n",
        )
        .await?;
        return Ok(());
    }
    stats.websocket_upgrades.fetch_add(1, Ordering::SeqCst);
    let accept = websocket_accept(key);
    let response = format!(
        "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {accept}\r\n\r\n"
    );
    stream.write_all(response.as_bytes()).await?;
    loop {
        let Some((opcode, payload, masked)) = read_client_frame(&mut stream).await? else {
            return Ok(());
        };
        if !masked {
            stats.unmasked_client_frames.fetch_add(1, Ordering::SeqCst);
            send_frame(&mut stream, 0x8, &[0x03, 0xEA]).await?;
            let _ = stream.shutdown().await;
            return Ok(());
        }
        stats
            .websocket_frames_received
            .fetch_add(1, Ordering::SeqCst);
        match opcode {
            0x1 => send_frame(&mut stream, 0x1, &payload).await?,
            0x8 => {
                send_frame(&mut stream, 0x8, &payload).await?;
                let _ = stream.shutdown().await;
                return Ok(());
            }
            0x9 => send_frame(&mut stream, 0xA, &payload).await?,
            0xA => {}
            _ => {
                send_frame(&mut stream, 0x8, &[0x03, 0xEB]).await?;
                let _ = stream.shutdown().await;
                return Ok(());
            }
        }
    }
}

const MAX_WS_PAYLOAD: usize = 1024 * 1024;

async fn read_client_frame(stream: &mut TcpStream) -> io::Result<Option<(u8, Vec<u8>, bool)>> {
    let mut head = [0u8; 2];
    match stream.read_exact(&mut head).await {
        Ok(_) => {}
        Err(error) if error.kind() == io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(error) => return Err(error),
    }
    let fin = head[0] & 0x80 != 0;
    if head[0] & 0x70 != 0 || !fin {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "unsupported client WebSocket frame flags",
        ));
    }
    let opcode = head[0] & 0x0F;
    let masked = head[1] & 0x80 != 0;
    let payload_len = match head[1] & 0x7F {
        len @ 0..=125 => usize::from(len),
        126 => {
            let mut bytes = [0u8; 2];
            stream.read_exact(&mut bytes).await?;
            usize::from(u16::from_be_bytes(bytes))
        }
        127 => {
            let mut bytes = [0u8; 8];
            stream.read_exact(&mut bytes).await?;
            let len = u64::from_be_bytes(bytes);
            usize::try_from(len)
                .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "frame too large"))?
        }
        _ => unreachable!("7-bit length field is at most 127"),
    };
    if payload_len > MAX_WS_PAYLOAD {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "client frame exceeds fixture limit",
        ));
    }
    let mask = if masked {
        let mut key = [0u8; 4];
        stream.read_exact(&mut key).await?;
        Some(key)
    } else {
        None
    };
    let mut payload = vec![0u8; payload_len];
    stream.read_exact(&mut payload).await?;
    if let Some(key) = mask {
        for (index, byte) in payload.iter_mut().enumerate() {
            *byte ^= key[index % 4];
        }
    }
    Ok(Some((opcode, payload, masked)))
}

async fn send_frame(stream: &mut TcpStream, opcode: u8, payload: &[u8]) -> io::Result<()> {
    let mut header = Vec::with_capacity(10);
    header.push(0x80 | (opcode & 0x0F));
    if payload.len() <= 125 {
        header.push(u8::try_from(payload.len()).expect("short frame length fits u8"));
    } else if payload.len() <= usize::from(u16::MAX) {
        header.push(126);
        header.extend_from_slice(
            &u16::try_from(payload.len())
                .expect("medium frame length fits u16")
                .to_be_bytes(),
        );
    } else {
        header.push(127);
        header.extend_from_slice(
            &u64::try_from(payload.len())
                .expect("frame length fits u64")
                .to_be_bytes(),
        );
    }
    stream.write_all(&header).await?;
    stream.write_all(payload).await
}

/// Compute the RFC 6455 `Sec-WebSocket-Accept` value for a client key.
pub fn websocket_accept(key: &str) -> String {
    let combined = format!("{key}258EAFA5-E914-47DA-95CA-C5AB0DC85B11");
    base64_encode(&sha1(combined.as_bytes()))
}

/// Standard base64 encoding with `=` padding.
pub fn base64_encode(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let first = u32::from(chunk[0]);
        let second = chunk.get(1).copied().map(u32::from).unwrap_or(0);
        let third = chunk.get(2).copied().map(u32::from).unwrap_or(0);
        let triple = (first << 16) | (second << 8) | third;
        for shift in [18u32, 12] {
            let index = usize::try_from((triple >> shift) & 63).expect("6-bit index");
            out.push(char::from(TABLE[index]));
        }
        if chunk.len() > 1 {
            let index = usize::try_from((triple >> 6) & 63).expect("6-bit index");
            out.push(char::from(TABLE[index]));
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            let index = usize::try_from(triple & 63).expect("6-bit index");
            out.push(char::from(TABLE[index]));
        } else {
            out.push('=');
        }
    }
    out
}

/// SHA-1 digest used by the WebSocket handshake.
pub fn sha1(input: &[u8]) -> [u8; 20] {
    let mut state: [u32; 5] = [
        0x6745_2301,
        0xEFCD_AB89,
        0x98BA_DCFE,
        0x1032_5476,
        0xC3D2_E1F0,
    ];
    let bit_len = u64::try_from(input.len())
        .expect("input length fits u64")
        .wrapping_mul(8);
    let mut message = input.to_vec();
    message.push(0x80);
    while (message.len() & 63) != 56 {
        message.push(0);
    }
    message.extend_from_slice(&bit_len.to_be_bytes());
    for chunk in message.as_chunks::<64>().0 {
        let mut words = [0u32; 80];
        for (index, word) in chunk.as_chunks::<4>().0.iter().enumerate() {
            words[index] = u32::from_be_bytes(*word);
        }
        for index in 16..80 {
            words[index] =
                (words[index - 3] ^ words[index - 8] ^ words[index - 14] ^ words[index - 16])
                    .rotate_left(1);
        }
        let mut a = state[0];
        let mut b = state[1];
        let mut c = state[2];
        let mut d = state[3];
        let mut e = state[4];
        for (index, &word) in words.iter().enumerate() {
            let (mixed, constant) = match index {
                0..=19 => ((b & c) | ((!b) & d), 0x5A82_7999_u32),
                20..=39 => (b ^ c ^ d, 0x6ED9_EBA1_u32),
                40..=59 => ((b & c) | (b & d) | (c & d), 0x8F1B_BCDC_u32),
                _ => (b ^ c ^ d, 0xCA62_C1D6_u32),
            };
            let temp = a
                .rotate_left(5)
                .wrapping_add(mixed)
                .wrapping_add(e)
                .wrapping_add(constant)
                .wrapping_add(word);
            e = d;
            d = c;
            c = b.rotate_left(30);
            b = a;
            a = temp;
        }
        state[0] = state[0].wrapping_add(a);
        state[1] = state[1].wrapping_add(b);
        state[2] = state[2].wrapping_add(c);
        state[3] = state[3].wrapping_add(d);
        state[4] = state[4].wrapping_add(e);
    }
    let mut digest = [0u8; 20];
    for (chunk, word) in digest.as_chunks_mut::<4>().0.iter_mut().zip(state) {
        *chunk = word.to_be_bytes();
    }
    digest
}
