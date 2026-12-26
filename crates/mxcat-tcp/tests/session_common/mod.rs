// SPDX-FileCopyrightText: 2026 mxcat contributors
// SPDX-License-Identifier: MPL-2.0

//! Shared loopback-only helpers for session integration tests.

#![allow(dead_code)]

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use mxcat_core::model::{PeerApproval, PeerVerification};
use mxcat_core::{
    Admission, AuthorizationMethod, AuthorizedSession, DeviceId, DeviceV1Authorizer, Generation,
    ListenerPolicy, SessionAuthorizer, SessionId, StreamPermit, VerifiedPeer,
    VerifiedSessionContext,
};
use mxcat_protocol::codec::Frame;
use mxcat_tcp::{
    BoxFuture, EffectiveBind, EndpointSelectors, InterfaceLookup, OsTargetResolver, PinnedTarget,
    SessionExpiry, StreamChannel, StreamTransport, TargetPinConfig, TcpResult, TransportError,
    parse_allow_from, parse_bind_endpoint, parse_target_endpoint, prepare_bind,
    resolve_connect_bind,
};
use tokio::sync::{Mutex as AsyncMutex, mpsc};
use tokio_util::sync::CancellationToken;

pub struct TestLookup {
    addresses: Mutex<Vec<IpAddr>>,
    interfaces: Mutex<HashMap<String, Vec<IpAddr>>>,
    failing: AtomicBool,
}

impl TestLookup {
    pub fn loopback() -> Self {
        let lookup = Self::with_addresses(&["127.0.0.1"]);
        lookup.set_interface("lo", &["127.0.0.1"]);
        lookup
    }

    pub fn with_addresses(addresses: &[&str]) -> Self {
        Self {
            addresses: Mutex::new(
                addresses
                    .iter()
                    .map(|value| value.parse().expect("valid test IP"))
                    .collect(),
            ),
            interfaces: Mutex::new(HashMap::new()),
            failing: AtomicBool::new(false),
        }
    }

    pub fn set_addresses(&self, addresses: &[&str]) {
        *self.addresses.lock().expect("test lookup mutex poisoned") = addresses
            .iter()
            .map(|value| value.parse().expect("valid test IP"))
            .collect();
    }

    pub fn set_interface(&self, interface: &str, addresses: &[&str]) {
        self.interfaces
            .lock()
            .expect("test lookup interfaces mutex poisoned")
            .insert(
                interface.to_owned(),
                addresses
                    .iter()
                    .map(|value| value.parse().expect("valid test IP"))
                    .collect(),
            );
    }

    pub fn set_present(&self, present: bool) {
        let addresses: &[&str] = if present { &["127.0.0.1"] } else { &[] };
        self.set_addresses(addresses);
        self.set_interface("lo", addresses);
    }

    pub fn set_failing(&self, failing: bool) {
        self.failing.store(failing, Ordering::SeqCst);
    }
}

impl InterfaceLookup for TestLookup {
    fn interface_addresses(&self, interface: &str) -> TcpResult<Vec<IpAddr>> {
        if self.failing.load(Ordering::SeqCst) {
            return Err(mxcat_tcp::TcpError::BindAddressRequired(
                "test lookup failure".to_owned(),
            ));
        }
        Ok(self
            .interfaces
            .lock()
            .expect("test lookup interfaces mutex poisoned")
            .get(interface)
            .cloned()
            .unwrap_or_default())
    }

    fn local_addresses(&self) -> TcpResult<Vec<IpAddr>> {
        if self.failing.load(Ordering::SeqCst) {
            return Err(mxcat_tcp::TcpError::BindNotLocal(
                "test lookup failure".to_owned(),
            ));
        }
        Ok(self
            .addresses
            .lock()
            .expect("test lookup mutex poisoned")
            .clone())
    }
}

pub struct ToggleExpiry {
    expired: AtomicBool,
}

impl ToggleExpiry {
    pub fn new() -> Arc<Self> {
        Arc::new(Self {
            expired: AtomicBool::new(false),
        })
    }

    pub fn expire(&self) {
        self.expired.store(true, Ordering::SeqCst);
    }
}

impl SessionExpiry for ToggleExpiry {
    fn is_expired(&self) -> bool {
        self.expired.load(Ordering::SeqCst)
    }
}

pub fn loopback_bind(port: u16) -> EffectiveBind {
    let lookup = TestLookup::loopback();
    let bind = parse_bind_endpoint(&format!("127.0.0.1:{port}")).expect("loopback bind spec");
    prepare_bind(&bind, &[], None, &lookup).expect("loopback effective bind")
}

pub fn loopback_interface_bind(port: u16) -> EffectiveBind {
    let lookup = TestLookup::loopback();
    let port_text = port.to_string();
    let bind = resolve_connect_bind(&EndpointSelectors::connect(
        None,
        Some("lo"),
        Some(&port_text),
    ))
    .expect("loopback interface bind spec");
    prepare_bind(&bind, &[], None, &lookup).expect("loopback interface effective bind")
}

pub fn restricted_bind_denying_loopback() -> EffectiveBind {
    let lookup = TestLookup::with_addresses(&["192.168.50.10"]);
    let allow = parse_allow_from(["192.168.50.21/32"]).expect("allow-from prefix");
    let bind = parse_bind_endpoint("192.168.50.10:40000").expect("private bind spec");
    prepare_bind(&bind, &allow, None, &lookup).expect("restricted effective bind")
}

pub fn authorized_session(
    seed: u8,
    generation_value: u64,
) -> (AuthorizedSession, StreamPermit, Generation) {
    let generation = Generation::new(generation_value).expect("nonzero generation");
    let session_id = SessionId::from_bytes([seed; 16]);
    let device = DeviceId::new("device-a").expect("valid device id");
    let peer = VerifiedPeer::trusted(device, "sha256:0123456789abcdef").expect("trusted test peer");
    let mut policy = ListenerPolicy::device_v1();
    policy.approve_peer(peer.device_id().clone(), peer.key_fingerprint());
    let mut authorizer = DeviceV1Authorizer::new(policy).expect("valid listener policy");
    let context = VerifiedSessionContext::new(
        session_id.clone(),
        generation,
        peer,
        true,
        AuthorizationMethod::DeviceV1,
    )
    .expect("valid verified session context");
    match authorizer.begin(context) {
        Admission::Granted(session) => {
            let permit = session
                .permit_stream(&session_id, generation)
                .expect("stream permit");
            (session, permit, generation)
        }
        other => panic!("expected granted admission, got {other:?}"),
    }
}

pub fn trusted_peer(name: &str) -> VerifiedPeer {
    let device = DeviceId::new(name).expect("valid device id");
    VerifiedPeer::trusted(device, "sha256:0123456789abcdef").expect("trusted peer")
}

pub fn denied_peer() -> VerifiedPeer {
    let device = DeviceId::new("device-denied").expect("valid device id");
    VerifiedPeer::from_adapter(
        device,
        "sha256:0123456789abcdef",
        PeerVerification::Verified,
        PeerApproval::Unapproved,
    )
    .expect("denied peer")
}

pub fn pin_literal_target(
    addr: SocketAddr,
    generation: Generation,
    budget: Duration,
) -> PinnedTarget {
    let endpoint = parse_target_endpoint(&addr.to_string()).expect("literal target endpoint");
    let config = TargetPinConfig::new()
        .with_connect_budget(budget)
        .expect("positive connect budget");
    PinnedTarget::resolve(&endpoint, &OsTargetResolver, generation, &config)
        .expect("pinned literal target")
}

pub fn hash_bytes(bytes: &[u8]) -> (u64, u64) {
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

pub fn pseudo_random(len: usize, mut state: u64) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(len);
    for _ in 0..len {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        bytes.push(((state >> 24) & 0xff) as u8);
    }
    bytes
}

pub async fn wait_for(what: &str, timeout: Duration, mut condition: impl FnMut() -> bool) {
    let deadline = tokio::time::Instant::now() + timeout;
    loop {
        if condition() {
            return;
        }
        if tokio::time::Instant::now() >= deadline {
            panic!("timed out waiting for {what}");
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
}

pub fn loopback_addr(port: u16) -> SocketAddr {
    SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port)
}

#[cfg(any(target_os = "linux", target_os = "android"))]
pub fn full_backlog_listener() -> (std::net::TcpListener, SocketAddr) {
    use std::os::fd::{AsRawFd, OwnedFd};

    use nix::sys::socket::{
        AddressFamily, Backlog, SockFlag, SockType, SockaddrIn, bind, getsockname, listen, socket,
    };

    let fd: OwnedFd = socket(
        AddressFamily::Inet,
        SockType::Stream,
        SockFlag::empty(),
        None,
    )
    .expect("socket");
    bind(fd.as_raw_fd(), &SockaddrIn::new(127, 0, 0, 1, 0)).expect("bind");
    listen(&fd, Backlog::new(0).expect("zero backlog")).expect("listen");
    let assigned: SockaddrIn = getsockname(fd.as_raw_fd()).expect("getsockname");
    let listener = std::net::TcpListener::from(fd);
    (
        listener,
        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), assigned.port()),
    )
}

/// Test-side transport paired with a listener session for raw OPEN/credit and
/// duplicate-stream checks. Only listener acceptance is supported.
pub struct ManualTransport {
    inbox_tx: mpsc::Sender<ManualInboxItem>,
    inbox_rx: AsyncMutex<mpsc::Receiver<ManualInboxItem>>,
    closed: CancellationToken,
    frame_capacity: usize,
}

enum ManualInboxItem {
    Channel(StreamChannel),
    Error(TransportError),
}

impl ManualTransport {
    pub fn new() -> Self {
        let (inbox_tx, inbox_rx) = mpsc::channel(8);
        Self {
            inbox_tx,
            inbox_rx: AsyncMutex::new(inbox_rx),
            closed: CancellationToken::new(),
            frame_capacity: 64,
        }
    }

    /// Inject a channel with an arbitrary id and label into the listener.
    pub fn connect_peer(&self, id: u64, label: String) -> StreamChannel {
        let (a_tx, a_rx) = mpsc::channel(self.frame_capacity);
        let (b_tx, b_rx) = mpsc::channel(self.frame_capacity);
        let listener_channel =
            StreamChannel::new(id, label.clone(), b_tx, a_rx, self.closed.child_token());
        self.inbox_tx
            .try_send(ManualInboxItem::Channel(listener_channel))
            .expect("manual transport inbox has capacity");
        StreamChannel::new(id, label, a_tx, b_rx, self.closed.child_token())
    }

    /// Inject a per-channel accept error into the listener.
    pub fn inject_error(&self, error: TransportError) {
        self.inbox_tx
            .try_send(ManualInboxItem::Error(error))
            .expect("manual transport inbox has capacity");
    }
}

impl StreamTransport for ManualTransport {
    fn open_stream<'a>(&'a self, _id: u64) -> BoxFuture<'a, Result<StreamChannel, TransportError>> {
        Box::pin(async move {
            Err(TransportError::Io(
                "manual transport only accepts incoming channels".to_owned(),
            ))
        })
    }

    fn accept_stream<'a>(&'a self) -> BoxFuture<'a, Result<Option<StreamChannel>, TransportError>> {
        Box::pin(async move {
            let mut inbox = self.inbox_rx.lock().await;
            tokio::select! {
                biased;
                () = self.closed.cancelled() => Err(TransportError::Closed),
                received = inbox.recv() => match received {
                    Some(ManualInboxItem::Channel(channel)) => Ok(Some(channel)),
                    Some(ManualInboxItem::Error(error)) => Err(error),
                    None => Ok(None),
                },
            }
        })
    }

    fn close<'a>(&'a self) -> BoxFuture<'a, ()> {
        Box::pin(async move {
            self.closed.cancel();
        })
    }
}

pub fn open_frame(credit: u32) -> Frame {
    Frame::Open {
        receive_credit: credit,
    }
}

pub fn open_ok(credit: u32) -> Frame {
    Frame::OpenOk {
        receive_credit: credit,
    }
}
