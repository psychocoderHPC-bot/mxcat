// SPDX-FileCopyrightText: 2026 mxcat contributors
// SPDX-License-Identifier: MPL-2.0

//! Authorization-gated TCP dial coverage for C05, C06 and the listener stream
//! open contract. All target and peer traffic stays on loopback.

#![forbid(unsafe_code)]

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use mxcat_core::model::{PeerApproval, PeerVerification};
use mxcat_core::{
    Admission, AuthorizationMethod, AuthorizedSession, ChallengeHandle, ChallengeId, DenialCode,
    DeviceId, DeviceV1Authorizer, DurationMs, Generation, ListenerPolicy, Port, SessionAuthorizer,
    SessionId, StreamPermit, VerifiedPeer, VerifiedSessionContext,
};
use mxcat_tcp::{
    DialContext, EffectiveBind, InterfaceLookup, OpenErrCode, PinnedConnectPlan, PinnedTarget,
    SourceDecision, TargetPinConfig, TargetResolver, TcpResult, dial_pinned_target,
    dial_pinned_target_at, parse_bind_endpoint, parse_target_endpoint, prepare_bind,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio_util::sync::CancellationToken;

struct MockResolver {
    answers: Mutex<Vec<IpAddr>>,
    calls: AtomicUsize,
}

impl MockResolver {
    fn new(answers: &[&str]) -> Self {
        Self {
            answers: Mutex::new(
                answers
                    .iter()
                    .map(|value| value.parse().expect("valid test IP"))
                    .collect(),
            ),
            calls: AtomicUsize::new(0),
        }
    }

    fn set(&self, answers: &[&str]) {
        *self.answers.lock().expect("mock resolver lock") = answers
            .iter()
            .map(|value| value.parse().expect("valid test IP"))
            .collect();
    }

    fn calls(&self) -> usize {
        self.calls.load(Ordering::SeqCst)
    }
}

impl TargetResolver for MockResolver {
    fn resolve(&self, _host: &str, _port: Port) -> TcpResult<Vec<IpAddr>> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        Ok(self.answers.lock().expect("mock resolver lock").clone())
    }
}

struct LocalLookup;

impl InterfaceLookup for LocalLookup {
    fn interface_addresses(&self, _interface: &str) -> TcpResult<Vec<IpAddr>> {
        Ok(vec![IpAddr::V4(Ipv4Addr::LOCALHOST)])
    }

    fn local_addresses(&self) -> TcpResult<Vec<IpAddr>> {
        Ok(vec![IpAddr::V4(Ipv4Addr::LOCALHOST)])
    }
}

struct Fixture {
    session: AuthorizedSession,
    permit: StreamPermit,
    bind: EffectiveBind,
    generation: Generation,
}

fn sid(seed: u8) -> SessionId {
    SessionId::from_bytes([seed; 16])
}

fn generation(value: u64) -> Generation {
    Generation::new(value).expect("nonzero generation")
}

fn device_id(name: &str) -> DeviceId {
    DeviceId::new(name).expect("valid device id")
}

fn trusted_peer(name: &str) -> VerifiedPeer {
    VerifiedPeer::trusted(device_id(name), "sha256:0123456789abcdef").expect("valid peer")
}

fn authorizer_for(name: &str) -> DeviceV1Authorizer {
    let mut policy = ListenerPolicy::device_v1();
    policy.approve_peer(device_id(name), "sha256:0123456789abcdef");
    DeviceV1Authorizer::new(policy).expect("valid listener policy")
}

fn grant(
    authorizer: &mut DeviceV1Authorizer,
    session_id: SessionId,
    generation: Generation,
    peer: VerifiedPeer,
) -> AuthorizedSession {
    let context = VerifiedSessionContext::new(
        session_id,
        generation,
        peer,
        true,
        AuthorizationMethod::DeviceV1,
    )
    .expect("valid session context");
    match authorizer.begin(context) {
        Admission::Granted(session) => session,
        other => panic!("expected granted admission, got {other:?}"),
    }
}

fn assert_denied(admission: Admission, expected: DenialCode) {
    match admission {
        Admission::Denied(code) => assert_eq!(code, expected),
        Admission::Granted(session) => panic!("unexpected grant: {session}"),
        Admission::Pending(handle) => panic!("unexpected pending: {handle}"),
    }
}

fn loopback_bind() -> EffectiveBind {
    let bind = parse_bind_endpoint("127.0.0.1:40000").expect("valid loopback bind");
    prepare_bind(&bind, &[], None, &LocalLookup).expect("prepared loopback bind")
}

fn fixture() -> Fixture {
    let generation = generation(1);
    let session_id = sid(1);
    let mut authorizer = authorizer_for("device-a");
    let session = grant(
        &mut authorizer,
        session_id.clone(),
        generation,
        trusted_peer("device-a"),
    );
    let permit = session
        .permit_stream(&session_id, generation)
        .expect("legitimate stream permit");
    Fixture {
        session,
        permit,
        bind: loopback_bind(),
        generation,
    }
}

fn default_context<'a>(fixture: &'a Fixture, plan: &'a PinnedConnectPlan) -> DialContext<'a> {
    DialContext::new(
        &fixture.session,
        &fixture.permit,
        &fixture.bind,
        plan,
        IpAddr::V4(Ipv4Addr::LOCALHOST),
        fixture.generation,
    )
}

fn pin_endpoint(
    endpoint: &str,
    resolver: &MockResolver,
    generation: Generation,
    budget: Duration,
) -> PinnedConnectPlan {
    let config = TargetPinConfig::new()
        .with_connect_budget(budget)
        .expect("positive connect budget");
    let endpoint = parse_target_endpoint(endpoint).expect("valid target endpoint");
    PinnedTarget::resolve(&endpoint, resolver, generation, &config)
        .expect("pinned target")
        .connect_plan()
}

fn literal_plan(addr: SocketAddr, generation: Generation, budget: Duration) -> PinnedConnectPlan {
    pin_endpoint(
        &addr.to_string(),
        &MockResolver::new(&[]),
        generation,
        budget,
    )
}

async fn assert_no_connection(listener: &TcpListener) {
    match tokio::time::timeout(Duration::from_millis(50), listener.accept()).await {
        Err(_) => {}
        Ok(Ok((_stream, peer))) => panic!("unexpected target connection from {peer}"),
        Ok(Err(error)) => panic!("target listener failed: {error}"),
    }
}

async fn accept_one(listener: &TcpListener) -> TcpStream {
    let (stream, _peer) = tokio::time::timeout(Duration::from_secs(2), listener.accept())
        .await
        .expect("accept timed out")
        .expect("accept failed");
    stream
}

#[tokio::test]
async fn authorized_dial_succeeds_against_loopback_target() {
    let target = TcpListener::bind("127.0.0.1:0").await.expect("target");
    let addr = target.local_addr().expect("target address");
    let fixture = fixture();
    let plan = literal_plan(addr, fixture.generation, Duration::from_secs(5));

    let mut stream = dial_pinned_target(&default_context(&fixture, &plan))
        .await
        .expect("authorized dial");
    let mut server = accept_one(&target).await;

    stream.write_all(b"ping").await.expect("write request");
    let mut buf = [0_u8; 4];
    server.read_exact(&mut buf).await.expect("read request");
    assert_eq!(&buf, b"ping");

    server.write_all(b"pong").await.expect("write response");
    stream.read_exact(&mut buf).await.expect("read response");
    assert_eq!(&buf, b"pong");
}

#[tokio::test]
async fn denied_admissions_have_no_capability_and_open_nothing() {
    let target = TcpListener::bind("127.0.0.1:0").await.expect("target");
    let addr = target.local_addr().expect("target address");
    let generation = generation(1);
    let session_id = sid(2);
    let _plan = literal_plan(addr, generation, Duration::from_secs(5));
    let _bind = loopback_bind();

    let mut authorizer = authorizer_for("device-a");
    let unverified = VerifiedPeer::from_adapter(
        device_id("device-a"),
        "sha256:0123456789abcdef",
        PeerVerification::Unverified,
        PeerApproval::Approved,
    )
    .expect("unverified peer");
    let admission = authorizer.begin(
        VerifiedSessionContext::new(
            session_id.clone(),
            generation,
            unverified,
            true,
            AuthorizationMethod::DeviceV1,
        )
        .expect("context"),
    );
    assert_denied(admission, DenialCode::UnverifiedPeer);

    let mut authorizer = authorizer_for("device-a");
    let unapproved = VerifiedPeer::from_adapter(
        device_id("device-a"),
        "sha256:0123456789abcdef",
        PeerVerification::Verified,
        PeerApproval::Unapproved,
    )
    .expect("unapproved peer");
    let admission = authorizer.begin(
        VerifiedSessionContext::new(
            session_id.clone(),
            generation,
            unapproved,
            true,
            AuthorizationMethod::DeviceV1,
        )
        .expect("context"),
    );
    assert_denied(admission, DenialCode::UnapprovedPeer);

    let mut authorizer = authorizer_for("device-a");
    let admission = authorizer.begin(
        VerifiedSessionContext::new(
            session_id.clone(),
            generation,
            trusted_peer("device-b"),
            true,
            AuthorizationMethod::DeviceV1,
        )
        .expect("context"),
    );
    assert_denied(admission, DenialCode::UnknownPeer);

    let mut authorizer = authorizer_for("device-a");
    let admission = authorizer.begin(
        VerifiedSessionContext::new(
            session_id.clone(),
            generation,
            trusted_peer("device-a"),
            false,
            AuthorizationMethod::DeviceV1,
        )
        .expect("context"),
    );
    assert_denied(admission, DenialCode::DtlsNotBound);

    let mut authorizer = authorizer_for("device-a");
    let admission = authorizer.begin(
        VerifiedSessionContext::new(
            session_id,
            generation,
            trusted_peer("device-a"),
            true,
            AuthorizationMethod::Unsupported("totp-v1".to_owned()),
        )
        .expect("context"),
    );
    assert_denied(admission, DenialCode::UnsupportedMethod);

    // No capability exists for any denied admission, so no dial context can
    // be constructed and the target receives zero connections.
    assert_no_connection(&target).await;
}

struct PendingAuthorizer;

impl SessionAuthorizer for PendingAuthorizer {
    fn begin(&mut self, context: VerifiedSessionContext) -> Admission {
        let handle = ChallengeHandle::new(
            ChallengeId::from_bytes([7; 16]),
            context.session_id().clone(),
            context.generation(),
            DurationMs::from_secs(5).expect("deadline"),
        )
        .expect("challenge handle");
        Admission::Pending(handle)
    }

    fn cancel(&mut self, _session_id: SessionId) {}
}

#[tokio::test]
async fn pending_admission_cannot_dial_and_opens_nothing() {
    let target = TcpListener::bind("127.0.0.1:0").await.expect("target");
    let generation = generation(1);
    let session_id = sid(7);
    let context = VerifiedSessionContext::new(
        session_id.clone(),
        generation,
        trusted_peer("device-a"),
        true,
        AuthorizationMethod::DeviceV1,
    )
    .expect("context");

    let mut authorizer = PendingAuthorizer;
    match authorizer.begin(context) {
        Admission::Pending(handle) => {
            assert_eq!(handle.session_id(), &session_id);
            assert_eq!(handle.generation(), generation);
        }
        other => panic!("expected pending admission, got {other:?}"),
    }
    assert_no_connection(&target).await;
}

#[tokio::test]
async fn invalidated_stale_and_mismatched_authorization_fail_without_connecting() {
    let target = TcpListener::bind("127.0.0.1:0").await.expect("target");
    let addr = target.local_addr().expect("target address");
    let generation1 = generation(1);
    let generation2 = generation(2);
    let plan = literal_plan(addr, generation1, Duration::from_secs(5));
    let bind = loopback_bind();
    let localhost = IpAddr::V4(Ipv4Addr::LOCALHOST);

    // An invalidated capability is rejected even with a previously valid permit.
    let mut authorizer = authorizer_for("device-a");
    let session_id = sid(3);
    let session = grant(
        &mut authorizer,
        session_id.clone(),
        generation1,
        trusted_peer("device-a"),
    );
    let permit = session
        .permit_stream(&session_id, generation1)
        .expect("permit");
    session.invalidate();
    let context = DialContext::new(&session, &permit, &bind, &plan, localhost, generation1);
    let error = dial_pinned_target(&context)
        .await
        .expect_err("invalidated session must fail");
    assert_eq!(error.code(), OpenErrCode::Protocol);
    assert_eq!(error.wire_code(), 4);
    assert_eq!(error.encode_open_err(), [0, 4]);
    assert_no_connection(&target).await;

    // A live capability for an older listener generation is stale.
    let mut authorizer = authorizer_for("device-a");
    let session = grant(
        &mut authorizer,
        session_id.clone(),
        generation1,
        trusted_peer("device-a"),
    );
    let permit = session
        .permit_stream(&session_id, generation1)
        .expect("permit");
    let context = DialContext::new(&session, &permit, &bind, &plan, localhost, generation2);
    let error = dial_pinned_target(&context)
        .await
        .expect_err("stale generation must fail");
    assert_eq!(error.code(), OpenErrCode::Protocol);
    assert_no_connection(&target).await;

    // Reauthorizing the same session at a newer generation invalidates the
    // older capability before any target connection.
    let mut authorizer = authorizer_for("device-a");
    let old_session = grant(
        &mut authorizer,
        session_id.clone(),
        generation1,
        trusted_peer("device-a"),
    );
    let old_permit = old_session
        .permit_stream(&session_id, generation1)
        .expect("permit");
    let _new_session = grant(
        &mut authorizer,
        session_id.clone(),
        generation2,
        trusted_peer("device-a"),
    );
    let context = DialContext::new(
        &old_session,
        &old_permit,
        &bind,
        &plan,
        localhost,
        generation2,
    );
    let error = dial_pinned_target(&context)
        .await
        .expect_err("replaced generation must fail");
    assert_eq!(error.code(), OpenErrCode::Protocol);
    assert_no_connection(&target).await;

    // A permit minted for another session does not authorize this session.
    let mut authorizer = authorizer_for("device-a");
    let session_a = grant(
        &mut authorizer,
        sid(4),
        generation1,
        trusted_peer("device-a"),
    );
    let permit_a = session_a
        .permit_stream(&sid(4), generation1)
        .expect("permit");
    let session_b = grant(
        &mut authorizer,
        sid(5),
        generation1,
        trusted_peer("device-a"),
    );
    let context = DialContext::new(&session_b, &permit_a, &bind, &plan, localhost, generation1);
    let error = dial_pinned_target(&context)
        .await
        .expect_err("mismatched permit must fail");
    assert_eq!(error.code(), OpenErrCode::Protocol);
    assert_no_connection(&target).await;
}

#[tokio::test]
async fn source_denied_fails_without_connecting() {
    let target = TcpListener::bind("127.0.0.1:0").await.expect("target");
    let addr = target.local_addr().expect("target address");
    let fixture = fixture();
    let plan = literal_plan(addr, fixture.generation, Duration::from_secs(5));
    let denied_ip: IpAddr = "192.0.2.44".parse().expect("test source IP");
    assert_eq!(
        fixture.bind.apply_source_filter(denied_ip),
        SourceDecision::Denied
    );

    let context = DialContext::new(
        &fixture.session,
        &fixture.permit,
        &fixture.bind,
        &plan,
        denied_ip,
        fixture.generation,
    );
    let error = dial_pinned_target(&context)
        .await
        .expect_err("source-denied dial must fail");
    assert_eq!(error.code(), OpenErrCode::Refused);
    assert_eq!(error.wire_code(), 1);
    assert_eq!(error.remote_message(), "connection refused");
    assert!(!error.remote_message().contains("192.0.2.44"));
    assert!(error.detail().contains("192.0.2.44"));
    assert_no_connection(&target).await;
}

#[tokio::test]
async fn pinned_plan_tries_only_pinned_addresses_without_reresolving() {
    let target = TcpListener::bind("127.0.0.1:0").await.expect("target");
    let addr = target.local_addr().expect("target address");
    let fixture = fixture();

    // Hostname resolution pins an unreachable loopback address even though
    // `localhost` would resolve to the listening address.
    let resolver = MockResolver::new(&["127.0.0.2"]);
    let plan = pin_endpoint(
        &format!("localhost:{}", addr.port()),
        &resolver,
        fixture.generation,
        Duration::from_secs(5),
    );
    assert_eq!(resolver.calls(), 1);
    assert_eq!(plan.addresses().len(), 1);
    assert_eq!(
        plan.addresses()[0],
        SocketAddr::new(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 2)), addr.port())
    );
    resolver.set(&["127.0.0.1"]);

    let error = dial_pinned_target(&default_context(&fixture, &plan))
        .await
        .expect_err("dial must use the pinned unreachable address");
    assert_eq!(error.code(), OpenErrCode::Refused);
    assert_eq!(resolver.calls(), 1);
    assert_no_connection(&target).await;

    // A multi-address pin tries the pinned addresses in order and succeeds on
    // the second pinned address once the first refuses.
    let multi_resolver = MockResolver::new(&["127.0.0.2", "127.0.0.1"]);
    let multi_plan = pin_endpoint(
        &format!("localhost:{}", addr.port()),
        &multi_resolver,
        fixture.generation,
        Duration::from_secs(5),
    );
    assert_eq!(multi_resolver.calls(), 1);
    assert_eq!(multi_plan.addresses().len(), 2);
    let stream = dial_pinned_target(&default_context(&fixture, &multi_plan))
        .await
        .expect("second pinned address succeeds");
    let _server = accept_one(&target).await;
    drop(stream);
    assert_eq!(multi_resolver.calls(), 1);
}

#[cfg(any(target_os = "linux", target_os = "android"))]
fn full_backlog_listener() -> (std::net::TcpListener, SocketAddr) {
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

#[tokio::test]
async fn target_down_maps_refused_and_connect_timeout_maps_timeout() {
    let fixture = fixture();

    let down = TcpListener::bind("127.0.0.1:0").await.expect("target");
    let down_addr = down.local_addr().expect("target address");
    drop(down);
    let down_plan = literal_plan(down_addr, fixture.generation, Duration::from_secs(1));
    let error = dial_pinned_target(&default_context(&fixture, &down_plan))
        .await
        .expect_err("closed target must fail");
    assert_eq!(error.code(), OpenErrCode::Refused);
    assert_eq!(error.wire_code(), 1);
    assert_eq!(error.encode_open_err(), [0, 1]);
    assert_eq!(error.remote_message(), "connection refused");
    assert!(!error.remote_message().contains(&down_addr.to_string()));
    assert!(error.detail().contains(&down_addr.to_string()));

    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        let (listener, addr) = full_backlog_listener();
        let _filler = std::net::TcpStream::connect(addr).expect("fill listen backlog");
        let timeout_plan = literal_plan(addr, fixture.generation, Duration::from_millis(150));
        let started = Instant::now();
        let error = dial_pinned_target(&default_context(&fixture, &timeout_plan))
            .await
            .expect_err("full backlog must time out");
        let elapsed = started.elapsed();
        assert_eq!(error.code(), OpenErrCode::Timeout);
        assert_eq!(error.wire_code(), 2);
        assert_eq!(error.encode_open_err(), [0, 2]);
        assert_eq!(error.remote_message(), "connection timed out");
        assert!(!error.remote_message().contains(&addr.to_string()));
        assert!(
            elapsed >= Duration::from_millis(100),
            "connect returned before the budget: {elapsed:?}"
        );
        assert!(
            elapsed < Duration::from_secs(2),
            "connect exceeded the bounded budget: {elapsed:?}"
        );
        drop(_filler);
        drop(listener);
    }
}

#[tokio::test]
async fn local_budget_expiry_maps_timeout_without_connecting() {
    let target = TcpListener::bind("127.0.0.1:0").await.expect("target");
    let addr = target.local_addr().expect("target address");
    let fixture = fixture();
    let plan = literal_plan(addr, fixture.generation, Duration::from_secs(5));
    let started_at = Instant::now()
        .checked_sub(Duration::from_secs(6))
        .expect("past instant");

    let error = dial_pinned_target_at(&default_context(&fixture, &plan), started_at)
        .await
        .expect_err("expired local budget must fail");
    assert_eq!(error.code(), OpenErrCode::Timeout);
    assert_eq!(error.wire_code(), 2);
    assert_eq!(error.encode_open_err(), [0, 2]);
    assert!(error.detail().contains("budget"));
    assert!(!error.remote_message().contains(&addr.to_string()));
    assert_no_connection(&target).await;
}

#[tokio::test]
async fn stale_pinned_plan_generation_rejected_before_connecting() {
    let target = TcpListener::bind("127.0.0.1:0").await.expect("target");
    let addr = target.local_addr().expect("target address");
    let generation1 = generation(1);
    let generation2 = generation(2);
    let stale_plan = literal_plan(addr, generation1, Duration::from_secs(5));

    let mut authorizer = authorizer_for("device-a");
    let session_id = sid(9);
    let session = grant(
        &mut authorizer,
        session_id.clone(),
        generation2,
        trusted_peer("device-a"),
    );
    let permit = session
        .permit_stream(&session_id, generation2)
        .expect("permit");
    let bind = loopback_bind();
    let context = DialContext::new(
        &session,
        &permit,
        &bind,
        &stale_plan,
        IpAddr::V4(Ipv4Addr::LOCALHOST),
        generation2,
    );
    let error = dial_pinned_target(&context)
        .await
        .expect_err("stale plan generation must fail");
    assert_eq!(error.code(), OpenErrCode::Protocol);
    assert_no_connection(&target).await;
}

#[tokio::test]
async fn cancelled_dial_returns_without_connecting() {
    let target = TcpListener::bind("127.0.0.1:0").await.expect("target");
    let addr = target.local_addr().expect("target address");
    let fixture = fixture();
    let plan = literal_plan(addr, fixture.generation, Duration::from_secs(5));
    let token = CancellationToken::new();
    token.cancel();
    let context = default_context(&fixture, &plan).with_cancel(&token);

    let error = dial_pinned_target(&context)
        .await
        .expect_err("cancelled dial must fail");
    assert_eq!(error.code(), OpenErrCode::Refused);
    assert!(error.detail().contains("cancel"));
    assert_no_connection(&target).await;
}
