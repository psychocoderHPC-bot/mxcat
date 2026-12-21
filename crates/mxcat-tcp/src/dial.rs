// SPDX-FileCopyrightText: 2026 mxcat contributors
// SPDX-License-Identifier: MPL-2.0

//! Authorization-gated listener-to-target TCP dialing.
//!
//! The listener opens a local target only after an opaque
//! [`AuthorizedSession`] and matching [`StreamPermit`] prove live
//! authorization for the current listener generation, and after the accepted
//! local peer address passes the effective bind source policy. Dialing uses
//! only the pinned socket addresses of a [`PinnedConnectPlan`]; it never
//! accepts a hostname and never performs name resolution.
//!
//! [`DialError`] carries a stable OPEN_ERR code plus local-only diagnostic
//! detail. Only [`DialError::wire_code`] and [`DialError::remote_message`] are
//! safe to forward to a remote peer; the local detail can contain target
//! addresses and authorization reasons.

use std::fmt;
use std::future::Future;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::time::{Duration, Instant};

use mxcat_core::model::validate_application_addr;
use mxcat_core::{AuthorizedSession, Generation, StreamPermit};
use tokio::net::TcpStream;
use tokio_util::sync::CancellationToken;

use crate::policy::{EffectiveBind, PinnedConnectPlan, SourceDecision};
use crate::session::SessionExpiry;

/// Two-byte OPEN_ERR code for a refused connection.
pub const OPEN_ERR_REFUSED: u16 = 1;
/// Two-byte OPEN_ERR code for a timeout or exhausted connect budget.
pub const OPEN_ERR_TIMEOUT: u16 = 2;
/// Two-byte OPEN_ERR code for a stream or memory limit.
pub const OPEN_ERR_LIMIT: u16 = 3;
/// Two-byte OPEN_ERR code for a protocol or authorization violation.
pub const OPEN_ERR_PROTOCOL: u16 = 4;
/// Two-byte OPEN_ERR code for a local socket or I/O failure.
pub const OPEN_ERR_LOCAL_IO: u16 = 5;

/// Stable OPEN_ERR code mapped to the two-byte wire code.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum OpenErrCode {
    /// Connection refused or unavailable (wire code 1).
    Refused,
    /// Connect timeout or exhausted local budget (wire code 2).
    Timeout,
    /// Stream or memory limit reached (wire code 3).
    Limit,
    /// Protocol, authorization or pin plan violation (wire code 4).
    Protocol,
    /// Local socket or I/O failure (wire code 5).
    LocalIo,
}

impl OpenErrCode {
    /// Numeric OPEN_ERR code from the frame contract.
    pub const fn code(self) -> u16 {
        match self {
            Self::Refused => OPEN_ERR_REFUSED,
            Self::Timeout => OPEN_ERR_TIMEOUT,
            Self::Limit => OPEN_ERR_LIMIT,
            Self::Protocol => OPEN_ERR_PROTOCOL,
            Self::LocalIo => OPEN_ERR_LOCAL_IO,
        }
    }

    /// Inverse of [`Self::code`].
    pub const fn from_code(code: u16) -> Option<Self> {
        match code {
            OPEN_ERR_REFUSED => Some(Self::Refused),
            OPEN_ERR_TIMEOUT => Some(Self::Timeout),
            OPEN_ERR_LIMIT => Some(Self::Limit),
            OPEN_ERR_PROTOCOL => Some(Self::Protocol),
            OPEN_ERR_LOCAL_IO => Some(Self::LocalIo),
            _ => None,
        }
    }

    /// Generic remote-facing description with no target or local detail.
    pub const fn remote_message(self) -> &'static str {
        match self {
            Self::Refused => "connection refused",
            Self::Timeout => "connection timed out",
            Self::Limit => "stream limit reached",
            Self::Protocol => "protocol error",
            Self::LocalIo => "local I/O error",
        }
    }
}

impl fmt::Display for OpenErrCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.code())
    }
}

/// Target dial failure carrying a stable OPEN_ERR code and local-only detail.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DialError {
    code: OpenErrCode,
    detail: String,
}

impl DialError {
    /// Construct an error with explicit code and local-only detail.
    pub fn new(code: OpenErrCode, detail: impl Into<String>) -> Self {
        Self {
            code,
            detail: detail.into(),
        }
    }

    /// Error with OPEN_ERR code 1.
    pub fn refused(detail: impl Into<String>) -> Self {
        Self::new(OpenErrCode::Refused, detail)
    }

    /// Error with OPEN_ERR code 2.
    pub fn timeout(detail: impl Into<String>) -> Self {
        Self::new(OpenErrCode::Timeout, detail)
    }

    /// Error with OPEN_ERR code 3.
    pub fn limit(detail: impl Into<String>) -> Self {
        Self::new(OpenErrCode::Limit, detail)
    }

    /// Error with OPEN_ERR code 4.
    pub fn protocol(detail: impl Into<String>) -> Self {
        Self::new(OpenErrCode::Protocol, detail)
    }

    /// Error with OPEN_ERR code 5.
    pub fn local_io(detail: impl Into<String>) -> Self {
        Self::new(OpenErrCode::LocalIo, detail)
    }

    /// Stable OPEN_ERR code.
    pub const fn code(&self) -> OpenErrCode {
        self.code
    }

    /// Numeric two-byte OPEN_ERR wire code.
    pub const fn wire_code(&self) -> u16 {
        self.code.code()
    }

    /// Encode the two-byte big-endian OPEN_ERR payload.
    pub const fn encode_open_err(&self) -> [u8; 2] {
        self.wire_code().to_be_bytes()
    }

    /// Generic remote-facing message that never includes local detail.
    pub const fn remote_message(&self) -> &'static str {
        self.code.remote_message()
    }

    /// Local-only diagnostic detail. Never forward this to a remote peer.
    pub fn detail(&self) -> &str {
        &self.detail
    }
}

impl fmt::Display for DialError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "OPEN_ERR {} ({}): {}",
            self.wire_code(),
            self.remote_message(),
            self.detail
        )
    }
}

impl std::error::Error for DialError {}

/// Inputs for one authorization-gated target dial attempt.
///
/// The context borrows a live [`AuthorizedSession`] and its matching
/// [`StreamPermit`]; neither capability can be constructed from a boolean or
/// JSON. `source_ip` is the observed source address of the accepted local TCP
/// peer and is checked against the bind policy before any target connection.
pub struct DialContext<'a> {
    /// Live session capability minted by listener authorization.
    pub session: &'a AuthorizedSession,
    /// Stream-scoped permit minted from the live session.
    pub permit: &'a StreamPermit,
    /// Effective local bind and source policy.
    pub bind: &'a EffectiveBind,
    /// Pinned target addresses and overall connect budget.
    pub plan: &'a PinnedConnectPlan,
    /// Source IP of the accepted local TCP peer.
    pub source_ip: IpAddr,
    /// Current listener generation that must still match the capabilities.
    pub live_generation: Generation,
    expiry: Option<&'a dyn SessionExpiry>,
    cancel: Option<&'a CancellationToken>,
}

impl<'a> DialContext<'a> {
    /// Create a dial context from live authorization, bind policy and pin.
    pub fn new(
        session: &'a AuthorizedSession,
        permit: &'a StreamPermit,
        bind: &'a EffectiveBind,
        plan: &'a PinnedConnectPlan,
        source_ip: IpAddr,
        live_generation: Generation,
    ) -> Self {
        Self {
            session,
            permit,
            bind,
            plan,
            source_ip,
            live_generation,
            expiry: None,
            cancel: None,
        }
    }

    /// Attach a suspend-aware authorization expiry guard checked before each
    /// connect and after a successful connect.
    pub fn with_expiry(mut self, expiry: &'a dyn SessionExpiry) -> Self {
        self.expiry = Some(expiry);
        self
    }

    /// Attach a cancellation token that aborts before or during connect.
    pub fn with_cancel(mut self, cancel: &'a CancellationToken) -> Self {
        self.cancel = Some(cancel);
        self
    }

    fn is_cancelled(&self) -> bool {
        self.cancel.is_some_and(CancellationToken::is_cancelled)
    }
}

impl fmt::Debug for DialContext<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DialContext")
            .field("session", &"<opaque>")
            .field("permit", &"<opaque>")
            .field("bind", self.bind)
            .field("plan", self.plan)
            .field("source_ip", &"<redacted>")
            .field("live_generation", &self.live_generation)
            .field("expiry_guarded", &self.expiry.is_some())
            .field("cancellable", &self.cancel.is_some())
            .finish()
    }
}

/// Dial one pinned target using the plan budget starting now.
///
/// Authorization, generation, source policy and pin validation all complete
/// before the first connect. Dropping the returned future cancels the dial.
pub async fn dial_pinned_target(context: &DialContext<'_>) -> Result<TcpStream, DialError> {
    dial_pinned_target_at(context, Instant::now()).await
}

/// Dial one pinned target with an explicit attempt-set start time.
///
/// `started_at` accounts for time already spent before dialing so the overall
/// plan budget bounds the complete attempt set. An expired or exhausted budget
/// returns OPEN_ERR timeout without making a target connection.
pub async fn dial_pinned_target_at(
    context: &DialContext<'_>,
    started_at: Instant,
) -> Result<TcpStream, DialError> {
    dial_pinned_target_with_connector(context, started_at, TcpStream::connect).await
}

async fn dial_pinned_target_with_connector<F, Fut>(
    context: &DialContext<'_>,
    started_at: Instant,
    mut connect: F,
) -> Result<TcpStream, DialError>
where
    F: FnMut(SocketAddr) -> Fut,
    Fut: Future<Output = io::Result<TcpStream>>,
{
    check_authorization(context)?;
    check_source(context)?;
    validate_plan(context.plan, context.live_generation)?;
    check_cancel(context)?;

    let budget = context.plan.budget();
    let elapsed = elapsed_since(started_at);
    if !context.plan.has_budget(elapsed) {
        return Err(DialError::timeout(
            "local connect budget expired before dialing the pinned target",
        ));
    }

    let attempt_count = context.plan.addresses().len();
    let mut last_error = None;
    for attempt_index in 0..attempt_count {
        check_cancel(context)?;
        check_authorization(context)?;

        let elapsed = elapsed_since(started_at);
        let Some(addr) = context.plan.attempt(attempt_index, elapsed) else {
            return Err(DialError::timeout(
                "local connect budget expired before obtaining the next pinned address",
            ));
        };
        let remaining = budget.saturating_sub(elapsed);
        if remaining.is_zero() {
            return Err(DialError::timeout(format!(
                "local connect budget expired before dialing {addr}"
            )));
        }
        // Fair-share the remaining overall budget across the remaining pinned
        // addresses so a pending first address cannot consume the whole budget
        // and starve fallback addresses.
        let remaining_attempts = attempt_count - attempt_index;
        let attempt_budget = remaining / u32::try_from(remaining_attempts).unwrap_or(u32::MAX);
        let attempt_budget = attempt_budget.max(Duration::from_nanos(1)).min(remaining);

        let connect = connect(addr);
        let outcome = match context.cancel {
            Some(token) => tokio::select! {
                biased;
                () = token.cancelled() => return Err(cancelled_error()),
                outcome = tokio::time::timeout(attempt_budget, connect) => outcome,
            },
            None => tokio::time::timeout(attempt_budget, connect).await,
        };

        match outcome {
            Ok(Ok(stream)) => {
                if let Err(error) = check_authorization(context) {
                    drop(stream);
                    return Err(error);
                }
                check_cancel(context)?;
                return Ok(stream);
            }
            Ok(Err(error)) => {
                last_error = Some(classify_connect_error(addr, &error));
            }
            Err(_) => {
                last_error = Some(DialError::timeout(format!(
                    "connect to pinned target {addr} exceeded the per-attempt connect budget"
                )));
            }
        }
    }

    Err(last_error.unwrap_or_else(|| {
        DialError::timeout("pinned connect plan produced no target connection attempts")
    }))
}

fn elapsed_since(started_at: Instant) -> Duration {
    Instant::now().saturating_duration_since(started_at)
}

fn cancelled_error() -> DialError {
    DialError::refused("dial cancelled before the target connection completed")
}

fn check_cancel(context: &DialContext<'_>) -> Result<(), DialError> {
    if context.is_cancelled() {
        Err(cancelled_error())
    } else {
        Ok(())
    }
}

fn check_authorization(context: &DialContext<'_>) -> Result<(), DialError> {
    if context.expiry.is_some_and(SessionExpiry::is_expired) {
        return Err(DialError::protocol(
            "target dial rejected because session authorization has expired",
        ));
    }
    let session = context.session;
    let permit = context.permit;

    session.ensure_live().map_err(|error| {
        DialError::protocol(format!(
            "target dial rejected because session authorization is not live: {error}"
        ))
    })?;

    if session.generation() != context.live_generation
        || permit.generation() != context.live_generation
    {
        return Err(DialError::protocol(
            "target dial rejected because the stream authorization generation is stale",
        ));
    }

    let fresh = session
        .permit_stream(permit.session_id(), permit.generation())
        .map_err(|error| {
            DialError::protocol(format!(
                "target dial rejected because stream authorization recheck failed: {error}"
            ))
        })?;
    if fresh != *permit {
        return Err(DialError::protocol(
            "target dial rejected because the stream permit does not match the live authorized session",
        ));
    }
    Ok(())
}

fn check_source(context: &DialContext<'_>) -> Result<(), DialError> {
    match context.bind.apply_source_filter(context.source_ip) {
        SourceDecision::Allowed => Ok(()),
        SourceDecision::Denied => Err(DialError::refused(format!(
            "source address {} is denied by the effective bind policy",
            context.source_ip
        ))),
    }
}

fn validate_plan(plan: &PinnedConnectPlan, live_generation: Generation) -> Result<(), DialError> {
    if plan.generation() != live_generation {
        return Err(DialError::protocol(
            "pinned connect plan belongs to a stale listener generation",
        ));
    }
    if plan.addresses().is_empty() {
        return Err(DialError::protocol(
            "pinned connect plan contains no target addresses",
        ));
    }
    if plan.budget().is_zero() {
        return Err(DialError::timeout(
            "pinned connect plan has a zero connect budget",
        ));
    }
    for addr in plan.addresses() {
        let normalized = validate_application_addr(addr.ip()).map_err(|_| {
            DialError::protocol(
                "pinned connect plan contains an address outside permitted application ranges",
            )
        })?;
        if normalized != addr.ip() || addr.port() == 0 {
            return Err(DialError::protocol(
                "pinned connect plan contains a non-canonical target address",
            ));
        }
    }
    Ok(())
}

fn classify_connect_error(addr: SocketAddr, error: &io::Error) -> DialError {
    let detail = format!("connect to pinned target {addr} failed: {error}");
    match error.kind() {
        io::ErrorKind::ConnectionRefused => DialError::refused(detail),
        io::ErrorKind::TimedOut => DialError::timeout(detail),
        io::ErrorKind::AddrNotAvailable
        | io::ErrorKind::AddrInUse
        | io::ErrorKind::PermissionDenied
        | io::ErrorKind::InvalidInput => DialError::local_io(detail),
        _ => DialError::refused(detail),
    }
}

#[cfg(test)]
mod tests {
    use std::io;
    use std::net::{IpAddr, Ipv4Addr};
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::time::{Duration, Instant};

    use mxcat_core::{
        Admission, AuthorizationMethod, AuthorizedSession, DeviceId, DeviceV1Authorizer,
        Generation, ListenerPolicy, Port, SessionAuthorizer, SessionId, StreamPermit, VerifiedPeer,
        VerifiedSessionContext,
    };
    use tokio::net::{TcpListener, TcpStream};

    use crate::endpoint::{TcpResult, parse_bind_endpoint, parse_target_endpoint};
    use crate::policy::{
        EffectiveBind, InterfaceLookup, PinnedConnectPlan, PinnedTarget, TargetPinConfig,
        TargetResolver, prepare_bind,
    };
    use crate::session::SessionExpiry;

    use super::{DialContext, OpenErrCode, dial_pinned_target_with_connector};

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

    struct FixedResolver(Vec<IpAddr>);

    impl TargetResolver for FixedResolver {
        fn resolve(&self, _host: &str, _port: Port) -> TcpResult<Vec<IpAddr>> {
            Ok(self.0.clone())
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

    fn fixture() -> (AuthorizedSession, StreamPermit, EffectiveBind, Generation) {
        let generation = Generation::new(1).expect("generation");
        let session_id = SessionId::from_bytes([1; 16]);
        let device = DeviceId::new("device-a").expect("device id");
        let peer = VerifiedPeer::trusted(device, "sha256:0123456789abcdef").expect("peer");
        let mut policy = ListenerPolicy::device_v1();
        policy.approve_peer(peer.device_id().clone(), peer.key_fingerprint());
        let mut authorizer = DeviceV1Authorizer::new(policy).expect("authorizer");
        let context = VerifiedSessionContext::new(
            session_id.clone(),
            generation,
            peer,
            true,
            AuthorizationMethod::DeviceV1,
        )
        .expect("session context");
        let session = match authorizer.begin(context) {
            Admission::Granted(session) => session,
            other => panic!("expected grant, got {other:?}"),
        };
        let permit = session
            .permit_stream(&session_id, generation)
            .expect("permit");
        let bind = parse_bind_endpoint("127.0.0.1:40000").expect("loopback bind");
        let effective = prepare_bind(&bind, &[], None, &LocalLookup).expect("prepared bind");
        (session, permit, effective, generation)
    }

    fn plan_with_answers(answers: &[&str], port: u16) -> PinnedConnectPlan {
        plan_with_answers_budget(answers, port, Duration::from_secs(5))
    }

    fn plan_with_answers_budget(
        answers: &[&str],
        port: u16,
        budget: Duration,
    ) -> PinnedConnectPlan {
        let generation = Generation::new(1).expect("generation");
        let endpoint = parse_target_endpoint(&format!("pinned.test:{port}")).expect("dns endpoint");
        let resolver = FixedResolver(
            answers
                .iter()
                .map(|value| value.parse().expect("valid test IP"))
                .collect(),
        );
        let config = TargetPinConfig::new()
            .with_connect_budget(budget)
            .expect("budget");
        PinnedTarget::resolve(&endpoint, &resolver, generation, &config)
            .expect("pinned target")
            .connect_plan()
    }

    #[tokio::test]
    async fn per_address_timeout_continues_to_remaining_pinned_address() {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("target listener");
        let port = listener.local_addr().expect("listener address").port();
        let plan = plan_with_answers(&["127.0.0.2", "127.0.0.1"], port);
        let (session, permit, bind, generation) = fixture();
        let context = DialContext::new(
            &session,
            &permit,
            &bind,
            &plan,
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            generation,
        );
        let attempts = AtomicUsize::new(0);
        let stream = dial_pinned_target_with_connector(&context, Instant::now(), |addr| {
            let index = attempts.fetch_add(1, Ordering::SeqCst);
            async move {
                if index == 0 {
                    assert_eq!(addr.ip(), IpAddr::V4(Ipv4Addr::new(127, 0, 0, 2)));
                    Err(io::Error::from(io::ErrorKind::TimedOut))
                } else {
                    TcpStream::connect(addr).await
                }
            }
        })
        .await
        .expect("second pinned address must succeed after first per-address timeout");
        assert_eq!(attempts.load(Ordering::SeqCst), 2);
        let _peer = tokio::time::timeout(Duration::from_secs(2), listener.accept())
            .await
            .expect("accept timeout")
            .expect("accept failed");
        drop(stream);
    }

    #[tokio::test]
    async fn pending_first_pinned_address_times_out_at_attempt_budget_and_second_succeeds() {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("target listener");
        let port = listener.local_addr().expect("listener address").port();
        let plan = plan_with_answers_budget(
            &["127.0.0.2", "127.0.0.1"],
            port,
            Duration::from_millis(300),
        );
        let (session, permit, bind, generation) = fixture();
        let context = DialContext::new(
            &session,
            &permit,
            &bind,
            &plan,
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            generation,
        );
        let attempts = AtomicUsize::new(0);
        let started = Instant::now();
        let stream = dial_pinned_target_with_connector(&context, started, |addr| {
            let index = attempts.fetch_add(1, Ordering::SeqCst);
            async move {
                if index == 0 {
                    assert_eq!(addr.ip(), IpAddr::V4(Ipv4Addr::new(127, 0, 0, 2)));
                    std::future::pending::<io::Result<TcpStream>>().await
                } else {
                    TcpStream::connect(addr).await
                }
            }
        })
        .await
        .expect("second pinned address must succeed after first pending attempt deadline");
        let elapsed = started.elapsed();
        assert_eq!(attempts.load(Ordering::SeqCst), 2);
        assert!(
            elapsed >= Duration::from_millis(100),
            "pending first attempt returned before its per-attempt deadline: {elapsed:?}"
        );
        assert!(
            elapsed < Duration::from_secs(2),
            "pending first attempt exceeded its bounded deadline: {elapsed:?}"
        );
        let _peer = tokio::time::timeout(Duration::from_secs(2), listener.accept())
            .await
            .expect("accept timeout")
            .expect("accept failed");
        drop(stream);
    }

    #[tokio::test]
    async fn expiry_flip_during_pending_attempt_blocks_next_pinned_address() {
        let plan =
            plan_with_answers_budget(&["127.0.0.2", "127.0.0.1"], 80, Duration::from_millis(300));
        let (session, permit, bind, generation) = fixture();
        let expiry = ToggleExpiry::new();
        let context = DialContext::new(
            &session,
            &permit,
            &bind,
            &plan,
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            generation,
        )
        .with_expiry(expiry.as_ref());
        let attempts = AtomicUsize::new(0);
        let expiry_task = {
            let expiry = Arc::clone(&expiry);
            tokio::spawn(async move {
                tokio::time::sleep(Duration::from_millis(20)).await;
                expiry.expire();
            })
        };
        let error = dial_pinned_target_with_connector(&context, Instant::now(), |addr| {
            let index = attempts.fetch_add(1, Ordering::SeqCst);
            async move {
                if index == 0 {
                    std::future::pending::<io::Result<TcpStream>>().await
                } else {
                    TcpStream::connect(addr).await
                }
            }
        })
        .await
        .expect_err("expired session must block the next pinned address");
        expiry_task.await.expect("expiry task");
        assert_eq!(error.code(), OpenErrCode::Protocol);
        assert_eq!(attempts.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn expiry_flip_during_successful_connect_rejects_connected_stream() {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("target listener");
        let port = listener.local_addr().expect("listener address").port();
        let plan = plan_with_answers(&["127.0.0.1"], port);
        let (session, permit, bind, generation) = fixture();
        let expiry = ToggleExpiry::new();
        let context = DialContext::new(
            &session,
            &permit,
            &bind,
            &plan,
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            generation,
        )
        .with_expiry(expiry.as_ref());
        let connector_expiry = Arc::clone(&expiry);
        let error = dial_pinned_target_with_connector(&context, Instant::now(), move |addr| {
            let expiry = Arc::clone(&connector_expiry);
            async move {
                tokio::time::sleep(Duration::from_millis(20)).await;
                expiry.expire();
                TcpStream::connect(addr).await
            }
        })
        .await
        .expect_err("expired session must reject a connected stream");
        assert_eq!(error.code(), OpenErrCode::Protocol);
    }

    #[tokio::test]
    async fn cancellation_during_pending_connect_returns_promptly_and_stops_retries() {
        let plan =
            plan_with_answers_budget(&["127.0.0.2", "127.0.0.1"], 80, Duration::from_secs(30));
        let (session, permit, bind, generation) = fixture();
        let cancel = tokio_util::sync::CancellationToken::new();
        let context = DialContext::new(
            &session,
            &permit,
            &bind,
            &plan,
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            generation,
        )
        .with_cancel(&cancel);
        let (started_tx, started_rx) = tokio::sync::oneshot::channel();
        let mut started_tx = Some(started_tx);
        let cancel_task = {
            let cancel = cancel.clone();
            tokio::spawn(async move {
                started_rx.await.expect("connect attempt did not start");
                cancel.cancel();
            })
        };
        let attempts = AtomicUsize::new(0);
        let attempts_ref = &attempts;
        let started = Instant::now();
        let error = dial_pinned_target_with_connector(&context, started, |_addr| {
            attempts_ref.fetch_add(1, Ordering::SeqCst);
            if let Some(tx) = started_tx.take() {
                let _ = tx.send(());
            }
            std::future::pending::<io::Result<TcpStream>>()
        })
        .await
        .expect_err("cancelled pending connect must fail promptly");
        cancel_task.await.expect("cancel task panicked");
        assert_eq!(error.code(), OpenErrCode::Refused);
        assert!(
            error.detail().contains("cancel"),
            "unexpected cancellation detail: {}",
            error.detail()
        );
        assert_eq!(
            attempts.load(Ordering::SeqCst),
            1,
            "cancellation must not try remaining pinned addresses"
        );
        assert!(
            started.elapsed() < Duration::from_secs(1),
            "cancellation took too long: {:?}",
            started.elapsed()
        );
    }

    #[tokio::test]
    async fn per_address_timeouts_return_timeout_after_all_pinned_addresses() {
        let plan = plan_with_answers(&["127.0.0.2", "127.0.0.3"], 80);
        let (session, permit, bind, generation) = fixture();
        let context = DialContext::new(
            &session,
            &permit,
            &bind,
            &plan,
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            generation,
        );
        let attempts = AtomicUsize::new(0);
        let error = dial_pinned_target_with_connector(&context, Instant::now(), |_addr| {
            attempts.fetch_add(1, Ordering::SeqCst);
            async { Err(io::Error::from(io::ErrorKind::TimedOut)) }
        })
        .await
        .expect_err("all timeouts must fail");
        assert_eq!(error.code(), OpenErrCode::Timeout);
        assert_eq!(attempts.load(Ordering::SeqCst), 2);
    }
}
