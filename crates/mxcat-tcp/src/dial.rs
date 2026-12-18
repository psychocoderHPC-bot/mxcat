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
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::time::{Duration, Instant};

use mxcat_core::model::validate_application_addr;
use mxcat_core::{AuthorizedSession, Generation, StreamPermit};
use tokio::net::TcpStream;
use tokio_util::sync::CancellationToken;

use crate::policy::{EffectiveBind, PinnedConnectPlan, SourceDecision};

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
            cancel: None,
        }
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
    check_authorization(context)?;
    check_source(context)?;
    validate_plan(context.plan)?;
    check_cancel(context)?;

    let budget = context.plan.budget();
    let elapsed = elapsed_since(started_at);
    if !context.plan.has_budget(elapsed) {
        return Err(DialError::timeout(
            "local connect budget expired before dialing the pinned target",
        ));
    }

    let mut last_error = None;
    for attempt_index in 0..context.plan.addresses().len() {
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

        let connect = TcpStream::connect(addr);
        let outcome = match context.cancel {
            Some(token) => tokio::select! {
                biased;
                () = token.cancelled() => return Err(cancelled_error()),
                outcome = tokio::time::timeout(remaining, connect) => outcome,
            },
            None => tokio::time::timeout(remaining, connect).await,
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
                if matches!(
                    last_error.as_ref().map(DialError::code),
                    Some(OpenErrCode::Timeout)
                ) {
                    return Err(last_error.expect("checked above"));
                }
            }
            Err(_) => {
                return Err(DialError::timeout(format!(
                    "connect to pinned target {addr} exceeded the remaining connect budget"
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

fn validate_plan(plan: &PinnedConnectPlan) -> Result<(), DialError> {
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
