// SPDX-FileCopyrightText: 2026 mxcat contributors
// SPDX-License-Identifier: MPL-2.0

//! Session-level TCP integration.
//!
//! The connector starts a local TCP listener only after authorization and
//! READY. It applies the local source policy, allocates unique stream
//! identifiers, opens ordered reliable stream channels, performs the
//! `OPEN`/`OPEN_OK` handshake and runs the bidirectional forwarder.
//!
//! The listener accepts incoming stream channels, rechecks the live
//! authorization capability and generation, applies local source policy and
//! limits, dials the pinned target and replies `OPEN_OK` or `OPEN_ERR`.
//! Stream failures affect only the owning stream; session loss cancels all
//! streams, closes the local listener and releases queue-budget reservations
//! exactly once.

use std::collections::HashSet;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use mxcat_core::{AuthorizedSession, Generation, StreamPermit};
use mxcat_protocol::ProtocolError;
use mxcat_protocol::codec::{CloseCode, Frame, NegotiatedLimits};
use tokio::sync::Notify;
use tokio_util::sync::CancellationToken;

use crate::budget::{DaemonQueueBudget, SessionBudgetGuard, SessionQueueBudget};
use crate::dial::DialError;
use crate::endpoint::TcpError;
use crate::forward::ForwardError;
use crate::stream_state::{
    INITIAL_RECEIVE_WINDOW, MAX_STREAMS_PER_SESSION, QueueBudgets, QueueLimitError, StreamConfig,
    StreamStateError,
};
use crate::transport::{MAX_STREAM_ID, MAX_TRACKED_STREAM_IDS, StreamChannel, TransportError};

mod connector;
mod listener;

pub use connector::{ConnectorListener, ConnectorOptions, ConnectorSession};
pub use listener::ListenerSession;

/// Default handshake deadline for `OPEN`/`OPEN_OK`/`OPEN_ERR`.
pub const DEFAULT_OPEN_DEADLINE: Duration = Duration::from_secs(5);
/// Default interval for session-liveness and bound-address checks.
pub const DEFAULT_MONITOR_INTERVAL: Duration = Duration::from_millis(250);

/// Suspend-aware authorization deadline guard for TCP session I/O paths.
///
/// The runtime supplies an implementation that compares the session's lease
/// deadline against a suspend-aware monotonic clock. Accept, stream-open and
/// forwarding loops query it before admitting or forwarding I/O, so a session
/// that became overdue across a suspend/resume jump fails closed before an
/// actor tick or control message is processed. Implementations must be cheap,
/// lock-free and safe to call from async tasks without holding locks across
/// await points.
pub trait SessionExpiry: Send + Sync {
    /// Whether the session authorization deadline has elapsed.
    fn is_expired(&self) -> bool;
}

/// Session-level TCP configuration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionConfig {
    /// Stream limits, windows and queue budgets.
    pub stream: StreamConfig,
    /// Deadline for the opening stream handshake.
    pub open_deadline: Duration,
    /// Poll interval for authorization liveness and local address presence.
    pub monitor_interval: Duration,
}

impl Default for SessionConfig {
    fn default() -> Self {
        Self {
            stream: StreamConfig::default(),
            open_deadline: DEFAULT_OPEN_DEADLINE,
            monitor_interval: DEFAULT_MONITOR_INTERVAL,
        }
    }
}

impl SessionConfig {
    /// Validate configuration bounds before starting tasks.
    pub fn validate(&self) -> Result<(), SessionError> {
        if self.open_deadline.is_zero() {
            return Err(SessionError::InvalidConfig(
                "open handshake deadline must be positive".to_owned(),
            ));
        }
        if Instant::now().checked_add(self.open_deadline).is_none() {
            return Err(SessionError::InvalidConfig(format!(
                "open handshake deadline {:?} overflows the monotonic clock",
                self.open_deadline
            )));
        }
        if self.monitor_interval.is_zero() {
            return Err(SessionError::InvalidConfig(
                "monitor interval must be positive".to_owned(),
            ));
        }
        if Instant::now().checked_add(self.monitor_interval).is_none() {
            return Err(SessionError::InvalidConfig(format!(
                "monitor interval {:?} overflows the monotonic clock",
                self.monitor_interval
            )));
        }
        if self.stream.initial_receive_window == 0 {
            return Err(SessionError::InvalidConfig(
                "initial receive window must be positive".to_owned(),
            ));
        }
        if self.stream.initial_receive_window > INITIAL_RECEIVE_WINDOW {
            return Err(SessionError::InvalidConfig(format!(
                "initial receive window {} exceeds protocol maximum {INITIAL_RECEIVE_WINDOW}",
                self.stream.initial_receive_window
            )));
        }
        let initial_window = self.stream.initial_receive_window as usize;
        NegotiatedLimits::new(self.stream.max_data_payload).map_err(|error| {
            SessionError::InvalidConfig(format!("invalid negotiated DATA payload limit: {error}"))
        })?;
        // Inbound and outbound directions use separate per-stream budgets: the
        // inbound stream budget reserves the initial receive window, while the
        // outbound stream budget needs headroom for one maximum DATA chunk.
        let outbound_headroom = self.stream.max_data_payload;
        let required_stream_limit = initial_window.max(outbound_headroom);
        if self.stream.stream_queue_limit < required_stream_limit {
            return Err(SessionError::InvalidConfig(format!(
                "stream queue limit {} is smaller than max(initial receive window {initial_window}, max DATA payload {outbound_headroom}) ({required_stream_limit} bytes required)",
                self.stream.stream_queue_limit
            )));
        }
        // Session and daemon budgets are shared across stream admission and
        // outbound reservations. Admission preserves one maximum outbound DATA
        // chunk as headroom, so the smallest valid budget is the initial
        // receive window plus that chunk.
        let required_data_limit =
            initial_window
                .checked_add(outbound_headroom)
                .ok_or_else(|| {
                    SessionError::InvalidConfig(
                        "session and daemon queue data capacity overflows usize".to_owned(),
                    )
                })?;
        for (scope, limit) in [
            ("session", self.stream.session_queue_limit),
            ("daemon", self.stream.daemon_queue_limit),
        ] {
            let Some(data_limit) = limit.checked_sub(self.stream.control_reserve) else {
                return Err(SessionError::InvalidConfig(format!(
                    "{scope} queue limit {limit} is smaller than the control reserve {}",
                    self.stream.control_reserve
                )));
            };
            if data_limit < required_data_limit {
                return Err(SessionError::InvalidConfig(format!(
                    "{scope} queue limit {limit} provides {data_limit} bytes of data capacity, smaller than the initial receive window {initial_window} plus outbound headroom {outbound_headroom} ({required_data_limit} bytes required)"
                )));
            }
        }
        if self.stream.max_streams_per_session == 0 {
            return Err(SessionError::InvalidConfig(
                "maximum open streams must be positive".to_owned(),
            ));
        }
        if self.stream.max_streams_per_session > MAX_STREAMS_PER_SESSION {
            return Err(SessionError::InvalidConfig(format!(
                "maximum open streams {} exceeds protocol limit {MAX_STREAMS_PER_SESSION}",
                self.stream.max_streams_per_session
            )));
        }
        QueueBudgets::from_config(&self.stream).map_err(|error| {
            SessionError::InvalidConfig(format!("invalid queue budget configuration: {error}"))
        })?;
        Ok(())
    }
}

/// Reason a session stopped accepting or forwarding.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SessionStopReason {
    /// Local shutdown was requested.
    Shutdown,
    /// The authorized session capability was invalidated or its generation changed.
    SessionLost,
    /// The bound local address disappeared from the host or interface.
    AddressRemoved,
    /// Querying the local address set failed; stop fail-closed.
    AddressCheckFailed,
    /// The local listening socket failed.
    ListenerError,
    /// The stream transport ended or failed.
    TransportClosed,
}

/// Additive per-session TCP admission/dial counters used by local status.
#[derive(Debug, Default)]
pub(crate) struct SessionCounters {
    accepted: AtomicU64,
    denied: AtomicU64,
    open_requests: AtomicU64,
    target_dials: AtomicU64,
}

impl SessionCounters {
    pub(crate) fn accepted(&self) -> u64 {
        self.accepted.load(Ordering::Relaxed)
    }
    pub(crate) fn denied(&self) -> u64 {
        self.denied.load(Ordering::Relaxed)
    }
    pub(crate) fn open_requests(&self) -> u64 {
        self.open_requests.load(Ordering::Relaxed)
    }
    pub(crate) fn target_dials(&self) -> u64 {
        self.target_dials.load(Ordering::Relaxed)
    }
    pub(crate) fn inc_accepted(&self) {
        self.accepted.fetch_add(1, Ordering::Relaxed);
    }
    pub(crate) fn inc_denied(&self) {
        self.denied.fetch_add(1, Ordering::Relaxed);
    }
    pub(crate) fn inc_open_requests(&self) {
        self.open_requests.fetch_add(1, Ordering::Relaxed);
    }
    pub(crate) fn inc_target_dials(&self) {
        self.target_dials.fetch_add(1, Ordering::Relaxed);
    }
}

/// Session-layer integration error.
#[derive(Debug, thiserror::Error)]
pub enum SessionError {
    /// Configuration or capability construction was invalid.
    #[error("invalid session configuration: {0}")]
    InvalidConfig(String),
    /// Session capability is not live or does not match the generation.
    #[error("session authorization is not live or does not match the listener generation")]
    Unauthorized,
    /// The stream was refused by the peer with an OPEN_ERR code.
    #[error("stream {id} refused with OPEN_ERR {code:?}")]
    StreamRefused {
        /// Stream identifier.
        id: u64,
        /// Wire close code.
        code: CloseCode,
    },
    /// The opening handshake did not finish before its deadline.
    #[error("stream {id} open handshake timed out")]
    HandshakeTimeout {
        /// Stream identifier.
        id: u64,
    },
    /// Stream, identifier or queue admission was rejected.
    #[error("stream limit reached")]
    Limit,
    /// The session exhausted its unique stream identifier space.
    #[error("stream identifier space exhausted")]
    StreamIdExhausted,
    /// The transport returned or received a malformed channel/frame.
    #[error("invalid stream channel or handshake frame")]
    InvalidChannel,
    /// Queue-budget admission was rejected.
    #[error("queue limit exceeded: {0}")]
    QueueLimit(#[from] QueueLimitError),
    /// Stream transport provider failure.
    #[error("stream transport error: {0}")]
    Transport(#[from] TransportError),
    /// Protocol validation failure.
    #[error("protocol error: {0}")]
    Protocol(#[from] ProtocolError),
    /// Local source policy denied the peer before any target connection.
    #[error("local source policy denied the peer")]
    SourceDenied,
    /// Local TCP policy construction or socket failure.
    #[error("TCP error: {0}")]
    Tcp(#[from] TcpError),
    /// Stream forwarder failure.
    #[error("stream forwarding failed: {0}")]
    Forward(#[from] ForwardError),
    /// Pinned target dial failure.
    #[error("target dial failed: {0}")]
    Dial(#[from] DialError),
    /// Local I/O failure.
    #[error("local I/O error: {0}")]
    Io(#[from] std::io::Error),
    /// The session or stream was cancelled.
    #[error("session cancelled")]
    Cancelled,
}

#[derive(Debug)]
pub(crate) enum AdmitError {
    DuplicateStream,
    IdSpaceExhausted,
    StreamLimit,
    QueueLimit,
}

struct StreamStateInner {
    next_id: u64,
    seen: HashSet<u64>,
    active: usize,
    max_streams: usize,
}

pub(crate) struct SessionStreamState {
    inner: Mutex<StreamStateInner>,
    session_budget: Arc<SessionQueueBudget>,
    admission_headroom: usize,
    idle: Notify,
}

impl SessionStreamState {
    pub(crate) fn new(config: &StreamConfig) -> Result<Arc<Self>, SessionError> {
        let daemon = DaemonQueueBudget::new(config).map_err(|error| {
            SessionError::InvalidConfig(format!("invalid daemon queue limit: {error}"))
        })?;
        Self::new_with_daemon(config, daemon)
    }

    pub(crate) fn new_with_daemon(
        config: &StreamConfig,
        daemon: Arc<DaemonQueueBudget>,
    ) -> Result<Arc<Self>, SessionError> {
        let session_budget = SessionQueueBudget::new(config, daemon).map_err(|error| {
            SessionError::InvalidConfig(format!("invalid session queue limit: {error}"))
        })?;
        Ok(Arc::new(Self {
            inner: Mutex::new(StreamStateInner {
                next_id: 1,
                seen: HashSet::new(),
                active: 0,
                max_streams: config.max_streams_per_session,
            }),
            session_budget,
            admission_headroom: config.max_data_payload,
            idle: Notify::new(),
        }))
    }

    pub(crate) fn session_budget(&self) -> Arc<SessionQueueBudget> {
        Arc::clone(&self.session_budget)
    }

    fn reserve_budget(
        &self,
        inner: &mut StreamStateInner,
        amount: usize,
    ) -> Result<SessionBudgetGuard, AdmitError> {
        let guard = self
            .session_budget
            .reserve_admission(amount, self.admission_headroom)
            .map_err(|_| AdmitError::QueueLimit)?;
        inner.active += 1;
        Ok(guard)
    }

    pub(crate) fn admit_connector(
        self: &Arc<Self>,
        initial_credit: usize,
    ) -> Result<(u64, StreamSlot), AdmitError> {
        let mut inner = self
            .inner
            .lock()
            .expect("session stream state mutex poisoned");
        if inner.active >= inner.max_streams {
            return Err(AdmitError::StreamLimit);
        }
        if inner.next_id > MAX_STREAM_ID {
            return Err(AdmitError::IdSpaceExhausted);
        }
        let reservation = self.reserve_budget(&mut inner, initial_credit)?;
        let id = inner.next_id;
        inner.next_id += 1;
        inner.seen.insert(id);
        drop(inner);
        Ok((
            id,
            StreamSlot {
                state: Arc::clone(self),
                reservation: Some(reservation),
            },
        ))
    }

    pub(crate) fn admit_listener(
        self: &Arc<Self>,
        id: u64,
        initial_credit: usize,
    ) -> Result<StreamSlot, AdmitError> {
        let mut inner = self
            .inner
            .lock()
            .expect("session stream state mutex poisoned");
        if inner.seen.contains(&id) {
            return Err(AdmitError::DuplicateStream);
        }
        if inner.seen.len() >= MAX_TRACKED_STREAM_IDS {
            return Err(AdmitError::IdSpaceExhausted);
        }
        if inner.active >= inner.max_streams {
            return Err(AdmitError::StreamLimit);
        }
        let reservation = self.reserve_budget(&mut inner, initial_credit)?;
        inner.seen.insert(id);
        drop(inner);
        Ok(StreamSlot {
            state: Arc::clone(self),
            reservation: Some(reservation),
        })
    }

    fn release_stream(&self) {
        {
            let mut inner = self
                .inner
                .lock()
                .expect("session stream state mutex poisoned");
            inner.active = inner.active.saturating_sub(1);
        }
        self.idle.notify_waiters();
    }

    pub(crate) fn active_streams(&self) -> usize {
        self.inner
            .lock()
            .expect("session stream state mutex poisoned")
            .active
    }

    pub(crate) fn session_reserved_bytes(&self) -> usize {
        self.session_budget.session_used()
    }

    pub(crate) fn daemon_reserved_bytes(&self) -> usize {
        self.session_budget.daemon_used()
    }

    pub(crate) async fn wait_idle(&self) {
        loop {
            let notified = self.idle.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            if self.active_streams() == 0 {
                return;
            }
            notified.await;
        }
    }
}

pub(crate) struct StreamSlot {
    state: Arc<SessionStreamState>,
    reservation: Option<SessionBudgetGuard>,
}

impl Drop for StreamSlot {
    fn drop(&mut self) {
        // Release session/daemon reservations before publishing active=0 so
        // wait_idle observers never see zero active streams with bytes held.
        drop(self.reservation.take());
        self.state.release_stream();
    }
}

pub(crate) struct StopController {
    reason: Mutex<Option<SessionStopReason>>,
    notify: Notify,
    cancel: CancellationToken,
}

impl StopController {
    pub(crate) fn new(cancel: CancellationToken) -> Self {
        Self {
            reason: Mutex::new(None),
            notify: Notify::new(),
            cancel,
        }
    }

    pub(crate) fn request(&self, reason: SessionStopReason) {
        {
            let mut slot = self.reason.lock().expect("stop reason mutex poisoned");
            if slot.is_none() {
                *slot = Some(reason);
            }
        }
        self.cancel.cancel();
        self.notify.notify_waiters();
    }

    pub(crate) fn mark_if_none(&self, reason: SessionStopReason) {
        let changed = {
            let mut slot = self.reason.lock().expect("stop reason mutex poisoned");
            if slot.is_none() {
                *slot = Some(reason);
                true
            } else {
                false
            }
        };
        if changed {
            self.notify.notify_waiters();
        }
    }

    pub(crate) fn reason(&self) -> Option<SessionStopReason> {
        *self.reason.lock().expect("stop reason mutex poisoned")
    }

    pub(crate) async fn wait(&self) -> SessionStopReason {
        loop {
            let notified = self.notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            if let Some(reason) = self.reason() {
                return reason;
            }
            notified.await;
        }
    }
}

pub(crate) fn validate_live_session(
    session: &AuthorizedSession,
    generation: Generation,
) -> Result<StreamPermit, SessionError> {
    session
        .ensure_live()
        .map_err(|_| SessionError::Unauthorized)?;
    if session.generation() != generation {
        return Err(SessionError::Unauthorized);
    }
    let session_id = session.session_id().clone();
    session
        .permit_stream(&session_id, generation)
        .map_err(|_| SessionError::Unauthorized)
}

pub(crate) fn expiry_expired(expiry: Option<&dyn SessionExpiry>) -> bool {
    expiry.is_some_and(SessionExpiry::is_expired)
}

pub(crate) fn authorized_now(
    session: &AuthorizedSession,
    permit: &StreamPermit,
    generation: Generation,
    expiry: Option<&dyn SessionExpiry>,
) -> bool {
    if expiry_expired(expiry) {
        return false;
    }
    if session.generation() != generation || permit.generation() != generation {
        return false;
    }
    match session.permit_stream(permit.session_id(), generation) {
        Ok(fresh) => fresh == *permit,
        Err(_) => false,
    }
}

#[derive(Debug)]
pub(crate) enum HandshakeError {
    Timeout,
    Cancelled,
    Expired,
    Transport(TransportError),
}

pub(crate) fn checked_deadline(timeout: Duration) -> Result<Instant, SessionError> {
    Instant::now().checked_add(timeout).ok_or_else(|| {
        SessionError::InvalidConfig(format!(
            "open handshake deadline {timeout:?} overflows the monotonic clock"
        ))
    })
}

fn remaining_before(deadline: Instant) -> Result<Duration, HandshakeError> {
    let remaining = deadline
        .checked_duration_since(Instant::now())
        .unwrap_or_default();
    if remaining.is_zero() {
        Err(HandshakeError::Timeout)
    } else {
        Ok(remaining)
    }
}

pub(crate) async fn send_handshake(
    channel: &StreamChannel,
    frame: Frame,
    deadline: Instant,
    cancel: &CancellationToken,
    expiry: Option<&dyn SessionExpiry>,
) -> Result<(), HandshakeError> {
    if expiry_expired(expiry) {
        return Err(HandshakeError::Expired);
    }
    let remaining = remaining_before(deadline)?;
    let result = tokio::select! {
        biased;
        () = cancel.cancelled() => Err(HandshakeError::Cancelled),
        result = tokio::time::timeout(remaining, channel.send(frame)) => match result {
            Ok(Ok(())) => Ok(()),
            Ok(Err(error)) => Err(HandshakeError::Transport(error)),
            Err(_) => Err(HandshakeError::Timeout),
        },
    };
    if expiry_expired(expiry) {
        return Err(HandshakeError::Expired);
    }
    result
}

pub(crate) async fn recv_handshake(
    channel: &mut StreamChannel,
    deadline: Instant,
    cancel: &CancellationToken,
    expiry: Option<&dyn SessionExpiry>,
) -> Result<Option<Frame>, HandshakeError> {
    if expiry_expired(expiry) {
        return Err(HandshakeError::Expired);
    }
    let remaining = remaining_before(deadline)?;
    let result = tokio::select! {
        biased;
        () = cancel.cancelled() => Err(HandshakeError::Cancelled),
        result = tokio::time::timeout(remaining, channel.recv()) => match result {
            Ok(Ok(frame)) => Ok(frame),
            Ok(Err(error)) => Err(HandshakeError::Transport(error)),
            Err(_) => Err(HandshakeError::Timeout),
        },
    };
    if expiry_expired(expiry) {
        return Err(HandshakeError::Expired);
    }
    result
}

pub(crate) async fn send_control_best_effort(
    channel: &StreamChannel,
    frame: Frame,
    timeout: Duration,
) {
    let _ = tokio::time::timeout(timeout, channel.send(frame)).await;
}

pub(crate) async fn send_open_err(channel: &StreamChannel, code: CloseCode, timeout: Duration) {
    send_control_best_effort(channel, Frame::OpenErr(code), timeout).await;
}

impl From<StreamStateError> for SessionError {
    fn from(error: StreamStateError) -> Self {
        SessionError::InvalidConfig(error.to_string())
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicBool, Ordering};

    use super::*;

    struct ToggleExpiry {
        expired: AtomicBool,
    }

    impl SessionExpiry for ToggleExpiry {
        fn is_expired(&self) -> bool {
            self.expired.load(Ordering::SeqCst)
        }
    }

    #[tokio::test]
    async fn handshake_guards_reject_expired_session_before_io() {
        let expiry = ToggleExpiry {
            expired: AtomicBool::new(true),
        };
        let (to_peer_tx, mut to_peer_rx) = tokio::sync::mpsc::channel(4);
        let (from_peer_tx, from_peer_rx) = tokio::sync::mpsc::channel(4);
        let mut channel = StreamChannel::new(
            1,
            crate::transport::stream_label(1),
            to_peer_tx,
            from_peer_rx,
            CancellationToken::new(),
        );
        let deadline = Instant::now() + Duration::from_secs(1);
        let cancel = CancellationToken::new();
        let open = Frame::Open {
            receive_credit: INITIAL_RECEIVE_WINDOW,
        };
        assert!(matches!(
            send_handshake(&channel, open, deadline, &cancel, Some(&expiry)).await,
            Err(HandshakeError::Expired)
        ));
        assert!(to_peer_rx.try_recv().is_err());

        let open_ok = Frame::OpenOk {
            receive_credit: INITIAL_RECEIVE_WINDOW,
        };
        from_peer_tx
            .send(open_ok.clone())
            .await
            .expect("queue OPEN_OK");
        assert!(matches!(
            recv_handshake(&mut channel, deadline, &cancel, Some(&expiry)).await,
            Err(HandshakeError::Expired)
        ));
        assert_eq!(
            recv_handshake(&mut channel, deadline, &cancel, None)
                .await
                .expect("unexpired receive")
                .expect("queued frame"),
            open_ok
        );
    }

    #[test]
    fn connector_stream_ids_are_unique_and_capped_at_4096() {
        let state = SessionStreamState::new(&StreamConfig::default()).expect("stream state");
        for expected in 1..=MAX_STREAM_ID {
            let (id, slot) = state.admit_connector(1).expect("stream admitted");
            assert_eq!(id, expected);
            drop(slot);
        }
        assert_eq!(state.active_streams(), 0);
        assert_eq!(state.session_reserved_bytes(), 0);
        assert_eq!(state.daemon_reserved_bytes(), 0);
        assert!(matches!(
            state.admit_connector(1),
            Err(AdmitError::IdSpaceExhausted)
        ));
    }
}
