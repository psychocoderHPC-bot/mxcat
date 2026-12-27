// SPDX-FileCopyrightText: 2026 mxcat contributors
// SPDX-License-Identifier: MPL-2.0

//! Bidirectional TCP-to-stream frame forwarder.
//!
//! One forwarder bridges a TCP connection (split into read and write halves)
//! and an already-open stream transport represented by two bounded frame
//! channels. It performs chunked DATA framing, credit-based flow control in
//! both directions, byte-exact delivery, half-close handling with delayed
//! reverse data, high-water receive backpressure and cancellation-aware
//! teardown.
//!
//! This stage starts after the stream handshake (`OPEN`/`OPEN_OK`) completed.
//! Both sides advertise the configured initial receive window. Inbound
//! `WINDOW_UPDATE` frames replenish the peer-granted send window; outbound
//! `WINDOW_UPDATE` frames are sent only after the corresponding DATA bytes were
//! written to the local TCP socket. No timers are used so a legitimately slow
//! reverse response is never cut off.

use std::collections::VecDeque;
use std::io;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex as StdMutex, MutexGuard};
use std::time::Duration;

use mxcat_protocol::ProtocolError;
use mxcat_protocol::codec::{CloseCode, Frame, FrameOpcode, NegotiatedLimits};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::{Mutex, Notify, mpsc, oneshot};
use tokio_util::sync::CancellationToken;

use crate::budget::{
    DaemonQueueBudget, DirectionQueueBudget, DirectionReservation, SessionQueueBudget,
};
use crate::session::SessionExpiry;
use crate::stream_state::{
    EndpointRole, FlowWindow, HalfCloseState, MAX_DATA_PAYLOAD, QueueBudget, QueueLimitError,
    QueueScope, StreamConfig, StreamEvent, StreamStateError, chunk_data, max_chunk_len,
};

/// Errors reported by [`forward_tcp_stream`].
#[derive(Debug, thiserror::Error)]
pub enum ForwardError {
    /// Stream configuration cannot be used by the forwarder.
    #[error("invalid stream configuration: {0}")]
    InvalidConfig(&'static str),
    /// Invalid frame encoding or invariant detected before processing.
    #[error("protocol error: {0}")]
    Protocol(#[from] ProtocolError),
    /// Stream state machine rejected a frame or lifecycle transition.
    #[error("stream state error: {0}")]
    State(#[from] StreamStateError),
    /// Queue budget rejected a reservation or the initial credit reserve.
    #[error("queue limit error: {0}")]
    QueueLimit(#[from] QueueLimitError),
    /// Handshake control frame arrived after stream setup.
    #[error("unexpected stream frame: {0:?}")]
    UnexpectedFrame(FrameOpcode),
    /// Local TCP read failed.
    #[error("TCP read failed: {0}")]
    TcpRead(#[source] io::Error),
    /// Local TCP write failed.
    #[error("TCP write failed: {0}")]
    TcpWrite(#[source] io::Error),
    /// Local TCP write-half shutdown failed.
    #[error("TCP write-half shutdown failed: {0}")]
    TcpShutdown(#[source] io::Error),
    /// Peer reset the stream with the given close code.
    #[error("peer reset stream: {0:?}")]
    Reset(CloseCode),
    /// A transport channel closed before graceful half-close completed.
    #[error("stream transport closed unexpectedly")]
    TransportClosed,
    /// The supplied cancellation token was cancelled.
    #[error("stream forwarding cancelled")]
    Cancelled,
    /// The session authorization deadline elapsed while forwarding.
    #[error("session authorization expired")]
    SessionExpired,
}

struct SharedState {
    flow: FlowWindow,
    half_close: HalfCloseState,
    inbound_stream_budget: QueueBudget,
}

struct Shared {
    state: Mutex<SharedState>,
    outbound_budget: Arc<DirectionQueueBudget>,
    session_budget: Arc<SessionQueueBudget>,
    window_updated: Notify,
    stop: CancellationToken,
    external: CancellationToken,
    expiry: Option<Arc<dyn SessionExpiry>>,
    graceful: AtomicBool,
    transport_closed: mpsc::Sender<Frame>,
}

const TEARDOWN_FLUSH_TIMEOUT: Duration = Duration::from_millis(200);

#[derive(Debug, Default)]
struct PendingControl {
    reset: Option<CloseCode>,
    window_update: u32,
    fin_ack: bool,
}

impl PendingControl {
    fn has_pending(&self) -> bool {
        self.reset.is_some() || self.window_update != 0 || self.fin_ack
    }

    fn has_reset(&self) -> bool {
        self.reset.is_some()
    }

    fn push_reset(&mut self, code: CloseCode) {
        self.reset = Some(code);
        self.window_update = 0;
        self.fin_ack = false;
    }

    fn push_window_update(&mut self, increment: u32) -> Result<(), StreamStateError> {
        if self.reset.is_some() {
            return Ok(());
        }
        let Some(total) = self.window_update.checked_add(increment) else {
            return Err(StreamStateError::WindowOverflow);
        };
        self.window_update = total;
        Ok(())
    }

    fn push_fin_ack(&mut self) {
        if self.reset.is_none() {
            self.fin_ack = true;
        }
    }

    fn pop_next(&mut self) -> Option<Frame> {
        if let Some(code) = self.reset.take() {
            self.window_update = 0;
            self.fin_ack = false;
            return Some(Frame::Reset(code));
        }
        if self.window_update != 0 {
            let increment = self.window_update;
            self.window_update = 0;
            return Some(Frame::WindowUpdate { increment });
        }
        if self.fin_ack {
            self.fin_ack = false;
            return Some(Frame::FinAck);
        }
        None
    }
}

/// Out-of-band control state for WINDOW_UPDATE, FIN_ACK and RESET.
///
/// Producers enqueue control frames without waiting on the bounded outbound
/// queue. The outbound pump gives control frames priority and reserves one
/// outbound slot for them whenever the queue capacity permits, so a full DATA
/// writer cannot block the downlink from reading peer frames or sending
/// flow-control replies.
struct OutboundControl {
    pending: StdMutex<PendingControl>,
    notify: Notify,
}

impl OutboundControl {
    fn new() -> Self {
        Self {
            pending: StdMutex::new(PendingControl::default()),
            notify: Notify::new(),
        }
    }

    fn lock(&self) -> MutexGuard<'_, PendingControl> {
        self.pending
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    fn has_pending(&self) -> bool {
        self.lock().has_pending()
    }

    fn has_reset(&self) -> bool {
        self.lock().has_reset()
    }

    fn queue_reset(&self, code: CloseCode) {
        self.lock().push_reset(code);
        self.notify.notify_one();
    }

    fn queue_window_update(&self, increment: u32) -> Result<(), ForwardError> {
        self.lock().push_window_update(increment)?;
        self.notify.notify_one();
        Ok(())
    }

    fn queue_fin_ack(&self) {
        self.lock().push_fin_ack();
        self.notify.notify_one();
    }

    fn pop_next(&self) -> Option<Frame> {
        self.lock().pop_next()
    }

    fn clear(&self) {
        let mut pending = self.lock();
        while pending.pop_next().is_some() {}
    }
}

struct DataRequest {
    frame: Frame,
    reservation: Option<DirectionReservation>,
    ack: oneshot::Sender<()>,
}

/// Producer side of the split outbound path.
///
/// DATA and FIN travel on the ordered data lane so FIN can never overtake
/// earlier DATA. Control frames use [`OutboundControl`] and bypass queued DATA.
#[derive(Clone)]
struct OutboundSender {
    control: Arc<OutboundControl>,
    data: mpsc::Sender<DataRequest>,
}

impl OutboundSender {
    fn queue_reset(&self, code: CloseCode) {
        self.control.queue_reset(code);
    }

    fn queue_window_update(&self, increment: u32) -> Result<(), ForwardError> {
        self.control.queue_window_update(increment)
    }

    fn queue_fin_ack(&self) {
        self.control.queue_fin_ack();
    }
}

enum SendOutcome {
    Queued,
    Stopped,
}

/// Sender-side delivery accounting for the bounded transport frame channel.
///
/// All currently free channel permits are held so every successful permit
/// acquisition proves that the receiver dequeued an earlier frame. Reservations
/// for frames still queued in the channel are kept in FIFO order and released
/// only when their delivery is observed, or when the channel closes and drops
/// the queued frames.
struct TransportDelivery {
    sender: mpsc::Sender<Frame>,
    held: Vec<mpsc::OwnedPermit<Frame>>,
    deliveries: VecDeque<Option<DirectionReservation>>,
    reserve_control_slot: bool,
    closed: bool,
}

impl TransportDelivery {
    fn new(sender: mpsc::Sender<Frame>) -> Self {
        let max_capacity = sender.max_capacity();
        let reserve_control_slot = max_capacity > 1;
        let mut held = Vec::with_capacity(max_capacity);
        let mut closed = false;
        loop {
            match sender.clone().try_reserve_owned() {
                Ok(permit) => held.push(permit),
                Err(mpsc::error::TrySendError::Full(_)) => break,
                Err(mpsc::error::TrySendError::Closed(_)) => {
                    closed = true;
                    break;
                }
            }
        }
        let mut deliveries = VecDeque::new();
        if !closed {
            let queued_before_start = max_capacity.saturating_sub(held.len());
            for _ in 0..queued_before_start {
                deliveries.push_back(None);
            }
        }
        Self {
            sender,
            held,
            deliveries,
            reserve_control_slot,
            closed,
        }
    }

    fn drain_ready_dequeues(&mut self) {
        if self.closed {
            return;
        }
        loop {
            match self.sender.clone().try_reserve_owned() {
                Ok(permit) => self.on_acquired_permit(permit),
                Err(mpsc::error::TrySendError::Full(_)) => break,
                Err(mpsc::error::TrySendError::Closed(_)) => {
                    self.close();
                    break;
                }
            }
        }
    }

    fn on_acquired_permit(&mut self, permit: mpsc::OwnedPermit<Frame>) {
        drop(self.deliveries.pop_front());
        self.held.push(permit);
    }

    fn close(&mut self) {
        self.closed = true;
        self.held.clear();
        self.deliveries.clear();
    }

    fn can_send_control(&self) -> bool {
        !self.closed && !self.held.is_empty()
    }

    fn can_send_data(&self) -> bool {
        !self.closed && self.held.len() > usize::from(self.reserve_control_slot)
    }

    fn has_outstanding_reservations(&self) -> bool {
        self.deliveries.iter().any(Option::is_some)
    }

    fn send(&mut self, frame: Frame, reservation: Option<DirectionReservation>) -> bool {
        if self.closed {
            return false;
        }
        let Some(permit) = self.held.pop() else {
            return false;
        };
        permit.send(frame);
        self.deliveries.push_back(reservation);
        true
    }
}

/// Release queue-budget reservations for frames left queued in the transport
/// channel after the outbound pump stopped.
///
/// The channel permits are held across the pump exit so each successful
/// reservation proves the transport dequeued one queued frame. Dropping or
/// closing the receiver closes the channel and releases all remaining
/// reservations together with the frames it drops.
async fn drain_transport_delivery(mut delivery: TransportDelivery) {
    while delivery.has_outstanding_reservations() {
        match delivery.sender.clone().reserve_owned().await {
            Ok(permit) => delivery.on_acquired_permit(permit),
            Err(_) => {
                delivery.close();
                break;
            }
        }
    }
}

async fn finish_outbound(
    shared: &Shared,
    control: &OutboundControl,
    delivery: &mut TransportDelivery,
) -> Result<(), ForwardError> {
    let graceful = shared.graceful.load(Ordering::SeqCst);
    loop {
        if shared.external.is_cancelled() {
            return Err(ForwardError::Cancelled);
        }
        if !control.has_pending() {
            return Ok(());
        }
        let sending_reset = control.has_reset();
        if !sending_reset && !graceful {
            return Ok(());
        }
        if delivery.closed {
            return Err(ForwardError::TransportClosed);
        }
        if !delivery.can_send_control() {
            let reserved = tokio::select! {
                biased;
                () = shared.external.cancelled() => return Err(ForwardError::Cancelled),
                result = tokio::time::timeout(
                    TEARDOWN_FLUSH_TIMEOUT,
                    delivery.sender.clone().reserve_owned(),
                ) => result,
            };
            match reserved {
                Ok(Ok(permit)) => delivery.on_acquired_permit(permit),
                Ok(Err(_)) => {
                    // The receiver is gone, so the channel already dropped any
                    // queued frames and their reservations can be released.
                    delivery.close();
                    return Err(ForwardError::TransportClosed);
                }
                Err(_) => {
                    // The flush timed out while the receiver still owns the
                    // channel and its queued frames. Keep the delivery state
                    // intact so outbound_pump hands the reservations to the
                    // detached observer until those frames are dequeued or
                    // dropped.
                    return Err(ForwardError::TransportClosed);
                }
            }
            continue;
        }
        if shared.external.is_cancelled() {
            return Err(ForwardError::Cancelled);
        }
        let Some(frame) = control.pop_next() else {
            return Ok(());
        };
        if !delivery.send(frame, None) {
            delivery.close();
            return Err(ForwardError::TransportClosed);
        }
    }
}

async fn outbound_pump(
    shared: &Shared,
    control: &OutboundControl,
    data_rx: mpsc::Receiver<DataRequest>,
    transport_out: mpsc::Sender<Frame>,
) -> Result<(), ForwardError> {
    let mut delivery = TransportDelivery::new(transport_out);
    let result = outbound_pump_loop(shared, control, data_rx, &mut delivery).await;
    if delivery.has_outstanding_reservations() {
        delivery.drain_ready_dequeues();
    }
    if delivery.has_outstanding_reservations() {
        // Frames already sent into `transport_out` remain owned by the
        // transport channel. Keep their budget reservations alive until the
        // receiver dequeues or drops those frames instead of releasing the
        // session/daemon budget on pump cancellation or error.
        tokio::spawn(drain_transport_delivery(delivery));
    }
    result
}

async fn outbound_pump_loop(
    shared: &Shared,
    control: &OutboundControl,
    mut data_rx: mpsc::Receiver<DataRequest>,
    delivery: &mut TransportDelivery,
) -> Result<(), ForwardError> {
    let mut pending_data: Option<DataRequest> = None;
    let mut data_closed = false;

    loop {
        if shared.external.is_cancelled() {
            return Err(ForwardError::Cancelled);
        }
        if shared.stop.is_cancelled() {
            return finish_outbound(shared, control, delivery).await;
        }
        delivery.drain_ready_dequeues();
        if delivery.closed {
            control.clear();
            drop(pending_data.take());
            if !data_closed {
                tokio::select! {
                    biased;
                    () = shared.stop.cancelled() => continue,
                    received = data_rx.recv() => match received {
                        Some(request) => drop(request),
                        None => data_closed = true,
                    },
                }
            } else {
                shared.stop.cancelled().await;
            }
            continue;
        }

        if control.has_pending() {
            if delivery.can_send_control() {
                if shared.external.is_cancelled() || shared.stop.is_cancelled() {
                    continue;
                }
                if let Some(frame) = control.pop_next()
                    && !delivery.send(frame, None)
                {
                    delivery.close();
                }
                continue;
            }
            tokio::select! {
                biased;
                () = shared.stop.cancelled() => continue,
                result = delivery.sender.clone().reserve_owned() => match result {
                    Ok(permit) => delivery.on_acquired_permit(permit),
                    Err(_) => delivery.close(),
                },
            }
            continue;
        }

        if let Some(request) = pending_data.take() {
            if delivery.can_send_data() {
                if shared.external.is_cancelled() || shared.stop.is_cancelled() {
                    pending_data = Some(request);
                    continue;
                }
                let DataRequest {
                    frame,
                    reservation,
                    ack,
                } = request;
                if delivery.send(frame, reservation) {
                    let _ = ack.send(());
                }
                continue;
            }
            pending_data = Some(request);
            let notified = control.notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            if control.has_pending() {
                continue;
            }
            tokio::select! {
                biased;
                () = shared.stop.cancelled() => continue,
                _ = &mut notified => continue,
                result = delivery.sender.clone().reserve_owned() => match result {
                    Ok(permit) => delivery.on_acquired_permit(permit),
                    Err(_) => delivery.close(),
                },
            }
            continue;
        }

        let notified = control.notify.notified();
        tokio::pin!(notified);
        notified.as_mut().enable();
        if control.has_pending() {
            continue;
        }
        tokio::select! {
            biased;
            () = shared.stop.cancelled() => continue,
            received = data_rx.recv(), if !data_closed => match received {
                Some(request) => pending_data = Some(request),
                None => data_closed = true,
            },
            _ = &mut notified => {}
            result = delivery.sender.clone().reserve_owned() => match result {
                Ok(permit) => delivery.on_acquired_permit(permit),
                Err(_) => delivery.close(),
            },
        }
    }
}

impl Shared {
    fn stop_result(&self) -> Result<(), ForwardError> {
        if self.external.is_cancelled() {
            Err(ForwardError::Cancelled)
        } else {
            Ok(())
        }
    }

    fn expired(&self) -> bool {
        self.expiry
            .as_ref()
            .is_some_and(|expiry| expiry.is_expired())
    }

    fn check_expiry(&self) -> Result<(), ForwardError> {
        if self.expired() {
            self.stop.cancel();
            Err(ForwardError::SessionExpired)
        } else {
            Ok(())
        }
    }
}

/// Forward bytes between one TCP connection and a bounded stream frame duplex.
///
/// `transport_in` carries peer frames (`DATA`, `FIN`, `FIN_ACK`, `RESET`,
/// `WINDOW_UPDATE`) and `transport_out` carries local frames. The stream is
/// assumed to be open; `OPEN`, `OPEN_OK` and `OPEN_ERR` are rejected as
/// protocol violations.
///
/// The function returns `Ok(())` only for a complete graceful close: both
/// FINs and both FIN_ACKs were exchanged. Peer `RESET`, unexpected channel
/// closure, malformed frames, credit violations, local I/O failures and
/// cancellation return typed errors after both forwarding tasks stopped.
/// Outbound reservations for frames already queued in `transport_out` remain
/// held until the transport dequeues or drops those frames.
pub async fn forward_tcp_stream<R, W>(
    tcp_read: R,
    tcp_write: W,
    transport_in: mpsc::Receiver<Frame>,
    transport_out: mpsc::Sender<Frame>,
    config: StreamConfig,
    cancel: CancellationToken,
) -> Result<(), ForwardError>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    forward_tcp_stream_with_send_window(
        tcp_read,
        tcp_write,
        transport_in,
        transport_out,
        config,
        config.initial_receive_window,
        cancel,
    )
    .await
}

/// Forward bytes with a separately negotiated peer send window.
///
/// The receive window advertised in `OPEN`/`OPEN_OK` and the send window
/// granted by the peer `OPEN`/`OPEN_OK` are exchanged independently. This
/// variant applies the peer-granted initial send credit while keeping the
/// local advertised receive credit unchanged.
pub async fn forward_tcp_stream_with_send_window<R, W>(
    tcp_read: R,
    tcp_write: W,
    transport_in: mpsc::Receiver<Frame>,
    transport_out: mpsc::Sender<Frame>,
    config: StreamConfig,
    peer_send_window: u32,
    cancel: CancellationToken,
) -> Result<(), ForwardError>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    forward_tcp_stream_with_send_window_and_expiry(
        tcp_read,
        tcp_write,
        transport_in,
        transport_out,
        config,
        peer_send_window,
        cancel,
        None,
    )
    .await
}

/// Forward bytes with a separately negotiated peer send window and an optional
/// suspend-aware session expiry guard checked before forwarding I/O.
///
/// Standalone callers get fresh session and daemon budgets. Session layers
/// reserve the inbound initial credit at admission and use
/// [`forward_tcp_stream_with_send_window_and_expiry_and_budget`] so every
/// stream, direction and session shares the configured budgets.
#[allow(clippy::too_many_arguments)]
pub async fn forward_tcp_stream_with_send_window_and_expiry<R, W>(
    tcp_read: R,
    tcp_write: W,
    transport_in: mpsc::Receiver<Frame>,
    transport_out: mpsc::Sender<Frame>,
    config: StreamConfig,
    peer_send_window: u32,
    cancel: CancellationToken,
    expiry: Option<Arc<dyn SessionExpiry>>,
) -> Result<(), ForwardError>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let daemon = DaemonQueueBudget::new(&config)?;
    let session_budget = SessionQueueBudget::new(&config, daemon)?;
    let _inbound_session_reservation = session_budget.reserve_admission(
        config.initial_receive_window as usize,
        config.max_data_payload,
    )?;
    forward_tcp_stream_inner(
        tcp_read,
        tcp_write,
        transport_in,
        transport_out,
        config,
        peer_send_window,
        cancel,
        expiry,
        session_budget,
    )
    .await
}

/// Forward bytes using shared session/daemon queue budgets.
///
/// The caller must already hold the stream admission reservation for
/// `config.initial_receive_window` in `session_budget`. The forwarder reserves
/// its per-stream inbound budget and every outbound frame atomically across
/// stream, shared session and shared daemon budgets, with RAII release on
/// completion, cancellation or drop.
#[allow(clippy::too_many_arguments)]
pub async fn forward_tcp_stream_with_send_window_and_expiry_and_budget<R, W>(
    tcp_read: R,
    tcp_write: W,
    transport_in: mpsc::Receiver<Frame>,
    transport_out: mpsc::Sender<Frame>,
    config: StreamConfig,
    peer_send_window: u32,
    cancel: CancellationToken,
    expiry: Option<Arc<dyn SessionExpiry>>,
    session_budget: Arc<SessionQueueBudget>,
) -> Result<(), ForwardError>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    forward_tcp_stream_inner(
        tcp_read,
        tcp_write,
        transport_in,
        transport_out,
        config,
        peer_send_window,
        cancel,
        expiry,
        session_budget,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn forward_tcp_stream_inner<R, W>(
    mut tcp_read: R,
    mut tcp_write: W,
    mut transport_in: mpsc::Receiver<Frame>,
    transport_out: mpsc::Sender<Frame>,
    config: StreamConfig,
    peer_send_window: u32,
    cancel: CancellationToken,
    expiry: Option<Arc<dyn SessionExpiry>>,
    session_budget: Arc<SessionQueueBudget>,
) -> Result<(), ForwardError>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let limits = NegotiatedLimits::new(config.max_data_payload)
        .map_err(|_| ForwardError::InvalidConfig("max_data_payload must be in 1..=16384"))?;
    if config.initial_receive_window == 0 {
        return Err(ForwardError::InvalidConfig(
            "initial_receive_window must be positive",
        ));
    }
    if peer_send_window == 0 {
        return Err(ForwardError::InvalidConfig(
            "peer_send_window must be positive",
        ));
    }
    let max_chunk = max_chunk_len(config.max_data_payload)
        .map_err(|_| ForwardError::InvalidConfig("max_data_payload must be positive"))?;

    let mut inbound_stream_budget = QueueBudget::new(QueueScope::Stream, config.stream_queue_limit);
    inbound_stream_budget.try_reserve(config.initial_receive_window as usize)?;
    let outbound_budget = DirectionQueueBudget::new(&config, Arc::clone(&session_budget))?;

    let mut flow = FlowWindow::new(config.initial_receive_window);
    if peer_send_window < config.initial_receive_window {
        flow.consume_send_credit((config.initial_receive_window - peer_send_window) as usize)
            .map_err(|_| ForwardError::InvalidConfig("peer send window could not be applied"))?;
    } else if peer_send_window > config.initial_receive_window {
        flow.apply_window_update(peer_send_window - config.initial_receive_window)
            .map_err(|_| ForwardError::InvalidConfig("peer send window could not be applied"))?;
    }

    let shared = Shared {
        state: Mutex::new(SharedState {
            flow,
            half_close: HalfCloseState::new(EndpointRole::Connector),
            inbound_stream_budget,
        }),
        outbound_budget,
        session_budget,
        window_updated: Notify::new(),
        stop: cancel.child_token(),
        external: cancel,
        expiry,
        graceful: AtomicBool::new(false),
        transport_closed: transport_out.clone(),
    };
    shared.check_expiry()?;

    let control = Arc::new(OutboundControl::new());
    let (data_tx, data_rx) = mpsc::channel::<DataRequest>(1);
    let outbound = OutboundSender {
        control: Arc::clone(&control),
        data: data_tx,
    };

    let uplink = async {
        let result = tcp_to_transport(&shared, &mut tcp_read, &outbound, config, max_chunk).await;
        if result.is_err() {
            shared.stop.cancel();
        }
        result
    };
    let downlink = async {
        let result = transport_to_tcp(
            &shared,
            &mut tcp_write,
            &mut transport_in,
            &outbound,
            &limits,
        )
        .await;
        if result.is_err() {
            shared.stop.cancel();
        }
        result
    };
    let pump = async {
        let result = outbound_pump(&shared, &control, data_rx, transport_out).await;
        if result.is_err() {
            shared.stop.cancel();
        }
        result
    };

    let (uplink_result, downlink_result, pump_result) = tokio::join!(uplink, downlink, pump);

    {
        let mut state = shared.state.lock().await;
        state.inbound_stream_budget.reset();
    }
    // Give an immediately runnable outbound delivery observer a chance to
    // release reservations for frames the transport already dequeued or
    // dropped before this forwarder returns.
    tokio::task::yield_now().await;

    match (uplink_result, downlink_result, pump_result) {
        (Err(error), _, _) => Err(error),
        (_, Err(error), _) => Err(error),
        (_, _, Err(error)) => Err(error),
        (Ok(()), Ok(()), Ok(())) => Ok(()),
    }
}

fn fail_stream<T>(
    shared: &Shared,
    outbound: &OutboundSender,
    code: CloseCode,
    error: ForwardError,
) -> Result<T, ForwardError> {
    outbound.queue_reset(code);
    shared.stop.cancel();
    Err(error)
}

async fn reserve_chunk_slot(
    shared: &Shared,
    outbound: &OutboundSender,
    len: usize,
) -> Result<Option<DirectionReservation>, ForwardError> {
    loop {
        let session_notified = shared.session_budget.released_notify().notified();
        let daemon_notified = shared.session_budget.daemon_released_notify().notified();
        let stream_notified = shared.outbound_budget.released_notify().notified();
        tokio::pin!(session_notified);
        tokio::pin!(daemon_notified);
        tokio::pin!(stream_notified);
        session_notified.as_mut().enable();
        daemon_notified.as_mut().enable();
        stream_notified.as_mut().enable();

        {
            let mut state = shared.state.lock().await;
            if shared.stop.is_cancelled() || state.half_close.is_closed() {
                return Ok(None);
            }
            match shared.outbound_budget.try_reserve(len) {
                Ok(reservation) => {
                    if let Err(error) = state.flow.consume_send_credit(len) {
                        drop(reservation);
                        return fail_stream(shared, outbound, CloseCode::Protocol, error.into());
                    }
                    if let Err(error) = state.half_close.enqueue_local_data(len) {
                        drop(reservation);
                        if error == StreamStateError::StreamClosed {
                            return Ok(None);
                        }
                        return fail_stream(shared, outbound, CloseCode::Protocol, error.into());
                    }
                    return Ok(Some(reservation));
                }
                Err(error)
                    if error.scope() == QueueScope::Stream
                        && error.requested() > error.data_limit() =>
                {
                    return fail_stream(shared, outbound, CloseCode::Limit, error.into());
                }
                Err(_) => {}
            }
        }

        tokio::select! {
            biased;
            () = shared.stop.cancelled() => return Ok(None),
            _ = shared.transport_closed.closed() => {
                shared.stop.cancel();
                return Err(ForwardError::TransportClosed);
            }
            _ = &mut session_notified => {}
            _ = &mut daemon_notified => {}
            _ = &mut stream_notified => {}
        }
        shared.check_expiry()?;
    }
}

async fn send_ordered_frame(
    shared: &Shared,
    outbound: &OutboundSender,
    frame: Frame,
    reservation: Option<DirectionReservation>,
) -> Result<SendOutcome, ForwardError> {
    let (ack_tx, ack_rx) = oneshot::channel();
    let request = DataRequest {
        frame,
        reservation,
        ack: ack_tx,
    };
    let queued = tokio::select! {
        biased;
        () = shared.stop.cancelled() => return Ok(SendOutcome::Stopped),
        result = outbound.data.send(request) => result,
    };
    if queued.is_err() {
        shared.stop.cancel();
        return Err(ForwardError::TransportClosed);
    }
    let acked = tokio::select! {
        biased;
        () = shared.stop.cancelled() => return Ok(SendOutcome::Stopped),
        result = ack_rx => result,
    };
    match acked {
        Ok(()) => Ok(SendOutcome::Queued),
        Err(_) => {
            shared.stop.cancel();
            Err(ForwardError::TransportClosed)
        }
    }
}

async fn emit_uplink_events(
    shared: &Shared,
    outbound: &OutboundSender,
    events: Vec<StreamEvent>,
) -> Result<bool, ForwardError> {
    let mut closed = false;
    for event in events {
        match event {
            StreamEvent::SendFin => {
                match send_ordered_frame(shared, outbound, Frame::Fin, None).await? {
                    SendOutcome::Queued => {}
                    SendOutcome::Stopped => {
                        shared.stop_result()?;
                        return Ok(true);
                    }
                }
            }
            StreamEvent::SendFinAck => {
                outbound.queue_fin_ack();
            }
            StreamEvent::Close => {
                shared.graceful.store(true, Ordering::SeqCst);
                shared.stop.cancel();
                closed = true;
            }
            StreamEvent::Reset | StreamEvent::SessionClosed => {
                shared.stop.cancel();
                closed = true;
            }
        }
    }
    Ok(closed)
}

async fn tcp_to_transport<R: AsyncRead + Unpin>(
    shared: &Shared,
    tcp_read: &mut R,
    outbound: &OutboundSender,
    config: StreamConfig,
    max_chunk: usize,
) -> Result<(), ForwardError> {
    let mut buf = vec![0u8; max_chunk];
    let mut peek_buf = [0u8; 1];
    let mut peeked: Option<u8> = None;
    loop {
        shared.check_expiry()?;
        if shared.stop.is_cancelled() {
            return shared.stop_result();
        }
        let window_notified = shared.window_updated.notified();
        let session_notified = shared.session_budget.released_notify().notified();
        let daemon_notified = shared.session_budget.daemon_released_notify().notified();
        let stream_notified = shared.outbound_budget.released_notify().notified();
        tokio::pin!(window_notified);
        tokio::pin!(session_notified);
        tokio::pin!(daemon_notified);
        tokio::pin!(stream_notified);
        window_notified.as_mut().enable();
        session_notified.as_mut().enable();
        daemon_notified.as_mut().enable();
        stream_notified.as_mut().enable();

        let read_limit = {
            let state = shared.state.lock().await;
            let send_available = usize::try_from(state.flow.send_available()).unwrap_or(usize::MAX);
            let budget_available = shared.outbound_budget.available();
            max_chunk.min(send_available).min(budget_available)
        };
        if read_limit == 0 && peeked.is_none() {
            // With no send credit or budget, a bounded one-byte read still
            // detects local EOF so FIN is queued after any sent DATA without
            // waiting for a WINDOW_UPDATE that peer may withhold until FIN.
            let read_result = tokio::select! {
                biased;
                () = shared.stop.cancelled() => return shared.stop_result(),
                _ = shared.transport_closed.closed() => {
                    shared.stop.cancel();
                    return Err(ForwardError::TransportClosed);
                }
                _ = &mut window_notified => continue,
                _ = &mut session_notified => continue,
                _ = &mut daemon_notified => continue,
                _ = &mut stream_notified => continue,
                result = tcp_read.read(&mut peek_buf) => result,
            };
            shared.check_expiry()?;
            match read_result {
                Ok(0) => {
                    let events = {
                        let mut state = shared.state.lock().await;
                        if shared.stop.is_cancelled() || state.half_close.is_closed() {
                            return shared.stop_result();
                        }
                        match state.half_close.on_local_eof() {
                            Ok(events) => events,
                            Err(StreamStateError::StreamClosed) => return shared.stop_result(),
                            Err(error) => {
                                return fail_stream(
                                    shared,
                                    outbound,
                                    CloseCode::LocalIo,
                                    error.into(),
                                );
                            }
                        }
                    };
                    emit_uplink_events(shared, outbound, events).await?;
                    return Ok(());
                }
                Ok(_) => {
                    peeked = Some(peek_buf[0]);
                    continue;
                }
                Err(error) => {
                    return fail_stream(
                        shared,
                        outbound,
                        CloseCode::LocalIo,
                        ForwardError::TcpRead(error),
                    );
                }
            }
        }
        if read_limit == 0 {
            tokio::select! {
                biased;
                () = shared.stop.cancelled() => return shared.stop_result(),
                _ = shared.transport_closed.closed() => {
                    shared.stop.cancel();
                    return Err(ForwardError::TransportClosed);
                }
                _ = &mut window_notified => {}
                _ = &mut session_notified => {}
                _ = &mut daemon_notified => {}
                _ = &mut stream_notified => {}
            }
            continue;
        }

        let mut single = [0u8; 1];
        let slice: &[u8] = if let Some(byte) = peeked.take() {
            single[0] = byte;
            &single[..]
        } else {
            let read_result = tokio::select! {
                biased;
                () = shared.stop.cancelled() => return shared.stop_result(),
                _ = shared.transport_closed.closed() => {
                    shared.stop.cancel();
                    return Err(ForwardError::TransportClosed);
                }
                result = tcp_read.read(&mut buf[..read_limit]) => result,
            };
            shared.check_expiry()?;
            match read_result {
                Ok(0) => {
                    let events = {
                        let mut state = shared.state.lock().await;
                        if shared.stop.is_cancelled() || state.half_close.is_closed() {
                            return shared.stop_result();
                        }
                        match state.half_close.on_local_eof() {
                            Ok(events) => events,
                            Err(StreamStateError::StreamClosed) => return shared.stop_result(),
                            Err(error) => {
                                return fail_stream(
                                    shared,
                                    outbound,
                                    CloseCode::LocalIo,
                                    error.into(),
                                );
                            }
                        }
                    };
                    emit_uplink_events(shared, outbound, events).await?;
                    return Ok(());
                }
                Ok(read_len) => &buf[..read_len],
                Err(error) => {
                    return fail_stream(
                        shared,
                        outbound,
                        CloseCode::LocalIo,
                        ForwardError::TcpRead(error),
                    );
                }
            }
        };

        let chunks = chunk_data(slice, config.max_data_payload)?;
        for chunk in chunks {
            shared.check_expiry()?;
            let len = chunk.len();
            let Some(reservation) = reserve_chunk_slot(shared, outbound, len).await? else {
                return shared.stop_result();
            };

            let frame = Frame::Data(chunk.to_vec());
            match send_ordered_frame(shared, outbound, frame, Some(reservation)).await? {
                SendOutcome::Queued => {}
                SendOutcome::Stopped => return shared.stop_result(),
            }

            let events = {
                let mut state = shared.state.lock().await;
                if shared.stop.is_cancelled() || state.half_close.is_closed() {
                    return shared.stop_result();
                }
                match state.half_close.on_local_data_sent(len) {
                    Ok(events) => events,
                    Err(StreamStateError::StreamClosed) => return shared.stop_result(),
                    Err(error) => {
                        return fail_stream(shared, outbound, CloseCode::Protocol, error.into());
                    }
                }
            };
            if emit_uplink_events(shared, outbound, events).await? {
                return Ok(());
            }
        }
    }
}

/// Bounded pending inbound DATA storage.
///
/// Small DATA frames are coalesced into chunks of at most
/// [`MAX_DATA_PAYLOAD`] bytes before they are queued for the local TCP writer.
/// Since advertised receive credit is bounded by `INITIAL_RECEIVE_WINDOW`
/// (64 KiB), this limits pending allocations to a small constant number of
/// chunks even under a flood of one-byte frames while the local consumer is
/// blocked.
struct InboundPending {
    chunks: VecDeque<Vec<u8>>,
}

impl InboundPending {
    fn new() -> Self {
        Self {
            chunks: VecDeque::new(),
        }
    }

    fn push(&mut self, payload: Vec<u8>) {
        let mut remaining = payload.as_slice();
        while !remaining.is_empty() {
            if let Some(back) = self.chunks.back_mut()
                && back.len() < MAX_DATA_PAYLOAD
            {
                let take = remaining.len().min(MAX_DATA_PAYLOAD - back.len());
                back.extend_from_slice(&remaining[..take]);
                remaining = &remaining[take..];
                continue;
            }
            let take = remaining.len().min(MAX_DATA_PAYLOAD);
            let mut chunk = Vec::with_capacity(take);
            chunk.extend_from_slice(&remaining[..take]);
            self.chunks.push_back(chunk);
            remaining = &remaining[take..];
        }
    }

    fn pop_front(&mut self) -> Option<Vec<u8>> {
        self.chunks.pop_front()
    }

    fn is_empty(&self) -> bool {
        self.chunks.is_empty()
    }

    #[cfg(test)]
    fn chunk_count(&self) -> usize {
        self.chunks.len()
    }

    #[cfg(test)]
    fn total_bytes(&self) -> usize {
        self.chunks.iter().map(Vec::len).sum()
    }
}

struct DownlinkChunk {
    data: Vec<u8>,
    offset: usize,
}

enum DownlinkStep {
    Wrote(io::Result<usize>),
    Frame(Option<Frame>),
}

async fn transport_to_tcp<W: AsyncWrite + Unpin>(
    shared: &Shared,
    tcp_write: &mut W,
    transport_in: &mut mpsc::Receiver<Frame>,
    outbound: &OutboundSender,
    limits: &NegotiatedLimits,
) -> Result<(), ForwardError> {
    let mut current: Option<DownlinkChunk> = None;
    let mut pending = InboundPending::new();
    let mut remote_fin_pending = false;
    loop {
        shared.check_expiry()?;
        if current.is_none()
            && let Some(data) = pending.pop_front()
        {
            current = Some(DownlinkChunk { data, offset: 0 });
        }

        if remote_fin_pending && current.is_none() && pending.is_empty() {
            let events = {
                let mut state = shared.state.lock().await;
                if shared.stop.is_cancelled() || state.half_close.is_closed() {
                    return shared.stop_result();
                }
                match state.half_close.on_remote_fin() {
                    Ok(events) => events,
                    Err(StreamStateError::StreamClosed) => return shared.stop_result(),
                    Err(error) => {
                        return fail_stream(shared, outbound, CloseCode::Protocol, error.into());
                    }
                }
            };
            let send_ack = events.contains(&StreamEvent::SendFinAck);
            let close = events.contains(&StreamEvent::Close);
            if send_ack {
                let shutdown_result = tokio::select! {
                    biased;
                    () = shared.stop.cancelled() => return shared.stop_result(),
                    _ = shared.transport_closed.closed() => {
                        shared.stop.cancel();
                        return Err(ForwardError::TransportClosed);
                    }
                    result = tcp_write.shutdown() => result,
                };
                if let Err(error) = shutdown_result {
                    return fail_stream(
                        shared,
                        outbound,
                        CloseCode::LocalIo,
                        ForwardError::TcpShutdown(error),
                    );
                }
                outbound.queue_fin_ack();
            }
            remote_fin_pending = false;
            if close {
                shared.graceful.store(true, Ordering::SeqCst);
                shared.stop.cancel();
                return Ok(());
            }
            continue;
        }

        // Always drain inbound frames while forwarding. Pausing transport
        // reads at the high-water mark would hide peer RESET, WINDOW_UPDATE,
        // FIN and FIN_ACK behind buffered DATA and deadlock a blocked writer or
        // reverse direction. Accepted DATA stays bounded by the advertised
        // receive credit/window and the pre-reserved inbound queue budget.
        if shared.stop.is_cancelled() {
            return shared.stop_result();
        }
        let step = if let Some(chunk) = current.as_ref() {
            let write_data = &chunk.data[chunk.offset..];
            tokio::select! {
                biased;
                () = shared.stop.cancelled() => return shared.stop_result(),
                result = tcp_write.write(write_data) => DownlinkStep::Wrote(result),
                frame = transport_in.recv() => DownlinkStep::Frame(frame),
                _ = shared.transport_closed.closed() => {
                    shared.stop.cancel();
                    return Err(ForwardError::TransportClosed);
                }
            }
        } else {
            tokio::select! {
                biased;
                () = shared.stop.cancelled() => return shared.stop_result(),
                frame = transport_in.recv() => DownlinkStep::Frame(frame),
                _ = shared.transport_closed.closed() => {
                    shared.stop.cancel();
                    return Err(ForwardError::TransportClosed);
                }
            }
        };
        shared.check_expiry()?;

        match step {
            DownlinkStep::Wrote(result) => match result {
                Ok(0) => {
                    return fail_stream(
                        shared,
                        outbound,
                        CloseCode::LocalIo,
                        ForwardError::TcpWrite(io::Error::new(
                            io::ErrorKind::WriteZero,
                            "TCP write returned zero bytes",
                        )),
                    );
                }
                Ok(written) => {
                    let complete = {
                        let chunk = current.as_mut().expect("write branch requires current");
                        chunk.offset += written;
                        chunk.offset >= chunk.data.len()
                    };
                    if complete {
                        let chunk = current.take().expect("current chunk disappeared");
                        let len = chunk.data.len();
                        let increment = {
                            let mut state = shared.state.lock().await;
                            if shared.stop.is_cancelled() {
                                return shared.stop_result();
                            }
                            match state.flow.acknowledge_tcp_write(len) {
                                Ok(increment) => increment,
                                Err(error) => {
                                    return fail_stream(
                                        shared,
                                        outbound,
                                        CloseCode::Protocol,
                                        error.into(),
                                    );
                                }
                            }
                        };
                        if increment > 0
                            && let Err(error) = outbound.queue_window_update(increment)
                        {
                            return fail_stream(shared, outbound, CloseCode::Protocol, error);
                        }
                    }
                }
                Err(error) => {
                    return fail_stream(
                        shared,
                        outbound,
                        CloseCode::LocalIo,
                        ForwardError::TcpWrite(error),
                    );
                }
            },
            DownlinkStep::Frame(frame) => {
                let Some(frame) = frame else {
                    {
                        let mut state = shared.state.lock().await;
                        let _ = state.half_close.on_session_loss();
                        shared.stop.cancel();
                    }
                    return Err(ForwardError::TransportClosed);
                };
                if let Err(error) = frame.validate(limits) {
                    return fail_stream(
                        shared,
                        outbound,
                        CloseCode::Protocol,
                        ForwardError::Protocol(error),
                    );
                }

                match frame {
                    Frame::Data(payload) => {
                        if remote_fin_pending {
                            return fail_stream(
                                shared,
                                outbound,
                                CloseCode::Protocol,
                                StreamStateError::RemoteDataAfterFin.into(),
                            );
                        }
                        let len = payload.len();
                        let accepted = {
                            let mut state = shared.state.lock().await;
                            if shared.stop.is_cancelled() || state.half_close.is_closed() {
                                return shared.stop_result();
                            }
                            match state.half_close.on_remote_data(len) {
                                Ok(()) => state.flow.accept_data(len).map_err(ForwardError::from),
                                Err(StreamStateError::StreamClosed) => {
                                    return shared.stop_result();
                                }
                                Err(error) => Err(ForwardError::from(error)),
                            }
                        };
                        if let Err(error) = accepted {
                            return fail_stream(shared, outbound, CloseCode::Protocol, error);
                        }
                        pending.push(payload);
                    }
                    Frame::WindowUpdate { increment } => {
                        let outcome = {
                            let mut state = shared.state.lock().await;
                            if shared.stop.is_cancelled() {
                                return shared.stop_result();
                            }
                            state.flow.apply_window_update(increment)
                        };
                        if let Err(error) = outcome {
                            return fail_stream(
                                shared,
                                outbound,
                                CloseCode::Protocol,
                                error.into(),
                            );
                        }
                        shared.window_updated.notify_one();
                    }
                    Frame::Fin => {
                        remote_fin_pending = true;
                    }
                    Frame::FinAck => {
                        let events = {
                            let mut state = shared.state.lock().await;
                            if shared.stop.is_cancelled() || state.half_close.is_closed() {
                                return shared.stop_result();
                            }
                            match state.half_close.on_fin_ack() {
                                Ok(events) => {
                                    if events.contains(&StreamEvent::Close) {
                                        shared.graceful.store(true, Ordering::SeqCst);
                                        shared.stop.cancel();
                                    }
                                    events
                                }
                                Err(StreamStateError::StreamClosed) => {
                                    return shared.stop_result();
                                }
                                Err(error) => {
                                    return fail_stream(
                                        shared,
                                        outbound,
                                        CloseCode::Protocol,
                                        error.into(),
                                    );
                                }
                            }
                        };
                        if events.contains(&StreamEvent::Close) {
                            return Ok(());
                        }
                    }
                    Frame::Reset(code) => {
                        {
                            let mut state = shared.state.lock().await;
                            let _ = state.half_close.on_reset();
                            shared.stop.cancel();
                        }
                        return Err(ForwardError::Reset(code));
                    }
                    Frame::Open { .. } | Frame::OpenOk { .. } | Frame::OpenErr(_) => {
                        return fail_stream(
                            shared,
                            outbound,
                            CloseCode::Protocol,
                            ForwardError::UnexpectedFrame(frame.opcode()),
                        );
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::AsyncWriteExt;

    struct ForwardHarness {
        shared: Shared,
        control: Arc<OutboundControl>,
        outbound: OutboundSender,
        data_rx: mpsc::Receiver<DataRequest>,
        _transport_closed_rx: mpsc::Receiver<Frame>,
        _session_reservation: crate::budget::SessionBudgetGuard,
    }

    fn forward_harness(config: StreamConfig) -> ForwardHarness {
        let daemon = DaemonQueueBudget::new(&config).expect("daemon budget");
        let session_budget = SessionQueueBudget::new(&config, daemon).expect("session budget");
        let session_reservation = session_budget
            .reserve_admission(
                config.initial_receive_window as usize,
                config.max_data_payload,
            )
            .expect("session reserve");
        let outbound_budget =
            DirectionQueueBudget::new(&config, Arc::clone(&session_budget)).expect("stream budget");
        let mut inbound_stream_budget =
            QueueBudget::new(QueueScope::Stream, config.stream_queue_limit);
        inbound_stream_budget
            .try_reserve(config.initial_receive_window as usize)
            .expect("inbound reserve");
        let cancel = CancellationToken::new();
        let (transport_closed, transport_closed_rx) = mpsc::channel::<Frame>(1);
        let shared = Shared {
            state: Mutex::new(SharedState {
                flow: FlowWindow::new(config.initial_receive_window),
                half_close: HalfCloseState::new(EndpointRole::Connector),
                inbound_stream_budget,
            }),
            outbound_budget,
            session_budget: Arc::clone(&session_budget),
            window_updated: Notify::new(),
            stop: cancel.child_token(),
            external: cancel,
            expiry: None,
            graceful: AtomicBool::new(false),
            transport_closed,
        };
        let control = Arc::new(OutboundControl::new());
        let (data_tx, data_rx) = mpsc::channel::<DataRequest>(1);
        let outbound = OutboundSender {
            control: Arc::clone(&control),
            data: data_tx,
        };
        ForwardHarness {
            shared,
            control,
            outbound,
            data_rx,
            _transport_closed_rx: transport_closed_rx,
            _session_reservation: session_reservation,
        }
    }

    async fn run_queued_data_concurrent_reset_case(extra_yield: bool) {
        let config = StreamConfig {
            initial_receive_window: 16,
            max_data_payload: 16,
            ..StreamConfig::default()
        };
        let ForwardHarness {
            shared,
            control,
            outbound,
            mut data_rx,
            _transport_closed_rx,
            _session_reservation,
        } = forward_harness(config);
        let (mut client, mut tcp_read) = tokio::io::duplex(64);
        client.write_all(b"x").await.expect("write request");
        let max_chunk = max_chunk_len(config.max_data_payload).expect("chunk size");

        let reset = async {
            let request = data_rx.recv().await.expect("queued DATA request");
            let mut state = shared.state.lock().await;
            request.ack.send(()).expect("ack queued DATA");
            tokio::task::yield_now().await;
            if extra_yield {
                tokio::task::yield_now().await;
            }
            let _ = state.half_close.on_reset();
            drop(state);
            // Let the uplink observe the terminal half-close state before
            // stop cancellation, matching the production reset ordering.
            tokio::task::yield_now().await;
            if extra_yield {
                tokio::task::yield_now().await;
            }
            shared.stop.cancel();
        };
        let (result, ()) = tokio::join!(
            tcp_to_transport(&shared, &mut tcp_read, &outbound, config, max_chunk),
            reset
        );
        assert!(result.is_ok(), "unexpected uplink result: {result:?}");
        assert!(
            !control.has_reset(),
            "concurrent peer RESET must not trigger a protocol RESET"
        );
    }

    #[tokio::test(flavor = "current_thread")]
    async fn queued_data_observing_concurrent_reset_does_not_queue_protocol_reset() {
        run_queued_data_concurrent_reset_case(false).await;
    }

    #[tokio::test(flavor = "current_thread")]
    async fn concurrent_teardown_stress_does_not_queue_spurious_reset() {
        for iteration in 0..64 {
            run_queued_data_concurrent_reset_case(iteration % 2 == 0).await;
        }
    }

    #[tokio::test(flavor = "current_thread")]
    async fn terminal_half_close_on_enqueue_path_does_not_queue_reset() {
        let config = StreamConfig {
            initial_receive_window: 16,
            max_data_payload: 16,
            ..StreamConfig::default()
        };
        let ForwardHarness {
            shared,
            control,
            outbound,
            _transport_closed_rx,
            _session_reservation,
            ..
        } = forward_harness(config);
        {
            let mut state = shared.state.lock().await;
            let _ = state.half_close.on_reset();
        }
        let (mut client, mut tcp_read) = tokio::io::duplex(64);
        client.write_all(b"x").await.expect("write request");
        let max_chunk = max_chunk_len(config.max_data_payload).expect("chunk size");
        let result = tcp_to_transport(&shared, &mut tcp_read, &outbound, config, max_chunk).await;
        assert!(result.is_ok(), "unexpected uplink result: {result:?}");
        assert!(
            !control.has_reset(),
            "terminal half-close must not trigger a protocol RESET"
        );
    }

    async fn run_terminal_eof_case(consume_send_credit: bool) {
        let config = StreamConfig {
            initial_receive_window: 16,
            max_data_payload: 16,
            ..StreamConfig::default()
        };
        let ForwardHarness {
            shared,
            control,
            outbound,
            _transport_closed_rx,
            _session_reservation,
            ..
        } = forward_harness(config);
        {
            let mut state = shared.state.lock().await;
            let _ = state.half_close.on_reset();
            if consume_send_credit {
                state
                    .flow
                    .consume_send_credit(config.initial_receive_window as usize)
                    .expect("consume send credit");
            }
        }
        let (mut client, mut tcp_read) = tokio::io::duplex(64);
        client.shutdown().await.expect("shutdown client write half");
        let max_chunk = max_chunk_len(config.max_data_payload).expect("chunk size");
        let result = tcp_to_transport(&shared, &mut tcp_read, &outbound, config, max_chunk).await;
        assert!(result.is_ok(), "unexpected uplink result: {result:?}");
        assert!(
            !control.has_reset(),
            "terminal half-close must not trigger a protocol RESET on EOF"
        );
    }

    #[tokio::test(flavor = "current_thread")]
    async fn terminal_half_close_on_eof_paths_does_not_queue_reset() {
        run_terminal_eof_case(false).await;
        run_terminal_eof_case(true).await;
    }

    #[test]
    fn blocked_local_consumer_one_byte_data_flood_stays_bounded() {
        let window = crate::stream_state::INITIAL_RECEIVE_WINDOW as usize;
        let mut pending = InboundPending::new();
        let mut expected = Vec::with_capacity(window);
        for index in 0..window {
            let byte = (index % 251) as u8;
            expected.push(byte);
            pending.push(vec![byte]);
        }
        assert_eq!(pending.total_bytes(), window);
        assert!(
            pending.chunk_count() <= window.div_ceil(MAX_DATA_PAYLOAD),
            "pending 1-byte DATA frames must coalesce into bounded chunks"
        );
        let mut actual = Vec::with_capacity(window);
        while let Some(chunk) = pending.pop_front() {
            assert!(chunk.len() <= MAX_DATA_PAYLOAD);
            actual.extend_from_slice(&chunk);
        }
        assert_eq!(actual, expected);
    }

    #[test]
    fn inbound_pending_coalesces_and_splits_bounded_chunks() {
        let mut pending = InboundPending::new();
        pending.push(vec![1, 2, 3]);
        pending.push(vec![4; MAX_DATA_PAYLOAD]);
        pending.push(vec![5, 6]);
        assert_eq!(pending.total_bytes(), MAX_DATA_PAYLOAD + 5);
        assert_eq!(pending.chunk_count(), 2);
        let first = pending.pop_front().expect("first chunk");
        assert_eq!(first.len(), MAX_DATA_PAYLOAD);
        assert_eq!(&first[..3], &[1, 2, 3]);
        assert!(first[3..].iter().all(|byte| *byte == 4));
        assert_eq!(pending.chunk_count(), 1);
        let second = pending.pop_front().expect("second chunk");
        assert_eq!(second, vec![4, 4, 4, 5, 6]);
        assert!(pending.is_empty());
    }
}
