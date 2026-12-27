// SPDX-FileCopyrightText: 2026 mxcat contributors
// SPDX-License-Identifier: MPL-2.0

//! Bounded data-channel configuration, labels and backend channel wrapper.
//!
//! The configuration and label types compile without the WebRTC backend. With
//! `webrtc-backend`, `Channel` wraps one ordered reliable WebRTC data channel
//! with one writer, a separate event pump and bounded byte queues.

use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Maximum permits accepted by `tokio::sync::Semaphore`.
///
/// Configuration validation is compiled without the WebRTC backend, so the
/// same bound is kept here and checked before every `Semaphore::new` call.
#[cfg(feature = "webrtc-backend")]
const SEMAPHORE_MAX_PERMITS: usize = tokio::sync::Semaphore::MAX_PERMITS;
#[cfg(not(feature = "webrtc-backend"))]
const SEMAPHORE_MAX_PERMITS: usize = usize::MAX >> 3;

/// Default per-channel WebRTC send-buffer limit.
pub const DEFAULT_SEND_BUFFER_LIMIT_BYTES: usize = 128 * 1024;
/// Default outbound application-queue frame bound per channel.
pub const DEFAULT_OUTBOUND_QUEUE_FRAMES: usize = 64;
/// Default inbound application-queue frame bound per channel.
pub const DEFAULT_RECEIVE_QUEUE_FRAMES: usize = 32;
/// Default inbound application-queue byte bound per channel.
pub const DEFAULT_RECEIVE_QUEUE_BYTES: usize = 256 * 1024;
/// Maximum raw frame size accepted by the adapter.
pub const DEFAULT_MAX_FRAME_BYTES: usize = 16 * 1024;
/// Initial per-stream receive credit advertised by the protocol layer.
pub const DEFAULT_INITIAL_RECEIVE_CREDIT: u32 = 64 * 1024;
/// Maximum per-stream receive credit.
pub const DEFAULT_MAX_RECEIVE_CREDIT: u32 = 256 * 1024;
/// Initial maximum open streams per session.
pub const DEFAULT_MAX_OPEN_STREAMS: usize = 32;
/// Initial per-stream application-queue byte budget.
pub const DEFAULT_PER_STREAM_QUEUE_BYTES: usize = 256 * 1024;
/// Initial per-session stream-queue byte budget.
pub const DEFAULT_PER_SESSION_QUEUE_BYTES: usize = 8 * 1024 * 1024;
/// Initial per-daemon application-queue byte budget.
pub const DEFAULT_PER_DAEMON_QUEUE_BYTES: usize = 64 * 1024 * 1024;
/// Reserved control-traffic budget per session.
pub const DEFAULT_CONTROL_RESERVED_BYTES: usize = 64 * 1024;
/// SCTP receive-buffer (a_rwnd) bound passed to the WebRTC stack.
pub const DEFAULT_SCTP_RECEIVE_BUFFER_BYTES: u32 = 1024 * 1024;
/// Maximum buffered early remote candidates before a remote description.
pub const DEFAULT_MAX_EARLY_CANDIDATES: usize = 64;
/// Bounded signaling event queue capacity.
pub const DEFAULT_SIGNALING_QUEUE_CAPACITY: usize = 128;
/// Bounded accepted-channel queue capacity.
pub const DEFAULT_INCOMING_CHANNEL_QUEUE_CAPACITY: usize = 8;

/// Ordered reliable control channel label.
pub const CONTROL_LABEL: &str = "mxcat.v1.control";
/// Prefix for ordered reliable stream channel labels.
pub const STREAM_LABEL_PREFIX: &str = "mxcat.v1.tcp.";
/// Maximum stream identifier accepted on RTC stream channel labels.
pub const MAX_STREAM_ID: u64 = 4096;

/// Control or stream channel identity.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ChannelKind {
    /// The single ordered reliable control channel.
    Control,
    /// A connector-created ordered reliable TCP stream channel.
    Stream {
        /// Unique stream ID within the session.
        id: u64,
    },
}

impl ChannelKind {
    /// Channel label sent over DCEP.
    pub fn label(self) -> String {
        match self {
            Self::Control => CONTROL_LABEL.to_owned(),
            Self::Stream { id } => stream_label(id),
        }
    }
}

/// Return the control channel label.
pub fn control_label() -> &'static str {
    CONTROL_LABEL
}

/// Format a stream channel label for `id`.
pub fn stream_label(id: u64) -> String {
    format!("{STREAM_LABEL_PREFIX}{id}")
}

/// Parse a control or stream channel label, rejecting malformed stream IDs.
pub fn parse_channel_label(label: &str) -> Option<ChannelKind> {
    if label == CONTROL_LABEL {
        return Some(ChannelKind::Control);
    }
    let rest = label.strip_prefix(STREAM_LABEL_PREFIX)?;
    if rest.is_empty() || !rest.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    if rest.len() > 1 && rest.starts_with('0') {
        return None;
    }
    let id = rest.parse::<u64>().ok()?;
    if id == 0 || id > MAX_STREAM_ID {
        return None;
    }
    Some(ChannelKind::Stream { id })
}

/// Bounded receive-credit configuration hooks for the protocol layer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct CreditConfig {
    /// Initial receive window in bytes; must be non-zero.
    pub initial_receive_credit: u32,
    /// Maximum receive window in bytes; must be at least the initial value.
    pub max_receive_credit: u32,
}

impl Default for CreditConfig {
    fn default() -> Self {
        Self {
            initial_receive_credit: DEFAULT_INITIAL_RECEIVE_CREDIT,
            max_receive_credit: DEFAULT_MAX_RECEIVE_CREDIT,
        }
    }
}

/// Per-channel queue and WebRTC send-buffer configuration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChannelConfig {
    /// Per-channel WebRTC send-buffer limit in bytes. Zero is rejected because
    /// the pinned WebRTC stack treats zero as unbounded.
    pub send_buffer_limit_bytes: usize,
    /// Outbound application queue frame bound.
    pub outbound_queue_frames: usize,
    /// Outbound application queue byte bound.
    pub outbound_queue_bytes: usize,
    /// Inbound application queue frame bound.
    pub receive_queue_frames: usize,
    /// Inbound application queue byte bound.
    pub receive_queue_bytes: usize,
    /// Maximum raw frame size accepted in either direction.
    pub max_frame_bytes: usize,
    /// Receive-credit configuration hooks.
    pub credit: CreditConfig,
}

impl Default for ChannelConfig {
    fn default() -> Self {
        Self {
            send_buffer_limit_bytes: DEFAULT_SEND_BUFFER_LIMIT_BYTES,
            outbound_queue_frames: DEFAULT_OUTBOUND_QUEUE_FRAMES,
            outbound_queue_bytes: DEFAULT_PER_STREAM_QUEUE_BYTES,
            receive_queue_frames: DEFAULT_RECEIVE_QUEUE_FRAMES,
            receive_queue_bytes: DEFAULT_RECEIVE_QUEUE_BYTES,
            max_frame_bytes: DEFAULT_MAX_FRAME_BYTES,
            credit: CreditConfig::default(),
        }
    }
}

impl ChannelConfig {
    /// Validate bounds that must hold for every channel.
    pub fn validate(&self) -> Result<(), ConfigError> {
        if self.send_buffer_limit_bytes == 0 {
            return Err(ConfigError::ZeroSendBufferLimit);
        }
        if self.outbound_queue_frames == 0 {
            return Err(ConfigError::ZeroOutboundQueueFrames);
        }
        if self.outbound_queue_bytes == 0 {
            return Err(ConfigError::ZeroOutboundQueueBytes);
        }
        if self.receive_queue_frames == 0 {
            return Err(ConfigError::ZeroReceiveQueueFrames);
        }
        if self.receive_queue_bytes == 0 {
            return Err(ConfigError::ZeroReceiveQueueBytes);
        }
        if self.max_frame_bytes == 0 {
            return Err(ConfigError::ZeroMaxFrameBytes);
        }
        if self.max_frame_bytes > self.outbound_queue_bytes {
            return Err(ConfigError::FrameExceedsOutboundQueue {
                frame: self.max_frame_bytes,
                queue: self.outbound_queue_bytes,
            });
        }
        if self.max_frame_bytes > self.receive_queue_bytes {
            return Err(ConfigError::FrameExceedsReceiveQueue {
                frame: self.max_frame_bytes,
                queue: self.receive_queue_bytes,
            });
        }
        if self.credit.initial_receive_credit == 0 {
            return Err(ConfigError::ZeroInitialCredit);
        }
        if self.credit.max_receive_credit == 0 {
            return Err(ConfigError::ZeroMaxCredit);
        }
        if self.credit.initial_receive_credit > self.credit.max_receive_credit {
            return Err(ConfigError::InitialCreditExceedsMax);
        }
        if self.credit.max_receive_credit as usize > self.receive_queue_bytes {
            return Err(ConfigError::CreditExceedsReceiveQueue {
                credit: self.credit.max_receive_credit as usize,
                queue: self.receive_queue_bytes,
            });
        }
        if self.send_buffer_limit_bytes > u32::MAX as usize
            || self.outbound_queue_bytes > u32::MAX as usize
            || self.receive_queue_bytes > u32::MAX as usize
        {
            return Err(ConfigError::LimitTooLarge);
        }
        if self.outbound_queue_bytes > SEMAPHORE_MAX_PERMITS
            || self.outbound_queue_frames > SEMAPHORE_MAX_PERMITS
            || self.receive_queue_bytes > SEMAPHORE_MAX_PERMITS
            || self.receive_queue_frames > SEMAPHORE_MAX_PERMITS
            || self.max_frame_bytes > SEMAPHORE_MAX_PERMITS
        {
            return Err(ConfigError::LimitTooLarge);
        }
        Ok(())
    }
}

/// Session-wide limits for streams, control reserve, candidates and queues.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionLimits {
    /// Maximum open stream channels per session.
    pub max_open_streams: usize,
    /// Per-stream application-queue byte budget.
    pub per_stream_queue_bytes: usize,
    /// Per-session stream-queue byte budget.
    pub per_session_queue_bytes: usize,
    /// Per-daemon application-queue byte budget ceiling.
    ///
    /// The RTC session enforces per-stream reservations against
    /// `per_session_queue_bytes`; the runtime shares a daemon-wide TCP queue
    /// budget (64 MiB default) across all sessions in the daemon.
    pub per_daemon_queue_bytes: usize,
    /// Reserved budget for control traffic, independent of stream budgets.
    pub control_reserved_bytes: usize,
    /// Per-channel WebRTC send-buffer limit (zero is rejected).
    pub send_buffer_limit_bytes: usize,
    /// Per-channel outbound frame bound.
    pub outbound_queue_frames: usize,
    /// Per-channel receive frame bound.
    pub receive_queue_frames: usize,
    /// Per-channel receive byte bound.
    pub receive_queue_bytes: usize,
    /// Maximum raw frame size.
    pub max_frame_bytes: usize,
    /// Receive-credit hooks.
    pub credit: CreditConfig,
    /// SCTP receive-buffer (a_rwnd) bound.
    pub sctp_receive_buffer_bytes: u32,
    /// Maximum buffered early remote candidates.
    pub max_early_candidates: usize,
    /// Bounded signaling event queue capacity.
    pub signaling_queue_capacity: usize,
    /// Bounded incoming-channel queue capacity.
    pub incoming_channel_queue_capacity: usize,
}

impl Default for SessionLimits {
    fn default() -> Self {
        Self {
            max_open_streams: DEFAULT_MAX_OPEN_STREAMS,
            per_stream_queue_bytes: DEFAULT_PER_STREAM_QUEUE_BYTES,
            per_session_queue_bytes: DEFAULT_PER_SESSION_QUEUE_BYTES,
            per_daemon_queue_bytes: DEFAULT_PER_DAEMON_QUEUE_BYTES,
            control_reserved_bytes: DEFAULT_CONTROL_RESERVED_BYTES,
            send_buffer_limit_bytes: DEFAULT_SEND_BUFFER_LIMIT_BYTES,
            outbound_queue_frames: DEFAULT_OUTBOUND_QUEUE_FRAMES,
            receive_queue_frames: DEFAULT_RECEIVE_QUEUE_FRAMES,
            receive_queue_bytes: DEFAULT_RECEIVE_QUEUE_BYTES,
            max_frame_bytes: DEFAULT_MAX_FRAME_BYTES,
            credit: CreditConfig::default(),
            sctp_receive_buffer_bytes: DEFAULT_SCTP_RECEIVE_BUFFER_BYTES,
            max_early_candidates: DEFAULT_MAX_EARLY_CANDIDATES,
            signaling_queue_capacity: DEFAULT_SIGNALING_QUEUE_CAPACITY,
            incoming_channel_queue_capacity: DEFAULT_INCOMING_CHANNEL_QUEUE_CAPACITY,
        }
    }
}

impl SessionLimits {
    /// Build a stream channel configuration from session limits.
    pub fn stream_channel_config(&self) -> ChannelConfig {
        ChannelConfig {
            send_buffer_limit_bytes: self.send_buffer_limit_bytes,
            outbound_queue_frames: self.outbound_queue_frames,
            outbound_queue_bytes: self.per_stream_queue_bytes,
            receive_queue_frames: self.receive_queue_frames,
            receive_queue_bytes: self.receive_queue_bytes,
            max_frame_bytes: self.max_frame_bytes,
            credit: self.credit,
        }
    }

    /// Build the control channel configuration using its reserved budget.
    pub fn control_channel_config(&self) -> ChannelConfig {
        ChannelConfig {
            send_buffer_limit_bytes: self.send_buffer_limit_bytes,
            outbound_queue_frames: self.outbound_queue_frames,
            outbound_queue_bytes: self.control_reserved_bytes,
            receive_queue_frames: self.receive_queue_frames,
            receive_queue_bytes: self.receive_queue_bytes,
            max_frame_bytes: self.max_frame_bytes,
            credit: self.credit,
        }
    }

    /// Combined outbound and inbound queue reservation for one stream.
    pub(crate) fn stream_queue_reservation_bytes(&self) -> Option<usize> {
        self.per_stream_queue_bytes
            .checked_add(self.receive_queue_bytes)
    }

    /// Validate every bound and cross-field relationship.
    pub fn validate(&self) -> Result<(), ConfigError> {
        if self.max_open_streams == 0 {
            return Err(ConfigError::ZeroMaxOpenStreams);
        }
        if self.per_stream_queue_bytes == 0 {
            return Err(ConfigError::ZeroPerStreamQueueBytes);
        }
        if self.per_session_queue_bytes == 0 {
            return Err(ConfigError::ZeroPerSessionQueueBytes);
        }
        if self.per_daemon_queue_bytes == 0 {
            return Err(ConfigError::ZeroPerDaemonQueueBytes);
        }
        if self.control_reserved_bytes == 0 {
            return Err(ConfigError::ZeroControlReserve);
        }
        if self.per_stream_queue_bytes > self.per_session_queue_bytes
            || self
                .stream_queue_reservation_bytes()
                .is_none_or(|total| total > self.per_session_queue_bytes)
        {
            return Err(ConfigError::PerStreamExceedsSession);
        }
        if self.per_session_queue_bytes > self.per_daemon_queue_bytes {
            return Err(ConfigError::SessionExceedsDaemon);
        }
        if self.control_reserved_bytes > self.per_daemon_queue_bytes {
            return Err(ConfigError::ControlReserveExceedsDaemon);
        }
        if self.max_early_candidates == 0 {
            return Err(ConfigError::ZeroMaxEarlyCandidates);
        }
        if self.signaling_queue_capacity == 0 {
            return Err(ConfigError::ZeroSignalingQueueCapacity);
        }
        if self.incoming_channel_queue_capacity == 0 {
            return Err(ConfigError::ZeroIncomingChannelQueueCapacity);
        }
        if self.signaling_queue_capacity > SEMAPHORE_MAX_PERMITS
            || self.incoming_channel_queue_capacity > SEMAPHORE_MAX_PERMITS
        {
            return Err(ConfigError::LimitTooLarge);
        }
        if self.sctp_receive_buffer_bytes < 1500 {
            return Err(ConfigError::SctpReceiveBufferTooSmall);
        }
        self.stream_channel_config().validate()?;
        let control = self.control_channel_config();
        if control.max_frame_bytes > control.outbound_queue_bytes {
            return Err(ConfigError::FrameExceedsOutboundQueue {
                frame: control.max_frame_bytes,
                queue: control.outbound_queue_bytes,
            });
        }
        control.validate()?;
        Ok(())
    }
}

/// Configuration validation errors.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum ConfigError {
    /// WebRTC treats zero as unbounded, so zero is rejected.
    #[error(
        "send buffer limit must be non-zero (the pinned WebRTC stack treats zero as unbounded)"
    )]
    ZeroSendBufferLimit,
    /// Outbound frame bound must be positive.
    #[error("outbound queue frame bound must be non-zero")]
    ZeroOutboundQueueFrames,
    /// Outbound byte bound must be positive.
    #[error("outbound queue byte bound must be non-zero")]
    ZeroOutboundQueueBytes,
    /// Receive frame bound must be positive.
    #[error("receive queue frame bound must be non-zero")]
    ZeroReceiveQueueFrames,
    /// Receive byte bound must be positive.
    #[error("receive queue byte bound must be non-zero")]
    ZeroReceiveQueueBytes,
    /// Maximum frame size must be positive.
    #[error("maximum frame size must be non-zero")]
    ZeroMaxFrameBytes,
    /// Frame must fit in one outbound queue.
    #[error("maximum frame {frame} exceeds outbound queue {queue}")]
    FrameExceedsOutboundQueue { frame: usize, queue: usize },
    /// Frame must fit in one receive queue.
    #[error("maximum frame {frame} exceeds receive queue {queue}")]
    FrameExceedsReceiveQueue { frame: usize, queue: usize },
    /// Initial receive credit must be positive.
    #[error("initial receive credit must be non-zero")]
    ZeroInitialCredit,
    /// Maximum receive credit must be positive.
    #[error("maximum receive credit must be non-zero")]
    ZeroMaxCredit,
    /// Initial credit may not exceed the maximum.
    #[error("initial receive credit exceeds maximum receive credit")]
    InitialCreditExceedsMax,
    /// Credit may not exceed the receive queue capacity.
    #[error("maximum receive credit {credit} exceeds receive queue {queue}")]
    CreditExceedsReceiveQueue { credit: usize, queue: usize },
    /// Value cannot be represented by the semaphore/stack counters.
    #[error("configured queue limit is too large for the backend")]
    LimitTooLarge,
    /// Stream count must be positive.
    #[error("maximum open streams must be non-zero")]
    ZeroMaxOpenStreams,
    /// Per-stream budget must be positive.
    #[error("per-stream queue budget must be non-zero")]
    ZeroPerStreamQueueBytes,
    /// Per-session budget must be positive.
    #[error("per-session queue budget must be non-zero")]
    ZeroPerSessionQueueBytes,
    /// Per-daemon budget must be positive.
    #[error("per-daemon queue budget must be non-zero")]
    ZeroPerDaemonQueueBytes,
    /// Control reserve must be positive.
    #[error("control reserved budget must be non-zero")]
    ZeroControlReserve,
    /// One stream may not exceed the whole session budget.
    #[error("per-stream queue budget exceeds per-session budget")]
    PerStreamExceedsSession,
    /// One session may not exceed the daemon budget.
    #[error("per-session queue budget exceeds per-daemon budget")]
    SessionExceedsDaemon,
    /// Control reserve may not exceed the daemon budget.
    #[error("control reserved budget exceeds per-daemon budget")]
    ControlReserveExceedsDaemon,
    /// Early candidate bound must be positive.
    #[error("early candidate bound must be non-zero")]
    ZeroMaxEarlyCandidates,
    /// Signaling queue must be bounded.
    #[error("signaling queue capacity must be non-zero")]
    ZeroSignalingQueueCapacity,
    /// Incoming channel queue must be bounded.
    #[error("incoming channel queue capacity must be non-zero")]
    ZeroIncomingChannelQueueCapacity,
    /// SCTP needs at least the RFC 9260 floor.
    #[error("SCTP receive buffer must be at least 1500 bytes")]
    SctpReceiveBufferTooSmall,
}

/// Channel lifecycle and transport errors.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum ChannelError {
    /// Channel or session closed.
    #[error("channel is closed")]
    Closed,
    /// Channel has not opened yet.
    #[error("channel is not open")]
    NotOpen,
    /// Empty WebRTC messages are invalid.
    #[error("empty frames are invalid")]
    EmptyFrame,
    /// Frame exceeds configured maximum.
    #[error("frame of {size} bytes exceeds maximum {max}")]
    FrameTooLarge { size: usize, max: usize },
    /// Backend failure.
    #[error("WebRTC data channel error: {0}")]
    Backend(String),
    /// Protocol violation detected by the adapter.
    #[error("channel protocol error: {0}")]
    Protocol(String),
}

#[cfg(feature = "webrtc-backend")]
mod backend {
    use std::any::Any;
    use std::collections::VecDeque;
    use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
    use std::sync::{Arc, Mutex, Weak};
    use std::time::Duration;

    use bytes::{Bytes, BytesMut};
    use tokio::sync::mpsc::{self, UnboundedReceiver, UnboundedSender};
    use tokio::sync::{Notify, OwnedSemaphorePermit, Semaphore, oneshot};
    use tokio::task::JoinHandle;
    use tokio_util::sync::CancellationToken;
    use webrtc::data_channel::{DataChannel, DataChannelEvent};

    use super::{ChannelConfig, ChannelError, ChannelKind};

    const CLOSE_DRAIN_TIMEOUT: Duration = Duration::from_secs(1);

    #[derive(Clone)]
    enum BackendChannel {
        WebRtc(Arc<dyn DataChannel>),
        #[cfg(test)]
        Fake(Arc<FakeDataChannel>),
    }

    impl BackendChannel {
        async fn send(&self, data: BytesMut) -> Result<(), String> {
            match self {
                Self::WebRtc(dc) => dc.send(data).await.map_err(|err| err.to_string()),
                #[cfg(test)]
                Self::Fake(fake) => fake.send(data).await,
            }
        }

        async fn poll(&self) -> Option<DataChannelEvent> {
            match self {
                Self::WebRtc(dc) => dc.poll().await,
                #[cfg(test)]
                Self::Fake(fake) => fake.poll().await,
            }
        }

        async fn close(&self) -> Result<(), String> {
            match self {
                Self::WebRtc(dc) => dc.close().await.map_err(|err| err.to_string()),
                #[cfg(test)]
                Self::Fake(fake) => fake.close().await,
            }
        }
    }

    #[cfg(test)]
    struct FakeSendGate {
        entered: Semaphore,
        release: Semaphore,
    }

    #[cfg(test)]
    struct FakeDataChannel {
        events: Mutex<VecDeque<DataChannelEvent>>,
        pending_when_empty: bool,
        close_count: std::sync::atomic::AtomicUsize,
        send_gate: Mutex<Option<Arc<FakeSendGate>>>,
        sent: Mutex<Vec<Vec<u8>>>,
    }

    #[cfg(test)]
    impl FakeDataChannel {
        fn new(events: Vec<DataChannelEvent>) -> Self {
            Self {
                events: Mutex::new(events.into()),
                pending_when_empty: false,
                close_count: std::sync::atomic::AtomicUsize::new(0),
                send_gate: Mutex::new(None),
                sent: Mutex::new(Vec::new()),
            }
        }

        fn new_open(events: Vec<DataChannelEvent>) -> Self {
            Self {
                pending_when_empty: true,
                ..Self::new(events)
            }
        }

        fn with_send_gate(self, gate: Arc<FakeSendGate>) -> Self {
            *self
                .send_gate
                .lock()
                .expect("fake data channel mutex poisoned") = Some(gate);
            self
        }

        async fn send(&self, data: BytesMut) -> Result<(), String> {
            let gate = self
                .send_gate
                .lock()
                .expect("fake data channel mutex poisoned")
                .clone();
            if let Some(gate) = gate {
                gate.entered.add_permits(1);
                let permit = gate
                    .release
                    .acquire()
                    .await
                    .map_err(|_| "fake send gate closed".to_owned())?;
                permit.forget();
            }
            self.sent
                .lock()
                .expect("fake data channel mutex poisoned")
                .push(data.to_vec());
            Ok(())
        }

        fn sent_frames(&self) -> Vec<Vec<u8>> {
            self.sent
                .lock()
                .expect("fake data channel mutex poisoned")
                .clone()
        }

        async fn poll(&self) -> Option<DataChannelEvent> {
            let event = self
                .events
                .lock()
                .expect("fake data channel mutex poisoned")
                .pop_front();
            if event.is_none() && self.pending_when_empty {
                std::future::pending::<()>().await;
            }
            event
        }

        async fn close(&self) -> Result<(), String> {
            self.close_count.fetch_add(1, Ordering::SeqCst);
            Ok(())
        }

        fn close_count(&self) -> usize {
            self.close_count.load(Ordering::SeqCst)
        }
    }

    struct OutboundFrame {
        data: Bytes,
        _byte_permit: OwnedSemaphorePermit,
        _frame_permit: OwnedSemaphorePermit,
    }

    enum OutboundItem {
        Frame(OutboundFrame),
        Flush(oneshot::Sender<Result<(), ChannelError>>),
    }

    struct InboundState {
        frames: VecDeque<Bytes>,
        bytes: usize,
        closed: bool,
        error: Option<ChannelError>,
    }

    struct InboundQueue {
        state: Mutex<InboundState>,
        frame_limit: usize,
        byte_limit: usize,
        not_empty: Notify,
        not_full: Notify,
    }

    impl InboundQueue {
        fn new(frame_limit: usize, byte_limit: usize) -> Self {
            Self {
                state: Mutex::new(InboundState {
                    frames: VecDeque::new(),
                    bytes: 0,
                    closed: false,
                    error: None,
                }),
                frame_limit,
                byte_limit,
                not_empty: Notify::new(),
                not_full: Notify::new(),
            }
        }

        async fn push(&self, frame: Bytes) -> Result<(), ChannelError> {
            loop {
                let notified = self.not_full.notified();
                tokio::pin!(notified);
                notified.as_mut().enable();
                {
                    let mut state = self.state.lock().expect("inbound queue mutex poisoned");
                    if state.closed {
                        return Err(ChannelError::Closed);
                    }
                    if state.frames.len() < self.frame_limit
                        && state.bytes.saturating_add(frame.len()) <= self.byte_limit
                    {
                        state.bytes += frame.len();
                        state.frames.push_back(frame);
                        drop(state);
                        self.not_empty.notify_one();
                        return Ok(());
                    }
                }
                notified.await;
            }
        }

        async fn pop(&self) -> Result<Option<Bytes>, ChannelError> {
            loop {
                let notified = self.not_empty.notified();
                tokio::pin!(notified);
                notified.as_mut().enable();
                {
                    let mut state = self.state.lock().expect("inbound queue mutex poisoned");
                    if let Some(frame) = state.frames.pop_front() {
                        state.bytes -= frame.len();
                        drop(state);
                        self.not_full.notify_waiters();
                        // Ensure a racing push sees a stored permit.
                        self.not_full.notify_one();
                        return Ok(Some(frame));
                    }
                    if state.closed {
                        if let Some(error) = state.error.take() {
                            return Err(error);
                        }
                        return Ok(None);
                    }
                }
                notified.await;
            }
        }

        fn close_graceful(&self) {
            let mut state = self.state.lock().expect("inbound queue mutex poisoned");
            state.closed = true;
            drop(state);
            self.not_empty.notify_waiters();
            self.not_full.notify_waiters();
        }

        fn abort(&self, error: Option<ChannelError>) {
            let mut state = self.state.lock().expect("inbound queue mutex poisoned");
            let was_closed = state.closed;
            state.closed = true;
            state.frames.clear();
            state.bytes = 0;
            // Only the first terminal transition publishes an error. Later
            // close paths may clear frames or propagate the winning error, but
            // must not re-publish an error after a receiver consumed it.
            if !was_closed && let Some(error) = error {
                state.error = Some(error);
            }
            drop(state);
            self.not_empty.notify_waiters();
            self.not_full.notify_waiters();
        }

        fn queued_bytes(&self) -> usize {
            self.state
                .lock()
                .expect("inbound queue mutex poisoned")
                .bytes
        }
    }

    struct ChannelInner {
        kind: ChannelKind,
        label: String,
        dc: Mutex<Option<BackendChannel>>,
        config: ChannelConfig,
        cancel: CancellationToken,
        closed: AtomicBool,
        open: AtomicBool,
        ever_open: AtomicBool,
        writer_done: CancellationToken,
        terminal_error: Mutex<Option<ChannelError>>,
        #[cfg(test)]
        terminal_hook: Mutex<Option<Arc<dyn Fn() + Send + Sync>>>,
        #[cfg(test)]
        terminal_lock_waiters: std::sync::atomic::AtomicUsize,
        open_notify: Notify,
        outbound_bytes: Arc<Semaphore>,
        outbound_frames: Arc<Semaphore>,
        outbound_tx: Mutex<Option<UnboundedSender<OutboundItem>>>,
        inbound: Arc<InboundQueue>,
        buffered_high_hints: AtomicU64,
        buffered_low_hints: AtomicU64,
    }

    impl ChannelInner {
        fn lock_terminal_error(&self) -> std::sync::MutexGuard<'_, Option<ChannelError>> {
            #[cfg(test)]
            self.terminal_lock_waiters.fetch_add(1, Ordering::SeqCst);
            let guard = self
                .terminal_error
                .lock()
                .expect("terminal error mutex poisoned");
            #[cfg(test)]
            self.terminal_lock_waiters.fetch_sub(1, Ordering::SeqCst);
            guard
        }

        fn closed_error(&self) -> ChannelError {
            self.lock_terminal_error()
                .clone()
                .unwrap_or(ChannelError::Closed)
        }

        async fn wait_open_internal(self: &Arc<Self>) -> Result<(), ChannelError> {
            loop {
                let notified = self.open_notify.notified();
                tokio::pin!(notified);
                notified.as_mut().enable();
                if self.closed.load(Ordering::Acquire) {
                    return Err(self.closed_error());
                }
                if self.open.load(Ordering::Acquire) {
                    return Ok(());
                }
                tokio::select! {
                    _ = self.cancel.cancelled() => return Err(self.closed_error()),
                    _ = &mut notified => {}
                }
            }
        }

        async fn wait_open_for_writer(&self) -> Result<(), ChannelError> {
            loop {
                let notified = self.open_notify.notified();
                tokio::pin!(notified);
                notified.as_mut().enable();
                if self.ever_open.load(Ordering::Acquire) {
                    return Ok(());
                }
                if self.closed.load(Ordering::Acquire) {
                    return Err(self.closed_error());
                }
                tokio::select! {
                    _ = self.cancel.cancelled() => return Err(self.closed_error()),
                    _ = &mut notified => {}
                }
            }
        }

        fn reject_pending_flushes(&self, rx: &mut UnboundedReceiver<OutboundItem>) {
            let error = self.closed_error();
            while let Ok(item) = rx.try_recv() {
                if let OutboundItem::Flush(ack) = item {
                    let _ = ack.send(Err(error.clone()));
                }
            }
        }

        async fn writer_loop(
            self: Arc<Self>,
            mut rx: UnboundedReceiver<OutboundItem>,
            dc: BackendChannel,
        ) {
            if self.wait_open_for_writer().await.is_err() {
                self.reject_pending_flushes(&mut rx);
                return;
            }
            loop {
                let item = tokio::select! {
                    biased;
                    _ = self.cancel.cancelled() => {
                        self.reject_pending_flushes(&mut rx);
                        break;
                    }
                    maybe = rx.recv() => match maybe {
                        Some(item) => item,
                        None => break,
                    },
                };
                match item {
                    OutboundItem::Flush(ack) => {
                        let _ = ack.send(Ok(()));
                    }
                    OutboundItem::Frame(frame) => {
                        if self.cancel.is_cancelled() {
                            self.reject_pending_flushes(&mut rx);
                            break;
                        }
                        let OutboundFrame {
                            data,
                            _byte_permit,
                            _frame_permit,
                        } = frame;
                        let payload = BytesMut::from(data.as_ref());
                        let result = tokio::select! {
                            biased;
                            _ = self.cancel.cancelled() => Err(ChannelError::Closed),
                            result = dc.send(payload) => result.map_err(ChannelError::Backend),
                        };
                        drop(_byte_permit);
                        drop(_frame_permit);
                        match result {
                            Ok(()) => {}
                            Err(ChannelError::Closed) => {
                                self.reject_pending_flushes(&mut rx);
                                break;
                            }
                            Err(err) => {
                                self.fail(err);
                                self.reject_pending_flushes(&mut rx);
                                break;
                            }
                        }
                    }
                }
            }
        }

        async fn event_pump_loop(self: Arc<Self>, dc: BackendChannel) {
            loop {
                let event = tokio::select! {
                    biased;
                    _ = self.cancel.cancelled() => break,
                    event = dc.poll() => event,
                };
                let Some(event) = event else {
                    self.mark_remote_closed(None);
                    break;
                };
                match event {
                    DataChannelEvent::OnOpen => {
                        if !self.closed.load(Ordering::Acquire) {
                            self.ever_open.store(true, Ordering::Release);
                            self.open.store(true, Ordering::Release);
                            self.open_notify.notify_waiters();
                        }
                    }
                    DataChannelEvent::OnMessage(message) => {
                        if message.is_string {
                            self.fail(ChannelError::Protocol(
                                "text DataChannel messages are not valid binary frames".to_owned(),
                            ));
                            break;
                        }
                        if message.data.is_empty() {
                            self.fail(ChannelError::EmptyFrame);
                            break;
                        }
                        if message.data.len() > self.config.max_frame_bytes {
                            let err = ChannelError::FrameTooLarge {
                                size: message.data.len(),
                                max: self.config.max_frame_bytes,
                            };
                            self.fail(err);
                            break;
                        }
                        let data = Bytes::copy_from_slice(&message.data);
                        if self.inbound.push(data).await.is_err() {
                            break;
                        }
                    }
                    DataChannelEvent::OnBufferedAmountHigh => {
                        self.buffered_high_hints.fetch_add(1, Ordering::Relaxed);
                    }
                    DataChannelEvent::OnBufferedAmountLow => {
                        self.buffered_low_hints.fetch_add(1, Ordering::Relaxed);
                    }
                    DataChannelEvent::OnClosing => {}
                    DataChannelEvent::OnClose => {
                        self.mark_remote_closed(None);
                        break;
                    }
                    DataChannelEvent::OnError => {
                        self.fail(ChannelError::Backend(
                            "WebRTC reported a data channel error".to_owned(),
                        ));
                        break;
                    }
                    _ => {}
                }
            }
            // Terminal pump exit must wait for the writer to finish draining
            // accepted outbound frames before closing the backend data channel.
            // Closing earlier would discard a terminal OPEN_ERR/RESET frame
            // that the writer already handed to `dc.send`.
            self.writer_done.cancelled().await;
            let _ = dc.close().await;
            self.close_backend().await;
        }

        async fn close_backend(&self) {
            let dc = self
                .dc
                .lock()
                .expect("backend channel mutex poisoned")
                .take();
            if let Some(dc) = dc {
                let _ = dc.close().await;
            }
        }

        /// Establish or reinforce the terminal outcome while holding the
        /// terminal_error mutex across the synchronous inbound queue transition.
        ///
        /// `preserve_frames` keeps already-queued frames for a graceful remote
        /// close. `force_abort` clears inbound frames even when another terminal
        /// outcome already won; it propagates the stored winning error.
        fn publish_terminal(
            &self,
            error: Option<ChannelError>,
            preserve_frames: bool,
            force_abort: bool,
        ) -> bool {
            let mut slot = self.lock_terminal_error();
            let first = !self.closed.load(Ordering::Acquire);
            if first {
                if slot.is_none() {
                    *slot = error;
                }
                #[cfg(test)]
                {
                    let hook = self
                        .terminal_hook
                        .lock()
                        .expect("terminal hook mutex poisoned")
                        .clone();
                    if let Some(hook) = hook {
                        hook();
                    }
                }
                let winning_error = slot.clone();
                // Publish closed/open state before notifying inbound waiters so
                // a receiver that observes the terminal queue error also sees
                // is_closed() immediately.
                self.open.store(false, Ordering::Release);
                self.closed.store(true, Ordering::Release);
                if preserve_frames && winning_error.is_none() {
                    self.inbound.close_graceful();
                } else {
                    self.inbound.abort(winning_error);
                }
            } else if force_abort {
                let winning_error = slot.clone();
                self.inbound.abort(winning_error);
            }
            first
        }

        fn mark_remote_closed(&self, error: Option<ChannelError>) {
            // A backend error observed while another shutdown already closed the
            // channel must not reclassify its terminal outcome (e.g. a graceful
            // or peer-loss close racing local data-channel teardown).
            if !self.publish_terminal(error, true, false) {
                return;
            }
            self.cancel.cancel();
            self.open_notify.notify_waiters();
        }

        fn fail(&self, error: ChannelError) {
            self.mark_remote_closed(Some(error));
        }

        fn begin_shutdown(&self, error: Option<ChannelError>) {
            // Propagate the stored winning error (including one set by a
            // concurrent fail) into the inbound abort so a later `None` cannot
            // close the queue without publishing that error.
            self.publish_terminal(error, false, true);
            self.cancel.cancel();
            self.open_notify.notify_waiters();
        }

        fn begin_close(&self) {
            // Stop new sends and wake blocked waiters without cancelling the
            // writer, so frames accepted before close are still drained to the
            // backend before `Channel::close` cancels and tears down the tasks.
            self.publish_terminal(None, false, true);
            self.open_notify.notify_waiters();
        }
    }

    struct TaskSet {
        handles: Mutex<Vec<JoinHandle<()>>>,
    }

    impl TaskSet {
        fn new(handles: Vec<JoinHandle<()>>) -> Self {
            Self {
                handles: Mutex::new(handles),
            }
        }

        async fn abort_and_await(&self) {
            let handles = std::mem::take(&mut *self.handles.lock().expect("task mutex poisoned"));
            for handle in &handles {
                handle.abort();
            }
            for handle in handles {
                let _ = handle.await;
            }
        }
    }

    struct ChannelHandle {
        inner: Arc<ChannelInner>,
        tasks: TaskSet,
        lease: Mutex<Option<Arc<dyn Any + Send + Sync>>>,
    }

    /// Weak reference to a channel handle used by a session to close channels.
    pub(crate) struct ChannelWeak {
        handle: Weak<ChannelHandle>,
    }

    #[cfg(test)]
    pub(crate) fn dead_channel_weak_for_test() -> ChannelWeak {
        let fake = Arc::new(FakeDataChannel::new(Vec::new()));
        let channel = Channel::from_fake(
            ChannelKind::Stream { id: 1 },
            fake,
            ChannelConfig::default(),
        )
        .expect("fake channel");
        let weak = channel.downgrade();
        drop(channel);
        weak
    }

    impl ChannelWeak {
        pub(crate) fn upgrade(&self) -> Option<Channel> {
            self.handle.upgrade().map(|handle| Channel { handle })
        }

        pub(crate) fn is_alive(&self) -> bool {
            self.handle.strong_count() > 0
        }

        pub(crate) async fn close_if_present(&self) {
            if let Some(channel) = self.upgrade() {
                let _ = channel.close().await;
            }
        }
    }

    impl Drop for ChannelHandle {
        fn drop(&mut self) {
            self.inner.begin_shutdown(None);
            // Let the writer and event pump observe cancellation so the event
            // pump can finish its close_backend cleanup before exiting.
        }
    }

    /// Bounded wrapper around one ordered reliable WebRTC data channel.
    ///
    /// A single writer task awaits send capacity; a separate event pump polls
    /// channel events and applies receiver backpressure through a bounded queue.
    #[derive(Clone)]
    pub struct Channel {
        handle: Arc<ChannelHandle>,
    }

    impl Channel {
        pub(crate) fn from_webrtc(
            kind: ChannelKind,
            dc: Arc<dyn DataChannel>,
            config: ChannelConfig,
        ) -> Result<Self, ChannelError> {
            Self::from_webrtc_with_lease(kind, dc, config, None)
        }

        pub(crate) fn from_webrtc_with_lease(
            kind: ChannelKind,
            dc: Arc<dyn DataChannel>,
            config: ChannelConfig,
            lease: Option<Arc<dyn Any + Send + Sync>>,
        ) -> Result<Self, ChannelError> {
            Self::from_backend(kind, BackendChannel::WebRtc(dc), config, lease)
        }

        #[cfg(test)]
        fn from_fake(
            kind: ChannelKind,
            dc: Arc<FakeDataChannel>,
            config: ChannelConfig,
        ) -> Result<Self, ChannelError> {
            Self::from_backend(kind, BackendChannel::Fake(dc), config, None)
        }

        fn from_backend(
            kind: ChannelKind,
            dc: BackendChannel,
            config: ChannelConfig,
            lease: Option<Arc<dyn Any + Send + Sync>>,
        ) -> Result<Self, ChannelError> {
            config
                .validate()
                .map_err(|err| ChannelError::Protocol(err.to_string()))?;
            let (tx, rx) = mpsc::unbounded_channel();
            let outbound_bytes = Arc::new(Semaphore::new(config.outbound_queue_bytes));
            let outbound_frames = Arc::new(Semaphore::new(config.outbound_queue_frames));
            let inbound = Arc::new(InboundQueue::new(
                config.receive_queue_frames,
                config.receive_queue_bytes,
            ));
            let label = kind.label();
            let inner_dc = dc.clone();
            let writer_dc = dc.clone();
            let pump_dc = dc;
            let inner = Arc::new(ChannelInner {
                kind,
                label,
                dc: Mutex::new(Some(inner_dc)),
                cancel: CancellationToken::new(),
                closed: AtomicBool::new(false),
                open: AtomicBool::new(false),
                ever_open: AtomicBool::new(false),
                writer_done: CancellationToken::new(),
                terminal_error: Mutex::new(None),
                #[cfg(test)]
                terminal_hook: Mutex::new(None),
                #[cfg(test)]
                terminal_lock_waiters: std::sync::atomic::AtomicUsize::new(0),
                open_notify: Notify::new(),
                outbound_bytes,
                outbound_frames,
                outbound_tx: Mutex::new(Some(tx)),
                inbound,
                config,
                buffered_high_hints: AtomicU64::new(0),
                buffered_low_hints: AtomicU64::new(0),
            });
            let writer = {
                let inner = Arc::clone(&inner);
                tokio::spawn(async move {
                    Arc::clone(&inner).writer_loop(rx, writer_dc).await;
                    inner.writer_done.cancel();
                })
            };
            let pump = {
                let inner = Arc::clone(&inner);
                tokio::spawn(async move { inner.event_pump_loop(pump_dc).await })
            };
            Ok(Self {
                handle: Arc::new(ChannelHandle {
                    inner,
                    tasks: TaskSet::new(vec![writer, pump]),
                    lease: Mutex::new(lease),
                }),
            })
        }

        pub(crate) fn downgrade(&self) -> ChannelWeak {
            ChannelWeak {
                handle: Arc::downgrade(&self.handle),
            }
        }

        /// Channel identity.
        pub fn kind(&self) -> ChannelKind {
            self.handle.inner.kind
        }

        /// Channel label.
        pub fn label(&self) -> &str {
            &self.handle.inner.label
        }

        /// Whether the channel has received `OnOpen`.
        pub fn is_open(&self) -> bool {
            self.handle.inner.open.load(Ordering::Acquire)
                && !self.handle.inner.closed.load(Ordering::Acquire)
        }

        /// Whether the channel is closed or closing.
        pub fn is_closed(&self) -> bool {
            self.handle.inner.closed.load(Ordering::Acquire)
        }

        /// Wait until the channel opens or closes.
        pub async fn wait_open(&self) -> Result<(), ChannelError> {
            self.handle.inner.wait_open_internal().await
        }

        /// Queue one raw frame for sending, awaiting bounded capacity.
        ///
        /// The returned future completes once the frame is accepted into the
        /// bounded outbound queue. Bytes stay reserved until the single writer
        /// finishes handing the frame to the WebRTC stack or the channel closes.
        pub async fn send(&self, data: impl AsRef<[u8]>) -> Result<(), ChannelError> {
            let inner = &self.handle.inner;
            let payload = data.as_ref();
            if payload.is_empty() {
                return Err(ChannelError::EmptyFrame);
            }
            if payload.len() > inner.config.max_frame_bytes {
                return Err(ChannelError::FrameTooLarge {
                    size: payload.len(),
                    max: inner.config.max_frame_bytes,
                });
            }
            let len = u32::try_from(payload.len()).map_err(|_| ChannelError::FrameTooLarge {
                size: payload.len(),
                max: inner.config.max_frame_bytes,
            })?;
            if inner.closed.load(Ordering::Acquire) {
                return Err(inner.closed_error());
            }

            let byte_permit = tokio::select! {
                _ = inner.cancel.cancelled() => return Err(inner.closed_error()),
                permit = Arc::clone(&inner.outbound_bytes).acquire_many_owned(len) => {
                    permit.map_err(|_| ChannelError::Closed)?
                }
            };
            let frame_permit = tokio::select! {
                _ = inner.cancel.cancelled() => return Err(inner.closed_error()),
                permit = Arc::clone(&inner.outbound_frames).acquire_owned() => {
                    permit.map_err(|_| ChannelError::Closed)?
                }
            };
            if inner.closed.load(Ordering::Acquire) {
                return Err(inner.closed_error());
            }
            let frame = OutboundFrame {
                data: Bytes::copy_from_slice(payload),
                _byte_permit: byte_permit,
                _frame_permit: frame_permit,
            };
            let sender = inner
                .outbound_tx
                .lock()
                .expect("outbound sender mutex poisoned");
            let under = sender.as_ref().ok_or_else(|| inner.closed_error())?;
            if inner.closed.load(Ordering::Acquire) {
                return Err(inner.closed_error());
            }
            under
                .send(OutboundItem::Frame(frame))
                .map_err(|_| inner.closed_error())?;
            Ok(())
        }

        /// Wait until every frame accepted by [`send`](Self::send) before this
        /// call has been handed to the underlying WebRTC data channel.
        ///
        /// The acknowledgement is ordered behind those frames and resolves
        /// only after the writer task observed `dc.send` return `Ok`. It fails
        /// with the terminal channel error if the writer aborts or the channel
        /// closes before the barrier is reached.
        pub async fn flush(&self) -> Result<(), ChannelError> {
            let inner = &self.handle.inner;
            let (ack_tx, ack_rx) = oneshot::channel();
            {
                let sender = inner
                    .outbound_tx
                    .lock()
                    .expect("outbound sender mutex poisoned");
                let Some(sender) = sender.as_ref() else {
                    return Err(inner.closed_error());
                };
                if inner.closed.load(Ordering::Acquire) {
                    return Err(inner.closed_error());
                }
                sender
                    .send(OutboundItem::Flush(ack_tx))
                    .map_err(|_| inner.closed_error())?;
            }
            tokio::select! {
                biased;
                _ = inner.cancel.cancelled() => Err(inner.closed_error()),
                result = ack_rx => match result {
                    Ok(outcome) => outcome,
                    Err(_) => Err(inner.closed_error()),
                },
            }
        }

        /// Receive the next raw frame, or `Ok(None)` on orderly close.
        pub async fn recv(&self) -> Result<Option<Bytes>, ChannelError> {
            self.handle.inner.inbound.pop().await
        }

        /// Close the channel after draining frames accepted before close,
        /// then cancel blocked waiters and release reservations.
        pub async fn close(&self) -> Result<(), ChannelError> {
            self.handle.inner.begin_close();
            let sender = self
                .handle
                .inner
                .outbound_tx
                .lock()
                .expect("outbound sender mutex poisoned")
                .take();
            drop(sender);
            self.handle
                .lease
                .lock()
                .expect("channel lease mutex poisoned")
                .take();
            let _ = tokio::time::timeout(
                CLOSE_DRAIN_TIMEOUT,
                self.handle.inner.writer_done.cancelled(),
            )
            .await;
            // A peer that stops reading can leave the backend send blocked
            // forever. Cancel the writer after the bounded drain deadline so
            // close/shutdown always completes and releases the peer connection.
            self.handle.inner.cancel.cancel();
            self.handle.inner.open_notify.notify_waiters();
            self.handle.inner.close_backend().await;
            self.handle.tasks.abort_and_await().await;
            Ok(())
        }

        /// Bytes currently reserved in the outbound application queue and writer.
        pub fn outbound_reserved_bytes(&self) -> usize {
            let inner = &self.handle.inner;
            inner
                .config
                .outbound_queue_bytes
                .saturating_sub(inner.outbound_bytes.available_permits())
        }

        /// Bytes currently queued in the bounded inbound application queue.
        pub fn inbound_queued_bytes(&self) -> usize {
            self.handle.inner.inbound.queued_bytes()
        }

        /// Counts of high/low buffered-amount notifications (scheduling hints only).
        pub fn buffered_amount_hint_counts(&self) -> (u64, u64) {
            (
                self.handle
                    .inner
                    .buffered_high_hints
                    .load(Ordering::Relaxed),
                self.handle.inner.buffered_low_hints.load(Ordering::Relaxed),
            )
        }
    }

    #[cfg(test)]
    mod tests {
        use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
        use std::sync::{Arc, Mutex};
        use std::task::Poll;
        use std::time::Duration;

        use bytes::BytesMut;
        use tokio::sync::Semaphore;
        use tokio::sync::mpsc::{self, UnboundedReceiver};
        use tokio_util::sync::CancellationToken;
        use webrtc::data_channel::{DataChannelEvent, RTCDataChannelMessage};

        use super::{
            Channel, ChannelConfig, ChannelError, ChannelHandle, ChannelInner, ChannelKind,
            FakeDataChannel, FakeSendGate, InboundQueue, OutboundItem, TaskSet,
        };

        fn binary_message(data: &[u8]) -> DataChannelEvent {
            DataChannelEvent::OnMessage(RTCDataChannelMessage {
                is_string: false,
                data: BytesMut::from(data),
            })
        }

        fn text_message(data: &[u8]) -> DataChannelEvent {
            DataChannelEvent::OnMessage(RTCDataChannelMessage {
                is_string: true,
                data: BytesMut::from(data),
            })
        }

        async fn recv_with_timeout(
            channel: &Channel,
        ) -> Result<Option<bytes::Bytes>, ChannelError> {
            tokio::time::timeout(Duration::from_secs(1), channel.recv())
                .await
                .expect("channel recv timeout")
        }

        fn test_inner(
            config: ChannelConfig,
        ) -> (Arc<ChannelInner>, UnboundedReceiver<OutboundItem>) {
            let (outbound_tx, outbound_rx) = mpsc::unbounded_channel();
            let inbound = Arc::new(InboundQueue::new(
                config.receive_queue_frames,
                config.receive_queue_bytes,
            ));
            let kind = ChannelKind::Stream { id: 99 };
            let inner = Arc::new(ChannelInner {
                kind,
                label: kind.label(),
                dc: Mutex::new(None),
                cancel: CancellationToken::new(),
                closed: AtomicBool::new(false),
                open: AtomicBool::new(false),
                ever_open: AtomicBool::new(false),
                writer_done: CancellationToken::new(),
                terminal_error: Mutex::new(None),
                terminal_hook: Mutex::new(None),
                terminal_lock_waiters: std::sync::atomic::AtomicUsize::new(0),
                open_notify: tokio::sync::Notify::new(),
                outbound_bytes: Arc::new(Semaphore::new(config.outbound_queue_bytes)),
                outbound_frames: Arc::new(Semaphore::new(config.outbound_queue_frames)),
                outbound_tx: Mutex::new(Some(outbound_tx)),
                inbound,
                config,
                buffered_high_hints: AtomicU64::new(0),
                buffered_low_hints: AtomicU64::new(0),
            });
            (inner, outbound_rx)
        }

        fn test_channel(inner: Arc<ChannelInner>) -> Channel {
            Channel {
                handle: Arc::new(ChannelHandle {
                    inner,
                    tasks: TaskSet::new(Vec::new()),
                    lease: Mutex::new(None),
                }),
            }
        }

        #[test]
        fn semaphore_limit_exceeding_config_is_rejected_before_construction() {
            let over = Semaphore::MAX_PERMITS + 1;
            let configs = [
                ChannelConfig {
                    outbound_queue_frames: over,
                    ..ChannelConfig::default()
                },
                ChannelConfig {
                    receive_queue_frames: over,
                    ..ChannelConfig::default()
                },
                ChannelConfig {
                    outbound_queue_bytes: over,
                    ..ChannelConfig::default()
                },
                ChannelConfig {
                    receive_queue_bytes: over,
                    ..ChannelConfig::default()
                },
                ChannelConfig {
                    max_frame_bytes: over,
                    outbound_queue_bytes: over,
                    receive_queue_bytes: over,
                    credit: super::super::CreditConfig {
                        initial_receive_credit: 1,
                        max_receive_credit: 1,
                    },
                    ..ChannelConfig::default()
                },
            ];
            for config in configs {
                let fake = Arc::new(FakeDataChannel::new(Vec::new()));
                let result = Channel::from_fake(ChannelKind::Control, fake, config);
                assert!(
                    matches!(result, Err(ChannelError::Protocol(_))),
                    "over-limit config must be rejected before Semaphore::new: {:?}",
                    result.err()
                );
            }
        }

        fn poll_once<F: std::future::Future>(
            future: std::pin::Pin<&mut F>,
        ) -> std::task::Poll<F::Output> {
            let mut context = std::task::Context::from_waker(std::task::Waker::noop());
            future.poll(&mut context)
        }

        fn install_pause_hook(
            inner: &ChannelInner,
        ) -> (Arc<std::sync::Barrier>, Arc<std::sync::Barrier>) {
            let entered = Arc::new(std::sync::Barrier::new(2));
            let release = Arc::new(std::sync::Barrier::new(2));
            let hook_entered = Arc::clone(&entered);
            let hook_release = Arc::clone(&release);
            *inner
                .terminal_hook
                .lock()
                .expect("terminal hook mutex poisoned") = Some(Arc::new(move || {
                hook_entered.wait();
                hook_release.wait();
            }));
            (entered, release)
        }

        fn wait_for_terminal_lock_waiter(inner: &ChannelInner) {
            let deadline = std::time::Instant::now() + Duration::from_secs(5);
            while inner.terminal_lock_waiters.load(Ordering::SeqCst) == 0 {
                assert!(
                    std::time::Instant::now() < deadline,
                    "racing closer never attempted the terminal_error lock"
                );
                std::thread::yield_now();
            }
        }

        #[test]
        fn terminal_error_published_before_closed_and_cancel_visible() {
            let (inner, _rx) = test_inner(ChannelConfig::default());
            let (entered, release) = install_pause_hook(&inner);
            let worker_inner = Arc::clone(&inner);
            let worker = std::thread::spawn(move || {
                worker_inner.fail(ChannelError::Backend("boom".to_owned()));
            });
            entered.wait();
            assert!(
                !inner.closed.load(Ordering::Acquire),
                "closed became visible while terminal error was unpublished"
            );
            assert!(
                !inner.cancel.is_cancelled(),
                "cancel became visible while terminal error was unpublished"
            );
            release.wait();
            worker.join().expect("fail thread panicked");
            assert!(inner.cancel.is_cancelled());
            assert!(inner.closed.load(Ordering::Acquire));
            assert_eq!(
                inner.closed_error(),
                ChannelError::Backend("boom".to_owned())
            );
        }

        #[test]
        fn racing_close_and_fail_publish_same_terminal_error_to_all_waiters() {
            let config = ChannelConfig {
                outbound_queue_bytes: 8,
                outbound_queue_frames: 2,
                max_frame_bytes: 8,
                receive_queue_bytes: 16,
                receive_queue_frames: 2,
                credit: super::super::CreditConfig {
                    initial_receive_credit: 8,
                    max_receive_credit: 16,
                },
                ..ChannelConfig::default()
            };
            let (inner, _rx) = test_inner(config);
            let channel = test_channel(Arc::clone(&inner));
            {
                let mut first_send = std::pin::pin!(channel.send([1u8; 8]));
                assert_eq!(poll_once(first_send.as_mut()), Poll::Ready(Ok(())));
            }

            let mut recv_future = std::pin::pin!(channel.recv());
            assert!(matches!(poll_once(recv_future.as_mut()), Poll::Pending));
            let open_inner = Arc::clone(&inner);
            let mut open_future = std::pin::pin!(open_inner.wait_open_internal());
            assert!(matches!(poll_once(open_future.as_mut()), Poll::Pending));
            let mut send_future = std::pin::pin!(channel.send([2u8; 8]));
            assert!(
                matches!(poll_once(send_future.as_mut()), Poll::Pending),
                "second send must be blocked on exhausted outbound permits"
            );

            let error = ChannelError::Backend("terminal boom".to_owned());
            let (entered, release) = install_pause_hook(&inner);
            let fail_inner = Arc::clone(&inner);
            let fail_error = error.clone();
            let fail_worker = std::thread::spawn(move || {
                fail_inner.fail(fail_error);
            });
            // The fail path now holds terminal_error inside publish_terminal.
            entered.wait();
            let close_inner = Arc::clone(&inner);
            let close_worker = std::thread::spawn(move || {
                close_inner.begin_shutdown(None);
            });
            // Deterministically observe the racing closer blocked on the
            // terminal_error lock while fail still owns it.
            wait_for_terminal_lock_waiter(&inner);
            release.wait();
            fail_worker.join().expect("fail thread panicked");
            close_worker.join().expect("close thread panicked");

            assert_eq!(
                poll_once(recv_future.as_mut()),
                Poll::Ready(Err(error.clone())),
                "recv waiter must observe the winning terminal error"
            );
            assert_eq!(
                poll_once(open_future.as_mut()),
                Poll::Ready(Err(error.clone())),
                "wait_open must observe the winning terminal error"
            );
            assert_eq!(
                poll_once(send_future.as_mut()),
                Poll::Ready(Err(error.clone())),
                "blocked send must observe the winning terminal error"
            );
            assert_eq!(inner.closed_error(), error);
        }

        #[tokio::test]
        async fn text_message_with_valid_frame_bytes_is_rejected_without_queueing() {
            // OPEN with 16 KiB receive credit is a valid encoded frame if read as binary.
            let fake = Arc::new(FakeDataChannel::new(vec![
                text_message(&[1, 0, 0, 0x40, 0]),
                binary_message(&[4, b'o', b'k']),
            ]));
            let channel =
                Channel::from_fake(ChannelKind::Control, fake, ChannelConfig::default()).unwrap();
            let err = recv_with_timeout(&channel)
                .await
                .expect_err("text message must be rejected");
            assert!(matches!(err, ChannelError::Protocol(_)), "{err:?}");
            assert_eq!(channel.inbound_queued_bytes(), 0);
            assert!(channel.is_closed());
        }

        #[tokio::test]
        async fn oversized_binary_message_is_rejected_without_copying_or_queueing() {
            let config = ChannelConfig {
                max_frame_bytes: 8,
                ..ChannelConfig::default()
            };
            let fake = Arc::new(FakeDataChannel::new(vec![
                binary_message(&[4; 64]),
                binary_message(&[4, b'o', b'k']),
            ]));
            let channel = Channel::from_fake(ChannelKind::Stream { id: 1 }, fake, config).unwrap();
            let err = recv_with_timeout(&channel)
                .await
                .expect_err("oversized message must be rejected");
            assert_eq!(
                err,
                ChannelError::FrameTooLarge { size: 64, max: 8 },
                "{err:?}"
            );
            assert_eq!(channel.inbound_queued_bytes(), 0);
            assert!(channel.is_closed());
        }

        #[tokio::test]
        async fn empty_binary_message_is_rejected_without_queueing() {
            let fake = Arc::new(FakeDataChannel::new(vec![
                binary_message(&[]),
                binary_message(&[4, b'o', b'k']),
            ]));
            let channel = Channel::from_fake(
                ChannelKind::Stream { id: 2 },
                fake,
                ChannelConfig::default(),
            )
            .unwrap();
            let err = recv_with_timeout(&channel)
                .await
                .expect_err("empty message must be rejected");
            assert_eq!(err, ChannelError::EmptyFrame, "{err:?}");
            assert_eq!(channel.inbound_queued_bytes(), 0);
            assert!(channel.is_closed());
        }

        #[tokio::test]
        async fn bounded_binary_message_is_queued_once() {
            let config = ChannelConfig {
                max_frame_bytes: 8,
                ..ChannelConfig::default()
            };
            let fake = Arc::new(FakeDataChannel::new(vec![binary_message(&[4, b'o', b'k'])]));
            let channel = Channel::from_fake(ChannelKind::Stream { id: 3 }, fake, config).unwrap();
            let frame = recv_with_timeout(&channel)
                .await
                .expect("recv")
                .expect("frame");
            assert_eq!(&frame[..], &[4, b'o', b'k']);
            assert_eq!(channel.inbound_queued_bytes(), 0);
        }

        #[tokio::test]
        async fn dropping_open_channel_closes_backend() {
            let fake = Arc::new(FakeDataChannel::new_open(vec![DataChannelEvent::OnOpen]));
            let channel = Channel::from_fake(
                ChannelKind::Stream { id: 4 },
                Arc::clone(&fake),
                ChannelConfig::default(),
            )
            .unwrap();
            tokio::time::timeout(Duration::from_secs(1), async {
                while !channel.is_open() {
                    tokio::task::yield_now().await;
                }
            })
            .await
            .expect("channel did not open");
            assert_eq!(fake.close_count(), 0);
            drop(channel);
            tokio::time::timeout(Duration::from_secs(1), async {
                while fake.close_count() == 0 {
                    tokio::task::yield_now().await;
                }
            })
            .await
            .expect("dropping channel did not close backend");
        }

        async fn wait_open(channel: &Channel) {
            tokio::time::timeout(Duration::from_secs(1), async {
                while !channel.is_open() {
                    tokio::task::yield_now().await;
                }
            })
            .await
            .expect("channel did not open");
        }

        #[tokio::test]
        async fn flush_resolves_after_writer_hands_frame_to_backend() {
            let gate = Arc::new(FakeSendGate {
                entered: Semaphore::new(0),
                release: Semaphore::new(0),
            });
            let fake = Arc::new(
                FakeDataChannel::new_open(vec![DataChannelEvent::OnOpen])
                    .with_send_gate(Arc::clone(&gate)),
            );
            let channel = Channel::from_fake(
                ChannelKind::Stream { id: 5 },
                Arc::clone(&fake),
                ChannelConfig::default(),
            )
            .unwrap();
            wait_open(&channel).await;

            channel.send(b"terminal").await.expect("queue frame");
            let mut flush_task = tokio::spawn({
                let channel = channel.clone();
                async move { channel.flush().await }
            });
            let _entered = tokio::time::timeout(Duration::from_secs(1), gate.entered.acquire())
                .await
                .expect("writer did not enter backend send")
                .expect("send gate closed");
            tokio::select! {
                result = &mut flush_task => {
                    panic!("flush resolved before backend send completed: {result:?}")
                }
                () = tokio::time::sleep(Duration::from_millis(50)) => {}
            }
            assert!(fake.sent_frames().is_empty());

            gate.release.add_permits(1);
            tokio::time::timeout(Duration::from_secs(1), flush_task)
                .await
                .expect("flush timeout")
                .expect("flush task panicked")
                .expect("flush failed");
            assert_eq!(fake.sent_frames(), vec![b"terminal".to_vec()]);
            channel.close().await.expect("close");
        }

        #[tokio::test]
        async fn close_bounds_stalled_backend_send_and_releases_resources() {
            let gate = Arc::new(FakeSendGate {
                entered: Semaphore::new(0),
                release: Semaphore::new(0),
            });
            let fake = Arc::new(
                FakeDataChannel::new_open(vec![DataChannelEvent::OnOpen])
                    .with_send_gate(Arc::clone(&gate)),
            );
            let channel = Channel::from_fake(
                ChannelKind::Stream { id: 7 },
                Arc::clone(&fake),
                ChannelConfig::default(),
            )
            .unwrap();
            wait_open(&channel).await;

            channel.send(b"terminal").await.expect("queue frame");
            let close_task = tokio::spawn({
                let channel = channel.clone();
                async move { channel.close().await }
            });
            let _entered = tokio::time::timeout(Duration::from_secs(1), gate.entered.acquire())
                .await
                .expect("writer did not enter backend send")
                .expect("send gate closed");

            tokio::time::timeout(Duration::from_secs(3), close_task)
                .await
                .expect("close hung on stalled backend send")
                .expect("close task panicked")
                .expect("close failed");
            assert!(channel.is_closed());
            assert!(fake.sent_frames().is_empty());
            assert!(fake.close_count() > 0, "backend was not closed");
            assert!(channel.send(b"after").await.is_err());
        }

        #[tokio::test]
        async fn close_drains_accepted_frame_behind_gated_backend_send() {
            let gate = Arc::new(FakeSendGate {
                entered: Semaphore::new(0),
                release: Semaphore::new(0),
            });
            let fake = Arc::new(
                FakeDataChannel::new_open(vec![DataChannelEvent::OnOpen])
                    .with_send_gate(Arc::clone(&gate)),
            );
            let channel = Channel::from_fake(
                ChannelKind::Stream { id: 6 },
                Arc::clone(&fake),
                ChannelConfig::default(),
            )
            .unwrap();
            wait_open(&channel).await;

            channel.send(b"terminal").await.expect("queue frame");
            let mut close_task = tokio::spawn({
                let channel = channel.clone();
                async move { channel.close().await }
            });
            let _entered = tokio::time::timeout(Duration::from_secs(1), gate.entered.acquire())
                .await
                .expect("writer did not enter backend send")
                .expect("send gate closed");
            tokio::select! {
                result = &mut close_task => {
                    panic!("close returned before backend send completed: {result:?}")
                }
                () = tokio::time::sleep(Duration::from_millis(50)) => {}
            }
            assert!(fake.sent_frames().is_empty());

            gate.release.add_permits(1);
            tokio::time::timeout(Duration::from_secs(1), close_task)
                .await
                .expect("close timeout")
                .expect("close task panicked")
                .expect("close failed");
            assert_eq!(fake.sent_frames(), vec![b"terminal".to_vec()]);
        }
    }
}

#[cfg(feature = "webrtc-backend")]
pub use backend::Channel;
#[cfg(feature = "webrtc-backend")]
pub(crate) use backend::ChannelWeak;
#[cfg(all(test, feature = "webrtc-backend"))]
pub(crate) use backend::dead_channel_weak_for_test;

#[cfg(test)]
mod label_tests {
    use super::{ChannelKind, MAX_STREAM_ID, parse_channel_label, stream_label};

    #[test]
    fn stream_id_upper_bound_is_enforced() {
        assert_eq!(MAX_STREAM_ID, 4096);
        assert_eq!(
            parse_channel_label(&stream_label(4096)),
            Some(ChannelKind::Stream { id: 4096 })
        );
        for invalid in [
            "mxcat.v1.tcp.0",
            "mxcat.v1.tcp.04096",
            "mxcat.v1.tcp.4097",
            "mxcat.v1.tcp.5000",
            "mxcat.v1.tcp.18446744073709551616",
        ] {
            assert_eq!(parse_channel_label(invalid), None, "{invalid:?}");
        }
    }
}
