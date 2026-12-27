// SPDX-FileCopyrightText: 2026 mxcat contributors
// SPDX-License-Identifier: MPL-2.0

//! Pure TCP stream state: framing, credit windows, queue budgets and
//! half-close lifecycle.
//!
//! This module contains no sockets, timers or runtime tasks. Every operation
//! is deterministic and returns explicit state or typed errors so the I/O
//! layer can enforce bounded queues and ordered half-close semantics.

use std::fmt;

/// Initial receive credit advertised by OPEN and OPEN_OK.
pub const INITIAL_RECEIVE_WINDOW: u32 = 64 * 1024;
/// Maximum DATA payload bytes carried in one frame.
pub const MAX_DATA_PAYLOAD: usize = 16 * 1024;
/// Application queue limit per stream and direction.
pub const STREAM_QUEUE_LIMIT: usize = 256 * 1024;
/// Application queue limit per session.
pub const SESSION_QUEUE_LIMIT: usize = 8 * 1024 * 1024;
/// Application queue limit per daemon.
pub const DAEMON_QUEUE_LIMIT: usize = 64 * 1024 * 1024;
/// Maximum open streams admitted per session.
pub const MAX_STREAMS_PER_SESSION: usize = 32;
/// High-water mark numerator (three quarters).
pub const HIGH_WATER_NUMERATOR: usize = 3;
/// High-water mark denominator.
pub const HIGH_WATER_DENOMINATOR: usize = 4;
/// Low-water mark numerator (one half).
pub const LOW_WATER_NUMERATOR: usize = 1;
/// Low-water mark denominator.
pub const LOW_WATER_DENOMINATOR: usize = 2;
/// Capacity held back for control traffic in larger queue budgets.
pub const CONTROL_RESERVE_BYTES: usize = 256 * 1024;

/// High-water threshold for a capacity in bytes (three quarters).
///
/// Positive capacities clamp the floor-rounded mark to at least one byte so
/// tiny windows still pause at a reachable, nonzero threshold.
pub fn high_water(capacity: usize) -> usize {
    if capacity == 0 {
        return 0;
    }
    let scaled = capacity as u128 * HIGH_WATER_NUMERATOR as u128;
    ((scaled / HIGH_WATER_DENOMINATOR as u128) as usize).max(1)
}

/// Low-water threshold for a capacity in bytes (one half).
///
/// Positive capacities clamp the floor-rounded mark to at least one byte and
/// never above the high-water mark.
pub fn low_water(capacity: usize) -> usize {
    if capacity == 0 {
        return 0;
    }
    let scaled = capacity as u128 * LOW_WATER_NUMERATOR as u128;
    ((scaled / LOW_WATER_DENOMINATOR as u128) as usize)
        .max(1)
        .min(high_water(capacity))
}

/// Configurable stream-stage limits. Defaults match the design constants.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StreamConfig {
    /// Initial receive window advertised in OPEN and OPEN_OK.
    pub initial_receive_window: u32,
    /// Maximum DATA payload per frame.
    pub max_data_payload: usize,
    /// Application queue limit per stream and direction.
    pub stream_queue_limit: usize,
    /// Application queue limit per session.
    pub session_queue_limit: usize,
    /// Application queue limit per daemon.
    pub daemon_queue_limit: usize,
    /// Maximum open streams per session.
    pub max_streams_per_session: usize,
    /// Capacity reserved for control traffic in session and daemon budgets.
    pub control_reserve: usize,
}

impl Default for StreamConfig {
    fn default() -> Self {
        Self {
            initial_receive_window: INITIAL_RECEIVE_WINDOW,
            max_data_payload: MAX_DATA_PAYLOAD,
            stream_queue_limit: STREAM_QUEUE_LIMIT,
            session_queue_limit: SESSION_QUEUE_LIMIT,
            daemon_queue_limit: DAEMON_QUEUE_LIMIT,
            max_streams_per_session: MAX_STREAMS_PER_SESSION,
            control_reserve: CONTROL_RESERVE_BYTES,
        }
    }
}

/// Queue budget scope, used to distinguish stream, session and daemon limits.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum QueueScope {
    /// Per-stream and per-direction application queue.
    Stream,
    /// Per-session application queue.
    Session,
    /// Per-daemon application queue.
    Daemon,
}

impl fmt::Display for QueueScope {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Stream => f.write_str("stream"),
            Self::Session => f.write_str("session"),
            Self::Daemon => f.write_str("daemon"),
        }
    }
}

/// Error returned when a queue budget cannot satisfy a reservation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QueueLimitError {
    scope: QueueScope,
    limit: usize,
    data_limit: usize,
    used: usize,
    control_used: usize,
    requested: usize,
}

impl QueueLimitError {
    /// Budget scope that rejected the reservation.
    pub const fn scope(&self) -> QueueScope {
        self.scope
    }

    /// Total budget limit including any control reserve.
    pub const fn limit(&self) -> usize {
        self.limit
    }

    /// Data capacity available under this budget.
    pub const fn data_limit(&self) -> usize {
        self.data_limit
    }

    /// Data bytes already reserved at rejection time.
    pub const fn used(&self) -> usize {
        self.used
    }

    /// Control bytes already reserved at rejection time.
    pub const fn control_used(&self) -> usize {
        self.control_used
    }

    /// Bytes requested by the rejected reservation.
    pub const fn requested(&self) -> usize {
        self.requested
    }
}

impl fmt::Display for QueueLimitError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{} queue limit {} (data limit {}) exceeded: used {} control used {} requested {}",
            self.scope, self.limit, self.data_limit, self.used, self.control_used, self.requested
        )
    }
}

impl std::error::Error for QueueLimitError {}

/// Typed errors for stream window, budget and half-close operations.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StreamStateError {
    /// Negotiated DATA payload maximum must be positive.
    InvalidNegotiatedPayloadMax,
    /// A control reserve larger than the total budget is invalid.
    InvalidControlReserve,
    /// DATA payloads must contain at least one byte.
    ZeroData,
    /// DATA exceeds the advertised receive credit.
    WindowExceeded {
        /// Requested DATA length in bytes.
        requested: usize,
        /// Receive credit remaining in bytes.
        remaining: u32,
    },
    /// WINDOW_UPDATE must carry a nonzero increment.
    ZeroWindowUpdate,
    /// A credit addition overflowed the 32-bit window.
    WindowOverflow,
    /// Outbound DATA exceeds the sender's available window.
    SendWindowExceeded {
        /// Requested DATA length in bytes.
        requested: usize,
        /// Sender credit available in bytes.
        available: u32,
    },
    /// Acknowledgement or flush exceeds queued bytes.
    WriteExceedsQueued {
        /// Requested byte count.
        requested: usize,
        /// Bytes currently queued.
        queued: usize,
    },
    /// Reserved-byte release or consumption exceeds the reservation.
    ReservedUnderflow {
        /// Bytes currently reserved.
        reserved: usize,
        /// Requested byte count.
        requested: usize,
    },
    /// Byte counter arithmetic overflowed.
    ArithmeticOverflow,
    /// Releasing more bytes than a queue budget has reserved.
    BudgetUnderflow {
        /// Budget scope.
        scope: QueueScope,
        /// Bytes currently reserved.
        used: usize,
        /// Requested release byte count.
        requested: usize,
    },
    /// The stream is already closed, reset or lost.
    StreamClosed,
    /// Local data was enqueued after local EOF was queued.
    LocalDataAfterEof,
    /// Remote DATA arrived after remote FIN.
    RemoteDataAfterFin,
    /// FIN_ACK arrived before the local FIN was queued.
    UnexpectedFinAck,
}

impl fmt::Display for StreamStateError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidNegotiatedPayloadMax => {
                f.write_str("negotiated DATA payload maximum must be positive")
            }
            Self::InvalidControlReserve => {
                f.write_str("control reserve exceeds the total queue limit")
            }
            Self::ZeroData => f.write_str("DATA payload must not be empty"),
            Self::WindowExceeded {
                requested,
                remaining,
            } => write!(
                f,
                "DATA length {requested} exceeds remaining window {remaining}"
            ),
            Self::ZeroWindowUpdate => f.write_str("WINDOW_UPDATE increment must be nonzero"),
            Self::WindowOverflow => f.write_str("window credit addition overflowed"),
            Self::SendWindowExceeded {
                requested,
                available,
            } => write!(
                f,
                "send length {requested} exceeds available window {available}"
            ),
            Self::WriteExceedsQueued { requested, queued } => {
                write!(f, "write {requested} exceeds queued bytes {queued}")
            }
            Self::ReservedUnderflow {
                reserved,
                requested,
            } => {
                write!(f, "release {requested} exceeds reserved bytes {reserved}")
            }
            Self::ArithmeticOverflow => f.write_str("byte counter overflowed"),
            Self::BudgetUnderflow {
                scope,
                used,
                requested,
            } => write!(
                f,
                "{scope} queue release {requested} exceeds reserved bytes {used}"
            ),
            Self::StreamClosed => f.write_str("stream is closed"),
            Self::LocalDataAfterEof => f.write_str("local data enqueued after local EOF"),
            Self::RemoteDataAfterFin => f.write_str("remote DATA after remote FIN"),
            Self::UnexpectedFinAck => f.write_str("FIN_ACK arrived before local FIN"),
        }
    }
}

impl std::error::Error for StreamStateError {}

/// Maximum DATA chunk length for a negotiated payload maximum.
pub fn max_chunk_len(negotiated_payload_max: usize) -> Result<usize, StreamStateError> {
    if negotiated_payload_max == 0 {
        return Err(StreamStateError::InvalidNegotiatedPayloadMax);
    }
    Ok(negotiated_payload_max.min(MAX_DATA_PAYLOAD))
}

/// Split arbitrary bytes into ordered DATA chunks of `1..=min(16 KiB, negotiated)`.
///
/// Empty input yields no chunks. Nonempty input never yields an empty chunk.
/// Zero bytes inside the payload are preserved unchanged.
pub fn chunk_data(
    data: &[u8],
    negotiated_payload_max: usize,
) -> Result<Vec<&[u8]>, StreamStateError> {
    let limit = max_chunk_len(negotiated_payload_max)?;
    if data.is_empty() {
        return Ok(Vec::new());
    }
    Ok(data.chunks(limit).collect())
}

/// Bounded byte budget for one stream, session or daemon queue.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QueueBudget {
    scope: QueueScope,
    limit: usize,
    control_reserve: usize,
    used: usize,
    control_used: usize,
}

impl QueueBudget {
    /// Create a budget with no reserved control capacity.
    pub const fn new(scope: QueueScope, limit: usize) -> Self {
        Self {
            scope,
            limit,
            control_reserve: 0,
            used: 0,
            control_used: 0,
        }
    }

    /// Create a budget that holds back `control_reserve` bytes from data use.
    pub fn with_control_reserve(
        scope: QueueScope,
        limit: usize,
        control_reserve: usize,
    ) -> Result<Self, StreamStateError> {
        if control_reserve > limit {
            return Err(StreamStateError::InvalidControlReserve);
        }
        Ok(Self {
            scope,
            limit,
            control_reserve,
            used: 0,
            control_used: 0,
        })
    }

    /// Budget scope.
    pub const fn scope(&self) -> QueueScope {
        self.scope
    }

    /// Total budget limit.
    pub const fn limit(&self) -> usize {
        self.limit
    }

    /// Bytes reserved for control traffic.
    pub const fn control_reserve(&self) -> usize {
        self.control_reserve
    }

    /// Data capacity after the control reserve.
    pub const fn data_limit(&self) -> usize {
        self.limit - self.control_reserve
    }

    /// Bytes currently reserved for data.
    pub const fn used(&self) -> usize {
        self.used
    }

    /// Bytes currently reserved for control traffic.
    pub const fn control_used(&self) -> usize {
        self.control_used
    }

    /// Remaining data capacity, including any control borrow beyond the reserve.
    pub const fn available(&self) -> usize {
        let data_remaining = self.data_limit().saturating_sub(self.used);
        let total_remaining = self
            .limit
            .saturating_sub(self.used)
            .saturating_sub(self.control_used);
        if data_remaining < total_remaining {
            data_remaining
        } else {
            total_remaining
        }
    }

    fn limit_error(&self, requested: usize) -> QueueLimitError {
        QueueLimitError {
            scope: self.scope,
            limit: self.limit,
            data_limit: self.data_limit(),
            used: self.used,
            control_used: self.control_used,
            requested,
        }
    }

    /// Reserve `bytes` for queued application data.
    pub fn try_reserve(&mut self, bytes: usize) -> Result<(), QueueLimitError> {
        let data_limit = self.data_limit();
        let Some(new_used) = self.used.checked_add(bytes) else {
            return Err(self.limit_error(bytes));
        };
        let total_fits = new_used
            .checked_add(self.control_used)
            .is_some_and(|total| total <= self.limit);
        if new_used > data_limit || !total_fits {
            return Err(self.limit_error(bytes));
        }
        self.used = new_used;
        Ok(())
    }

    /// Reserve `bytes` for application data while keeping `headroom` bytes
    /// available for traffic that must not be blocked by this reservation.
    ///
    /// The check uses the same effective capacity as [`Self::available`]:
    /// neither the data limit nor the total limit including control traffic may
    /// fall below `headroom` after the reservation succeeds.
    pub fn try_reserve_with_headroom(
        &mut self,
        bytes: usize,
        headroom: usize,
    ) -> Result<(), QueueLimitError> {
        let Some(required) = bytes.checked_add(headroom) else {
            return Err(self.limit_error(bytes));
        };
        if required > self.available() {
            return Err(self.limit_error(bytes));
        }
        self.try_reserve(bytes)
    }

    /// Release `bytes` previously reserved for application data.
    pub fn release(&mut self, bytes: usize) -> Result<(), StreamStateError> {
        if bytes > self.used {
            return Err(StreamStateError::BudgetUnderflow {
                scope: self.scope,
                used: self.used,
                requested: bytes,
            });
        }
        self.used -= bytes;
        Ok(())
    }

    /// Reserve `bytes` for control traffic, using the reserved capacity first.
    pub fn try_reserve_control(&mut self, bytes: usize) -> Result<(), QueueLimitError> {
        let Some(total) = self
            .used
            .checked_add(self.control_used)
            .and_then(|value| value.checked_add(bytes))
        else {
            return Err(self.limit_error(bytes));
        };
        if total > self.limit {
            return Err(self.limit_error(bytes));
        }
        self.control_used += bytes;
        Ok(())
    }

    /// Release `bytes` previously reserved for control traffic.
    pub fn release_control(&mut self, bytes: usize) -> Result<(), StreamStateError> {
        if bytes > self.control_used {
            return Err(StreamStateError::BudgetUnderflow {
                scope: self.scope,
                used: self.control_used,
                requested: bytes,
            });
        }
        self.control_used -= bytes;
        Ok(())
    }

    /// Release every data and control reservation, for example on close/reset.
    pub fn reset(&mut self) {
        self.used = 0;
        self.control_used = 0;
    }
}

/// Atomic per-stream, per-session and per-daemon queue budgets.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QueueBudgets {
    stream: QueueBudget,
    session: QueueBudget,
    daemon: QueueBudget,
}

impl QueueBudgets {
    /// Build budgets from stream configuration. The control reserve applies to
    /// the session and daemon budgets so data cannot consume it.
    pub fn from_config(config: &StreamConfig) -> Result<Self, StreamStateError> {
        let stream = QueueBudget::new(QueueScope::Stream, config.stream_queue_limit);
        let session = QueueBudget::with_control_reserve(
            QueueScope::Session,
            config.session_queue_limit,
            config.control_reserve,
        )?;
        let daemon = QueueBudget::with_control_reserve(
            QueueScope::Daemon,
            config.daemon_queue_limit,
            config.control_reserve,
        )?;
        Ok(Self {
            stream,
            session,
            daemon,
        })
    }

    /// Per-stream budget.
    pub const fn stream(&self) -> &QueueBudget {
        &self.stream
    }

    /// Per-session budget.
    pub const fn session(&self) -> &QueueBudget {
        &self.session
    }

    /// Per-daemon budget.
    pub const fn daemon(&self) -> &QueueBudget {
        &self.daemon
    }

    /// Borrow a budget by scope.
    pub const fn budget(&self, scope: QueueScope) -> &QueueBudget {
        match scope {
            QueueScope::Stream => &self.stream,
            QueueScope::Session => &self.session,
            QueueScope::Daemon => &self.daemon,
        }
    }

    /// Reserve bytes atomically across all three budgets.
    pub fn try_reserve(&mut self, bytes: usize) -> Result<(), QueueLimitError> {
        self.stream.try_reserve(bytes)?;
        if let Err(error) = self.session.try_reserve(bytes) {
            let _ = self.stream.release(bytes);
            return Err(error);
        }
        if let Err(error) = self.daemon.try_reserve(bytes) {
            let _ = self.session.release(bytes);
            let _ = self.stream.release(bytes);
            return Err(error);
        }
        Ok(())
    }

    /// Release bytes from all three budgets. All scopes are validated before
    /// any mutation so a failed release leaves the budgets unchanged.
    pub fn release(&mut self, bytes: usize) -> Result<(), StreamStateError> {
        for budget in [&self.stream, &self.session, &self.daemon] {
            if bytes > budget.used() {
                return Err(StreamStateError::BudgetUnderflow {
                    scope: budget.scope(),
                    used: budget.used(),
                    requested: bytes,
                });
            }
        }
        self.stream.release(bytes)?;
        self.session.release(bytes)?;
        self.daemon.release(bytes)?;
        Ok(())
    }

    /// Release all reservations in every scope on stream close/reset.
    pub fn release_all(&mut self) {
        self.stream.reset();
        self.session.reset();
        self.daemon.reset();
    }
}

/// Credit and queue state for one stream direction.
///
/// `receive_credit` is the advertised window remaining for incoming DATA.
/// `send_available` is the peer-granted window for outgoing DATA. Every
/// advertised byte stays in `pending_reserved` until it is received or the
/// stream is torn down, so `pending_reserved == receive_credit as usize` for
/// every live state.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FlowWindow {
    initial_credit: u32,
    receive_credit: u32,
    send_available: u32,
    received_total: u64,
    queued_bytes: usize,
    written_total: u64,
    pending_reserved: usize,
    high_water: usize,
    low_water: usize,
    reads_paused: bool,
}

impl FlowWindow {
    /// Create a window from the initial advertised receive credit. The same
    /// initial credit is also assumed available to the sender until updates
    /// arrive.
    pub fn new(initial_receive_window: u32) -> Self {
        let capacity = initial_receive_window as usize;
        Self {
            initial_credit: initial_receive_window,
            receive_credit: initial_receive_window,
            send_available: initial_receive_window,
            received_total: 0,
            queued_bytes: 0,
            written_total: 0,
            pending_reserved: capacity,
            high_water: high_water(capacity),
            low_water: low_water(capacity),
            reads_paused: false,
        }
    }

    /// Initial receive credit.
    pub const fn initial_credit(&self) -> u32 {
        self.initial_credit
    }

    /// Advertised receive credit remaining for incoming DATA.
    pub const fn advertised_remaining(&self) -> u32 {
        self.receive_credit
    }

    /// Peer-granted credit available for outgoing DATA.
    pub const fn send_available(&self) -> u32 {
        self.send_available
    }

    /// Total DATA bytes accepted from the peer.
    pub const fn received_bytes(&self) -> u64 {
        self.received_total
    }

    /// Accepted DATA bytes not yet written to local TCP.
    pub const fn queued_bytes(&self) -> usize {
        self.queued_bytes
    }

    /// Total bytes written from the queue to local TCP.
    pub const fn written_to_tcp(&self) -> u64 {
        self.written_total
    }

    /// Bytes reserved from queue budgets for outstanding advertised credit.
    pub const fn pending_reserved(&self) -> usize {
        self.pending_reserved
    }

    /// Configured high-water mark for the queue.
    pub const fn high_water(&self) -> usize {
        self.high_water
    }

    /// Configured low-water mark for the queue.
    pub const fn low_water(&self) -> usize {
        self.low_water
    }

    /// Whether local reads should be paused due to queue pressure.
    pub const fn reads_paused(&self) -> bool {
        self.reads_paused
    }

    fn refresh_pause(&mut self) {
        if self.queued_bytes == 0 {
            self.reads_paused = false;
        } else if self.reads_paused {
            if self.queued_bytes < self.low_water {
                self.reads_paused = false;
            }
        } else if self.queued_bytes >= self.high_water {
            self.reads_paused = true;
        }
    }

    /// Accept one DATA frame payload of `len` bytes, consuming receive credit.
    pub fn accept_data(&mut self, len: usize) -> Result<(), StreamStateError> {
        if len == 0 {
            return Err(StreamStateError::ZeroData);
        }
        let Ok(len_u32) = u32::try_from(len) else {
            return Err(StreamStateError::WindowExceeded {
                requested: len,
                remaining: self.receive_credit,
            });
        };
        if len_u32 > self.receive_credit {
            return Err(StreamStateError::WindowExceeded {
                requested: len,
                remaining: self.receive_credit,
            });
        }
        let Some(new_queued) = self.queued_bytes.checked_add(len) else {
            return Err(StreamStateError::ArithmeticOverflow);
        };
        let Some(new_received) = self.received_total.checked_add(len as u64) else {
            return Err(StreamStateError::ArithmeticOverflow);
        };
        let Some(new_reserved) = self.pending_reserved.checked_sub(len) else {
            return Err(StreamStateError::ReservedUnderflow {
                reserved: self.pending_reserved,
                requested: len,
            });
        };
        self.receive_credit -= len_u32;
        self.received_total = new_received;
        self.queued_bytes = new_queued;
        self.pending_reserved = new_reserved;
        self.refresh_pause();
        Ok(())
    }

    /// Acknowledge `len` bytes written from the queue to local TCP and return
    /// the WINDOW_UPDATE increment to advertise, equal to the bytes written.
    pub fn acknowledge_tcp_write(&mut self, len: usize) -> Result<u32, StreamStateError> {
        if len == 0 {
            return Ok(0);
        }
        if len > self.queued_bytes {
            return Err(StreamStateError::WriteExceedsQueued {
                requested: len,
                queued: self.queued_bytes,
            });
        }
        let Ok(len_u32) = u32::try_from(len) else {
            return Err(StreamStateError::WindowOverflow);
        };
        let Some(new_credit) = self.receive_credit.checked_add(len_u32) else {
            return Err(StreamStateError::WindowOverflow);
        };
        let Some(new_reserved) = self.pending_reserved.checked_add(len) else {
            return Err(StreamStateError::ArithmeticOverflow);
        };
        let Some(new_written) = self.written_total.checked_add(len as u64) else {
            return Err(StreamStateError::ArithmeticOverflow);
        };
        self.queued_bytes -= len;
        self.receive_credit = new_credit;
        self.pending_reserved = new_reserved;
        self.written_total = new_written;
        self.refresh_pause();
        Ok(len_u32)
    }

    /// Apply a peer WINDOW_UPDATE increment to the sender's available window.
    pub fn apply_window_update(&mut self, increment: u32) -> Result<(), StreamStateError> {
        if increment == 0 {
            return Err(StreamStateError::ZeroWindowUpdate);
        }
        let Some(new_available) = self.send_available.checked_add(increment) else {
            return Err(StreamStateError::WindowOverflow);
        };
        self.send_available = new_available;
        Ok(())
    }

    /// Consume sender credit before transmitting a DATA frame.
    pub fn consume_send_credit(&mut self, len: usize) -> Result<(), StreamStateError> {
        if len == 0 {
            return Ok(());
        }
        let Ok(len_u32) = u32::try_from(len) else {
            return Err(StreamStateError::SendWindowExceeded {
                requested: len,
                available: self.send_available,
            });
        };
        if len_u32 > self.send_available {
            return Err(StreamStateError::SendWindowExceeded {
                requested: len,
                available: self.send_available,
            });
        }
        self.send_available -= len_u32;
        Ok(())
    }

    /// Extend advertised receive credit by `bytes` and reserve matching queue
    /// budget. Fails without mutation if either counter would overflow.
    pub fn reserve(&mut self, bytes: usize) -> Result<(), StreamStateError> {
        let Ok(bytes_u32) = u32::try_from(bytes) else {
            return Err(StreamStateError::WindowOverflow);
        };
        let Some(new_credit) = self.receive_credit.checked_add(bytes_u32) else {
            return Err(StreamStateError::WindowOverflow);
        };
        let Some(new_reserved) = self.pending_reserved.checked_add(bytes) else {
            return Err(StreamStateError::ArithmeticOverflow);
        };
        self.receive_credit = new_credit;
        self.pending_reserved = new_reserved;
        Ok(())
    }

    /// Withdraw `bytes` of advertised receive credit and release the matching
    /// queue reservation. Fails without mutation if more than the outstanding
    /// advertised credit is withdrawn.
    pub fn release(&mut self, bytes: usize) -> Result<(), StreamStateError> {
        let Some(new_reserved) = self.pending_reserved.checked_sub(bytes) else {
            return Err(StreamStateError::ReservedUnderflow {
                reserved: self.pending_reserved,
                requested: bytes,
            });
        };
        let Ok(bytes_u32) = u32::try_from(bytes) else {
            return Err(StreamStateError::ReservedUnderflow {
                reserved: self.pending_reserved,
                requested: bytes,
            });
        };
        let Some(new_credit) = self.receive_credit.checked_sub(bytes_u32) else {
            return Err(StreamStateError::ReservedUnderflow {
                reserved: self.pending_reserved,
                requested: bytes,
            });
        };
        self.pending_reserved = new_reserved;
        self.receive_credit = new_credit;
        Ok(())
    }
}

/// Role of the local endpoint that owns a stream state machine.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum EndpointRole {
    /// Connector side, which opens TCP channels.
    Connector,
    /// Listener side, which accepts TCP channels.
    Listener,
}

/// Outgoing control actions emitted by the half-close state machine.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StreamEvent {
    /// Queue FIN after any earlier local data.
    SendFin,
    /// Queue FIN_ACK in response to remote FIN.
    SendFinAck,
    /// The stream is gracefully complete; close the data channel.
    Close,
    /// Reset or local I/O error teardown action.
    Reset,
    /// Session loss force-closes the stream without further frames.
    SessionClosed,
}

/// Why a stream reached a terminal state.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StreamTermination {
    /// Both FIN directions and acknowledgements completed.
    Graceful,
    /// Peer or local reset aborted the stream.
    Reset,
    /// Local TCP or channel error aborted the stream.
    IoError,
    /// The owning session ended and force-closed the stream.
    SessionLost,
}

/// Half-close state machine for one connector or listener stream endpoint.
///
/// Local EOF queues FIN after pending local data. Remote FIN marks the remote
/// write direction closed and queues FIN_ACK while the reverse direction stays
/// open. Graceful closure requires both FINs and both acknowledgements. No
/// timers live in this type.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HalfCloseState {
    role: EndpointRole,
    local_eof: bool,
    local_fin_sent: bool,
    local_fin_acked: bool,
    remote_fin_received: bool,
    remote_fin_ack_sent: bool,
    queued_outbound_data: usize,
    termination: Option<StreamTermination>,
}

impl HalfCloseState {
    /// Create an open stream state for the given endpoint role.
    pub const fn new(role: EndpointRole) -> Self {
        Self {
            role,
            local_eof: false,
            local_fin_sent: false,
            local_fin_acked: false,
            remote_fin_received: false,
            remote_fin_ack_sent: false,
            queued_outbound_data: 0,
            termination: None,
        }
    }

    /// Endpoint role owning this state machine.
    pub const fn role(&self) -> EndpointRole {
        self.role
    }

    /// Whether local EOF was observed and FIN is queued behind data or sent.
    pub const fn local_eof_queued(&self) -> bool {
        self.local_eof
    }

    /// Whether the local FIN was queued for transmission.
    pub const fn local_fin_sent(&self) -> bool {
        self.local_fin_sent
    }

    /// Whether the peer acknowledged the local FIN.
    pub const fn local_fin_acked(&self) -> bool {
        self.local_fin_acked
    }

    /// Whether the peer's FIN was received.
    pub const fn remote_fin_received(&self) -> bool {
        self.remote_fin_received
    }

    /// Whether the local FIN_ACK response was queued.
    pub const fn remote_fin_ack_sent(&self) -> bool {
        self.remote_fin_ack_sent
    }

    /// Whether the local TCP write half was shut down by remote FIN.
    pub const fn remote_write_closed(&self) -> bool {
        self.remote_fin_received
    }

    /// Local DATA bytes queued but not yet flushed to the channel.
    pub const fn queued_outbound_data(&self) -> usize {
        self.queued_outbound_data
    }

    /// Terminal state, if the stream has closed.
    pub const fn termination(&self) -> Option<StreamTermination> {
        self.termination
    }

    /// Whether the stream is closed for any reason.
    pub const fn is_closed(&self) -> bool {
        self.termination.is_some()
    }

    /// Queue local DATA bytes before local EOF.
    pub fn enqueue_local_data(&mut self, len: usize) -> Result<(), StreamStateError> {
        if self.termination.is_some() {
            return Err(StreamStateError::StreamClosed);
        }
        if len == 0 {
            return Err(StreamStateError::ZeroData);
        }
        if self.local_eof {
            return Err(StreamStateError::LocalDataAfterEof);
        }
        let Some(new_queued) = self.queued_outbound_data.checked_add(len) else {
            return Err(StreamStateError::ArithmeticOverflow);
        };
        self.queued_outbound_data = new_queued;
        Ok(())
    }

    /// Flush `len` queued local DATA bytes to the channel.
    pub fn on_local_data_sent(&mut self, len: usize) -> Result<Vec<StreamEvent>, StreamStateError> {
        if self.termination.is_some() {
            return Err(StreamStateError::StreamClosed);
        }
        if len > self.queued_outbound_data {
            return Err(StreamStateError::WriteExceedsQueued {
                requested: len,
                queued: self.queued_outbound_data,
            });
        }
        self.queued_outbound_data -= len;
        let mut events = Vec::new();
        if self.queued_outbound_data == 0 && self.local_eof && !self.local_fin_sent {
            self.local_fin_sent = true;
            events.push(StreamEvent::SendFin);
            self.close_if_ready(&mut events);
        }
        Ok(events)
    }

    /// Observe local TCP EOF and queue FIN after any pending local data.
    pub fn on_local_eof(&mut self) -> Result<Vec<StreamEvent>, StreamStateError> {
        if self.termination.is_some() {
            return Err(StreamStateError::StreamClosed);
        }
        if self.local_eof {
            return Ok(Vec::new());
        }
        self.local_eof = true;
        let mut events = Vec::new();
        if self.queued_outbound_data == 0 && !self.local_fin_sent {
            self.local_fin_sent = true;
            events.push(StreamEvent::SendFin);
            self.close_if_ready(&mut events);
        }
        Ok(events)
    }

    /// Accept remote DATA while the remote write direction is open.
    pub fn on_remote_data(&mut self, len: usize) -> Result<(), StreamStateError> {
        if self.termination.is_some() {
            return Err(StreamStateError::StreamClosed);
        }
        if self.remote_fin_received {
            return Err(StreamStateError::RemoteDataAfterFin);
        }
        if len == 0 {
            return Err(StreamStateError::ZeroData);
        }
        Ok(())
    }

    /// Observe remote FIN: shut down local writes and queue FIN_ACK.
    pub fn on_remote_fin(&mut self) -> Result<Vec<StreamEvent>, StreamStateError> {
        if self.termination.is_some() {
            return Err(StreamStateError::StreamClosed);
        }
        if self.remote_fin_received {
            return Ok(Vec::new());
        }
        self.remote_fin_received = true;
        let mut events = Vec::new();
        if !self.remote_fin_ack_sent {
            self.remote_fin_ack_sent = true;
            events.push(StreamEvent::SendFinAck);
        }
        self.close_if_ready(&mut events);
        Ok(events)
    }

    /// Receive FIN_ACK acknowledging the local FIN.
    pub fn on_fin_ack(&mut self) -> Result<Vec<StreamEvent>, StreamStateError> {
        if self.termination.is_some() {
            return Err(StreamStateError::StreamClosed);
        }
        if self.local_fin_acked {
            return Ok(Vec::new());
        }
        if !self.local_fin_sent {
            return Err(StreamStateError::UnexpectedFinAck);
        }
        self.local_fin_acked = true;
        let mut events = Vec::new();
        self.close_if_ready(&mut events);
        Ok(events)
    }

    fn close_if_ready(&mut self, events: &mut Vec<StreamEvent>) {
        if self.termination.is_none()
            && self.local_fin_sent
            && self.local_fin_acked
            && self.remote_fin_received
            && self.remote_fin_ack_sent
        {
            self.termination = Some(StreamTermination::Graceful);
            events.push(StreamEvent::Close);
        }
    }

    fn terminate(
        &mut self,
        termination: StreamTermination,
        event: StreamEvent,
    ) -> Vec<StreamEvent> {
        if self.termination.is_some() {
            return Vec::new();
        }
        self.queued_outbound_data = 0;
        self.termination = Some(termination);
        vec![event]
    }

    /// Abort the stream on peer or local reset.
    pub fn on_reset(&mut self) -> Vec<StreamEvent> {
        self.terminate(StreamTermination::Reset, StreamEvent::Reset)
    }

    /// Abort the stream on a local socket or channel error.
    pub fn on_error(&mut self) -> Vec<StreamEvent> {
        self.terminate(StreamTermination::IoError, StreamEvent::Reset)
    }

    /// Force-close the stream because the owning session was lost.
    pub fn on_session_loss(&mut self) -> Vec<StreamEvent> {
        self.terminate(StreamTermination::SessionLost, StreamEvent::SessionClosed)
    }
}
