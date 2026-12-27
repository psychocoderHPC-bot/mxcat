// SPDX-FileCopyrightText: 2026 mxcat contributors
// SPDX-License-Identifier: MPL-2.0

//! Stream-transport provider boundary for session-level TCP forwarding.
//!
//! The session layer opens and accepts per-stream channels through this trait.
//! A channel is ordered and reliable, carries [`Frame`] values from the v1
//! stream protocol and exposes bounded send/receive queues. The production
//! runtime adapts an RTC data channel to this contract; [`crate::memory`]
//! provides an in-process test provider.

use std::future::Future;
use std::pin::Pin;

use mxcat_protocol::codec::Frame;
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

/// Prefix of every in-band TCP stream channel label.
pub const STREAM_LABEL_PREFIX: &str = "mxcat.v1.tcp.";
/// Maximum number of unique stream identifiers allocated per session.
pub const MAX_STREAM_ID: u64 = 4096;
/// Maximum number of unique stream identifiers tracked per session.
pub const MAX_TRACKED_STREAM_IDS: usize = 4096;
/// Default bounded frame-queue capacity per channel direction.
pub const DEFAULT_FRAME_QUEUE_CAPACITY: usize = 64;
/// Default bounded incoming-channel queue capacity.
pub const DEFAULT_INCOMING_CHANNEL_CAPACITY: usize = 8;

/// Boxed future used to keep [`StreamTransport`] dyn-compatible.
pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Format the ordered reliable stream channel label for `id`.
pub fn stream_label(id: u64) -> String {
    format!("{STREAM_LABEL_PREFIX}{id}")
}

/// Parse a stream channel label into its positive stream identifier.
///
/// Leading zeros, empty identifiers, the zero identifier and non-digit
/// suffixes are rejected.
pub fn parse_stream_label(label: &str) -> Option<u64> {
    let rest = label.strip_prefix(STREAM_LABEL_PREFIX)?;
    if rest.is_empty() || !rest.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    if rest.len() > 1 && rest.starts_with('0') {
        return None;
    }
    let id = rest.parse::<u64>().ok()?;
    (id != 0 && id <= MAX_STREAM_ID).then_some(id)
}

/// Transport-provider error.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum TransportError {
    /// The owning transport or session is closed.
    #[error("stream transport is closed")]
    Closed,
    /// A stream identifier was opened twice in one session.
    #[error("stream {id} already exists or was reused")]
    DuplicateStream {
        /// Duplicate stream identifier.
        id: u64,
    },
    /// The stream label does not follow the `mxcat.v1.tcp.<id>` contract.
    #[error("invalid stream label `{label}`")]
    InvalidLabel {
        /// Rejected label.
        label: String,
    },
    /// A provider-specific transport failure occurred.
    #[error("stream transport failure: {0}")]
    Io(String),
}

/// One open ordered reliable stream channel with bounded frame queues.
pub struct StreamChannel {
    id: u64,
    label: String,
    sender: mpsc::Sender<Frame>,
    receiver: mpsc::Receiver<Frame>,
    closed: CancellationToken,
    drain_complete: Option<CancellationToken>,
}

impl StreamChannel {
    /// Construct a channel from bounded frame queues and a closure token.
    pub fn new(
        id: u64,
        label: String,
        sender: mpsc::Sender<Frame>,
        receiver: mpsc::Receiver<Frame>,
        closed: CancellationToken,
    ) -> Self {
        Self {
            id,
            label,
            sender,
            receiver,
            closed,
            drain_complete: None,
        }
    }

    /// Attach a provider drain-completion signal to this channel.
    ///
    /// The transport provider must cancel `drain_complete` after its writer
    /// task has flushed every frame accepted by [`send`](Self::send) or
    /// `try_send` and closed the underlying stream channel.
    /// [`close`](Self::close) then waits for that signal before closing the
    /// channel token, so terminal `OPEN_ERR` and `RESET` frames are delivered
    /// before the provider writer is cancelled.
    pub fn with_drain_complete(mut self, drain_complete: CancellationToken) -> Self {
        self.drain_complete = Some(drain_complete);
        self
    }

    /// Stream identifier bound into this channel.
    pub const fn id(&self) -> u64 {
        self.id
    }

    /// Ordered reliable channel label.
    pub fn label(&self) -> &str {
        &self.label
    }

    /// Whether the channel has been closed or its peer vanished.
    pub fn is_closed(&self) -> bool {
        self.closed.is_cancelled() || self.sender.is_closed()
    }

    /// Try to queue one frame without waiting or extending a deadline.
    pub(crate) fn try_send(&self, frame: Frame) -> bool {
        if self.closed.is_cancelled() {
            return false;
        }
        self.sender.try_send(frame).is_ok()
    }

    /// Queue one frame for the peer, respecting bounded backpressure.
    pub async fn send(&self, frame: Frame) -> Result<(), TransportError> {
        if self.closed.is_cancelled() {
            return Err(TransportError::Closed);
        }
        tokio::select! {
            biased;
            () = self.closed.cancelled() => Err(TransportError::Closed),
            result = self.sender.send(frame) => result.map_err(|_| TransportError::Closed),
        }
    }

    /// Receive the next peer frame, or `Ok(None)` after an orderly close.
    pub async fn recv(&mut self) -> Result<Option<Frame>, TransportError> {
        // Frames already delivered by the provider must be observed before a
        // closure token turns them into an abrupt error. This keeps terminal
        // OPEN_ERR/RESET replies readable when the peer closes right after
        // queueing them.
        match self.receiver.try_recv() {
            Ok(frame) => return Ok(Some(frame)),
            Err(mpsc::error::TryRecvError::Disconnected) => {
                if self.closed.is_cancelled() {
                    return Err(TransportError::Closed);
                }
                return Ok(None);
            }
            Err(mpsc::error::TryRecvError::Empty) => {}
        }
        if self.closed.is_cancelled() {
            return Err(TransportError::Closed);
        }
        tokio::select! {
            biased;
            () = self.closed.cancelled() => match self.receiver.try_recv() {
                Ok(frame) => Ok(Some(frame)),
                Err(_) => Err(TransportError::Closed),
            },
            result = self.receiver.recv() => Ok(result),
        }
    }

    /// Split the channel into its bounded frame sender and receiver.
    pub fn into_io(self) -> (mpsc::Sender<Frame>, mpsc::Receiver<Frame>) {
        let (sender, receiver, _closed) = self.into_io_with_closed();
        (sender, receiver)
    }

    /// Split the channel into its bounded frame sender, receiver and closure
    /// token so active forwarders observe channel-only closure.
    pub fn into_io_with_closed(
        self,
    ) -> (
        mpsc::Sender<Frame>,
        mpsc::Receiver<Frame>,
        CancellationToken,
    ) {
        (self.sender, self.receiver, self.closed)
    }

    /// Close the channel after draining frames already queued for the peer.
    ///
    /// Dropping the outbound sender lets the provider writer observe end of
    /// stream and flush every queued frame before closing. When the provider
    /// supplied a drain-completion signal through
    /// [`with_drain_complete`](Self::with_drain_complete), this waits for the
    /// writer to finish flushing before cancelling the closure token.
    pub async fn close(self) {
        let Self {
            sender,
            mut receiver,
            closed,
            drain_complete,
            ..
        } = self;
        receiver.close();
        drop(sender);
        match drain_complete {
            Some(drain_complete) => {
                drain_complete.cancelled().await;
                closed.cancel();
            }
            None => {
                // Let a provider writer task run once so queued frames can be
                // dequeued before this future returns. Providers without a
                // drain-completion signal observe end-of-stream from the
                // dropped sender and close the underlying channel themselves.
                tokio::task::yield_now().await;
            }
        }
    }
}

impl std::fmt::Debug for StreamChannel {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StreamChannel")
            .field("id", &self.id)
            .field("label", &self.label)
            .field("closed", &self.is_closed())
            .finish()
    }
}

/// Provider of ordered reliable stream channels for one session.
pub trait StreamTransport: Send + Sync {
    /// Open an outbound ordered reliable stream channel for `id`.
    fn open_stream<'a>(&'a self, id: u64) -> BoxFuture<'a, Result<StreamChannel, TransportError>>;

    /// Accept the next incoming stream channel from the peer.
    ///
    /// Returns `Ok(None)` when the incoming channel stream ended cleanly.
    fn accept_stream<'a>(&'a self) -> BoxFuture<'a, Result<Option<StreamChannel>, TransportError>>;

    /// Close the transport and unblock pending open or accept operations.
    fn close<'a>(&'a self) -> BoxFuture<'a, ()>;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stream_labels_roundtrip_and_reject_malformed_ids() {
        assert_eq!(stream_label(1), "mxcat.v1.tcp.1");
        assert_eq!(parse_stream_label("mxcat.v1.tcp.1"), Some(1));
        assert_eq!(parse_stream_label(&stream_label(4096)), Some(4096));
        for invalid in [
            "mxcat.v1.control",
            "mxcat.v1.tcp.",
            "mxcat.v1.tcp.0",
            "mxcat.v1.tcp.01",
            "mxcat.v1.tcp.+1",
            "mxcat.v1.tcp.-1",
            "mxcat.v1.tcp.1.extra",
            "mxcat.v1.tcp.1 ",
            "mxcat.v1.tcp.4097",
            "mxcat.v1.tcp.5000",
            "mxcat.v1.tcp.18446744073709551616",
        ] {
            assert_eq!(parse_stream_label(invalid), None, "{invalid}");
        }
    }
}
