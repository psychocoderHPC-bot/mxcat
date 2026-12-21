// SPDX-FileCopyrightText: 2026 mxcat contributors
// SPDX-License-Identifier: MPL-2.0

//! In-memory ordered reliable stream-transport provider for tests.
//!
//! A pair of endpoints shares bounded per-stream frame queues and a bounded
//! incoming-channel queue. This provider models channel creation and
//! acceptance only; it is not an encrypted network transport and production
//! code must use the RTC-backed provider.

use std::collections::HashSet;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use tokio::sync::{Mutex as AsyncMutex, mpsc};
use tokio_util::sync::CancellationToken;

use crate::transport::{
    BoxFuture, DEFAULT_FRAME_QUEUE_CAPACITY, DEFAULT_INCOMING_CHANNEL_CAPACITY, StreamChannel,
    StreamTransport, TransportError, stream_label,
};

struct MemoryLink {
    closed: CancellationToken,
    frame_queue_capacity: usize,
    used_ids: Mutex<HashSet<u64>>,
}

struct MemoryEndpoint {
    inbox: AsyncMutex<mpsc::Receiver<StreamChannel>>,
    remote_inbox: mpsc::Sender<StreamChannel>,
    opened_ids: Mutex<Vec<u64>>,
    open_count: AtomicUsize,
    link: Arc<MemoryLink>,
}

/// Reserves a stream identifier until the channel open is committed.
///
/// Dropping the guard before [`commit`](Self::commit) releases the identifier
/// so a cancelled or failed open does not burn it permanently.
struct StreamIdReservation<'a> {
    link: &'a MemoryLink,
    id: u64,
    committed: bool,
}

impl StreamIdReservation<'_> {
    fn commit(&mut self) {
        self.committed = true;
    }
}

impl Drop for StreamIdReservation<'_> {
    fn drop(&mut self) {
        if !self.committed {
            self.link
                .used_ids
                .lock()
                .expect("memory transport used ids mutex poisoned")
                .remove(&self.id);
        }
    }
}

/// One endpoint of an in-memory transport pair.
pub struct MemoryTransport {
    inner: Arc<MemoryEndpoint>,
}

impl MemoryTransport {
    /// Create a connected connector/listener endpoint pair with default bounds.
    pub fn pair() -> (Self, Self) {
        Self::pair_with_capacities(
            DEFAULT_FRAME_QUEUE_CAPACITY,
            DEFAULT_INCOMING_CHANNEL_CAPACITY,
        )
    }

    /// Create a connected pair with explicit bounded queue capacities.
    ///
    /// # Panics
    ///
    /// Panics when either capacity is zero.
    pub fn pair_with_capacities(
        frame_queue_capacity: usize,
        incoming_channel_capacity: usize,
    ) -> (Self, Self) {
        assert!(
            frame_queue_capacity > 0,
            "frame queue capacity must be positive"
        );
        assert!(
            incoming_channel_capacity > 0,
            "incoming channel capacity must be positive"
        );
        let (a_in_tx, a_in_rx) = mpsc::channel(incoming_channel_capacity);
        let (b_in_tx, b_in_rx) = mpsc::channel(incoming_channel_capacity);
        let link = Arc::new(MemoryLink {
            closed: CancellationToken::new(),
            frame_queue_capacity,
            used_ids: Mutex::new(HashSet::new()),
        });
        let a = Self {
            inner: Arc::new(MemoryEndpoint {
                inbox: AsyncMutex::new(a_in_rx),
                remote_inbox: b_in_tx,
                opened_ids: Mutex::new(Vec::new()),
                open_count: AtomicUsize::new(0),
                link: Arc::clone(&link),
            }),
        };
        let b = Self {
            inner: Arc::new(MemoryEndpoint {
                inbox: AsyncMutex::new(b_in_rx),
                remote_inbox: a_in_tx,
                opened_ids: Mutex::new(Vec::new()),
                open_count: AtomicUsize::new(0),
                link,
            }),
        };
        (a, b)
    }

    /// Stream identifiers successfully opened from this endpoint, in order.
    pub fn opened_ids(&self) -> Vec<u64> {
        self.inner
            .opened_ids
            .lock()
            .expect("memory transport opened ids mutex poisoned")
            .clone()
    }

    /// Number of stream channels successfully opened from this endpoint.
    pub fn open_count(&self) -> usize {
        self.inner.open_count.load(Ordering::SeqCst)
    }

    /// Whether this transport endpoint has been closed.
    pub fn is_closed(&self) -> bool {
        self.inner.link.closed.is_cancelled()
    }

    /// Configured bounded frame-queue capacity per direction.
    pub fn frame_queue_capacity(&self) -> usize {
        self.inner.link.frame_queue_capacity
    }
}

impl StreamTransport for MemoryTransport {
    fn open_stream<'a>(&'a self, id: u64) -> BoxFuture<'a, Result<StreamChannel, TransportError>> {
        Box::pin(async move {
            if id == 0 {
                return Err(TransportError::InvalidLabel {
                    label: stream_label(id),
                });
            }
            if self.inner.link.closed.is_cancelled() {
                return Err(TransportError::Closed);
            }
            {
                let mut used = self
                    .inner
                    .link
                    .used_ids
                    .lock()
                    .expect("memory transport used ids mutex poisoned");
                if !used.insert(id) {
                    return Err(TransportError::DuplicateStream { id });
                }
            }
            let mut reservation = StreamIdReservation {
                link: self.inner.link.as_ref(),
                id,
                committed: false,
            };

            let capacity = self.inner.link.frame_queue_capacity;
            let (to_remote_tx, to_remote_rx) = mpsc::channel(capacity);
            let (from_remote_tx, from_remote_rx) = mpsc::channel(capacity);
            let label = stream_label(id);
            let local = StreamChannel::new(
                id,
                label.clone(),
                to_remote_tx,
                from_remote_rx,
                self.inner.link.closed.child_token(),
            );
            let remote = StreamChannel::new(
                id,
                label,
                from_remote_tx,
                to_remote_rx,
                self.inner.link.closed.child_token(),
            );

            let result = tokio::select! {
                biased;
                () = self.inner.link.closed.cancelled() => Err(TransportError::Closed),
                result = self.inner.remote_inbox.send(remote) => result.map_err(|_| TransportError::Closed),
            };
            match result {
                Ok(()) => {
                    reservation.commit();
                    self.inner
                        .opened_ids
                        .lock()
                        .expect("memory transport opened ids mutex poisoned")
                        .push(id);
                    self.inner.open_count.fetch_add(1, Ordering::SeqCst);
                    Ok(local)
                }
                Err(error) => Err(error),
            }
        })
    }

    fn accept_stream<'a>(&'a self) -> BoxFuture<'a, Result<Option<StreamChannel>, TransportError>> {
        Box::pin(async move {
            let mut inbox = self.inner.inbox.lock().await;
            tokio::select! {
                biased;
                () = self.inner.link.closed.cancelled() => Err(TransportError::Closed),
                received = inbox.recv() => Ok(received),
            }
        })
    }

    fn close<'a>(&'a self) -> BoxFuture<'a, ()> {
        Box::pin(async move {
            self.inner.link.closed.cancel();
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    #[tokio::test]
    async fn cancelled_open_releases_reserved_stream_id() {
        let (connector, listener) = MemoryTransport::pair_with_capacities(2, 1);
        let connector = Arc::new(connector);
        let first = connector.open_stream(1).await.expect("open stream 1");

        let blocked = {
            let connector = Arc::clone(&connector);
            tokio::spawn(async move { connector.open_stream(2).await })
        };
        tokio::time::sleep(Duration::from_millis(20)).await;
        assert!(
            !blocked.is_finished(),
            "second open must block on full inbox"
        );
        blocked.abort();
        let _ = blocked.await;
        assert_eq!(connector.open_count(), 1);

        let accepted = listener
            .accept_stream()
            .await
            .expect("accept stream 1")
            .expect("stream 1 present");
        assert_eq!(accepted.id(), 1);

        let second = connector
            .open_stream(2)
            .await
            .expect("cancelled open must not burn id 2");
        assert_eq!(second.id(), 2);
        assert_eq!(connector.opened_ids(), vec![1, 2]);
        assert_eq!(connector.open_count(), 2);
        drop(first);
    }

    #[tokio::test]
    async fn duplicate_stream_id_is_rejected_across_both_endpoints() {
        let (left, right) = MemoryTransport::pair();
        let _left_stream = left.open_stream(9).await.expect("open stream 9 from left");
        let from_right = right.open_stream(9).await;
        assert_eq!(
            from_right.err(),
            Some(TransportError::DuplicateStream { id: 9 })
        );
        let accepted = right
            .accept_stream()
            .await
            .expect("accept stream 9")
            .expect("stream 9 present");
        assert_eq!(accepted.id(), 9);
        assert_eq!(left.opened_ids(), vec![9]);
        assert_eq!(right.opened_ids(), Vec::<u64>::new());
        assert_eq!(right.open_count(), 0);
    }

    #[tokio::test]
    async fn duplicate_stream_id_stays_rejected_after_commit() {
        let (connector, listener) = MemoryTransport::pair();
        let _first = connector.open_stream(7).await.expect("open stream 7");
        let duplicate = connector.open_stream(7).await;
        assert_eq!(
            duplicate.err(),
            Some(TransportError::DuplicateStream { id: 7 })
        );
        let again = connector.open_stream(7).await;
        assert_eq!(again.err(), Some(TransportError::DuplicateStream { id: 7 }));
        let accepted = listener
            .accept_stream()
            .await
            .expect("accept stream 7")
            .expect("stream 7 present");
        assert_eq!(accepted.id(), 7);
    }
}
