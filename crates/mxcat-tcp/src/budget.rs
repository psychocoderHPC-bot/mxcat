// SPDX-FileCopyrightText: 2026 mxcat contributors
// SPDX-License-Identifier: MPL-2.0

//! Shared concurrency-safe queue budgets across stream directions, sessions
//! and one daemon process.
//!
//! The pure accounting primitives live in [`crate::stream_state`]. This module
//! adds shared handles and RAII reservations so every forwarding direction
//! reserves atomically against its stream budget and the session/daemon
//! budgets shared by all streams and sessions. Reservations release exactly
//! once on completion, cancellation or task drop, and free capacity wakes
//! blocked readers through per-budget [`Notify`] handles.

use std::sync::{Arc, Mutex, MutexGuard};

use tokio::sync::Notify;

use crate::stream_state::{
    QueueBudget, QueueLimitError, QueueScope, StreamConfig, StreamStateError,
};

fn lock_budget<'a>(budget: &'a Mutex<QueueBudget>, _what: &str) -> MutexGuard<'a, QueueBudget> {
    budget
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

/// Daemon-wide application queue data budget shared across all sessions.
#[derive(Debug)]
pub struct DaemonQueueBudget {
    budget: Mutex<QueueBudget>,
    released: Notify,
}

impl DaemonQueueBudget {
    /// Build a daemon-wide budget from stream configuration.
    pub fn new(config: &StreamConfig) -> Result<Arc<Self>, StreamStateError> {
        let budget = QueueBudget::with_control_reserve(
            QueueScope::Daemon,
            config.daemon_queue_limit,
            config.control_reserve,
        )?;
        Ok(Arc::new(Self {
            budget: Mutex::new(budget),
            released: Notify::new(),
        }))
    }

    /// Bytes currently reserved across all sessions.
    pub fn used(&self) -> usize {
        lock_budget(&self.budget, "daemon").used()
    }

    /// Data capacity after the control reserve.
    pub fn data_limit(&self) -> usize {
        lock_budget(&self.budget, "daemon").data_limit()
    }

    /// Remaining unreserved data capacity.
    pub fn available(&self) -> usize {
        lock_budget(&self.budget, "daemon").available()
    }

    /// Wakeup handle signalled whenever a daemon reservation is released.
    pub(crate) fn released_notify(&self) -> &Notify {
        &self.released
    }

    fn release_locked(
        &self,
        budget: &mut QueueBudget,
        bytes: usize,
    ) -> Result<(), StreamStateError> {
        budget.release(bytes)?;
        self.released.notify_waiters();
        Ok(())
    }
}

/// Session-wide application queue budget sharing one daemon budget with all
/// other sessions in the process.
#[derive(Debug)]
pub struct SessionQueueBudget {
    session: Mutex<QueueBudget>,
    daemon: Arc<DaemonQueueBudget>,
    released: Notify,
}

impl SessionQueueBudget {
    /// Build a session budget attached to a shared daemon budget.
    pub fn new(
        config: &StreamConfig,
        daemon: Arc<DaemonQueueBudget>,
    ) -> Result<Arc<Self>, StreamStateError> {
        let session = QueueBudget::with_control_reserve(
            QueueScope::Session,
            config.session_queue_limit,
            config.control_reserve,
        )?;
        Ok(Arc::new(Self {
            session: Mutex::new(session),
            daemon,
            released: Notify::new(),
        }))
    }

    /// Build a private session and daemon budget pair for standalone use.
    pub fn new_for_config(config: &StreamConfig) -> Result<Arc<Self>, StreamStateError> {
        let daemon = DaemonQueueBudget::new(config)?;
        Self::new(config, daemon)
    }

    /// Atomically reserve `bytes` from the session and daemon budgets.
    ///
    /// Outbound frames may consume the full configured data limit. Use
    /// [`Self::reserve_admission`] for stream admission so admitted streams
    /// cannot consume the outbound headroom required for forwarding progress.
    pub fn reserve(self: &Arc<Self>, bytes: usize) -> Result<SessionBudgetGuard, QueueLimitError> {
        let mut session = lock_budget(&self.session, "session");
        session.try_reserve(bytes)?;
        let mut daemon = lock_budget(&self.daemon.budget, "daemon");
        if let Err(error) = daemon.try_reserve(bytes) {
            let _ = session.release(bytes);
            drop(daemon);
            drop(session);
            self.released.notify_waiters();
            return Err(error);
        }
        Ok(SessionBudgetGuard {
            budget: Arc::clone(self),
            bytes,
        })
    }

    /// Atomically reserve stream-admission bytes while preserving `headroom`
    /// in both the session and daemon budgets for outbound data forwarding.
    ///
    /// Admission succeeds only when both budgets have at least
    /// `bytes + headroom` available, so an idle admitted stream cannot starve
    /// the outbound direction of every stream sharing the budget.
    pub fn reserve_admission(
        self: &Arc<Self>,
        bytes: usize,
        headroom: usize,
    ) -> Result<SessionBudgetGuard, QueueLimitError> {
        let mut session = lock_budget(&self.session, "session");
        session.try_reserve_with_headroom(bytes, headroom)?;
        let mut daemon = lock_budget(&self.daemon.budget, "daemon");
        if let Err(error) = daemon.try_reserve_with_headroom(bytes, headroom) {
            let _ = session.release(bytes);
            drop(daemon);
            drop(session);
            self.released.notify_waiters();
            return Err(error);
        }
        Ok(SessionBudgetGuard {
            budget: Arc::clone(self),
            bytes,
        })
    }

    fn release(&self, bytes: usize) -> Result<(), StreamStateError> {
        let mut session = lock_budget(&self.session, "session");
        let mut daemon = lock_budget(&self.daemon.budget, "daemon");
        let session_used = session.used();
        if bytes > session_used {
            return Err(StreamStateError::BudgetUnderflow {
                scope: QueueScope::Session,
                used: session_used,
                requested: bytes,
            });
        }
        let daemon_used = daemon.used();
        if bytes > daemon_used {
            return Err(StreamStateError::BudgetUnderflow {
                scope: QueueScope::Daemon,
                used: daemon_used,
                requested: bytes,
            });
        }
        session.release(bytes)?;
        self.daemon.release_locked(&mut daemon, bytes)?;
        drop(daemon);
        drop(session);
        self.released.notify_waiters();
        Ok(())
    }

    /// Bytes currently reserved by this session.
    pub fn session_used(&self) -> usize {
        lock_budget(&self.session, "session").used()
    }

    /// Bytes currently reserved by the daemon across all sessions.
    pub fn daemon_used(&self) -> usize {
        self.daemon.used()
    }

    /// Remaining session data capacity.
    pub fn session_available(&self) -> usize {
        lock_budget(&self.session, "session").available()
    }

    /// Remaining daemon data capacity.
    pub fn daemon_available(&self) -> usize {
        self.daemon.available()
    }

    /// Remaining capacity that satisfies both session and daemon limits.
    pub fn available(&self) -> usize {
        let session = lock_budget(&self.session, "session");
        let session_available = session.available();
        let daemon_available = self.daemon.available();
        session_available.min(daemon_available)
    }

    /// Shared daemon handle.
    pub fn daemon(&self) -> Arc<DaemonQueueBudget> {
        Arc::clone(&self.daemon)
    }

    /// Wakeup handle signalled whenever a session reservation is released.
    pub(crate) fn released_notify(&self) -> &Notify {
        &self.released
    }

    /// Wakeup handle signalled whenever any daemon reservation is released.
    pub(crate) fn daemon_released_notify(&self) -> &Notify {
        self.daemon.released_notify()
    }
}

/// RAII reservation against the session and daemon budgets.
#[must_use = "dropping the guard releases the reservation"]
#[derive(Debug)]
pub struct SessionBudgetGuard {
    budget: Arc<SessionQueueBudget>,
    bytes: usize,
}

impl SessionBudgetGuard {
    /// Reserved byte count.
    pub fn bytes(&self) -> usize {
        self.bytes
    }
}

impl Drop for SessionBudgetGuard {
    fn drop(&mut self) {
        if let Err(error) = self.budget.release(self.bytes) {
            debug_assert!(false, "session queue budget release failed: {error:?}");
        }
    }
}

/// Per-stream, per-direction budget paired with the shared session/daemon
/// budget.
#[derive(Debug)]
pub struct DirectionQueueBudget {
    stream: Arc<Mutex<QueueBudget>>,
    session: Arc<SessionQueueBudget>,
    released: Arc<Notify>,
}

impl DirectionQueueBudget {
    /// Build one direction budget using the configured per-stream limit.
    pub fn new(
        config: &StreamConfig,
        session: Arc<SessionQueueBudget>,
    ) -> Result<Arc<Self>, StreamStateError> {
        let stream = QueueBudget::new(QueueScope::Stream, config.stream_queue_limit);
        Ok(Arc::new(Self {
            stream: Arc::new(Mutex::new(stream)),
            session,
            released: Arc::new(Notify::new()),
        }))
    }

    /// Remaining capacity that satisfies stream, session and daemon limits.
    pub fn available(&self) -> usize {
        let stream = lock_budget(&self.stream, "stream");
        let stream_available = stream.available();
        let session_available = self.session.available();
        stream_available.min(session_available)
    }

    /// Atomically reserve `bytes` from stream, session and daemon budgets.
    pub fn try_reserve(
        self: &Arc<Self>,
        bytes: usize,
    ) -> Result<DirectionReservation, QueueLimitError> {
        let mut stream = lock_budget(&self.stream, "stream");
        stream.try_reserve(bytes)?;
        match self.session.reserve(bytes) {
            Ok(session_guard) => Ok(DirectionReservation {
                _session: session_guard,
                stream: Arc::clone(&self.stream),
                released: Arc::clone(&self.released),
                bytes,
            }),
            Err(error) => {
                let _ = stream.release(bytes);
                Err(error)
            }
        }
    }

    /// Bytes currently reserved in the local stream budget.
    pub fn stream_used(&self) -> usize {
        lock_budget(&self.stream, "stream").used()
    }

    /// Wakeup handle signalled whenever a stream reservation is released.
    pub(crate) fn released_notify(&self) -> &Notify {
        &self.released
    }
}

/// RAII reservation against one direction's stream budget plus the shared
/// session and daemon budgets.
#[must_use = "dropping the guard releases the reservation"]
#[derive(Debug)]
pub struct DirectionReservation {
    _session: SessionBudgetGuard,
    stream: Arc<Mutex<QueueBudget>>,
    released: Arc<Notify>,
    bytes: usize,
}

impl Drop for DirectionReservation {
    fn drop(&mut self) {
        {
            let mut stream = lock_budget(&self.stream, "stream");
            if let Err(error) = stream.release(self.bytes) {
                debug_assert!(false, "stream queue budget release failed: {error:?}");
            }
        }
        self.released.notify_waiters();
    }
}

impl DirectionReservation {
    /// Reserved byte count.
    pub fn bytes(&self) -> usize {
        self.bytes
    }
}
