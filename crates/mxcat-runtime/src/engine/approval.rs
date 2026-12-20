// SPDX-FileCopyrightText: 2026 mxcat contributors
// SPDX-License-Identifier: MPL-2.0

//! Serialized approval/audit mutation, persistence and backend synchronization.
//!
//! Every approval or audit mutation path holds one shared asynchronous
//! operation lock from before the auth-state mutation until disk persistence
//! and backend synchronization finish. This prevents a command that captured
//! an older state from overwriting a concurrent trust revocation, and keeps
//! backend synchronization in commit order without holding the gate across
//! network or SDK waits.

use std::future::Future;
use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::task::Poll;
use std::time::Duration;

use tokio::sync::Notify;

use super::EngineError;
use super::backend::SharedBackend;
use crate::store::{
    ApprovalState, AuditLog, DeviceTrustState, EnrollmentReplayState, StateStore, StoreError,
};

struct WaitRegistration<'a> {
    gate: &'a ApprovalGate,
    active: bool,
}

impl Drop for WaitRegistration<'_> {
    fn drop(&mut self) {
        if self.active {
            self.gate.waiting.fetch_sub(1, Ordering::SeqCst);
        }
    }
}

/// Shared fail-closed coordinator for approval and audit state changes.
pub(crate) struct ApprovalGate {
    operation: tokio::sync::Mutex<()>,
    poisoned: Mutex<Option<String>>,
    waiting: AtomicUsize,
    waiters_notify: Notify,
}

impl ApprovalGate {
    /// Create an unpoisoned gate.
    pub(crate) fn new() -> Self {
        Self {
            operation: tokio::sync::Mutex::new(()),
            poisoned: Mutex::new(None),
            waiting: AtomicUsize::new(0),
            waiters_notify: Notify::new(),
        }
    }

    /// Whether a prior persistence or backend synchronization failure poisoned
    /// approval state.
    pub(crate) fn poison_reason(&self) -> Option<String> {
        self.poisoned
            .lock()
            .expect("approval poison mutex poisoned")
            .clone()
    }

    /// Reject operations after a fail-closed persistence/sync failure.
    pub(crate) fn ensure_available(&self) -> Result<(), EngineError> {
        match self.poison_reason() {
            Some(reason) => Err(EngineError::Storage(StoreError::ApprovalStatePoisoned(
                reason,
            ))),
            None => Ok(()),
        }
    }

    /// Acquire the approval operation lock and reject poisoned state.
    pub(crate) async fn lock(&self) -> Result<tokio::sync::MutexGuard<'_, ()>, EngineError> {
        let guard = self.lock_raw().await;
        self.ensure_available()?;
        Ok(guard)
    }

    /// Acquire the raw operation lock for callers that need to inspect poison
    /// state before mutating actor-owned admission state.
    pub(crate) async fn lock_raw(&self) -> tokio::sync::MutexGuard<'_, ()> {
        let mut lock = std::pin::pin!(self.operation.lock());
        let mut waiter = WaitRegistration {
            gate: self,
            active: false,
        };
        std::future::poll_fn(|cx| match lock.as_mut().poll(cx) {
            Poll::Ready(guard) => Poll::Ready(guard),
            Poll::Pending => {
                if !waiter.active {
                    waiter.active = true;
                    self.waiting.fetch_add(1, Ordering::SeqCst);
                    self.waiters_notify.notify_waiters();
                }
                Poll::Pending
            }
        })
        .await
    }

    /// Number of operations currently queued on the gate (test/diagnostics).
    pub(crate) fn waiting_count(&self) -> usize {
        self.waiting.load(Ordering::SeqCst)
    }

    /// Wait until at least one operation is queued on the gate.
    pub(crate) async fn wait_until_waiting(&self, timeout: Duration) -> bool {
        let deadline = tokio::time::Instant::now() + timeout;
        loop {
            let notified = self.waiters_notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            if self.waiting.load(Ordering::SeqCst) > 0 {
                return true;
            }
            if tokio::time::timeout_at(deadline, notified).await.is_err() {
                return self.waiting.load(Ordering::SeqCst) > 0;
            }
        }
    }

    /// Mark approval state poisoned and return the first recorded reason.
    pub(crate) fn poison(&self, detail: impl Into<String>) -> String {
        let mut guard = self
            .poisoned
            .lock()
            .expect("approval poison mutex poisoned");
        if let Some(existing) = guard.as_ref() {
            return existing.clone();
        }
        let detail = detail.into();
        *guard = Some(detail.clone());
        detail
    }

    /// Fail closed, optionally persisting a durable poison marker in the store.
    pub(crate) fn fail(
        &self,
        detail: impl Into<String>,
        store: Option<&dyn StateStore>,
    ) -> EngineError {
        let reason = detail.into();
        let recorded = self.poison(reason);
        if let Some(store) = store
            && let Err(error) = store.mark_approvals_poisoned(&recorded)
        {
            tracing::error!(%error, "failed to persist approval poison marker");
        }
        EngineError::Storage(StoreError::ApprovalStatePoisoned(recorded))
    }
}

/// Persist approval state or poison the gate and return a storage error.
pub(crate) fn persist_approvals(
    gate: &ApprovalGate,
    store: Option<&dyn StateStore>,
    approvals: &ApprovalState,
) -> Result<(), EngineError> {
    let Some(store) = store else {
        return Ok(());
    };
    if let Err(error) = store.save_approvals(approvals) {
        let detail = format!("failed to persist approval state: {error}");
        return Err(gate.fail(detail, Some(store)));
    }
    Ok(())
}

/// Persist the bounded audit log or poison the gate and return a storage
/// error.
pub(crate) fn persist_audit(
    gate: &ApprovalGate,
    store: Option<&dyn StateStore>,
    audit: &AuditLog,
) -> Result<(), EngineError> {
    let Some(store) = store else {
        return Ok(());
    };
    if let Err(error) = store.save_audit_log(audit) {
        let detail = format!("failed to persist enrollment audit log: {error}");
        return Err(gate.fail(detail, Some(store)));
    }
    Ok(())
}

/// Persist consumed enrollment replay state or poison the gate and fail
/// closed before enrollment side effects proceed.
pub(crate) fn persist_enrollment_replay(
    gate: &ApprovalGate,
    store: Option<&dyn StateStore>,
    replay: &EnrollmentReplayState,
) -> Result<(), EngineError> {
    let Some(store) = store else {
        return Ok(());
    };
    if let Err(error) = store.save_enrollment_replay(replay) {
        let detail = format!("failed to persist enrollment replay state: {error}");
        return Err(gate.fail(detail, Some(store)));
    }
    Ok(())
}

/// Persist device trust continuity/reset state or poison the gate.
pub(crate) fn persist_device_trust(
    gate: &ApprovalGate,
    store: Option<&dyn StateStore>,
    trust: &DeviceTrustState,
) -> Result<(), EngineError> {
    let Some(store) = store else {
        return Ok(());
    };
    if let Err(error) = store.save_device_trust(trust) {
        let detail = format!("failed to persist device trust state: {error}");
        return Err(gate.fail(detail, Some(store)));
    }
    Ok(())
}

/// Synchronize approvals into the backend in serialized commit order.
///
/// The gate is deliberately still held here: backend synchronization is local
/// pinned-directory state, and awaiting it under the operation lock keeps the
/// backend from receiving an older approval snapshot after a newer one. No
/// network or SDK request is performed by `sync_approvals`. The production
/// backend applies approvals in memory without fallible I/O, but a backend
/// error still fails closed and writes the durable poison marker whenever a
/// store handle is available.
pub(crate) async fn sync_approvals(
    gate: &ApprovalGate,
    backend: &SharedBackend,
    store: Option<&dyn StateStore>,
    approvals: &ApprovalState,
) -> Result<(), EngineError> {
    if let Err(error) = backend.sync_approvals(approvals).await {
        let detail = format!("failed to synchronize approvals to backend: {error}");
        return Err(gate.fail(detail, store));
    }
    Ok(())
}
