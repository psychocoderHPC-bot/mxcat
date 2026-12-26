// SPDX-FileCopyrightText: 2026 mxcat contributors
// SPDX-License-Identifier: MPL-2.0

//! Actor-owned bounded SAS verification driver.
//!
//! The driver polls the Matrix backend off the actor loop, publishes typed
//! snapshots to the actor and never calls `confirm` without an explicit user
//! decision.

use std::collections::VecDeque;
use std::sync::Arc;
use std::time::Duration;

use tokio::sync::{mpsc, oneshot};
use tokio_util::sync::CancellationToken;

use super::EngineError;
use super::actor::ActorMsg;
use super::backend::{
    SharedBackend, VerificationCancelKind, VerificationFailure, VerificationFailureKind,
    VerificationOutcome, VerificationSnapshot, VerificationStatus,
};
use crate::clock::{MonotonicInstant, SuspendAwareClock, sleep_until_monotonic};

/// Default bounded verification deadline (120 s).
pub const DEFAULT_VERIFICATION_TIMEOUT_MS: u64 = 120_000;
/// Poll interval for observing SDK verification state transitions.
const VERIFICATION_POLL_INTERVAL_MS: u64 = 50;

/// Explicit user decision forwarded from the actor to the driver.
pub struct VerificationDecision {
    /// True confirms matching symbols; false cancels as a mismatch.
    pub confirm: bool,
    /// Acknowledgement sent after the backend call completes.
    pub ack: oneshot::Sender<Result<VerificationOutcome, EngineError>>,
}

/// Safe state label for IPC waiting results.
pub(crate) fn status_label(status: &VerificationStatus) -> &'static str {
    match status {
        VerificationStatus::Requested => "requested",
        VerificationStatus::Accepted => "accepted",
        VerificationStatus::Prompt(_) => "prompt",
        VerificationStatus::Confirmed => "confirmed",
        VerificationStatus::Done => "done",
        VerificationStatus::Cancelled { .. } => "cancelled",
        VerificationStatus::TimedOut => "timed_out",
    }
}

/// Map a terminal cancellation/timeout status into a stable engine error.
pub(crate) fn status_error(status: &VerificationStatus) -> Option<EngineError> {
    match status {
        VerificationStatus::Cancelled { kind, reason } => Some(match kind {
            VerificationCancelKind::Timeout => {
                EngineError::VerificationTimeout(format!("verification timed out: {reason}"))
            }
            VerificationCancelKind::Mismatch => {
                EngineError::VerificationMismatch(format!("SAS symbols did not match: {reason}"))
            }
            VerificationCancelKind::Unsupported => {
                EngineError::VerificationUnsupported(reason.clone())
            }
            VerificationCancelKind::Denied => EngineError::VerificationDenied(reason.clone()),
            VerificationCancelKind::User | VerificationCancelKind::Other => {
                EngineError::VerificationCancelled(format!("verification cancelled: {reason}"))
            }
        }),
        VerificationStatus::TimedOut => Some(EngineError::VerificationTimeout(
            "verification deadline elapsed".into(),
        )),
        _ => None,
    }
}

/// Convert a terminal status into a cloneable verification failure.
pub(crate) fn status_failure(status: &VerificationStatus) -> Option<VerificationFailure> {
    status_error(status).map(|error| VerificationFailure::from_engine_error(&error))
}

fn drain_decision(
    decisions: &mut mpsc::UnboundedReceiver<VerificationDecision>,
    failure: VerificationFailure,
) {
    while let Ok(decision) = decisions.try_recv() {
        let _ = decision.ack.send(Err(failure.clone().into_engine_error()));
    }
}

fn drain_pending_decisions(
    pending: &mut VecDeque<VerificationDecision>,
    failure: VerificationFailure,
) {
    while let Some(decision) = pending.pop_front() {
        let _ = decision.ack.send(Err(failure.clone().into_engine_error()));
    }
}

fn drain_terminal_decisions(
    decisions: &mut mpsc::UnboundedReceiver<VerificationDecision>,
    pending: &mut VecDeque<VerificationDecision>,
    failure: VerificationFailure,
) {
    decisions.close();
    drain_decision(decisions, failure.clone());
    drain_pending_decisions(pending, failure);
}

fn finish_done_decisions(
    decisions: &mut mpsc::UnboundedReceiver<VerificationDecision>,
    pending: &mut VecDeque<VerificationDecision>,
) {
    decisions.close();
    reject_queued_confirmations(decisions, pending);
    drain_pending_decisions(pending, completed_failure());
}

fn confirmation_not_ready_error() -> EngineError {
    EngineError::VerificationUnsupported("SAS symbols are not ready for confirmation".into())
}

async fn next_decision(
    pending: &mut VecDeque<VerificationDecision>,
    decisions: &mut mpsc::UnboundedReceiver<VerificationDecision>,
) -> Option<VerificationDecision> {
    if let Some(decision) = pending.pop_front() {
        Some(decision)
    } else {
        decisions.recv().await
    }
}

fn reject_queued_confirmations(
    decisions: &mut mpsc::UnboundedReceiver<VerificationDecision>,
    pending: &mut VecDeque<VerificationDecision>,
) {
    while let Ok(decision) = decisions.try_recv() {
        if decision.confirm {
            let _ = decision.ack.send(Err(confirmation_not_ready_error()));
        } else {
            pending.push_back(decision);
        }
    }
}

enum UpdateSend {
    Sent,
    Cancelled,
    TimedOut,
    Closed,
}

async fn send_update(
    tx: &mpsc::Sender<ActorMsg>,
    cancel: &CancellationToken,
    clock: Arc<dyn SuspendAwareClock>,
    deadline: MonotonicInstant,
    message: ActorMsg,
) -> UpdateSend {
    tokio::select! {
        biased;
        () = cancel.cancelled() => UpdateSend::Cancelled,
        result = tx.send(message) => {
            if result.is_ok() {
                UpdateSend::Sent
            } else {
                UpdateSend::Closed
            }
        }
        () = sleep_until_monotonic(clock, deadline) => UpdateSend::TimedOut,
    }
}

/// Deliver the final terminal outcome even when the verification deadline has
/// expired or cancellation was already requested. Uses a fresh bounded
/// deadline so the actor always observes terminal verification state.
async fn send_terminal_update(
    tx: &mpsc::Sender<ActorMsg>,
    clock: Arc<dyn SuspendAwareClock>,
    message: ActorMsg,
) {
    let deadline = MonotonicInstant::after(clock.as_ref(), Duration::from_secs(2));
    let send = tx.send(message);
    tokio::pin!(send);
    tokio::select! {
        biased;
        result = &mut send => {
            let _ = result;
        }
        () = sleep_until_monotonic(clock, deadline) => {}
    }
}

fn cancelled_failure(message: &str) -> VerificationFailure {
    VerificationFailure {
        kind: VerificationFailureKind::Cancelled,
        message: message.to_owned(),
    }
}

fn timeout_failure(message: &str) -> VerificationFailure {
    VerificationFailure {
        kind: VerificationFailureKind::Timeout,
        message: message.to_owned(),
    }
}

fn mismatch_failure(message: &str) -> VerificationFailure {
    VerificationFailure {
        kind: VerificationFailureKind::Mismatch,
        message: message.to_owned(),
    }
}

fn completed_failure() -> VerificationFailure {
    VerificationFailure {
        kind: VerificationFailureKind::Cancelled,
        message: "verification already completed".to_owned(),
    }
}

async fn cancel_backend(backend: &SharedBackend, verification_id: &str) {
    let _ = tokio::time::timeout(
        Duration::from_secs(2),
        backend.verification_cancel(verification_id.to_owned()),
    )
    .await;
}

async fn poll_with_deadline(
    backend: &SharedBackend,
    verification_id: &str,
    cancel: &CancellationToken,
    clock: Arc<dyn SuspendAwareClock>,
    deadline: MonotonicInstant,
) -> Result<VerificationSnapshot, EngineError> {
    tokio::select! {
        biased;
        _ = cancel.cancelled() => Err(EngineError::VerificationCancelled(
            "verification cancelled by the local client".into(),
        )),
        _ = sleep_until_monotonic(clock, deadline) => Err(EngineError::VerificationTimeout(
            "verification timed out waiting for the other device".into(),
        )),
        result = backend.verification_poll(verification_id.to_owned()) => result,
    }
}

async fn confirm_with_deadline(
    backend: &SharedBackend,
    verification_id: &str,
    cancel: &CancellationToken,
    clock: Arc<dyn SuspendAwareClock>,
    deadline: MonotonicInstant,
) -> Result<VerificationSnapshot, EngineError> {
    tokio::select! {
        biased;
        _ = cancel.cancelled() => Err(EngineError::VerificationCancelled(
            "verification cancelled by the local client".into(),
        )),
        _ = sleep_until_monotonic(clock, deadline) => Err(EngineError::VerificationTimeout(
            "verification timed out waiting for confirmation".into(),
        )),
        result = backend.verification_confirm(verification_id.to_owned()) => result,
    }
}

async fn mismatch_with_deadline(
    backend: &SharedBackend,
    verification_id: &str,
    cancel: &CancellationToken,
    clock: Arc<dyn SuspendAwareClock>,
    deadline: MonotonicInstant,
) -> Result<VerificationSnapshot, EngineError> {
    tokio::select! {
        biased;
        _ = cancel.cancelled() => Err(EngineError::VerificationCancelled(
            "verification cancelled by the local client".into(),
        )),
        _ = sleep_until_monotonic(clock, deadline) => Err(EngineError::VerificationTimeout(
            "verification timed out while cancelling a mismatch".into(),
        )),
        result = backend.verification_mismatch(verification_id.to_owned()) => result,
    }
}

/// Runs one verification flow until terminal state, cancellation or timeout.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn run_verification_driver(
    backend: SharedBackend,
    tx: mpsc::Sender<ActorMsg>,
    connection_id: u64,
    generation: u64,
    mut snapshot: VerificationSnapshot,
    mut decisions: mpsc::UnboundedReceiver<VerificationDecision>,
    cancel: CancellationToken,
    timeout_ms: u64,
    monotonic_clock: Arc<dyn SuspendAwareClock>,
) {
    let poll_interval = Duration::from_millis(VERIFICATION_POLL_INTERVAL_MS);
    let deadline = MonotonicInstant::after(
        monotonic_clock.as_ref(),
        Duration::from_millis(timeout_ms.max(1)),
    );
    let mut pending_decisions = VecDeque::new();
    let outcome = loop {
        let verification_id = snapshot.verification_id.clone();
        match send_update(
            &tx,
            &cancel,
            monotonic_clock.clone(),
            deadline,
            ActorMsg::VerificationUpdate {
                connection_id,
                generation,
                device: snapshot.device.clone(),
                outcome: VerificationOutcome::Snapshot(snapshot.clone()),
            },
        )
        .await
        {
            UpdateSend::Sent => {}
            UpdateSend::Cancelled => {
                cancel_backend(&backend, &verification_id).await;
                break VerificationOutcome::Failed(cancelled_failure(
                    "verification cancelled by the local client",
                ));
            }
            UpdateSend::TimedOut => {
                cancel_backend(&backend, &verification_id).await;
                break VerificationOutcome::Failed(timeout_failure(
                    "verification timed out waiting for the other device",
                ));
            }
            UpdateSend::Closed => {
                cancel_backend(&backend, &verification_id).await;
                break VerificationOutcome::Failed(cancelled_failure("verification task stopped"));
            }
        }
        match snapshot.status.clone() {
            VerificationStatus::Done => {
                reject_queued_confirmations(&mut decisions, &mut pending_decisions);
                break VerificationOutcome::Snapshot(snapshot.clone());
            }
            VerificationStatus::Cancelled { .. } | VerificationStatus::TimedOut => {
                let failure = status_failure(&snapshot.status)
                    .unwrap_or_else(|| cancelled_failure("verification was cancelled"));
                drain_decision(&mut decisions, failure.clone());
                break VerificationOutcome::Failed(failure);
            }
            VerificationStatus::Prompt(_) => {
                tokio::select! {
                    _ = cancel.cancelled() => {
                        cancel_backend(&backend, &verification_id).await;
                        let failure = cancelled_failure("verification cancelled by the local client");
                        drain_decision(&mut decisions, failure.clone());
                        break VerificationOutcome::Failed(failure);
                    }
                    decision = next_decision(&mut pending_decisions, &mut decisions) => {
                        let Some(decision) = decision else {
                            cancel_backend(&backend, &verification_id).await;
                            break VerificationOutcome::Failed(cancelled_failure(
                                "verification task stopped",
                            ));
                        };
                        if decision.confirm {
                            let confirm_result = {
                                let confirm = confirm_with_deadline(
                                    &backend,
                                    &verification_id,
                                    &cancel,
                                    monotonic_clock.clone(),
                                    deadline,
                                );
                                tokio::pin!(confirm);
                                let mut decisions_open = true;
                                loop {
                                    tokio::select! {
                                        result = &mut confirm => break result,
                                        decision = decisions.recv(), if decisions_open => {
                                            match decision {
                                                Some(extra) if extra.confirm => {
                                                    let _ = extra
                                                        .ack
                                                        .send(Err(confirmation_not_ready_error()));
                                                }
                                                Some(extra) => pending_decisions.push_back(extra),
                                                None => decisions_open = false,
                                            }
                                        }
                                    }
                                }
                            };
                            reject_queued_confirmations(&mut decisions, &mut pending_decisions);
                            match confirm_result {
                                Ok(next) => {
                                    snapshot = next;
                                    let send_result = send_update(
                                        &tx,
                                        &cancel,
                                        monotonic_clock.clone(),
                                        deadline,
                                        ActorMsg::VerificationUpdate {
                                            connection_id,
                                            generation,
                                            device: snapshot.device.clone(),
                                            outcome: VerificationOutcome::Snapshot(snapshot.clone()),
                                        },
                                    )
                                    .await;
                                    match send_result {
                                        UpdateSend::Sent => {
                                            let _ = decision.ack.send(Ok(
                                                VerificationOutcome::Snapshot(snapshot.clone()),
                                            ));
                                        }
                                        UpdateSend::Cancelled => {
                                            let failure = cancelled_failure(
                                                "verification cancelled by the local client",
                                            );
                                            cancel_backend(&backend, &verification_id).await;
                                            let _ = decision
                                                .ack
                                                .send(Err(failure.clone().into_engine_error()));
                                            break VerificationOutcome::Failed(failure);
                                        }
                                        UpdateSend::TimedOut => {
                                            let failure = timeout_failure(
                                                "verification timed out waiting for confirmation",
                                            );
                                            cancel_backend(&backend, &verification_id).await;
                                            let _ = decision
                                                .ack
                                                .send(Err(failure.clone().into_engine_error()));
                                            break VerificationOutcome::Failed(failure);
                                        }
                                        UpdateSend::Closed => {
                                            let failure = cancelled_failure(
                                                "verification task stopped",
                                            );
                                            cancel_backend(&backend, &verification_id).await;
                                            let _ = decision
                                                .ack
                                                .send(Err(failure.clone().into_engine_error()));
                                            break VerificationOutcome::Failed(failure);
                                        }
                                    }
                                    if let Some(failure) = status_failure(&snapshot.status) {
                                        reject_queued_confirmations(
                                            &mut decisions,
                                            &mut pending_decisions,
                                        );
                                        break VerificationOutcome::Failed(failure);
                                    }
                                    if matches!(&snapshot.status, VerificationStatus::Done) {
                                        reject_queued_confirmations(
                                            &mut decisions,
                                            &mut pending_decisions,
                                        );
                                        break VerificationOutcome::Snapshot(snapshot.clone());
                                    }
                                    continue;
                                }
                                Err(error) => {
                                    let failure = VerificationFailure::from_engine_error(&error);
                                    cancel_backend(&backend, &verification_id).await;
                                    let _ = decision
                                        .ack
                                        .send(Err(failure.clone().into_engine_error()));
                                    break VerificationOutcome::Failed(failure);
                                }
                            }
                        } else {
                            let mismatch_result = mismatch_with_deadline(
                                &backend,
                                &verification_id,
                                &cancel,
                                monotonic_clock.clone(),
                                deadline,
                            )
                            .await;
                            let failure = match mismatch_result {
                                Ok(_) => mismatch_failure(
                                    "SAS symbols did not match; verification was cancelled",
                                ),
                                Err(error) => {
                                    cancel_backend(&backend, &verification_id).await;
                                    let mapped = VerificationFailure::from_engine_error(&error);
                                    if mapped.kind == VerificationFailureKind::Mismatch {
                                        mapped
                                    } else {
                                        mismatch_failure(&format!(
                                            "SAS symbols did not match; cancellation error: {}",
                                            mapped.message
                                        ))
                                    }
                                }
                            };
                            let _ = decision
                                .ack
                                .send(Err(failure.clone().into_engine_error()));
                            break VerificationOutcome::Failed(failure);
                        }
                    }
                    _ = tokio::time::sleep(poll_interval) => {
                        match poll_with_deadline(
                            &backend,
                            &verification_id,
                            &cancel,
                            monotonic_clock.clone(),
                            deadline,
                        )
                        .await
                        {
                            Ok(next) => snapshot = next,
                            Err(error) => {
                                let failure = VerificationFailure::from_engine_error(&error);
                                cancel_backend(&backend, &verification_id).await;
                                break VerificationOutcome::Failed(failure);
                            }
                        }
                    }
                    _ = sleep_until_monotonic(monotonic_clock.clone(), deadline) => {
                        cancel_backend(&backend, &verification_id).await;
                        break VerificationOutcome::Failed(timeout_failure(
                            "verification timed out waiting for confirmation",
                        ));
                    }
                }
            }
            VerificationStatus::Requested
            | VerificationStatus::Accepted
            | VerificationStatus::Confirmed => {
                tokio::select! {
                    _ = cancel.cancelled() => {
                        cancel_backend(&backend, &verification_id).await;
                        let failure = cancelled_failure("verification cancelled by the local client");
                        drain_decision(&mut decisions, failure.clone());
                        break VerificationOutcome::Failed(failure);
                    }
                    decision = next_decision(&mut pending_decisions, &mut decisions) => {
                        let Some(decision) = decision else {
                            cancel_backend(&backend, &verification_id).await;
                            break VerificationOutcome::Failed(cancelled_failure(
                                "verification task stopped",
                            ));
                        };
                        if decision.confirm {
                            let _ = decision.ack.send(Err(confirmation_not_ready_error()));
                            continue;
                        }
                        let mismatch_result = mismatch_with_deadline(
                            &backend,
                            &verification_id,
                            &cancel,
                            monotonic_clock.clone(),
                            deadline,
                        )
                        .await;
                        if mismatch_result.is_err() {
                            cancel_backend(&backend, &verification_id).await;
                        }
                        let failure = mismatch_failure(
                            "verification was declined before the SAS prompt",
                        );
                        let _ = decision
                            .ack
                            .send(Err(failure.clone().into_engine_error()));
                        break VerificationOutcome::Failed(failure);
                    }
                    _ = tokio::time::sleep(poll_interval) => {
                        match poll_with_deadline(
                            &backend,
                            &verification_id,
                            &cancel,
                            monotonic_clock.clone(),
                            deadline,
                        )
                        .await
                        {
                            Ok(next) => snapshot = next,
                            Err(error) => {
                                let failure = VerificationFailure::from_engine_error(&error);
                                cancel_backend(&backend, &verification_id).await;
                                break VerificationOutcome::Failed(failure);
                            }
                        }
                    }
                    _ = sleep_until_monotonic(monotonic_clock.clone(), deadline) => {
                        cancel_backend(&backend, &verification_id).await;
                        break VerificationOutcome::Failed(timeout_failure(
                            "verification timed out waiting for the other device",
                        ));
                    }
                }
            }
        }
    };
    match &outcome {
        VerificationOutcome::Failed(failure) => {
            drain_terminal_decisions(&mut decisions, &mut pending_decisions, failure.clone());
        }
        VerificationOutcome::Snapshot(snapshot)
            if matches!(&snapshot.status, VerificationStatus::Done) =>
        {
            finish_done_decisions(&mut decisions, &mut pending_decisions);
        }
        _ => {}
    }
    send_terminal_update(
        &tx,
        monotonic_clock.clone(),
        ActorMsg::VerificationUpdate {
            connection_id,
            generation,
            device: snapshot.device,
            outcome,
        },
    )
    .await;
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use crate::clock::SystemSuspendClock;
    use crate::engine::backend::{
        BackendFuture, InboundEvent, LoginStart, LoginStartRequest, MatrixBackend, OwnIdentity,
        SasPrompt,
    };
    use mxcat_protocol::{EnrollmentMessage, Message};

    struct DriverTestBackend {
        status: std::sync::Mutex<VerificationStatus>,
        confirm_calls: AtomicUsize,
        cancel_calls: AtomicUsize,
        confirm_started: tokio::sync::Notify,
        confirm_release: tokio::sync::Notify,
        advance_to_done_on_poll: bool,
        fail_confirm_on_release: bool,
    }

    impl DriverTestBackend {
        fn new(status: VerificationStatus, advance_to_done_on_poll: bool) -> Self {
            Self {
                status: std::sync::Mutex::new(status),
                confirm_calls: AtomicUsize::new(0),
                cancel_calls: AtomicUsize::new(0),
                confirm_started: tokio::sync::Notify::new(),
                confirm_release: tokio::sync::Notify::new(),
                advance_to_done_on_poll,
                fail_confirm_on_release: false,
            }
        }

        fn failing_confirm(status: VerificationStatus) -> Self {
            let mut backend = Self::new(status, false);
            backend.fail_confirm_on_release = true;
            backend
        }

        fn snapshot(&self) -> VerificationSnapshot {
            VerificationSnapshot {
                verification_id: "verify-1".into(),
                device: "PEER".into(),
                status: self.status.lock().unwrap().clone(),
            }
        }
    }

    impl MatrixBackend for DriverTestBackend {
        fn start_login<'a>(&'a self, _request: LoginStartRequest) -> BackendFuture<'a, LoginStart> {
            Box::pin(async { Err(EngineError::BackendUnavailable("unused".into())) })
        }

        fn list_devices<'a>(
            &'a self,
        ) -> BackendFuture<'a, Vec<crate::engine::backend::DirectoryDevice>> {
            Box::pin(async { Ok(Vec::new()) })
        }

        fn logout<'a>(&'a self) -> BackendFuture<'a, ()> {
            Box::pin(async { Ok(()) })
        }

        fn send_protocol<'a>(
            &'a self,
            _recipient: &'a str,
            _message: Message,
        ) -> BackendFuture<'a, ()> {
            Box::pin(async { Ok(()) })
        }

        fn send_enrollment<'a>(
            &'a self,
            _recipient: &'a str,
            _message: EnrollmentMessage,
        ) -> BackendFuture<'a, ()> {
            Box::pin(async { Ok(()) })
        }

        fn next_inbound<'a>(&'a self) -> BackendFuture<'a, Option<InboundEvent>> {
            Box::pin(async { Ok(None) })
        }

        fn turn_credentials<'a>(&'a self) -> BackendFuture<'a, mxcat_rtc::TurnCredentials> {
            Box::pin(async { Err(EngineError::BackendUnavailable("unused".into())) })
        }

        fn own_identity(&self) -> Option<OwnIdentity> {
            None
        }

        fn verification_poll<'a>(
            &'a self,
            _verification_id: String,
        ) -> BackendFuture<'a, VerificationSnapshot> {
            Box::pin(async move {
                if self.advance_to_done_on_poll {
                    let mut status = self.status.lock().unwrap();
                    if matches!(*status, VerificationStatus::Confirmed) {
                        *status = VerificationStatus::Done;
                    }
                }
                Ok(self.snapshot())
            })
        }

        fn verification_confirm<'a>(
            &'a self,
            _verification_id: String,
        ) -> BackendFuture<'a, VerificationSnapshot> {
            Box::pin(async move {
                self.confirm_calls.fetch_add(1, Ordering::SeqCst);
                self.confirm_started.notify_one();
                self.confirm_release.notified().await;
                if self.fail_confirm_on_release {
                    return Err(EngineError::VerificationCancelled(
                        "backend confirmation failed".into(),
                    ));
                }
                *self.status.lock().unwrap() = VerificationStatus::Done;
                Ok(self.snapshot())
            })
        }

        fn verification_cancel<'a>(&'a self, _verification_id: String) -> BackendFuture<'a, ()> {
            Box::pin(async move {
                self.cancel_calls.fetch_add(1, Ordering::SeqCst);
                Ok(())
            })
        }
    }

    fn test_snapshot(status: VerificationStatus) -> VerificationSnapshot {
        VerificationSnapshot {
            verification_id: "verify-1".into(),
            device: "PEER".into(),
            status,
        }
    }

    fn prompt_status() -> VerificationStatus {
        VerificationStatus::Prompt(SasPrompt {
            emojis: Vec::new(),
            decimals: [1, 2, 3],
        })
    }

    #[tokio::test]
    async fn duplicate_confirmation_while_confirm_is_in_flight_is_rejected_without_cancel() {
        let backend = Arc::new(DriverTestBackend::new(prompt_status(), false));
        let shared: SharedBackend = backend.clone();
        let (tx, mut rx) = mpsc::channel(8);
        let (decisions_tx, decisions_rx) = mpsc::unbounded_channel();
        let driver = tokio::spawn(run_verification_driver(
            shared,
            tx,
            7,
            1,
            test_snapshot(prompt_status()),
            decisions_rx,
            CancellationToken::new(),
            30_000,
            Arc::new(SystemSuspendClock),
        ));

        let (ack_one, reply_one) = oneshot::channel();
        decisions_tx
            .send(VerificationDecision {
                confirm: true,
                ack: ack_one,
            })
            .unwrap();
        tokio::time::timeout(Duration::from_secs(2), backend.confirm_started.notified())
            .await
            .expect("confirm must reach the gated backend");

        let (ack_two, reply_two) = oneshot::channel();
        decisions_tx
            .send(VerificationDecision {
                confirm: true,
                ack: ack_two,
            })
            .unwrap();
        let error = tokio::time::timeout(Duration::from_secs(2), reply_two)
            .await
            .expect("duplicate confirmation must be answered while confirm is in flight")
            .expect("duplicate acknowledgement")
            .expect_err("duplicate confirmation must fail non-terminally");
        assert!(matches!(
            &error,
            EngineError::VerificationUnsupported(message)
                if message == "SAS symbols are not ready for confirmation"
        ));
        assert_eq!(backend.confirm_calls.load(Ordering::SeqCst), 1);

        backend.confirm_release.notify_one();
        let outcome = tokio::time::timeout(Duration::from_secs(2), reply_one)
            .await
            .expect("first confirmation must complete")
            .expect("first acknowledgement")
            .expect("first confirmation must succeed");
        assert!(matches!(
            outcome,
            VerificationOutcome::Snapshot(VerificationSnapshot {
                status: VerificationStatus::Done,
                ..
            })
        ));
        tokio::time::timeout(Duration::from_secs(2), driver)
            .await
            .expect("driver must stop after Done")
            .unwrap();
        let mut saw_done = false;
        while let Ok(message) = rx.try_recv() {
            if let ActorMsg::VerificationUpdate {
                outcome: VerificationOutcome::Snapshot(ref snapshot),
                ..
            } = message
                && matches!(snapshot.status, VerificationStatus::Done)
            {
                saw_done = true;
            }
            assert!(
                !matches!(
                    message,
                    ActorMsg::VerificationUpdate {
                        outcome: VerificationOutcome::Failed(_),
                        ..
                    }
                ),
                "duplicate confirmation must not fail the flow"
            );
        }
        assert!(saw_done, "flow must reach Done");
        assert_eq!(backend.cancel_calls.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn confirmation_after_prompt_is_non_terminal_and_flow_reaches_done() {
        let backend = Arc::new(DriverTestBackend::new(VerificationStatus::Confirmed, true));
        let shared: SharedBackend = backend.clone();
        let (tx, _rx) = mpsc::channel(8);
        let (decisions_tx, decisions_rx) = mpsc::unbounded_channel();
        let driver = tokio::spawn(run_verification_driver(
            shared,
            tx,
            7,
            1,
            test_snapshot(VerificationStatus::Confirmed),
            decisions_rx,
            CancellationToken::new(),
            30_000,
            Arc::new(SystemSuspendClock),
        ));
        let (ack, reply) = oneshot::channel();
        decisions_tx
            .send(VerificationDecision { confirm: true, ack })
            .unwrap();
        let error = tokio::time::timeout(Duration::from_secs(2), reply)
            .await
            .expect("confirmation after prompt must be answered")
            .expect("acknowledgement")
            .expect_err("confirmation after prompt must fail");
        assert!(matches!(
            &error,
            EngineError::VerificationUnsupported(message)
                if message == "SAS symbols are not ready for confirmation"
        ));
        tokio::time::timeout(Duration::from_secs(2), driver)
            .await
            .expect("driver must poll to Done")
            .unwrap();
        assert_eq!(backend.confirm_calls.load(Ordering::SeqCst), 0);
        assert_eq!(backend.cancel_calls.load(Ordering::SeqCst), 0);
        drop(decisions_tx);
    }

    #[tokio::test]
    async fn drain_decision_acks_every_queued_decision_with_failure() {
        let (tx, mut rx) = mpsc::unbounded_channel();
        let (ack_one, reply_one) = oneshot::channel();
        let (ack_two, reply_two) = oneshot::channel();
        tx.send(VerificationDecision {
            confirm: true,
            ack: ack_one,
        })
        .unwrap();
        tx.send(VerificationDecision {
            confirm: false,
            ack: ack_two,
        })
        .unwrap();
        drain_decision(&mut rx, cancelled_failure("verification failed"));
        for reply in [reply_one, reply_two] {
            let error = reply
                .await
                .expect("decision acknowledgement")
                .expect_err("queued decision must fail");
            assert!(matches!(error, EngineError::VerificationCancelled(_)));
        }
    }

    #[tokio::test]
    async fn send_terminal_update_waits_for_channel_capacity_after_original_deadline() {
        let (tx, mut rx) = mpsc::channel(1);
        tx.send(ActorMsg::ConnectionClosed { connection_id: 0 })
            .await
            .unwrap();
        let sender_tx = tx.clone();
        let sender = tokio::spawn(async move {
            send_terminal_update(
                &sender_tx,
                Arc::new(SystemSuspendClock),
                ActorMsg::ConnectionClosed { connection_id: 1 },
            )
            .await;
        });
        let drain = tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(10)).await;
            let _first = rx.recv().await;
            rx.recv().await
        });
        let received = drain.await.unwrap();
        assert!(matches!(
            received,
            Some(ActorMsg::ConnectionClosed { connection_id: 1 })
        ));
        sender.await.unwrap();
    }

    #[tokio::test]
    async fn send_update_honors_cancel_and_deadline() {
        let (tx, _rx) = mpsc::channel(1);
        tx.send(ActorMsg::ConnectionClosed { connection_id: 0 })
            .await
            .unwrap();
        let cancelled = CancellationToken::new();
        cancelled.cancel();
        assert!(matches!(
            send_update(
                &tx,
                &cancelled,
                Arc::new(SystemSuspendClock),
                MonotonicInstant::from_millis(u64::MAX),
                ActorMsg::ConnectionClosed { connection_id: 1 },
            )
            .await,
            UpdateSend::Cancelled
        ));
        assert!(matches!(
            send_update(
                &tx,
                &CancellationToken::new(),
                Arc::new(SystemSuspendClock),
                MonotonicInstant::from_millis(0),
                ActorMsg::ConnectionClosed { connection_id: 2 },
            )
            .await,
            UpdateSend::TimedOut
        ));
    }

    #[tokio::test]
    async fn drain_terminal_decisions_acks_receiver_and_pending_decisions() {
        let (tx, mut rx) = mpsc::unbounded_channel();
        let (ack_one, reply_one) = oneshot::channel();
        let (ack_two, reply_two) = oneshot::channel();
        let (ack_three, reply_three) = oneshot::channel();
        tx.send(VerificationDecision {
            confirm: true,
            ack: ack_one,
        })
        .unwrap();
        tx.send(VerificationDecision {
            confirm: false,
            ack: ack_two,
        })
        .unwrap();
        let mut pending = VecDeque::from([VerificationDecision {
            confirm: false,
            ack: ack_three,
        }]);
        drain_terminal_decisions(
            &mut rx,
            &mut pending,
            cancelled_failure("verification failed"),
        );
        assert!(
            tx.send(VerificationDecision {
                confirm: false,
                ack: oneshot::channel().0,
            })
            .is_err(),
            "terminal cleanup must close the decision receiver"
        );
        for reply in [reply_one, reply_two, reply_three] {
            let error = reply
                .await
                .expect("decision acknowledgement")
                .expect_err("queued decision must fail");
            assert!(matches!(
                error,
                EngineError::VerificationCancelled(message) if message == "verification failed"
            ));
        }
    }

    #[tokio::test]
    async fn queued_rejection_while_confirm_in_flight_is_acked_on_done() {
        let backend = Arc::new(DriverTestBackend::new(prompt_status(), false));
        let shared: SharedBackend = backend.clone();
        let (tx, _rx) = mpsc::channel(8);
        let (decisions_tx, decisions_rx) = mpsc::unbounded_channel();
        let driver = tokio::spawn(run_verification_driver(
            shared,
            tx,
            7,
            1,
            test_snapshot(prompt_status()),
            decisions_rx,
            CancellationToken::new(),
            30_000,
            Arc::new(SystemSuspendClock),
        ));

        let (ack_confirm, reply_confirm) = oneshot::channel();
        decisions_tx
            .send(VerificationDecision {
                confirm: true,
                ack: ack_confirm,
            })
            .unwrap();
        tokio::time::timeout(Duration::from_secs(2), backend.confirm_started.notified())
            .await
            .expect("confirm must reach the gated backend");

        let (ack_reject, reply_reject) = oneshot::channel();
        decisions_tx
            .send(VerificationDecision {
                confirm: false,
                ack: ack_reject,
            })
            .unwrap();
        tokio::time::sleep(Duration::from_millis(20)).await;
        backend.confirm_release.notify_one();

        let outcome = tokio::time::timeout(Duration::from_secs(2), reply_confirm)
            .await
            .expect("first confirmation must complete")
            .expect("first acknowledgement")
            .expect("first confirmation must succeed");
        assert!(matches!(
            outcome,
            VerificationOutcome::Snapshot(VerificationSnapshot {
                status: VerificationStatus::Done,
                ..
            })
        ));
        let error = tokio::time::timeout(Duration::from_secs(2), reply_reject)
            .await
            .expect("queued rejection must be acknowledged on Done")
            .expect("rejection acknowledgement")
            .expect_err("queued rejection must fail after verification completed");
        assert!(matches!(
            &error,
            EngineError::VerificationCancelled(message) if message == "verification already completed"
        ));
        tokio::time::timeout(Duration::from_secs(2), driver)
            .await
            .expect("driver must stop after Done")
            .unwrap();
    }

    #[tokio::test]
    async fn queued_rejection_while_confirm_in_flight_is_acked_on_confirm_failure() {
        let backend = Arc::new(DriverTestBackend::failing_confirm(prompt_status()));
        let shared: SharedBackend = backend.clone();
        let (tx, _rx) = mpsc::channel(8);
        let (decisions_tx, decisions_rx) = mpsc::unbounded_channel();
        let driver = tokio::spawn(run_verification_driver(
            shared,
            tx,
            7,
            1,
            test_snapshot(prompt_status()),
            decisions_rx,
            CancellationToken::new(),
            30_000,
            Arc::new(SystemSuspendClock),
        ));

        let (ack_confirm, reply_confirm) = oneshot::channel();
        decisions_tx
            .send(VerificationDecision {
                confirm: true,
                ack: ack_confirm,
            })
            .unwrap();
        tokio::time::timeout(Duration::from_secs(2), backend.confirm_started.notified())
            .await
            .expect("confirm must reach the gated backend");

        let (ack_reject, reply_reject) = oneshot::channel();
        decisions_tx
            .send(VerificationDecision {
                confirm: false,
                ack: ack_reject,
            })
            .unwrap();
        tokio::time::sleep(Duration::from_millis(20)).await;
        backend.confirm_release.notify_one();

        for reply in [reply_confirm, reply_reject] {
            let error = tokio::time::timeout(Duration::from_secs(2), reply)
                .await
                .expect("queued decision must be acknowledged on failure")
                .expect("decision acknowledgement")
                .expect_err("decision must fail with confirm failure");
            assert!(matches!(
                &error,
                EngineError::VerificationCancelled(message)
                    if message == "verification cancelled: backend confirmation failed"
            ));
        }
        tokio::time::timeout(Duration::from_secs(2), driver)
            .await
            .expect("driver must stop after failure")
            .unwrap();
    }
}
