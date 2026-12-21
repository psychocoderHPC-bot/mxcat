// SPDX-FileCopyrightText: 2026 mxcat contributors
// SPDX-License-Identifier: MPL-2.0

//! Actor-owned bounded SAS verification driver.
//!
//! The driver polls the Matrix backend off the actor loop, publishes typed
//! snapshots to the actor and never calls `confirm` without an explicit user
//! decision.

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
                    decision = decisions.recv() => {
                        let Some(decision) = decision else {
                            cancel_backend(&backend, &verification_id).await;
                            break VerificationOutcome::Failed(cancelled_failure(
                                "verification task stopped",
                            ));
                        };
                        if decision.confirm {
                            match confirm_with_deadline(
                                &backend,
                                &verification_id,
                                &cancel,
                                monotonic_clock.clone(),
                                deadline,
                            )
                            .await
                            {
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
                                        break VerificationOutcome::Failed(failure);
                                    }
                                    if matches!(&snapshot.status, VerificationStatus::Done) {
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
                    decision = decisions.recv() => {
                        let Some(decision) = decision else {
                            cancel_backend(&backend, &verification_id).await;
                            break VerificationOutcome::Failed(cancelled_failure(
                                "verification task stopped",
                            ));
                        };
                        if decision.confirm {
                            let error = EngineError::VerificationUnsupported(
                                "SAS symbols are not ready for confirmation".into(),
                            );
                            let failure = VerificationFailure::from_engine_error(&error);
                            cancel_backend(&backend, &verification_id).await;
                            let _ = decision.ack.send(Err(error));
                            break VerificationOutcome::Failed(failure);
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
    if let VerificationOutcome::Failed(failure) = &outcome {
        drain_decision(&mut decisions, failure.clone());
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
    use crate::clock::SystemSuspendClock;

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
}
