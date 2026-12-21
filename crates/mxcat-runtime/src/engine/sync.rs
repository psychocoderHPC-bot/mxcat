// SPDX-FileCopyrightText: 2026 mxcat contributors
// SPDX-License-Identifier: MPL-2.0

//! Production filtered classic Matrix sync loop.
//!
//! The loop owns one SDK sync task per live session, subscribes to custom
//! to-device events and device-list updates before the first sync request, and
//! always requests classic sync with the canonical privacy filter. Transport
//! operations are abstracted behind [`FilteredSyncSource`] so the loop can be
//! driven deterministically without network access.

use std::fmt;
use std::future::Future;
use std::pin::Pin;
use std::time::Duration;

use futures_util::StreamExt;
use futures_util::stream::BoxStream;
use mxcat_matrix::privacy::{AllowedSyncSummary, PrivacyGuard, PrivacyViolation, SyncSettingsPlan};
use mxcat_matrix::signaling::IncomingTransportEvent;
use tokio::sync::mpsc;
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;

/// Initial delay before retrying a transient sync failure.
pub const SYNC_BACKOFF_INITIAL: Duration = Duration::from_millis(1_000);
/// Maximum backoff delay between failed sync attempts.
pub const SYNC_BACKOFF_MAX: Duration = Duration::from_secs(30);
/// Minimum delay between successful sync iterations to avoid a hot loop.
pub const SYNC_SUCCESS_DELAY: Duration = Duration::from_millis(1_000);

/// Configuration of sync retry and success pacing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SyncTiming {
    /// Delay after a successful sync before the next request.
    pub success_delay: Duration,
    /// First backoff delay after a transient failure.
    pub backoff_initial: Duration,
    /// Upper bound for exponential backoff.
    pub backoff_max: Duration,
}

impl Default for SyncTiming {
    fn default() -> Self {
        Self {
            success_delay: SYNC_SUCCESS_DELAY,
            backoff_initial: SYNC_BACKOFF_INITIAL,
            backoff_max: SYNC_BACKOFF_MAX,
        }
    }
}

/// Typed failure classification for one filtered sync or trust refresh.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SyncFailure {
    /// Network or server failure that may recover with backoff.
    Transient(String),
    /// Authentication failure or unrecoverable condition; sync stops.
    Terminal(String),
    /// Fail-closed privacy policy violation; sync stops permanently.
    Privacy(PrivacyViolation),
}

impl fmt::Display for SyncFailure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Transient(message) => write!(f, "transient sync failure: {message}"),
            Self::Terminal(message) => write!(f, "terminal sync failure: {message}"),
            Self::Privacy(violation) => write!(f, "privacy violation: {violation}"),
        }
    }
}

impl std::error::Error for SyncFailure {}

/// Device/key change summary from a trust refresh.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TrustRefresh {
    /// Devices whose approval or session was revoked.
    pub revoked_devices: Vec<String>,
    /// Devices whose key or verification state changed.
    pub changed_devices: Vec<String>,
}

/// Control-plane events emitted by the sync loop.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SyncControl {
    /// Matrix sync failed; admissions stop and the grace period starts.
    Failed {
        /// Typed failure reason.
        reason: SyncFailure,
    },
    /// Matrix sync restored; admissions stay closed until trust refresh.
    Restored,
    /// Trust refresh after restoration completed; admissions may reopen.
    TrustRefreshed,
    /// Device list/key changes refreshed trust and revoked devices.
    TrustChanged {
        /// Devices that lost approval or session validity.
        revoked_devices: Vec<String>,
        /// Devices whose key or verification state changed.
        changed_devices: Vec<String>,
    },
    /// Privacy guard detected a violation and stopped sync permanently.
    PrivacyPoisoned(PrivacyViolation),
}

/// Event emitted by the sync loop to the backend channel.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SyncLoopEvent {
    /// One to-device protocol or enrollment event from the subscription.
    Inbound(IncomingTransportEvent),
    /// Control-plane transition.
    Control(SyncControl),
}

/// Stream of mapped custom to-device events.
pub type EventStream = BoxStream<'static, IncomingTransportEvent>;
/// Stream of device-list update notifications.
pub type DeviceUpdateStream = BoxStream<'static, ()>;
/// Boxed future used by the sync source boundary.
pub type SyncFuture<'a, T> = Pin<Box<dyn Future<Output = Result<T, SyncFailure>> + Send + 'a>>;

/// Subscriptions established before the first sync request.
pub struct SyncSubscriptions {
    /// Custom protocol/enrollment to-device events.
    pub events: EventStream,
    /// Device-list update notifications from the SDK crypto store.
    pub device_updates: DeviceUpdateStream,
}

/// Transport boundary for one filtered sync owner.
pub trait FilteredSyncSource: Send + Sync {
    /// Registers the to-device and device-list subscriptions before any sync.
    fn start<'a>(&'a self) -> SyncFuture<'a, SyncSubscriptions>;

    /// Runs exactly one classic sync with the provided canonical privacy plan.
    fn sync_once<'a>(&'a self, plan: &'a SyncSettingsPlan) -> SyncFuture<'a, AllowedSyncSummary>;

    /// Refreshes pinned device keys and approvals after restore or change.
    fn refresh_trust<'a>(&'a self) -> SyncFuture<'a, TrustRefresh>;
}

enum StreamYield<T> {
    Item(T),
    Ended,
}

async fn next_stream<T>(stream: &mut Option<BoxStream<'static, T>>) -> StreamYield<T> {
    match stream {
        Some(inner) => match inner.next().await {
            Some(item) => StreamYield::Item(item),
            None => StreamYield::Ended,
        },
        None => std::future::pending().await,
    }
}

/// Drain every device-list update already ready on the subscription without
/// waiting for a new one. Returns `false` when the stream has ended.
async fn drain_ready_device_updates(
    device_updates: &mut Option<DeviceUpdateStream>,
    device_update_pending: &mut bool,
) -> bool {
    loop {
        tokio::select! {
            biased;
            update = next_stream(device_updates) => match update {
                StreamYield::Item(()) => *device_update_pending = true,
                StreamYield::Ended => return false,
            },
            () = std::future::ready(()) => return true,
        }
    }
}

async fn send_event(
    out: &mpsc::Sender<SyncLoopEvent>,
    event: SyncLoopEvent,
    cancel: &CancellationToken,
) -> bool {
    tokio::select! {
        biased;
        () = cancel.cancelled() => false,
        result = out.send(event) => result.is_ok(),
    }
}

async fn fail_event_stream_unavailable(
    out: &mpsc::Sender<SyncLoopEvent>,
    cancel: &CancellationToken,
) {
    tracing::warn!("event stream ended; stopping Matrix sync");
    let _ = send_event(
        out,
        SyncLoopEvent::Control(SyncControl::Failed {
            reason: SyncFailure::Terminal("matrix event stream ended".to_owned()),
        }),
        cancel,
    )
    .await;
}

async fn fail_device_stream_unavailable(
    out: &mpsc::Sender<SyncLoopEvent>,
    cancel: &CancellationToken,
) {
    tracing::warn!("device update stream ended; stopping Matrix sync");
    let _ = send_event(
        out,
        SyncLoopEvent::Control(SyncControl::Failed {
            reason: SyncFailure::Terminal("matrix device update stream ended".to_owned()),
        }),
        cancel,
    )
    .await;
}

async fn wait_for_delay(
    cancel: &CancellationToken,
    events: &mut Option<EventStream>,
    device_updates: &mut Option<DeviceUpdateStream>,
    device_update_pending: &mut bool,
    out: &mpsc::Sender<SyncLoopEvent>,
    delay: Duration,
) -> bool {
    if delay.is_zero() {
        return true;
    }
    let sleep = tokio::time::sleep(delay);
    tokio::pin!(sleep);
    loop {
        tokio::select! {
            biased;
            () = cancel.cancelled() => return false,
            () = &mut sleep => return true,
            event = next_stream(events) => match event {
                StreamYield::Item(event) => {
                    if !send_event(out, SyncLoopEvent::Inbound(event), cancel).await {
                        return false;
                    }
                }
                StreamYield::Ended => {
                    fail_event_stream_unavailable(out, cancel).await;
                    return false;
                }
            },
            update = next_stream(device_updates) => match update {
                StreamYield::Item(()) => {
                    *device_update_pending = true;
                }
                StreamYield::Ended => {
                    fail_device_stream_unavailable(out, cancel).await;
                    return false;
                }
            },
        }
    }
}

/// Handle to one running filtered sync loop.
pub struct SyncLoopHandle {
    cancel: CancellationToken,
    task: Option<JoinHandle<()>>,
    detached: bool,
}

impl SyncLoopHandle {
    /// Request cancellation without waiting.
    pub fn cancel(&self) {
        self.cancel.cancel();
    }

    /// Whether the loop task has finished.
    #[must_use]
    pub fn is_finished(&self) -> bool {
        self.task.as_ref().is_none_or(JoinHandle::is_finished)
    }

    /// Cancel and wait for the loop task to finish.
    pub async fn shutdown(mut self) {
        if self
            .task
            .as_ref()
            .is_some_and(|task| tokio::task::try_id() == Some(task.id()))
        {
            // A single-owner auth recovery callback can clear the live session
            // from inside the sync task itself. Do not cancel or join the
            // current task: cancelling would drop the in-flight refresh future
            // at the outer select, and joining would deadlock. Detach the
            // handle so the callback can finish fail-closed cleanup and then
            // the sync loop ends on its returned error.
            self.task.take();
            self.detached = true;
            return;
        }
        self.cancel.cancel();
        if let Some(mut task) = self.task.take()
            && tokio::time::timeout(Duration::from_secs(1), &mut task)
                .await
                .is_err()
        {
            task.abort();
            let _ = task.await;
        }
    }

    /// Cancel and wait for the loop task to complete; intended for tests.
    pub async fn wait(mut self) {
        self.cancel.cancel();
        if let Some(task) = self.task.take() {
            let _ = task.await;
        }
    }

    /// Abort the loop task immediately.
    pub fn abort(&mut self) {
        self.cancel.cancel();
        if let Some(task) = self.task.take() {
            task.abort();
        }
    }
}

impl Drop for SyncLoopHandle {
    fn drop(&mut self) {
        if self.detached {
            return;
        }
        self.cancel.cancel();
        if let Some(task) = self.task.take() {
            task.abort();
        }
    }
}

/// Spawns the single filtered sync owner for a live Matrix session.
///
/// The returned handle cancels and joins the task on shutdown. The loop never
/// starts a second sync task and always passes the canonical filtered plan.
#[must_use]
pub fn spawn_filtered_sync(
    source: std::sync::Arc<dyn FilteredSyncSource>,
    out: mpsc::Sender<SyncLoopEvent>,
    cancel: CancellationToken,
    timing: SyncTiming,
) -> SyncLoopHandle {
    let task_cancel = cancel.clone();
    let task = tokio::spawn(async move {
        run_sync_loop(source, out, task_cancel, timing).await;
    });
    SyncLoopHandle {
        cancel,
        task: Some(task),
        detached: false,
    }
}

async fn run_sync_loop(
    source: std::sync::Arc<dyn FilteredSyncSource>,
    out: mpsc::Sender<SyncLoopEvent>,
    cancel: CancellationToken,
    timing: SyncTiming,
) {
    let plan = SyncSettingsPlan::filtered();
    if let Err(error) = plan.validate() {
        tracing::error!(%error, "refusing to start sync with invalid privacy plan");
        let _ = send_event(
            &out,
            SyncLoopEvent::Control(SyncControl::Failed {
                reason: SyncFailure::Terminal("invalid privacy sync plan".to_owned()),
            }),
            &cancel,
        )
        .await;
        return;
    }

    let mut guard = PrivacyGuard::new();
    let subscriptions = tokio::select! {
        biased;
        () = cancel.cancelled() => return,
        result = source.start() => match result {
            Ok(subscriptions) => subscriptions,
            Err(SyncFailure::Privacy(violation)) => {
                let violation = guard.record_violation(violation);
                tracing::warn!(%violation, "privacy violation while subscribing to Matrix sync; stopping");
                let _ = send_event(
                    &out,
                    SyncLoopEvent::Control(SyncControl::PrivacyPoisoned(violation)),
                    &cancel,
                )
                .await;
                return;
            }
            Err(error) => {
                tracing::debug!(%error, "failed to subscribe to live Matrix events");
                let _ = send_event(
                    &out,
                    SyncLoopEvent::Control(SyncControl::Failed {
                        reason: error,
                    }),
                    &cancel,
                )
                .await;
                return;
            }
        }
    };
    let mut events = Some(subscriptions.events);
    let mut device_updates = Some(subscriptions.device_updates);
    let mut backoff = timing.backoff_initial;
    let mut failed = false;
    let mut sync_healthy = true;
    let mut trust_refresh_pending = false;
    let mut device_update_pending = false;
    let mut success_delay_pending = false;
    let mut sync_future: Option<SyncFuture<'_, AllowedSyncSummary>> = None;

    loop {
        if guard.is_poisoned() {
            let violation = guard.record_violation(PrivacyViolation::Poisoned);
            tracing::warn!(%violation, "privacy guard poisoned; stopping Matrix sync");
            let _ = send_event(
                &out,
                SyncLoopEvent::Control(SyncControl::PrivacyPoisoned(violation)),
                &cancel,
            )
            .await;
            return;
        }

        if device_update_pending || trust_refresh_pending {
            loop {
                device_update_pending = false;
                let refresh_future = source.refresh_trust();
                tokio::pin!(refresh_future);
                let refresh_result = loop {
                    tokio::select! {
                        biased;
                        () = cancel.cancelled() => return,
                        result = &mut refresh_future => break result,
                        event = next_stream(&mut events) => match event {
                            StreamYield::Item(event) => {
                                if !send_event(&out, SyncLoopEvent::Inbound(event), &cancel).await {
                                    return;
                                }
                            }
                            StreamYield::Ended => {
                                fail_event_stream_unavailable(&out, &cancel).await;
                                return;
                            }
                        },
                        update = next_stream(&mut device_updates) => match update {
                            StreamYield::Item(()) => {
                                device_update_pending = true;
                            }
                            StreamYield::Ended => {
                                fail_device_stream_unavailable(&out, &cancel).await;
                                return;
                            }
                        },
                    }
                };
                match refresh_result {
                    Ok(refresh) => {
                        if !drain_ready_device_updates(
                            &mut device_updates,
                            &mut device_update_pending,
                        )
                        .await
                        {
                            fail_device_stream_unavailable(&out, &cancel).await;
                            return;
                        }
                        if failed && sync_healthy && trust_refresh_pending {
                            failed = false;
                            if !send_event(
                                &out,
                                SyncLoopEvent::Control(SyncControl::Restored),
                                &cancel,
                            )
                            .await
                            {
                                return;
                            }
                        }
                        if !refresh.revoked_devices.is_empty()
                            || !refresh.changed_devices.is_empty()
                        {
                            let control = SyncControl::TrustChanged {
                                revoked_devices: refresh.revoked_devices,
                                changed_devices: refresh.changed_devices,
                            };
                            if !send_event(&out, SyncLoopEvent::Control(control), &cancel).await {
                                return;
                            }
                        }
                        if device_update_pending {
                            tracing::debug!(
                                "device update arrived during trust refresh; refreshing again before readmission"
                            );
                            continue;
                        }
                        if trust_refresh_pending {
                            trust_refresh_pending = false;
                            if !send_event(
                                &out,
                                SyncLoopEvent::Control(SyncControl::TrustRefreshed),
                                &cancel,
                            )
                            .await
                            {
                                return;
                            }
                        }
                        if sync_healthy {
                            backoff = timing.backoff_initial;
                        }
                        if success_delay_pending {
                            success_delay_pending = false;
                            if !wait_for_delay(
                                &cancel,
                                &mut events,
                                &mut device_updates,
                                &mut device_update_pending,
                                &out,
                                timing.success_delay,
                            )
                            .await
                            {
                                return;
                            }
                        }
                        break;
                    }
                    Err(SyncFailure::Privacy(violation)) => {
                        let violation = guard.record_violation(violation);
                        tracing::warn!(%violation, "privacy guard poisoned during trust refresh");
                        let _ = send_event(
                            &out,
                            SyncLoopEvent::Control(SyncControl::PrivacyPoisoned(violation)),
                            &cancel,
                        )
                        .await;
                        return;
                    }
                    Err(SyncFailure::Terminal(message)) => {
                        if !failed {
                            let _ = send_event(
                                &out,
                                SyncLoopEvent::Control(SyncControl::Failed {
                                    reason: SyncFailure::Terminal(message.clone()),
                                }),
                                &cancel,
                            )
                            .await;
                        }
                        tracing::warn!(reason = %message, "terminal trust refresh failure; stopping sync");
                        return;
                    }
                    Err(SyncFailure::Transient(message)) => {
                        if !failed {
                            failed = true;
                            if !send_event(
                                &out,
                                SyncLoopEvent::Control(SyncControl::Failed {
                                    reason: SyncFailure::Transient(message.clone()),
                                }),
                                &cancel,
                            )
                            .await
                            {
                                return;
                            }
                        }
                        if sync_healthy {
                            trust_refresh_pending = true;
                        }
                        device_update_pending = true;
                        let delay = backoff;
                        backoff = backoff.saturating_mul(2).min(timing.backoff_max);
                        tracing::debug!(
                            reason = %message,
                            retry_after_ms = delay.as_millis(),
                            "trust refresh failed; backing off before retrying trust refresh"
                        );
                        if !wait_for_delay(
                            &cancel,
                            &mut events,
                            &mut device_updates,
                            &mut device_update_pending,
                            &out,
                            delay,
                        )
                        .await
                        {
                            return;
                        }
                        continue;
                    }
                }
            }
            continue;
        }

        if sync_future.is_none() {
            sync_future = Some(source.sync_once(&plan));
        }
        let result = loop {
            tokio::select! {
                biased;
                () = cancel.cancelled() => return,
                result = sync_future.as_mut().expect("sync future present") => {
                    sync_future = None;
                    break Some(result);
                }
                event = next_stream(&mut events) => match event {
                    StreamYield::Item(event) => {
                        if !send_event(&out, SyncLoopEvent::Inbound(event), &cancel).await {
                            return;
                        }
                    }
                    StreamYield::Ended => {
                        fail_event_stream_unavailable(&out, &cancel).await;
                        return;
                    }
                },
                update = next_stream(&mut device_updates) => match update {
                    StreamYield::Item(()) => {
                        device_update_pending = true;
                        break None;
                    }
                    StreamYield::Ended => {
                        fail_device_stream_unavailable(&out, &cancel).await;
                        return;
                    }
                },
            }
        };
        let Some(result) = result else {
            continue;
        };

        match result {
            Ok(summary) => {
                backoff = timing.backoff_initial;
                sync_healthy = true;
                if failed {
                    failed = false;
                    trust_refresh_pending = true;
                    if !send_event(&out, SyncLoopEvent::Control(SyncControl::Restored), &cancel)
                        .await
                    {
                        return;
                    }
                }
                let summary_changed = summary.trust_revalidation_required
                    || summary.device_list_changed_count > 0
                    || summary.device_list_left_count > 0;
                if summary_changed {
                    device_update_pending = true;
                }
                if device_update_pending || trust_refresh_pending {
                    success_delay_pending = true;
                } else if !wait_for_delay(
                    &cancel,
                    &mut events,
                    &mut device_updates,
                    &mut device_update_pending,
                    &out,
                    timing.success_delay,
                )
                .await
                {
                    return;
                }
            }
            Err(SyncFailure::Privacy(violation)) => {
                let violation = guard.record_violation(violation);
                tracing::warn!(%violation, "privacy policy violation; stopping Matrix sync");
                let _ = send_event(
                    &out,
                    SyncLoopEvent::Control(SyncControl::PrivacyPoisoned(violation)),
                    &cancel,
                )
                .await;
                return;
            }
            Err(SyncFailure::Terminal(message)) => {
                if !failed {
                    let _ = send_event(
                        &out,
                        SyncLoopEvent::Control(SyncControl::Failed {
                            reason: SyncFailure::Terminal(message.clone()),
                        }),
                        &cancel,
                    )
                    .await;
                }
                tracing::warn!(reason = %message, "terminal Matrix sync failure; stopping sync");
                return;
            }
            Err(SyncFailure::Transient(message)) => {
                sync_healthy = false;
                if !failed {
                    failed = true;
                    if !send_event(
                        &out,
                        SyncLoopEvent::Control(SyncControl::Failed {
                            reason: SyncFailure::Transient(message.clone()),
                        }),
                        &cancel,
                    )
                    .await
                    {
                        return;
                    }
                }
                tracing::debug!(reason = %message, "filtered Matrix sync failed; backing off");
                let delay = backoff;
                backoff = backoff.saturating_mul(2).min(timing.backoff_max);
                if !wait_for_delay(
                    &cancel,
                    &mut events,
                    &mut device_updates,
                    &mut device_update_pending,
                    &out,
                    delay,
                )
                .await
                {
                    return;
                }
            }
        }
    }
}
