// SPDX-FileCopyrightText: 2026 mxcat contributors
// SPDX-License-Identifier: MPL-2.0

//! Deterministic tests for the production filtered Matrix sync loop using a
//! mock transport boundary. No network, homeserver or SDK credentials are used.

use std::collections::VecDeque;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use futures_util::StreamExt;
use futures_util::stream::BoxStream;
use mxcat_matrix::event_namespace::EVENT_TYPE_SIGNAL;
use mxcat_matrix::identity::{DeviceId, DeviceKey, UserId};
use mxcat_matrix::privacy::{
    AllowedSyncSummary, PRIVACY_FILTER_JSON, PrivacyViolation, SyncSettingsPlan,
};
use mxcat_matrix::signaling::{EncryptionAlgorithm, EncryptionMetadata, IncomingTransportEvent};
use mxcat_runtime::{
    FilteredSyncSource, SyncControl, SyncFailure, SyncFuture, SyncLoopEvent, SyncSubscriptions,
    SyncTiming, TrustRefresh, spawn_filtered_sync,
};
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

enum ScriptedSync {
    Ok(AllowedSyncSummary),
    Transient(String),
    Terminal(String),
    Privacy(PrivacyViolation),
    Pending,
}

struct MockState {
    started: bool,
    start_calls: usize,
    start_failure: Option<SyncFailure>,
    event_stream_closed_on_start: bool,
    device_stream_closed_on_start: bool,
    first_sync_after_start: Option<bool>,
    plans: Vec<SyncSettingsPlan>,
    call_times: Vec<tokio::time::Instant>,
    inflight: usize,
    max_inflight: usize,
    script: VecDeque<ScriptedSync>,
    refresh_script: VecDeque<Result<TrustRefresh, SyncFailure>>,
    refresh_gates: VecDeque<Arc<tokio::sync::Semaphore>>,
    refresh_calls: usize,
    refresh_times: Vec<tokio::time::Instant>,
    event_rx: Option<mpsc::UnboundedReceiver<IncomingTransportEvent>>,
    device_rx: Option<mpsc::UnboundedReceiver<()>>,
}

struct MockSource {
    state: Mutex<MockState>,
    event_tx: mpsc::UnboundedSender<IncomingTransportEvent>,
    device_tx: mpsc::UnboundedSender<()>,
}

struct InflightGuard<'a> {
    source: &'a MockSource,
}

impl Drop for InflightGuard<'_> {
    fn drop(&mut self) {
        let mut state = self.source.state.lock().unwrap();
        state.inflight = state.inflight.saturating_sub(1);
    }
}

fn receiver_stream<T: Send + 'static>(rx: mpsc::UnboundedReceiver<T>) -> BoxStream<'static, T> {
    futures_util::stream::unfold(rx, |mut rx| async move {
        rx.recv().await.map(|item| (item, rx))
    })
    .boxed()
}

impl MockSource {
    fn new(script: Vec<ScriptedSync>) -> Arc<Self> {
        let (event_tx, event_rx) = mpsc::unbounded_channel();
        let (device_tx, device_rx) = mpsc::unbounded_channel();
        Arc::new(Self {
            state: Mutex::new(MockState {
                started: false,
                start_calls: 0,
                start_failure: None,
                event_stream_closed_on_start: false,
                device_stream_closed_on_start: false,
                first_sync_after_start: None,
                plans: Vec::new(),
                call_times: Vec::new(),
                inflight: 0,
                max_inflight: 0,
                script: VecDeque::from(script),
                refresh_script: VecDeque::new(),
                refresh_gates: VecDeque::new(),
                refresh_calls: 0,
                refresh_times: Vec::new(),
                event_rx: Some(event_rx),
                device_rx: Some(device_rx),
            }),
            event_tx,
            device_tx,
        })
    }

    fn push_refresh(&self, result: Result<TrustRefresh, SyncFailure>) {
        self.state.lock().unwrap().refresh_script.push_back(result);
    }

    fn block_next_refresh(&self) -> Arc<tokio::sync::Semaphore> {
        let gate = Arc::new(tokio::sync::Semaphore::new(0));
        self.state
            .lock()
            .unwrap()
            .refresh_gates
            .push_back(gate.clone());
        gate
    }

    fn refresh_calls(&self) -> usize {
        self.state.lock().unwrap().refresh_calls
    }

    fn refresh_times(&self) -> Vec<tokio::time::Instant> {
        self.state.lock().unwrap().refresh_times.clone()
    }

    fn set_start_failure(&self, failure: SyncFailure) {
        self.state.lock().unwrap().start_failure = Some(failure);
    }

    fn close_event_stream_on_start(&self) {
        self.state.lock().unwrap().event_stream_closed_on_start = true;
    }

    fn close_device_stream_on_start(&self) {
        self.state.lock().unwrap().device_stream_closed_on_start = true;
    }

    fn send_event(&self, event: IncomingTransportEvent) {
        let _ = self.event_tx.send(event);
    }

    fn signal_device_update(&self) {
        let _ = self.device_tx.send(());
    }

    fn sync_calls(&self) -> usize {
        self.state.lock().unwrap().plans.len()
    }
}

impl FilteredSyncSource for MockSource {
    fn start<'a>(&'a self) -> SyncFuture<'a, SyncSubscriptions> {
        Box::pin(async move {
            let (events, device_updates, events_closed, device_closed) = {
                let mut state = self.state.lock().unwrap();
                state.started = true;
                state.start_calls += 1;
                if let Some(failure) = state.start_failure.clone() {
                    return Err(failure);
                }
                (
                    state.event_rx.take().unwrap(),
                    state.device_rx.take().unwrap(),
                    state.event_stream_closed_on_start,
                    state.device_stream_closed_on_start,
                )
            };
            let events = if events_closed {
                futures_util::stream::empty().boxed()
            } else {
                receiver_stream(events)
            };
            let device_updates = if device_closed {
                futures_util::stream::empty().boxed()
            } else {
                receiver_stream(device_updates)
            };
            Ok(SyncSubscriptions {
                events,
                device_updates,
            })
        })
    }

    fn sync_once<'a>(&'a self, plan: &'a SyncSettingsPlan) -> SyncFuture<'a, AllowedSyncSummary> {
        Box::pin(async move {
            let action = {
                let mut state = self.state.lock().unwrap();
                if state.first_sync_after_start.is_none() {
                    state.first_sync_after_start = Some(state.started);
                }
                state.plans.push(plan.clone());
                state.call_times.push(tokio::time::Instant::now());
                state.inflight += 1;
                state.max_inflight = state.max_inflight.max(state.inflight);
                state.script.pop_front().unwrap_or(ScriptedSync::Pending)
            };
            let _guard = InflightGuard { source: self };
            match action {
                ScriptedSync::Ok(summary) => Ok(summary),
                ScriptedSync::Transient(message) => Err(SyncFailure::Transient(message)),
                ScriptedSync::Terminal(message) => Err(SyncFailure::Terminal(message)),
                ScriptedSync::Privacy(violation) => Err(SyncFailure::Privacy(violation)),
                ScriptedSync::Pending => std::future::pending().await,
            }
        })
    }

    fn refresh_trust<'a>(&'a self) -> SyncFuture<'a, TrustRefresh> {
        Box::pin(async move {
            let (gate, script) = {
                let mut state = self.state.lock().unwrap();
                state.refresh_calls += 1;
                state.refresh_times.push(tokio::time::Instant::now());
                (
                    state.refresh_gates.pop_front(),
                    state
                        .refresh_script
                        .pop_front()
                        .unwrap_or(Ok(TrustRefresh::default())),
                )
            };
            if let Some(gate) = gate {
                let permit = gate.acquire().await.expect("refresh gate open");
                permit.forget();
            }
            script
        })
    }
}

fn test_event() -> IncomingTransportEvent {
    IncomingTransportEvent {
        event_type: EVENT_TYPE_SIGNAL.to_owned(),
        recipient_device_id: DeviceId::parse("LOCAL").unwrap(),
        payload: br#"{"v":1,"kind":"discover"}"#.to_vec(),
        encryption: Some(EncryptionMetadata {
            algorithm: EncryptionAlgorithm::OlmV1Curve25519AesSha2,
            sender_user_id: UserId::parse("@alice:example.org").unwrap(),
            sender_device_id: DeviceId::parse("PEER").unwrap(),
            sender_key: DeviceKey::parse("peer-curve-key").unwrap(),
            verified: true,
            forwarded: false,
        }),
        raw_sender_claimed: Some("@forged:example.org".to_owned()),
    }
}

fn test_timing() -> SyncTiming {
    SyncTiming {
        success_delay: Duration::from_millis(1),
        backoff_initial: Duration::from_millis(10),
        backoff_max: Duration::from_millis(80),
    }
}

async fn wait_until_sync_calls(source: &MockSource, count: usize) {
    tokio::time::timeout(Duration::from_secs(1), async {
        loop {
            if source.sync_calls() >= count {
                break;
            }
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("sync call timeout");
}

async fn wait_until_refresh_calls(source: &MockSource, count: usize) {
    tokio::time::timeout(Duration::from_secs(1), async {
        loop {
            if source.refresh_calls() >= count {
                break;
            }
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("refresh call timeout");
}

#[tokio::test]
async fn first_sync_uses_exact_filter_and_delivers_events_once_subscribed() {
    let source = MockSource::new(vec![
        ScriptedSync::Ok(AllowedSyncSummary {
            next_batch_present: true,
            ..AllowedSyncSummary::default()
        }),
        ScriptedSync::Pending,
    ]);
    let (tx, mut rx) = mpsc::channel(16);
    let handle = spawn_filtered_sync(source.clone(), tx, CancellationToken::new(), test_timing());
    wait_until_sync_calls(&source, 1).await;
    let event = test_event();
    source.send_event(event.clone());
    let received = tokio::time::timeout(Duration::from_secs(1), async {
        loop {
            match rx.recv().await {
                Some(SyncLoopEvent::Inbound(found)) => break found,
                Some(_) => continue,
                None => panic!("sync event channel closed"),
            }
        }
    })
    .await
    .expect("event timeout");
    assert_eq!(received, event);
    assert_eq!(
        received.raw_sender_claimed.as_deref(),
        Some("@forged:example.org")
    );
    {
        let state = source.state.lock().unwrap();
        assert_eq!(
            state.start_calls, 1,
            "subscription established exactly once"
        );
        assert_eq!(state.first_sync_after_start, Some(true));
        assert_eq!(state.max_inflight, 1, "single sync owner");
        assert_eq!(state.plans.len(), 1);
        let plan = &state.plans[0];
        assert_eq!(plan.filter_json, PRIVACY_FILTER_JSON);
        assert_eq!(plan, &SyncSettingsPlan::filtered());
        plan.validate().expect("canonical privacy plan");
        assert!(!plan.full_state);
    }
    handle.cancel();
    let _ = tokio::time::timeout(Duration::from_secs(1), handle.wait()).await;
}

#[tokio::test(start_paused = true)]
async fn repeated_failures_back_off_exponentially_with_single_owner() {
    let source = MockSource::new(vec![
        ScriptedSync::Transient("network down".into()),
        ScriptedSync::Transient("network down".into()),
        ScriptedSync::Transient("network down".into()),
        ScriptedSync::Transient("network down".into()),
        ScriptedSync::Ok(AllowedSyncSummary::default()),
        ScriptedSync::Pending,
    ]);
    let timing = SyncTiming {
        success_delay: Duration::from_millis(1_000),
        backoff_initial: Duration::from_millis(100),
        backoff_max: Duration::from_millis(400),
    };
    let (tx, mut rx) = mpsc::channel(16);
    let handle = spawn_filtered_sync(source.clone(), tx, CancellationToken::new(), timing);
    let mut controls = Vec::new();
    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            match rx.recv().await {
                Some(SyncLoopEvent::Control(control)) => {
                    controls.push(control.clone());
                    if matches!(control, SyncControl::TrustRefreshed) {
                        break;
                    }
                }
                Some(_) => {}
                None => panic!("channel closed before restore"),
            }
        }
    })
    .await
    .expect("backoff loop timeout");
    assert_eq!(controls.len(), 3);
    assert!(matches!(
        &controls[0],
        SyncControl::Failed {
            reason: SyncFailure::Transient(_)
        }
    ));
    assert_eq!(controls[1], SyncControl::Restored);
    assert_eq!(controls[2], SyncControl::TrustRefreshed);
    {
        let state = source.state.lock().unwrap();
        assert_eq!(state.start_calls, 1);
        assert_eq!(state.max_inflight, 1);
        assert_eq!(state.plans.len(), 5);
        for plan in &state.plans {
            assert_eq!(plan.filter_json, PRIVACY_FILTER_JSON);
            plan.validate().unwrap();
        }
        let gaps: Vec<Duration> = state
            .call_times
            .windows(2)
            .map(|pair| pair[1].saturating_duration_since(pair[0]))
            .collect();
        assert!(gaps[0] >= Duration::from_millis(100), "gap {gaps:?}");
        assert!(gaps[1] >= Duration::from_millis(200), "gap {gaps:?}");
        assert_eq!(gaps.len(), 4, "gap {gaps:?}");
        assert!(gaps[2] >= Duration::from_millis(400), "gap {gaps:?}");
        assert!(gaps[3] >= Duration::from_millis(400), "gap {gaps:?}");
    }
    handle.cancel();
    let _ = tokio::time::timeout(Duration::from_secs(1), handle.wait()).await;
}

#[tokio::test]
async fn restore_refreshes_trust_and_reports_revocations_before_readmission() {
    let source = MockSource::new(vec![
        ScriptedSync::Transient("offline".into()),
        ScriptedSync::Ok(AllowedSyncSummary::default()),
        ScriptedSync::Pending,
    ]);
    source.push_refresh(Ok(TrustRefresh {
        revoked_devices: vec!["PEER".into()],
        changed_devices: vec!["PEER".into()],
    }));
    let (tx, mut rx) = mpsc::channel(16);
    let handle = spawn_filtered_sync(source.clone(), tx, CancellationToken::new(), test_timing());
    let mut controls = Vec::new();
    tokio::time::timeout(Duration::from_secs(1), async {
        loop {
            if let Some(SyncLoopEvent::Control(control)) = rx.recv().await {
                controls.push(control.clone());
                if matches!(control, SyncControl::TrustRefreshed) {
                    break;
                }
            }
        }
    })
    .await
    .expect("restore control timeout");
    assert_eq!(controls.len(), 4, "controls: {controls:?}");
    assert!(matches!(controls[0], SyncControl::Failed { .. }));
    assert_eq!(controls[1], SyncControl::Restored);
    assert_eq!(
        controls[2],
        SyncControl::TrustChanged {
            revoked_devices: vec!["PEER".into()],
            changed_devices: vec!["PEER".into()],
        }
    );
    assert_eq!(controls[3], SyncControl::TrustRefreshed);
    assert_eq!(source.state.lock().unwrap().refresh_calls, 1);
    handle.cancel();
    let _ = tokio::time::timeout(Duration::from_secs(1), handle.wait()).await;
}

#[tokio::test]
async fn device_update_stream_refreshes_trust_while_sync_stays_healthy() {
    let source = MockSource::new(vec![
        ScriptedSync::Ok(AllowedSyncSummary::default()),
        ScriptedSync::Ok(AllowedSyncSummary::default()),
        ScriptedSync::Pending,
    ]);
    source.push_refresh(Ok(TrustRefresh {
        revoked_devices: vec!["PEER".into()],
        changed_devices: Vec::new(),
    }));
    let timing = SyncTiming {
        success_delay: Duration::from_millis(50),
        ..test_timing()
    };
    let (tx, mut rx) = mpsc::channel(16);
    let handle = spawn_filtered_sync(source.clone(), tx, CancellationToken::new(), timing);
    wait_until_sync_calls(&source, 1).await;
    source.signal_device_update();
    let control = tokio::time::timeout(Duration::from_secs(1), async {
        loop {
            match rx.recv().await {
                Some(SyncLoopEvent::Control(control)) => break control,
                Some(_) => {}
                None => panic!("channel closed"),
            }
        }
    })
    .await
    .expect("device update trust refresh timeout");
    assert_eq!(
        control,
        SyncControl::TrustChanged {
            revoked_devices: vec!["PEER".into()],
            changed_devices: Vec::new(),
        }
    );
    assert_eq!(source.state.lock().unwrap().refresh_calls, 1);
    handle.cancel();
    let _ = tokio::time::timeout(Duration::from_secs(1), handle.wait()).await;
}

#[tokio::test]
async fn device_list_updates_refresh_trust_while_sync_stays_healthy() {
    let source = MockSource::new(vec![
        ScriptedSync::Ok(AllowedSyncSummary {
            device_list_changed_count: 1,
            ..AllowedSyncSummary::default()
        }),
        ScriptedSync::Pending,
    ]);
    source.push_refresh(Ok(TrustRefresh {
        revoked_devices: vec!["PEER".into()],
        changed_devices: vec!["PEER".into()],
    }));
    let (tx, mut rx) = mpsc::channel(16);
    let handle = spawn_filtered_sync(source.clone(), tx, CancellationToken::new(), test_timing());
    let control = tokio::time::timeout(Duration::from_secs(1), async {
        loop {
            match rx.recv().await {
                Some(SyncLoopEvent::Control(control)) => break control,
                Some(_) => {}
                None => panic!("channel closed"),
            }
        }
    })
    .await
    .expect("trust change timeout");
    assert_eq!(
        control,
        SyncControl::TrustChanged {
            revoked_devices: vec!["PEER".into()],
            changed_devices: vec!["PEER".into()],
        }
    );
    assert_eq!(source.state.lock().unwrap().refresh_calls, 1);
    handle.cancel();
    let _ = tokio::time::timeout(Duration::from_secs(1), handle.wait()).await;
}

#[tokio::test]
async fn cancellation_stops_pending_sync_without_leaking_task() {
    let source = MockSource::new(vec![ScriptedSync::Pending]);
    let (tx, _rx) = mpsc::channel(16);
    let handle = spawn_filtered_sync(source.clone(), tx, CancellationToken::new(), test_timing());
    wait_until_sync_calls(&source, 1).await;
    handle.cancel();
    tokio::time::timeout(Duration::from_secs(1), handle.wait())
        .await
        .expect("sync task did not stop after cancellation");
    assert_eq!(source.sync_calls(), 1, "no task continued syncing");
    assert_eq!(source.state.lock().unwrap().start_calls, 1);
}

#[tokio::test]
async fn privacy_poison_during_start_emits_privacy_poisoned_control() {
    let source = MockSource::new(vec![ScriptedSync::Ok(AllowedSyncSummary::default())]);
    source.set_start_failure(SyncFailure::Privacy(PrivacyViolation::RoomContent));
    let (tx, mut rx) = mpsc::channel(16);
    let handle = spawn_filtered_sync(source.clone(), tx, CancellationToken::new(), test_timing());
    let event = tokio::time::timeout(Duration::from_secs(1), rx.recv())
        .await
        .expect("privacy start failure timeout")
        .expect("event present");
    assert_eq!(
        event,
        SyncLoopEvent::Control(SyncControl::PrivacyPoisoned(PrivacyViolation::RoomContent))
    );
    tokio::time::timeout(Duration::from_secs(1), handle.wait())
        .await
        .expect("privacy start failure loop did not stop");
    assert_eq!(
        source.sync_calls(),
        0,
        "sync must not start after privacy poison"
    );
    assert_eq!(source.state.lock().unwrap().start_calls, 1);
}

#[tokio::test]
async fn trust_refreshed_waits_for_device_update_during_refresh() {
    let source = MockSource::new(vec![
        ScriptedSync::Transient("offline".into()),
        ScriptedSync::Ok(AllowedSyncSummary::default()),
        ScriptedSync::Ok(AllowedSyncSummary::default()),
        ScriptedSync::Pending,
    ]);
    let first_gate = source.block_next_refresh();
    let second_gate = source.block_next_refresh();
    let (tx, mut rx) = mpsc::channel(16);
    let handle = spawn_filtered_sync(source.clone(), tx, CancellationToken::new(), test_timing());
    let mut controls = Vec::new();
    tokio::time::timeout(Duration::from_secs(2), async {
        loop {
            match rx.recv().await {
                Some(SyncLoopEvent::Control(control)) => {
                    controls.push(control.clone());
                    if matches!(control, SyncControl::Restored) {
                        break;
                    }
                }
                Some(_) => {}
                None => panic!("channel closed before restore"),
            }
        }
    })
    .await
    .expect("restore control timeout");
    wait_until_refresh_calls(&source, 1).await;
    // Queue a device update while the first trust refresh snapshot is blocked
    // in flight, then let that first refresh finish.
    source.signal_device_update();
    // Let the blocked refresh's select loop observe the queued device update
    // before releasing the first refresh result.
    tokio::time::sleep(Duration::from_millis(20)).await;
    first_gate.add_permits(1);
    wait_until_refresh_calls(&source, 2).await;
    assert!(
        tokio::time::timeout(Duration::from_millis(150), rx.recv())
            .await
            .is_err(),
        "TrustRefreshed must not be emitted before the pending device refresh reruns"
    );
    second_gate.add_permits(1);
    let final_control = tokio::time::timeout(Duration::from_secs(1), rx.recv())
        .await
        .expect("second trust refresh timeout")
        .expect("control present");
    assert_eq!(
        final_control,
        SyncLoopEvent::Control(SyncControl::TrustRefreshed)
    );
    assert_eq!(source.refresh_calls(), 2);
    handle.cancel();
    let _ = tokio::time::timeout(Duration::from_secs(1), handle.wait()).await;
}

#[tokio::test]
async fn trust_refresh_drains_ready_device_update_before_trust_refreshed() {
    let source = MockSource::new(vec![
        ScriptedSync::Transient("offline".into()),
        ScriptedSync::Ok(AllowedSyncSummary::default()),
        ScriptedSync::Pending,
    ]);
    let gate = source.block_next_refresh();
    source.push_refresh(Ok(TrustRefresh {
        revoked_devices: vec!["FIRST".into()],
        changed_devices: Vec::new(),
    }));
    source.push_refresh(Ok(TrustRefresh {
        revoked_devices: vec!["SECOND".into()],
        changed_devices: Vec::new(),
    }));
    let (tx, mut rx) = mpsc::channel(16);
    let handle = spawn_filtered_sync(source.clone(), tx, CancellationToken::new(), test_timing());
    let mut controls = Vec::new();
    tokio::time::timeout(Duration::from_secs(2), async {
        loop {
            match rx.recv().await {
                Some(SyncLoopEvent::Control(control)) => {
                    controls.push(control.clone());
                    if matches!(control, SyncControl::Restored) {
                        break;
                    }
                }
                Some(_) => {}
                None => panic!("channel closed before restore"),
            }
        }
    })
    .await
    .expect("restore control timeout");
    wait_until_refresh_calls(&source, 1).await;
    // Queue the device update and release the blocked refresh without yielding,
    // so both the refresh result and the device update are ready when the
    // biased select resumes. The ready update must be drained before
    // TrustRefreshed is emitted for the first snapshot.
    source.signal_device_update();
    gate.add_permits(1);
    wait_until_refresh_calls(&source, 2).await;
    tokio::time::timeout(Duration::from_secs(1), async {
        loop {
            match rx.recv().await {
                Some(SyncLoopEvent::Control(control)) => {
                    controls.push(control.clone());
                    if matches!(control, SyncControl::TrustRefreshed) {
                        break;
                    }
                }
                Some(_) => {}
                None => panic!("channel closed before trust refresh"),
            }
        }
    })
    .await
    .expect("trust refreshed timeout");
    assert_eq!(
        controls,
        vec![
            SyncControl::Failed {
                reason: SyncFailure::Transient("offline".into()),
            },
            SyncControl::Restored,
            SyncControl::TrustChanged {
                revoked_devices: vec!["FIRST".into()],
                changed_devices: Vec::new(),
            },
            SyncControl::TrustChanged {
                revoked_devices: vec!["SECOND".into()],
                changed_devices: Vec::new(),
            },
            SyncControl::TrustRefreshed,
        ]
    );
    assert_eq!(source.refresh_calls(), 2);
    handle.cancel();
    let _ = tokio::time::timeout(Duration::from_secs(1), handle.wait()).await;
}

#[tokio::test]
async fn device_update_refreshes_trust_while_sync_is_failing() {
    let source = MockSource::new(vec![
        ScriptedSync::Transient("offline".into()),
        ScriptedSync::Pending,
    ]);
    source.push_refresh(Ok(TrustRefresh {
        revoked_devices: vec!["PEER".into()],
        changed_devices: Vec::new(),
    }));
    let (tx, mut rx) = mpsc::channel(16);
    let handle = spawn_filtered_sync(source.clone(), tx, CancellationToken::new(), test_timing());
    let failed = tokio::time::timeout(Duration::from_secs(1), rx.recv())
        .await
        .expect("failed control timeout")
        .expect("control present");
    assert!(matches!(
        failed,
        SyncLoopEvent::Control(SyncControl::Failed { .. })
    ));
    source.signal_device_update();
    let mut saw_trust_change = false;
    tokio::time::timeout(Duration::from_secs(1), async {
        loop {
            match rx.recv().await {
                Some(SyncLoopEvent::Control(SyncControl::TrustChanged {
                    revoked_devices, ..
                })) => {
                    if revoked_devices == vec!["PEER".to_owned()] {
                        saw_trust_change = true;
                        break;
                    }
                }
                Some(_) => {}
                None => panic!("channel closed before trust change"),
            }
        }
    })
    .await
    .expect("trust change during failing sync timeout");
    assert!(saw_trust_change);
    assert_eq!(source.refresh_calls(), 1);
    handle.cancel();
    let _ = tokio::time::timeout(Duration::from_secs(1), handle.wait()).await;
}

#[tokio::test]
async fn transient_trust_refresh_failures_back_off_without_flapping() {
    let source = MockSource::new(vec![
        ScriptedSync::Ok(AllowedSyncSummary {
            trust_revalidation_required: true,
            ..AllowedSyncSummary::default()
        }),
        ScriptedSync::Pending,
    ]);
    source.push_refresh(Err(SyncFailure::Transient("offline".into())));
    source.push_refresh(Err(SyncFailure::Transient("offline".into())));
    source.push_refresh(Ok(TrustRefresh {
        revoked_devices: vec!["PEER".into()],
        changed_devices: Vec::new(),
    }));
    let timing = SyncTiming {
        success_delay: Duration::from_millis(1),
        backoff_initial: Duration::from_millis(20),
        backoff_max: Duration::from_millis(80),
    };
    let (tx, mut rx) = mpsc::channel(16);
    let handle = spawn_filtered_sync(source.clone(), tx, CancellationToken::new(), timing);
    let mut controls = Vec::new();
    tokio::time::timeout(Duration::from_secs(2), async {
        loop {
            match rx.recv().await {
                Some(SyncLoopEvent::Control(control)) => {
                    controls.push(control.clone());
                    if matches!(control, SyncControl::TrustRefreshed) {
                        break;
                    }
                }
                Some(_) => {}
                None => panic!("channel closed before trust refreshed"),
            }
        }
    })
    .await
    .expect("trust refresh retry timeout");
    assert_eq!(
        controls,
        vec![
            SyncControl::Failed {
                reason: SyncFailure::Transient("offline".into()),
            },
            SyncControl::Restored,
            SyncControl::TrustChanged {
                revoked_devices: vec!["PEER".into()],
                changed_devices: Vec::new(),
            },
            SyncControl::TrustRefreshed,
        ]
    );
    let times = source.refresh_times();
    assert_eq!(times.len(), 3);
    assert!(times[1].saturating_duration_since(times[0]) >= Duration::from_millis(15));
    assert!(times[2].saturating_duration_since(times[1]) >= Duration::from_millis(30));
    handle.cancel();
    let _ = tokio::time::timeout(Duration::from_secs(1), handle.wait()).await;
}

#[tokio::test]
async fn privacy_poison_stops_loop_and_never_exposes_room_content() {
    let source = MockSource::new(vec![
        ScriptedSync::Privacy(PrivacyViolation::RoomContent),
        ScriptedSync::Ok(AllowedSyncSummary::default()),
        ScriptedSync::Ok(AllowedSyncSummary::default()),
    ]);
    let (tx, mut rx) = mpsc::channel(16);
    let handle = spawn_filtered_sync(source.clone(), tx, CancellationToken::new(), test_timing());
    let event = tokio::time::timeout(Duration::from_secs(1), rx.recv())
        .await
        .expect("privacy event timeout")
        .expect("event present");
    assert_eq!(
        event,
        SyncLoopEvent::Control(SyncControl::PrivacyPoisoned(PrivacyViolation::RoomContent))
    );
    let rendered = format!("{event:?} {}", PrivacyViolation::RoomContent);
    assert!(rendered.contains("room content"));
    assert!(!rendered.contains("LEAK"));
    tokio::time::timeout(Duration::from_secs(1), handle.wait())
        .await
        .expect("loop did not stop after privacy poison");
    assert_eq!(source.sync_calls(), 1, "poisoned loop must not sync again");
    assert!(
        tokio::time::timeout(Duration::from_millis(50), rx.recv())
            .await
            .unwrap_or(None)
            .is_none()
    );
}

#[tokio::test]
async fn terminal_sync_failure_stops_loop_without_retry() {
    let source = MockSource::new(vec![
        ScriptedSync::Terminal("authentication required".into()),
        ScriptedSync::Ok(AllowedSyncSummary::default()),
    ]);
    let (tx, mut rx) = mpsc::channel(16);
    let handle = spawn_filtered_sync(source.clone(), tx, CancellationToken::new(), test_timing());
    let event = tokio::time::timeout(Duration::from_secs(1), rx.recv())
        .await
        .expect("terminal event timeout")
        .expect("event present");
    assert!(matches!(
        event,
        SyncLoopEvent::Control(SyncControl::Failed {
            reason: SyncFailure::Terminal(_)
        })
    ));
    tokio::time::timeout(Duration::from_secs(1), handle.wait())
        .await
        .expect("terminal loop did not stop");
    assert_eq!(source.sync_calls(), 1);
}

#[tokio::test]
async fn device_update_subscription_failure_stops_sync_fail_closed() {
    let source = MockSource::new(vec![ScriptedSync::Ok(AllowedSyncSummary::default())]);
    source.set_start_failure(SyncFailure::Terminal(
        "matrix device update stream unavailable".into(),
    ));
    let (tx, mut rx) = mpsc::channel(16);
    let handle = spawn_filtered_sync(source.clone(), tx, CancellationToken::new(), test_timing());
    let event = tokio::time::timeout(Duration::from_secs(1), rx.recv())
        .await
        .expect("failure event timeout")
        .expect("event present");
    assert_eq!(
        event,
        SyncLoopEvent::Control(SyncControl::Failed {
            reason: SyncFailure::Terminal("matrix device update stream unavailable".into()),
        })
    );
    tokio::time::timeout(Duration::from_secs(1), handle.wait())
        .await
        .expect("failed loop did not stop");
    assert_eq!(
        source.sync_calls(),
        0,
        "sync must not start without subscriptions"
    );
    assert_eq!(source.state.lock().unwrap().start_calls, 1);
}

#[tokio::test]
async fn ended_event_stream_stops_sync_fail_closed() {
    let source = MockSource::new(vec![ScriptedSync::Pending]);
    source.close_event_stream_on_start();
    let (tx, mut rx) = mpsc::channel(16);
    let handle = spawn_filtered_sync(source.clone(), tx, CancellationToken::new(), test_timing());
    let event = tokio::time::timeout(Duration::from_secs(1), rx.recv())
        .await
        .expect("ended event stream timeout")
        .expect("event present");
    assert!(matches!(
        event,
        SyncLoopEvent::Control(SyncControl::Failed {
            reason: SyncFailure::Terminal(_)
        })
    ));
    tokio::time::timeout(Duration::from_secs(1), handle.wait())
        .await
        .expect("ended event stream loop did not stop");
    assert_eq!(source.sync_calls(), 1);
    assert_eq!(source.state.lock().unwrap().start_calls, 1);
}

#[tokio::test]
async fn ended_device_update_stream_stops_sync_fail_closed() {
    let source = MockSource::new(vec![ScriptedSync::Pending]);
    source.close_device_stream_on_start();
    let (tx, mut rx) = mpsc::channel(16);
    let handle = spawn_filtered_sync(source.clone(), tx, CancellationToken::new(), test_timing());
    let event = tokio::time::timeout(Duration::from_secs(1), rx.recv())
        .await
        .expect("ended stream event timeout")
        .expect("event present");
    assert!(matches!(
        event,
        SyncLoopEvent::Control(SyncControl::Failed {
            reason: SyncFailure::Terminal(_)
        })
    ));
    tokio::time::timeout(Duration::from_secs(1), handle.wait())
        .await
        .expect("ended device stream loop did not stop");
    assert_eq!(source.sync_calls(), 1);
}

#[tokio::test]
async fn every_sync_requests_fail_closed_trust_revalidation() {
    let source = MockSource::new(vec![
        ScriptedSync::Ok(AllowedSyncSummary {
            trust_revalidation_required: true,
            ..AllowedSyncSummary::default()
        }),
        ScriptedSync::Pending,
    ]);
    source.push_refresh(Ok(TrustRefresh {
        revoked_devices: vec!["GONE".into()],
        changed_devices: vec!["GONE".into()],
    }));
    let (tx, mut rx) = mpsc::channel(16);
    let handle = spawn_filtered_sync(source.clone(), tx, CancellationToken::new(), test_timing());
    let control = tokio::time::timeout(Duration::from_secs(1), async {
        loop {
            match rx.recv().await {
                Some(SyncLoopEvent::Control(control)) => break control,
                Some(_) => {}
                None => panic!("channel closed"),
            }
        }
    })
    .await
    .expect("trust revalidation timeout");
    assert_eq!(
        control,
        SyncControl::TrustChanged {
            revoked_devices: vec!["GONE".into()],
            changed_devices: vec!["GONE".into()],
        }
    );
    assert_eq!(source.state.lock().unwrap().refresh_calls, 1);
    handle.cancel();
    let _ = tokio::time::timeout(Duration::from_secs(1), handle.wait()).await;
}

#[tokio::test]
async fn trust_revalidation_failure_stops_admissions_until_retry_succeeds() {
    let source = MockSource::new(vec![
        ScriptedSync::Ok(AllowedSyncSummary {
            trust_revalidation_required: true,
            ..AllowedSyncSummary::default()
        }),
        ScriptedSync::Ok(AllowedSyncSummary {
            trust_revalidation_required: true,
            ..AllowedSyncSummary::default()
        }),
        ScriptedSync::Pending,
    ]);
    source.push_refresh(Err(SyncFailure::Transient(
        "device directory unreachable".into(),
    )));
    source.push_refresh(Ok(TrustRefresh {
        revoked_devices: vec!["PEER".into()],
        changed_devices: Vec::new(),
    }));
    let timing = SyncTiming {
        success_delay: Duration::from_millis(1),
        ..test_timing()
    };
    let (tx, mut rx) = mpsc::channel(16);
    let handle = spawn_filtered_sync(source.clone(), tx, CancellationToken::new(), timing);
    let mut controls = Vec::new();
    tokio::time::timeout(Duration::from_secs(1), async {
        loop {
            match rx.recv().await {
                Some(SyncLoopEvent::Control(control)) => {
                    controls.push(control.clone());
                    if matches!(control, SyncControl::TrustRefreshed) {
                        break;
                    }
                }
                Some(_) => {}
                None => panic!("channel closed"),
            }
        }
    })
    .await
    .expect("trust revalidation retry timeout");
    assert_eq!(controls.len(), 4, "controls: {controls:?}");
    assert!(matches!(
        &controls[0],
        SyncControl::Failed {
            reason: SyncFailure::Transient(_)
        }
    ));
    assert_eq!(controls[1], SyncControl::Restored);
    assert_eq!(
        controls[2],
        SyncControl::TrustChanged {
            revoked_devices: vec!["PEER".into()],
            changed_devices: Vec::new(),
        }
    );
    assert_eq!(controls[3], SyncControl::TrustRefreshed);
    assert_eq!(source.state.lock().unwrap().refresh_calls, 2);
    handle.cancel();
    let _ = tokio::time::timeout(Duration::from_secs(1), handle.wait()).await;
}

#[tokio::test]
async fn terminal_trust_refresh_failure_stops_sync_fail_closed() {
    let source = MockSource::new(vec![
        ScriptedSync::Ok(AllowedSyncSummary {
            trust_revalidation_required: true,
            ..AllowedSyncSummary::default()
        }),
        ScriptedSync::Pending,
    ]);
    source.push_refresh(Err(SyncFailure::Terminal(
        "matrix authentication required".into(),
    )));
    let (tx, mut rx) = mpsc::channel(16);
    let handle = spawn_filtered_sync(source.clone(), tx, CancellationToken::new(), test_timing());
    let event = tokio::time::timeout(Duration::from_secs(1), rx.recv())
        .await
        .expect("terminal trust refresh timeout")
        .expect("event present");
    assert!(matches!(
        event,
        SyncLoopEvent::Control(SyncControl::Failed {
            reason: SyncFailure::Terminal(_)
        })
    ));
    tokio::time::timeout(Duration::from_secs(1), handle.wait())
        .await
        .expect("terminal trust refresh loop did not stop");
    assert_eq!(source.sync_calls(), 1);
    assert_eq!(source.state.lock().unwrap().refresh_calls, 1);
}
