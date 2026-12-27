// SPDX-FileCopyrightText: 2026 mxcat contributors
// SPDX-License-Identifier: MPL-2.0

#![forbid(unsafe_code)]

use std::sync::Arc;

use mxcat_tcp::{
    CONTROL_RESERVE_BYTES, DAEMON_QUEUE_LIMIT, DaemonQueueBudget, DirectionQueueBudget, QueueScope,
    SESSION_QUEUE_LIMIT, STREAM_QUEUE_LIMIT, SessionQueueBudget, StreamConfig,
};

#[test]
fn shared_session_budget_enforces_stream_and_session_limits_across_directions() {
    let config = StreamConfig {
        control_reserve: 0,
        stream_queue_limit: 2048,
        session_queue_limit: 3072,
        daemon_queue_limit: 8192,
        ..StreamConfig::default()
    };
    let daemon = DaemonQueueBudget::new(&config).expect("daemon budget");
    let session = SessionQueueBudget::new(&config, Arc::clone(&daemon)).expect("session budget");
    let dir_a = DirectionQueueBudget::new(&config, Arc::clone(&session)).expect("dir a");
    let dir_b = DirectionQueueBudget::new(&config, Arc::clone(&session)).expect("dir b");

    let first = dir_a.try_reserve(1024).expect("first reservation");
    let second = dir_b.try_reserve(1024).expect("second reservation");
    let third = dir_a.try_reserve(1024).expect("third reservation");

    let stream_error = dir_a.try_reserve(1).expect_err("per-stream limit");
    assert_eq!(stream_error.scope(), QueueScope::Stream);
    let session_error = dir_b.try_reserve(1).expect_err("aggregate session limit");
    assert_eq!(session_error.scope(), QueueScope::Session);
    assert_eq!(session.session_used(), 3072);
    assert_eq!(session.daemon_used(), 3072);
    assert_eq!(dir_a.stream_used(), 2048);
    assert_eq!(dir_b.stream_used(), 1024);

    drop(first);
    assert_eq!(session.session_used(), 2048);
    assert_eq!(session.daemon_used(), 2048);
    let fourth = dir_b.try_reserve(1024).expect("released session capacity");
    assert_eq!(session.session_used(), 3072);
    assert_eq!(session.daemon_used(), 3072);

    drop((second, third, fourth));
    assert_eq!(session.session_used(), 0);
    assert_eq!(session.daemon_used(), 0);
    assert_eq!(dir_a.stream_used(), 0);
    assert_eq!(dir_b.stream_used(), 0);
}

#[test]
fn shared_daemon_budget_enforces_aggregate_limit_across_sessions() {
    let config = StreamConfig {
        control_reserve: 0,
        stream_queue_limit: 2048,
        session_queue_limit: 4096,
        daemon_queue_limit: 3072,
        ..StreamConfig::default()
    };
    let daemon = DaemonQueueBudget::new(&config).expect("daemon budget");
    let session_a =
        SessionQueueBudget::new(&config, Arc::clone(&daemon)).expect("session a budget");
    let session_b =
        SessionQueueBudget::new(&config, Arc::clone(&daemon)).expect("session b budget");

    let a = session_a.reserve(2048).expect("session a reservation");
    let b = session_b.reserve(1024).expect("session b reservation");
    let error = session_b.reserve(1).expect_err("daemon aggregate limit");
    assert_eq!(error.scope(), QueueScope::Daemon);
    assert_eq!(session_a.daemon_used(), 3072);
    assert_eq!(session_b.daemon_used(), 3072);

    drop(a);
    assert_eq!(session_a.daemon_used(), 1024);
    let c = session_b.reserve(1024).expect("released daemon capacity");
    assert_eq!(session_a.daemon_used(), 2048);
    drop((b, c));
    assert_eq!(session_a.session_used(), 0);
    assert_eq!(session_b.session_used(), 0);
    assert_eq!(session_a.daemon_used(), 0);
}

#[test]
fn default_budgets_match_documented_stream_session_and_daemon_limits() {
    let config = StreamConfig::default();
    assert_eq!(config.stream_queue_limit, STREAM_QUEUE_LIMIT);
    assert_eq!(config.session_queue_limit, SESSION_QUEUE_LIMIT);
    assert_eq!(config.daemon_queue_limit, DAEMON_QUEUE_LIMIT);
    assert_eq!(STREAM_QUEUE_LIMIT, 256 * 1024);
    assert_eq!(SESSION_QUEUE_LIMIT, 8 * 1024 * 1024);
    assert_eq!(DAEMON_QUEUE_LIMIT, 64 * 1024 * 1024);
    assert_eq!(CONTROL_RESERVE_BYTES, 256 * 1024);

    let daemon = DaemonQueueBudget::new(&config).expect("daemon budget");
    assert_eq!(
        daemon.data_limit(),
        DAEMON_QUEUE_LIMIT - CONTROL_RESERVE_BYTES
    );
    let session = SessionQueueBudget::new(&config, Arc::clone(&daemon)).expect("session budget");
    assert_eq!(
        session.session_available(),
        SESSION_QUEUE_LIMIT - CONTROL_RESERVE_BYTES
    );
    assert_eq!(
        session.daemon_available(),
        DAEMON_QUEUE_LIMIT - CONTROL_RESERVE_BYTES
    );

    let direction =
        DirectionQueueBudget::new(&config, Arc::clone(&session)).expect("direction budget");
    assert_eq!(direction.available(), STREAM_QUEUE_LIMIT);
    let fill = direction
        .try_reserve(STREAM_QUEUE_LIMIT)
        .expect("per-stream limit is reservable");
    let error = direction
        .try_reserve(1)
        .expect_err("per-stream 256 KiB limit");
    assert_eq!(error.scope(), QueueScope::Stream);
    drop(fill);
    assert_eq!(session.session_used(), 0);
    assert_eq!(session.daemon_used(), 0);
}
#[test]
fn admission_preserves_outbound_headroom_and_refuses_last_slot() {
    let window = 16 * 1024;
    let payload = 16 * 1024;
    let config = StreamConfig {
        initial_receive_window: window as u32,
        max_data_payload: payload,
        control_reserve: 0,
        stream_queue_limit: 2 * payload,
        session_queue_limit: 2 * window,
        daemon_queue_limit: 2 * window,
        ..StreamConfig::default()
    };
    let daemon = DaemonQueueBudget::new(&config).expect("daemon budget");
    let session = SessionQueueBudget::new(&config, Arc::clone(&daemon)).expect("session budget");
    let direction =
        DirectionQueueBudget::new(&config, Arc::clone(&session)).expect("direction budget");

    let first = session
        .reserve_admission(window, payload)
        .expect("first admission");
    assert_eq!(session.session_used(), window);
    assert_eq!(session.daemon_used(), window);
    assert_eq!(session.session_available(), window);
    assert_eq!(session.daemon_available(), window);

    let refusal = session
        .reserve_admission(window, payload)
        .expect_err("second admission must preserve outbound headroom");
    assert_eq!(refusal.scope(), QueueScope::Session);
    assert_eq!(refusal.requested(), window);
    assert_eq!(session.session_used(), window);
    assert_eq!(session.daemon_used(), window);

    let outbound = direction
        .try_reserve(payload)
        .expect("outbound may use the remaining full data capacity");
    assert_eq!(direction.stream_used(), payload);
    assert_eq!(session.session_used(), 2 * window);
    assert_eq!(session.daemon_used(), 2 * window);

    drop(outbound);
    assert_eq!(session.session_used(), window);
    assert_eq!(session.daemon_used(), window);
    drop(first);
    assert_eq!(session.session_used(), 0);
    assert_eq!(session.daemon_used(), 0);
}

#[test]
fn multi_admission_with_headroom_allows_two_streams_and_outbound_progress() {
    let window = 16 * 1024;
    let payload = 16 * 1024;
    let config = StreamConfig {
        initial_receive_window: window as u32,
        max_data_payload: payload,
        control_reserve: 0,
        stream_queue_limit: 2 * payload,
        session_queue_limit: 3 * window,
        daemon_queue_limit: 3 * window,
        ..StreamConfig::default()
    };
    let daemon = DaemonQueueBudget::new(&config).expect("daemon budget");
    let session = SessionQueueBudget::new(&config, Arc::clone(&daemon)).expect("session budget");
    let direction =
        DirectionQueueBudget::new(&config, Arc::clone(&session)).expect("direction budget");

    let first = session
        .reserve_admission(window, payload)
        .expect("first admission");
    let second = session
        .reserve_admission(window, payload)
        .expect("second admission keeps one payload of headroom");
    assert_eq!(session.session_used(), 2 * window);
    assert_eq!(session.daemon_used(), 2 * window);
    assert_eq!(session.session_available(), payload);

    let refusal = session
        .reserve_admission(window, payload)
        .expect_err("third admission would consume outbound headroom");
    assert_eq!(refusal.scope(), QueueScope::Session);

    let outbound = direction
        .try_reserve(payload)
        .expect("two admitted streams retain full outbound progress");
    assert_eq!(session.session_used(), 3 * window);
    assert_eq!(session.daemon_used(), 3 * window);
    drop((outbound, first, second));
    assert_eq!(session.session_used(), 0);
    assert_eq!(session.daemon_used(), 0);
}

#[test]
fn admission_preserves_daemon_headroom_across_sessions() {
    let window = 16 * 1024;
    let payload = 16 * 1024;
    let config = StreamConfig {
        initial_receive_window: window as u32,
        max_data_payload: payload,
        control_reserve: 0,
        stream_queue_limit: 2 * payload,
        session_queue_limit: 2 * window,
        daemon_queue_limit: 2 * window,
        ..StreamConfig::default()
    };
    let daemon = DaemonQueueBudget::new(&config).expect("daemon budget");
    let session_a =
        SessionQueueBudget::new(&config, Arc::clone(&daemon)).expect("session a budget");
    let session_b =
        SessionQueueBudget::new(&config, Arc::clone(&daemon)).expect("session b budget");

    let first = session_a
        .reserve_admission(window, payload)
        .expect("first session admission");
    let refusal = session_b
        .reserve_admission(window, payload)
        .expect_err("shared daemon headroom must be preserved");
    assert_eq!(refusal.scope(), QueueScope::Daemon);
    assert_eq!(session_b.session_used(), 0);
    assert_eq!(session_a.daemon_used(), window);

    let direction_b =
        DirectionQueueBudget::new(&config, Arc::clone(&session_b)).expect("direction budget");
    let outbound = direction_b
        .try_reserve(payload)
        .expect("other session outbound uses daemon headroom");
    assert_eq!(session_a.daemon_used(), 2 * window);
    drop((outbound, first));
    assert_eq!(session_a.daemon_used(), 0);
}
