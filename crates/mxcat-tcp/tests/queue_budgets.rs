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
