// SPDX-FileCopyrightText: 2026 mxcat contributors
// SPDX-License-Identifier: MPL-2.0

//! Deterministic coverage for DATA chunking, credit flow control, queue
//! budgets and the TCP half-close state machine.

#![forbid(unsafe_code)]

use mxcat_tcp::{
    CONTROL_RESERVE_BYTES, DAEMON_QUEUE_LIMIT, EndpointRole, FlowWindow, HalfCloseState,
    INITIAL_RECEIVE_WINDOW, MAX_DATA_PAYLOAD, MAX_STREAMS_PER_SESSION, QueueBudget, QueueBudgets,
    QueueScope, SESSION_QUEUE_LIMIT, STREAM_QUEUE_LIMIT, StreamConfig, StreamEvent,
    StreamStateError, StreamTermination, chunk_data, high_water, low_water, max_chunk_len,
};

#[test]
fn config_matches_design_limits() {
    let config = StreamConfig::default();
    assert_eq!(config.initial_receive_window, 64 * 1024);
    assert_eq!(config.initial_receive_window, INITIAL_RECEIVE_WINDOW);
    assert_eq!(config.max_data_payload, 16 * 1024);
    assert_eq!(config.max_data_payload, MAX_DATA_PAYLOAD);
    assert_eq!(config.stream_queue_limit, 256 * 1024);
    assert_eq!(config.stream_queue_limit, STREAM_QUEUE_LIMIT);
    assert_eq!(config.session_queue_limit, 8 * 1024 * 1024);
    assert_eq!(config.session_queue_limit, SESSION_QUEUE_LIMIT);
    assert_eq!(config.daemon_queue_limit, 64 * 1024 * 1024);
    assert_eq!(config.daemon_queue_limit, DAEMON_QUEUE_LIMIT);
    assert_eq!(config.max_streams_per_session, 32);
    assert_eq!(MAX_STREAMS_PER_SESSION, 32);
    assert_eq!(config.control_reserve, CONTROL_RESERVE_BYTES);
    assert_eq!(high_water(64 * 1024), 48 * 1024);
    assert_eq!(low_water(64 * 1024), 32 * 1024);
    assert_eq!(high_water(100), 75);
    assert_eq!(low_water(100), 50);
}

#[test]
fn chunking_boundaries_preserve_bytes_and_zeros() {
    let one = [0xABu8];
    let chunks = chunk_data(&one, MAX_DATA_PAYLOAD).unwrap();
    assert_eq!(chunks.len(), 1);
    assert_eq!(chunks[0], &one[..]);

    let exact = vec![0x5A_u8; 16 * 1024];
    let chunks = chunk_data(&exact, 64 * 1024).unwrap();
    assert_eq!(chunks.len(), 1);
    assert_eq!(chunks[0].len(), 16 * 1024);
    assert_eq!(chunks[0], exact.as_slice());
    assert_eq!(max_chunk_len(64 * 1024).unwrap(), MAX_DATA_PAYLOAD);

    let over: Vec<u8> = (0..=255_u8).cycle().take(16 * 1024 + 1).collect();
    let chunks = chunk_data(&over, 64 * 1024).unwrap();
    assert_eq!(
        chunks.iter().map(|chunk| chunk.len()).collect::<Vec<_>>(),
        vec![16 * 1024, 1]
    );
    assert_eq!(chunks.concat(), over);

    let zeros = vec![0_u8; 4097];
    let chunks = chunk_data(&zeros, 1024).unwrap();
    assert_eq!(
        chunks.iter().map(|chunk| chunk.len()).collect::<Vec<_>>(),
        vec![1024, 1024, 1024, 1024, 1]
    );
    assert!(chunks.iter().all(|chunk| !chunk.is_empty()));
    assert!(
        chunks
            .iter()
            .all(|chunk| chunk.iter().all(|byte| *byte == 0))
    );
    assert_eq!(chunks.concat(), zeros);

    assert!(chunk_data(&[], 1024).unwrap().is_empty());

    let chunks = chunk_data(&over[..20], 7).unwrap();
    assert_eq!(
        chunks.iter().map(|chunk| chunk.len()).collect::<Vec<_>>(),
        vec![7, 7, 6]
    );
    assert_eq!(chunks.concat(), over[..20]);

    assert_eq!(
        chunk_data(&one, 0),
        Err(StreamStateError::InvalidNegotiatedPayloadMax)
    );
    assert_eq!(
        max_chunk_len(0),
        Err(StreamStateError::InvalidNegotiatedPayloadMax)
    );
}

#[test]
fn flow_window_exhaustion_update_and_resume() {
    let mut flow = FlowWindow::new(INITIAL_RECEIVE_WINDOW);
    assert_eq!(flow.initial_credit(), 64 * 1024);
    assert_eq!(flow.advertised_remaining(), 64 * 1024);
    assert_eq!(flow.send_available(), 64 * 1024);

    flow.accept_data(INITIAL_RECEIVE_WINDOW as usize).unwrap();
    assert_eq!(flow.advertised_remaining(), 0);
    assert_eq!(flow.queued_bytes(), 64 * 1024);
    assert_eq!(flow.received_bytes(), 64 * 1024);
    assert_eq!(
        flow.accept_data(1),
        Err(StreamStateError::WindowExceeded {
            requested: 1,
            remaining: 0,
        })
    );

    let update = flow.acknowledge_tcp_write(1024).unwrap();
    assert_eq!(update, 1024);
    assert_eq!(flow.advertised_remaining(), 1024);
    assert_eq!(flow.queued_bytes(), 64 * 1024 - 1024);
    assert_eq!(flow.written_to_tcp(), 1024);
    assert_eq!(flow.pending_reserved(), 1024);

    flow.accept_data(1024).unwrap();
    assert_eq!(flow.advertised_remaining(), 0);
    assert_eq!(
        flow.accept_data(1),
        Err(StreamStateError::WindowExceeded {
            requested: 1,
            remaining: 0,
        })
    );

    flow.apply_window_update(4096).unwrap();
    assert_eq!(flow.send_available(), 64 * 1024 + 4096);
    flow.consume_send_credit(64 * 1024 + 4096).unwrap();
    assert_eq!(flow.send_available(), 0);
    assert_eq!(
        flow.consume_send_credit(1),
        Err(StreamStateError::SendWindowExceeded {
            requested: 1,
            available: 0,
        })
    );
}

#[test]
fn window_update_rejects_zero_and_overflow() {
    let mut flow = FlowWindow::new(1024);
    assert_eq!(
        flow.apply_window_update(0),
        Err(StreamStateError::ZeroWindowUpdate)
    );
    assert_eq!(flow.send_available(), 1024);

    flow.apply_window_update(u32::MAX - 1024).unwrap();
    assert_eq!(flow.send_available(), u32::MAX);
    assert_eq!(
        flow.apply_window_update(1),
        Err(StreamStateError::WindowOverflow)
    );
    assert_eq!(flow.send_available(), u32::MAX);
}

#[test]
fn replenishes_only_for_bytes_written_to_tcp() {
    let mut flow = FlowWindow::new(INITIAL_RECEIVE_WINDOW);
    flow.accept_data(100).unwrap();
    assert_eq!(flow.advertised_remaining(), 64 * 1024 - 100);
    assert_eq!(flow.queued_bytes(), 100);

    assert_eq!(flow.acknowledge_tcp_write(0).unwrap(), 0);
    assert_eq!(flow.advertised_remaining(), 64 * 1024 - 100);
    assert_eq!(
        flow.acknowledge_tcp_write(101),
        Err(StreamStateError::WriteExceedsQueued {
            requested: 101,
            queued: 100,
        })
    );
    assert_eq!(flow.advertised_remaining(), 64 * 1024 - 100);
    assert_eq!(flow.queued_bytes(), 100);

    assert_eq!(flow.acknowledge_tcp_write(40).unwrap(), 40);
    assert_eq!(flow.advertised_remaining(), 64 * 1024 - 60);
    assert_eq!(flow.queued_bytes(), 60);
    assert_eq!(flow.written_to_tcp(), 40);
    assert_eq!(flow.pending_reserved(), 64 * 1024 - 60);

    assert_eq!(flow.acknowledge_tcp_write(60).unwrap(), 60);
    assert_eq!(flow.queued_bytes(), 0);
    assert_eq!(flow.advertised_remaining(), 64 * 1024);
    assert_eq!(flow.written_to_tcp(), 100);
    assert_eq!(
        flow.acknowledge_tcp_write(1),
        Err(StreamStateError::WriteExceedsQueued {
            requested: 1,
            queued: 0,
        })
    );
}

#[test]
fn pauses_reads_at_high_water_and_resumes_below_low_water() {
    let mut flow = FlowWindow::new(INITIAL_RECEIVE_WINDOW);
    assert_eq!(flow.high_water(), 48 * 1024);
    assert_eq!(flow.low_water(), 32 * 1024);
    assert!(!flow.reads_paused());

    flow.accept_data(48 * 1024 - 1).unwrap();
    assert!(!flow.reads_paused());
    flow.accept_data(1).unwrap();
    assert!(flow.reads_paused());

    flow.accept_data(1024).unwrap();
    assert_eq!(flow.queued_bytes(), 48 * 1024 + 1024);
    assert!(flow.reads_paused());

    flow.acknowledge_tcp_write(1024).unwrap();
    assert_eq!(flow.queued_bytes(), 48 * 1024);
    assert!(flow.reads_paused());

    flow.acknowledge_tcp_write(16 * 1024).unwrap();
    assert_eq!(flow.queued_bytes(), 32 * 1024);
    assert!(flow.reads_paused(), "exactly low-water stays paused");

    flow.acknowledge_tcp_write(1).unwrap();
    assert_eq!(flow.queued_bytes(), 32 * 1024 - 1);
    assert!(!flow.reads_paused());
}

#[test]
fn tiny_flow_windows_clamp_nonzero_watermarks_and_never_stick_paused_empty() {
    assert_eq!(high_water(0), 0);
    assert_eq!(low_water(0), 0);
    for (capacity, expected_high, expected_low) in [(1, 1, 1), (2, 1, 1), (3, 2, 1)] {
        assert_eq!(
            high_water(capacity),
            expected_high,
            "high_water({capacity})"
        );
        assert_eq!(low_water(capacity), expected_low, "low_water({capacity})");

        let mut flow = FlowWindow::new(capacity as u32);
        assert_eq!(flow.high_water(), expected_high);
        assert_eq!(flow.low_water(), expected_low);
        assert!(flow.high_water() > 0);
        assert!(flow.low_water() > 0);
        assert!(flow.low_water() <= flow.high_water());
        assert!(!flow.reads_paused());

        flow.accept_data(expected_high).unwrap();
        assert_eq!(flow.queued_bytes(), expected_high);
        assert!(
            flow.reads_paused(),
            "capacity {capacity} must pause at high-water mark"
        );

        flow.acknowledge_tcp_write(expected_high).unwrap();
        assert_eq!(flow.queued_bytes(), 0);
        assert!(
            !flow.reads_paused(),
            "capacity {capacity} must resume on empty queue"
        );
        assert_eq!(flow.advertised_remaining(), capacity as u32);

        // A full-capacity frame also resumes cleanly after being drained.
        flow.accept_data(capacity).unwrap();
        assert!(flow.reads_paused());
        flow.acknowledge_tcp_write(capacity).unwrap();
        assert_eq!(flow.queued_bytes(), 0);
        assert!(!flow.reads_paused());
        assert_eq!(flow.advertised_remaining(), capacity as u32);
    }
}

#[test]
fn flow_window_reserve_and_release_bounds() {
    let mut flow = FlowWindow::new(2048);
    assert_eq!(flow.advertised_remaining(), 2048);
    assert_eq!(flow.pending_reserved(), 2048);

    flow.reserve(10).unwrap();
    assert_eq!(flow.advertised_remaining(), 2058);
    assert_eq!(flow.pending_reserved(), 2058);

    flow.release(58).unwrap();
    assert_eq!(flow.advertised_remaining(), 2000);
    assert_eq!(flow.pending_reserved(), 2000);

    assert_eq!(
        flow.release(2001),
        Err(StreamStateError::ReservedUnderflow {
            reserved: 2000,
            requested: 2001,
        })
    );
    assert_eq!(flow.advertised_remaining(), 2000);
    assert_eq!(flow.pending_reserved(), 2000);

    flow.accept_data(2000).unwrap();
    assert_eq!(flow.advertised_remaining(), 0);
    assert_eq!(flow.pending_reserved(), 0);
    assert_eq!(flow.queued_bytes(), 2000);
    assert_eq!(
        flow.accept_data(1),
        Err(StreamStateError::WindowExceeded {
            requested: 1,
            remaining: 0,
        })
    );
    assert_eq!(
        flow.release(1),
        Err(StreamStateError::ReservedUnderflow {
            reserved: 0,
            requested: 1,
        })
    );
}

#[test]
fn flow_window_reserve_extends_advertised_credit_until_withdrawn() {
    let mut flow = FlowWindow::new(2048);

    flow.reserve(1024).unwrap();
    assert_eq!(flow.advertised_remaining(), 3072);
    assert_eq!(flow.pending_reserved(), 3072);
    flow.accept_data(3072).unwrap();
    assert_eq!(flow.advertised_remaining(), 0);
    assert_eq!(flow.pending_reserved(), 0);
    assert_eq!(flow.queued_bytes(), 3072);
    assert_eq!(flow.received_bytes(), 3072);

    assert_eq!(flow.acknowledge_tcp_write(1024).unwrap(), 1024);
    assert_eq!(flow.advertised_remaining(), 1024);
    assert_eq!(flow.pending_reserved(), 1024);

    flow.release(1024).unwrap();
    assert_eq!(flow.advertised_remaining(), 0);
    assert_eq!(flow.pending_reserved(), 0);
    assert_eq!(
        flow.accept_data(1),
        Err(StreamStateError::WindowExceeded {
            requested: 1,
            remaining: 0,
        })
    );

    flow.reserve(4).unwrap();
    assert_eq!(flow.advertised_remaining(), 4);
    assert_eq!(flow.pending_reserved(), 4);
    flow.accept_data(4).unwrap();
    assert_eq!(flow.advertised_remaining(), 0);
    assert_eq!(flow.pending_reserved(), 0);
    assert_eq!(flow.queued_bytes(), 2048 + 4);
}

#[test]
fn flow_window_reserve_rejects_overflow_without_mutation() {
    let mut flow = FlowWindow::new(1024);

    let too_much = u32::MAX as usize - 1024 + 1;
    assert_eq!(
        flow.reserve(too_much),
        Err(StreamStateError::WindowOverflow)
    );
    assert_eq!(flow.advertised_remaining(), 1024);
    assert_eq!(flow.pending_reserved(), 1024);

    flow.reserve(u32::MAX as usize - 1024).unwrap();
    assert_eq!(flow.advertised_remaining(), u32::MAX);
    assert_eq!(flow.pending_reserved(), u32::MAX as usize);

    assert_eq!(flow.reserve(1), Err(StreamStateError::WindowOverflow));
    assert_eq!(flow.advertised_remaining(), u32::MAX);
    assert_eq!(flow.pending_reserved(), u32::MAX as usize);
}

#[test]
fn queue_budget_enforces_distinct_scope_limits_and_release() {
    let mut stream = QueueBudget::new(QueueScope::Stream, STREAM_QUEUE_LIMIT);
    stream.try_reserve(STREAM_QUEUE_LIMIT).unwrap();
    let error = stream.try_reserve(1).unwrap_err();
    assert_eq!(error.scope(), QueueScope::Stream);
    assert_eq!(error.limit(), STREAM_QUEUE_LIMIT);
    assert_eq!(error.data_limit(), STREAM_QUEUE_LIMIT);
    assert_eq!(error.used(), STREAM_QUEUE_LIMIT);
    assert_eq!(error.requested(), 1);
    assert_eq!(stream.used(), STREAM_QUEUE_LIMIT);
    stream.release(1024).unwrap();
    assert_eq!(stream.used(), STREAM_QUEUE_LIMIT - 1024);
    assert!(stream.try_reserve(1024).is_ok());
    stream.release(STREAM_QUEUE_LIMIT).unwrap();
    assert_eq!(stream.used(), 0);

    let mut session = QueueBudget::new(QueueScope::Session, SESSION_QUEUE_LIMIT);
    session.try_reserve(SESSION_QUEUE_LIMIT).unwrap();
    let error = session.try_reserve(1).unwrap_err();
    assert_eq!(error.scope(), QueueScope::Session);
    assert_eq!(error.limit(), SESSION_QUEUE_LIMIT);
    session.release(SESSION_QUEUE_LIMIT).unwrap();
    assert_eq!(session.used(), 0);

    let mut daemon = QueueBudget::new(QueueScope::Daemon, DAEMON_QUEUE_LIMIT);
    daemon.try_reserve(DAEMON_QUEUE_LIMIT).unwrap();
    let error = daemon.try_reserve(1).unwrap_err();
    assert_eq!(error.scope(), QueueScope::Daemon);
    assert_eq!(error.limit(), DAEMON_QUEUE_LIMIT);
    daemon.release(DAEMON_QUEUE_LIMIT).unwrap();
    assert_eq!(daemon.used(), 0);
    assert_eq!(
        daemon.release(1),
        Err(StreamStateError::BudgetUnderflow {
            scope: QueueScope::Daemon,
            used: 0,
            requested: 1,
        })
    );
}

#[test]
fn queue_budget_control_reserve_is_protected() {
    let mut session = QueueBudget::with_control_reserve(QueueScope::Session, 1000, 300).unwrap();
    assert_eq!(session.data_limit(), 700);
    assert_eq!(session.control_reserve(), 300);
    session.try_reserve(700).unwrap();
    let error = session.try_reserve(1).unwrap_err();
    assert_eq!(error.scope(), QueueScope::Session);
    assert_eq!(error.data_limit(), 700);
    assert_eq!(error.limit(), 1000);
    assert_eq!(session.used(), 700);
    session.release(700).unwrap();

    session.try_reserve_control(300).unwrap();
    assert_eq!(session.control_used(), 300);
    assert_eq!(session.available(), 700);
    session.release_control(300).unwrap();
    assert_eq!(session.control_used(), 0);

    assert_eq!(
        QueueBudget::with_control_reserve(QueueScope::Session, 100, 101),
        Err(StreamStateError::InvalidControlReserve)
    );
}

#[test]
fn queue_budget_control_beyond_reserve_borrows_data_capacity() {
    let mut session = QueueBudget::with_control_reserve(QueueScope::Session, 1000, 300).unwrap();
    session.try_reserve_control(700).unwrap();
    assert_eq!(session.control_used(), 700);
    assert_eq!(session.data_limit(), 700);
    assert_eq!(session.available(), 300);

    session.try_reserve(200).unwrap();
    assert_eq!(session.used(), 200);
    assert_eq!(session.available(), 100);

    let error = session.try_reserve(101).unwrap_err();
    assert_eq!(error.scope(), QueueScope::Session);
    assert_eq!(error.limit(), 1000);
    assert_eq!(error.data_limit(), 700);
    assert_eq!(error.used(), 200);
    assert_eq!(error.control_used(), 700);
    assert_eq!(error.requested(), 101);
    let diagnostic = error.to_string();
    assert!(diagnostic.contains("limit 1000"));
    assert!(diagnostic.contains("data limit 700"));
    assert!(diagnostic.contains("used 200"));
    assert!(diagnostic.contains("control used 700"));
    assert!(diagnostic.contains("requested 101"));

    session.try_reserve(100).unwrap();
    assert_eq!(session.used(), 300);
    assert_eq!(session.available(), 0);
    assert_eq!(session.try_reserve(1).unwrap_err().used(), 300);
}

#[test]
fn queue_budget_control_failure_reports_data_and_control_usage() {
    let mut session = QueueBudget::with_control_reserve(QueueScope::Session, 1000, 300).unwrap();
    session.try_reserve(500).unwrap();
    session.try_reserve_control(300).unwrap();
    assert_eq!(session.available(), 200);

    let error = session.try_reserve_control(201).unwrap_err();
    assert_eq!(error.scope(), QueueScope::Session);
    assert_eq!(error.limit(), 1000);
    assert_eq!(error.data_limit(), 700);
    assert_eq!(error.used(), 500);
    assert_eq!(error.control_used(), 300);
    assert_eq!(error.requested(), 201);
    let diagnostic = error.to_string();
    assert!(diagnostic.contains("limit 1000"));
    assert!(diagnostic.contains("data limit 700"));
    assert!(diagnostic.contains("used 500"));
    assert!(diagnostic.contains("control used 300"));
    assert!(diagnostic.contains("requested 201"));
    assert_eq!(session.control_used(), 300);

    session.try_reserve_control(200).unwrap();
    assert_eq!(session.control_used(), 500);
    assert_eq!(session.available(), 0);

    let control_error = session.try_reserve_control(1).unwrap_err();
    assert_eq!(control_error.used(), 500);
    assert_eq!(control_error.control_used(), 500);
    let data_error = session.try_reserve(1).unwrap_err();
    assert_eq!(data_error.used(), 500);
    assert_eq!(data_error.control_used(), 500);

    let overflow = session.try_reserve_control(usize::MAX).unwrap_err();
    assert_eq!(overflow.limit(), 1000);
    assert_eq!(overflow.data_limit(), 700);
    assert_eq!(overflow.used(), 500);
    assert_eq!(overflow.control_used(), 500);
    assert_eq!(overflow.requested(), usize::MAX);
}

#[test]
fn queue_budgets_reserve_atomically_and_release_all() {
    let mut budgets = QueueBudgets::from_config(&StreamConfig::default()).unwrap();
    assert_eq!(budgets.stream().limit(), STREAM_QUEUE_LIMIT);
    assert_eq!(
        budgets.session().data_limit(),
        SESSION_QUEUE_LIMIT - CONTROL_RESERVE_BYTES
    );
    assert_eq!(
        budgets.daemon().data_limit(),
        DAEMON_QUEUE_LIMIT - CONTROL_RESERVE_BYTES
    );

    budgets.try_reserve(4096).unwrap();
    assert_eq!(budgets.budget(QueueScope::Stream).used(), 4096);
    assert_eq!(budgets.budget(QueueScope::Session).used(), 4096);
    assert_eq!(budgets.budget(QueueScope::Daemon).used(), 4096);
    budgets.release(2048).unwrap();
    assert_eq!(budgets.stream().used(), 2048);
    budgets.release(2048).unwrap();
    assert_eq!(budgets.stream().used(), 0);

    budgets.try_reserve(1024).unwrap();
    budgets.release_all();
    assert_eq!(budgets.stream().used(), 0);
    assert_eq!(budgets.session().used(), 0);
    assert_eq!(budgets.daemon().used(), 0);

    let constrained = StreamConfig {
        stream_queue_limit: 4096,
        session_queue_limit: 2048,
        daemon_queue_limit: 8192,
        control_reserve: 0,
        ..StreamConfig::default()
    };
    let mut budgets = QueueBudgets::from_config(&constrained).unwrap();
    let error = budgets.try_reserve(3000).unwrap_err();
    assert_eq!(error.scope(), QueueScope::Session);
    assert_eq!(error.data_limit(), 2048);
    assert_eq!(budgets.stream().used(), 0);
    assert_eq!(budgets.session().used(), 0);
    assert_eq!(budgets.daemon().used(), 0);

    let daemon_limited = StreamConfig {
        stream_queue_limit: 8192,
        session_queue_limit: 8192,
        daemon_queue_limit: 2048,
        control_reserve: 0,
        ..StreamConfig::default()
    };
    let mut budgets = QueueBudgets::from_config(&daemon_limited).unwrap();
    let error = budgets.try_reserve(4096).unwrap_err();
    assert_eq!(error.scope(), QueueScope::Daemon);
    assert_eq!(budgets.stream().used(), 0);
    assert_eq!(budgets.session().used(), 0);
    assert_eq!(budgets.daemon().used(), 0);
}

#[test]
fn half_close_queues_fin_after_data_and_keeps_reverse_active() {
    let mut stream = HalfCloseState::new(EndpointRole::Connector);
    assert_eq!(stream.role(), EndpointRole::Connector);
    stream.enqueue_local_data(10).unwrap();
    let events = stream.on_local_eof().unwrap();
    assert!(events.is_empty());
    assert!(stream.local_eof_queued());
    assert!(!stream.local_fin_sent());
    assert_eq!(stream.queued_outbound_data(), 10);
    assert_eq!(
        stream.enqueue_local_data(1),
        Err(StreamStateError::LocalDataAfterEof)
    );

    let events = stream.on_local_data_sent(4).unwrap();
    assert!(events.is_empty());
    assert!(!stream.local_fin_sent());
    let events = stream.on_local_data_sent(6).unwrap();
    assert_eq!(events, vec![StreamEvent::SendFin]);
    assert!(stream.local_fin_sent());
    assert!(!stream.is_closed());

    assert_eq!(stream.on_remote_data(0), Err(StreamStateError::ZeroData));
    stream.on_remote_data(7).unwrap();
    assert!(!stream.remote_write_closed());

    let events = stream.on_remote_fin().unwrap();
    assert_eq!(events, vec![StreamEvent::SendFinAck]);
    assert!(stream.remote_fin_received());
    assert!(stream.remote_fin_ack_sent());
    assert!(stream.remote_write_closed());
    assert!(!stream.is_closed());
    assert_eq!(
        stream.on_remote_data(1),
        Err(StreamStateError::RemoteDataAfterFin)
    );

    let events = stream.on_fin_ack().unwrap();
    assert_eq!(events, vec![StreamEvent::Close]);
    assert!(stream.is_closed());
    assert_eq!(stream.termination(), Some(StreamTermination::Graceful));
    assert_eq!(stream.on_local_eof(), Err(StreamStateError::StreamClosed));
}

#[test]
fn remote_fin_first_keeps_local_direction_active() {
    let mut stream = HalfCloseState::new(EndpointRole::Listener);
    let events = stream.on_remote_fin().unwrap();
    assert_eq!(events, vec![StreamEvent::SendFinAck]);
    assert!(stream.remote_write_closed());
    assert!(!stream.is_closed());

    assert_eq!(stream.on_fin_ack(), Err(StreamStateError::UnexpectedFinAck));
    stream.enqueue_local_data(3).unwrap();
    let events = stream.on_local_eof().unwrap();
    assert!(events.is_empty());
    let events = stream.on_local_data_sent(3).unwrap();
    assert_eq!(events, vec![StreamEvent::SendFin]);
    assert!(!stream.is_closed());

    let events = stream.on_fin_ack().unwrap();
    assert_eq!(events, vec![StreamEvent::Close]);
    assert_eq!(stream.termination(), Some(StreamTermination::Graceful));
}

#[test]
fn duplicate_fin_and_fin_ack_are_idempotent() {
    let mut stream = HalfCloseState::new(EndpointRole::Connector);
    assert_eq!(stream.on_local_eof().unwrap(), vec![StreamEvent::SendFin]);
    assert_eq!(stream.on_local_eof().unwrap(), Vec::<StreamEvent>::new());
    assert_eq!(
        stream.on_remote_fin().unwrap(),
        vec![StreamEvent::SendFinAck]
    );
    assert_eq!(stream.on_remote_fin().unwrap(), Vec::<StreamEvent>::new());
    assert!(!stream.is_closed());
    assert_eq!(stream.on_fin_ack().unwrap(), vec![StreamEvent::Close]);

    let mut ack_dup = HalfCloseState::new(EndpointRole::Connector);
    assert_eq!(
        ack_dup.on_fin_ack(),
        Err(StreamStateError::UnexpectedFinAck)
    );
    assert_eq!(ack_dup.on_local_eof().unwrap(), vec![StreamEvent::SendFin]);
    assert_eq!(ack_dup.on_fin_ack().unwrap(), Vec::<StreamEvent>::new());
    assert!(ack_dup.local_fin_acked());
    assert_eq!(ack_dup.on_fin_ack().unwrap(), Vec::<StreamEvent>::new());
    assert!(!ack_dup.is_closed());
    assert_eq!(
        ack_dup.on_remote_fin().unwrap(),
        vec![StreamEvent::SendFinAck, StreamEvent::Close]
    );
    assert_eq!(ack_dup.termination(), Some(StreamTermination::Graceful));
}

#[test]
fn reset_and_errors_close_during_half_close() {
    let mut stream = HalfCloseState::new(EndpointRole::Listener);
    stream.enqueue_local_data(10).unwrap();
    assert!(stream.on_local_eof().unwrap().is_empty());
    assert_eq!(
        stream.on_remote_fin().unwrap(),
        vec![StreamEvent::SendFinAck]
    );
    assert!(!stream.is_closed());

    assert_eq!(stream.on_reset(), vec![StreamEvent::Reset]);
    assert!(stream.is_closed());
    assert_eq!(stream.termination(), Some(StreamTermination::Reset));
    assert_eq!(stream.queued_outbound_data(), 0);
    assert!(!stream.local_fin_sent());
    assert_eq!(stream.on_reset(), Vec::<StreamEvent>::new());
    assert_eq!(stream.on_local_eof(), Err(StreamStateError::StreamClosed));
    assert_eq!(
        stream.on_remote_data(1),
        Err(StreamStateError::StreamClosed)
    );
    assert_eq!(stream.on_fin_ack(), Err(StreamStateError::StreamClosed));

    let mut errored = HalfCloseState::new(EndpointRole::Connector);
    assert_eq!(errored.on_local_eof().unwrap(), vec![StreamEvent::SendFin]);
    assert_eq!(errored.on_error(), vec![StreamEvent::Reset]);
    assert_eq!(errored.termination(), Some(StreamTermination::IoError));
    assert!(errored.is_closed());

    let mut lost = HalfCloseState::new(EndpointRole::Connector);
    assert_eq!(lost.on_local_eof().unwrap(), vec![StreamEvent::SendFin]);
    assert_eq!(lost.on_remote_fin().unwrap(), vec![StreamEvent::SendFinAck]);
    assert_eq!(lost.on_session_loss(), vec![StreamEvent::SessionClosed]);
    assert_eq!(lost.termination(), Some(StreamTermination::SessionLost));
    assert!(lost.is_closed());
    assert_eq!(lost.on_session_loss(), Vec::<StreamEvent>::new());
}
