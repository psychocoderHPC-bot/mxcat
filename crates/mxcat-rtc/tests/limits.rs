// SPDX-FileCopyrightText: 2026 mxcat contributors
// SPDX-License-Identifier: MPL-2.0

use mxcat_rtc::{
    CONTROL_LABEL, ChannelConfig, ChannelError, ChannelKind, ConfigError, CreditConfig,
    STREAM_LABEL_PREFIX, SessionLimits, control_label, parse_channel_label, stream_label,
};

#[test]
fn initial_limits_match_design_defaults() {
    let limits = SessionLimits::default();
    limits.validate().unwrap();
    assert_eq!(limits.max_open_streams, 32);
    assert_eq!(limits.per_stream_queue_bytes, 256 * 1024);
    assert_eq!(limits.per_session_queue_bytes, 8 * 1024 * 1024);
    assert_eq!(limits.per_daemon_queue_bytes, 64 * 1024 * 1024);
    assert_eq!(limits.control_reserved_bytes, 64 * 1024);
    assert_eq!(limits.send_buffer_limit_bytes, 128 * 1024);
    assert_eq!(limits.receive_queue_bytes, 256 * 1024);
    assert_eq!(limits.max_frame_bytes, 16 * 1024);
    assert_eq!(mxcat_rtc::DEFAULT_MAX_FRAME_BYTES, 16 * 1024);
    assert_eq!(limits.credit.initial_receive_credit, 64 * 1024);
    assert_eq!(limits.credit.max_receive_credit, 256 * 1024);
    assert_eq!(limits.sctp_receive_buffer_bytes, 1024 * 1024);
    assert_eq!(limits.max_early_candidates, 64);

    let stream = limits.stream_channel_config();
    assert_eq!(stream.send_buffer_limit_bytes, 128 * 1024);
    assert_eq!(stream.outbound_queue_bytes, 256 * 1024);
    assert_eq!(stream.receive_queue_bytes, 256 * 1024);

    let control = limits.control_channel_config();
    assert_eq!(control.outbound_queue_bytes, 64 * 1024);
    control.validate().unwrap();
}

#[test]
fn zero_send_buffer_limit_is_rejected() {
    let limits = SessionLimits {
        send_buffer_limit_bytes: 0,
        ..SessionLimits::default()
    };
    assert_eq!(limits.validate(), Err(ConfigError::ZeroSendBufferLimit));

    let config = ChannelConfig {
        send_buffer_limit_bytes: 0,
        ..ChannelConfig::default()
    };
    assert_eq!(config.validate(), Err(ConfigError::ZeroSendBufferLimit));
}

#[test]
fn queue_and_credit_limits_are_validated() {
    let config = ChannelConfig {
        outbound_queue_frames: 0,
        ..ChannelConfig::default()
    };
    assert_eq!(config.validate(), Err(ConfigError::ZeroOutboundQueueFrames));

    let config = ChannelConfig {
        outbound_queue_bytes: 0,
        outbound_queue_frames: 1,
        max_frame_bytes: 0,
        ..ChannelConfig::default()
    };
    assert_eq!(config.validate(), Err(ConfigError::ZeroOutboundQueueBytes));

    let config = ChannelConfig {
        receive_queue_frames: 0,
        ..ChannelConfig::default()
    };
    assert_eq!(config.validate(), Err(ConfigError::ZeroReceiveQueueFrames));

    let config = ChannelConfig {
        receive_queue_bytes: 0,
        max_frame_bytes: 0,
        ..ChannelConfig::default()
    };
    assert_eq!(config.validate(), Err(ConfigError::ZeroReceiveQueueBytes));

    let config = ChannelConfig {
        max_frame_bytes: 0,
        ..ChannelConfig::default()
    };
    assert_eq!(config.validate(), Err(ConfigError::ZeroMaxFrameBytes));

    let config = ChannelConfig {
        max_frame_bytes: 300 * 1024,
        outbound_queue_bytes: 256 * 1024,
        ..ChannelConfig::default()
    };
    assert!(matches!(
        config.validate(),
        Err(ConfigError::FrameExceedsOutboundQueue { .. })
    ));

    let config = ChannelConfig {
        receive_queue_bytes: 1024,
        max_frame_bytes: 512,
        credit: CreditConfig {
            initial_receive_credit: 512,
            max_receive_credit: 2048,
        },
        ..ChannelConfig::default()
    };
    assert!(matches!(
        config.validate(),
        Err(ConfigError::CreditExceedsReceiveQueue { .. })
    ));

    let config = ChannelConfig {
        credit: CreditConfig {
            initial_receive_credit: 0,
            max_receive_credit: 1024,
        },
        ..ChannelConfig::default()
    };
    assert_eq!(config.validate(), Err(ConfigError::ZeroInitialCredit));

    let config = ChannelConfig {
        credit: CreditConfig {
            initial_receive_credit: 2048,
            max_receive_credit: 1024,
        },
        ..ChannelConfig::default()
    };
    assert_eq!(config.validate(), Err(ConfigError::InitialCreditExceedsMax));
}

#[test]
fn session_cross_field_limits_are_validated() {
    let limits = SessionLimits {
        max_open_streams: 0,
        ..SessionLimits::default()
    };
    assert_eq!(limits.validate(), Err(ConfigError::ZeroMaxOpenStreams));

    let limits = SessionLimits {
        per_stream_queue_bytes: 0,
        ..SessionLimits::default()
    };
    assert_eq!(limits.validate(), Err(ConfigError::ZeroPerStreamQueueBytes));

    let limits = SessionLimits {
        per_stream_queue_bytes: 256 * 1024,
        per_session_queue_bytes: 128 * 1024,
        ..SessionLimits::default()
    };
    assert_eq!(limits.validate(), Err(ConfigError::PerStreamExceedsSession));

    let limits = SessionLimits {
        per_stream_queue_bytes: 128 * 1024,
        receive_queue_bytes: 256 * 1024,
        per_session_queue_bytes: 256 * 1024,
        ..SessionLimits::default()
    };
    assert_eq!(limits.validate(), Err(ConfigError::PerStreamExceedsSession));

    let limits = SessionLimits {
        per_session_queue_bytes: 65 * 1024 * 1024,
        ..SessionLimits::default()
    };
    assert_eq!(limits.validate(), Err(ConfigError::SessionExceedsDaemon));

    let limits = SessionLimits {
        control_reserved_bytes: 0,
        ..SessionLimits::default()
    };
    assert_eq!(limits.validate(), Err(ConfigError::ZeroControlReserve));

    let limits = SessionLimits {
        max_early_candidates: 0,
        ..SessionLimits::default()
    };
    assert_eq!(limits.validate(), Err(ConfigError::ZeroMaxEarlyCandidates));

    let limits = SessionLimits {
        signaling_queue_capacity: 0,
        ..SessionLimits::default()
    };
    assert_eq!(
        limits.validate(),
        Err(ConfigError::ZeroSignalingQueueCapacity)
    );

    let limits = SessionLimits {
        incoming_channel_queue_capacity: 0,
        ..SessionLimits::default()
    };
    assert_eq!(
        limits.validate(),
        Err(ConfigError::ZeroIncomingChannelQueueCapacity)
    );

    let limits = SessionLimits {
        sctp_receive_buffer_bytes: 1499,
        ..SessionLimits::default()
    };
    assert_eq!(
        limits.validate(),
        Err(ConfigError::SctpReceiveBufferTooSmall)
    );

    let limits = SessionLimits {
        control_reserved_bytes: 65 * 1024 * 1024,
        ..SessionLimits::default()
    };
    assert_eq!(
        limits.validate(),
        Err(ConfigError::ControlReserveExceedsDaemon)
    );
}

#[test]
fn semaphore_limit_bounds_are_validated() {
    let max = usize::MAX >> 3;
    let accepted = ChannelConfig {
        outbound_queue_frames: max,
        receive_queue_frames: max,
        ..ChannelConfig::default()
    };
    assert_eq!(accepted.validate(), Ok(()));

    let over = max + 1;
    let configs = [
        ChannelConfig {
            outbound_queue_frames: over,
            ..ChannelConfig::default()
        },
        ChannelConfig {
            receive_queue_frames: over,
            ..ChannelConfig::default()
        },
        ChannelConfig {
            outbound_queue_bytes: over,
            ..ChannelConfig::default()
        },
        ChannelConfig {
            receive_queue_bytes: over,
            ..ChannelConfig::default()
        },
        ChannelConfig {
            max_frame_bytes: over,
            outbound_queue_bytes: over,
            receive_queue_bytes: over,
            ..ChannelConfig::default()
        },
    ];
    for config in configs {
        assert_eq!(
            config.validate(),
            Err(ConfigError::LimitTooLarge),
            "over-limit config must be rejected: {config:?}"
        );
    }

    let limits = SessionLimits {
        outbound_queue_frames: over,
        ..SessionLimits::default()
    };
    assert_eq!(limits.validate(), Err(ConfigError::LimitTooLarge));
}

#[test]
fn session_queue_capacities_are_bounded_by_semaphore_limit() {
    let max = usize::MAX >> 3;
    let accepted = SessionLimits {
        signaling_queue_capacity: max,
        incoming_channel_queue_capacity: max,
        ..SessionLimits::default()
    };
    assert_eq!(accepted.validate(), Ok(()));

    let over = SessionLimits {
        signaling_queue_capacity: max + 1,
        ..SessionLimits::default()
    };
    assert_eq!(over.validate(), Err(ConfigError::LimitTooLarge));

    let over = SessionLimits {
        incoming_channel_queue_capacity: max + 1,
        ..SessionLimits::default()
    };
    assert_eq!(over.validate(), Err(ConfigError::LimitTooLarge));

    let signaling_max = SessionLimits {
        signaling_queue_capacity: usize::MAX,
        ..SessionLimits::default()
    };
    assert_eq!(signaling_max.validate(), Err(ConfigError::LimitTooLarge));

    let incoming_max = SessionLimits {
        incoming_channel_queue_capacity: usize::MAX,
        ..SessionLimits::default()
    };
    assert_eq!(incoming_max.validate(), Err(ConfigError::LimitTooLarge));
}

#[test]
fn control_and_stream_labels_are_strict() {
    assert_eq!(CONTROL_LABEL, "mxcat.v1.control");
    assert_eq!(control_label(), "mxcat.v1.control");
    assert_eq!(STREAM_LABEL_PREFIX, "mxcat.v1.tcp.");
    assert_eq!(stream_label(7), "mxcat.v1.tcp.7");

    assert_eq!(
        parse_channel_label("mxcat.v1.control"),
        Some(ChannelKind::Control)
    );
    assert_eq!(
        parse_channel_label("mxcat.v1.tcp.7"),
        Some(ChannelKind::Stream { id: 7 })
    );
    assert_eq!(ChannelKind::Stream { id: 7 }.label(), "mxcat.v1.tcp.7");
    assert_eq!(mxcat_rtc::MAX_STREAM_ID, 4096);
    assert_eq!(
        parse_channel_label(&stream_label(4096)),
        Some(ChannelKind::Stream { id: 4096 })
    );

    for invalid in [
        "",
        "mxcat.v1.tcp.",
        "mxcat.v1.tcp.0",
        "mxcat.v1.tcp.07",
        "mxcat.v1.tcp.-1",
        "mxcat.v1.tcp.+1",
        "mxcat.v1.tcp.7.extra",
        "mxcat.v1.other",
        "mxcat.v1.control.2",
        "mxcat.v1.tcp.4097",
        "mxcat.v1.tcp.5000",
        "mxcat.v1.tcp.18446744073709551616",
    ] {
        assert_eq!(parse_channel_label(invalid), None, "{invalid:?}");
    }
}

#[test]
fn channel_errors_are_stable() {
    assert!(ChannelError::Closed.to_string().contains("closed"));
    assert!(
        ChannelError::FrameTooLarge { size: 20, max: 16 }
            .to_string()
            .contains("exceeds maximum")
    );
    assert!(ChannelError::EmptyFrame.to_string().contains("empty"));
}
