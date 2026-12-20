// SPDX-FileCopyrightText: 2026 mxcat contributors
// SPDX-License-Identifier: MPL-2.0

//! TCP endpoint adapter: endpoint parsing, interface selection, source checks,
//! listener-side DNS pinning, canonical local socket construction and
//! authorization-gated target dialing.
//!
//! The stream stage adds bidirectional TCP-to-frame forwarding with credit
//! flow control, half-close handling and cancellation-aware teardown. The
//! session stage integrates the forwarder with a local connector listener,
//! incoming listener stream handling, authorization rechecks, limits, source
//! policy and bounded frame-queue stream transports.

#![forbid(unsafe_code)]

pub mod budget;
pub mod dial;
pub mod endpoint;
pub mod forward;
pub mod memory;
pub mod policy;
pub mod session;
pub mod stream_state;
pub mod transport;

pub use budget::{
    DaemonQueueBudget, DirectionQueueBudget, DirectionReservation, SessionBudgetGuard,
    SessionQueueBudget,
};
pub use dial::{
    DialContext, DialError, OPEN_ERR_LIMIT, OPEN_ERR_LOCAL_IO, OPEN_ERR_PROTOCOL, OPEN_ERR_REFUSED,
    OPEN_ERR_TIMEOUT, OpenErrCode, dial_pinned_target, dial_pinned_target_at,
};
pub use endpoint::{
    EndpointSelectors, TcpError, TcpErrorCode, TcpResult, normalize_ip, parse_allow_from,
    parse_bind_endpoint, parse_port_value, parse_target_endpoint, resolve_connect_bind,
    resolve_listen_target,
};
pub use forward::{
    ForwardError, forward_tcp_stream, forward_tcp_stream_with_send_window,
    forward_tcp_stream_with_send_window_and_expiry,
    forward_tcp_stream_with_send_window_and_expiry_and_budget,
};
pub use memory::MemoryTransport;
pub use policy::{
    BoundAddressStatus, BoundTcpListener, DEFAULT_TARGET_CONNECT_BUDGET, EffectiveBind,
    InterfaceLookup, LAN_SHARING_WARNING, ListenerTargetPin, LocalTargetDetail, OsInterfaceLookup,
    OsTargetResolver, PinnedConnectPlan, PinnedTarget, SourceDecision, SourcePolicy,
    TargetPinConfig, TargetResolver, bind_tcp_listener, canonical_socket_addr, prepare_bind,
    resolve_interface_v4, validate_source_policy,
};
pub use session::{
    ConnectorListener, ConnectorOptions, ConnectorSession, DEFAULT_MONITOR_INTERVAL,
    DEFAULT_OPEN_DEADLINE, ListenerSession, SessionConfig, SessionError, SessionExpiry,
    SessionStopReason,
};
pub use stream_state::{
    CONTROL_RESERVE_BYTES, DAEMON_QUEUE_LIMIT, EndpointRole, FlowWindow, HIGH_WATER_DENOMINATOR,
    HIGH_WATER_NUMERATOR, HalfCloseState, INITIAL_RECEIVE_WINDOW, LOW_WATER_DENOMINATOR,
    LOW_WATER_NUMERATOR, MAX_DATA_PAYLOAD, MAX_STREAMS_PER_SESSION, QueueBudget, QueueBudgets,
    QueueLimitError, QueueScope, SESSION_QUEUE_LIMIT, STREAM_QUEUE_LIMIT, StreamConfig,
    StreamEvent, StreamStateError, StreamTermination, chunk_data, high_water, low_water,
    max_chunk_len,
};
pub use transport::{
    BoxFuture, DEFAULT_FRAME_QUEUE_CAPACITY, DEFAULT_INCOMING_CHANNEL_CAPACITY, MAX_STREAM_ID,
    MAX_TRACKED_STREAM_IDS, STREAM_LABEL_PREFIX, StreamChannel, StreamTransport, TransportError,
    parse_stream_label, stream_label,
};
