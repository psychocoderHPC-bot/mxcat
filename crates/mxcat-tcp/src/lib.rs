// SPDX-FileCopyrightText: 2026 mxcat contributors
// SPDX-License-Identifier: MPL-2.0

//! TCP endpoint adapter: endpoint parsing, interface selection, source checks,
//! listener-side DNS pinning and canonical local socket construction.
//!
//! Authorization-gated dialing, frame forwarding, half-close and credit flow
//! control belong to the TCP stream stage. This crate currently exposes the
//! validated endpoint, pin and local bind types that stage consumes.

#![forbid(unsafe_code)]

pub mod endpoint;
pub mod policy;

pub use endpoint::{
    EndpointSelectors, TcpError, TcpErrorCode, TcpResult, normalize_ip, parse_allow_from,
    parse_bind_endpoint, parse_port_value, parse_target_endpoint, resolve_connect_bind,
    resolve_listen_target,
};
pub use policy::{
    BoundAddressStatus, BoundTcpListener, DEFAULT_TARGET_CONNECT_BUDGET, EffectiveBind,
    InterfaceLookup, LAN_SHARING_WARNING, ListenerTargetPin, LocalTargetDetail, OsInterfaceLookup,
    OsTargetResolver, PinnedConnectPlan, PinnedTarget, SourceDecision, SourcePolicy,
    TargetPinConfig, TargetResolver, bind_tcp_listener, canonical_socket_addr, prepare_bind,
    resolve_interface_v4,
};
