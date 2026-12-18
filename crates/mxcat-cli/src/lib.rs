// SPDX-FileCopyrightText: 2026 mxcat contributors
// SPDX-License-Identifier: MPL-2.0

//! CLI library facade for the `mxcat` binary.
//!
//! This crate currently owns the clap command model (`args`) and its
//! validation/normalization into typed invocation values (`cli`). IPC client
//! wiring, configuration/env resolution, rendering and daemon dispatch arrive
//! in later slices.

#![forbid(unsafe_code)]

pub mod args;
pub mod cli;

/// Installed binary name.
pub const BINARY_NAME: &str = "mxcat";

pub use args::Cli;
pub use cli::{
    Action, ApproverAction, BindSpec, CliError, ConnectJob, DiscoverSpec, DurationMs, IceFamily,
    IcePolicy, ListenerJob, ListenerMode, LogConfig, LogLevel, LoginSpec, ParseError,
    ParsedInvocation, ServiceName, Shell, SourcePrefix, StopSelector, StunEndpoint, StunHost,
    StunScheme, TargetEndpoint, TargetHost, TurnMode, normalize, parse_invocation_from,
};
