// SPDX-FileCopyrightText: 2026 mxcat contributors
// SPDX-License-Identifier: MPL-2.0

//! Commands, events, discovery, authorization policy, leases and session state.
//!
//! The public API stays free of CLI, Android and Matrix SDK types. The
//! deterministic reducer and state machine are implemented by the core stream.

#![forbid(unsafe_code)]
