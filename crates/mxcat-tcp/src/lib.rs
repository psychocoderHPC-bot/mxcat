// SPDX-FileCopyrightText: 2026 mxcat contributors
// SPDX-License-Identifier: MPL-2.0

//! TCP endpoint adapter: endpoint parsing, interface selection, source checks,
//! listener-side DNS and TCP dialing, half-close and bounded forwarding.
//!
//! Implementation arrives with the TCP endpoint stream.

#![forbid(unsafe_code)]
