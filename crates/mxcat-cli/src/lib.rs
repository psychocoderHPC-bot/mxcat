// SPDX-FileCopyrightText: 2026 mxcat contributors
// SPDX-License-Identifier: MPL-2.0

//! CLI library facade for the `mxcat` binary: IPC client, daemon entry point
//! and human and JSON rendering.
//!
//! Command parsing and rendering arrive with the CLI stream.

#![forbid(unsafe_code)]

/// Installed binary name.
pub const BINARY_NAME: &str = "mxcat";
