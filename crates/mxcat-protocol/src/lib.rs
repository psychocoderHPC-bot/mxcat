// SPDX-FileCopyrightText: 2026 mxcat contributors
// SPDX-License-Identifier: MPL-2.0

//! Versioned mxcat protocol types, wire codec, validation and fixtures.
//!
//! This crate has no network dependencies. Message types and codec
//! implementation arrive with the protocol stream.

#![forbid(unsafe_code)]

/// Wire protocol version implemented by this workspace.
pub const PROTOCOL_VERSION: u16 = 1;

#[cfg(test)]
mod tests {
    use super::PROTOCOL_VERSION;

    #[test]
    fn protocol_version_is_v1() {
        assert_eq!(PROTOCOL_VERSION, 1);
    }
}
