// SPDX-FileCopyrightText: 2026 mxcat contributors
// SPDX-License-Identifier: MPL-2.0

#![no_main]

use libfuzzer_sys::fuzz_target;
use mxcat_protocol::Message;

// Exercises bounded JSON parsing and explicit validation for service messages,
// plus the round-trip invariant for every accepted message. Inputs over the
// protocol control-payload limit are rejected before JSON allocation.
fuzz_target!(|data: &[u8]| {
    if let Ok(message) = Message::from_json_bytes(data) {
        let encoded = message
            .to_json_bytes()
            .expect("decoded message must encode");
        let decoded = Message::from_json_bytes(&encoded).expect("encoded message must decode");
        assert_eq!(decoded, message);
    }
});
