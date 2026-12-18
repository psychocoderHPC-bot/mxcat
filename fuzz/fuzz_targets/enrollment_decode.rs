// SPDX-FileCopyrightText: 2026 mxcat contributors
// SPDX-License-Identifier: MPL-2.0

#![no_main]

use libfuzzer_sys::fuzz_target;
use mxcat_protocol::EnrollmentMessage;

// Exercises bounded JSON parsing and explicit validation for enrollment
// messages, plus the round-trip invariant for every accepted message.
fuzz_target!(|data: &[u8]| {
    if let Ok(message) = EnrollmentMessage::from_json_bytes(data) {
        let encoded = message
            .to_json_bytes()
            .expect("decoded enrollment message must encode");
        let decoded = EnrollmentMessage::from_json_bytes(&encoded)
            .expect("encoded enrollment message must decode");
        assert_eq!(decoded, message);
    }
});
