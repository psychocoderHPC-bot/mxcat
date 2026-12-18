// SPDX-FileCopyrightText: 2026 mxcat contributors
// SPDX-License-Identifier: MPL-2.0

#![no_main]

use libfuzzer_sys::fuzz_target;
use mxcat_protocol::{Frame, NegotiatedLimits};

// Exercises the untrusted DataChannel frame decoder and its canonical
// re-encoding invariant. The crate rejects malformed lengths and oversized
// DATA frames before copying the payload, so arbitrary input stays bounded.
fuzz_target!(|data: &[u8]| {
    let limits = NegotiatedLimits::default();
    if let Ok(frame) = Frame::decode(data, &limits) {
        let encoded = frame.encode(&limits).expect("decoded frame must encode");
        assert_eq!(encoded, data, "decoded frame must re-encode canonically");
    }
});
