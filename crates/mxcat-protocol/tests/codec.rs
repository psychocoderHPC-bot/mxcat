// SPDX-FileCopyrightText: 2026 mxcat contributors
// SPDX-License-Identifier: MPL-2.0

use mxcat_protocol::fixtures::{INVALID_FRAME_TRACE, VALID_FRAME_TRACE, parse_frame_trace};
use mxcat_protocol::{
    CloseCode, CreditWindow, Frame, FrameOpcode, INITIAL_RECEIVE_CREDIT_BYTES,
    MAX_DATA_FRAME_PAYLOAD_BYTES, NegotiatedLimits, ProtocolError, validate_data_credit,
    validate_data_payload_len, validate_window_update,
};

#[test]
fn t19_frame_trace_valid_roundtrip() {
    let entries = parse_frame_trace(VALID_FRAME_TRACE).expect("valid trace");
    assert!(entries.len() >= 14);
    let limits = NegotiatedLimits::default();
    for entry in entries {
        let frame = Frame::decode(&entry.bytes, &limits)
            .unwrap_or_else(|err| panic!("{}: {err}", entry.name));
        let encoded = frame
            .encode(&limits)
            .unwrap_or_else(|err| panic!("{}: {err}", entry.name));
        assert_eq!(encoded, entry.bytes, "{}", entry.name);
    }
}

#[test]
fn t19_frame_trace_invalid_rejected() {
    let entries = parse_frame_trace(INVALID_FRAME_TRACE).expect("invalid trace");
    assert!(entries.len() >= 18);
    let limits = NegotiatedLimits::default();
    for entry in entries {
        assert!(
            Frame::decode(&entry.bytes, &limits).is_err(),
            "{} unexpectedly decoded",
            entry.name
        );
    }
}

#[test]
fn t19_frame_roundtrip_all_opcodes_and_close_codes() {
    let limits = NegotiatedLimits::default();
    let frames = vec![
        Frame::Open {
            receive_credit: INITIAL_RECEIVE_CREDIT_BYTES,
        },
        Frame::OpenOk { receive_credit: 1 },
        Frame::OpenErr(CloseCode::Refused),
        Frame::Data(vec![0, 1, 0, 255]),
        Frame::Fin,
        Frame::Reset(CloseCode::Limit),
        Frame::FinAck,
        Frame::WindowUpdate { increment: 256 },
    ];
    for frame in &frames {
        let bytes = frame.encode(&limits).expect("encode");
        assert_eq!(Frame::decode(&bytes, &limits).expect("decode"), *frame);
        assert_eq!(frame.opcode().as_u8(), bytes[0]);
    }
    assert_eq!(
        Frame::Open {
            receive_credit: INITIAL_RECEIVE_CREDIT_BYTES
        }
        .encode(&limits)
        .expect("encode"),
        vec![1, 0, 1, 0, 0]
    );
    assert_eq!(
        Frame::OpenOk {
            receive_credit: INITIAL_RECEIVE_CREDIT_BYTES
        }
        .encode(&limits)
        .expect("encode"),
        vec![2, 0, 1, 0, 0]
    );
    assert_eq!(
        Frame::OpenErr(CloseCode::Timeout)
            .encode(&limits)
            .expect("encode"),
        vec![3, 0, 2]
    );
    assert_eq!(Frame::Fin.encode(&limits).expect("encode"), vec![5]);
    assert_eq!(Frame::FinAck.encode(&limits).expect("encode"), vec![7]);
    assert_eq!(
        Frame::WindowUpdate { increment: 256 }
            .encode(&limits)
            .expect("encode"),
        vec![8, 0, 0, 1, 0]
    );
    for (value, code, name) in [
        (1, CloseCode::Refused, "refused"),
        (2, CloseCode::Timeout, "timeout"),
        (3, CloseCode::Limit, "limit"),
        (4, CloseCode::Protocol, "protocol"),
        (5, CloseCode::LocalIo, "local I/O"),
    ] {
        assert_eq!(CloseCode::try_from(value), Ok(code));
        assert_eq!(code.as_u16(), value);
        assert_eq!(code.as_str(), name);
    }
    assert_eq!(FrameOpcode::try_from(1), Ok(FrameOpcode::Open));
    assert_eq!(FrameOpcode::try_from(8), Ok(FrameOpcode::WindowUpdate));
    assert_eq!(
        FrameOpcode::try_from(9),
        Err(ProtocolError::UnknownOpcode(9))
    );
}

#[test]
fn t13_t19_frame_data_1_16k_boundaries_embedded_zeros() {
    let limits = NegotiatedLimits::default();
    for len in [1usize, 2, 1024, MAX_DATA_FRAME_PAYLOAD_BYTES] {
        let payload: Vec<u8> = (0..len).map(|i| (i % 251) as u8).collect();
        let frame = Frame::Data(payload.clone());
        let bytes = frame.encode(&limits).expect("encode boundary");
        assert_eq!(bytes.len(), 1 + len);
        assert_eq!(bytes[0], 4);
        assert_eq!(Frame::decode(&bytes, &limits).expect("decode"), frame);
    }
    let embedded = vec![0u8, 0, 1, 0, 0xff, 0, 0x42];
    let bytes = Frame::Data(embedded.clone())
        .encode(&limits)
        .expect("encode zeros");
    assert_eq!(
        Frame::decode(&bytes, &limits).expect("decode zeros"),
        Frame::Data(embedded)
    );

    let over = vec![0x41u8; MAX_DATA_FRAME_PAYLOAD_BYTES + 1];
    assert!(matches!(
        Frame::Data(over.clone()).encode(&limits),
        Err(ProtocolError::DataExceedsLimit {
            len,
            max
        }) if len == MAX_DATA_FRAME_PAYLOAD_BYTES + 1 && max == MAX_DATA_FRAME_PAYLOAD_BYTES
    ));
    let mut wire = vec![4u8];
    wire.extend_from_slice(&over);
    assert!(matches!(
        Frame::decode(&wire, &limits),
        Err(ProtocolError::DataExceedsLimit { .. })
    ));

    // Negotiated adapter limit below the absolute ceiling.
    let small = NegotiatedLimits::new(1024).expect("valid limit");
    let ok = vec![1u8; 1024];
    let ok_frame = Frame::Data(ok.clone());
    let ok_wire = ok_frame.encode(&small).expect("1024 fits");
    assert_eq!(Frame::decode(&ok_wire, &small).expect("decode"), ok_frame);
    let too_big = vec![1u8; 1025];
    assert!(matches!(
        Frame::Data(too_big.clone()).encode(&small),
        Err(ProtocolError::DataExceedsLimit {
            len: 1025,
            max: 1024
        })
    ));
    let mut too_big_wire = vec![4u8];
    too_big_wire.extend_from_slice(&too_big);
    assert!(matches!(
        Frame::decode(&too_big_wire, &small),
        Err(ProtocolError::DataExceedsLimit {
            len: 1025,
            max: 1024
        })
    ));
    assert_eq!(
        NegotiatedLimits::new(0),
        Err(ProtocolError::InvalidNegotiatedLimit(0))
    );
    assert_eq!(
        NegotiatedLimits::new(MAX_DATA_FRAME_PAYLOAD_BYTES + 1),
        Err(ProtocolError::InvalidNegotiatedLimit(
            MAX_DATA_FRAME_PAYLOAD_BYTES + 1
        ))
    );
}

#[test]
fn c05_t19_frame_open_credit_and_refusal_codes() {
    let limits = NegotiatedLimits::default();
    assert_eq!(
        Frame::decode(&[1, 0, 0, 0, 0], &limits),
        Err(ProtocolError::ZeroCredit)
    );
    assert_eq!(
        Frame::decode(&[2, 0, 0, 0, 0], &limits),
        Err(ProtocolError::ZeroCredit)
    );
    assert!(matches!(
        Frame::Open { receive_credit: 0 }.encode(&limits),
        Err(ProtocolError::ZeroCredit)
    ));
    assert!(matches!(
        Frame::OpenOk { receive_credit: 0 }.encode(&limits),
        Err(ProtocolError::ZeroCredit)
    ));
    // Refusal before any stream allocation uses stable bounded codes only.
    for code in [
        CloseCode::Refused,
        CloseCode::Timeout,
        CloseCode::Limit,
        CloseCode::Protocol,
        CloseCode::LocalIo,
    ] {
        let wire = Frame::OpenErr(code).encode(&limits).expect("encode");
        assert_eq!(wire.len(), 3);
        assert_eq!(Frame::decode(&wire, &limits), Ok(Frame::OpenErr(code)));
    }
}

#[test]
fn t19_frame_rejects_empty_unknown_malformed_zero_and_bad_codes() {
    let limits = NegotiatedLimits::default();
    assert_eq!(Frame::decode(&[], &limits), Err(ProtocolError::EmptyFrame));
    for opcode in [0u8, 9, 10, 255] {
        assert_eq!(
            Frame::decode(&[opcode], &limits),
            Err(ProtocolError::UnknownOpcode(opcode))
        );
    }
    let wrong_lengths: &[&[u8]] = &[
        &[1, 0, 1, 0],
        &[1, 0, 1, 0, 0, 0],
        &[2, 0, 1, 0],
        &[2, 0, 1, 0, 0, 0],
        &[3, 0],
        &[3, 0, 1, 0],
        &[5, 0],
        &[6, 0],
        &[6, 0, 1, 0],
        &[7, 0],
        &[8, 0, 1, 0],
        &[8, 0, 1, 0, 0, 0],
    ];
    for wire in wrong_lengths {
        assert_eq!(
            Frame::decode(wire, &limits),
            Err(ProtocolError::InvalidFrameLength),
            "{wire:?}"
        );
    }
    assert_eq!(Frame::decode(&[4], &limits), Err(ProtocolError::EmptyData));
    assert!(matches!(
        Frame::Data(Vec::new()).encode(&limits),
        Err(ProtocolError::EmptyData)
    ));
    assert_eq!(
        Frame::decode(&[8, 0, 0, 0, 0], &limits),
        Err(ProtocolError::ZeroWindowUpdate)
    );
    assert!(matches!(
        Frame::WindowUpdate { increment: 0 }.encode(&limits),
        Err(ProtocolError::ZeroWindowUpdate)
    ));
    assert_eq!(
        Frame::decode(&[3, 0, 0], &limits),
        Err(ProtocolError::UnknownCloseCode(0))
    );
    assert_eq!(
        Frame::decode(&[3, 0, 6], &limits),
        Err(ProtocolError::UnknownCloseCode(6))
    );
    assert_eq!(
        Frame::decode(&[6, 0xff, 0xff], &limits),
        Err(ProtocolError::UnknownCloseCode(0xffff))
    );
    assert_eq!(
        Frame::decode(&[8, 0, 0, 0, 0], &limits),
        Err(ProtocolError::ZeroWindowUpdate)
    );
}

#[test]
fn t19_credit_overflow_zero_increment_and_data_beyond_credit() {
    assert_eq!(CreditWindow::new(0), Err(ProtocolError::ZeroCredit));
    let standard = CreditWindow::standard();
    assert_eq!(standard.remaining(), 64 * 1024);
    assert_eq!(standard.remaining(), INITIAL_RECEIVE_CREDIT_BYTES);

    let mut window = CreditWindow::new(10).expect("window");
    window.consume_data(10).expect("exact consumption");
    assert_eq!(window.remaining(), 0);
    assert_eq!(
        window.consume_data(1),
        Err(ProtocolError::InsufficientCredit)
    );
    assert_eq!(window.consume_data(0), Err(ProtocolError::EmptyData));
    assert_eq!(
        window.apply_window_update(0),
        Err(ProtocolError::ZeroWindowUpdate)
    );
    window.apply_window_update(u32::MAX).expect("fills u32");
    assert_eq!(window.remaining(), u32::MAX);
    assert_eq!(
        window.apply_window_update(1),
        Err(ProtocolError::CreditOverflow)
    );

    let mut overflow = CreditWindow::new(5).expect("window");
    assert_eq!(
        overflow.apply_window_update(u32::MAX),
        Err(ProtocolError::CreditOverflow)
    );
    assert_eq!(overflow.remaining(), 5);

    assert_eq!(
        validate_window_update(0, 0),
        Err(ProtocolError::ZeroWindowUpdate)
    );
    assert_eq!(
        validate_window_update(u32::MAX, 1),
        Err(ProtocolError::CreditOverflow)
    );
    assert_eq!(validate_window_update(u32::MAX - 1, 1), Ok(u32::MAX));
    assert_eq!(validate_data_credit(5, 5), Ok(0));
    assert_eq!(
        validate_data_credit(5, 6),
        Err(ProtocolError::InsufficientCredit)
    );
    assert_eq!(validate_data_credit(5, 0), Err(ProtocolError::EmptyData));
    assert_eq!(
        validate_data_credit(5, usize::MAX),
        Err(ProtocolError::InsufficientCredit)
    );

    assert!(validate_data_payload_len(1, MAX_DATA_FRAME_PAYLOAD_BYTES).is_ok());
    assert!(
        validate_data_payload_len(MAX_DATA_FRAME_PAYLOAD_BYTES, MAX_DATA_FRAME_PAYLOAD_BYTES)
            .is_ok()
    );
    assert!(matches!(
        validate_data_payload_len(
            MAX_DATA_FRAME_PAYLOAD_BYTES + 1,
            MAX_DATA_FRAME_PAYLOAD_BYTES
        ),
        Err(ProtocolError::DataExceedsLimit { .. })
    ));
    assert_eq!(
        validate_data_payload_len(1, 0),
        Err(ProtocolError::InvalidNegotiatedLimit(0))
    );
}

#[test]
fn t19_codec_malformed_inputs_never_panic() {
    let limits = NegotiatedLimits::default();
    let small = NegotiatedLimits::new(4).expect("limit");
    for opcode in 0..=255u8 {
        for len in 0..=8usize {
            for fill in [0u8, 1, 0x7f, 0xff] {
                let mut bytes = vec![fill; len];
                if !bytes.is_empty() {
                    bytes[0] = opcode;
                }
                let _ = Frame::decode(&bytes, &limits);
                let _ = Frame::decode(&bytes, &small);
            }
        }
    }
    for len in 0..=64usize {
        let zeros = vec![0u8; len];
        let ones = vec![0xffu8; len];
        let _ = Frame::decode(&zeros, &limits);
        let _ = Frame::decode(&ones, &limits);
    }
}
