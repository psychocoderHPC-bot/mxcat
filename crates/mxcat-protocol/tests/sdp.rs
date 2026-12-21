// SPDX-FileCopyrightText: 2026 mxcat contributors
// SPDX-License-Identifier: MPL-2.0

mod common;

use common::*;
use mxcat_protocol::{
    DtlsFingerprint, DurationMs, FingerprintAlgorithm, FingerprintHash, MAX_CONTROL_PAYLOAD_BYTES,
    MAX_DEVICE_ID_BYTES, MAX_DTLS_FINGERPRINTS, MAX_INLINE_SDP_BYTES, MAX_SDP_BYTES,
    MAX_SDP_FRAGMENT_BYTES, MAX_SDP_FRAGMENTS, MAX_SERVICE_NAME_LEN, MAX_TTL_MS, Message,
    MessageKind, ProtocolError, SdpFragment, SdpReassembler, SdpText, SessionId, Sha256Digest,
    TimestampMs, TransferId, decode_sdp_fragments, encode_sdp_fragments, fragment_sdp,
    reassemble_sdp,
};

fn assert_fragments_fit_rtc_messages(fragments: &[SdpFragment]) {
    let sha384 = vec!["CD"; 48].join(":");
    let fingerprint =
        DtlsFingerprint::new(FingerprintAlgorithm::Sha384, &sha384).expect("sha384 fingerprint");
    for kind in [MessageKind::RtcOffer, MessageKind::RtcAnswer] {
        for fragment in fragments {
            let mut msg = message(kind);
            msg.to = device(&"A".repeat(MAX_DEVICE_ID_BYTES));
            msg.service = Some(service(&"a".repeat(MAX_SERVICE_NAME_LEN)));
            msg.session = Some(session_id());
            msg.attempt = Some(attempt_id());
            msg.sent_ms = TimestampMs::from_millis(u64::MAX);
            msg.ttl_ms = DurationMs::from_millis(MAX_TTL_MS);
            msg.sdp_fragment = Some(fragment.clone());
            msg.dtls_fingerprints = Some(vec![fingerprint.clone(); MAX_DTLS_FINGERPRINTS]);
            let bytes = msg.to_json_bytes().expect("fragment message encodes");
            assert!(
                bytes.len() <= MAX_CONTROL_PAYLOAD_BYTES,
                "{} fragment {} is {} bytes",
                kind.as_str(),
                fragment.part_index(),
                bytes.len()
            );
            let decoded = Message::from_json_bytes(&bytes).expect("fragment message decodes");
            assert_eq!(decoded, msg);
        }
    }
}

fn fragment_json(part_count: u8, part_index: u8, data: &str) -> String {
    let digest = Sha256Digest::of(data);
    format!(
        r#"{{"transfer_id":"{TRANSFER_ID}","part_count":{part_count},"part_index":{part_index},"data":{data},"sha256":"{digest}"}}"#,
        data = serde_json::to_string(data).expect("json string")
    )
}

#[test]
fn t19_sdp_text_boundaries_and_character_validation() {
    assert!(SdpText::new("A").is_ok());
    let inline = SdpText::new("A".repeat(MAX_INLINE_SDP_BYTES)).expect("inline max");
    assert!(!inline.needs_fragmentation());
    let split = SdpText::new("A".repeat(MAX_INLINE_SDP_BYTES + 1)).expect("above inline");
    assert!(split.needs_fragmentation());
    let escaped_inline =
        SdpText::new("\n".repeat(MAX_INLINE_SDP_BYTES)).expect("escaped inline max");
    assert!(escaped_inline.needs_fragmentation());
    let max = SdpText::new("A".repeat(MAX_SDP_BYTES)).expect("total max");
    assert_eq!(max.len(), 64 * 1024);
    assert!(matches!(
        SdpText::new("A".repeat(MAX_SDP_BYTES + 1)),
        Err(ProtocolError::Oversized { what: "SDP", .. })
    ));
    for bad in ["", "v=0\0", "v=0\x01", "v=0\u{007f}", "v=0é"] {
        assert!(SdpText::new(bad).is_err(), "{bad:?}");
    }
    assert!(SdpText::new("v=0\r\nx=1\tvalue\n").is_ok());
    assert_eq!(SdpText::new("hello").expect("sdp").to_string(), "hello");
}

#[test]
fn t19_sdp_fragment_boundaries() {
    let one =
        fragment_sdp(transfer_id(), &SdpText::new("v=0\r\n").expect("sdp")).expect("fragments");
    assert_eq!(one.len(), 1);
    assert_eq!(one[0].part_count(), 1);
    assert_eq!(one[0].part_index(), 0);
    assert_eq!(one[0].transfer_id(), &transfer_id());

    let twelve = SdpText::new("A".repeat(MAX_SDP_FRAGMENT_BYTES)).expect("12k");
    let twelve_parts = fragment_sdp(transfer_id(), &twelve).expect("12k parts");
    assert_eq!(twelve_parts.len(), 1);
    assert_eq!(twelve_parts[0].data().len(), MAX_SDP_FRAGMENT_BYTES);

    let above = SdpText::new("A".repeat(MAX_SDP_FRAGMENT_BYTES + 1)).expect("12k+1");
    let parts = fragment_sdp(transfer_id(), &above).expect("split");
    assert_eq!(parts.len(), 2);
    assert!(
        parts
            .iter()
            .all(|part| part.data().len() <= MAX_SDP_FRAGMENT_BYTES)
    );
    assert_eq!(parts[0].part_count(), 2);
    assert_eq!(parts[1].part_count(), 2);
    assert_eq!(parts[0].transfer_id(), parts[1].transfer_id());
    assert_eq!(parts[0].sha256(), parts[1].sha256());
    assert_eq!(reassemble_sdp(&parts).expect("reassembled"), above);

    let max = SdpText::new("B".repeat(MAX_SDP_BYTES)).expect("64k");
    let max_parts = fragment_sdp(transfer_id(), &max).expect("64k split");
    assert_eq!(max_parts.len(), 6);
    assert!(max_parts.len() <= MAX_SDP_FRAGMENTS);
    assert_eq!(reassemble_sdp(&max_parts).expect("64k reassembled"), max);
    assert_eq!(
        max_parts
            .iter()
            .map(|part| part.part_index())
            .collect::<Vec<_>>(),
        vec![0, 1, 2, 3, 4, 5]
    );
}

#[test]
fn t19_sdp_fragment_raw_validation_and_limits() {
    assert!(matches!(
        SdpFragment::new(transfer_id(), 10, 0, "A", Sha256Digest::of("A")),
        Err(ProtocolError::InvalidSdpFragment("too_many_parts"))
    ));
    assert!(matches!(
        SdpFragment::new(transfer_id(), 0, 0, "A", Sha256Digest::of("A")),
        Err(ProtocolError::InvalidSdpFragment("zero_part_count"))
    ));
    assert!(matches!(
        SdpFragment::new(transfer_id(), 2, 2, "A", Sha256Digest::of("A")),
        Err(ProtocolError::InvalidSdpFragment("part_index"))
    ));
    assert!(matches!(
        SdpFragment::new(transfer_id(), 1, 0, "", Sha256Digest::of("")),
        Err(ProtocolError::InvalidSdpFragment("empty"))
    ));

    // Serde accepts the shape; explicit validation rejects bad values.
    let raw_too_many: SdpFragment =
        serde_json::from_str(&fragment_json(10, 0, "A")).expect("serde shape");
    assert!(raw_too_many.validate().is_err());
    let raw_bad_index: SdpFragment =
        serde_json::from_str(&fragment_json(1, 1, "A")).expect("serde shape");
    assert!(raw_bad_index.validate().is_err());
    let raw_empty: SdpFragment =
        serde_json::from_str(&fragment_json(1, 0, "")).expect("serde shape");
    assert!(raw_empty.validate().is_err());
    let duplicate = fragment_json(1, 0, "A").replacen(
        "\"part_count\":1",
        "\"part_count\":1,\"part_count\":1",
        1,
    );
    assert_ne!(duplicate, fragment_json(1, 0, "A"));
    assert!(matches!(
        SdpFragment::from_json_bytes(duplicate.as_bytes()),
        Err(ProtocolError::MalformedJson(_))
    ));

    let too_big_data = "A".repeat(MAX_SDP_FRAGMENT_BYTES + 1);
    let raw_too_big = fragment_json(2, 0, &too_big_data);
    assert!(raw_too_big.len() <= MAX_CONTROL_PAYLOAD_BYTES);
    assert!(matches!(
        SdpFragment::from_json_bytes(raw_too_big.as_bytes()),
        Err(ProtocolError::Oversized {
            what: "SDP fragment",
            ..
        })
    ));
    assert!(
        SdpFragment::new(
            transfer_id(),
            2,
            0,
            "A".repeat(MAX_SDP_FRAGMENT_BYTES),
            Sha256Digest::of("x")
        )
        .is_ok()
    );
}

#[test]
fn t19_sdp_reassembly_rejects_duplicates_missing_and_bad_digest() {
    let sdp =
        SdpText::new(format!("v=0\r\n{}\r\n", "A".repeat(MAX_SDP_FRAGMENT_BYTES))).expect("sdp");
    let fragments = fragment_sdp(transfer_id(), &sdp).expect("split");
    assert_eq!(fragments.len(), 2);

    // Unordered and identical duplicate are accepted.
    let reordered = vec![
        fragments[1].clone(),
        fragments[0].clone(),
        fragments[0].clone(),
    ];
    assert_eq!(reassemble_sdp(&reordered).expect("reassemble"), sdp);

    // Missing part.
    assert_eq!(
        reassemble_sdp(&fragments[..1]),
        Err(ProtocolError::SdpMissingPart)
    );
    assert_eq!(
        reassemble_sdp(&[]),
        Err(ProtocolError::InvalidSdpFragment("zero_part_count"))
    );

    // Conflicting duplicate at the same index.
    let mut conflict = fragments.clone();
    let other =
        SdpFragment::new(transfer_id(), 2, 0, "Z", fragments[0].sha256().clone()).expect("other");
    conflict.push(other);
    assert_eq!(
        reassemble_sdp(&conflict),
        Err(ProtocolError::SdpConflictingDuplicate)
    );

    // Conflicting digest metadata.
    let mut digest_conflict = fragments.clone();
    let mut with_other_digest = fragments[1].clone();
    let digest2 = Sha256Digest::of(b"different");
    let rebuilt =
        SdpFragment::new(transfer_id(), 2, 1, with_other_digest.data(), digest2).expect("rebuilt");
    with_other_digest = rebuilt;
    digest_conflict.push(with_other_digest);
    assert_eq!(
        reassemble_sdp(&digest_conflict),
        Err(ProtocolError::SdpConflictingDuplicate)
    );

    // Conflicting transfer id.
    let mut transfer_conflict = fragments.clone();
    let other_transfer = SdpFragment::new(
        mxcat_protocol::TransferId::new("11111111111111111111111111111111").expect("id"),
        2,
        1,
        fragments[1].data(),
        fragments[1].sha256().clone(),
    )
    .expect("other transfer");
    transfer_conflict.push(other_transfer);
    assert_eq!(
        reassemble_sdp(&transfer_conflict),
        Err(ProtocolError::SdpConflictingTransfer)
    );

    // Conflicting part count.
    let mut count_conflict = fragments.clone();
    let other_count = SdpFragment::new(
        transfer_id(),
        3,
        1,
        fragments[1].data(),
        fragments[1].sha256().clone(),
    )
    .expect("other count");
    count_conflict.push(other_count);
    assert_eq!(
        reassemble_sdp(&count_conflict),
        Err(ProtocolError::SdpConflictingDuplicate)
    );

    // Bad digest for complete content.
    let bad_digest = SdpFragment::new(
        transfer_id(),
        2,
        0,
        fragments[0].data(),
        Sha256Digest::of(b"not the sdp"),
    )
    .expect("bad digest fragment");
    let bad_digest_part = SdpFragment::new(
        transfer_id(),
        2,
        1,
        fragments[1].data(),
        Sha256Digest::of(b"not the sdp"),
    )
    .expect("bad digest fragment 2");
    assert_eq!(
        reassemble_sdp(&[bad_digest, bad_digest_part]),
        Err(ProtocolError::SdpDigestMismatch)
    );

    // Summed bytes above 64 KiB are rejected before assembly.
    let chunk = "A".repeat(MAX_SDP_FRAGMENT_BYTES);
    let digest = Sha256Digest::of("x");
    let mut over = Vec::new();
    for index in 0..6u8 {
        over.push(
            SdpFragment::new(transfer_id(), 6, index, chunk.clone(), digest.clone())
                .expect("valid chunk"),
        );
    }
    assert!(matches!(
        reassemble_sdp(&over),
        Err(ProtocolError::Oversized { what: "SDP", .. })
    ));
}

#[test]
fn t19_sdp_fragment_json_encode_decode_helpers() {
    let sdp = SdpText::new(format!("v=0\r\n{}", "C".repeat(MAX_SDP_FRAGMENT_BYTES))).expect("sdp");
    let fragments = fragment_sdp(transfer_id(), &sdp).expect("split");
    let encoded = encode_sdp_fragments(&fragments).expect("encode");
    assert_eq!(encoded.len(), 2);
    assert!(
        encoded
            .iter()
            .all(|bytes| bytes.len() <= MAX_CONTROL_PAYLOAD_BYTES)
    );
    let borrowed: Vec<&[u8]> = encoded.iter().map(Vec::as_slice).collect();
    let decoded = decode_sdp_fragments(&borrowed).expect("decode");
    assert_eq!(decoded, fragments);
    assert_eq!(reassemble_sdp(&decoded).expect("reassemble"), sdp);

    assert!(encode_sdp_fragments(&[]).is_err());
    assert!(decode_sdp_fragments(&[]).is_err());
    assert!(SdpFragment::from_json_bytes(b"{}").is_err());
    assert!(SdpFragment::from_json_bytes(b"not json").is_err());
    let over = vec![b' '; MAX_CONTROL_PAYLOAD_BYTES + 1];
    assert!(matches!(
        SdpFragment::from_json_bytes(&over),
        Err(ProtocolError::Oversized {
            what: "control payload",
            ..
        })
    ));
    let too_many = vec![encoded[0].as_slice(); mxcat_protocol::MAX_SDP_FRAGMENTS + 1];
    assert!(matches!(
        decode_sdp_fragments(&too_many),
        Err(ProtocolError::InvalidSdpFragment("too_many_parts"))
    ));
}

#[test]
fn t19_sdp_reassembler_once_per_session_and_deadline() {
    let session = session_id();
    let deadline = TimestampMs::from_millis(SENT_MS + 30_000);
    let sdp = SdpText::new(format!("v=0\r\nD{}", "D".repeat(MAX_SDP_FRAGMENT_BYTES))).expect("sdp");
    let fragments = fragment_sdp(transfer_id(), &sdp).expect("split");
    assert_eq!(fragments.len(), 2);

    let mut reassembler = SdpReassembler::new(session.clone(), deadline);
    assert_eq!(reassembler.session(), &session);
    assert_eq!(reassembler.deadline_ms(), deadline);
    assert!(!reassembler.is_complete());

    let now = TimestampMs::from_millis(SENT_MS);
    assert_eq!(
        reassembler
            .accept_fragment(now, &fragments[0])
            .expect("first"),
        None
    );
    // Identical duplicate is idempotent before completion.
    assert_eq!(
        reassembler
            .accept_fragment(now, &fragments[0])
            .expect("duplicate"),
        None
    );
    let conflicting = SdpFragment::new(transfer_id(), 2, 0, "X", fragments[0].sha256().clone())
        .expect("conflict");
    assert_eq!(
        reassembler.accept_fragment(now, &conflicting),
        Err(ProtocolError::SdpConflictingDuplicate)
    );
    let other_transfer = SdpFragment::new(
        mxcat_protocol::TransferId::new("22222222222222222222222222222222").expect("id"),
        2,
        1,
        fragments[1].data(),
        fragments[1].sha256().clone(),
    )
    .expect("other transfer");
    assert_eq!(
        reassembler.accept_fragment(now, &other_transfer),
        Err(ProtocolError::SdpConflictingTransfer)
    );
    assert_eq!(reassembler.finish(now), Err(ProtocolError::SdpMissingPart));
    assert_eq!(
        reassembler
            .accept_fragment(deadline, &fragments[1])
            .expect("completes"),
        Some(sdp.clone())
    );
    assert!(reassembler.is_complete());
    // Assemble exactly once per session.
    assert_eq!(
        reassembler.accept_fragment(deadline, &fragments[0]),
        Err(ProtocolError::SdpAlreadyAssembled)
    );
    assert_eq!(
        reassembler.finish(deadline),
        Err(ProtocolError::SdpAlreadyAssembled)
    );

    // Deadline rejects before completing and clears partial state.
    let mut expired = SdpReassembler::new(session.clone(), deadline);
    expired.accept_fragment(now, &fragments[0]).expect("first");
    assert_eq!(
        expired.accept_fragment(
            TimestampMs::from_millis(deadline.as_millis() + 1),
            &fragments[1]
        ),
        Err(ProtocolError::SdpDeadlineExceeded)
    );
    assert_eq!(
        expired.finish(TimestampMs::from_millis(deadline.as_millis() + 1)),
        Err(ProtocolError::SdpDeadlineExceeded)
    );

    // Bad digest is rejected by reassembler too.
    let mut bad = SdpReassembler::new(
        SessionId::new("33333333333333333333333333333333").expect("id"),
        deadline,
    );
    let wrong_digest = Sha256Digest::of(b"wrong");
    let p0 = SdpFragment::new(
        transfer_id(),
        2,
        0,
        fragments[0].data(),
        wrong_digest.clone(),
    )
    .expect("p0");
    let p1 = SdpFragment::new(transfer_id(), 2, 1, fragments[1].data(), wrong_digest).expect("p1");
    assert_eq!(bad.accept_fragment(now, &p0), Ok(None));
    assert_eq!(
        bad.accept_fragment(now, &p1),
        Err(ProtocolError::SdpDigestMismatch)
    );
}

#[test]
fn r03b_fingerprint_hash_normalizes_lowercase_and_serializes_uppercase() {
    let lower = vec!["ab"; 32].join(":");
    let upper = vec!["AB"; 32].join(":");
    let hash = FingerprintHash::new(&lower).expect("hash");
    assert_eq!(hash.as_str(), upper);
    assert_eq!(hash.to_string(), upper);
    assert_eq!(hash.byte_len(), 32);
    let json = serde_json::to_string(&hash).expect("json");
    assert_eq!(json, format!("\"{upper}\""));
    let decoded: FingerprintHash = serde_json::from_str(&json).expect("decode");
    assert_eq!(decoded, hash);

    let mut mixed_pairs = vec!["ab"; 32];
    mixed_pairs[1] = "Cd";
    let mixed = mixed_pairs.join(":");
    let hash = FingerprintHash::new(&mixed).expect("mixed hash");
    let mut expected_pairs = vec!["AB"; 32];
    expected_pairs[1] = "CD";
    assert_eq!(hash.as_str(), expected_pairs.join(":"));
    assert_eq!(
        serde_json::to_string(&hash).expect("json"),
        format!("\"{}\"", hash.as_str())
    );
}

#[test]
fn r03b_sdp_reassembler_deadline_clear_and_restart_after_expiry() {
    let session = session_id();
    let deadline = TimestampMs::from_millis(SENT_MS + 30_000);
    let sdp = SdpText::new(format!("v=0\r\nD{}", "D".repeat(MAX_SDP_FRAGMENT_BYTES))).expect("sdp");
    let fragments = fragment_sdp(transfer_id(), &sdp).expect("split");
    assert_eq!(fragments.len(), 2);
    let now = TimestampMs::from_millis(SENT_MS);
    let after = TimestampMs::from_millis(deadline.as_millis() + 1);

    let mut expired = SdpReassembler::new(session.clone(), deadline);
    assert_eq!(
        expired.accept_fragment(now, &fragments[0]).expect("first"),
        None
    );
    assert_eq!(
        expired.accept_fragment(after, &fragments[1]),
        Err(ProtocolError::SdpDeadlineExceeded)
    );
    assert_eq!(
        expired.accept_fragment(after, &fragments[0]),
        Err(ProtocolError::SdpDeadlineExceeded)
    );
    assert_eq!(expired.deadline_ms(), deadline);

    // Expiry cleared the partial state: a different transfer at an earlier
    // injected-clock instant starts cleanly instead of conflicting with the
    // old transfer id.
    let fresh_sdp = SdpText::new("v=0\r\n").expect("fresh sdp");
    let fresh_fragments = fragment_sdp(
        TransferId::new("22222222222222222222222222222222").expect("id"),
        &fresh_sdp,
    )
    .expect("fresh split");
    assert_eq!(
        expired
            .accept_fragment(now, &fresh_fragments[0])
            .expect("restart"),
        Some(fresh_sdp.clone())
    );
    assert!(expired.is_complete());

    // A fresh reassembler with a later deadline can restart after expiry.
    let later_deadline = TimestampMs::from_millis(deadline.as_millis() + 60_000);
    let mut restarted = SdpReassembler::new(session, later_deadline);
    assert_eq!(
        restarted
            .accept_fragment(after, &fragments[0])
            .expect("first"),
        None
    );
    assert_eq!(
        restarted
            .accept_fragment(after, &fragments[1])
            .expect("completes"),
        Some(sdp)
    );
}

#[test]
fn r01_reassemble_accepts_duplicate_when_part_count_is_at_limit() {
    let part_count = u8::try_from(MAX_SDP_FRAGMENTS).expect("fits u8");
    let mut parts = Vec::new();
    let mut sdp_text = String::new();
    for index in 0..part_count {
        let data = format!("part-{index}\r\n");
        sdp_text.push_str(&data);
        parts.push(data);
    }
    let digest = Sha256Digest::of(sdp_text.as_bytes());
    let mut fragments = parts
        .iter()
        .enumerate()
        .map(|(index, data)| {
            SdpFragment::new(
                transfer_id(),
                part_count,
                u8::try_from(index).expect("index fits u8"),
                data.clone(),
                digest.clone(),
            )
            .expect("fragment")
        })
        .collect::<Vec<_>>();
    fragments.push(fragments[usize::from(part_count - 1)].clone());
    assert_eq!(
        reassemble_sdp(&fragments).expect("duplicate at max part count"),
        SdpText::new(sdp_text).expect("sdp")
    );

    let conflict =
        SdpFragment::new(transfer_id(), part_count, 0, "Z", digest.clone()).expect("conflict");
    fragments.push(conflict);
    assert_eq!(
        reassemble_sdp(&fragments),
        Err(ProtocolError::SdpConflictingDuplicate)
    );
}

#[test]
fn r01_fragment_sdp_accounts_for_json_escaping_and_reassembles() {
    // Every byte is a JSON-escaped character (quote, backslash, tab, CR, LF),
    // so a raw 12 KiB chunk would exceed the 16 KiB control payload limit.
    let mut sdp_text = String::new();
    while sdp_text.len() <= MAX_INLINE_SDP_BYTES + 64 {
        sdp_text.push_str("\"\r\n\t\\");
    }
    assert!(sdp_text.len() <= MAX_SDP_BYTES);
    let sdp = SdpText::new(sdp_text).expect("sdp");
    assert!(sdp.needs_fragmentation());
    let fragments = fragment_sdp(transfer_id(), &sdp).expect("fragments");
    assert!(fragments.len() >= 2 && fragments.len() <= MAX_SDP_FRAGMENTS);
    assert!(
        fragments
            .iter()
            .all(|fragment| fragment.data().len() <= MAX_SDP_FRAGMENT_BYTES)
    );
    let encoded = encode_sdp_fragments(&fragments).expect("escaped fragments encode");
    assert!(
        encoded
            .iter()
            .all(|bytes| bytes.len() <= MAX_CONTROL_PAYLOAD_BYTES)
    );
    assert_fragments_fit_rtc_messages(&fragments);
    let borrowed: Vec<&[u8]> = encoded.iter().map(Vec::as_slice).collect();
    let decoded = decode_sdp_fragments(&borrowed).expect("decode");
    assert_eq!(decoded, fragments);
    assert_eq!(reassemble_sdp(&decoded).expect("reassemble"), sdp);
}

#[test]
fn r09_max_size_escaped_sdp_is_fragmentable_within_control_limit() {
    let escaped = "\"".repeat(MAX_SDP_BYTES);
    let sdp = SdpText::new(escaped.clone()).expect("max escaped sdp");
    assert!(sdp.needs_fragmentation());
    let fragments = fragment_sdp(transfer_id(), &sdp).expect("max escaped fragments");
    assert_eq!(fragments.len(), MAX_SDP_FRAGMENTS);
    assert!(
        fragments
            .iter()
            .all(|fragment| fragment.data().len() <= MAX_SDP_FRAGMENT_BYTES)
    );
    let encoded = encode_sdp_fragments(&fragments).expect("encode max escaped fragments");
    assert!(
        encoded
            .iter()
            .all(|bytes| bytes.len() <= MAX_CONTROL_PAYLOAD_BYTES)
    );
    assert_fragments_fit_rtc_messages(&fragments);
    let borrowed: Vec<&[u8]> = encoded.iter().map(Vec::as_slice).collect();
    let decoded = decode_sdp_fragments(&borrowed).expect("decode max escaped fragments");
    assert_eq!(decoded, fragments);
    assert_eq!(
        reassemble_sdp(&decoded)
            .expect("reassemble max escaped")
            .as_str(),
        escaped
    );
}
