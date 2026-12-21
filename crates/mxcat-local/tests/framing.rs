// SPDX-FileCopyrightText: 2026 mxcat contributors
// SPDX-License-Identifier: MPL-2.0

use std::collections::HashSet;

use mxcat_local::{
    Envelope, EnvelopeKind, EnvelopeRole, FrameError, IceTracker, LocalError,
    MAX_LOGICAL_MESSAGE_BYTES, MAX_SIGNAL_FRAME_BYTES, decode_envelope, encode_envelope,
    fresh_attempt_id, fresh_instance_id, fresh_message_id, fresh_request_id, fresh_session_id,
    read_frame, write_frame,
};
use mxcat_protocol::{
    Availability, DtlsFingerprint, DurationMs, FingerprintAlgorithm, IceCandidate, IceGeneration,
    Port, RefusalReason, SdpText, ServiceMode, ServiceName, TransferId, fragment_sdp,
    reassemble_sdp,
};
use tokio::io::{AsyncWriteExt, duplex};

fn service(name: &str) -> ServiceName {
    ServiceName::new(name).unwrap()
}

fn base_grant(service: ServiceName) -> Envelope {
    let mut grant = Envelope::new(EnvelopeKind::Grant, service).unwrap();
    grant.request_id = Some(fresh_request_id().unwrap());
    grant.instance = Some(fresh_instance_id().unwrap());
    grant.attempt = Some(fresh_attempt_id().unwrap());
    grant.session = Some(fresh_session_id().unwrap());
    grant.auth_method = Some(mxcat_local::LocalAuthMethod::CertificateV1);
    grant.handshake_limit_ms = Some(DurationMs::from_millis(30_000));
    grant.heartbeat_ms = Some(DurationMs::from_millis(20_000));
    grant.lease_timeout_ms = Some(DurationMs::from_millis(120_000));
    grant
}

fn fingerprint() -> DtlsFingerprint {
    let value = (0..32).map(|_| "AB").collect::<Vec<_>>().join(":");
    DtlsFingerprint::new(FingerprintAlgorithm::Sha256, &value).unwrap()
}

fn candidate() -> IceCandidate {
    IceCandidate::new("candidate:1 1 udp 2122260223 10.77.0.1 12345 typ host").unwrap()
}

#[tokio::test]
async fn frame_roundtrip_and_partial_writes() {
    let (mut writer, mut reader) = duplex(1024);
    let envelope = Envelope::discover(service("foo")).unwrap();
    let payload = encode_envelope(&envelope).unwrap();
    let expected_len = payload.len();
    let sent = payload.clone();
    let writer_task = tokio::spawn(async move {
        // Write prefix and body separately to exercise partial reads.
        let len = u32::try_from(expected_len).unwrap().to_be_bytes();
        writer.write_all(&len[..2]).await.unwrap();
        writer.flush().await.unwrap();
        writer.write_all(&len[2..]).await.unwrap();
        writer.write_all(&sent[..sent.len() / 2]).await.unwrap();
        writer.write_all(&sent[sent.len() / 2..]).await.unwrap();
        writer.flush().await.unwrap();
    });
    let received = read_frame(&mut reader).await.unwrap();
    writer_task.await.unwrap();
    assert_eq!(received, payload);
    let decoded = decode_envelope(&received).unwrap();
    assert_eq!(decoded, envelope);
}

#[tokio::test]
async fn oversized_declared_length_is_rejected_before_body() {
    let (mut writer, mut reader) = duplex(64);
    let task = tokio::spawn(async move {
        // Declared 32 KiB + 1, but no body bytes are supplied.
        writer
            .write_all(&((MAX_SIGNAL_FRAME_BYTES as u32) + 1).to_be_bytes())
            .await
            .unwrap();
        writer.flush().await.unwrap();
    });
    let err = read_frame(&mut reader).await.unwrap_err();
    assert_eq!(
        err,
        FrameError::TooLarge {
            len: MAX_SIGNAL_FRAME_BYTES + 1,
            max: MAX_SIGNAL_FRAME_BYTES
        }
    );
    task.await.unwrap();
}

#[tokio::test]
async fn zero_length_and_truncated_frames_are_rejected() {
    let (mut writer, mut reader) = duplex(64);
    writer.write_all(&0u32.to_be_bytes()).await.unwrap();
    writer.flush().await.unwrap();
    assert_eq!(
        read_frame(&mut reader).await.unwrap_err(),
        FrameError::ZeroLength
    );

    let (mut writer, mut reader) = duplex(64);
    writer.write_all(&[0, 0]).await.unwrap();
    writer.shutdown().await.unwrap();
    assert_eq!(
        read_frame(&mut reader).await.unwrap_err(),
        FrameError::UnexpectedEof
    );

    let (mut writer, mut reader) = duplex(64);
    writer.write_all(&10u32.to_be_bytes()).await.unwrap();
    writer.write_all(b"abc").await.unwrap();
    writer.shutdown().await.unwrap();
    assert_eq!(
        read_frame(&mut reader).await.unwrap_err(),
        FrameError::UnexpectedEof
    );
}

#[tokio::test]
async fn write_frame_rejects_empty_and_oversized_payload() {
    let (mut writer, _reader) = duplex(64);
    assert_eq!(
        write_frame(&mut writer, &[]).await.unwrap_err(),
        FrameError::ZeroLength
    );
    let oversized = vec![0u8; MAX_SIGNAL_FRAME_BYTES + 1];
    assert!(matches!(
        write_frame(&mut writer, &oversized).await.unwrap_err(),
        FrameError::TooLarge { .. }
    ));
}

#[tokio::test]
async fn broken_pipe_frame_io_maps_to_connection_closed_but_corruption_stays_frame() {
    use std::io::ErrorKind;

    // Dropping the read half makes a frame write fail with BrokenPipe; that is
    // a closed peer, not frame corruption.
    let (mut writer, reader) = duplex(64);
    drop(reader);
    let envelope = Envelope::discover(service("foo")).unwrap();
    let payload = encode_envelope(&envelope).unwrap();
    let error = write_frame(&mut writer, &payload).await.unwrap_err();
    assert_eq!(error, FrameError::Io(ErrorKind::BrokenPipe));
    assert_eq!(LocalError::from(error), LocalError::ConnectionClosed);

    // Frame corruption remains a frame/protocol error.
    assert_eq!(
        decode_envelope(&[0xff, 0xfe]).unwrap_err(),
        LocalError::Frame(FrameError::InvalidUtf8)
    );
    assert!(matches!(
        decode_envelope(b"{bad json").unwrap_err(),
        LocalError::Protocol(_)
    ));
}

#[test]
fn decode_rejects_invalid_utf8_malformed_json_oversized_logical_and_unknown_fields() {
    assert!(matches!(
        decode_envelope(&[0xff, 0xfe]).unwrap_err(),
        LocalError::Frame(FrameError::InvalidUtf8)
    ));
    assert!(matches!(
        decode_envelope(b"{bad json").unwrap_err(),
        LocalError::Protocol(_)
    ));
    let oversized = vec![b' '; MAX_LOGICAL_MESSAGE_BYTES + 1];
    assert!(matches!(
        decode_envelope(&oversized).unwrap_err(),
        LocalError::Protocol(_)
    ));
    let envelope = Envelope::discover(service("foo")).unwrap();
    envelope.validate().unwrap();
    let mut value = serde_json::to_value(&envelope).unwrap();
    value["target"] = serde_json::json!("10.77.1.2:18080");
    let bytes = serde_json::to_vec(&value).unwrap();
    assert!(decode_envelope(&bytes).is_err());
    value.as_object_mut().unwrap().remove("target");
    value["service"] = serde_json::json!("bar");
    let bytes = serde_json::to_vec(&value).unwrap();
    let decoded = decode_envelope(&bytes).unwrap();
    assert_eq!(decoded.kind, EnvelopeKind::Discover);
    assert_eq!(decoded.service.as_str(), "bar");

    // Duplicate keys are rejected by both envelope decoders.
    let text = String::from_utf8(encode_envelope(&envelope).unwrap()).unwrap();
    let dup = text.replacen("\"v\":1", "\"v\":1,\"v\":1", 1);
    assert_ne!(dup, text);
    assert!(matches!(
        Envelope::from_json_bytes(dup.as_bytes()),
        Err(mxcat_protocol::ProtocolError::MalformedJson(_))
    ));
    assert!(decode_envelope(dup.as_bytes()).is_err());
    let conflicting = text.replacen("\"v\":1", "\"v\":1,\"v\":2", 1);
    assert!(decode_envelope(conflicting.as_bytes()).is_err());
}

#[test]
fn r03b_offer_and_grant_forbid_retry_after_ms() {
    let svc = service("foo");
    let mut offer = Envelope::new(EnvelopeKind::Offer, svc.clone()).unwrap();
    offer.request_id = Some(fresh_request_id().unwrap());
    offer.instance = Some(fresh_instance_id().unwrap());
    offer.port = Some(Port::new(18080).unwrap());
    offer.mode = Some(ServiceMode::Exclusive);
    offer.availability = Some(Availability::Available);
    offer.validate().unwrap();

    let grant = base_grant(svc);
    grant.validate().unwrap();

    for mut envelope in [offer, grant] {
        envelope.retry_after_ms = Some(DurationMs::from_millis(1_000));
        assert_eq!(
            envelope.validate(),
            Err(mxcat_protocol::ProtocolError::ForbiddenField(
                "retry_after_ms"
            )),
            "{:?}",
            envelope.kind
        );
        let bytes = serde_json::to_vec(&envelope).unwrap();
        assert!(decode_envelope(&bytes).is_err());
    }
}

#[test]
fn fresh_identifiers_are_unique_and_well_formed() {
    let mut ids = HashSet::new();
    for _ in 0..64 {
        ids.insert(fresh_message_id().unwrap().to_string());
        ids.insert(fresh_request_id().unwrap().to_string());
        ids.insert(fresh_instance_id().unwrap().to_string());
        ids.insert(fresh_attempt_id().unwrap().to_string());
        ids.insert(fresh_session_id().unwrap().to_string());
    }
    assert_eq!(ids.len(), 64 * 5);
    for id in ids {
        assert_eq!(id.len(), 32);
        assert!(
            id.bytes()
                .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
        );
    }
}

#[test]
fn envelope_kind_role_and_binding_validation() {
    let svc = service("foo");
    let discover = Envelope::discover(svc.clone()).unwrap();
    discover.validate().unwrap();
    discover.validate_for_role(EnvelopeRole::Connector).unwrap();
    assert!(discover.validate_for_role(EnvelopeRole::Listener).is_err());

    let mut offer = Envelope::new(EnvelopeKind::Offer, svc.clone()).unwrap();
    offer.request_id = Some(fresh_request_id().unwrap());
    offer.instance = Some(fresh_instance_id().unwrap());
    offer.port = Some(Port::new(18080).unwrap());
    offer.mode = Some(ServiceMode::Exclusive);
    offer.availability = Some(Availability::Available);
    offer.validate().unwrap();
    offer.validate_for_role(EnvelopeRole::Listener).unwrap();
    assert!(offer.validate_for_role(EnvelopeRole::Connector).is_err());

    let mut reserve = Envelope::new(EnvelopeKind::Reserve, svc.clone()).unwrap();
    reserve.request_id = Some(fresh_request_id().unwrap());
    reserve.instance = Some(fresh_instance_id().unwrap());
    reserve.attempt = Some(fresh_attempt_id().unwrap());
    reserve.validate().unwrap();

    let mut busy = Envelope::new(EnvelopeKind::Busy, svc.clone()).unwrap();
    busy.request_id = Some(fresh_request_id().unwrap());
    busy.instance = Some(fresh_instance_id().unwrap());
    busy.reason = Some(RefusalReason::Busy);
    busy.retry_after_ms = Some(DurationMs::from_millis(5000));
    busy.validate().unwrap();
    assert!(busy.validate_for_role(EnvelopeRole::Listener).is_ok());

    let grant = base_grant(svc.clone());
    grant.validate().unwrap();
    grant.validate_for_role(EnvelopeRole::Listener).unwrap();
    let grant_json = serde_json::to_string(&grant).unwrap();
    assert!(grant_json.contains("\"auth_method\":\"local-mtls-v1\""));
    assert!(!grant_json.contains("certificate-v1"));
    for foreign in ["certificate-v1", "device-v1", "totp-v1", "local-mtls-v2"] {
        let mutated = grant_json.replace("local-mtls-v1", foreign);
        assert!(
            decode_envelope(mutated.as_bytes()).is_err(),
            "grant must reject {foreign}"
        );
        assert!(
            serde_json::from_str::<mxcat_local::LocalAuthMethod>(&format!("\"{foreign}\""))
                .is_err(),
            "auth method parse must reject {foreign}"
        );
    }

    let mut close = Envelope::new(EnvelopeKind::Close, svc.clone()).unwrap();
    close.session = Some(fresh_session_id().unwrap());
    close.validate().unwrap();

    let mut cancel = Envelope::new(EnvelopeKind::Cancel, svc.clone()).unwrap();
    cancel.attempt = Some(fresh_attempt_id().unwrap());
    cancel.validate().unwrap();
    cancel.validate_for_role(EnvelopeRole::Connector).unwrap();

    // A target address or bind address cannot be smuggled into an envelope.
    for forbidden in ["target", "address", "bind", "host"] {
        let mut value = serde_json::to_value(&reserve).unwrap();
        value[forbidden] = serde_json::json!("10.77.1.2:18080");
        let bytes = serde_json::to_vec(&value).unwrap();
        assert!(decode_envelope(&bytes).is_err(), "{forbidden}");
    }
}

#[test]
fn inline_sdp_and_fragmentation_limits_are_enforced() {
    let svc = service("foo");
    let session = fresh_session_id().unwrap();
    let attempt = fresh_attempt_id().unwrap();

    let mut offer = Envelope::new(EnvelopeKind::RtcOffer, svc.clone()).unwrap();
    offer.session = Some(session.clone());
    offer.attempt = Some(attempt.clone());
    offer.dtls_fingerprints = Some(vec![fingerprint()]);
    let inline = SdpText::new("v=0\r\ns=mxcat\r\n").unwrap();
    offer.sdp = Some(inline);
    offer.validate().unwrap();

    // Inline SDP above 12 KiB is rejected.
    let too_large_inline = SdpText::new(format!("v=0\r\ns={}\r\n", "a".repeat(13 * 1024))).unwrap();
    offer.sdp = Some(too_large_inline);
    offer.sdp_fragment = None;
    assert!(offer.validate().is_err());

    // Larger SDP is fragmented into bounded chunks and reassembles.
    let large_sdp_text = format!("v=0\r\ns={}\r\n", "b".repeat(30 * 1024));
    let large_sdp = SdpText::new(large_sdp_text.clone()).unwrap();
    assert!(large_sdp.needs_fragmentation());
    let transfer_id = TransferId::new(&"a".repeat(32)).unwrap();
    let fragments = fragment_sdp(transfer_id, &large_sdp).unwrap();
    assert!(fragments.len() <= mxcat_protocol::MAX_SDP_FRAGMENTS);
    for fragment in &fragments {
        let mut message = Envelope::new(EnvelopeKind::RtcOffer, svc.clone()).unwrap();
        message.session = Some(session.clone());
        message.attempt = Some(attempt.clone());
        message.dtls_fingerprints = Some(vec![fingerprint()]);
        message.sdp_fragment = Some(fragment.clone());
        message.validate().unwrap();
        let bytes = message.to_json_bytes().unwrap();
        assert!(bytes.len() <= MAX_LOGICAL_MESSAGE_BYTES);
        let decoded = Envelope::from_json_bytes(&bytes).unwrap();
        assert_eq!(decoded.sdp_fragment.as_ref(), Some(fragment));
    }
    let reassembled = reassemble_sdp(&fragments).unwrap();
    assert_eq!(reassembled.as_str(), large_sdp_text);

    // Both inline and fragment present is forbidden.
    let mut both = Envelope::new(EnvelopeKind::RtcOffer, svc.clone()).unwrap();
    both.session = Some(session);
    both.attempt = Some(attempt);
    both.dtls_fingerprints = Some(vec![fingerprint()]);
    both.sdp = Some(SdpText::new("v=0\r\n").unwrap());
    both.sdp_fragment = Some(fragments[0].clone());
    assert!(both.validate().is_err());
}

#[test]
fn candidate_limits_and_ice_tracker_are_enforced() {
    let svc = service("foo");
    let session = fresh_session_id().unwrap();
    let attempt = fresh_attempt_id().unwrap();
    let generation = IceGeneration::new(1);

    let mut ice = Envelope::new(EnvelopeKind::Ice, svc.clone()).unwrap();
    ice.session = Some(session.clone());
    ice.attempt = Some(attempt.clone());
    ice.ice_generation = Some(generation);
    ice.candidates = Some(vec![candidate()]);
    ice.validate().unwrap();

    let mut too_many = ice.clone();
    too_many.candidates = Some(vec![candidate(); 65]);
    assert!(too_many.validate().is_err());

    let mut long_candidate = candidate().as_str().to_owned();
    long_candidate.push_str(&"x".repeat(1100));
    ice.candidates = Some(vec![
        IceCandidate::new(&long_candidate).unwrap_or(candidate()),
    ]);
    // IceCandidate::new rejects over 1024 bytes.
    assert!(IceCandidate::new(&long_candidate).is_err());

    let mut tracker = IceTracker::new(session.clone(), attempt.clone());
    let mut batch = Envelope::new(EnvelopeKind::Ice, svc.clone()).unwrap();
    batch.session = Some(session.clone());
    batch.attempt = Some(attempt.clone());
    batch.ice_generation = Some(generation);
    batch.candidates = Some(vec![candidate(); 32]);
    tracker.accept(&batch).unwrap();
    tracker.accept(&batch).unwrap();
    assert_eq!(tracker.candidate_count(), 64);
    batch.candidates = Some(vec![candidate()]);
    assert!(tracker.accept(&batch).is_err());

    let mut done = Envelope::new(EnvelopeKind::IceDone, svc.clone()).unwrap();
    done.session = Some(session.clone());
    done.attempt = Some(attempt.clone());
    done.ice_generation = Some(generation);
    tracker.accept(&done).unwrap();
    assert!(tracker.is_done());
    assert_eq!(
        tracker.accept(&done),
        Err(mxcat_protocol::ProtocolError::IceAlreadyDone)
    );
    let mut wrong_done_generation = done.clone();
    wrong_done_generation.ice_generation = Some(IceGeneration::new(2));
    assert_eq!(
        tracker.accept(&wrong_done_generation),
        Err(mxcat_protocol::ProtocolError::IceGenerationMismatch)
    );
    let mut wrong_generation_ice = Envelope::new(EnvelopeKind::Ice, svc.clone()).unwrap();
    wrong_generation_ice.session = Some(session.clone());
    wrong_generation_ice.attempt = Some(attempt.clone());
    wrong_generation_ice.ice_generation = Some(IceGeneration::new(2));
    wrong_generation_ice.candidates = Some(vec![candidate()]);
    assert_eq!(
        tracker.accept(&wrong_generation_ice),
        Err(mxcat_protocol::ProtocolError::IceGenerationMismatch)
    );

    // Generation mismatch and post-done updates are rejected.
    let mut mismatch_tracker = IceTracker::new(session.clone(), attempt.clone());
    let mut first_batch = Envelope::new(EnvelopeKind::Ice, svc.clone()).unwrap();
    first_batch.session = Some(session.clone());
    first_batch.attempt = Some(attempt.clone());
    first_batch.ice_generation = Some(generation);
    first_batch.candidates = Some(vec![candidate()]);
    mismatch_tracker.accept(&first_batch).unwrap();
    let mut wrong_gen = first_batch.clone();
    wrong_gen.ice_generation = Some(IceGeneration::new(2));
    assert!(mismatch_tracker.accept(&wrong_gen).is_err());

    let mut wrong_session = first_batch.clone();
    wrong_session.session = Some(fresh_session_id().unwrap());
    assert_eq!(
        mismatch_tracker.accept(&wrong_session),
        Err(mxcat_protocol::ProtocolError::FieldMismatch("session"))
    );

    let mut wrong_attempt = first_batch;
    wrong_attempt.attempt = Some(fresh_attempt_id().unwrap());
    assert_eq!(
        mismatch_tracker.accept(&wrong_attempt),
        Err(mxcat_protocol::ProtocolError::FieldMismatch("attempt"))
    );
}

#[test]
fn r09_local_message_and_envelope_share_identical_json_for_all_kinds() {
    use mxcat_protocol::LocalMessage;

    let svc = service("foo");
    let session = fresh_session_id().unwrap();
    let attempt = fresh_attempt_id().unwrap();

    let mut offer = Envelope::new(EnvelopeKind::Offer, svc.clone()).unwrap();
    offer.request_id = Some(fresh_request_id().unwrap());
    offer.instance = Some(fresh_instance_id().unwrap());
    offer.port = Some(Port::new(18080).unwrap());
    offer.mode = Some(ServiceMode::Exclusive);
    offer.availability = Some(Availability::Available);

    let mut reserve = Envelope::new(EnvelopeKind::Reserve, svc.clone()).unwrap();
    reserve.request_id = Some(fresh_request_id().unwrap());
    reserve.instance = Some(fresh_instance_id().unwrap());
    reserve.attempt = Some(attempt.clone());

    let mut busy = Envelope::new(EnvelopeKind::Busy, svc.clone()).unwrap();
    busy.request_id = Some(fresh_request_id().unwrap());
    busy.instance = Some(fresh_instance_id().unwrap());
    busy.reason = Some(RefusalReason::Busy);
    busy.retry_after_ms = Some(DurationMs::from_millis(5_000));

    let mut reject = Envelope::new(EnvelopeKind::Reject, svc.clone()).unwrap();
    reject.request_id = Some(fresh_request_id().unwrap());
    reject.instance = Some(fresh_instance_id().unwrap());
    reject.reason = Some(RefusalReason::NoSuchService);

    let grant = base_grant(svc.clone());

    let mut rtc_offer = Envelope::new(EnvelopeKind::RtcOffer, svc.clone()).unwrap();
    rtc_offer.session = Some(session.clone());
    rtc_offer.attempt = Some(attempt.clone());
    rtc_offer.dtls_fingerprints = Some(vec![fingerprint()]);
    rtc_offer.sdp = Some(SdpText::new("v=0\r\n").unwrap());

    let small_sdp = SdpText::new("v=0\r\n").unwrap();
    let transfer = TransferId::new(&"a".repeat(32)).unwrap();
    let fragments = fragment_sdp(transfer, &small_sdp).unwrap();
    let mut rtc_answer = Envelope::new(EnvelopeKind::RtcAnswer, svc.clone()).unwrap();
    rtc_answer.session = Some(session.clone());
    rtc_answer.attempt = Some(attempt.clone());
    rtc_answer.dtls_fingerprints = Some(vec![fingerprint()]);
    rtc_answer.sdp_fragment = Some(fragments[0].clone());

    let mut ice = Envelope::new(EnvelopeKind::Ice, svc.clone()).unwrap();
    ice.session = Some(session.clone());
    ice.attempt = Some(attempt.clone());
    ice.ice_generation = Some(IceGeneration::new(1));
    ice.candidates = Some(vec![candidate()]);

    let mut ice_done = Envelope::new(EnvelopeKind::IceDone, svc.clone()).unwrap();
    ice_done.session = Some(session.clone());
    ice_done.attempt = Some(attempt.clone());
    ice_done.ice_generation = Some(IceGeneration::new(1));

    let mut cancel = Envelope::new(EnvelopeKind::Cancel, svc.clone()).unwrap();
    cancel.attempt = Some(attempt);

    let mut close = Envelope::new(EnvelopeKind::Close, svc.clone()).unwrap();
    close.session = Some(session);

    let all = vec![
        Envelope::discover(svc).unwrap(),
        offer,
        reserve,
        busy,
        reject,
        grant,
        rtc_offer,
        rtc_answer,
        ice,
        ice_done,
        cancel,
        close,
    ];
    assert_eq!(all.len(), 12);
    let mut seen = HashSet::new();
    for envelope in all {
        envelope.validate().expect("envelope valid");
        let envelope_bytes = envelope.to_json_bytes().expect("envelope bytes");
        let message =
            LocalMessage::from_json_bytes(&envelope_bytes).expect("decode canonical message");
        let message_bytes = message.to_json_bytes().expect("message bytes");
        assert_eq!(envelope_bytes, message_bytes, "{:?}", envelope.kind);
        assert_eq!(
            Envelope::from_json_bytes(&message_bytes).expect("decode envelope"),
            envelope
        );
        assert_eq!(
            LocalMessage::from_json_bytes(&envelope_bytes).expect("re-decode message"),
            message
        );
        seen.insert(envelope.kind.as_str());
    }
    assert_eq!(seen.len(), 12);
}

#[test]
fn local_grant_rejects_lease_shorter_than_three_heartbeats() {
    let mut grant = base_grant(service("foo"));
    grant.heartbeat_ms = Some(DurationMs::from_millis(20_000));
    grant.lease_timeout_ms = Some(DurationMs::from_millis(59_999));
    assert_eq!(
        grant.validate(),
        Err(mxcat_protocol::ProtocolError::InvalidField(
            "lease_timeout_ms"
        ))
    );
    let json = serde_json::to_vec(&grant).unwrap();
    assert!(decode_envelope(&json).is_err());

    grant.lease_timeout_ms = Some(DurationMs::from_millis(60_000));
    grant.validate().unwrap();
    let json = grant.to_json_bytes().unwrap();
    assert_eq!(Envelope::from_json_bytes(&json).unwrap(), grant);
}
