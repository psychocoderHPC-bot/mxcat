// SPDX-FileCopyrightText: 2026 mxcat contributors
// SPDX-License-Identifier: MPL-2.0

#![cfg(feature = "webrtc-backend")]

use std::net::SocketAddr;
use std::time::Duration;

use bytes::Bytes;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use mxcat_rtc::{
    AdapterConfig, CandidateInit, CandidateKind, CandidateOutcome, ChannelError, DtlsFingerprint,
    Generation, IpFamily, IpSubnet, LOCAL_POLICY_VIOLATION, LocalCandidateEvent,
    LocalPolicyViolation, LocalRtcPolicy, NetworkPolicy, PathKind, RemoteCandidate,
    RemoteDescription, RtcConnectionState, RtcError, RtcSession, SIGNAL_VERSION, SdpType,
    SessionLimits, SignalingEvent, StunOption, TurnCredentialProvider, TurnCredentials, TurnMode,
    TurnProviderError,
};

const TEST_TIMEOUT: Duration = Duration::from_secs(15);

fn host_only_policy() -> NetworkPolicy {
    NetworkPolicy::new(StunOption::Disabled, TurnMode::Off, false, IpFamily::Any).unwrap()
}

async fn make_pair(limits: SessionLimits) -> (RtcSession, RtcSession) {
    let generation = Generation::new(42);
    let connector_config = AdapterConfig::loopback_for_tests(generation, host_only_policy())
        .with_limits(limits.clone());
    let listener_config =
        AdapterConfig::loopback_for_tests(generation, host_only_policy()).with_limits(limits);
    let connector = RtcSession::new_connector(connector_config)
        .await
        .expect("connector");
    let listener = RtcSession::new_listener(listener_config)
        .await
        .expect("listener");
    (connector, listener)
}

async fn collect_candidates(session: &RtcSession) -> (Vec<LocalCandidateEvent>, bool) {
    let mut candidates = Vec::new();
    let deadline = tokio::time::Instant::now() + TEST_TIMEOUT;
    loop {
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        assert!(!remaining.is_zero(), "timed out waiting for gathering");
        match tokio::time::timeout(remaining, session.next_signaling_event())
            .await
            .expect("gathering timeout")
            .expect("signaling event")
        {
            SignalingEvent::LocalCandidate(candidate) => candidates.push(candidate),
            SignalingEvent::IceGatheringComplete { generation } => {
                assert_eq!(generation, session.generation());
                return (candidates, true);
            }
            SignalingEvent::IceCandidateError { error_text, .. } => {
                panic!("unexpected ICE candidate error: {error_text}");
            }
        }
    }
}

async fn deliver_candidates(
    session: &RtcSession,
    candidates: &[LocalCandidateEvent],
) -> Result<(), RtcError> {
    for candidate in candidates {
        let outcome = session
            .add_remote_candidate(&RemoteCandidate {
                version: SIGNAL_VERSION,
                generation: candidate.generation,
                candidate: candidate.candidate.clone(),
            })
            .await?;
        assert!(
            matches!(
                outcome,
                CandidateOutcome::Applied | CandidateOutcome::Queued
            ),
            "unexpected candidate outcome {outcome:?}"
        );
    }
    Ok(())
}

async fn connect_pair(limits: SessionLimits) -> (RtcSession, RtcSession) {
    let (connector, listener) = make_pair(limits).await;
    connect_sessions(connector, listener).await
}

fn loopback_local_rtc_policy(interface_name: Option<&str>) -> LocalRtcPolicy {
    let subnet = IpSubnet::parse("127.0.0.1/32").unwrap();
    LocalRtcPolicy::loopback_for_tests(
        "127.0.0.1".parse().unwrap(),
        interface_name.map(str::to_owned),
        [subnet],
        [subnet],
    )
    .unwrap()
}

fn loopback_local_config(generation: Generation, interface_name: Option<&str>) -> AdapterConfig {
    let policy = NetworkPolicy::local(loopback_local_rtc_policy(interface_name)).unwrap();
    AdapterConfig::new(generation, policy).with_ice_timeouts(
        Some(Duration::from_secs(2)),
        Some(Duration::from_secs(4)),
        Some(Duration::from_secs(1)),
    )
}

async fn connect_sessions(connector: RtcSession, listener: RtcSession) -> (RtcSession, RtcSession) {
    let offer = connector.create_offer().await.expect("offer");
    assert_eq!(offer.sdp_type, SdpType::Offer);
    assert_eq!(offer.version, SIGNAL_VERSION);
    assert!(offer.sdp.contains("m=application"));
    assert!(!offer.sdp.contains("m=audio"));
    assert!(!offer.sdp.contains("m=video"));

    let connector_candidates = collect_candidates(&connector).await.0;

    // Exercise bounded early-candidate buffering before the remote description.
    let mut early_first = false;
    if let Some(first) = connector_candidates.first() {
        let outcome = listener
            .add_remote_candidate(&RemoteCandidate {
                version: SIGNAL_VERSION,
                generation: first.generation,
                candidate: first.candidate.clone(),
            })
            .await
            .expect("early candidate");
        assert_eq!(outcome, CandidateOutcome::Queued);
        early_first = true;
    }

    let offer_remote = RemoteDescription {
        version: offer.version,
        generation: offer.generation,
        sdp_type: offer.sdp_type,
        sdp: offer.sdp.clone(),
    };
    let answer = listener
        .accept_remote_description(&offer_remote, &offer.fingerprint)
        .await
        .expect("accept offer")
        .expect("listener answer");
    assert_eq!(answer.sdp_type, SdpType::Answer);
    assert!(answer.sdp.contains("m=application"));

    // A second offer is an unsolicited reoffer and must be rejected.
    let duplicate = listener
        .accept_remote_description(&offer_remote, &offer.fingerprint)
        .await;
    assert!(matches!(duplicate, Err(RtcError::UnsolicitedReoffer)));

    let listener_candidates = collect_candidates(&listener).await.0;

    let answer_remote = RemoteDescription {
        version: answer.version,
        generation: answer.generation,
        sdp_type: answer.sdp_type,
        sdp: answer.sdp.clone(),
    };
    let reply = connector
        .accept_remote_description(&answer_remote, &answer.fingerprint)
        .await
        .expect("accept answer");
    assert!(reply.is_none());

    let skip = usize::from(early_first);
    deliver_candidates(&listener, &connector_candidates[skip..])
        .await
        .expect("deliver to listener");
    deliver_candidates(&connector, &listener_candidates)
        .await
        .expect("deliver to connector");

    tokio::time::timeout(TEST_TIMEOUT, connector.wait_connected())
        .await
        .expect("connector connect timeout")
        .expect("connector connected and verified");
    tokio::time::timeout(TEST_TIMEOUT, listener.wait_connected())
        .await
        .expect("listener connect timeout")
        .expect("listener connected and verified");

    connector.admit_streams().await.expect("admit connector");
    listener.admit_streams().await.expect("admit listener");
    (connector, listener)
}

async fn connect_local_sessions(
    connector: RtcSession,
    listener: RtcSession,
) -> (RtcSession, RtcSession, Result<(), RtcError>) {
    let offer = connector.create_offer().await.expect("offer");
    let connector_candidates = collect_candidates(&connector).await.0;
    for candidate in &connector_candidates {
        let outcome = listener
            .add_remote_candidate(&RemoteCandidate {
                version: SIGNAL_VERSION,
                generation: candidate.generation,
                candidate: candidate.candidate.clone(),
            })
            .await
            .expect("queue connector candidate on listener");
        assert!(
            matches!(
                outcome,
                CandidateOutcome::Queued | CandidateOutcome::Applied
            ),
            "unexpected candidate outcome {outcome:?}"
        );
    }
    let offer_remote = RemoteDescription {
        version: offer.version,
        generation: offer.generation,
        sdp_type: offer.sdp_type,
        sdp: offer.sdp.clone(),
    };
    let answer = listener
        .accept_remote_description(&offer_remote, &offer.fingerprint)
        .await
        .expect("accept offer")
        .expect("listener answer");
    let listener_candidates = collect_candidates(&listener).await.0;
    for candidate in &listener_candidates {
        let outcome = connector
            .add_remote_candidate(&RemoteCandidate {
                version: SIGNAL_VERSION,
                generation: candidate.generation,
                candidate: candidate.candidate.clone(),
            })
            .await
            .expect("queue listener candidate on connector");
        assert!(
            matches!(
                outcome,
                CandidateOutcome::Queued | CandidateOutcome::Applied
            ),
            "unexpected candidate outcome {outcome:?}"
        );
    }
    let answer_remote = RemoteDescription {
        version: answer.version,
        generation: answer.generation,
        sdp_type: answer.sdp_type,
        sdp: answer.sdp.clone(),
    };
    let reply = connector
        .accept_remote_description(&answer_remote, &answer.fingerprint)
        .await
        .expect("accept answer");
    assert!(reply.is_none());
    let result = match tokio::time::timeout(TEST_TIMEOUT, connector.wait_connected()).await {
        Ok(result) => result,
        Err(_) => Err(RtcError::NoIcePath(
            "local loopback connector timeout".to_owned(),
        )),
    };
    let result = match result {
        Ok(()) => match tokio::time::timeout(TEST_TIMEOUT, listener.wait_connected()).await {
            Ok(result) => result,
            Err(_) => Err(RtcError::NoIcePath(
                "local loopback listener timeout".to_owned(),
            )),
        },
        Err(error) => Err(error),
    };
    (connector, listener, result)
}

async fn wait_for_verified_direct(session: &RtcSession) -> mxcat_rtc::PathStats {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    loop {
        let stats = session.path_stats().await.expect("path stats");
        if stats.verified {
            return stats;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "selected candidate pair stats never verified: {stats:?}"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn loopback_host_only_control_and_stream_round_trip() {
    let (connector, listener) = connect_pair(SessionLimits::default()).await;

    let connector_control = tokio::time::timeout(TEST_TIMEOUT, connector.control_channel())
        .await
        .expect("control timeout")
        .expect("connector control");
    let listener_control = tokio::time::timeout(TEST_TIMEOUT, listener.control_channel())
        .await
        .expect("control timeout")
        .expect("listener control");
    assert_eq!(connector_control.label(), "mxcat.v1.control");
    assert_eq!(listener_control.label(), "mxcat.v1.control");
    tokio::time::timeout(TEST_TIMEOUT, connector_control.wait_open())
        .await
        .expect("open timeout")
        .expect("connector control open");
    tokio::time::timeout(TEST_TIMEOUT, listener_control.wait_open())
        .await
        .expect("open timeout")
        .expect("listener control open");

    connector_control.send(b"HELLO").await.expect("send hello");
    let hello = tokio::time::timeout(TEST_TIMEOUT, listener_control.recv())
        .await
        .expect("recv timeout")
        .expect("recv result")
        .expect("frame");
    assert_eq!(&hello[..], b"HELLO");
    listener_control.send(b"READY").await.expect("send ready");
    let ready = tokio::time::timeout(TEST_TIMEOUT, connector_control.recv())
        .await
        .expect("recv timeout")
        .expect("recv result")
        .expect("frame");
    assert_eq!(&ready[..], b"READY");

    let stream = connector
        .create_stream_channel(1)
        .await
        .expect("create stream");
    let accepted = tokio::time::timeout(TEST_TIMEOUT, listener.next_stream_channel())
        .await
        .expect("accept timeout")
        .expect("accepted stream");
    assert_eq!(stream.label(), "mxcat.v1.tcp.1");
    assert_eq!(accepted.label(), "mxcat.v1.tcp.1");
    tokio::time::timeout(TEST_TIMEOUT, stream.wait_open())
        .await
        .expect("open timeout")
        .expect("stream open");
    tokio::time::timeout(TEST_TIMEOUT, accepted.wait_open())
        .await
        .expect("open timeout")
        .expect("accepted stream open");

    let payload = Bytes::from_static(b"\x00\x01binary\x00payload\xff");
    stream.send(&payload).await.expect("stream send");
    let received = tokio::time::timeout(TEST_TIMEOUT, accepted.recv())
        .await
        .expect("recv timeout")
        .expect("recv result")
        .expect("frame");
    assert_eq!(received, payload);

    accepted
        .send(b"reverse-direction")
        .await
        .expect("reverse send");
    let reverse = tokio::time::timeout(TEST_TIMEOUT, stream.recv())
        .await
        .expect("recv timeout")
        .expect("recv result")
        .expect("frame");
    assert_eq!(&reverse[..], b"reverse-direction");

    assert_eq!(
        connector.fingerprint_state(),
        mxcat_rtc::FingerprintState::Verified
    );
    assert_eq!(
        listener.fingerprint_state(),
        mxcat_rtc::FingerprintState::Verified
    );

    let bad_candidate = connector
        .add_remote_candidate(&RemoteCandidate {
            version: SIGNAL_VERSION,
            generation: connector.generation(),
            candidate: CandidateInit {
                candidate: "candidate:not-a-valid-candidate".to_owned(),
                ..Default::default()
            },
        })
        .await;
    assert!(matches!(
        bad_candidate,
        Err(RtcError::InvalidRemoteCandidate(_))
    ));

    let connector_stats = wait_for_verified_direct(&connector).await;
    let listener_stats = wait_for_verified_direct(&listener).await;
    assert_eq!(connector_stats.path, PathKind::Direct);
    assert_eq!(listener_stats.path, PathKind::Direct);
    assert!(connector_stats.selected_pair_id.is_some());
    assert!(connector_stats.packets_sent + connector_stats.packets_received > 0);
    for kind in [
        connector_stats.local_candidate_type,
        connector_stats.remote_candidate_type,
    ] {
        assert!(matches!(
            kind,
            Some(
                mxcat_rtc::CandidateKind::Host
                    | mxcat_rtc::CandidateKind::ServerReflexive
                    | mxcat_rtc::CandidateKind::PeerReflexive
            )
        ));
    }

    stream.close().await.expect("close stream");
    accepted.close().await.expect("close accepted");
    connector_control.close().await.expect("close control");
    listener_control.close().await.expect("close control");
    connector.close().await.expect("close connector");
    listener.close().await.expect("close listener");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn early_candidates_are_bounded_and_generation_checked() {
    let limits = SessionLimits {
        max_early_candidates: 2,
        ..SessionLimits::default()
    };
    let (connector, listener) = make_pair(limits).await;
    let early_control = connector
        .control_channel()
        .await
        .expect("connector creates control before offer");
    assert_eq!(early_control.label(), "mxcat.v1.control");
    assert!(!early_control.is_open());
    drop(early_control);
    assert!(matches!(
        listener.create_offer().await,
        Err(RtcError::RoleViolation(_))
    ));
    let candidate = CandidateInit {
        candidate: "candidate:1 1 udp 2122260223 192.0.2.10 5000 typ host".to_owned(),
        sdp_mid: Some("0".to_owned()),
        sdp_mline_index: Some(0),
        username_fragment: None,
        url: None,
    };
    for _ in 0..2 {
        let outcome = listener
            .add_remote_candidate(&RemoteCandidate {
                version: SIGNAL_VERSION,
                generation: listener.generation(),
                candidate: candidate.clone(),
            })
            .await
            .expect("queue early");
        assert_eq!(outcome, CandidateOutcome::Queued);
    }
    let third = listener
        .add_remote_candidate(&RemoteCandidate {
            version: SIGNAL_VERSION,
            generation: listener.generation(),
            candidate: candidate.clone(),
        })
        .await;
    assert!(matches!(
        third,
        Err(RtcError::EarlyCandidateLimit { limit: 2 })
    ));

    let stale = listener
        .add_remote_candidate(&RemoteCandidate {
            version: SIGNAL_VERSION,
            generation: Generation::new(7),
            candidate: candidate.clone(),
        })
        .await
        .expect("stale dropped");
    assert_eq!(stale, CandidateOutcome::DroppedStaleGeneration);

    let bad_version = listener
        .add_remote_candidate(&RemoteCandidate {
            version: 99,
            generation: listener.generation(),
            candidate: candidate.clone(),
        })
        .await;
    assert!(matches!(
        bad_version,
        Err(RtcError::UnsupportedVersion { .. })
    ));

    connector.close().await.expect("close connector");
    listener.close().await.expect("close listener");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn family_filter_drops_remote_candidate_of_wrong_family() {
    let generation = Generation::new(1);
    let policy =
        NetworkPolicy::new(StunOption::Disabled, TurnMode::Off, false, IpFamily::V4).unwrap();
    let listener = RtcSession::new_listener(
        AdapterConfig::loopback_for_tests(generation, policy).with_limits(SessionLimits::default()),
    )
    .await
    .expect("listener");
    let candidate = CandidateInit {
        candidate: "candidate:1 1 udp 2122260223 2001:db8::10 5000 typ host".to_owned(),
        ..Default::default()
    };
    let outcome = listener
        .add_remote_candidate(&RemoteCandidate {
            version: SIGNAL_VERSION,
            generation,
            candidate,
        })
        .await
        .expect("candidate");
    assert_eq!(outcome, CandidateOutcome::DroppedPolicy);
    listener.close().await.expect("close");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn family_filter_normalizes_mapped_remote_candidates_in_adapter() {
    for (family, expected) in [
        (IpFamily::V4, CandidateOutcome::Queued),
        (IpFamily::V6, CandidateOutcome::DroppedPolicy),
    ] {
        let generation = Generation::new(2);
        let policy =
            NetworkPolicy::new(StunOption::Disabled, TurnMode::Off, false, family).unwrap();
        let listener =
            RtcSession::new_listener(AdapterConfig::loopback_for_tests(generation, policy))
                .await
                .expect("listener");
        let outcome = listener
            .add_remote_candidate(&RemoteCandidate {
                version: SIGNAL_VERSION,
                generation,
                candidate: CandidateInit {
                    candidate: "candidate:1 1 udp 2122260223 ::ffff:203.0.113.5 5000 typ host"
                        .to_owned(),
                    ..Default::default()
                },
            })
            .await
            .expect("mapped candidate");
        assert_eq!(outcome, expected, "family {family:?}");
        listener.close().await.expect("close");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn sdp_and_fingerprint_validation_rejects_bad_input() {
    let listener = RtcSession::new_listener(AdapterConfig::loopback_for_tests(
        Generation::new(5),
        host_only_policy(),
    ))
    .await
    .expect("listener");
    let fingerprint = DtlsFingerprint::new(
        "sha-256",
        "00:01:02:03:04:05:06:07:08:09:0A:0B:0C:0D:0E:0F:\
         10:11:12:13:14:15:16:17:18:19:1A:1B:1C:1D:1E:1F",
    )
    .unwrap();

    let wrong_version = listener
        .accept_remote_description(
            &RemoteDescription {
                version: 2,
                generation: Generation::new(5),
                sdp_type: SdpType::Offer,
                sdp: String::new(),
            },
            &fingerprint,
        )
        .await;
    assert!(matches!(
        wrong_version,
        Err(RtcError::UnsupportedVersion { .. })
    ));

    let wrong_generation = listener
        .accept_remote_description(
            &RemoteDescription {
                version: SIGNAL_VERSION,
                generation: Generation::new(6),
                sdp_type: SdpType::Offer,
                sdp: String::new(),
            },
            &fingerprint,
        )
        .await;
    assert!(matches!(
        wrong_generation,
        Err(RtcError::StaleGeneration { .. })
    ));

    let audio = "v=0\r\nm=audio 9 UDP/TLS/RTP/SAVPF 111\r\na=ice-ufrag:ufrag\r\na=ice-pwd:passwordpasswordpassword\r\n";
    let non_data = listener
        .accept_remote_description(
            &RemoteDescription {
                version: SIGNAL_VERSION,
                generation: Generation::new(5),
                sdp_type: SdpType::Offer,
                sdp: audio.to_owned(),
            },
            &fingerprint,
        )
        .await;
    assert!(matches!(non_data, Err(RtcError::NonDataSdp)));

    listener.close().await.expect("close");
}

fn alter_fingerprint_in_sdp(sdp: &str) -> (String, DtlsFingerprint) {
    let original = DtlsFingerprint::parse_sdp(sdp).expect("fingerprint");
    let mut parts: Vec<String> = original.value.split(':').map(str::to_owned).collect();
    let first = u8::from_str_radix(&parts[0], 16).unwrap();
    parts[0] = format!("{:02X}", first ^ 0xFF);
    let altered_value = parts.join(":");
    let altered_fp = DtlsFingerprint::new("sha-256", &altered_value).unwrap();
    let mut out = String::with_capacity(sdp.len());
    let mut replaced = false;
    for line in sdp.split_inclusive('\n') {
        let trimmed = line.trim_end_matches(['\r', '\n']);
        if trimmed.trim().starts_with("a=fingerprint:") {
            let suffix = if line.ends_with("\r\n") {
                "\r\n"
            } else if line.ends_with('\n') {
                "\n"
            } else {
                ""
            };
            out.push_str(&format!("a=fingerprint:sha-256 {altered_value}{suffix}"));
            replaced = true;
        } else {
            out.push_str(line);
        }
    }
    assert!(replaced, "no fingerprint line replaced");
    (out, altered_fp)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn signaling_fingerprint_mismatch_rejected_before_remote_description() {
    let (connector, listener) = make_pair(SessionLimits::default()).await;
    let offer = connector.create_offer().await.expect("offer");
    let (_, altered_fp) = alter_fingerprint_in_sdp(&offer.sdp);
    let remote = RemoteDescription {
        version: offer.version,
        generation: offer.generation,
        sdp_type: SdpType::Offer,
        sdp: offer.sdp.clone(),
    };
    let result = listener
        .accept_remote_description(&remote, &altered_fp)
        .await;
    assert!(matches!(result, Err(RtcError::FingerprintMismatch)));
    assert_ne!(
        listener.fingerprint_state(),
        mxcat_rtc::FingerprintState::Verified
    );
    connector.close().await.expect("close connector");
    listener.close().await.expect("close listener");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn negative_dtls_fingerprint_fails_handshake_before_any_stream() {
    let (connector, listener) = make_pair(SessionLimits::default()).await;
    let offer = connector.create_offer().await.expect("offer");
    let connector_candidates = collect_candidates(&connector).await.0;
    let (altered_sdp, altered_fp) = alter_fingerprint_in_sdp(&offer.sdp);

    let remote_offer = RemoteDescription {
        version: offer.version,
        generation: offer.generation,
        sdp_type: SdpType::Offer,
        sdp: altered_sdp,
    };
    let answer = listener
        .accept_remote_description(&remote_offer, &altered_fp)
        .await
        .expect("altered offer accepted locally")
        .expect("answer");
    let listener_candidates = collect_candidates(&listener).await.0;
    connector
        .accept_remote_description(
            &RemoteDescription {
                version: answer.version,
                generation: answer.generation,
                sdp_type: answer.sdp_type,
                sdp: answer.sdp.clone(),
            },
            &answer.fingerprint,
        )
        .await
        .expect("connector accepts answer");
    deliver_candidates(&listener, &connector_candidates)
        .await
        .expect("deliver to listener");
    deliver_candidates(&connector, &listener_candidates)
        .await
        .expect("deliver to connector");

    // The DTLS handshake must fail because the SDP fingerprint is not the
    // certificate the peer actually presents.
    let deadline = tokio::time::Instant::now() + Duration::from_secs(4);
    while tokio::time::Instant::now() < deadline {
        assert_ne!(
            listener.connection_state(),
            RtcConnectionState::Connected,
            "DTLS must not succeed with a mismatched fingerprint"
        );
        assert_ne!(
            listener.fingerprint_state(),
            mxcat_rtc::FingerprintState::Verified
        );
        assert!(
            tokio::time::timeout(Duration::from_millis(100), listener.control_channel())
                .await
                .is_err(),
            "control channel must not open after a failed DTLS handshake"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert_ne!(
        listener.connection_state(),
        RtcConnectionState::Connected,
        "DTLS must not succeed with a mismatched fingerprint"
    );
    assert_ne!(
        listener.fingerprint_state(),
        mxcat_rtc::FingerprintState::Verified
    );
    assert!(listener.admit_streams().await.is_err());
    assert!(connector.create_stream_channel(1).await.is_err());
    assert!(
        tokio::time::timeout(Duration::from_secs(2), listener.wait_connected())
            .await
            .is_err(),
        "handshake must not complete"
    );

    let _ = connector.close().await;
    let _ = listener.close().await;
}

async fn open_stream_pair(
    connector: &RtcSession,
    listener: &RtcSession,
    id: u64,
) -> (mxcat_rtc::Channel, mxcat_rtc::Channel) {
    // Stream channels are opened only after control confirmation in runtime.
    let connector_control = connector.control_channel().await.expect("control");
    let listener_control = listener.control_channel().await.expect("control");
    tokio::time::timeout(TEST_TIMEOUT, connector_control.wait_open())
        .await
        .expect("control open timeout")
        .expect("control open");
    tokio::time::timeout(TEST_TIMEOUT, listener_control.wait_open())
        .await
        .expect("control open timeout")
        .expect("control open");
    let stream = connector
        .create_stream_channel(id)
        .await
        .expect("create stream");
    let accepted = tokio::time::timeout(TEST_TIMEOUT, listener.next_stream_channel())
        .await
        .expect("accept timeout")
        .expect("accepted stream");
    tokio::time::timeout(TEST_TIMEOUT, stream.wait_open())
        .await
        .expect("open timeout")
        .expect("stream open");
    tokio::time::timeout(TEST_TIMEOUT, accepted.wait_open())
        .await
        .expect("open timeout")
        .expect("accepted open");
    (stream, accepted)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn blocked_writer_close_and_peer_loss_wake_and_release_reservations() {
    let limits = SessionLimits {
        send_buffer_limit_bytes: 4 * 1024,
        per_stream_queue_bytes: 8 * 1024,
        max_frame_bytes: 1024,
        outbound_queue_frames: 8,
        ..SessionLimits::default()
    };
    let (connector, listener) = connect_pair(limits.clone()).await;
    let connector_control = connector.control_channel().await.expect("control");
    let listener_control = listener.control_channel().await.expect("control");
    connector_control.wait_open().await.expect("control open");
    listener_control.wait_open().await.expect("control open");

    let (stream, _accepted) = open_stream_pair(&connector, &listener, 2).await;
    let sender_stream = stream.clone();
    let sender = tokio::spawn(async move {
        let frame = vec![0x5A_u8; 1024];
        loop {
            if let Err(err) = sender_stream.send(&frame).await {
                return err;
            }
        }
    });
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    while stream.outbound_reserved_bytes() < limits.per_stream_queue_bytes {
        assert!(
            tokio::time::Instant::now() < deadline,
            "writer never filled the bounded outbound queue: reserved={} sender_finished={}",
            stream.outbound_reserved_bytes(),
            sender.is_finished()
        );
        assert!(!sender.is_finished(), "sender completed without blocking");
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(
        stream.outbound_reserved_bytes(),
        limits.per_stream_queue_bytes
    );

    stream.close().await.expect("close blocked stream");
    let error = tokio::time::timeout(Duration::from_secs(5), sender)
        .await
        .expect("sender did not wake on close")
        .expect("sender join");
    assert_eq!(error, ChannelError::Closed);
    assert_eq!(stream.outbound_reserved_bytes(), 0);
    assert_eq!(connector.active_stream_count(), 0);
    assert_eq!(connector.reserved_stream_bytes(), 0);

    // Healthy control channel still makes progress after stream close.
    connector_control
        .send(b"heartbeat-after-close")
        .await
        .expect("control send");
    let heartbeat = tokio::time::timeout(Duration::from_secs(5), listener_control.recv())
        .await
        .expect("control recv timeout")
        .expect("control recv")
        .expect("frame");
    assert_eq!(&heartbeat[..], b"heartbeat-after-close");

    // Now repeat with peer loss.
    let (stream2, _accepted2) = open_stream_pair(&connector, &listener, 3).await;
    let sender_stream2 = stream2.clone();
    let sender2 = tokio::spawn(async move {
        let frame = vec![0xA5_u8; 1024];
        loop {
            if let Err(err) = sender_stream2.send(&frame).await {
                return err;
            }
        }
    });
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    while stream2.outbound_reserved_bytes() < limits.per_stream_queue_bytes {
        assert!(
            tokio::time::Instant::now() < deadline,
            "second writer never blocked"
        );
        assert!(
            !sender2.is_finished(),
            "second sender completed without blocking"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    connector.mark_peer_lost().await.expect("peer loss");
    let error2 = tokio::time::timeout(Duration::from_secs(5), sender2)
        .await
        .expect("sender did not wake on peer loss")
        .expect("sender join");
    assert_eq!(error2, ChannelError::Closed);
    assert_eq!(stream2.outbound_reserved_bytes(), 0);
    assert_eq!(connector.connection_state(), RtcConnectionState::Failed);

    let _ = listener.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn slow_consumer_is_bounded_and_receives_every_frame_once_in_order() {
    let limits = SessionLimits::default();
    let (connector, listener) = connect_pair(limits.clone()).await;
    let (stream, accepted) = open_stream_pair(&connector, &listener, 4).await;

    const COUNT: u32 = 3000;
    let sender_stream = stream.clone();
    let sender = tokio::spawn(async move {
        for index in 0..COUNT {
            let mut payload = [0u8; 16];
            payload[..4].copy_from_slice(&index.to_be_bytes());
            sender_stream.send(&payload).await.expect("send frame");
        }
    });

    let stall = tokio::time::sleep(Duration::from_millis(400));
    tokio::pin!(stall);
    let mut saw_bounded = false;
    let mut received = Vec::with_capacity(COUNT as usize);
    let deadline = tokio::time::Instant::now() + Duration::from_secs(15);
    while received.len() < COUNT as usize {
        assert!(
            tokio::time::Instant::now() < deadline,
            "timed out after {} frames; sender_finished={} out_reserved={} in_queued={}",
            received.len(),
            sender.is_finished(),
            stream.outbound_reserved_bytes(),
            accepted.inbound_queued_bytes()
        );
        // While the consumer stalls, the inbound queue must stay bounded.
        assert!(accepted.inbound_queued_bytes() <= limits.receive_queue_bytes);
        saw_bounded |= accepted.inbound_queued_bytes() > 0;
        match tokio::time::timeout(Duration::from_millis(50), accepted.recv()).await {
            Ok(Ok(Some(frame))) => {
                assert_eq!(frame.len(), 16);
                let index = u32::from_be_bytes(frame[..4].try_into().unwrap());
                assert_eq!(index, received.len() as u32, "frame order");
                received.push(index);
            }
            Ok(Ok(None)) => panic!("channel closed early"),
            Ok(Err(err)) => panic!("recv error: {err}"),
            Err(_) => {}
        }
    }
    tokio::time::timeout(Duration::from_secs(15), sender)
        .await
        .expect("sender completion timeout")
        .expect("sender join");
    assert!(saw_bounded, "inbound queue was never observed occupied");
    assert_eq!(
        received,
        (0..COUNT).collect::<Vec<_>>(),
        "every frame delivered exactly once in order"
    );
    assert!(accepted.inbound_queued_bytes() <= limits.receive_queue_bytes);

    connector.close().await.expect("close connector");
    listener.close().await.expect("close listener");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cancellation_wakes_control_and_stream_waiters() {
    let (connector, listener) = make_pair(SessionLimits::default()).await;
    let connector_control = connector
        .control_channel()
        .await
        .expect("connector control");
    connector.close().await.expect("close connector");
    assert!(connector_control.is_closed());
    drop(connector_control);

    let control_wait = tokio::spawn({
        let listener = listener.clone();
        async move { listener.control_channel().await }
    });
    let stream_wait = tokio::spawn({
        let listener = listener.clone();
        async move { listener.next_stream_channel().await }
    });
    tokio::time::sleep(Duration::from_millis(50)).await;
    listener.close().await.expect("close listener");
    let control = tokio::time::timeout(Duration::from_secs(5), control_wait)
        .await
        .expect("control waiter wake timeout")
        .expect("join");
    assert!(matches!(control, Err(RtcError::Closed)));
    let stream = tokio::time::timeout(Duration::from_secs(5), stream_wait)
        .await
        .expect("stream waiter wake timeout")
        .expect("join");
    assert!(matches!(stream, Err(RtcError::Closed)));
    let signaling = listener.next_signaling_event().await;
    assert!(matches!(signaling, Err(RtcError::Closed)));
}

struct ToggleTurnProvider {
    fail: AtomicBool,
}

impl TurnCredentialProvider for ToggleTurnProvider {
    fn credentials(&self) -> Result<TurnCredentials, TurnProviderError> {
        if self.fail.load(Ordering::SeqCst) {
            return Err(TurnProviderError::new("refreshed credentials unavailable"));
        }
        Ok(TurnCredentials::new(
            ["turn:127.0.0.1:3478?transport=udp"],
            "turn-user",
            "turn-secret",
            Duration::from_secs(600),
        ))
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ordinary_matrix_turn_warning_continues_but_relay_only_fails_closed() {
    // Ordinary Matrix mode: no provider produces a warning and direct policy remains usable.
    let ordinary_policy =
        NetworkPolicy::new(StunOption::Disabled, TurnMode::Matrix, false, IpFamily::Any).unwrap();
    let ordinary = RtcSession::new_listener(
        AdapterConfig::loopback_for_tests(Generation::new(11), ordinary_policy)
            .with_network_consent(true),
    )
    .await
    .expect("ordinary Matrix mode continues without TURN");
    ordinary
        .refresh_turn_credentials()
        .await
        .expect("ordinary refresh failure only warns");
    ordinary.close().await.expect("close ordinary");

    // Relay-only mode: loss of refreshed TURN credentials closes the session.
    let relay_policy =
        NetworkPolicy::new(StunOption::Disabled, TurnMode::Matrix, true, IpFamily::Any).unwrap();
    let provider = Arc::new(ToggleTurnProvider {
        fail: AtomicBool::new(false),
    });
    let relay_only = RtcSession::new_listener(
        AdapterConfig::loopback_for_tests(Generation::new(12), relay_policy)
            .with_network_consent(true)
            .with_turn_provider(provider.clone()),
    )
    .await
    .expect("relay-only builds with effective Matrix TURN");
    provider.fail.store(true, Ordering::SeqCst);
    let error = relay_only
        .refresh_turn_credentials()
        .await
        .expect_err("relay-only refresh must fail closed");
    assert!(matches!(error, RtcError::RelayRequired(_)));
    assert_eq!(relay_only.connection_state(), RtcConnectionState::Failed);
    relay_only.close().await.expect("close relay-only");
}

struct RefreshTurnProvider {
    stage: AtomicUsize,
    capture: SocketAddr,
}

impl TurnCredentialProvider for RefreshTurnProvider {
    fn credentials(&self) -> Result<TurnCredentials, TurnProviderError> {
        match self.stage.load(Ordering::SeqCst) {
            0 => Ok(TurnCredentials::new(
                ["turn:127.0.0.1:9?transport=udp"],
                "initial-turn-user",
                "initial-turn-secret",
                Duration::from_secs(600),
            )),
            1 => Ok(TurnCredentials::new(
                [format!("turn:{}?transport=udp", self.capture)],
                "refresh-turn-user-2",
                "refresh-turn-secret-2",
                Duration::from_secs(600),
            )),
            _ => Err(TurnProviderError::new("refreshed credentials unavailable")),
        }
    }
}

fn stun_attr(buf: &mut Vec<u8>, typ: u16, value: &[u8]) {
    buf.extend_from_slice(&typ.to_be_bytes());
    buf.extend_from_slice(&(value.len() as u16).to_be_bytes());
    buf.extend_from_slice(value);
    buf.resize(buf.len().next_multiple_of(4), 0);
}

fn stun_allocate_challenge(request: &[u8]) -> Vec<u8> {
    assert!(request.len() >= 20, "truncated STUN request");
    let mut attrs = Vec::new();
    // ERROR-CODE: 401 Unauthorized.
    stun_attr(&mut attrs, 0x0009, &[0, 0, 4, 1]);
    stun_attr(&mut attrs, 0x0014, b"mxcat-test");
    stun_attr(&mut attrs, 0x0015, b"mxcat-refresh-nonce");
    let mut response = Vec::with_capacity(20 + attrs.len());
    response.extend_from_slice(&0x0113u16.to_be_bytes());
    response.extend_from_slice(&(attrs.len() as u16).to_be_bytes());
    response.extend_from_slice(&0x2112A442u32.to_be_bytes());
    response.extend_from_slice(&request[8..20]);
    response.extend_from_slice(&attrs);
    response
}

fn stun_username(datagram: &[u8]) -> Option<&[u8]> {
    if datagram.len() < 20 || u32::from_be_bytes(datagram[4..8].try_into().ok()?) != 0x2112_A442 {
        return None;
    }
    let mut offset = 20;
    while offset + 4 <= datagram.len() {
        let typ = u16::from_be_bytes(datagram[offset..offset + 2].try_into().ok()?);
        let len = usize::from(u16::from_be_bytes(
            datagram[offset + 2..offset + 4].try_into().ok()?,
        ));
        let value_start = offset + 4;
        let value_end = value_start.checked_add(len)?;
        if value_end > datagram.len() {
            return None;
        }
        if typ == 0x0006 {
            return Some(&datagram[value_start..value_end]);
        }
        offset = value_start + len.div_ceil(4) * 4;
    }
    None
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn turn_refresh_applies_new_credentials_and_server_list_to_driver() {
    let capture = tokio::net::UdpSocket::bind("127.0.0.1:0")
        .await
        .expect("capture socket");
    let capture_addr = capture.local_addr().expect("capture address");
    let provider = Arc::new(RefreshTurnProvider {
        stage: AtomicUsize::new(0),
        capture: capture_addr,
    });
    let policy =
        NetworkPolicy::new(StunOption::Disabled, TurnMode::Matrix, false, IpFamily::Any).unwrap();
    let session = RtcSession::new_connector(
        AdapterConfig::loopback_for_tests(Generation::new(301), policy)
            .with_network_consent(true)
            .with_turn_provider(provider.clone()),
    )
    .await
    .expect("connector");
    let _offer = session.create_offer().await.expect("offer");
    provider.stage.store(1, Ordering::SeqCst);
    session
        .refresh_turn_credentials()
        .await
        .expect("refresh applies immediately");

    let mut buf = [0u8; 2048];
    let saw_refreshed_username = tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            let (len, from) = capture.recv_from(&mut buf).await.expect("capture recv");
            let datagram = &buf[..len];
            if let Some(username) = stun_username(datagram) {
                return username == b"refresh-turn-user-2";
            }
            let challenge = stun_allocate_challenge(datagram);
            capture
                .send_to(&challenge, from)
                .await
                .expect("send challenge");
        }
    })
    .await
    .expect("timed out waiting for refreshed TURN Allocate");
    assert!(
        saw_refreshed_username,
        "refreshed credentials were not applied to the active driver/gatherer"
    );
    session.close().await.expect("close");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn turn_refresh_empty_server_list_fails_closed_on_real_stack() {
    let provider = Arc::new(RefreshTurnProvider {
        stage: AtomicUsize::new(0),
        capture: "127.0.0.1:9".parse().unwrap(),
    });
    let policy =
        NetworkPolicy::new(StunOption::Disabled, TurnMode::Matrix, false, IpFamily::Any).unwrap();
    let session = RtcSession::new_listener(
        AdapterConfig::loopback_for_tests(Generation::new(302), policy)
            .with_network_consent(true)
            .with_turn_provider(provider.clone()),
    )
    .await
    .expect("listener");
    provider.stage.store(2, Ordering::SeqCst);
    let error = session
        .refresh_turn_credentials()
        .await
        .expect_err("empty replacement must fail closed");
    assert!(
        matches!(error, RtcError::TurnRefreshUnsupported(_)),
        "{error}"
    );
    assert_eq!(session.connection_state(), RtcConnectionState::Failed);
    session.close().await.expect("close");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn relay_only_unverified_path_stats_fail_closed() {
    let relay_policy =
        NetworkPolicy::new(StunOption::Disabled, TurnMode::Matrix, true, IpFamily::Any).unwrap();
    let provider = Arc::new(ToggleTurnProvider {
        fail: AtomicBool::new(false),
    });
    let relay_only = RtcSession::new_listener(
        AdapterConfig::loopback_for_tests(Generation::new(13), relay_policy)
            .with_network_consent(true)
            .with_turn_provider(provider),
    )
    .await
    .expect("relay-only builds with effective Matrix TURN");
    let error = relay_only
        .path_stats()
        .await
        .expect_err("relay-only must not accept unverified stats");
    assert!(matches!(error, RtcError::NoIcePath(_)));
    assert_eq!(relay_only.connection_state(), RtcConnectionState::Failed);
    relay_only.close().await.expect("close relay-only");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn rtc_gathering_refuses_unconfirmed_stun_turn_before_provider_or_gather() {
    struct RecordingProvider {
        calls: std::sync::atomic::AtomicUsize,
    }
    impl TurnCredentialProvider for RecordingProvider {
        fn credentials(&self) -> Result<TurnCredentials, TurnProviderError> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            Ok(TurnCredentials::new(
                ["turn:127.0.0.1:3478?transport=udp"],
                "turn-user",
                "turn-secret",
                Duration::from_secs(60),
            ))
        }
    }
    let provider = Arc::new(RecordingProvider {
        calls: std::sync::atomic::AtomicUsize::new(0),
    });
    let policy = NetworkPolicy::new(
        StunOption::replacement(["stun:stun.example.org:3478"]),
        TurnMode::Matrix,
        false,
        IpFamily::Any,
    )
    .unwrap();
    let config = AdapterConfig::loopback_for_tests(Generation::new(77), policy)
        .with_turn_provider(provider.clone());
    let result = RtcSession::new_connector(config).await;
    let error = match result {
        Ok(_) => panic!("unconfirmed STUN/TURN gathering must fail closed"),
        Err(error) => error,
    };
    assert!(
        matches!(error, RtcError::NetworkDisclosureRequired),
        "{error}"
    );
    assert_eq!(provider.calls.load(Ordering::SeqCst), 0);

    // A policy that contacts no external STUN/TURN service builds without consent.
    let host_only = RtcSession::new_listener(AdapterConfig::loopback_for_tests(
        Generation::new(78),
        host_only_policy(),
    ))
    .await
    .expect("host-only policy needs no confirmation");
    host_only.close().await.expect("close");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn local_strict_loopback_pair_host_evidence_or_prflx_rejection() {
    let generation = Generation::new(91);
    let connector = RtcSession::new_connector(loopback_local_config(generation, Some("lo")))
        .await
        .expect("local connector");
    let listener = RtcSession::new_listener(loopback_local_config(generation, Some("lo")))
        .await
        .expect("local listener");
    let (connector, listener, result) = connect_local_sessions(connector, listener).await;

    match result {
        Ok(()) => {
            connector.admit_streams().await.expect("admit connector");
            listener.admit_streams().await.expect("admit listener");
            for session in [&connector, &listener] {
                let stats = wait_for_verified_direct(session).await;
                assert_eq!(stats.path, PathKind::Direct);
                assert!(stats.verified);
                assert_eq!(stats.local_candidate_type, Some(CandidateKind::Host));
                assert_eq!(stats.remote_candidate_type, Some(CandidateKind::Host));
                assert_eq!(stats.local_address.as_deref(), Some("127.0.0.1"));
                assert_eq!(stats.remote_address.as_deref(), Some("127.0.0.1"));
                assert!(stats.local_port.is_some());
                assert!(stats.remote_port.is_some());
                assert_eq!(stats.local_protocol.as_deref(), Some("udp"));
                assert_eq!(stats.remote_protocol.as_deref(), Some("udp"));
                assert_eq!(stats.local_interface.as_deref(), Some("lo"));
                assert_eq!(stats.local_interface_address.as_deref(), Some("127.0.0.1"));
                assert!(stats.selected_pair_id.is_some());
            }
            let (stream, accepted) = open_stream_pair(&connector, &listener, 7).await;
            stream.send(b"local-policy-payload").await.expect("send");
            let received = tokio::time::timeout(TEST_TIMEOUT, accepted.recv())
                .await
                .expect("recv timeout")
                .expect("recv")
                .expect("frame");
            assert_eq!(&received[..], b"local-policy-payload");
        }
        Err(error) => {
            // An authenticated inbound STUN check can create a peer-reflexive
            // candidate inside the pinned stack before the remote host candidate
            // is installed. Strict local mode must reject that selected path.
            assert!(
                matches!(
                    error,
                    RtcError::LocalPolicy(
                        LocalPolicyViolation::PeerReflexiveRemotePath
                            | LocalPolicyViolation::PeerReflexiveLocalPath
                    )
                ),
                "unexpected local loopback failure: {error}"
            );
            assert!(error.to_string().starts_with(LOCAL_POLICY_VIOLATION));
            assert!(
                [&connector, &listener]
                    .iter()
                    .any(|session| session.connection_state() == RtcConnectionState::Failed)
            );
            assert!(connector.admit_streams().await.is_err());
        }
    }

    let _ = connector.close().await;
    let _ = listener.close().await;
}
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn local_strict_loopback_candidates_are_selected_interface_only() {
    let generation = Generation::new(92);
    let connector = RtcSession::new_connector(loopback_local_config(generation, Some("lo")))
        .await
        .expect("local connector");
    let _offer = connector.create_offer().await.expect("offer");
    let (candidates, complete) = collect_candidates(&connector).await;
    assert!(complete);
    assert!(!candidates.is_empty());
    for candidate in candidates {
        assert_eq!(candidate.candidate_type, CandidateKind::Host);
        assert_eq!(candidate.observed_address().as_deref(), Some("127.0.0.1"));
        assert_eq!(candidate.observed_protocol().as_deref(), Some("udp"));
    }
    connector.close().await.expect("close");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn local_strict_policy_rejects_non_host_and_disallowed_remote_candidates() {
    let generation = Generation::new(93);
    let listener = RtcSession::new_listener(loopback_local_config(generation, Some("lo")))
        .await
        .expect("local listener");

    let allowed = CandidateInit {
        candidate: "candidate:1 1 udp 2122260223 127.0.0.1 5000 typ host".to_owned(),
        ..Default::default()
    };
    let outcome = listener
        .add_remote_candidate(&RemoteCandidate {
            version: SIGNAL_VERSION,
            generation,
            candidate: allowed,
        })
        .await
        .expect("allowed candidate");
    assert_eq!(outcome, CandidateOutcome::Queued);

    for line in [
        "candidate:2 1 udp 2122260223 127.0.0.1 5001 typ srflx",
        "candidate:3 1 udp 2122260223 127.0.0.1 5002 typ prflx",
        "candidate:4 1 udp 2122260223 127.0.0.1 5003 typ relay",
        "candidate:5 1 udp 2122260223 10.77.0.2 5004 typ host",
        "candidate:6 1 udp 2122260223 fd00::1 5005 typ host",
        "candidate:7 1 udp 2122260223 host.local 5006 typ host",
        "candidate:not-a-valid-candidate",
    ] {
        let outcome = listener
            .add_remote_candidate(&RemoteCandidate {
                version: SIGNAL_VERSION,
                generation,
                candidate: CandidateInit {
                    candidate: line.to_owned(),
                    ..Default::default()
                },
            })
            .await
            .unwrap_or_else(|err| panic!("candidate should be dropped, not error: {line}: {err}"));
        assert_eq!(outcome, CandidateOutcome::DroppedPolicy, "{line}");
    }
    listener.close().await.expect("close");
}

fn append_sdp_candidate(sdp: &str, candidate: &str) -> String {
    let mut out = sdp.to_owned();
    if !out.ends_with('\n') {
        out.push_str("\r\n");
    }
    out.push_str(candidate);
    if !out.ends_with('\n') {
        out.push_str("\r\n");
    }
    out
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn local_strict_policy_rejects_disallowed_remote_sdp_candidates() {
    let generation = Generation::new(94);
    let connector = RtcSession::new_connector(loopback_local_config(generation, Some("lo")))
        .await
        .expect("connector");
    let offer = connector.create_offer().await.expect("offer");
    connector.close().await.expect("close connector");

    let listener = RtcSession::new_listener(loopback_local_config(generation, Some("lo")))
        .await
        .expect("listener");

    let cases = [
        (
            "a=candidate:1 1 udp 2122260223 127.0.0.1 5000 typ srflx",
            "non_host",
        ),
        (
            "a=candidate:2 1 udp 2122260223 127.0.0.1 5001 typ prflx",
            "prflx",
        ),
        (
            "a=candidate:3 1 udp 2122260223 10.77.0.2 5002 typ host",
            "remote_subnet",
        ),
        ("a=candidate:bad", "malformed"),
    ];
    for (line, label) in cases {
        let remote = RemoteDescription {
            version: offer.version,
            generation: offer.generation,
            sdp_type: SdpType::Offer,
            sdp: append_sdp_candidate(&offer.sdp, line),
        };
        let error = listener
            .accept_remote_description(&remote, &offer.fingerprint)
            .await
            .err()
            .unwrap_or_else(|| panic!("{label} candidate must be rejected"));
        match label {
            "non_host" => assert!(
                matches!(
                    error,
                    RtcError::LocalPolicy(LocalPolicyViolation::NonHostRemote(
                        CandidateKind::ServerReflexive
                    ))
                ),
                "{error}"
            ),
            "prflx" => assert!(
                matches!(
                    error,
                    RtcError::LocalPolicy(LocalPolicyViolation::PeerReflexiveRemotePath)
                ),
                "{error}"
            ),
            "remote_subnet" => assert!(
                matches!(
                    error,
                    RtcError::LocalPolicy(LocalPolicyViolation::RemoteAddressDisallowed(_))
                ),
                "{error}"
            ),
            "malformed" => assert!(
                matches!(
                    error,
                    RtcError::LocalPolicy(LocalPolicyViolation::MalformedCandidateLine)
                ),
                "{error}"
            ),
            _ => unreachable!(),
        }
        assert!(
            error.to_string().starts_with(LOCAL_POLICY_VIOLATION),
            "{error}"
        );
    }

    let allowed_line = "a=candidate:4 1 udp 2122260223 127.0.0.1 5003 typ host";
    let allowed = RemoteDescription {
        version: offer.version,
        generation: offer.generation,
        sdp_type: SdpType::Offer,
        sdp: append_sdp_candidate(&offer.sdp, allowed_line),
    };
    let answer = listener
        .accept_remote_description(&allowed, &offer.fingerprint)
        .await
        .expect("allowed host candidate SDP");
    assert!(answer.is_some());
    listener.close().await.expect("close");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn local_strict_policy_unverified_path_tears_down_with_typed_error() {
    let generation = Generation::new(95);
    let listener = RtcSession::new_listener(loopback_local_config(generation, Some("lo")))
        .await
        .expect("listener");
    let error = listener
        .path_stats()
        .await
        .expect_err("unverified local path must fail closed");
    assert!(
        matches!(
            error,
            RtcError::LocalPolicy(LocalPolicyViolation::MissingSelectedPair)
        ),
        "{error}"
    );
    assert!(error.to_string().starts_with(LOCAL_POLICY_VIOLATION));
    assert_eq!(listener.connection_state(), RtcConnectionState::Failed);
    assert!(matches!(
        listener.admit_streams().await,
        Err(RtcError::Closed)
    ));
    listener.close().await.expect("close");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn local_strict_policy_unsupported_enforcement_fails_build() {
    let generation = Generation::new(96);
    let non_strict = loopback_local_rtc_policy(Some("lo")).with_strict(false);
    let policy = NetworkPolicy::local(non_strict).unwrap();
    let error = match RtcSession::new_listener(AdapterConfig::new(generation, policy)).await {
        Ok(_) => panic!("non-strict local policy must be unsupported"),
        Err(error) => error,
    };
    assert!(
        matches!(error, RtcError::LocalPolicyUnsupported(_)),
        "{error}"
    );
    assert!(error.to_string().starts_with("LOCAL_POLICY_UNSUPPORTED"));

    let policy = NetworkPolicy::local(loopback_local_rtc_policy(Some("lo"))).unwrap();
    let error = match RtcSession::new_listener(
        AdapterConfig::new(generation, policy).with_udp_bind_addrs(vec!["0.0.0.0:0".to_owned()]),
    )
    .await
    {
        Ok(_) => panic!("wildcard local bind must be unsupported"),
        Err(error) => error,
    };
    assert!(
        matches!(error, RtcError::LocalPolicyUnsupported(_)),
        "{error}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn matrix_policy_sdp_candidate_filtering_is_preserved() {
    let generation = Generation::new(97);
    let policy = NetworkPolicy::new(StunOption::Disabled, TurnMode::Off, false, IpFamily::V4)
        .expect("policy");
    let connector = RtcSession::new_connector(AdapterConfig::loopback_for_tests(
        generation,
        policy.clone(),
    ))
    .await
    .expect("connector");
    let listener = RtcSession::new_listener(AdapterConfig::loopback_for_tests(generation, policy))
        .await
        .expect("listener");
    let offer = connector.create_offer().await.expect("offer");
    let remote = RemoteDescription {
        version: offer.version,
        generation: offer.generation,
        sdp_type: SdpType::Offer,
        sdp: append_sdp_candidate(
            &offer.sdp,
            "a=candidate:1 1 udp 2122260223 fd00::1 5000 typ host",
        ),
    };
    let answer = listener
        .accept_remote_description(&remote, &offer.fingerprint)
        .await
        .expect("Matrix family filter drops wrong-family SDP candidate without error");
    assert!(answer.is_some());
    connector.close().await.expect("close connector");
    listener.close().await.expect("close listener");
}
