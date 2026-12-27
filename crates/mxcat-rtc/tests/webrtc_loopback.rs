// SPDX-FileCopyrightText: 2026 mxcat contributors
// SPDX-License-Identifier: MPL-2.0

#![cfg(feature = "webrtc-backend")]

use std::net::SocketAddr;
use std::time::Duration;

use bytes::Bytes;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicUsize, Ordering};

use mxcat_rtc::{
    AdapterConfig, CandidateInit, CandidateKind, CandidateOutcome, ChannelError, ConfigError,
    CreditConfig, DtlsFingerprint, Generation, IpFamily, IpSubnet, LOCAL_POLICY_VIOLATION,
    LocalCandidateEvent, LocalPolicyViolation, LocalRtcPolicy, NetworkPolicy, PathKind,
    RemoteCandidate, RemoteDescription, RtcConnectionState, RtcError, RtcSession, SIGNAL_VERSION,
    SdpType, SessionLimits, SignalingEvent, StunOption, TurnCredentialProvider, TurnCredentials,
    TurnMode, TurnProviderError,
};

const TEST_TIMEOUT: Duration = Duration::from_secs(15);

fn host_only_policy() -> NetworkPolicy {
    NetworkPolicy::new(StunOption::Disabled, TurnMode::Off, false, IpFamily::Any).unwrap()
}

async fn make_pair(limits: SessionLimits) -> (RtcSession, RtcSession) {
    make_pair_with_limits(limits.clone(), limits).await
}

async fn make_pair_with_limits(
    connector_limits: SessionLimits,
    listener_limits: SessionLimits,
) -> (RtcSession, RtcSession) {
    let generation = Generation::new(42);
    let connector_config = AdapterConfig::loopback_for_tests(generation, host_only_policy())
        .with_limits(connector_limits);
    let listener_config = AdapterConfig::loopback_for_tests(generation, host_only_policy())
        .with_limits(listener_limits);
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

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn early_candidate_racing_remote_description_is_never_lost() {
    for attempt in 0..5 {
        let (connector, listener) = make_pair(SessionLimits::default()).await;
        let offer = connector.create_offer().await.expect("offer");
        let connector_candidates = collect_candidates(&connector)
            .await
            .0
            .into_iter()
            .map(|candidate| (candidate.generation, candidate.candidate))
            .collect::<Vec<_>>();
        assert!(!connector_candidates.is_empty());

        let barrier = Arc::new(tokio::sync::Barrier::new(2));
        let remote_offer = RemoteDescription {
            version: offer.version,
            generation: offer.generation,
            sdp_type: offer.sdp_type,
            sdp: offer.sdp.clone(),
        };
        let fingerprint = offer.fingerprint.clone();
        let accept_listener = listener.clone();
        let accept_barrier = Arc::clone(&barrier);
        let accept_task = tokio::spawn(async move {
            accept_barrier.wait().await;
            accept_listener
                .accept_remote_description(&remote_offer, &fingerprint)
                .await
        });
        let candidate_listener = listener.clone();
        let candidate_barrier = Arc::clone(&barrier);
        let candidate_task = tokio::spawn(async move {
            candidate_barrier.wait().await;
            let mut outcomes = Vec::new();
            for (generation, candidate) in connector_candidates {
                let outcome = candidate_listener
                    .add_remote_candidate(&RemoteCandidate {
                        version: SIGNAL_VERSION,
                        generation,
                        candidate,
                    })
                    .await
                    .expect("candidate racing remote description");
                outcomes.push(outcome);
            }
            outcomes
        });

        let answer = accept_task
            .await
            .expect("accept join")
            .expect("accept racing offer")
            .expect("listener answer");
        for outcome in candidate_task.await.expect("candidate join") {
            assert!(
                matches!(
                    outcome,
                    CandidateOutcome::Queued | CandidateOutcome::Applied
                ),
                "attempt {attempt}: candidate outcome {outcome:?}"
            );
        }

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
            .expect("accept answer");
        deliver_candidates(&connector, &listener_candidates)
            .await
            .expect("deliver listener candidates");
        tokio::time::timeout(TEST_TIMEOUT, connector.wait_connected())
            .await
            .expect("connector timeout")
            .expect("connector connected");
        tokio::time::timeout(TEST_TIMEOUT, listener.wait_connected())
            .await
            .expect("listener timeout")
            .expect("listener connected");
        let _ = connector.close().await;
        let _ = listener.close().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn repeated_loopback_connect_never_races_fingerprint_install() {
    for attempt in 0..6 {
        let (connector, listener) = connect_pair(SessionLimits::default()).await;
        assert_eq!(
            connector.fingerprint_state(),
            mxcat_rtc::FingerprintState::Verified,
            "attempt {attempt}"
        );
        assert_eq!(
            listener.fingerprint_state(),
            mxcat_rtc::FingerprintState::Verified,
            "attempt {attempt}"
        );
        let _ = connector.close().await;
        let _ = listener.close().await;
    }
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
    // Positive control: the same loopback setup connects and verifies DTLS with
    // the unaltered fingerprint, so the negative failure below is attributable
    // to the fingerprint mismatch rather than a broken ICE path.
    let (control_connector, control_listener) = connect_pair(SessionLimits::default()).await;
    assert_eq!(
        control_connector.fingerprint_state(),
        mxcat_rtc::FingerprintState::Verified
    );
    assert_eq!(
        control_listener.fingerprint_state(),
        mxcat_rtc::FingerprintState::Verified
    );
    let _ = control_connector.close().await;
    let _ = control_listener.close().await;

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

    // The altered offer makes the listener expect a different DTLS certificate.
    // The pinned stack reports no typed DTLS error, so prove the handshake was
    // attempted instead of treating an arbitrary wait timeout as success: the
    // ICE selected pair must succeed (packets exchanged, Connecting state),
    // the positive control above proves the same setup connects when the
    // fingerprint matches, and DTLS verification must never complete.
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    let mut selected = None;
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
        if let Ok(stats) = listener.path_stats().await
            && stats.verified
        {
            selected = Some(stats);
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let stats = selected
        .expect("ICE selected pair never succeeded; DTLS handshake attempt was not reached");
    assert!(stats.selected_pair_id.is_some());
    assert_eq!(stats.path, PathKind::Direct);
    assert_eq!(
        listener.connection_state(),
        RtcConnectionState::Connecting,
        "ICE is connected and DTLS handshake is underway"
    );
    assert_eq!(
        listener.fingerprint_state(),
        mxcat_rtc::FingerprintState::Pending,
        "mismatched DTLS handshake must not verify the fingerprint"
    );

    // Keep observing: the mismatched DTLS handshake must never complete and no
    // control channel or stream may become usable.
    let observe_deadline = tokio::time::Instant::now() + Duration::from_millis(500);
    while tokio::time::Instant::now() < observe_deadline {
        assert_ne!(
            listener.connection_state(),
            RtcConnectionState::Connected,
            "DTLS must not succeed with a mismatched fingerprint"
        );
        assert_ne!(
            listener.fingerprint_state(),
            mxcat_rtc::FingerprintState::Verified
        );
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    let control =
        tokio::time::timeout(Duration::from_millis(100), listener.control_channel()).await;
    assert!(
        !matches!(control, Ok(Ok(_))),
        "control channel must not open after a failed DTLS handshake"
    );
    assert!(matches!(
        listener.admit_streams().await,
        Err(RtcError::FingerprintNotVerified)
    ));
    assert!(matches!(
        connector.create_stream_channel(1).await,
        Err(RtcError::FingerprintNotVerified | RtcError::StreamsNotAdmitted)
    ));
    match tokio::time::timeout(Duration::from_millis(200), listener.wait_connected()).await {
        Ok(Ok(())) => panic!("handshake must not complete with a mismatched fingerprint"),
        Ok(Err(error)) => assert!(
            matches!(
                error,
                RtcError::FingerprintMismatch
                    | RtcError::FingerprintVerificationFailed(_)
                    | RtcError::NoIcePath(_)
            ),
            "unexpected DTLS failure error: {error:?}"
        ),
        Err(_) => {
            assert_ne!(
                listener.connection_state(),
                RtcConnectionState::Connected,
                "DTLS must not succeed with a mismatched fingerprint"
            );
            assert_ne!(
                listener.fingerprint_state(),
                mxcat_rtc::FingerprintState::Verified
            );
        }
    }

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
async fn loopback_rejects_out_of_range_stream_ids_and_remains_usable() {
    let (connector, listener) = connect_pair(SessionLimits::default()).await;
    for invalid in [0, 4097, 5000, u64::MAX] {
        let error = match connector.create_stream_channel(invalid).await {
            Ok(_) => panic!("stream ID outside 1..=4096 must be rejected"),
            Err(error) => error,
        };
        assert!(
            matches!(error, RtcError::InvalidStreamId(id) if id == invalid),
            "{error:?}"
        );
    }
    assert_eq!(connector.active_stream_count(), 0);
    assert_eq!(listener.active_stream_count(), 0);

    let (boundary, accepted_boundary) = open_stream_pair(&connector, &listener, 4096).await;
    assert_eq!(boundary.label(), "mxcat.v1.tcp.4096");
    assert_eq!(accepted_boundary.label(), "mxcat.v1.tcp.4096");
    boundary.send(b"boundary").await.expect("boundary send");
    let frame = tokio::time::timeout(TEST_TIMEOUT, accepted_boundary.recv())
        .await
        .expect("boundary recv timeout")
        .expect("boundary recv")
        .expect("boundary frame");
    assert_eq!(&frame[..], b"boundary");

    let (next, accepted_next) = open_stream_pair(&connector, &listener, 1).await;
    next.send(b"after-reject").await.expect("next send");
    let frame = tokio::time::timeout(TEST_TIMEOUT, accepted_next.recv())
        .await
        .expect("next recv timeout")
        .expect("next recv")
        .expect("next frame");
    assert_eq!(&frame[..], b"after-reject");
    assert_eq!(connector.connection_state(), RtcConnectionState::Connected);
    assert_eq!(listener.connection_state(), RtcConnectionState::Connected);

    boundary.close().await.expect("close boundary");
    accepted_boundary
        .close()
        .await
        .expect("close accepted boundary");
    next.close().await.expect("close next");
    accepted_next.close().await.expect("close accepted next");
    connector.close().await.expect("close connector");
    listener.close().await.expect("close listener");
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
    let limits = SessionLimits {
        per_stream_queue_bytes: 4 * 1024,
        per_session_queue_bytes: 64 * 1024,
        send_buffer_limit_bytes: 4 * 1024,
        outbound_queue_frames: 4,
        receive_queue_frames: 4,
        receive_queue_bytes: 4 * 1024,
        max_frame_bytes: 1024,
        sctp_receive_buffer_bytes: 8 * 1024,
        credit: CreditConfig {
            initial_receive_credit: 1024,
            max_receive_credit: 4 * 1024,
        },
        ..SessionLimits::default()
    };
    let (connector, listener) = connect_pair(limits.clone()).await;
    let (stream, accepted) = open_stream_pair(&connector, &listener, 4).await;

    // The WebRTC driver buffers several 256-message queues before SCTP receive
    // backpressure engages (the SCTP receive buffer is an independent byte
    // bound). Send far more frames than that pipeline can absorb so the sender
    // cannot finish while the receiver is paused, then drain them all.
    const COUNT: u32 = 2048;
    const FRAME_BYTES: usize = 1024;
    let attempted = Arc::new(AtomicU32::new(0));
    let completed = Arc::new(AtomicU32::new(0));
    let sender_stream = stream.clone();
    let sender_attempted = Arc::clone(&attempted);
    let sender_completed = Arc::clone(&completed);
    let sender = tokio::spawn(async move {
        for index in 0..COUNT {
            sender_attempted.store(index + 1, Ordering::Release);
            let mut payload = [0u8; FRAME_BYTES];
            payload[..4].copy_from_slice(&index.to_be_bytes());
            sender_stream.send(&payload).await.expect("send frame");
            sender_completed.store(index + 1, Ordering::Release);
        }
    });

    // Pause the receiver and wait until the small receive queue is full, the
    // outbound application queue is fully reserved, and the sender is inside a
    // send that the exhausted bounded queues cannot accept.
    let fill_deadline = tokio::time::Instant::now() + Duration::from_secs(15);
    let stalled_queued;
    let stalled_reserved;
    let stalled_send;
    loop {
        assert!(
            tokio::time::Instant::now() < fill_deadline,
            "sender never reached the configured memory bounds: sender_finished={} attempted={} completed={} out_reserved={} in_queued={}",
            sender.is_finished(),
            attempted.load(Ordering::Acquire),
            completed.load(Ordering::Acquire),
            stream.outbound_reserved_bytes(),
            accepted.inbound_queued_bytes()
        );
        assert!(
            !sender.is_finished(),
            "sender completed before the bounded queues filled"
        );
        let queued = accepted.inbound_queued_bytes();
        let reserved = stream.outbound_reserved_bytes();
        assert!(
            queued <= limits.receive_queue_bytes,
            "inbound queue exceeded configured byte bound: {queued} > {}",
            limits.receive_queue_bytes
        );
        assert!(
            reserved <= limits.per_stream_queue_bytes,
            "outbound queue exceeded configured byte bound: {reserved} > {}",
            limits.per_stream_queue_bytes
        );
        let waiting_in_send = attempted.load(Ordering::Acquire) > completed.load(Ordering::Acquire);
        if queued == limits.receive_queue_bytes
            && reserved == limits.per_stream_queue_bytes
            && waiting_in_send
        {
            stalled_queued = queued;
            stalled_reserved = reserved;
            stalled_send = waiting_in_send;
            break;
        }
        tokio::time::sleep(Duration::from_millis(1)).await;
    }
    assert_eq!(stalled_queued, limits.receive_queue_bytes);
    assert_eq!(stalled_reserved, limits.per_stream_queue_bytes);
    assert!(
        !sender.is_finished(),
        "sender must still be stalled on the bounded outbound queue"
    );
    assert!(
        stalled_send,
        "sender must be awaiting send capacity, not merely unfinished"
    );

    // Drain everything; the blocked sender resumes when space is released and
    // every frame arrives exactly once in order while the queue stays bounded.
    let mut received = Vec::with_capacity(COUNT as usize);
    let drain_deadline = tokio::time::Instant::now() + Duration::from_secs(30);
    while received.len() < COUNT as usize {
        let frame = match tokio::time::timeout_at(drain_deadline, accepted.recv()).await {
            Ok(Ok(Some(frame))) => frame,
            Ok(Ok(None)) => panic!("channel closed early after {} frames", received.len()),
            Ok(Err(err)) => panic!("recv error: {err}"),
            Err(_) => panic!(
                "timed out after {} frames; sender_finished={} out_reserved={} in_queued={}",
                received.len(),
                sender.is_finished(),
                stream.outbound_reserved_bytes(),
                accepted.inbound_queued_bytes()
            ),
        };
        assert_eq!(frame.len(), FRAME_BYTES);
        let index = u32::from_be_bytes(frame[..4].try_into().unwrap());
        assert_eq!(index, received.len() as u32, "frame order");
        received.push(index);
        assert!(
            accepted.inbound_queued_bytes() <= limits.receive_queue_bytes,
            "inbound queue exceeded bound while draining"
        );
        assert!(
            stream.outbound_reserved_bytes() <= limits.per_stream_queue_bytes,
            "outbound queue exceeded bound while draining"
        );
    }
    tokio::time::timeout(Duration::from_secs(30), sender)
        .await
        .expect("sender completion timeout")
        .expect("sender join");
    assert_eq!(
        received,
        (0..COUNT).collect::<Vec<_>>(),
        "every frame delivered exactly once in order"
    );
    assert_eq!(accepted.inbound_queued_bytes(), 0);
    // The sender task returns once the frame is queued; the single writer
    // releases its permit after the backend send completes.
    let release_deadline = tokio::time::Instant::now() + Duration::from_secs(15);
    while stream.outbound_reserved_bytes() != 0 {
        assert!(
            tokio::time::Instant::now() < release_deadline,
            "outbound reservations were not released after drain: {} bytes",
            stream.outbound_reserved_bytes()
        );
        tokio::time::sleep(Duration::from_millis(1)).await;
    }

    connector.close().await.expect("close connector");
    listener.close().await.expect("close listener");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn terminal_stream_failure_releases_backend_and_other_channels_progress() {
    let connector_limits = SessionLimits {
        max_frame_bytes: 4096,
        send_buffer_limit_bytes: 16 * 1024,
        per_stream_queue_bytes: 64 * 1024,
        per_session_queue_bytes: 1024 * 1024,
        ..SessionLimits::default()
    };
    let listener_limits = SessionLimits {
        max_frame_bytes: 64,
        sctp_receive_buffer_bytes: 64 * 1024,
        ..SessionLimits::default()
    };
    let (connector, listener) =
        make_pair_with_limits(connector_limits, listener_limits.clone()).await;
    let (connector, listener) = connect_sessions(connector, listener).await;

    let (bad_sender, bad_accepted) = open_stream_pair(&connector, &listener, 1).await;
    let oversized = vec![0xAB_u8; 128];
    bad_sender
        .send(&oversized)
        .await
        .expect("connector sends frame over listener max_frame");
    let error = tokio::time::timeout(TEST_TIMEOUT, bad_accepted.recv())
        .await
        .expect("recv timeout")
        .expect_err("oversized frame must terminate the listener stream channel");
    assert!(
        matches!(error, ChannelError::FrameTooLarge { size: 128, max: 64 }),
        "{error:?}"
    );
    assert!(bad_accepted.is_closed());

    // Retain bad_accepted/bad_sender and push a large burst on the failed
    // stream without draining it. The failed receiver must be closed/released
    // so the shared SCTP association is not stalled for other channels.
    let burst_stream = bad_sender.clone();
    let burst = tokio::spawn(async move {
        let frame = vec![0xCD_u8; 128];
        for _ in 0..4096 {
            if burst_stream.send(&frame).await.is_err() {
                return;
            }
        }
    });
    tokio::time::sleep(Duration::from_millis(100)).await;

    let (stream2, accepted2) = open_stream_pair(&connector, &listener, 2).await;
    const BURST: u32 = 128;
    let sender2 = tokio::spawn(async move {
        for index in 0..BURST {
            let mut frame = [0u8; 32];
            frame[..4].copy_from_slice(&index.to_be_bytes());
            stream2.send(&frame).await.expect("stream2 send");
        }
        stream2
    });
    for expected in 0..BURST {
        let frame = tokio::time::timeout(Duration::from_secs(10), accepted2.recv())
            .await
            .unwrap_or_else(|_| {
                panic!(
                    "other stream stalled after failed stream; sender_finished={}",
                    sender2.is_finished()
                )
            })
            .expect("stream2 recv")
            .expect("stream2 frame");
        assert_eq!(&frame[..4], &expected.to_be_bytes());
    }
    let _stream2 = tokio::time::timeout(Duration::from_secs(10), sender2)
        .await
        .expect("stream2 sender timeout")
        .expect("stream2 sender join");

    let connector_control = connector
        .control_channel()
        .await
        .expect("connector control");
    let listener_control = listener.control_channel().await.expect("listener control");
    connector_control
        .send(b"after-failed-stream")
        .await
        .expect("control send");
    let heartbeat = tokio::time::timeout(Duration::from_secs(5), listener_control.recv())
        .await
        .expect("control recv timeout")
        .expect("control recv")
        .expect("control frame");
    assert_eq!(&heartbeat[..], b"after-failed-stream");

    burst.abort();
    let _ = burst.await;
    let _ = bad_accepted.close().await;
    let _ = bad_sender.close().await;
    let _ = accepted2.close().await;
    let _ = connector.close().await;
    let _ = listener.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn session_queue_budget_accounts_for_both_directions() {
    let limits = SessionLimits {
        max_open_streams: 4,
        per_stream_queue_bytes: 4 * 1024,
        per_session_queue_bytes: 16 * 1024,
        send_buffer_limit_bytes: 4 * 1024,
        outbound_queue_frames: 4,
        receive_queue_frames: 4,
        receive_queue_bytes: 4 * 1024,
        max_frame_bytes: 1024,
        sctp_receive_buffer_bytes: 8 * 1024,
        credit: CreditConfig {
            initial_receive_credit: 1024,
            max_receive_credit: 4 * 1024,
        },
        ..SessionLimits::default()
    };
    limits
        .validate()
        .expect("combined per-stream queue reservation must fit the session budget");
    let (connector, listener) = connect_pair(limits.clone()).await;
    let (connector1, listener1) = open_stream_pair(&connector, &listener, 1).await;
    let (connector2, listener2) = open_stream_pair(&connector, &listener, 2).await;
    let reservation = limits.per_stream_queue_bytes + limits.receive_queue_bytes;
    assert_eq!(connector.active_stream_count(), 2);
    assert_eq!(connector.reserved_stream_bytes(), 2 * reservation);
    assert_eq!(listener.active_stream_count(), 2);
    assert_eq!(listener.reserved_stream_bytes(), 2 * reservation);

    let rejected = connector.create_stream_channel(3).await;
    assert!(
        matches!(rejected, Err(RtcError::QueueBudgetExhausted)),
        "third stream must be rejected by the combined session queue budget: {:?}",
        rejected.as_ref().err()
    );
    assert_eq!(connector.active_stream_count(), 2);
    assert_eq!(connector.reserved_stream_bytes(), 2 * reservation);

    let mut senders = Vec::new();
    for channel in [&connector1, &listener1, &connector2, &listener2] {
        let sender_channel = channel.clone();
        senders.push(tokio::spawn(async move {
            let frame = [0x5A_u8; 1024];
            loop {
                if sender_channel.send(&frame).await.is_err() {
                    break;
                }
            }
        }));
    }

    let connector_channels = [&connector1, &connector2];
    let listener_channels = [&listener1, &listener2];
    let aggregate_queued = |channels: &[&mxcat_rtc::Channel]| -> usize {
        channels
            .iter()
            .map(|channel| channel.outbound_reserved_bytes() + channel.inbound_queued_bytes())
            .sum()
    };

    let deadline = tokio::time::Instant::now() + Duration::from_secs(30);
    loop {
        let connector_queued = aggregate_queued(&connector_channels);
        let listener_queued = aggregate_queued(&listener_channels);
        assert!(
            connector_queued <= limits.per_session_queue_bytes,
            "connector aggregate queued bytes {connector_queued} exceed session budget {}",
            limits.per_session_queue_bytes
        );
        assert!(
            listener_queued <= limits.per_session_queue_bytes,
            "listener aggregate queued bytes {listener_queued} exceed session budget {}",
            limits.per_session_queue_bytes
        );
        let filled = connector_channels
            .iter()
            .chain(listener_channels.iter())
            .all(|channel| {
                channel.outbound_reserved_bytes() == limits.per_stream_queue_bytes
                    && channel.inbound_queued_bytes() == limits.receive_queue_bytes
            });
        if filled {
            break;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "both directions never filled the bounded queues: connector_queued={connector_queued} listener_queued={listener_queued}"
        );
        tokio::time::sleep(Duration::from_millis(1)).await;
    }
    assert_eq!(
        aggregate_queued(&connector_channels),
        limits.per_session_queue_bytes
    );
    assert_eq!(
        aggregate_queued(&listener_channels),
        limits.per_session_queue_bytes
    );

    for sender in &senders {
        sender.abort();
    }
    for sender in senders {
        let _ = sender.await;
    }
    let _ = connector1.close().await;
    let _ = listener1.close().await;
    let _ = connector2.close().await;
    let _ = listener2.close().await;
    let _ = connector.close().await;
    let _ = listener.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn closing_verified_loopback_session_rejects_connected_and_fingerprint_waiters() {
    let (connector, listener) = connect_pair(SessionLimits::default()).await;
    connector.close().await.expect("close connector");
    let connected = tokio::time::timeout(Duration::from_secs(2), connector.wait_connected())
        .await
        .expect("wait_connected timeout");
    assert!(matches!(connected, Err(RtcError::Closed)), "{connected:?}");
    let verified = tokio::time::timeout(
        Duration::from_secs(2),
        connector.wait_fingerprint_verified(),
    )
    .await
    .expect("wait_fingerprint_verified timeout");
    assert!(matches!(verified, Err(RtcError::Closed)), "{verified:?}");
    listener.close().await.expect("close listener");
    assert!(matches!(
        listener.wait_connected().await,
        Err(RtcError::Closed)
    ));
    assert!(matches!(
        listener.wait_fingerprint_verified().await,
        Err(RtcError::Closed)
    ));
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
    initial_capture: SocketAddr,
    capture: SocketAddr,
}

impl TurnCredentialProvider for RefreshTurnProvider {
    fn credentials(&self) -> Result<TurnCredentials, TurnProviderError> {
        match self.stage.load(Ordering::SeqCst) {
            0 => Ok(TurnCredentials::new(
                [format!("turn:{}?transport=udp", self.initial_capture)],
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

fn stun_allocate_forbidden(request: &[u8]) -> Vec<u8> {
    assert!(request.len() >= 20, "truncated STUN request");
    let mut attrs = Vec::new();
    // ERROR-CODE: 403 Forbidden.
    stun_attr(&mut attrs, 0x0009, &[0, 0, 4, 3]);
    let mut response = Vec::with_capacity(20 + attrs.len());
    response.extend_from_slice(&0x0113u16.to_be_bytes());
    response.extend_from_slice(&(attrs.len() as u16).to_be_bytes());
    response.extend_from_slice(&0x2112A442u32.to_be_bytes());
    response.extend_from_slice(&request[8..20]);
    response.extend_from_slice(&attrs);
    response
}

fn stun_find_attr(datagram: &[u8], target: u16) -> Option<(usize, &[u8])> {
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
        if typ == target {
            return Some((offset, &datagram[value_start..value_end]));
        }
        offset = value_start + len.div_ceil(4) * 4;
    }
    None
}

fn stun_attr_value(datagram: &[u8], target: u16) -> Option<&[u8]> {
    stun_find_attr(datagram, target).map(|(_, value)| value)
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn md5(data: &[u8]) -> [u8; 16] {
    const S: [u32; 64] = [
        7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 5, 9, 14, 20, 5, 9, 14, 20, 5,
        9, 14, 20, 5, 9, 14, 20, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 6, 10,
        15, 21, 6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21,
    ];
    let k: Vec<u32> = (0..64)
        .map(|i| (((i + 1) as f64).sin().abs() * 4_294_967_296.0) as u32)
        .collect();
    let bit_len = (data.len() as u64).wrapping_mul(8);
    let mut msg = data.to_vec();
    msg.push(0x80);
    while msg.len() % 64 != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bit_len.to_le_bytes());
    let (mut a0, mut b0, mut c0, mut d0) = (0x6745_2301u32, 0xefcd_ab89, 0x98ba_dcfe, 0x1032_5476);
    for chunk in msg.as_chunks::<64>().0 {
        let mut m = [0u32; 16];
        for (index, word) in m.iter_mut().enumerate() {
            *word = u32::from_le_bytes(chunk[index * 4..index * 4 + 4].try_into().unwrap());
        }
        let (mut a, mut b, mut c, mut d): (u32, u32, u32, u32) = (a0, b0, c0, d0);
        for i in 0..64 {
            let (f, g) = match i {
                0..=15 => ((b & c) | (!b & d), i),
                16..=31 => ((d & b) | (!d & c), (5 * i + 1) % 16),
                32..=47 => (b ^ c ^ d, (3 * i + 5) % 16),
                _ => (c ^ (b | !d), (7 * i) % 16),
            };
            let temp = d;
            d = c;
            c = b;
            b = b.wrapping_add(
                a.wrapping_add(f)
                    .wrapping_add(k[i])
                    .wrapping_add(m[g])
                    .rotate_left(S[i]),
            );
            a = temp;
        }
        a0 = a0.wrapping_add(a);
        b0 = b0.wrapping_add(b);
        c0 = c0.wrapping_add(c);
        d0 = d0.wrapping_add(d);
    }
    let mut out = [0u8; 16];
    out[..4].copy_from_slice(&a0.to_le_bytes());
    out[4..8].copy_from_slice(&b0.to_le_bytes());
    out[8..12].copy_from_slice(&c0.to_le_bytes());
    out[12..].copy_from_slice(&d0.to_le_bytes());
    out
}

fn sha1(data: &[u8]) -> [u8; 20] {
    let bit_len = (data.len() as u64).wrapping_mul(8);
    let mut msg = data.to_vec();
    msg.push(0x80);
    while msg.len() % 64 != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bit_len.to_be_bytes());
    let mut h = [
        0x6745_2301u32,
        0xefcd_ab89,
        0x98ba_dcfe,
        0x1032_5476,
        0xc3d2_e1f0,
    ];
    for chunk in msg.as_chunks::<64>().0 {
        let mut w = [0u32; 80];
        for (index, word) in w.iter_mut().take(16).enumerate() {
            *word = u32::from_be_bytes(chunk[index * 4..index * 4 + 4].try_into().unwrap());
        }
        for i in 16..80 {
            w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1);
        }
        let (mut a, mut b, mut c, mut d, mut e) = (h[0], h[1], h[2], h[3], h[4]);
        for (i, word) in w.iter().enumerate() {
            let (f, k) = match i {
                0..=19 => ((b & c) | (!b & d), 0x5a82_7999),
                20..=39 => (b ^ c ^ d, 0x6ed9_eba1),
                40..=59 => ((b & c) | (b & d) | (c & d), 0x8f1b_bcdc),
                _ => (b ^ c ^ d, 0xca62_c1d6),
            };
            let temp = a
                .rotate_left(5)
                .wrapping_add(f)
                .wrapping_add(e)
                .wrapping_add(k)
                .wrapping_add(*word);
            e = d;
            d = c;
            c = b.rotate_left(30);
            b = a;
            a = temp;
        }
        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
    }
    let mut out = [0u8; 20];
    for (index, word) in h.iter().enumerate() {
        out[index * 4..index * 4 + 4].copy_from_slice(&word.to_be_bytes());
    }
    out
}

fn hmac_sha1(key: &[u8], data: &[u8]) -> [u8; 20] {
    let mut block = [0u8; 64];
    if key.len() > 64 {
        block[..20].copy_from_slice(&sha1(key));
    } else {
        block[..key.len()].copy_from_slice(key);
    }
    let mut inner = Vec::with_capacity(64 + data.len());
    inner.extend(block.iter().map(|byte| byte ^ 0x36));
    inner.extend_from_slice(data);
    let inner_hash = sha1(&inner);
    let mut outer = Vec::with_capacity(64 + 20);
    outer.extend(block.iter().map(|byte| byte ^ 0x5c));
    outer.extend_from_slice(&inner_hash);
    sha1(&outer)
}

fn stun_message_integrity_valid(datagram: &[u8], username: &str, password: &str) -> bool {
    const REALM: &str = "mxcat-test";
    let Some((mi_offset, mi_value)) = stun_find_attr(datagram, 0x0008) else {
        return false;
    };
    if mi_value.len() != 20 {
        return false;
    }
    if stun_attr_value(datagram, 0x0006) != Some(username.as_bytes()) {
        return false;
    }
    let Ok(length) = u16::try_from(mi_offset + 24 - 20) else {
        return false;
    };
    let mut prefix = datagram[..mi_offset].to_vec();
    prefix[2..4].copy_from_slice(&length.to_be_bytes());
    let key = md5(format!("{username}:{REALM}:{password}").as_bytes());
    hmac_sha1(&key, &prefix).as_slice() == mi_value
}

#[test]
fn turn_test_crypto_matches_rfc_vectors() {
    assert_eq!(hex(&md5(b"")), "d41d8cd98f00b204e9800998ecf8427e");
    assert_eq!(hex(&md5(b"abc")), "900150983cd24fb0d6963f7d28e17f72");
    assert_eq!(
        hex(&sha1(b"abc")),
        "a9993e364706816aba3e25717850c26c9cd0d89d"
    );
    assert_eq!(
        hex(&hmac_sha1(&[0x0b; 20], b"Hi There")),
        "b617318655057264e28bc0b6fb378c8ef146be00"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn turn_refresh_applies_new_credentials_and_server_list_to_driver() {
    let initial_capture = tokio::net::UdpSocket::bind("127.0.0.1:0")
        .await
        .expect("initial capture socket");
    let initial_capture_addr = initial_capture
        .local_addr()
        .expect("initial capture address");
    let capture = tokio::net::UdpSocket::bind("127.0.0.1:0")
        .await
        .expect("capture socket");
    let capture_addr = capture.local_addr().expect("capture address");
    let provider = Arc::new(RefreshTurnProvider {
        stage: AtomicUsize::new(0),
        initial_capture: initial_capture_addr,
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
    let mut buf = [0u8; 2048];
    let saw_initial_username = tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            let (len, from) = initial_capture
                .recv_from(&mut buf)
                .await
                .expect("initial capture recv");
            let datagram = &buf[..len];
            if stun_attr_value(datagram, 0x0006).is_some() {
                let valid = stun_message_integrity_valid(
                    datagram,
                    "initial-turn-user",
                    "initial-turn-secret",
                );
                let refusal = stun_allocate_forbidden(datagram);
                initial_capture
                    .send_to(&refusal, from)
                    .await
                    .expect("send initial refusal");
                return valid;
            }
            let challenge = stun_allocate_challenge(datagram);
            initial_capture
                .send_to(&challenge, from)
                .await
                .expect("send initial challenge");
        }
    })
    .await
    .expect("timed out waiting for initial TURN Allocate");
    assert!(
        saw_initial_username,
        "initial Allocate HMAC must use initial credentials"
    );
    let (initial_candidates, initial_complete) = collect_candidates(&session).await;
    assert!(initial_complete);
    assert!(
        !initial_candidates.is_empty(),
        "initial gathering must forward local candidates"
    );

    provider.stage.store(1, Ordering::SeqCst);
    session
        .refresh_turn_credentials()
        .await
        .expect("refresh applies immediately");

    let saw_refreshed_username = tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            let (len, from) = capture.recv_from(&mut buf).await.expect("capture recv");
            let datagram = &buf[..len];
            if stun_attr_value(datagram, 0x0006) == Some(&b"refresh-turn-user-2"[..]) {
                let valid = stun_message_integrity_valid(
                    datagram,
                    "refresh-turn-user-2",
                    "refresh-turn-secret-2",
                );
                let refusal = stun_allocate_forbidden(datagram);
                capture.send_to(&refusal, from).await.expect("send refusal");
                return valid;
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
    let (_restarted_candidates, restarted_complete) = collect_candidates(&session).await;
    assert!(
        restarted_complete,
        "restarted gathering must emit a second IceGatheringComplete"
    );
    session.close().await.expect("close");
}

struct RotatingTurnProvider {
    stage: AtomicUsize,
    capture: SocketAddr,
}

impl TurnCredentialProvider for RotatingTurnProvider {
    fn credentials(&self) -> Result<TurnCredentials, TurnProviderError> {
        let url = format!("turn:{}?transport=udp", self.capture);
        match self.stage.load(Ordering::SeqCst) {
            0 => Ok(TurnCredentials::new(
                [url],
                "initial-turn-user",
                "initial-turn-secret",
                Duration::from_secs(600),
            )),
            1 => Ok(TurnCredentials::new(
                [url],
                "refresh-turn-user-2",
                "refresh-turn-secret-2",
                Duration::from_secs(600),
            )),
            _ => Err(TurnProviderError::new("refreshed credentials unavailable")),
        }
    }
}

struct FixedTurnProvider {
    url: String,
    username: String,
    password: String,
}

impl TurnCredentialProvider for FixedTurnProvider {
    fn credentials(&self) -> Result<TurnCredentials, TurnProviderError> {
        Ok(TurnCredentials::new(
            [self.url.clone()],
            self.username.clone(),
            self.password.clone(),
            Duration::from_secs(600),
        ))
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn turn_refresh_same_url_rotation_verifies_new_password_hmac() {
    let capture = tokio::net::UdpSocket::bind("127.0.0.1:0")
        .await
        .expect("capture socket");
    let capture_addr = capture.local_addr().expect("capture address");
    let provider = Arc::new(RotatingTurnProvider {
        stage: AtomicUsize::new(0),
        capture: capture_addr,
    });
    let policy =
        NetworkPolicy::new(StunOption::Disabled, TurnMode::Matrix, false, IpFamily::Any).unwrap();
    let session = RtcSession::new_connector(
        AdapterConfig::loopback_for_tests(Generation::new(303), policy)
            .with_network_consent(true)
            .with_turn_provider(provider.clone()),
    )
    .await
    .expect("connector");
    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
    let server = tokio::spawn(async move {
        let mut buf = [0u8; 2048];
        loop {
            let (len, from) = capture.recv_from(&mut buf).await.expect("capture recv");
            let datagram = &buf[..len];
            if let Some(username) = stun_attr_value(datagram, 0x0006) {
                let username = String::from_utf8_lossy(username).into_owned();
                let valid_initial = stun_message_integrity_valid(
                    datagram,
                    "initial-turn-user",
                    "initial-turn-secret",
                );
                let valid_refresh = stun_message_integrity_valid(
                    datagram,
                    "refresh-turn-user-2",
                    "refresh-turn-secret-2",
                );
                let _ = tx.send((username, valid_initial, valid_refresh));
            }
            let challenge = stun_allocate_challenge(datagram);
            let _ = capture.send_to(&challenge, from).await;
        }
    });

    let _offer = session.create_offer().await.expect("offer");
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    loop {
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        let (username, valid_initial, valid_refresh) = tokio::time::timeout(remaining, rx.recv())
            .await
            .expect("timed out waiting for initial TURN Allocate")
            .expect("event channel closed");
        if username == "initial-turn-user" {
            assert!(
                valid_initial,
                "initial Allocate HMAC must use initial password"
            );
            assert!(
                !valid_refresh,
                "initial Allocate must not validate with the rotated password"
            );
            break;
        }
    }

    // Rotate username/password while keeping the exact same capture URL.
    provider.stage.store(1, Ordering::SeqCst);
    session
        .refresh_turn_credentials()
        .await
        .expect("same-URL credential rotation");
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    loop {
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        let (username, valid_initial, valid_refresh) = tokio::time::timeout(remaining, rx.recv())
            .await
            .expect("timed out waiting for rotated TURN Allocate")
            .expect("event channel closed");
        if username == "refresh-turn-user-2" {
            assert!(
                valid_refresh,
                "rotated Allocate MESSAGE-INTEGRITY must validate with the new password"
            );
            assert!(
                !valid_initial,
                "rotated Allocate must not validate with the initial password"
            );
            break;
        }
    }
    session.close().await.expect("close");
    server.abort();
    let _ = server.await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn uppercase_turn_transport_uri_reaches_real_stack_after_canonicalization() {
    let capture = tokio::net::UdpSocket::bind("127.0.0.1:0")
        .await
        .expect("capture socket");
    let capture_addr = capture.local_addr().expect("capture address");
    let provider = Arc::new(FixedTurnProvider {
        url: format!("TURN:{capture_addr}?TRANSPORT=UDP"),
        username: "case-turn-user".to_owned(),
        password: "case-turn-secret".to_owned(),
    });
    let policy =
        NetworkPolicy::new(StunOption::Disabled, TurnMode::Matrix, false, IpFamily::Any).unwrap();
    let session = RtcSession::new_connector(
        AdapterConfig::loopback_for_tests(Generation::new(304), policy)
            .with_network_consent(true)
            .with_turn_provider(provider),
    )
    .await
    .expect("connector");
    let _offer = session
        .create_offer()
        .await
        .expect("offer with uppercase TURN URI canonicalized for rtc-ice");

    let mut buf = [0u8; 2048];
    let saw_authenticated_allocate = tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            let (len, from) = capture.recv_from(&mut buf).await.expect("capture recv");
            let datagram = &buf[..len];
            if stun_attr_value(datagram, 0x0006) == Some(&b"case-turn-user"[..]) {
                return stun_message_integrity_valid(
                    datagram,
                    "case-turn-user",
                    "case-turn-secret",
                );
            }
            let challenge = stun_allocate_challenge(datagram);
            capture
                .send_to(&challenge, from)
                .await
                .expect("send challenge");
        }
    })
    .await
    .expect("uppercase TURN URI did not reach the real stack gatherer");
    assert!(
        saw_authenticated_allocate,
        "uppercase TURN URI Allocate must authenticate with configured password"
    );
    session.close().await.expect("close");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn turn_refresh_empty_server_list_fails_closed_on_real_stack() {
    let provider = Arc::new(RefreshTurnProvider {
        stage: AtomicUsize::new(0),
        initial_capture: "127.0.0.1:9".parse().unwrap(),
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

async fn connect_strict_loopback_with_retry(
    first_generation: u64,
    make_config: impl Fn(Generation) -> AdapterConfig,
) -> (RtcSession, RtcSession) {
    let mut last_error = None;
    for attempt in 0..8 {
        let generation = Generation::new(first_generation + attempt);
        let connector = RtcSession::new_connector(make_config(generation))
            .await
            .expect("local connector");
        let listener = RtcSession::new_listener(make_config(generation))
            .await
            .expect("local listener");
        let (connector, listener, result) = connect_local_sessions(connector, listener).await;
        match result {
            Ok(()) => return (connector, listener),
            Err(error) => {
                let retryable = matches!(
                    error,
                    RtcError::LocalPolicy(
                        LocalPolicyViolation::PeerReflexiveRemotePath
                            | LocalPolicyViolation::PeerReflexiveLocalPath
                    )
                );
                let _ = connector.close().await;
                let _ = listener.close().await;
                assert!(
                    retryable,
                    "strict loopback failed with unexpected error on attempt {attempt}: {error}"
                );
                last_error = Some(error);
            }
        }
    }
    panic!(
        "strict local loopback never reached a verified Host/Host connection in 8 attempts; last error: {last_error:?}"
    );
}

async fn assert_strict_loopback_stats(
    session: &RtcSession,
    expected_address: &str,
    expected_interface: Option<&str>,
) {
    let stats = wait_for_verified_direct(session).await;
    assert_eq!(stats.path, PathKind::Direct);
    assert!(stats.verified);
    assert_eq!(stats.local_candidate_type, Some(CandidateKind::Host));
    assert!(matches!(
        stats.remote_candidate_type,
        Some(CandidateKind::Host | CandidateKind::PeerReflexive)
    ));
    assert_eq!(stats.local_address.as_deref(), Some(expected_address));
    assert_eq!(stats.remote_address.as_deref(), Some(expected_address));
    assert!(stats.local_port.is_some());
    assert!(stats.remote_port.is_some());
    assert_eq!(stats.local_protocol.as_deref(), Some("udp"));
    assert_eq!(stats.remote_protocol.as_deref(), Some("udp"));
    assert_eq!(stats.local_interface.as_deref(), expected_interface);
    assert_eq!(
        stats.local_interface_address.as_deref(),
        Some(expected_address)
    );
    assert!(stats.selected_pair_id.is_some());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn local_strict_loopback_pair_connects_and_streams() {
    let (connector, listener) =
        connect_strict_loopback_with_retry(91, |g| loopback_local_config(g, Some("lo"))).await;
    connector.admit_streams().await.expect("admit connector");
    listener.admit_streams().await.expect("admit listener");
    for session in [&connector, &listener] {
        assert_strict_loopback_stats(session, "127.0.0.1", Some("lo")).await;
    }
    let (stream, accepted) = open_stream_pair(&connector, &listener, 7).await;
    stream.send(b"local-policy-payload").await.expect("send");
    let received = tokio::time::timeout(TEST_TIMEOUT, accepted.recv())
        .await
        .expect("recv timeout")
        .expect("recv")
        .expect("frame");
    assert_eq!(&received[..], b"local-policy-payload");
    let _ = stream.close().await;
    let _ = accepted.close().await;
    let _ = connector.close().await;
    let _ = listener.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn local_strict_loopback_rejects_prflx_candidates_sdp_and_selected_pair() {
    let generation = Generation::new(991);
    let listener = RtcSession::new_listener(loopback_local_config(generation, Some("lo")))
        .await
        .expect("local listener");
    let allowed = CandidateInit {
        candidate: "candidate:1 1 udp 2122260223 127.0.0.1 5000 typ host".to_owned(),
        ..Default::default()
    };
    assert_eq!(
        listener
            .add_remote_candidate(&RemoteCandidate {
                version: SIGNAL_VERSION,
                generation,
                candidate: allowed,
            })
            .await
            .expect("allowed host candidate"),
        CandidateOutcome::Queued
    );
    for line in [
        "candidate:2 1 udp 2122260223 127.0.0.1 5001 typ prflx",
        "candidate:3 1 tcp 2122260223 127.0.0.1 5002 typ host",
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
            .expect("candidate should be dropped, not error");
        assert_eq!(outcome, CandidateOutcome::DroppedPolicy, "{line}");
    }
    let connector = RtcSession::new_connector(loopback_local_config(generation, Some("lo")))
        .await
        .expect("connector");
    let offer = connector.create_offer().await.expect("offer");
    let remote = RemoteDescription {
        version: offer.version,
        generation: offer.generation,
        sdp_type: SdpType::Offer,
        sdp: append_sdp_candidate(
            &offer.sdp,
            "a=candidate:4 1 udp 2122260223 127.0.0.1 5003 typ prflx",
        ),
    };
    let error = match listener
        .accept_remote_description(&remote, &offer.fingerprint)
        .await
    {
        Err(error) => error,
        Ok(_) => panic!("PRFLX remote SDP candidate must be rejected"),
    };
    assert!(
        matches!(
            error,
            RtcError::LocalPolicy(LocalPolicyViolation::PeerReflexiveRemotePath)
        ),
        "{error}"
    );
    assert!(error.to_string().starts_with(LOCAL_POLICY_VIOLATION));

    let policy = NetworkPolicy::local(loopback_local_rtc_policy(Some("lo"))).unwrap();
    let violation = policy
        .validate_selected_pair(
            CandidateKind::PeerReflexive,
            Some("127.0.0.1"),
            Some("udp"),
            CandidateKind::Host,
            Some("127.0.0.1"),
            Some("udp"),
        )
        .expect_err("local PRFLX selected pair must be rejected");
    assert!(matches!(
        violation,
        LocalPolicyViolation::PeerReflexiveLocalPath
    ));
    // Trickle ICE on loopback can classify the peer's arriving checks as
    // peer-reflexive before its candidate event is processed. The loopback
    // test policy accepts that selected pair only after validating the
    // remote address against the permitted loopback subnet.
    policy
        .validate_selected_pair(
            CandidateKind::Host,
            Some("127.0.0.1"),
            Some("udp"),
            CandidateKind::PeerReflexive,
            Some("127.0.0.1"),
            Some("udp"),
        )
        .expect("loopback test policy allows permitted remote PRFLX pair");
    let _ = connector.close().await;
    let _ = listener.close().await;
}

fn loopback_local_rtc_policy_v6(interface_name: Option<&str>) -> LocalRtcPolicy {
    let subnet = IpSubnet::parse("::1/128").unwrap();
    LocalRtcPolicy::loopback_for_tests(
        "::1".parse().unwrap(),
        interface_name.map(str::to_owned),
        [subnet],
        [subnet],
    )
    .unwrap()
}

fn loopback_local_config_v6(generation: Generation, interface_name: Option<&str>) -> AdapterConfig {
    let policy = NetworkPolicy::local(loopback_local_rtc_policy_v6(interface_name)).unwrap();
    AdapterConfig::new(generation, policy)
        .with_udp_bind_addrs(vec!["[::1]:0".to_owned()])
        .with_allow_loopback_candidate(true)
        .with_ice_timeouts(
            Some(Duration::from_secs(2)),
            Some(Duration::from_secs(4)),
            Some(Duration::from_secs(1)),
        )
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn local_strict_ipv6_loopback_pair_connects_and_streams() {
    if tokio::net::UdpSocket::bind("[::1]:0").await.is_err() {
        eprintln!("skipping IPv6 strict loopback test: [::1] UDP bind unavailable");
        return;
    }
    let (connector, listener) =
        connect_strict_loopback_with_retry(101, |g| loopback_local_config_v6(g, Some("lo"))).await;
    connector.admit_streams().await.expect("admit connector");
    listener.admit_streams().await.expect("admit listener");
    for session in [&connector, &listener] {
        assert_strict_loopback_stats(session, "::1", Some("lo")).await;
    }
    let (stream, accepted) = open_stream_pair(&connector, &listener, 8).await;
    stream.send(b"ipv6-local-payload").await.expect("send");
    let received = tokio::time::timeout(TEST_TIMEOUT, accepted.recv())
        .await
        .expect("recv timeout")
        .expect("recv")
        .expect("frame");
    assert_eq!(&received[..], b"ipv6-local-payload");
    let _ = stream.close().await;
    let _ = accepted.close().await;
    let _ = connector.close().await;
    let _ = listener.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn local_strict_interface_name_is_metadata_only_and_bind_ip_is_enforced() {
    let subnet = IpSubnet::parse("127.0.0.1/32").unwrap();
    let policy = NetworkPolicy::local(
        LocalRtcPolicy::loopback_for_tests(
            "127.0.0.1".parse().unwrap(),
            Some("definitely-not-loopback0".to_owned()),
            [subnet],
            [subnet],
        )
        .unwrap(),
    )
    .unwrap();
    let config = AdapterConfig::new(Generation::new(998), policy)
        .with_udp_bind_addrs(vec!["127.0.0.1:0".to_owned()])
        .with_allow_loopback_candidate(true)
        .with_ice_timeouts(
            Some(Duration::from_secs(2)),
            Some(Duration::from_secs(4)),
            Some(Duration::from_secs(1)),
        );
    assert_eq!(
        config.selected_interface_name(),
        Some("definitely-not-loopback0")
    );
    let session = RtcSession::new_listener(config)
        .await
        .expect("interface name is advisory metadata; UDP bind follows interface IP");
    session.close().await.expect("close");

    let policy = NetworkPolicy::local(loopback_local_rtc_policy(Some("lo"))).unwrap();
    let error = RtcSession::new_listener(
        AdapterConfig::new(Generation::new(999), policy)
            .with_udp_bind_addrs(vec!["127.0.0.2:0".to_owned()]),
    )
    .await
    .err()
    .expect("mismatched bind IP must be rejected even with a matching interface name");
    assert!(
        matches!(error, RtcError::LocalPolicyUnsupported(_)),
        "{error}"
    );
    assert!(
        error
            .to_string()
            .contains("must equal selected interface address 127.0.0.1"),
        "{error}"
    );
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
        candidate: "candidate:1 1 UDP 2122260223 127.0.0.1 5000 typ host".to_owned(),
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
        "candidate:8 1 tcp 2122260223 127.0.0.1 5007 typ host",
        "candidate:9 1 TCP 2122260223 127.0.0.1 5008 typ host",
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
        (
            "a=candidate:5 1 tcp 2122260223 127.0.0.1 5004 typ host",
            "tcp",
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
            "tcp" => assert!(
                matches!(
                    &error,
                    RtcError::LocalPolicy(LocalPolicyViolation::ProtocolNotUdp {
                        side: "remote",
                        protocol: Some(protocol),
                    }) if protocol.eq_ignore_ascii_case("tcp")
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

    let allowed_line = "a=candidate:4 1 UDP 2122260223 127.0.0.1 5003 typ host";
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
async fn oversized_session_queue_capacities_are_rejected_without_panicking() {
    let generation = Generation::new(1000);
    for limits in [
        SessionLimits {
            signaling_queue_capacity: usize::MAX,
            ..SessionLimits::default()
        },
        SessionLimits {
            incoming_channel_queue_capacity: usize::MAX,
            ..SessionLimits::default()
        },
    ] {
        let error = RtcSession::new_listener(
            AdapterConfig::loopback_for_tests(generation, host_only_policy()).with_limits(limits),
        )
        .await
        .err()
        .expect("oversized session queue capacity must fail validation");
        assert!(
            matches!(error, RtcError::Config(ConfigError::LimitTooLarge)),
            "{error}"
        );
    }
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
