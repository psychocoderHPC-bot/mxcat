// SPDX-FileCopyrightText: 2026 mxcat contributors
// SPDX-License-Identifier: MPL-2.0

use std::time::Duration;

use mxcat_rtc::{
    CandidateKind, CandidatePairSnapshot, CandidateSnapshot, NO_ICE_PATH, PairState, PathKind,
    PathSnapshot, PathStats, RelayOnlyViolation, RelayProtocol, RtcError, SelectedPairSnapshot,
};

fn candidate(id: &str, kind: CandidateKind, relay: Option<RelayProtocol>) -> CandidateSnapshot {
    CandidateSnapshot {
        id: id.to_owned(),
        candidate_type: kind,
        protocol: "udp".to_owned(),
        relay_protocol: relay,
        address: Some("127.0.0.1".to_owned()),
        port: Some(5000),
        url: None,
    }
}

fn pair(id: &str, local: &str, remote: &str, state: PairState) -> CandidatePairSnapshot {
    CandidatePairSnapshot {
        id: id.to_owned(),
        transport_id: "T".to_owned(),
        local_candidate_id: local.to_owned(),
        remote_candidate_id: remote.to_owned(),
        state,
        nominated: state == PairState::Succeeded,
        bytes_sent: 1000,
        bytes_received: 2000,
        packets_sent: 10,
        packets_received: 20,
        current_round_trip_time: Some(Duration::from_millis(12)),
        total_round_trip_time: Some(Duration::from_millis(40)),
        responses_received: 4,
    }
}

fn snapshot(
    selected: Option<&str>,
    local: CandidateSnapshot,
    remote: CandidateSnapshot,
    pair: CandidatePairSnapshot,
) -> PathSnapshot {
    PathSnapshot {
        selected_candidate_pair_id: selected.map(str::to_owned),
        pairs: vec![pair],
        local_candidates: vec![local],
        remote_candidates: vec![remote],
    }
}

#[test]
fn no_selected_pair_is_unknown_and_unverified() {
    let stats = PathStats::from_snapshot(&PathSnapshot::default());
    assert_eq!(stats.path, PathKind::Unknown);
    assert!(!stats.verified);
    assert!(stats.local_candidate_type.is_none());
    assert!(stats.remote_candidate_type.is_none());

    let snap = snapshot(
        None,
        candidate("L", CandidateKind::Host, None),
        candidate("R", CandidateKind::Host, None),
        pair("P", "L", "R", PairState::Succeeded),
    );
    let stats = PathStats::from_snapshot(&snap);
    assert_eq!(stats.path, PathKind::Unknown);
    assert!(!stats.verified);
}

#[test]
fn unknown_pair_id_or_failed_state_is_not_claimed() {
    let snap = snapshot(
        Some("missing"),
        candidate("L", CandidateKind::Host, None),
        candidate("R", CandidateKind::Host, None),
        pair("P", "L", "R", PairState::Succeeded),
    );
    let stats = PathStats::from_snapshot(&snap);
    assert_eq!(stats.path, PathKind::Unknown);
    assert!(!stats.verified);

    for state in [
        PairState::Frozen,
        PairState::Waiting,
        PairState::InProgress,
        PairState::Failed,
        PairState::Unspecified,
    ] {
        let snap = snapshot(
            Some("P"),
            candidate("L", CandidateKind::Host, None),
            candidate("R", CandidateKind::Host, None),
            pair("P", "L", "R", state),
        );
        let stats = PathStats::from_snapshot(&snap);
        assert_eq!(stats.path, PathKind::Unknown, "state {state:?}");
        assert!(!stats.verified, "state {state:?}");
    }
}

#[test]
fn missing_or_unknown_candidate_types_stay_unknown() {
    let snap = snapshot(
        Some("P"),
        candidate("L", CandidateKind::Host, None),
        candidate("R", CandidateKind::Host, None),
        pair("P", "L", "missing", PairState::Succeeded),
    );
    let stats = PathStats::from_snapshot(&snap);
    assert_eq!(stats.path, PathKind::Unknown);
    assert!(!stats.verified);
    assert_eq!(stats.selected_pair_id.as_deref(), Some("P"));
    assert_eq!(stats.bytes_sent, 1000);

    let snap = snapshot(
        Some("P"),
        candidate("L", CandidateKind::Unknown, None),
        candidate("R", CandidateKind::Host, None),
        pair("P", "L", "R", PairState::Succeeded),
    );
    let stats = PathStats::from_snapshot(&snap);
    assert_eq!(stats.path, PathKind::Unknown);
    assert!(!stats.verified);
}

#[test]
fn succeeded_non_relay_pair_is_direct() {
    for (local, remote) in [
        (CandidateKind::Host, CandidateKind::Host),
        (CandidateKind::ServerReflexive, CandidateKind::Host),
        (CandidateKind::Host, CandidateKind::PeerReflexive),
    ] {
        let snap = snapshot(
            Some("P"),
            candidate("L", local, None),
            candidate("R", remote, None),
            pair("P", "L", "R", PairState::Succeeded),
        );
        let stats = PathStats::from_snapshot(&snap);
        assert_eq!(stats.path, PathKind::Direct, "{local:?}/{remote:?}");
        assert!(stats.verified);
        assert_eq!(stats.local_candidate_type, Some(local));
        assert_eq!(stats.remote_candidate_type, Some(remote));
        assert_eq!(stats.bytes_sent, 1000);
        assert_eq!(stats.bytes_received, 2000);
        assert_eq!(stats.packets_sent, 10);
        assert_eq!(stats.packets_received, 20);
        assert_eq!(stats.round_trip_time, Some(Duration::from_millis(12)));
        assert!(!stats.local_is_relay);
        assert!(!stats.remote_is_relay);
        assert_eq!(stats.relay_protocol, None);
    }
}

#[test]
fn succeeded_pair_with_relay_is_relayed_with_protocol() {
    let snap = snapshot(
        Some("P"),
        candidate("L", CandidateKind::Relay, Some(RelayProtocol::Tls)),
        candidate("R", CandidateKind::Host, None),
        pair("P", "L", "R", PairState::Succeeded),
    );
    let stats = PathStats::from_snapshot(&snap);
    assert_eq!(stats.path, PathKind::Relayed);
    assert!(stats.verified);
    assert_eq!(stats.relay_protocol, Some(RelayProtocol::Tls));
    assert!(stats.local_is_relay);
    assert!(!stats.remote_is_relay);

    let snap = snapshot(
        Some("P"),
        candidate("L", CandidateKind::Host, None),
        candidate("R", CandidateKind::Relay, Some(RelayProtocol::Udp)),
        pair("P", "L", "R", PairState::Succeeded),
    );
    let stats = PathStats::from_snapshot(&snap);
    assert_eq!(stats.path, PathKind::Relayed);
    assert_eq!(stats.relay_protocol, Some(RelayProtocol::Udp));
    assert!(!stats.local_is_relay);
    assert!(stats.remote_is_relay);
}

#[test]
fn rtt_falls_back_to_total_only_with_responses() {
    let mut p = pair("P", "L", "R", PairState::Succeeded);
    p.current_round_trip_time = None;
    p.total_round_trip_time = Some(Duration::from_millis(80));
    p.responses_received = 4;
    let snap = snapshot(
        Some("P"),
        candidate("L", CandidateKind::Host, None),
        candidate("R", CandidateKind::Host, None),
        p.clone(),
    );
    let stats = PathStats::from_snapshot(&snap);
    assert_eq!(stats.round_trip_time, Some(Duration::from_millis(80)));

    p.responses_received = 0;
    let snap = snapshot(
        Some("P"),
        candidate("L", CandidateKind::Host, None),
        candidate("R", CandidateKind::Host, None),
        p,
    );
    let stats = PathStats::from_snapshot(&snap);
    assert_eq!(stats.round_trip_time, None);
}

#[test]
fn no_ice_path_error_reports_stable_token() {
    let error = RtcError::NoIcePath("no candidate pair".to_owned());
    let text = error.to_string();
    assert!(text.starts_with(NO_ICE_PATH));
    assert!(text.contains("no candidate pair"));
}

#[test]
fn transport_selected_pair_completes_missing_stats_candidate_only_on_exact_pair() {
    let mut snap = snapshot(
        Some("P"),
        candidate("L", CandidateKind::Host, None),
        candidate("R", CandidateKind::Host, None),
        pair("P", "L", "missing-remote", PairState::Succeeded),
    );
    snap.remote_candidates.clear();
    let selected = SelectedPairSnapshot {
        local_candidate_id: "L".to_owned(),
        remote_candidate_id: "missing-remote".to_owned(),
        local_candidate_type: CandidateKind::Host,
        remote_candidate_type: CandidateKind::PeerReflexive,
        relay_protocol: None,
        local_address: None,
        local_port: None,
        local_protocol: None,
        remote_address: None,
        remote_port: None,
        remote_protocol: None,
        local_interface: None,
        local_interface_address: None,
    };
    let stats = PathStats::from_snapshot_with_selected(&snap, Some(&selected));
    assert!(stats.verified);
    assert_eq!(stats.path, PathKind::Direct);
    assert_eq!(stats.local_candidate_type, Some(CandidateKind::Host));
    assert_eq!(
        stats.remote_candidate_type,
        Some(CandidateKind::PeerReflexive)
    );

    let mismatched = SelectedPairSnapshot {
        remote_candidate_id: "other-remote".to_owned(),
        ..selected
    };
    let stats = PathStats::from_snapshot_with_selected(&snap, Some(&mismatched));
    assert!(!stats.verified);
    assert_eq!(stats.path, PathKind::Unknown);

    let mut snap2 = snap;
    snap2
        .remote_candidates
        .push(candidate("missing-remote", CandidateKind::Host, None));
    let selected2 = SelectedPairSnapshot {
        local_candidate_id: "L".to_owned(),
        remote_candidate_id: "missing-remote".to_owned(),
        local_candidate_type: CandidateKind::Host,
        remote_candidate_type: CandidateKind::Relay,
        relay_protocol: Some(RelayProtocol::Udp),
        local_address: None,
        local_port: None,
        local_protocol: None,
        remote_address: None,
        remote_port: None,
        remote_protocol: None,
        local_interface: None,
        local_interface_address: None,
    };
    let stats = PathStats::from_snapshot_with_selected(&snap2, Some(&selected2));
    assert!(!stats.verified);
    assert_eq!(stats.path, PathKind::Unknown);
}

#[test]
fn complete_relayed_snapshot_with_different_direct_selected_pair_is_unknown() {
    let snap = snapshot(
        Some("P"),
        candidate("L", CandidateKind::Relay, Some(RelayProtocol::Tls)),
        candidate("R", CandidateKind::Host, None),
        pair("P", "L", "R", PairState::Succeeded),
    );
    let stale = PathStats::from_snapshot(&snap);
    assert!(stale.verified);
    assert_eq!(stale.path, PathKind::Relayed);
    assert_eq!(stale.enforce_relay_only(), Ok(()));

    let current_direct = SelectedPairSnapshot {
        local_candidate_id: "Q-L".to_owned(),
        remote_candidate_id: "Q-R".to_owned(),
        local_candidate_type: CandidateKind::Host,
        remote_candidate_type: CandidateKind::Host,
        relay_protocol: None,
        local_address: None,
        local_port: None,
        local_protocol: None,
        remote_address: None,
        remote_port: None,
        remote_protocol: None,
        local_interface: None,
        local_interface_address: None,
    };
    let stats = PathStats::from_snapshot_with_selected(&snap, Some(&current_direct));
    assert!(!stats.verified);
    assert_eq!(stats.path, PathKind::Unknown);
    assert_eq!(
        stats.enforce_relay_only(),
        Err(RelayOnlyViolation::Unverified)
    );
}

#[test]
fn from_snapshot_with_selected_requires_a_current_selected_pair() {
    let snap = snapshot(
        Some("P"),
        candidate("L", CandidateKind::Relay, Some(RelayProtocol::Tls)),
        candidate("R", CandidateKind::Host, None),
        pair("P", "L", "R", PairState::Succeeded),
    );
    assert_eq!(PathStats::from_snapshot(&snap).path, PathKind::Relayed);

    let stats = PathStats::from_snapshot_with_selected(&snap, None);
    assert!(!stats.verified);
    assert_eq!(stats.path, PathKind::Unknown);
    assert_eq!(
        stats.enforce_relay_only(),
        Err(RelayOnlyViolation::Unverified)
    );
}

#[test]
fn relay_only_requires_verified_relayed_selected_pair() {
    let unknown = PathStats::unknown();
    assert_eq!(
        unknown.enforce_relay_only(),
        Err(RelayOnlyViolation::Unverified)
    );

    let direct = PathStats::from_snapshot(&snapshot(
        Some("P"),
        candidate("L", CandidateKind::Host, None),
        candidate("R", CandidateKind::Host, None),
        pair("P", "L", "R", PairState::Succeeded),
    ));
    assert!(direct.verified);
    assert_eq!(direct.path, PathKind::Direct);
    assert_eq!(
        direct.enforce_relay_only(),
        Err(RelayOnlyViolation::NotRelayed)
    );

    let relayed = PathStats::from_snapshot(&snapshot(
        Some("P"),
        candidate("L", CandidateKind::Relay, Some(RelayProtocol::Tls)),
        candidate("R", CandidateKind::Host, None),
        pair("P", "L", "R", PairState::Succeeded),
    ));
    assert!(relayed.verified);
    assert_eq!(relayed.path, PathKind::Relayed);
    assert_eq!(relayed.enforce_relay_only(), Ok(()));
}

#[test]
fn selected_pair_evidence_is_reported_and_mismatch_fails_closed() {
    let mut local = candidate("L", CandidateKind::Host, None);
    local.address = Some("10.77.0.1".to_owned());
    local.port = Some(40000);
    let mut remote = candidate("R", CandidateKind::Host, None);
    remote.address = Some("10.77.0.2".to_owned());
    remote.port = Some(40001);
    let snap = snapshot(
        Some("P"),
        local,
        remote,
        pair("P", "L", "R", PairState::Succeeded),
    );
    let selected = SelectedPairSnapshot {
        local_candidate_id: "L".to_owned(),
        remote_candidate_id: "R".to_owned(),
        local_candidate_type: CandidateKind::Host,
        remote_candidate_type: CandidateKind::Host,
        relay_protocol: None,
        local_address: Some("10.77.0.1".to_owned()),
        local_port: Some(40000),
        local_protocol: Some("udp".to_owned()),
        remote_address: Some("10.77.0.2".to_owned()),
        remote_port: Some(40001),
        remote_protocol: Some("udp".to_owned()),
        local_interface: Some("sig0".to_owned()),
        local_interface_address: Some("10.77.0.1".to_owned()),
    };
    let stats = PathStats::from_snapshot_with_selected(&snap, Some(&selected));
    assert!(stats.verified);
    assert_eq!(stats.path, PathKind::Direct);
    assert_eq!(stats.local_address.as_deref(), Some("10.77.0.1"));
    assert_eq!(stats.local_port, Some(40000));
    assert_eq!(stats.local_protocol.as_deref(), Some("udp"));
    assert_eq!(stats.remote_address.as_deref(), Some("10.77.0.2"));
    assert_eq!(stats.remote_port, Some(40001));
    assert_eq!(stats.remote_protocol.as_deref(), Some("udp"));
    assert_eq!(stats.local_interface.as_deref(), Some("sig0"));
    assert_eq!(stats.local_interface_address.as_deref(), Some("10.77.0.1"));

    // A selected pair whose observed address disagrees with statistics fails closed.
    let mismatched = SelectedPairSnapshot {
        remote_address: Some("10.77.0.9".to_owned()),
        ..selected.clone()
    };
    let stats = PathStats::from_snapshot_with_selected(&snap, Some(&mismatched));
    assert!(!stats.verified);
    assert_eq!(stats.path, PathKind::Unknown);
    assert!(stats.local_address.is_none());

    // Missing statistics fields are completed from the exact selected pair.
    let mut sparse = snap;
    sparse.local_candidates[0].address = None;
    sparse.local_candidates[0].port = None;
    sparse.remote_candidates[0].address = None;
    sparse.remote_candidates[0].port = None;
    let stats = PathStats::from_snapshot_with_selected(&sparse, Some(&selected));
    assert!(stats.verified);
    assert_eq!(stats.local_address.as_deref(), Some("10.77.0.1"));
    assert_eq!(stats.local_port, Some(40000));
    assert_eq!(stats.remote_address.as_deref(), Some("10.77.0.2"));
    assert_eq!(stats.remote_port, Some(40001));
    assert_eq!(stats.local_interface.as_deref(), Some("sig0"));
}
