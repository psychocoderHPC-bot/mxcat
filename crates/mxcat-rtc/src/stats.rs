// SPDX-FileCopyrightText: 2026 mxcat contributors
// SPDX-License-Identifier: MPL-2.0

//! Selected-path statistics and direct/relayed classification.
//!
//! Classification only trusts a verified selected candidate pair from actual
//! WebRTC statistics. Without such a pair the path stays `Unknown`; callers
//! report `NO_ICE_PATH` when no usable path exists.

use std::time::Duration;

use serde::{Deserialize, Serialize};

/// Stable error token reported when no usable ICE path exists.
pub const NO_ICE_PATH: &str = "NO_ICE_PATH";

/// ICE candidate type exposed by the adapter.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CandidateKind {
    /// Direct local interface address.
    Host,
    /// Server reflexive address discovered via STUN.
    ServerReflexive,
    /// Peer reflexive address learned during connectivity checks.
    PeerReflexive,
    /// TURN relay address.
    Relay,
    /// Missing or unspecified candidate type.
    Unknown,
}

impl CandidateKind {
    /// Whether this candidate type is relayed.
    pub fn is_relay(self) -> bool {
        matches!(self, Self::Relay)
    }

    /// Whether this candidate type is a non-relay/known direct type.
    pub fn is_direct(self) -> bool {
        matches!(
            self,
            Self::Host | Self::ServerReflexive | Self::PeerReflexive
        )
    }
}

/// Transport used to reach a TURN relay.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RelayProtocol {
    /// TURN over UDP.
    Udp,
    /// TURN over TCP.
    Tcp,
    /// TURN over TLS.
    Tls,
    /// Stack reported a relay protocol variant not known to this adapter.
    Unknown,
}

/// Connectivity path classification.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PathKind {
    /// Verified non-relay selected candidate pair.
    Direct,
    /// Verified selected candidate pair using a TURN relay on at least one side.
    Relayed,
    /// No verified selected candidate pair available.
    Unknown,
}

/// Candidate pair state mapped from the WebRTC statistics report.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PairState {
    /// Frozen by ICE.
    Frozen,
    /// Waiting for checks.
    Waiting,
    /// Checks in progress.
    InProgress,
    /// Connectivity checks succeeded.
    Succeeded,
    /// Connectivity checks failed.
    Failed,
    /// Missing or unspecified.
    Unspecified,
}

/// Neutral ICE candidate statistics snapshot.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CandidateSnapshot {
    /// Statistics entry ID.
    pub id: String,
    /// Candidate type.
    pub candidate_type: CandidateKind,
    /// Transport protocol (`udp` or `tcp`).
    pub protocol: String,
    /// Relay transport, when applicable.
    pub relay_protocol: Option<RelayProtocol>,
    /// Candidate address, if exposed by the stack.
    pub address: Option<String>,
    /// Candidate port.
    pub port: Option<u16>,
    /// ICE server URL used to gather the candidate.
    pub url: Option<String>,
}

/// Neutral candidate pair statistics snapshot.
#[derive(Debug, Clone, PartialEq)]
pub struct CandidatePairSnapshot {
    /// Statistics entry ID.
    pub id: String,
    /// Owning transport ID.
    pub transport_id: String,
    /// Local candidate ID.
    pub local_candidate_id: String,
    /// Remote candidate ID.
    pub remote_candidate_id: String,
    /// Pair state.
    pub state: PairState,
    /// Whether ICE nominated this pair.
    pub nominated: bool,
    /// Bytes sent on this pair.
    pub bytes_sent: u64,
    /// Bytes received on this pair.
    pub bytes_received: u64,
    /// Packets sent on this pair.
    pub packets_sent: u64,
    /// Packets received on this pair.
    pub packets_received: u64,
    /// Latest round-trip time, when available.
    pub current_round_trip_time: Option<Duration>,
    /// Average round-trip time when responses were recorded.
    pub total_round_trip_time: Option<Duration>,
    /// Number of STUN responses received.
    pub responses_received: u64,
}

/// Neutral selected-path snapshot suitable for unit tests and backend extraction.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct PathSnapshot {
    /// Transport-reported selected candidate pair ID.
    pub selected_candidate_pair_id: Option<String>,
    /// Candidate pairs in the report.
    pub pairs: Vec<CandidatePairSnapshot>,
    /// Local candidates in the report.
    pub local_candidates: Vec<CandidateSnapshot>,
    /// Remote candidates in the report.
    pub remote_candidates: Vec<CandidateSnapshot>,
}

/// Actual transport-selected candidate pair identity and types.
///
/// Used only to complete missing statistics entries for the exact selected
/// pair, never to classify an unverified pair.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SelectedPairSnapshot {
    /// Local candidate ID from the transport-selected pair.
    pub local_candidate_id: String,
    /// Remote candidate ID from the transport-selected pair.
    pub remote_candidate_id: String,
    /// Local candidate type.
    pub local_candidate_type: CandidateKind,
    /// Remote candidate type.
    pub remote_candidate_type: CandidateKind,
    /// Relay protocol when the local or remote candidate is relayed.
    pub relay_protocol: Option<RelayProtocol>,
    /// Selected local candidate address.
    pub local_address: Option<String>,
    /// Selected local candidate port.
    pub local_port: Option<u16>,
    /// Selected local candidate protocol.
    pub local_protocol: Option<String>,
    /// Selected remote candidate address.
    pub remote_address: Option<String>,
    /// Selected remote candidate port.
    pub remote_port: Option<u16>,
    /// Selected remote candidate protocol.
    pub remote_protocol: Option<String>,
    /// Configured selected local interface name, when known.
    pub local_interface: Option<String>,
    /// Configured selected local interface address, when known.
    pub local_interface_address: Option<String>,
}

/// Relay-only enforcement result for selected-path statistics.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RelayOnlyViolation {
    /// No verified selected candidate pair is available.
    Unverified,
    /// A verified selected path is not relayed.
    NotRelayed,
}

/// Selected path statistics derived from a verified candidate pair.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PathStats {
    /// Direct, relayed or unknown classification.
    pub path: PathKind,
    /// True only when a selected pair was found, succeeded and both candidate
    /// types were known.
    pub verified: bool,
    /// Selected local candidate type.
    pub local_candidate_type: Option<CandidateKind>,
    /// Selected remote candidate type.
    pub remote_candidate_type: Option<CandidateKind>,
    /// Relay transport when the selected path is relayed.
    pub relay_protocol: Option<RelayProtocol>,
    /// Bytes sent on the selected pair.
    pub bytes_sent: u64,
    /// Bytes received on the selected pair.
    pub bytes_received: u64,
    /// Packets sent on the selected pair.
    pub packets_sent: u64,
    /// Packets received on the selected pair.
    pub packets_received: u64,
    /// Most recent RTT, or the average if only total is available.
    pub round_trip_time: Option<Duration>,
    /// Selected candidate pair statistics ID.
    pub selected_pair_id: Option<String>,
    /// Whether the selected local candidate is a relay.
    pub local_is_relay: bool,
    /// Whether the selected remote candidate is a relay.
    pub remote_is_relay: bool,
    /// Selected local candidate address evidence.
    #[serde(default)]
    pub local_address: Option<String>,
    /// Selected local candidate port evidence.
    #[serde(default)]
    pub local_port: Option<u16>,
    /// Selected local candidate protocol evidence.
    #[serde(default)]
    pub local_protocol: Option<String>,
    /// Selected remote candidate address evidence.
    #[serde(default)]
    pub remote_address: Option<String>,
    /// Selected remote candidate port evidence.
    #[serde(default)]
    pub remote_port: Option<u16>,
    /// Selected remote candidate protocol evidence.
    #[serde(default)]
    pub remote_protocol: Option<String>,
    /// Configured local interface name used by the selected pair, when known.
    #[serde(default)]
    pub local_interface: Option<String>,
    /// Configured local interface address used by the selected pair, when known.
    #[serde(default)]
    pub local_interface_address: Option<String>,
}

impl PathStats {
    /// Unknown, unverified path statistics.
    pub fn unknown() -> Self {
        Self {
            path: PathKind::Unknown,
            verified: false,
            local_candidate_type: None,
            remote_candidate_type: None,
            relay_protocol: None,
            bytes_sent: 0,
            bytes_received: 0,
            packets_sent: 0,
            packets_received: 0,
            round_trip_time: None,
            selected_pair_id: None,
            local_is_relay: false,
            remote_is_relay: false,
            local_address: None,
            local_port: None,
            local_protocol: None,
            remote_address: None,
            remote_port: None,
            remote_protocol: None,
            local_interface: None,
            local_interface_address: None,
        }
    }

    /// Enforce the relay-only invariant against verified selected-path stats.
    ///
    /// Relay-only requires both a verified selected candidate pair and a
    /// relayed path; unverified stats and direct paths fail closed.
    pub fn enforce_relay_only(&self) -> Result<(), RelayOnlyViolation> {
        if !self.verified {
            return Err(RelayOnlyViolation::Unverified);
        }
        if self.path != PathKind::Relayed {
            return Err(RelayOnlyViolation::NotRelayed);
        }
        Ok(())
    }

    /// Classify a snapshot using only verified selected-pair statistics.
    pub fn from_snapshot(snapshot: &PathSnapshot) -> Self {
        Self::classify_snapshot(snapshot, None)
    }

    /// Classify a snapshot, completing missing candidate types from the exact
    /// transport-selected pair when the statistics report omitted a candidate
    /// (for example a peer-reflexive candidate discovered during checks).
    ///
    /// The supplied selected pair is an assertion about the current transport
    /// selection: when it is absent or identifies different candidate IDs than
    /// the snapshot's selected pair, classification fails closed to
    /// [`Self::unknown`].
    pub fn from_snapshot_with_selected(
        snapshot: &PathSnapshot,
        selected_pair: Option<&SelectedPairSnapshot>,
    ) -> Self {
        let Some(selected_pair) = selected_pair else {
            return Self::unknown();
        };
        Self::classify_snapshot(snapshot, Some(selected_pair))
    }

    fn classify_snapshot(
        snapshot: &PathSnapshot,
        selected_pair: Option<&SelectedPairSnapshot>,
    ) -> Self {
        let Some(selected_id) = snapshot
            .selected_candidate_pair_id
            .as_deref()
            .filter(|id| !id.is_empty())
        else {
            return Self::unknown();
        };

        let Some(pair) = snapshot.pairs.iter().find(|pair| pair.id == selected_id) else {
            return Self::unknown();
        };
        if pair.state != PairState::Succeeded {
            return Self::unknown();
        }
        if let Some(info) = selected_pair
            && (info.local_candidate_id != pair.local_candidate_id
                || info.remote_candidate_id != pair.remote_candidate_id)
        {
            return Self::unknown();
        }

        let local = snapshot
            .local_candidates
            .iter()
            .find(|candidate| candidate.id == pair.local_candidate_id);
        let remote = snapshot
            .remote_candidates
            .iter()
            .find(|candidate| candidate.id == pair.remote_candidate_id);

        let fallback = selected_pair;

        let mut local_type = local.map(|candidate| candidate.candidate_type);
        let mut remote_type = remote.map(|candidate| candidate.candidate_type);
        let mut relay_protocol = local
            .filter(|candidate| candidate.candidate_type.is_relay())
            .and_then(|candidate| candidate.relay_protocol)
            .or_else(|| {
                remote
                    .filter(|candidate| candidate.candidate_type.is_relay())
                    .and_then(|candidate| candidate.relay_protocol)
            });

        if let Some(info) = fallback {
            if let Some(reported) = local_type
                && reported != CandidateKind::Unknown
                && reported != info.local_candidate_type
            {
                return Self::unknown();
            }
            if let Some(reported) = remote_type
                && reported != CandidateKind::Unknown
                && reported != info.remote_candidate_type
            {
                return Self::unknown();
            }
            if local_type.is_none() || local_type == Some(CandidateKind::Unknown) {
                local_type = Some(info.local_candidate_type);
            }
            if remote_type.is_none() || remote_type == Some(CandidateKind::Unknown) {
                remote_type = Some(info.remote_candidate_type);
            }
            if relay_protocol.is_none() {
                relay_protocol = info.relay_protocol;
            }
        }

        let mut evidence_mismatch = false;
        let local_address = merge_evidence(
            local.and_then(|candidate| candidate.address.clone()),
            fallback.and_then(|info| info.local_address.clone()),
            &mut evidence_mismatch,
        );
        let local_port = merge_evidence(
            local.and_then(|candidate| candidate.port),
            fallback.and_then(|info| info.local_port),
            &mut evidence_mismatch,
        );
        let local_protocol = merge_evidence(
            local
                .map(|candidate| candidate.protocol.clone())
                .filter(|protocol| !protocol.is_empty()),
            fallback.and_then(|info| info.local_protocol.clone()),
            &mut evidence_mismatch,
        );
        let remote_address = merge_evidence(
            remote.and_then(|candidate| candidate.address.clone()),
            fallback.and_then(|info| info.remote_address.clone()),
            &mut evidence_mismatch,
        );
        let remote_port = merge_evidence(
            remote.and_then(|candidate| candidate.port),
            fallback.and_then(|info| info.remote_port),
            &mut evidence_mismatch,
        );
        let remote_protocol = merge_evidence(
            remote
                .map(|candidate| candidate.protocol.clone())
                .filter(|protocol| !protocol.is_empty()),
            fallback.and_then(|info| info.remote_protocol.clone()),
            &mut evidence_mismatch,
        );
        if evidence_mismatch {
            return Self::unknown();
        }
        let local_interface = fallback.and_then(|info| info.local_interface.clone());
        let local_interface_address =
            fallback.and_then(|info| info.local_interface_address.clone());

        let round_trip_time = pair
            .current_round_trip_time
            .or(if pair.responses_received > 0 {
                pair.total_round_trip_time
            } else {
                None
            });

        let mut stats = Self {
            path: PathKind::Unknown,
            verified: false,
            local_candidate_type: local_type,
            remote_candidate_type: remote_type,
            relay_protocol: None,
            bytes_sent: pair.bytes_sent,
            bytes_received: pair.bytes_received,
            packets_sent: pair.packets_sent,
            packets_received: pair.packets_received,
            round_trip_time,
            selected_pair_id: Some(selected_id.to_owned()),
            local_is_relay: local_type.is_some_and(CandidateKind::is_relay),
            remote_is_relay: remote_type.is_some_and(CandidateKind::is_relay),
            local_address,
            local_port,
            local_protocol,
            remote_address,
            remote_port,
            remote_protocol,
            local_interface,
            local_interface_address,
        };

        let (Some(local_type), Some(remote_type)) = (local_type, remote_type) else {
            return stats;
        };
        if local_type == CandidateKind::Unknown || remote_type == CandidateKind::Unknown {
            return stats;
        }

        stats.verified = true;
        if local_type.is_relay() || remote_type.is_relay() {
            stats.path = PathKind::Relayed;
            stats.relay_protocol = relay_protocol;
        } else if local_type.is_direct() && remote_type.is_direct() {
            stats.path = PathKind::Direct;
        } else {
            stats.verified = false;
            stats.path = PathKind::Unknown;
        }
        stats
    }
}

fn merge_evidence<T: PartialEq>(
    reported: Option<T>,
    fallback: Option<T>,
    mismatch: &mut bool,
) -> Option<T> {
    match (reported, fallback) {
        (Some(reported), Some(fallback)) if reported != fallback => {
            *mismatch = true;
            Some(fallback)
        }
        (Some(reported), _) => Some(reported),
        (None, fallback) => fallback,
    }
}

/// Derive a TURN relay transport from a candidate or ICE server URL.
///
/// The pinned candidate conversion leaves `relay_protocol` unspecified for
/// real relay candidates, while TURN URLs carry `?transport=udp|tcp|tls`.
#[cfg(any(feature = "webrtc-backend", test))]
fn relay_protocol_from_url(url: &str) -> Option<RelayProtocol> {
    let (_, query) = url.split_once('?')?;
    let query = query.split('#').next().unwrap_or(query);
    for pair in query.split('&') {
        let Some((key, value)) = pair.split_once('=') else {
            continue;
        };
        if !key.eq_ignore_ascii_case("transport") {
            continue;
        }
        return Some(if value.eq_ignore_ascii_case("udp") {
            RelayProtocol::Udp
        } else if value.eq_ignore_ascii_case("tcp") {
            RelayProtocol::Tcp
        } else if value.eq_ignore_ascii_case("tls") {
            RelayProtocol::Tls
        } else {
            RelayProtocol::Unknown
        });
    }
    None
}

/// Map the stack's relay protocol debug name, falling back to the URL query
/// transport when the stack left the field unspecified.
#[cfg(any(feature = "webrtc-backend", test))]
pub(crate) fn relay_protocol_from_debug(
    protocol: &str,
    url: Option<&str>,
) -> Option<RelayProtocol> {
    match protocol {
        "Udp" => Some(RelayProtocol::Udp),
        "Tcp" => Some(RelayProtocol::Tcp),
        "Tls" => Some(RelayProtocol::Tls),
        "Unspecified" => url.and_then(relay_protocol_from_url),
        _ => Some(RelayProtocol::Unknown),
    }
}

/// Extract the remote DTLS certificate fingerprint from a WebRTC statistics report.
#[cfg(feature = "webrtc-backend")]
pub fn remote_certificate_fingerprint(
    report: &webrtc::peer_connection::RTCStatsReport,
) -> Option<String> {
    use webrtc::peer_connection::RTCStatsReportEntry;

    let remote_id = report.iter().find_map(|entry| match entry {
        RTCStatsReportEntry::Transport(transport)
            if !transport.remote_certificate_id.is_empty() =>
        {
            Some(transport.remote_certificate_id.clone())
        }
        _ => None,
    })?;

    report.iter().find_map(|entry| match entry {
        RTCStatsReportEntry::Certificate(certificate) if certificate.stats.id == remote_id => {
            Some(certificate.fingerprint.clone())
        }
        _ => None,
    })
}

/// Build a neutral snapshot from a WebRTC stats report.
#[cfg(feature = "webrtc-backend")]
pub fn path_snapshot_from_report(report: &webrtc::peer_connection::RTCStatsReport) -> PathSnapshot {
    use webrtc::peer_connection::RTCIceCandidateType;
    use webrtc::peer_connection::RTCStatsReportEntry;

    let mut snapshot = PathSnapshot::default();

    for entry in report.iter() {
        match entry {
            RTCStatsReportEntry::Transport(transport) => {
                if !transport.selected_candidate_pair_id.is_empty() {
                    snapshot.selected_candidate_pair_id =
                        Some(transport.selected_candidate_pair_id.clone());
                }
            }
            RTCStatsReportEntry::IceCandidatePair(pair) => {
                let state = match format!("{:?}", pair.state).as_str() {
                    "Frozen" => PairState::Frozen,
                    "Waiting" => PairState::Waiting,
                    "InProgress" => PairState::InProgress,
                    "Succeeded" => PairState::Succeeded,
                    "Failed" => PairState::Failed,
                    _ => PairState::Unspecified,
                };
                let current = positive_duration(pair.current_round_trip_time);
                let total = positive_duration(pair.total_round_trip_time);
                snapshot.pairs.push(CandidatePairSnapshot {
                    id: pair.stats.id.clone(),
                    transport_id: pair.transport_id.clone(),
                    local_candidate_id: pair.local_candidate_id.clone(),
                    remote_candidate_id: pair.remote_candidate_id.clone(),
                    state,
                    nominated: pair.nominated,
                    bytes_sent: pair.bytes_sent,
                    bytes_received: pair.bytes_received,
                    packets_sent: pair.packets_sent,
                    packets_received: pair.packets_received,
                    current_round_trip_time: current,
                    total_round_trip_time: total,
                    responses_received: pair.responses_received,
                });
            }
            RTCStatsReportEntry::LocalCandidate(candidate) => {
                let id = candidate
                    .stats
                    .id
                    .strip_prefix("RTCLocalIceCandidate_")
                    .unwrap_or(&candidate.stats.id)
                    .to_owned();
                let mapped = CandidateSnapshot {
                    id,
                    candidate_type: map_candidate_type(candidate.candidate_type),
                    protocol: candidate.protocol.clone(),
                    relay_protocol: relay_protocol_from_debug(
                        &format!("{:?}", candidate.relay_protocol),
                        Some(&candidate.url),
                    ),
                    address: candidate.address.clone(),
                    port: Some(candidate.port),
                    url: (!candidate.url.is_empty()).then(|| candidate.url.clone()),
                };
                snapshot.local_candidates.push(mapped);
            }
            RTCStatsReportEntry::RemoteCandidate(candidate) => {
                let id = candidate
                    .stats
                    .id
                    .strip_prefix("RTCRemoteIceCandidate_")
                    .unwrap_or(&candidate.stats.id)
                    .to_owned();
                let mapped = CandidateSnapshot {
                    id,
                    candidate_type: map_candidate_type(candidate.candidate_type),
                    protocol: candidate.protocol.clone(),
                    relay_protocol: relay_protocol_from_debug(
                        &format!("{:?}", candidate.relay_protocol),
                        Some(&candidate.url),
                    ),
                    address: candidate.address.clone(),
                    port: Some(candidate.port),
                    url: (!candidate.url.is_empty()).then(|| candidate.url.clone()),
                };
                snapshot.remote_candidates.push(mapped);
            }
            _ => {}
        }
    }

    fn map_candidate_type(candidate_type: RTCIceCandidateType) -> CandidateKind {
        match candidate_type {
            RTCIceCandidateType::Host => CandidateKind::Host,
            RTCIceCandidateType::Srflx => CandidateKind::ServerReflexive,
            RTCIceCandidateType::Prflx => CandidateKind::PeerReflexive,
            RTCIceCandidateType::Relay => CandidateKind::Relay,
            _ => CandidateKind::Unknown,
        }
    }

    snapshot
}

/// Extract and classify selected-path statistics from a WebRTC stats report.
#[cfg(feature = "webrtc-backend")]
pub fn path_stats_from_report(report: &webrtc::peer_connection::RTCStatsReport) -> PathStats {
    let snapshot = path_snapshot_from_report(report);
    PathStats::from_snapshot(&snapshot)
}

/// Extract and classify selected-path statistics, using the exact
/// transport-selected pair only to complete missing candidate types.
///
/// A missing selected pair or a selected pair whose candidate IDs differ from
/// the report's selected pair fails closed to [`PathStats::unknown`].
#[cfg(feature = "webrtc-backend")]
pub fn path_stats_from_report_with_selected(
    report: &webrtc::peer_connection::RTCStatsReport,
    selected_pair: Option<&SelectedPairSnapshot>,
) -> PathStats {
    let snapshot = path_snapshot_from_report(report);
    PathStats::from_snapshot_with_selected(&snapshot, selected_pair)
}

#[cfg(feature = "webrtc-backend")]
fn positive_duration(seconds: f64) -> Option<Duration> {
    if seconds.is_finite() && seconds > 0.0 {
        Duration::try_from_secs_f64(seconds).ok()
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn relay_protocol_is_derived_from_turn_url_transport_when_unspecified() {
        assert_eq!(
            relay_protocol_from_debug("Unspecified", Some("turn:127.0.0.1:3478?transport=udp")),
            Some(RelayProtocol::Udp)
        );
        assert_eq!(
            relay_protocol_from_debug(
                "Unspecified",
                Some("turns:turn.example.org:5349?transport=tcp")
            ),
            Some(RelayProtocol::Tcp)
        );
        assert_eq!(
            relay_protocol_from_debug(
                "Unspecified",
                Some("turn:turn.example.org:3478?foo=1&TRANSPORT=UDP")
            ),
            Some(RelayProtocol::Udp)
        );
        assert_eq!(
            relay_protocol_from_debug("Unspecified", Some("turn:host:3478?transport=tls")),
            Some(RelayProtocol::Tls)
        );
        assert_eq!(relay_protocol_from_debug("Unspecified", None), None);
        assert_eq!(
            relay_protocol_from_debug("Unspecified", Some("turn:host:3478")),
            None
        );
        assert_eq!(relay_protocol_from_debug("Unspecified", Some("")), None);
        assert_eq!(
            relay_protocol_from_debug("Udp", Some("turn:host:3478?transport=tcp")),
            Some(RelayProtocol::Udp)
        );
        assert_eq!(
            relay_protocol_from_debug("Tcp", None),
            Some(RelayProtocol::Tcp)
        );
        assert_eq!(
            relay_protocol_from_debug("Bogus", None),
            Some(RelayProtocol::Unknown)
        );
    }
}
