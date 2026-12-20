// SPDX-FileCopyrightText: 2026 mxcat contributors
// SPDX-License-Identifier: MPL-2.0

//! Transport-neutral adapter contract tests using only public exports. No
//! network or live Matrix/TURN credentials are required.

use std::collections::BTreeMap;
use std::fmt::Display;

use mxcat_matrix::adapter::{EnrollmentConfig, EnrollmentError, EnrollmentManager};
use mxcat_matrix::event_namespace::{EVENT_NAMESPACE, EVENT_TYPE_ENROLLMENT, EVENT_TYPE_SIGNAL};
use mxcat_matrix::identity::{
    ApprovalState, DeviceDirectory, DeviceId, DeviceKey, RequestId, UserId, VerificationState,
};
use mxcat_matrix::privacy::{
    PRIVACY_FILTER_JSON, PrivacyGuard, PrivacyViolation, SyncSettingsPlan,
    validate_privacy_filter_json,
};
use mxcat_matrix::signaling::{
    EncryptedSendRequest, EventFamily, ProtocolEnvelope, ProtocolKind, SendFailureMap, SendOutcome,
    SignalingError, SignalingService, ToDeviceBackend, encode_protocol_payload,
};
use mxcat_matrix::turn::{
    TurnCredentialProvider, TurnCredentials, TurnError, TurnFetcher, TurnLeaseOutcome,
    TurnServerWire, TurnService, TurnTransport, apply_matrix_turn,
};
use mxcat_matrix::{RandomError, RandomSource};
use thiserror::Error;

#[derive(Debug, Error)]
#[error("backend failed")]
struct FailingBackend;

struct RecordingBackend {
    requests: Vec<EncryptedSendRequest>,
    failures: SendFailureMap,
}

impl ToDeviceBackend for RecordingBackend {
    type Error = FailingBackend;

    fn send_encrypted(
        &mut self,
        request: &EncryptedSendRequest,
    ) -> Result<SendFailureMap, Self::Error> {
        self.requests.push(request.clone());
        Ok(self.failures.clone())
    }
}

struct DeterministicRandom(u8);

impl RandomSource for DeterministicRandom {
    fn fill_bytes(&mut self, out: &mut [u8]) -> Result<(), RandomError> {
        for byte in out {
            *byte = self.0;
            self.0 = self.0.wrapping_add(1);
        }
        Ok(())
    }
}

struct FixedFetcher(Vec<Result<TurnServerWire, TurnError>>);

impl TurnFetcher for FixedFetcher {
    fn fetch_turn_server(&mut self) -> Result<TurnServerWire, TurnError> {
        if self.0.is_empty() {
            Err(TurnError::Fetch("exhausted".into()))
        } else {
            self.0.remove(0)
        }
    }
}

fn assert_contains(haystack: &str, needle: &str) {
    assert!(
        haystack.contains(needle),
        "missing {needle:?} in {haystack:?}"
    );
}

fn assert_display(error: impl Display, needle: &str) {
    assert_contains(&error.to_string(), needle);
}

#[test]
fn public_filter_and_privacy_guard_contract() {
    assert_eq!(
        PRIVACY_FILTER_JSON,
        r#"{"presence":{"types":[]},"account_data":{"types":[]},"room":{"rooms":[]}}"#
    );
    validate_privacy_filter_json(PRIVACY_FILTER_JSON).unwrap();
    let plan = SyncSettingsPlan::filtered();
    plan.validate().unwrap();
    let mut guard = PrivacyGuard::new();
    let allowed = format!(
        r#"{{"next_batch":"x","rooms":{{"join":{{}}}},"to_device":{{"events":[{{"type":"{}"}}]}}}}"#,
        EVENT_TYPE_SIGNAL
    );
    let summary = guard.inspect_sync_response(&allowed).unwrap();
    assert_eq!(summary.to_device_event_count, 1);
    let leak = r#"{"rooms":{"join":{"!r:example.org":{"timeline":{"events":[{"type":"m.room.message","content":{"body":"LEAK"}}]}}}}}"#;
    let violation = guard.inspect_sync_response(leak).unwrap_err();
    assert_eq!(violation, PrivacyViolation::RoomContent);
    assert_contains(&violation.to_string(), "room content");
    assert!(!violation.to_string().contains("LEAK"));
    assert_eq!(
        guard.inspect_sync_response(&allowed),
        Err(PrivacyViolation::Poisoned)
    );
}

#[test]
fn public_event_namespace_contract() {
    assert_eq!(EVENT_NAMESPACE, "de.hzdr.mxcat.v1");
    assert_eq!(EVENT_TYPE_SIGNAL, "de.hzdr.mxcat.v1.signal");
    assert_eq!(EVENT_TYPE_ENROLLMENT, "de.hzdr.mxcat.v1.enrollment");
    assert_eq!(
        EventFamily::from_event_type(EVENT_TYPE_SIGNAL),
        Some(EventFamily::Protocol)
    );
    assert_eq!(
        EventFamily::from_event_type(EVENT_TYPE_ENROLLMENT),
        Some(EventFamily::Enrollment)
    );
    assert!(!EVENT_NAMESPACE.contains("org.example"));
    assert!(!EVENT_TYPE_SIGNAL.contains("org.example"));
    assert!(!EVENT_TYPE_ENROLLMENT.contains("org.example"));
    let retired = ["org", "example", "mxcat", "v1"].join(".");
    assert_eq!(
        EventFamily::from_event_type(&format!("{retired}.signal")),
        None
    );
    assert_eq!(
        EventFamily::from_event_type(&format!("{retired}.enrollment")),
        None
    );
}

#[test]
fn public_signaling_explicit_recipient_failure_and_rejection_contract() {
    let user = UserId::parse("@alice:example.org").unwrap();
    let local = DeviceId::parse("LOCAL").unwrap();
    let peer = DeviceId::parse("PEER").unwrap();
    let key = DeviceKey::parse("curve-key-peer").unwrap();
    let mut directory = DeviceDirectory::new();
    directory.update_device(
        peer.clone(),
        Some("Phone".into()),
        Some(key.clone()),
        false,
        false,
    );
    directory.mark_verified(&peer, &key, true).unwrap();
    directory.trust_device(&peer, &key, 10).unwrap();
    assert!(
        directory
            .list()
            .iter()
            .any(|d| d.short_fingerprint.is_some())
    );

    let mut service = SignalingService::new(user.clone(), local.clone());
    let id = mxcat_matrix::signaling::MessageId::parse("0123456789abcdef0123456789abcdef").unwrap();
    let envelope = ProtocolEnvelope::new(
        ProtocolKind::Grant,
        id,
        peer.clone(),
        Some("foo".into()),
        1_000,
        30_000,
    );
    assert!(encode_protocol_payload(&envelope, &peer, 1_000).is_ok());
    assert!(encode_protocol_payload(&envelope, &local, 1_000).is_err());

    let mut backend = RecordingBackend {
        requests: Vec::new(),
        failures: SendFailureMap::default(),
    };
    assert_eq!(
        service
            .send_protocol(&mut backend, &directory, &envelope, 1_000)
            .unwrap(),
        SendOutcome::Submitted
    );
    assert_eq!(backend.requests.len(), 1);
    assert_eq!(backend.requests[0].event_type, EVENT_TYPE_SIGNAL);
    let map = backend.requests[0].explicit_recipient_map();
    assert_eq!(map.len(), 1);
    assert_eq!(map[user.as_str()], vec![peer.as_str().to_owned()]);

    backend.failures = SendFailureMap::new(BTreeMap::from([(
        user.as_str().to_owned(),
        vec![peer.as_str().to_owned()],
    )]));
    let failure = service
        .send_protocol(&mut backend, &directory, &envelope, 1_000)
        .unwrap_err();
    match failure {
        SignalingError::RecipientFailed(failures) => {
            assert!(failures[user.as_str()].contains(&peer.as_str().to_owned()));
        }
        other => panic!("unexpected {other:?}"),
    }
    assert_eq!(backend.requests.len(), 2, "no broadcast retry");
    // Explicit request contains one concrete device, never a wildcard.
    let request = service
        .prepare_send(&directory, &peer, EventFamily::Protocol, b"{}")
        .unwrap();
    assert!(
        request
            .explicit_recipient_map()
            .values()
            .all(|v| v.len() == 1)
    );
    assert!(
        request
            .explicit_recipient_map()
            .values()
            .flatten()
            .all(|v| v != "*" && v != "AllDevices")
    );
    // Local device and revocation policy.
    assert!(matches!(
        service.prepare_send(&directory, &local, EventFamily::Protocol, b"{}"),
        Err(SignalingError::LocalRecipient)
    ));
    directory.revoke_trust(&peer).unwrap();
    assert!(matches!(
        service.prepare_send(&directory, &peer, EventFamily::Protocol, b"{}"),
        Err(SignalingError::RecipientNotAuthorized)
    ));
}

#[test]
fn public_enrollment_state_machine_contract() {
    let local = DeviceId::parse("WORK").unwrap();
    let admin = DeviceId::parse("ADMIN").unwrap();
    let requester = DeviceId::parse("NEWPC").unwrap();
    let admin_key = DeviceKey::parse("admin-key").unwrap();
    let requester_key = DeviceKey::parse("requester-key").unwrap();
    let mut directory = DeviceDirectory::new();
    for (id, key) in [(&admin, &admin_key), (&requester, &requester_key)] {
        directory.update_device(id.clone(), None, Some(key.clone()), false, false);
        directory.mark_verified(id, key, true).unwrap();
    }
    directory.trust_device(&admin, &admin_key, 1).unwrap();

    let mut manager = EnrollmentManager::new(
        local,
        9,
        EnrollmentConfig::default(),
        Box::new(DeterministicRandom(1)),
    );
    manager.add_approver(&directory, &admin).unwrap();
    assert_eq!(manager.list_approvers().len(), 1);

    let created = manager
        .request_access(&directory, &requester, &admin, 100)
        .unwrap();
    assert_eq!(created.expires_at_ms, 120_100);
    assert_eq!(
        created.requester_notice.confirmation_phrase,
        created.approver_notice.confirmation_phrase
    );
    assert_eq!(created.requester_notice.kind, "requester_prompt");
    assert_eq!(created.approver_notice.kind, "approver_prompt");
    let pending = manager.pending_approvals(200);
    assert_eq!(pending.len(), 1);
    assert_eq!(pending[0].request_id, created.request_id);

    assert_eq!(
        manager.approve(
            &mut directory,
            &created.request_id,
            &admin,
            &admin_key,
            false,
            300
        ),
        Err(EnrollmentError::HumanAcceptanceRequired)
    );
    let confirmation = manager
        .approve(
            &mut directory,
            &created.request_id,
            &admin,
            &admin_key,
            true,
            300,
        )
        .unwrap();
    assert_eq!(
        confirmation.confirmation_phrase,
        created.confirmation_phrase
    );
    assert!(directory.is_approved_with_key(&requester, &requester_key));
    let record = directory.get(&requester).unwrap();
    assert!(matches!(
        record.approval,
        ApprovalState::DelegatedApproved { .. }
    ));
    assert_eq!(record.verification, VerificationState::Verified);
    // Single use.
    assert_eq!(
        manager.approve(
            &mut directory,
            &created.request_id,
            &admin,
            &admin_key,
            true,
            400
        ),
        Err(EnrollmentError::AlreadyConsumed)
    );
    // Non-transitive and revocation.
    assert_eq!(manager.list_approvers().len(), 1);
    let other = DeviceId::parse("SECOND").unwrap();
    let other_key = DeviceKey::parse("second-key").unwrap();
    directory.update_device(other.clone(), None, Some(other_key.clone()), false, false);
    directory.mark_verified(&other, &other_key, true).unwrap();
    let second = manager
        .request_access(&directory, &other, &admin, 500)
        .unwrap();
    let removal = manager.remove_approver(&mut directory, &admin);
    assert_eq!(removal.cancelled_requests, vec![second.request_id.clone()]);
    assert_eq!(removal.revoked_grants, 1);
    assert!(!directory.is_approved_with_key(&requester, &requester_key));
    assert_display(EnrollmentError::Expired, "expired");
    let _ = RequestId::parse("0123456789abcdef0123456789abcdef").unwrap();
}

#[test]
fn public_turn_refresh_validation_and_stun_independence_contract() {
    let wire = TurnServerWire {
        username: "user".into(),
        password: "secret".into(),
        uris: vec![
            "turn:relay.example.org:3478?transport=udp".into(),
            "turns:relay.example.org:5349?transport=tcp".into(),
        ],
        ttl: 120,
    };
    let credentials = TurnCredentials::from_wire(wire.clone()).unwrap();
    assert!(!format!("{credentials:?}").contains("secret"));
    assert_eq!(credentials.uris()[1].transport(), TurnTransport::Tcp);
    assert!(credentials.uris()[1].tls_required());
    let fetcher = FixedFetcher(vec![
        Ok(wire.clone()),
        Err(TurnError::Fetch("offline".into())),
    ]);
    let mut service = TurnService::new(fetcher);
    match service.credentials_for_allocation(0) {
        TurnLeaseOutcome::Refreshed(lease) => {
            assert_eq!(lease.expires_at_ms(), 120_000);
            assert_eq!(lease.refresh_at_ms(), 90_000);
        }
        other => panic!("unexpected {other:?}"),
    }
    assert!(matches!(
        service.credentials_for_allocation(89_999),
        TurnLeaseOutcome::Valid(_)
    ));
    match service.credentials_for_allocation(90_000) {
        TurnLeaseOutcome::RefreshFailedStillValid { lease, error } => {
            assert_eq!(lease.expires_at_ms(), 120_000);
            assert_eq!(error, TurnError::Fetch("offline".into()));
        }
        other => panic!("unexpected {other:?}"),
    }
    let local_stun = vec!["stun:stun.internal.example:3478".to_owned()];
    let lease = service.cached_lease().unwrap().clone();
    let merged = apply_matrix_turn(&local_stun, lease);
    assert_eq!(merged.stun, local_stun);
    assert!(merged.matrix_turn.is_some());
    assert!(
        TurnCredentials::parse_json(
            r#"{"username":"u","password":"p","uris":["turns:h:5349?transport=udp"],"ttl":60}"#
        )
        .is_err()
    );
}
