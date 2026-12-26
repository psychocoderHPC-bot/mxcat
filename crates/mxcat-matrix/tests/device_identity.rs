// SPDX-FileCopyrightText: 2026 mxcat contributors
// SPDX-License-Identifier: MPL-2.0

//! Device identity policy tests for reinstall and key-change cases using only
//! public `mxcat-matrix` exports.

use mxcat_matrix::identity::{
    ApprovalState, DeviceDirectory, DeviceId, DeviceKey, DeviceUpdate, IdentityError,
    VerificationState,
};

fn device(value: &str) -> DeviceId {
    DeviceId::parse(value).expect("valid device id")
}

fn key(value: &str) -> DeviceKey {
    DeviceKey::parse(value).expect("valid device key")
}

#[test]
fn reinstall_same_display_name_needs_new_approval_and_key_change_resets_approval() {
    let mut directory = DeviceDirectory::new();
    let old_id = device("OLD-LAPTOP");
    let old_key = key("curve-key-old-laptop");
    let new_id = device("NEW-LAPTOP");
    let new_key = key("curve-key-new-laptop");
    let label = "Work Laptop";

    directory.update_device(
        old_id.clone(),
        Some(label.into()),
        Some(old_key.clone()),
        false,
        false,
    );
    assert!(matches!(
        directory.trust_device(&old_id, &old_key, 100),
        Err(IdentityError::NotVerified)
    ));
    directory.mark_verified(&old_id, &old_key, true).unwrap();
    directory.trust_device(&old_id, &old_key, 100).unwrap();
    assert!(directory.is_approved_with_key(&old_id, &old_key));

    // A reinstall yields a different Matrix device ID and key under the same
    // display-name label. The old approval is bound to the old id and key.
    let update = directory.update_device(
        new_id.clone(),
        Some(label.into()),
        Some(new_key.clone()),
        false,
        false,
    );
    assert!(!update.key_changed);
    assert!(!update.approval_removed);
    assert_eq!(
        directory.get(&new_id).unwrap().label.as_deref(),
        Some(label)
    );
    assert_eq!(
        directory.get(&new_id).unwrap().verification,
        VerificationState::Unverified
    );
    assert_eq!(
        directory.get(&new_id).unwrap().approval,
        ApprovalState::None
    );
    assert!(!directory.is_approved_with_key(&new_id, &new_key));
    assert!(!directory.is_approved_with_key(&new_id, &old_key));
    assert!(!directory.is_approved_with_key(&old_id, &new_key));
    assert!(directory.is_approved_with_key(&old_id, &old_key));
    assert!(matches!(
        directory.trust_device(&new_id, &new_key, 200),
        Err(IdentityError::NotVerified)
    ));

    let summaries = directory.list();
    assert_eq!(summaries.len(), 2);
    let old_summary = summaries
        .iter()
        .find(|summary| summary.device_id == old_id)
        .unwrap();
    let new_summary = summaries
        .iter()
        .find(|summary| summary.device_id == new_id)
        .unwrap();
    assert_eq!(old_summary.label.as_deref(), Some(label));
    assert_eq!(new_summary.label.as_deref(), Some(label));
    assert!(old_summary.approved && old_summary.verified);
    assert!(!new_summary.approved && !new_summary.verified);

    // Fresh verification is required before the reinstalled device can be trusted.
    directory.mark_verified(&new_id, &new_key, true).unwrap();
    assert!(directory.is_verified_with_key(&new_id, &new_key));
    assert!(!directory.is_approved_with_key(&new_id, &new_key));
    directory.trust_device(&new_id, &new_key, 300).unwrap();
    assert!(directory.is_approved_with_key(&new_id, &new_key));

    let json = directory.to_json().unwrap();
    let mut restored = DeviceDirectory::from_json(&json).unwrap();
    assert!(restored.is_approved_with_key(&old_id, &old_key));
    assert!(restored.is_approved_with_key(&new_id, &new_key));
    assert!(!restored.is_approved_with_key(&new_id, &old_key));
    assert!(!restored.is_approved_with_key(&old_id, &new_key));

    // A key change on one device ID resets verification and approval even when
    // the directory update reports Matrix verification.
    let replacement_key = key("curve-key-reinstalled-again");
    let update = restored.update_device(
        new_id.clone(),
        Some(label.into()),
        Some(replacement_key.clone()),
        true,
        false,
    );
    assert!(update.key_changed);
    assert!(update.verification_reset);
    assert!(update.approval_removed);
    assert!(update.cancels_attempts());
    assert_eq!(
        restored.get(&new_id).unwrap().verification,
        VerificationState::Reset
    );
    assert_eq!(restored.get(&new_id).unwrap().approval, ApprovalState::None);
    assert!(!restored.is_approved_with_key(&new_id, &new_key));
    assert!(!restored.is_approved_with_key(&new_id, &replacement_key));
    assert!(matches!(
        restored.trust_device(&new_id, &replacement_key, 400),
        Err(IdentityError::NotVerified)
    ));
    restored
        .mark_verified(&new_id, &replacement_key, true)
        .unwrap();
    restored
        .trust_device(&new_id, &replacement_key, 500)
        .unwrap();
    assert!(restored.is_approved_with_key(&new_id, &replacement_key));

    let approval_only = DeviceUpdate {
        device_id: Some(old_id),
        approval_removed: true,
        ..DeviceUpdate::default()
    };
    assert!(approval_only.cancels_attempts());
}

#[test]
fn update_device_treats_key_additions_and_removals_as_key_changes() {
    let mut directory = DeviceDirectory::new();
    let added_id = device("PEER-KEY-ADDED");
    let added_key = key("curve-key-added");
    directory.update_device(added_id.clone(), None, None, false, false);
    let epoch_before = directory.epoch();
    let added =
        directory.update_device(added_id.clone(), None, Some(added_key.clone()), true, false);
    assert!(added.key_changed);
    assert!(added.verification_reset);
    assert!(added.cancels_attempts());
    assert!(added.epoch > epoch_before);
    assert_eq!(
        directory.get(&added_id).unwrap().verification,
        VerificationState::Reset
    );
    assert_eq!(
        directory.get(&added_id).unwrap().approval,
        ApprovalState::None
    );

    let removed_id = device("PEER-KEY-REMOVED");
    let removed_key = key("curve-key-removed");
    directory.update_device(
        removed_id.clone(),
        None,
        Some(removed_key.clone()),
        false,
        false,
    );
    directory
        .mark_verified(&removed_id, &removed_key, true)
        .unwrap();
    directory
        .trust_device(&removed_id, &removed_key, 10)
        .unwrap();
    assert!(directory.is_approved_with_key(&removed_id, &removed_key));
    let removed = directory.update_device(removed_id.clone(), None, None, false, false);
    assert!(removed.key_changed);
    assert!(removed.verification_reset);
    assert!(removed.approval_removed);
    assert!(removed.cancels_attempts());
    let record = directory.get(&removed_id).unwrap();
    assert!(record.key.is_none());
    assert!(record.pinned_key.is_none());
    assert_eq!(record.approval, ApprovalState::None);
    assert_eq!(record.verification, VerificationState::Reset);
    assert!(!directory.is_approved_with_key(&removed_id, &removed_key));
}
