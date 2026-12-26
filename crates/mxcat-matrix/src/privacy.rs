// SPDX-FileCopyrightText: 2026 mxcat contributors
// SPDX-License-Identifier: MPL-2.0

//! Filtered classic sync policy and fail-closed response inspection.
//!
//! The sync filter is a data-minimization control, not a permission boundary.
//! A modified client or stolen bearer token can still request room data from
//! the homeserver. For strict isolation use a dedicated Matrix account without
//! personal rooms. This crate never claims server-enforced isolation.

use std::fmt;

use mxcat_protocol::reject_duplicate_json_keys;
use serde_json::Value;
use thiserror::Error;

/// Exact classic sync filter required for every request, including the first.
///
/// Field order matches the JSON string serialized by the SDK filter definition
/// for exact wire equality. `room.include_leave` defaults to `false` and is
/// omitted by the SDK; the validator accepts an explicit `false` as well.
pub const PRIVACY_FILTER_JSON: &str =
    r#"{"presence":{"types":[]},"account_data":{"types":[]},"room":{"rooms":[]}}"#;

/// Scope warning to show before authorization.
pub const SCOPE_WARNING: &str = "Matrix login grants broad Client-Server API access (for example urn:matrix:client:api:*). Filtered sync minimizes data transfer but does not make the token least-privileged; use a dedicated Matrix account without personal rooms for strict isolation.";

/// Parsed privacy filter.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PrivacyFilter {
    pub include_rooms: Vec<String>,
    pub include_leave: bool,
    pub presence_types: Vec<String>,
}

impl PrivacyFilter {
    /// Returns the canonical required filter.
    #[must_use]
    pub fn required() -> Self {
        Self {
            include_rooms: Vec::new(),
            include_leave: false,
            presence_types: Vec::new(),
        }
    }
}

/// Privacy policy errors.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum PrivacyError {
    #[error("sync filter JSON is malformed or not a filter definition")]
    MalformedFilter,
    #[error("sync filter must explicitly include zero rooms")]
    UnfilteredRooms,
    #[error("sync filter must set include_leave to false")]
    IncludeLeaveEnabled,
    #[error("sync filter must request no presence types")]
    PresenceEnabled,
    #[error("sync filter must request no account-data types")]
    AccountDataEnabled,
    #[error("sync settings would perform an unfiltered or full-state sync")]
    UnsafeSyncSettings,
}

/// Validates the filter construction used before any classic sync.
pub fn validate_privacy_filter_json(json: &str) -> Result<PrivacyFilter, PrivacyError> {
    reject_duplicate_json_keys(json.as_bytes()).map_err(|_| PrivacyError::MalformedFilter)?;
    let value: Value = serde_json::from_str(json).map_err(|_| PrivacyError::MalformedFilter)?;
    let object = value.as_object().ok_or(PrivacyError::MalformedFilter)?;
    if object
        .keys()
        .any(|k| !matches!(k.as_str(), "room" | "presence" | "account_data"))
    {
        return Err(PrivacyError::MalformedFilter);
    }
    let room = object
        .get("room")
        .and_then(Value::as_object)
        .ok_or(PrivacyError::MalformedFilter)?;
    if room.keys().any(|k| k != "rooms" && k != "include_leave") {
        return Err(PrivacyError::MalformedFilter);
    }
    let rooms = room
        .get("rooms")
        .and_then(Value::as_array)
        .ok_or(PrivacyError::UnfilteredRooms)?;
    if !rooms.is_empty() {
        return Err(PrivacyError::UnfilteredRooms);
    }
    let include_leave = match room.get("include_leave") {
        None => false,
        Some(Value::Bool(value)) => *value,
        Some(_) => return Err(PrivacyError::MalformedFilter),
    };
    if include_leave {
        return Err(PrivacyError::IncludeLeaveEnabled);
    }
    let presence = object
        .get("presence")
        .and_then(Value::as_object)
        .ok_or(PrivacyError::MalformedFilter)?;
    if presence.keys().any(|k| k != "types") {
        return Err(PrivacyError::MalformedFilter);
    }
    let types = presence
        .get("types")
        .and_then(Value::as_array)
        .ok_or(PrivacyError::PresenceEnabled)?;
    if !types.is_empty() {
        return Err(PrivacyError::PresenceEnabled);
    }
    let account_data = object
        .get("account_data")
        .and_then(Value::as_object)
        .ok_or(PrivacyError::MalformedFilter)?;
    if account_data.keys().any(|k| k != "types") {
        return Err(PrivacyError::MalformedFilter);
    }
    let types = account_data
        .get("types")
        .and_then(Value::as_array)
        .ok_or(PrivacyError::AccountDataEnabled)?;
    if !types.is_empty() {
        return Err(PrivacyError::AccountDataEnabled);
    }
    Ok(PrivacyFilter {
        include_rooms: Vec::new(),
        include_leave: false,
        presence_types: Vec::new(),
    })
}

/// Plain-data description of the classic sync settings passed to the SDK.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SyncSettingsPlan {
    pub filter_json: String,
    pub full_state: bool,
    pub ignore_timeout_on_first_sync: bool,
    pub presence_offline: bool,
    pub throttle_sync_loop: bool,
    pub timeout_ms: Option<u64>,
}

impl SyncSettingsPlan {
    /// Creates the required filtered settings plan.
    #[must_use]
    pub fn filtered() -> Self {
        Self {
            filter_json: PRIVACY_FILTER_JSON.to_owned(),
            full_state: false,
            ignore_timeout_on_first_sync: false,
            presence_offline: true,
            throttle_sync_loop: true,
            timeout_ms: Some(30_000),
        }
    }

    /// Validates that this plan cannot start an unfiltered or full-state sync.
    pub fn validate(&self) -> Result<(), PrivacyError> {
        validate_privacy_filter_json(&self.filter_json)?;
        if self.full_state {
            return Err(PrivacyError::UnsafeSyncSettings);
        }
        Ok(())
    }
}

/// Privacy report for `mxcat doctor` and diagnostics.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PrivacyReport {
    pub filter_json: &'static str,
    pub plaintext_room_fallback_disabled: bool,
    pub server_enforced_isolation: bool,
    pub dedicated_account_recommended: bool,
    pub scope_warning: &'static str,
    pub limitations: &'static [&'static str],
}

impl PrivacyReport {
    /// Builds the honest default privacy report.
    #[must_use]
    pub fn default_report() -> Self {
        Self {
            filter_json: PRIVACY_FILTER_JSON,
            plaintext_room_fallback_disabled: true,
            server_enforced_isolation: false,
            dedicated_account_recommended: true,
            scope_warning: SCOPE_WARNING,
            limitations: &[
                "A sync filter is not a server permission boundary; a stolen bearer token or modified client can still request room data.",
                "The homeserver may ignore or partially ignore the empty room inclusion list; the adapter fails closed on room content without logging or displaying it, but SDK storage may already have processed a malicious server response before the post-sync check.",
                "A privacy violation poisons the live session and stops sync; discard the store and log in with a fresh store, preferably on a dedicated account without personal rooms.",
                "Encrypted room-key sharing or secret sharing offered by other clients cannot be fully rejected without breaking SDK crypto; use a dedicated account without rooms for strict isolation.",
                "OAuth scope urn:matrix:client:api:* is broad; narrower server-specific grants are not automatically requested.",
            ],
        }
    }
}

/// Summary of an allowed sync response containing no room content.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AllowedSyncSummary {
    pub next_batch_present: bool,
    pub to_device_event_count: usize,
    pub to_device_event_types: Vec<String>,
    pub device_list_changed_count: usize,
    pub device_list_left_count: usize,
    pub has_otk_counts: bool,
    /// Whether the sync source requires fail-closed revalidation of locally
    /// approved and pinned devices against the current SDK device directory.
    pub trust_revalidation_required: bool,
}

/// Policy violation. Messages never include returned content.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PrivacyViolation {
    RoomContent,
    PresenceContent,
    AccountDataContent,
    MalformedResponse,
    /// A previous violation poisoned this guard; all later data is refused.
    Poisoned,
}

impl fmt::Display for PrivacyViolation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::RoomContent => {
                f.write_str("homeserver returned room content contrary to sync policy")
            }
            Self::PresenceContent => {
                f.write_str("homeserver returned presence events contrary to sync policy")
            }
            Self::AccountDataContent => {
                f.write_str("homeserver returned account data contrary to sync policy")
            }
            Self::MalformedResponse => f.write_str("sync response is malformed"),
            Self::Poisoned => f.write_str("privacy guard already rejected a policy violation"),
        }
    }
}

impl std::error::Error for PrivacyViolation {}

/// Fail-closed inspector for raw classic sync responses.
///
/// The guard never logs, stores or renders the rejected content. Once poisoned
/// by a violation, all further responses are refused until a new client/store
/// is created.
#[derive(Clone, Debug, Default)]
pub struct PrivacyGuard {
    poisoned: bool,
    rejected_count: u64,
}

impl PrivacyGuard {
    /// Creates an unpoisoned guard.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Whether a violation has poisoned this guard.
    #[must_use]
    pub fn is_poisoned(&self) -> bool {
        self.poisoned
    }

    /// Number of rejected responses.
    #[must_use]
    pub fn rejected_count(&self) -> u64 {
        self.rejected_count
    }

    fn fail(&mut self, violation: PrivacyViolation) -> PrivacyViolation {
        self.poisoned = true;
        self.rejected_count = self.rejected_count.saturating_add(1);
        violation
    }

    /// Records an externally detected policy violation and poisons the guard.
    pub fn record_violation(&mut self, violation: PrivacyViolation) -> PrivacyViolation {
        self.fail(violation)
    }

    fn is_nonempty_container(value: Option<&Value>) -> bool {
        match value {
            None | Some(Value::Null) => false,
            Some(Value::Array(items)) => !items.is_empty(),
            Some(Value::Object(map)) => !map.is_empty(),
            Some(_) => true,
        }
    }

    /// Inspects a raw sync response JSON body.
    pub fn inspect_sync_response(
        &mut self,
        body: &str,
    ) -> Result<AllowedSyncSummary, PrivacyViolation> {
        if self.poisoned {
            return Err(PrivacyViolation::Poisoned);
        }
        if reject_duplicate_json_keys(body.as_bytes()).is_err() {
            return Err(self.fail(PrivacyViolation::MalformedResponse));
        }
        let value: Value = match serde_json::from_str(body) {
            Ok(value) => value,
            Err(_) => return Err(self.fail(PrivacyViolation::MalformedResponse)),
        };
        let object = match value.as_object() {
            Some(object) => object,
            None => return Err(self.fail(PrivacyViolation::MalformedResponse)),
        };
        const ALLOWED_TOP_LEVEL_FIELDS: &[&str] = &[
            "next_batch",
            "rooms",
            "presence",
            "account_data",
            "to_device",
            "device_lists",
            "device_one_time_keys_count",
            "device_unused_fallback_key_types",
        ];
        if object
            .keys()
            .any(|key| !ALLOWED_TOP_LEVEL_FIELDS.contains(&key.as_str()))
        {
            return Err(self.fail(PrivacyViolation::MalformedResponse));
        }
        if let Some(rooms) = object.get("rooms") {
            match rooms {
                Value::Null => {}
                Value::Object(rooms_obj) => {
                    for (key, value) in rooms_obj {
                        if !matches!(key.as_str(), "join" | "invite" | "leave" | "knock") {
                            let violation = if Self::is_nonempty_container(Some(value)) {
                                PrivacyViolation::RoomContent
                            } else {
                                PrivacyViolation::MalformedResponse
                            };
                            return Err(self.fail(violation));
                        }
                        match value {
                            Value::Null => {}
                            Value::Object(map) if map.is_empty() => {}
                            Value::Array(items) if items.is_empty() => {}
                            _ => return Err(self.fail(PrivacyViolation::RoomContent)),
                        }
                    }
                }
                _ => return Err(self.fail(PrivacyViolation::RoomContent)),
            }
        }
        if let Some(presence) = object.get("presence") {
            let presence_obj = match presence.as_object() {
                Some(obj) => obj,
                None => return Err(self.fail(PrivacyViolation::MalformedResponse)),
            };
            if presence_obj.keys().any(|key| key != "events") {
                return Err(self.fail(PrivacyViolation::MalformedResponse));
            }
            match presence_obj.get("events") {
                None | Some(Value::Null) => {}
                Some(Value::Array(events)) if events.is_empty() => {}
                Some(Value::Array(_)) => return Err(self.fail(PrivacyViolation::PresenceContent)),
                Some(_) => return Err(self.fail(PrivacyViolation::MalformedResponse)),
            }
        }
        if let Some(account_data) = object.get("account_data") {
            let account_obj = match account_data.as_object() {
                Some(obj) => obj,
                None => return Err(self.fail(PrivacyViolation::MalformedResponse)),
            };
            if account_obj.keys().any(|key| key != "events") {
                return Err(self.fail(PrivacyViolation::MalformedResponse));
            }
            match account_obj.get("events") {
                None | Some(Value::Null) => {}
                Some(Value::Array(events)) if events.is_empty() => {}
                Some(Value::Array(_)) => {
                    return Err(self.fail(PrivacyViolation::AccountDataContent));
                }
                Some(_) => return Err(self.fail(PrivacyViolation::MalformedResponse)),
            }
        }

        match object.get("next_batch") {
            None | Some(Value::Null) | Some(Value::String(_)) => {}
            Some(_) => return Err(self.fail(PrivacyViolation::MalformedResponse)),
        }
        if let Some(otk_counts) = object.get("device_one_time_keys_count") {
            match otk_counts {
                Value::Null => {}
                Value::Object(counts) => {
                    if counts.values().any(|count| count.as_u64().is_none()) {
                        return Err(self.fail(PrivacyViolation::MalformedResponse));
                    }
                }
                _ => return Err(self.fail(PrivacyViolation::MalformedResponse)),
            }
        }
        if let Some(fallback_types) = object.get("device_unused_fallback_key_types") {
            match fallback_types {
                Value::Null => {}
                Value::Array(types) if types.iter().all(Value::is_string) => {}
                _ => return Err(self.fail(PrivacyViolation::MalformedResponse)),
            }
        }
        let mut summary = AllowedSyncSummary {
            next_batch_present: object
                .get("next_batch")
                .and_then(Value::as_str)
                .is_some_and(|s| !s.is_empty()),
            has_otk_counts: object.contains_key("device_one_time_keys_count"),
            trust_revalidation_required: true,
            ..AllowedSyncSummary::default()
        };
        if let Some(to_device) = object.get("to_device") {
            let to_device_obj = match to_device.as_object() {
                Some(obj) => obj,
                None => return Err(self.fail(PrivacyViolation::MalformedResponse)),
            };
            if to_device_obj.keys().any(|key| key != "events") {
                return Err(self.fail(PrivacyViolation::MalformedResponse));
            }
            match to_device_obj.get("events") {
                None | Some(Value::Null) => {}
                Some(Value::Array(events)) => {
                    summary.to_device_event_count = events.len();
                    for event in events {
                        let event_type = event
                            .get("type")
                            .and_then(Value::as_str)
                            .ok_or_else(|| self.fail(PrivacyViolation::MalformedResponse))?;
                        summary.to_device_event_types.push(event_type.to_owned());
                    }
                }
                Some(_) => return Err(self.fail(PrivacyViolation::MalformedResponse)),
            }
        }
        if let Some(device_lists) = object.get("device_lists") {
            let lists = match device_lists.as_object() {
                Some(obj) => obj,
                None => return Err(self.fail(PrivacyViolation::MalformedResponse)),
            };
            if lists.keys().any(|key| key != "changed" && key != "left") {
                return Err(self.fail(PrivacyViolation::MalformedResponse));
            }
            let parse_users = |value: Option<&Value>| -> Result<usize, PrivacyViolation> {
                match value {
                    None | Some(Value::Null) => Ok(0),
                    Some(Value::Array(users)) => {
                        if users.iter().all(Value::is_string) {
                            Ok(users.len())
                        } else {
                            Err(PrivacyViolation::MalformedResponse)
                        }
                    }
                    Some(_) => Err(PrivacyViolation::MalformedResponse),
                }
            };
            summary.device_list_changed_count = match parse_users(lists.get("changed")) {
                Ok(count) => count,
                Err(violation) => return Err(self.fail(violation)),
            };
            summary.device_list_left_count = match parse_users(lists.get("left")) {
                Ok(count) => count,
                Err(violation) => return Err(self.fail(violation)),
            };
        }
        Ok(summary)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::event_namespace::EVENT_TYPE_SIGNAL;

    #[test]
    fn required_filter_is_exact_and_validated() {
        assert_eq!(
            PRIVACY_FILTER_JSON,
            r#"{"presence":{"types":[]},"account_data":{"types":[]},"room":{"rooms":[]}}"#
        );
        let filter = validate_privacy_filter_json(PRIVACY_FILTER_JSON).unwrap();
        assert_eq!(filter, PrivacyFilter::required());
        assert!(matches!(
            validate_privacy_filter_json(
                r#"{"room":{"include_leave":false},"presence":{"types":[]},"account_data":{"types":[]}}"#
            ),
            Err(PrivacyError::UnfilteredRooms)
        ));
        assert!(matches!(
            validate_privacy_filter_json(
                r#"{"room":{"rooms":[],"include_leave":true},"presence":{"types":[]},"account_data":{"types":[]}}"#
            ),
            Err(PrivacyError::IncludeLeaveEnabled)
        ));
        assert!(matches!(
            validate_privacy_filter_json(
                r#"{"room":{"rooms":[],"include_leave":false},"presence":{"types":["m.presence"]},"account_data":{"types":[]}}"#
            ),
            Err(PrivacyError::PresenceEnabled)
        ));
        assert!(matches!(
            validate_privacy_filter_json(
                r#"{"room":{"rooms":["!bad:example.org"],"include_leave":false},"presence":{"types":[]},"account_data":{"types":[]}}"#
            ),
            Err(PrivacyError::UnfilteredRooms)
        ));
        // Explicit false remains accepted for external plan validation.
        assert!(
            validate_privacy_filter_json(
                r#"{"room":{"rooms":[],"include_leave":false},"presence":{"types":[]},"account_data":{"types":[]}}"#
            )
            .is_ok()
        );
        // Missing or non-empty account-data exclusion is refused.
        assert!(matches!(
            validate_privacy_filter_json(r#"{"room":{"rooms":[]},"presence":{"types":[]}}"#),
            Err(PrivacyError::MalformedFilter)
        ));
        assert!(matches!(
            validate_privacy_filter_json(
                r#"{"room":{"rooms":[]},"presence":{"types":[]},"account_data":{"types":["m.direct"]}}"#
            ),
            Err(PrivacyError::AccountDataEnabled)
        ));
        // Duplicate filter keys cannot hide a conflicting value.
        assert!(matches!(
            validate_privacy_filter_json(
                r#"{"room":{"rooms":["!bad:example.org"]},"room":{"rooms":[]},"presence":{"types":[]},"account_data":{"types":[]}}"#
            ),
            Err(PrivacyError::MalformedFilter)
        ));
        assert!(matches!(
            validate_privacy_filter_json(
                r#"{"room":{"rooms":[]},"presence":{"types":[]},"account_data":{"types":[]},"extra":true}"#
            ),
            Err(PrivacyError::MalformedFilter)
        ));
    }

    #[test]
    fn sync_settings_plan_requires_filtered_non_full_state() {
        let plan = SyncSettingsPlan::filtered();
        plan.validate().unwrap();
        assert!(!plan.full_state);
        assert!(plan.presence_offline);
        let mut unsafe_plan = plan.clone();
        unsafe_plan.full_state = true;
        assert!(matches!(
            unsafe_plan.validate(),
            Err(PrivacyError::UnsafeSyncSettings)
        ));
        let report = PrivacyReport::default_report();
        assert!(!report.server_enforced_isolation);
        assert!(report.dedicated_account_recommended);
        assert!(report.plaintext_room_fallback_disabled);
    }

    #[test]
    fn guard_allows_to_device_and_device_lists_without_room_content() {
        let mut guard = PrivacyGuard::new();
        let body = format!(
            r#"{{
            "next_batch":"s123",
            "rooms":{{"join":{{}},"invite":{{}},"leave":{{}},"knock":{{}}}},
            "presence":{{"events":[]}},
            "account_data":{{"events":[]}},
            "to_device":{{"events":[{{"type":"{}","sender":"@alice:example.org","content":{{"ciphertext":"opaque"}}}}]}},
            "device_lists":{{"changed":["@alice:example.org"],"left":[]}},
            "device_one_time_keys_count":{{"signed_curve25519":1}},
            "device_unused_fallback_key_types":["signed_curve25519"]
        }}"#,
            EVENT_TYPE_SIGNAL
        );
        let summary = guard.inspect_sync_response(&body).unwrap();
        assert_eq!(summary.to_device_event_count, 1);
        assert_eq!(summary.to_device_event_types, vec![EVENT_TYPE_SIGNAL]);
        assert_eq!(summary.device_list_changed_count, 1);
        assert!(summary.next_batch_present);
        assert!(summary.has_otk_counts);
        assert!(summary.trust_revalidation_required);
        assert!(!guard.is_poisoned());
    }

    #[test]
    fn guard_validates_allowed_scalar_and_count_field_shapes() {
        for body in [
            r#"{"next_batch":null,"device_one_time_keys_count":null,"device_unused_fallback_key_types":null}"#,
            r#"{"device_one_time_keys_count":{},"device_unused_fallback_key_types":[]}"#,
        ] {
            let mut guard = PrivacyGuard::new();
            let summary = guard
                .inspect_sync_response(body)
                .unwrap_or_else(|error| panic!("valid shape rejected: {error:?}"));
            assert!(!summary.next_batch_present);
            assert!(!guard.is_poisoned());
        }
        let malformed_bodies = [
            r#"{"next_batch":{"secret":"room-data"}}"#,
            r#"{"next_batch":42}"#,
            r#"{"device_one_time_keys_count":{"x":{"content":"LEAK"}}}"#,
            r#"{"device_one_time_keys_count":"LEAK"}"#,
            r#"{"device_one_time_keys_count":{"signed_curve25519":-1}}"#,
            r#"{"device_one_time_keys_count":{"signed_curve25519":null}}"#,
            r#"{"device_unused_fallback_key_types":"LEAK"}"#,
            r#"{"device_unused_fallback_key_types":[1]}"#,
        ];
        for body in malformed_bodies {
            let mut guard = PrivacyGuard::new();
            assert_eq!(
                guard.inspect_sync_response(body),
                Err(PrivacyViolation::MalformedResponse),
                "malformed allowed field must fail closed: {body}"
            );
            assert!(guard.is_poisoned());
            assert_eq!(guard.rejected_count(), 1);
        }
    }

    #[test]
    fn guard_fails_closed_and_never_echoes_room_or_account_content() {
        let mut guard = PrivacyGuard::new();
        let room_body = r#"{
            "next_batch":"s1",
            "rooms":{"join":{"!secret:example.org":{"state":{"events":[{"type":"m.room.message","content":{"body":"TOP_SECRET_ROOM_TEXT"}}]}}}}
        }"#;
        let err = guard.inspect_sync_response(room_body).unwrap_err();
        assert_eq!(err, PrivacyViolation::RoomContent);
        assert!(!err.to_string().contains("TOP_SECRET_ROOM_TEXT"));
        assert!(guard.is_poisoned());
        assert_eq!(guard.rejected_count(), 1);
        let allowed = r#"{"next_batch":"s2","rooms":{"join":{}}}"#;
        assert_eq!(
            guard.inspect_sync_response(allowed),
            Err(PrivacyViolation::Poisoned)
        );

        let mut presence_guard = PrivacyGuard::new();
        let err = presence_guard
            .inspect_sync_response(r#"{"presence":{"events":[{"type":"m.presence"}]}}"#)
            .unwrap_err();
        assert_eq!(err, PrivacyViolation::PresenceContent);

        let mut account_guard = PrivacyGuard::new();
        let err = account_guard
            .inspect_sync_response(
                r#"{"account_data":{"events":[{"type":"m.direct","content":{}}]}}"#,
            )
            .unwrap_err();
        assert_eq!(err, PrivacyViolation::AccountDataContent);
        assert!(account_guard.is_poisoned());
    }

    #[test]
    fn guard_rejects_duplicate_unknown_and_malformed_device_list_bodies() {
        let malformed_bodies = [
            // Duplicate top-level rooms: hostile first, empty last.
            r#"{"rooms":{"join":{"!secret:example.org":{"timeline":{"events":[{"type":"m.room.message","content":{"body":"LEAK"}}]}}}},"rooms":{"join":{}}}"#,
            // Unknown room container key hiding room content.
            r#"{"rooms":{"hidden":{"!secret:example.org":{"timeline":{"events":[{"type":"m.room.message"}]}}}}}"#,
            // Non-array device_lists entries must not be mapped to zero.
            r#"{"device_lists":{"changed":"@alice:example.org","left":[]}}"#,
            r#"{"device_lists":{"changed":[],"left":42}}"#,
            r#"{"device_lists":{"changed":[],"left":[]},"device_lists":{"changed":["@a:example.org"],"left":[]}}"#,
            // Unknown top-level sync keys must fail closed.
            r#"{"next_batch":"s","rooms":{"join":{}},"mystery":{"event":"LEAK"}}"#,
            r#"{"unknown":[]}"#,
            // Unknown keys in parsed containers.
            r#"{"rooms":{"join":{},"mystery":{}}}"#,
            r#"{"presence":{"events":[],"extra":true}}"#,
            r#"{"account_data":{"events":[],"extra":true}}"#,
            r#"{"to_device":{"events":[],"extra":true}}"#,
            r#"{"device_lists":{"changed":[],"left":[],"extra":[]}}"#,
            // Unknown top-level fields must not be silently ignored.
            r#"{"rooms":{"join":{}},"mystery":{"body":"TOP_SECRET"}}"#,
            r#"{"rooms":{"join":{}},"presence_extra":[]}"#,
            // Malformed event containers.
            r#"{"presence":{"events":{}}}"#,
            r#"{"account_data":{"events":[]},"account_data":{"events":[{"type":"m.direct"}]}}"#,
            r#"{"to_device":{"events":"not-an-array"}}"#,
            r#"{"device_lists":{"changed":[1],"left":[]}}"#,
            // Malformed allowed scalar/count/fallback fields.
            r#"{"next_batch":{"secret":"room-data"}}"#,
            r#"{"device_one_time_keys_count":{"x":{"content":"LEAK"}}}"#,
            r#"{"device_unused_fallback_key_types":"LEAK"}"#,
        ];
        for body in malformed_bodies {
            let mut guard = PrivacyGuard::new();
            let error = guard
                .inspect_sync_response(body)
                .expect_err("malformed body must fail closed");
            assert_ne!(error, PrivacyViolation::Poisoned);
            assert!(guard.is_poisoned(), "guard must be poisoned for {body}");
            assert_eq!(guard.rejected_count(), 1);
            assert_eq!(
                guard.inspect_sync_response(r#"{"rooms":{"join":{}}}"#),
                Err(PrivacyViolation::Poisoned)
            );
        }

        // Unknown non-empty room container is reported as room content.
        let mut room_guard = PrivacyGuard::new();
        assert_eq!(
            room_guard
                .inspect_sync_response(
                    r#"{"rooms":{"hidden":{"!secret:example.org":{"timeline":{"events":[]}}}}}"#
                )
                .unwrap_err(),
            PrivacyViolation::RoomContent
        );
        assert!(room_guard.is_poisoned());
    }
}
