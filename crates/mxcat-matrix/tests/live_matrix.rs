// SPDX-FileCopyrightText: 2026 mxcat contributors
// SPDX-License-Identifier: MPL-2.0

//! Live Matrix integration checks. Tests that need credentials or an operator
//! browser approval are marked `#[ignore]` and remain pending. The smoke test
//! runs only when the documented environment variables are supplied; it makes
//! no claim that live enrollment, verification, discovery or TURN works when
//! those variables are absent.

#![cfg(feature = "sdk")]

use std::path::PathBuf;

use mxcat_matrix::identity::ServerName;
use mxcat_matrix::sdk::{SdkConfig, SdkMatrix, resolve_homeserver};

struct TempState(PathBuf);

impl Drop for TempState {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn env_value(name: &str) -> Option<String> {
    std::env::var(name)
        .ok()
        .filter(|value| !value.trim().is_empty())
}

/// Live metadata/well-known smoke check gated by:
/// `MXCAT_TEST_SERVER_NAME`, `MXCAT_TEST_PASSPHRASE`, optional
/// `MXCAT_TEST_HOMESERVER` (expected HTTPS homeserver base URL) and optional
/// `MXCAT_TEST_LIVE=1` to actually run the network path. Without them this
/// test is a no-op and the live case stays pending.
#[test]
fn live_auth_metadata_smoke_gated_by_environment() {
    let (Some(server), Some(passphrase)) = (
        env_value("MXCAT_TEST_SERVER_NAME"),
        env_value("MXCAT_TEST_PASSPHRASE"),
    ) else {
        return;
    };
    if env_value("MXCAT_TEST_LIVE").as_deref() != Some("1") {
        return;
    }
    let server = ServerName::parse(&server).unwrap();
    let state = std::env::temp_dir().join(format!(
        "mxcat-live-test-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let _guard = TempState(state.clone());
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    runtime.block_on(async {
        let resolved = resolve_homeserver(&server).await.unwrap();
        assert!(resolved.base_url().starts_with("https://"));
        if let Some(expected) = env_value("MXCAT_TEST_HOMESERVER") {
            assert_eq!(
                resolved.base_url().trim_end_matches('/'),
                expected.trim_end_matches('/')
            );
        }
        let config = SdkConfig::new(server, &state, &passphrase).unwrap();
        let sdk = SdkMatrix::connect(&config).await.unwrap();
        let metadata = sdk.auth_metadata().await.unwrap();
        assert!(metadata.issuer().is_some() || !metadata.grant_types_supported().is_empty());
    });
}

/// Pending T03 live device-code login, denial/expiry, refresh and restart.
/// Requires `MXCAT_TEST_SERVER_NAME`, `MXCAT_TEST_PASSPHRASE`,
/// `MXCAT_TEST_USER` and an operator to approve the device-code URL.
#[test]
#[ignore = "pending: requires MXCAT_TEST_SERVER_NAME, MXCAT_TEST_PASSPHRASE, MXCAT_TEST_USER and browser approval (T03)"]
fn live_device_code_login_refresh_restart_pending() {}

/// Pending T04/T03 live cross-signing verification with an existing verified
/// client and delegated enrollment revocation races. Requires
/// `MXCAT_TEST_SERVER_NAME`, `MXCAT_TEST_PASSPHRASE`, `MXCAT_TEST_USER`,
/// `MXCAT_TEST_APPROVER_DEVICE_ID` and two logged-in SDK devices.
#[test]
#[ignore = "pending: requires MXCAT_TEST_SERVER_NAME, MXCAT_TEST_PASSPHRASE, MXCAT_TEST_USER, MXCAT_TEST_APPROVER_DEVICE_ID and two live devices"]
fn live_verification_and_enrollment_pending() {}

/// Pending T05/T19 live encrypted to-device signaling and filtered sync
/// server-enforcement check. Requires `MXCAT_TEST_HOMESERVER`,
/// `MXCAT_TEST_USER`, `MXCAT_TEST_ACCESS_TOKEN`, `MXCAT_TEST_DEVICE_ID` and a
/// second same-account device token.
#[test]
#[ignore = "pending: requires MXCAT_TEST_HOMESERVER, MXCAT_TEST_USER, MXCAT_TEST_ACCESS_TOKEN, MXCAT_TEST_DEVICE_ID and a second device token"]
fn live_encrypted_signaling_filtered_sync_pending() {}

/// Pending T17 live authenticated TURN endpoint validation and expiry. Requires
/// `MXCAT_TEST_HOMESERVER`, `MXCAT_TEST_ACCESS_TOKEN` and a homeserver with
/// TURN configured; otherwise no live TURN claim is made.
#[test]
#[ignore = "pending: requires MXCAT_TEST_HOMESERVER, MXCAT_TEST_ACCESS_TOKEN and a TURN-configured homeserver"]
fn live_turn_server_endpoint_pending() {}
