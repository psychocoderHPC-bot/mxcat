// SPDX-FileCopyrightText: 2026 mxcat contributors
// SPDX-License-Identifier: MPL-2.0

//! Pending interactive device-code login state.
//!
//! The internal device code belongs to the Matrix backend and is never placed
//! in this state, IPC results, events or logs. The scheduler reuses the
//! transport-neutral RFC 8628 state machine from `mxcat-matrix`.

use mxcat_matrix::identity::{DeviceCodeError, DeviceCodeFlow, DeviceCodeStatus};

use super::EngineError;

/// One pending device-code login flow held by the daemon.
pub struct PendingLogin {
    /// Opaque flow identifier used by poll/cancel requests.
    pub id: String,
    /// Requested Matrix user identifier.
    pub user: String,
    /// Approved/resolved homeserver base URL when known.
    pub homeserver: Option<String>,
    /// Device identifier expected from the authorization response.
    pub expected_device: Option<String>,
    /// Safe flow state label.
    pub state: String,
    /// RFC 8628 polling and expiry schedule.
    pub flow: DeviceCodeFlow,
}

impl PendingLogin {
    /// Builds a pending flow from safe backend prompt fields.
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        id: String,
        user: String,
        homeserver: Option<String>,
        expected_device: Option<String>,
        state: String,
        verification_uri: String,
        verification_uri_complete: Option<String>,
        user_code: String,
        interval_ms: Option<u64>,
        expires_in_ms: Option<u64>,
        now_ms: u64,
    ) -> Result<Self, EngineError> {
        // The flow only uses this placeholder for its redacted internal
        // secret field; the real device code remains inside the backend.
        let flow = DeviceCodeFlow::new(
            verification_uri,
            verification_uri_complete,
            user_code,
            format!("internal-{id}"),
            expires_in_ms.unwrap_or(600_000),
            interval_ms,
            now_ms,
        )
        .map_err(|err| EngineError::InvalidRequest(err.to_string()))?;
        Ok(Self {
            id,
            user,
            homeserver,
            expected_device,
            state,
            flow,
        })
    }

    /// Current flow status label.
    pub fn status_label(&self) -> &'static str {
        match self.flow.status() {
            DeviceCodeStatus::Pending => "device_code_pending",
            DeviceCodeStatus::Complete => "complete",
            DeviceCodeStatus::Denied => "denied",
            DeviceCodeStatus::Expired => "expired",
            DeviceCodeStatus::Cancelled => "cancelled",
        }
    }

    /// Cancels the scheduler flow, translating terminal states to errors.
    pub fn cancel(&mut self) -> Result<(), EngineError> {
        self.flow.cancel().map_err(map_device_code_error)
    }
}

/// Translate RFC 8628 scheduler errors into stable engine errors.
pub fn map_device_code_error(error: DeviceCodeError) -> EngineError {
    match error {
        DeviceCodeError::Expired => EngineError::LoginExpired("device code expired".into()),
        DeviceCodeError::Cancelled => {
            EngineError::LoginCancelled("device-code login was cancelled".into())
        }
        DeviceCodeError::Terminal => {
            EngineError::LoginDenied("device-code login already reached a terminal state".into())
        }
    }
}
