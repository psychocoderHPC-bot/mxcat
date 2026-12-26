// SPDX-FileCopyrightText: 2026 mxcat contributors
// SPDX-License-Identifier: MPL-2.0

//! Rendering of IPC results and errors into the versioned output model.
//!
//! Only bounded, secret-free fields are rendered. Login start results report
//! the current IPC limitation instead of inventing prompt values, and doctor
//! failures surface as a storage/daemon exit status after the check list.

use mxcat_core::ExitStatus;
use mxcat_runtime::{IpcError, IpcResult, SasEmojiInfo};

use crate::cli::SignalingConfig;
use crate::output::{
    ErrorEvent, LocalJobFields, ReadyEvent, ResultEvent, StatusEvent, StatusJob,
    recovery_for_error_code,
};

/// Rendered event ready to be written through [`crate::output::Output`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OutputEvent {
    /// Local ready event.
    Ready(ReadyEvent),
    /// Status table event.
    Status(StatusEvent),
    /// Generic result event.
    Result(ResultEvent),
}

/// Format SAS symbols for display on the controlling terminal. Rejects
/// unexpected cardinalities rather than presenting a partial comparison.
#[must_use]
pub fn format_sas_prompt(emojis: &[SasEmojiInfo], decimals: &[u16]) -> Option<String> {
    if !(emojis.is_empty() || emojis.len() == 7) || decimals.len() != 3 {
        return None;
    }
    let mut text = String::from("Compare these Matrix SAS symbols with the other device:");
    if !emojis.is_empty() {
        text.push_str("\nEmojis:");
        for (index, emoji) in emojis.iter().enumerate() {
            text.push_str(&format!(
                "\n  {}: {} ({})",
                index + 1,
                escape_control(&emoji.symbol),
                escape_control(&emoji.description)
            ));
        }
    }
    text.push_str(&format!(
        "\nDecimals:\n  {} {} {}",
        decimals[0], decimals[1], decimals[2]
    ));
    Some(text)
}

/// Result of rendering one IPC result.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommandOutcome {
    /// Primary stdout event, if any.
    pub event: Option<OutputEvent>,
    /// Process exit status for the command.
    pub exit_status: i32,
    /// Optional error event emitted to stderr after the primary event.
    pub trailing_error: Option<ErrorEvent>,
}

impl CommandOutcome {
    pub(crate) fn result(action: &str, message: impl Into<String>) -> Self {
        Self {
            event: Some(OutputEvent::Result(ResultEvent::new(action, message))),
            exit_status: 0,
            trailing_error: None,
        }
    }
}

/// Whether `ch` is a bidi or zero-width format control that can spoof
/// human-readable terminal output.
pub(crate) fn is_bidi_format_control(ch: char) -> bool {
    matches!(
        ch as u32,
        0x061c | 0x200b..=0x200f | 0x202a..=0x202e | 0x2066..=0x2069 | 0xfeff
    )
}

/// Escape control characters so a dynamic value stays on one visible line.
#[must_use]
pub fn escape_control(value: &str) -> String {
    let mut escaped = String::with_capacity(value.len());
    for ch in value.chars() {
        if ch.is_control() || is_bidi_format_control(ch) {
            let code = ch as u32;
            if code <= 0x7f {
                escaped.push_str(&format!("\\x{code:02x}"));
            } else {
                escaped.push_str(&format!("\\u{{{code:x}}}"));
            }
        } else {
            escaped.push(ch);
        }
    }
    escaped
}

/// Format one pending approval request as a single sanitized line.
#[must_use]
pub fn approval_pending_message(
    request: &str,
    account: Option<&str>,
    device_label: Option<&str>,
    device: &str,
    fingerprint: Option<&str>,
    expires_in_ms: Option<u64>,
) -> String {
    let expires = expires_in_ms.map_or_else(|| "-".to_owned(), |ms| ms.to_string());
    format!(
        "request {} account={} device_label={} device={} fingerprint={} expires_in_ms={expires}",
        escape_control(request),
        escape_control(account.unwrap_or("-")),
        escape_control(device_label.unwrap_or("-")),
        escape_control(device),
        escape_control(fingerprint.unwrap_or("-")),
    )
}

/// Convert a structured IPC error preserving its code, message, exit status
/// and recovery action, without logging or printing secret material.
#[must_use]
pub fn error_event_from_ipc(error: &IpcError) -> ErrorEvent {
    let mut event = ErrorEvent::new(&error.code, escape_control(&error.message));
    event.exit_status = error
        .exit_status_enum()
        .filter(|status| *status != ExitStatus::Success)
        .map_or(event.exit_status, |status| i32::from(status.code()));
    event.recovery = escape_control(
        &error
            .recovery
            .clone()
            .unwrap_or_else(|| recovery_for_error_code(&error.code).to_owned()),
    );
    event
}

/// Render one typed IPC result into output events and exit status.
#[must_use]
pub fn render_ipc_result(result: IpcResult) -> CommandOutcome {
    render_ipc_result_with_signaling(result, None)
}

/// Render one typed IPC result with optional local signaling context.
///
/// Matrix invocations pass `None`; local invocations add optional local
/// signaling metadata to discover and job results without changing Matrix
/// output shapes.
#[must_use]
pub fn render_ipc_result_with_signaling(
    result: IpcResult,
    signaling: Option<&SignalingConfig>,
) -> CommandOutcome {
    let local_backend = signaling
        .filter(|config| config.is_local())
        .map(|config| config.mode.as_str());
    match result {
        IpcResult::Pong {
            server_version,
            protocol,
            supported_features,
        } => CommandOutcome::result(
            "ping",
            format!(
                "daemon version {}, IPC protocol {protocol}, features {}",
                escape_control(&server_version),
                supported_features
                    .iter()
                    .map(|feature| escape_control(feature))
                    .collect::<Vec<_>>()
                    .join(", ")
            ),
        ),
        IpcResult::LoginStarted {
            scope_warning: _,
            user,
            homeserver,
            state,
            method,
            login_id: _,
            verification_uri,
            verification_uri_complete,
            user_code,
            interval_ms,
            expires_at_ms,
        } => {
            let method = method.as_deref().unwrap_or(if user_code.is_some() {
                "device_code"
            } else {
                "browser_pkce"
            });
            let user = escape_control(&user);
            let state = escape_control(&state);
            let method = escape_control(method);
            let mut message = if let (Some(verification_uri), Some(user_code)) =
                (verification_uri.as_deref(), user_code.as_deref())
            {
                let mut message = format!(
                    "login started for {user} (method {method}, state {state}); open {} and enter user code {}",
                    escape_control(verification_uri),
                    escape_control(user_code)
                );
                if let Some(complete) = verification_uri_complete.as_deref() {
                    message.push_str(&format!("; complete URL {}", escape_control(complete)));
                }
                if let Some(interval_ms) = interval_ms {
                    message.push_str(&format!("; poll interval {interval_ms} ms"));
                }
                if let Some(expires_at_ms) = expires_at_ms {
                    message.push_str(&format!("; expires_at_ms {expires_at_ms}"));
                }
                message
            } else if let Some(verification_uri) = verification_uri.as_deref() {
                let mut message = format!(
                    "login started for {user} (method {method}, state {state}); open {} in a browser to complete login",
                    escape_control(verification_uri)
                );
                if let Some(interval_ms) = interval_ms {
                    message.push_str(&format!("; poll interval {interval_ms} ms"));
                }
                if let Some(expires_at_ms) = expires_at_ms {
                    message.push_str(&format!("; expires_at_ms {expires_at_ms}"));
                }
                message
            } else {
                format!(
                    "login started for {user} (method {method}, state {state}); verification URL and user code are not exposed by this backend"
                )
            };
            if let Some(homeserver) = homeserver {
                message.push_str(&format!("; homeserver {}", escape_control(&homeserver)));
            }
            CommandOutcome::result("login", message)
        }
        IpcResult::LoginPending {
            login_id: _,
            user,
            state,
            next_poll_at_ms,
            interval_ms,
            expires_at_ms,
        } => CommandOutcome::result(
            "login_pending",
            format!(
                "login pending for {} (state {}); next_poll_at_ms {next_poll_at_ms} interval_ms {interval_ms} expires_at_ms {expires_at_ms}",
                escape_control(&user),
                escape_control(&state)
            ),
        ),
        IpcResult::LoginCompleted {
            login_id: _,
            user,
            device,
            homeserver,
            state,
        } => CommandOutcome::result(
            "login_completed",
            format!(
                "logged in {} with device {} at {} (state {})",
                escape_control(&user),
                escape_control(&device),
                escape_control(&homeserver),
                escape_control(&state)
            ),
        ),
        IpcResult::LoginCancelled { login_id } => CommandOutcome::result(
            "login_cancelled",
            format!("cancelled login {}", escape_control(&login_id)),
        ),
        IpcResult::LoginNotPending { login_id } => CommandOutcome::result(
            "login_not_pending",
            format!("no pending login {} to cancel", escape_control(&login_id)),
        ),
        IpcResult::Unlocked {
            user,
            device: _,
            homeserver: _,
        } => {
            let message = if user.is_some() {
                "profile store unlocked; stored Matrix session restored".to_owned()
            } else {
                "profile store unlocked; no stored Matrix session".to_owned()
            };
            CommandOutcome::result("unlocked", message)
        }
        IpcResult::Devices { devices } => {
            let message = if devices.is_empty() {
                "no devices".to_owned()
            } else {
                devices
                    .iter()
                    .map(|device| {
                        format!(
                            "{} verified={} approved={} label={} fingerprint={}",
                            escape_control(&device.device_id),
                            device.verified,
                            device.approved,
                            escape_control(device.label.as_deref().unwrap_or("-")),
                            escape_control(device.fingerprint.as_deref().unwrap_or("-")),
                        )
                    })
                    .collect::<Vec<_>>()
                    .join("\n")
            };
            CommandOutcome::result("devices", message)
        }
        IpcResult::Trusted { device } => CommandOutcome::result(
            "trust",
            format!("trusted device {}", escape_control(&device)),
        ),
        IpcResult::Revoked { device } => CommandOutcome::result(
            "revoke",
            format!("revoked device {}", escape_control(&device)),
        ),
        IpcResult::VerifyWaiting { device, state } => CommandOutcome::result(
            "verify_waiting",
            format!(
                "device {} verification state {}",
                escape_control(&device),
                escape_control(&state)
            ),
        ),
        IpcResult::VerifyPrompt { device, .. } => CommandOutcome::result(
            "verify_prompt",
            format!(
                "SAS symbols are ready for device {}; compare them on the controlling terminal and confirm",
                escape_control(&device)
            ),
        ),
        IpcResult::VerifyPromptReady { device } => CommandOutcome::result(
            "verify_prompt",
            format!(
                "SAS symbols are ready for device {}; interactive confirmation on the controlling terminal is required",
                escape_control(&device)
            ),
        ),
        IpcResult::VerifyCompleted { device } => CommandOutcome::result(
            "verify",
            format!("verified device {}", escape_control(&device)),
        ),
        IpcResult::VerifyCancelled { device } => CommandOutcome::result(
            "verify_cancelled",
            format!(
                "cancelled verification for device {}",
                escape_control(&device)
            ),
        ),
        IpcResult::Discovered { services } => {
            let message = if services.is_empty() {
                "no services discovered".to_owned()
            } else {
                services
                    .iter()
                    .map(|offer| {
                        let principal = match (&offer.principal_kind, &offer.principal_fingerprint)
                        {
                            (Some(kind), Some(fingerprint)) => format!(
                                " principal_kind={} principal_fingerprint={}",
                                escape_control(kind),
                                escape_control(fingerprint)
                            ),
                            (Some(kind), None) => {
                                format!(" principal_kind={}", escape_control(kind))
                            }
                            (None, Some(fingerprint)) => {
                                format!(" principal_fingerprint={}", escape_control(fingerprint))
                            }
                            (None, None) => String::new(),
                        };
                        let mut line = format!(
                            "{} availability={} device={} port={} mode={}{principal}",
                            escape_control(&offer.service),
                            escape_control(&offer.availability),
                            escape_control(&offer.device),
                            offer.port,
                            escape_control(&offer.mode),
                        );
                        if let Some(backend) = local_backend {
                            line.push_str(&format!(" backend={}", escape_control(backend)));
                            if offer.principal_kind.is_none() {
                                line.push_str(" principal_kind=local");
                            }
                        }
                        line
                    })
                    .collect::<Vec<_>>()
                    .join("\n")
            };
            let mut event = ResultEvent::new("discover", message);
            if let Some(backend) = local_backend {
                event = event.with_local(backend, "local");
            }
            CommandOutcome {
                event: Some(OutputEvent::Result(event)),
                exit_status: 0,
                trailing_error: None,
            }
        }
        IpcResult::JobAccepted { job, name, role } => {
            let mut message = format!(
                "accepted job {} name {} role {}",
                escape_control(&job),
                escape_control(&name),
                escape_control(&role)
            );
            let event = match local_backend {
                Some(backend) => {
                    message.push_str(&format!(
                        " backend={} principal_kind=local",
                        escape_control(backend)
                    ));
                    ResultEvent::new("job", message).with_local(backend, "local")
                }
                None => ResultEvent::new("job", message),
            };
            CommandOutcome {
                event: Some(OutputEvent::Result(event)),
                exit_status: 0,
                trailing_error: None,
            }
        }
        IpcResult::NetworkDisclosureRequired { disclosure } => CommandOutcome::result(
            "network_disclosure",
            disclosure.render_text().trim_end().to_owned(),
        ),
        IpcResult::Status { jobs } => {
            let mut status_jobs = Vec::with_capacity(jobs.len());
            let mut local_fields = Vec::with_capacity(jobs.len());
            for job in jobs {
                local_fields.push(LocalJobFields::from_job_info(&job));
                status_jobs.push(StatusJob {
                    job: job.job,
                    role: job.role,
                    name: job.name,
                    local_port: job.local_port,
                    service_port: job.service_port,
                    peer: job.peer,
                    path: job.path,
                    state: job.state,
                    age_seconds: job.age_seconds,
                    streams: job.streams,
                    bytes_in: job.bytes_in,
                    bytes_out: job.bytes_out,
                    observed_candidates: job.observed_candidates,
                });
            }
            CommandOutcome {
                event: Some(OutputEvent::Status(StatusEvent::with_local(
                    status_jobs,
                    local_fields,
                ))),
                exit_status: 0,
                trailing_error: None,
            }
        }
        IpcResult::Stopped { job } => {
            CommandOutcome::result("stop", format!("stopped job {}", escape_control(&job)))
        }
        IpcResult::DaemonInfo {
            pid,
            profile,
            protocol,
            supported_features,
            active_jobs,
            idle_exit_ms,
        } => CommandOutcome::result(
            "daemon",
            format!(
                "pid {pid} profile {} protocol {protocol} active_jobs {active_jobs} idle_exit_ms {idle_exit_ms} features {}",
                escape_control(&profile),
                supported_features
                    .iter()
                    .map(|feature| escape_control(feature))
                    .collect::<Vec<_>>()
                    .join(", ")
            ),
        ),
        IpcResult::LoggedOut {
            remote_invalidation_incomplete,
        } => {
            let message = if remote_invalidation_incomplete {
                "local Matrix credentials erased and profile jobs cancelled; remote server invalidation could not be confirmed and remains incomplete"
            } else {
                "local Matrix credentials erased and profile jobs cancelled; remote server invalidation completed"
            };
            CommandOutcome::result("logout", message)
        }
        IpcResult::Doctor {
            checks,
            effective_account,
            privacy_mode,
            isolation_mode,
            token_mode,
        } => {
            let failed: Vec<String> = checks
                .iter()
                .filter(|check| !check.ok)
                .map(|check| escape_control(&check.name))
                .collect();
            let mut lines: Vec<String> = checks
                .iter()
                .map(|check| {
                    format!(
                        "{} {}: {}",
                        if check.ok { "ok" } else { "FAIL" },
                        escape_control(&check.name),
                        escape_control(&check.detail)
                    )
                })
                .collect();
            if effective_account.is_some() && !checks.iter().any(|c| c.name == "account") {
                lines.push(format!(
                    "ok account: {}",
                    escape_control(effective_account.as_deref().unwrap_or("-"))
                ));
            }
            if let Some(mode) = privacy_mode
                && !checks.iter().any(|c| c.name == "privacy_mode")
            {
                lines.push(format!("ok privacy_mode: {}", escape_control(&mode)));
            }
            if let Some(mode) = isolation_mode
                && !checks.iter().any(|c| c.name == "isolation_mode")
            {
                lines.push(format!("ok isolation_mode: {}", escape_control(&mode)));
            }
            if let Some(mode) = token_mode
                && !checks.iter().any(|c| c.name == "token_mode")
            {
                lines.push(format!("ok token_mode: {}", escape_control(&mode)));
            }
            let message = if lines.is_empty() {
                "no checks ran".to_owned()
            } else {
                lines.join("\n")
            };
            let trailing_error = if !failed.is_empty() {
                let mut event = ErrorEvent::new(
                    "STORAGE_FAILURE",
                    format!("doctor checks failed: {}", failed.join(", ")),
                );
                event.recovery =
                    "Fix the failing checks reported by `mxcat doctor` and retry.".to_owned();
                Some(event)
            } else if checks.is_empty() {
                let mut event = ErrorEvent::new("DAEMON_FAILURE", "doctor returned no checks");
                event.recovery = "Restart the per-user daemon and retry `mxcat doctor`.".to_owned();
                Some(event)
            } else {
                None
            };
            let exit_status = trailing_error.as_ref().map_or(0, |event| event.exit_status);
            CommandOutcome {
                event: Some(OutputEvent::Result(ResultEvent::new("doctor", message))),
                exit_status,
                trailing_error,
            }
        }
        IpcResult::ApproverList { approvers } => {
            let message = if approvers.is_empty() {
                "no approvers configured".to_owned()
            } else {
                approvers
                    .iter()
                    .map(|approver| escape_control(approver))
                    .collect::<Vec<_>>()
                    .join("\n")
            };
            CommandOutcome::result("approver-list", message)
        }
        IpcResult::ApproverAdded { device } => CommandOutcome::result(
            "approver-add",
            format!("added approver {}", escape_control(&device)),
        ),
        IpcResult::ApproverRemoved { device } => CommandOutcome::result(
            "approver-remove",
            format!("removed approver {}", escape_control(&device)),
        ),
        IpcResult::AccessRequested { request, device } => CommandOutcome::result(
            "request-access",
            format!(
                "requested access from {} with request id {}",
                escape_control(&device),
                escape_control(&request)
            ),
        ),
        IpcResult::Approvals { requests } => {
            let message = if requests.is_empty() {
                "no pending approval requests".to_owned()
            } else {
                requests
                    .iter()
                    .map(|request| {
                        let mut line = approval_pending_message(
                            &request.request,
                            request.account.as_deref(),
                            request.device_label.as_deref(),
                            &request.device,
                            request.fingerprint.as_deref(),
                            request.expires_in_ms,
                        );
                        if let Some(phrase) = &request.confirmation_phrase {
                            line.push_str(&format!(" phrase={}", escape_control(phrase)));
                        }
                        line
                    })
                    .collect::<Vec<_>>()
                    .join("\n")
            };
            CommandOutcome::result("approvals", message)
        }
        IpcResult::Approved { request } => CommandOutcome::result(
            "approve",
            format!("approved request {}", escape_control(&request)),
        ),
        IpcResult::Denied { request } => CommandOutcome::result(
            "deny",
            format!("denied request {}", escape_control(&request)),
        ),
        IpcResult::Attached { job } => CommandOutcome::result(
            "attach",
            format!("attached to job {}", escape_control(&job)),
        ),
        IpcResult::Detached { job } => CommandOutcome::result(
            "detach",
            format!("detached from job {}", escape_control(&job)),
        ),
        IpcResult::LanWarningAcked { job } => CommandOutcome::result(
            "warning",
            format!("acknowledged LAN warning for job {}", escape_control(&job)),
        ),
        IpcResult::TotpEnrollmentStarted {
            enrollment_id,
            name,
            expires_in_ms,
            ..
        } => CommandOutcome::result(
            "2fa",
            format!(
                "started TOTP enrollment for {} (enrollment {}, expires_in_ms {expires_in_ms})",
                escape_control(&name),
                escape_control(&enrollment_id)
            ),
        ),
        IpcResult::TotpEnrollmentQr { enrollment_id, .. } => CommandOutcome::result(
            "2fa",
            format!(
                "TOTP enrollment QR for {} is delivered only through the trusted terminal; no QR material is included in output",
                escape_control(&enrollment_id)
            ),
        ),
        IpcResult::TotpEnrollmentCancelled { enrollment_id } => CommandOutcome::result(
            "2fa",
            format!(
                "cancelled TOTP enrollment {}",
                escape_control(&enrollment_id)
            ),
        ),
        IpcResult::TotpProfile {
            name,
            generation,
            bound_services,
            state,
        } => {
            let bound = if bound_services.is_empty() {
                "none".to_owned()
            } else {
                bound_services
                    .iter()
                    .map(|service| escape_control(service))
                    .collect::<Vec<_>>()
                    .join(",")
            };
            CommandOutcome::result(
                "2fa",
                format!(
                    "TOTP profile {} generation {generation} state {} bound_services {bound}",
                    escape_control(&name),
                    escape_control(&state)
                ),
            )
        }
        IpcResult::TotpList {
            vault_state,
            backend,
            profiles,
            bindings,
            ..
        } => {
            let mut lines = vec![format!(
                "TOTP vault {} backend {}; {} profiles; {} bindings",
                escape_control(&vault_state),
                escape_control(&backend),
                profiles.len(),
                bindings.len()
            )];
            for profile in profiles {
                let bound = if profile.bound_services.is_empty() {
                    "none".to_owned()
                } else {
                    profile
                        .bound_services
                        .iter()
                        .map(|service| escape_control(service))
                        .collect::<Vec<_>>()
                        .join(",")
                };
                lines.push(format!(
                    "profile {} generation {} state {} bound_services {}",
                    escape_control(&profile.name),
                    profile.generation,
                    escape_control(&profile.state),
                    bound
                ));
            }
            for binding in bindings {
                let factor = escape_control(binding.factor.as_deref().unwrap_or("-"));
                let factor_generation = binding
                    .factor_generation
                    .map_or_else(|| "-".to_owned(), |value| value.to_string());
                let policy_generation = binding
                    .policy_generation
                    .map_or_else(|| "-".to_owned(), |value| value.to_string());
                lines.push(format!(
                    "binding {} factor {} state {} factor_generation {} policy_generation {}",
                    escape_control(&binding.service),
                    factor,
                    escape_control(&binding.state),
                    factor_generation,
                    policy_generation
                ));
            }
            CommandOutcome::result("2fa", lines.join("\n"))
        }
        IpcResult::TotpVerified { name } => CommandOutcome::result(
            "2fa",
            format!("verified TOTP profile {}", escape_control(&name)),
        ),
        IpcResult::TotpRotated {
            name,
            generation,
            invalidated_services,
        } => {
            let invalidated = if invalidated_services.is_empty() {
                "none".to_owned()
            } else {
                invalidated_services
                    .iter()
                    .map(|service| escape_control(service))
                    .collect::<Vec<_>>()
                    .join(",")
            };
            CommandOutcome::result(
                "2fa",
                format!(
                    "rotated TOTP profile {} to generation {generation}; invalidated_services {invalidated}",
                    escape_control(&name)
                ),
            )
        }
        IpcResult::TotpRemoved { name } => CommandOutcome::result(
            "2fa",
            format!("removed TOTP profile {}", escape_control(&name)),
        ),
        IpcResult::TotpBound {
            service,
            factor,
            factor_generation,
            policy_generation,
        } => CommandOutcome::result(
            "2fa",
            format!(
                "bound service {} to TOTP factor {} (factor_generation {factor_generation}, policy_generation {policy_generation})",
                escape_control(&service),
                escape_control(&factor)
            ),
        ),
        IpcResult::TotpUnbound { service } => CommandOutcome::result(
            "2fa",
            format!("unbound service {}", escape_control(&service)),
        ),
        IpcResult::TotpResponded { job } => CommandOutcome::result(
            "2fa",
            format!("accepted TOTP response for job {}", escape_control(&job)),
        ),
        IpcResult::Locked => CommandOutcome::result(
            "lock",
            "profile locked; jobs cancelled and in-memory keys released",
        ),
    }
}
