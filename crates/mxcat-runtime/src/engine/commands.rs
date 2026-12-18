// SPDX-FileCopyrightText: 2026 mxcat contributors
// SPDX-License-Identifier: MPL-2.0

//! Non-job engine commands: identity, devices, trust, revoke, discovery,
//! logout, doctor and delegated enrollment administration.

use std::fs;
use std::path::Path;
use std::sync::Arc;

use mxcat_core::DeviceId as CoreDeviceId;
use mxcat_matrix::identity::{
    DeviceId as MatrixDeviceId, DeviceKey, RequestId as MatrixRequestId, UserId,
};
use mxcat_protocol::{
    ChallengeId, EnrollmentKind, EnrollmentMessage, InstanceId, PeerKey, TimestampMs,
};
use tokio::sync::{mpsc, oneshot};

use super::actor::{ActorMsg, CoreCommand};
use super::backend::OwnIdentity;
use super::state::{AuthState, PendingApproval, approver_record_for};
use super::{EngineError, EngineInner, proto};
use crate::daemon::{EngineCommand, EngineContext};
use crate::ipc::{DeviceInfo, DoctorCheck, IpcResult};
use crate::store::{
    ApprovalState, ApprovedDevice, ApproverRecord, ServicePolicyState, StoredCredentials,
};

/// Dispatch one non-job engine command.
pub async fn handle_command(
    inner: &Arc<EngineInner>,
    actor_tx: &mpsc::Sender<ActorMsg>,
    ctx: &EngineContext,
    command: EngineCommand,
) -> Result<IpcResult, EngineError> {
    match command {
        EngineCommand::Login { user, homeserver } => {
            login(inner, ctx, &user, homeserver.as_deref()).await
        }
        EngineCommand::Devices => devices(inner, ctx).await,
        EngineCommand::Trust { device } => trust(inner, ctx, &device).await,
        EngineCommand::Revoke { device } => revoke(inner, actor_tx, ctx, &device).await,
        EngineCommand::Discover {
            name,
            discovery_timeout_ms,
        } => discover(actor_tx, name, discovery_timeout_ms).await,
        EngineCommand::Logout => logout(inner, actor_tx, ctx).await,
        EngineCommand::Doctor {
            network,
            config_path,
        } => doctor(inner, ctx, network, config_path.as_deref()).await,
        EngineCommand::ApproverAdd { device } => approver_add(inner, ctx, &device).await,
        EngineCommand::ApproverList => approver_list(inner),
        EngineCommand::ApproverRemove { device } => {
            approver_remove(inner, actor_tx, ctx, &device).await
        }
        EngineCommand::RequestAccess { device } => request_access(inner, ctx, &device).await,
        EngineCommand::Approvals => approvals(inner),
        EngineCommand::Approve { request } => approve(inner, ctx, &request).await,
        EngineCommand::Deny { request } => deny(inner, ctx, &request).await,
    }
}

fn validate_device(value: &str) -> Result<CoreDeviceId, EngineError> {
    CoreDeviceId::new(value).map_err(EngineError::Core)
}

fn validate_homeserver_url(value: &str) -> Result<(), EngineError> {
    let rest = value
        .strip_prefix("https://")
        .ok_or_else(|| EngineError::InvalidRequest("homeserver must use HTTPS".into()))?;
    if rest.is_empty()
        || value.chars().any(|c| c.is_whitespace() || c.is_control())
        || value.contains('?')
        || value.contains('#')
    {
        return Err(EngineError::InvalidRequest(
            "homeserver URL is malformed".into(),
        ));
    }
    let authority = rest.split('/').next().unwrap_or("");
    if authority.is_empty() || authority.contains('@') {
        return Err(EngineError::InvalidRequest(
            "homeserver URL must not contain credentials".into(),
        ));
    }
    Ok(())
}

async fn login(
    inner: &Arc<EngineInner>,
    ctx: &EngineContext,
    user: &str,
    homeserver: Option<&str>,
) -> Result<IpcResult, EngineError> {
    UserId::parse(user).map_err(|err| EngineError::InvalidRequest(err.to_string()))?;
    if let Some(homeserver) = homeserver {
        validate_homeserver_url(homeserver)?;
    }
    {
        let auth = inner.auth.lock().expect("auth mutex poisoned");
        if let Some(credentials) = &auth.credentials
            && credentials.user_id != user
        {
            return Err(EngineError::AccountMismatch(
                "profile is already bound to a different Matrix account".into(),
            ));
        }
    }
    let started = inner.backend.start_login(user, homeserver).await?;
    if let Some(credentials) = &started.credentials {
        credentials.validate().map_err(EngineError::Storage)?;
        ctx.store
            .save_credentials(credentials)
            .map_err(EngineError::Storage)?;
        let mut auth = inner.auth.lock().expect("auth mutex poisoned");
        auth.credentials = Some(credentials.clone());
    }
    if started.verification_uri.is_some() || started.user_code.is_some() {
        // The current IPC result predates login prompt events. Keep prompt
        // values out of logs and never fake a completed login.
        tracing::info!(
            state = %started.state,
            "login started; interactive prompt delivery requires the CLI/T9b event channel"
        );
    }
    Ok(IpcResult::LoginStarted {
        user: user.to_owned(),
        homeserver: homeserver.map(str::to_owned),
        state: started.state,
    })
}

async fn refresh_devices(
    inner: &Arc<EngineInner>,
    ctx: &EngineContext,
) -> Result<(Vec<super::backend::DirectoryDevice>, ApprovalState), EngineError> {
    let _ = ctx;
    {
        let auth = inner.auth.lock().expect("auth mutex poisoned");
        auth.credentials()?;
    }
    let devices = inner.backend.list_devices().await?;
    let now = proto::now_ms();
    let changed;
    let approvals;
    {
        let mut auth = inner.auth.lock().expect("auth mutex poisoned");
        changed = auth.reconcile_approvals(&devices);
        auth.sync_devices(&devices, now)?;
        approvals = auth.approvals.clone();
    }
    if changed {
        ctx.store
            .save_approvals(&approvals)
            .map_err(EngineError::Storage)?;
    }
    let _ = inner.backend.sync_approvals(&approvals).await;
    Ok((devices, approvals))
}

async fn devices(inner: &Arc<EngineInner>, ctx: &EngineContext) -> Result<IpcResult, EngineError> {
    let (devices, _) = refresh_devices(inner, ctx).await?;
    let auth = inner.auth.lock().expect("auth mutex poisoned");
    let mut rows = Vec::with_capacity(devices.len());
    for device in devices {
        let approved = auth.is_approved(&device.device_id);
        let fingerprint = auth
            .approvals
            .approved_devices
            .iter()
            .find(|entry| entry.device_id == device.device_id)
            .map(|entry| entry.key_fingerprint.clone())
            .or_else(|| {
                device
                    .key
                    .as_deref()
                    .and_then(|key| DeviceKey::parse(key).ok())
                    .map(|key| key.short_fingerprint())
            });
        rows.push(DeviceInfo {
            device_id: device.device_id,
            label: device.label,
            verified: device.verified,
            approved,
            fingerprint,
        });
    }
    Ok(IpcResult::Devices { devices: rows })
}

async fn trust(
    inner: &Arc<EngineInner>,
    ctx: &EngineContext,
    device: &str,
) -> Result<IpcResult, EngineError> {
    let device_id = validate_device(device)?;
    let (devices, _) = refresh_devices(inner, ctx).await?;
    let directory_device = devices
        .iter()
        .find(|entry| entry.device_id == device)
        .cloned()
        .ok_or_else(|| EngineError::TrustRequired("device is not known".into()))?;
    if !directory_device.verified {
        return Err(EngineError::TrustRequired(
            "device key is not Matrix-verified".into(),
        ));
    }
    let key_text = directory_device
        .key
        .as_deref()
        .ok_or_else(|| EngineError::TrustRequired("device has no verified key".into()))?;
    let key =
        DeviceKey::parse(key_text).map_err(|err| EngineError::InvalidRequest(err.to_string()))?;
    let fingerprint = key.short_fingerprint();
    let now = proto::now_ms();
    let approvals;
    {
        let mut auth = inner.auth.lock().expect("auth mutex poisoned");
        auth.sync_devices(&devices, now)?;
        let adapter = auth.ensure_adapter()?;
        let matrix_device = MatrixDeviceId::parse(device)
            .map_err(|err| EngineError::InvalidRequest(err.to_string()))?;
        let verified = adapter.directory.get(&matrix_device).is_some_and(|record| {
            record.verification == mxcat_matrix::identity::VerificationState::Verified
                && record.key.as_ref() == Some(&key)
        });
        if !verified {
            return Err(EngineError::TrustRequired(
                "device is not verified for the current key".into(),
            ));
        }
        adapter
            .trust_device(&matrix_device, &key, now)
            .map_err(|err| EngineError::TrustRequired(err.to_string()))?;
        auth.approvals
            .approved_devices
            .retain(|entry| entry.device_id != device);
        auth.approvals.approved_devices.push(ApprovedDevice {
            device_id: device.to_owned(),
            key_fingerprint: fingerprint,
            delegated_by: None,
            approved_at_ms: now,
        });
        approvals = auth.approvals.clone();
    }
    ctx.store
        .save_approvals(&approvals)
        .map_err(EngineError::Storage)?;
    let _ = inner.backend.sync_approvals(&approvals).await;
    let _ = device_id;
    Ok(IpcResult::Trusted {
        device: device.to_owned(),
    })
}

async fn revoke(
    inner: &Arc<EngineInner>,
    actor_tx: &mpsc::Sender<ActorMsg>,
    ctx: &EngineContext,
    device: &str,
) -> Result<IpcResult, EngineError> {
    let core_device = validate_device(device)?;
    let approvals;
    {
        let mut auth = inner.auth.lock().expect("auth mutex poisoned");
        auth.approvals
            .approved_devices
            .retain(|entry| entry.device_id != device);
        if let Some(adapter) = auth.adapter.as_mut()
            && let Ok(matrix_device) = MatrixDeviceId::parse(device)
        {
            let _ = adapter.revoke_trust(&matrix_device);
        }
        approvals = auth.approvals.clone();
    }
    ctx.store
        .save_approvals(&approvals)
        .map_err(EngineError::Storage)?;
    let _ = inner.backend.sync_approvals(&approvals).await;
    let (reply_tx, reply_rx) = oneshot::channel();
    actor_tx
        .send(ActorMsg::CoreCommand {
            command: CoreCommand::Revoke(core_device),
            reply: reply_tx,
        })
        .await
        .map_err(|_| EngineError::Daemon("engine actor stopped".into()))?;
    reply_rx
        .await
        .map_err(|_| EngineError::Daemon("engine actor stopped".into()))??;
    Ok(IpcResult::Revoked {
        device: device.to_owned(),
    })
}

async fn discover(
    actor_tx: &mpsc::Sender<ActorMsg>,
    name: Option<String>,
    discovery_timeout_ms: Option<u64>,
) -> Result<IpcResult, EngineError> {
    if let Some(name) = &name {
        mxcat_core::ServiceName::new(name).map_err(EngineError::Core)?;
    }
    if discovery_timeout_ms == Some(0) {
        return Err(EngineError::InvalidRequest(
            "discovery timeout must be positive".into(),
        ));
    }
    let timeout_ms = discovery_timeout_ms.unwrap_or(3_000);
    let (reply_tx, reply_rx) = oneshot::channel();
    actor_tx
        .send(ActorMsg::Discover {
            service: name,
            timeout_ms,
            reply: reply_tx,
        })
        .await
        .map_err(|_| EngineError::Daemon("engine actor stopped".into()))?;
    reply_rx
        .await
        .map_err(|_| EngineError::Daemon("engine actor stopped".into()))?
}

async fn logout(
    inner: &Arc<EngineInner>,
    actor_tx: &mpsc::Sender<ActorMsg>,
    ctx: &EngineContext,
) -> Result<IpcResult, EngineError> {
    let (reply_tx, reply_rx) = oneshot::channel();
    actor_tx
        .send(ActorMsg::Logout { reply: reply_tx })
        .await
        .map_err(|_| EngineError::Daemon("engine actor stopped".into()))?;
    let _ = reply_rx.await;
    let had_credentials = {
        let mut auth = inner.auth.lock().expect("auth mutex poisoned");
        auth.credentials.take().is_some()
    };
    let mut remote_invalidation_incomplete = true;
    if had_credentials {
        match inner.backend.logout().await {
            Ok(()) => remote_invalidation_incomplete = false,
            Err(error) => {
                tracing::debug!(%error, "remote Matrix logout did not complete");
            }
        }
    }
    let _ = ctx.store.delete_credentials();
    Ok(IpcResult::LoggedOut {
        remote_invalidation_incomplete,
    })
}

fn check_private_dir(path: &Path) -> Result<String, String> {
    let meta = fs::symlink_metadata(path).map_err(|_| "state directory missing".to_owned())?;
    if meta.file_type().is_symlink() {
        return Err("state directory is a symlink".into());
    }
    if !meta.is_dir() {
        return Err("state path is not a directory".into());
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if meta.permissions().mode() & 0o077 != 0 {
            return Err("state directory has unsafe permissions".into());
        }
    }
    Ok("private state directory present".into())
}

async fn doctor(
    inner: &Arc<EngineInner>,
    ctx: &EngineContext,
    network: bool,
    config_path: Option<&Path>,
) -> Result<IpcResult, EngineError> {
    let mut checks = Vec::new();
    let profile_ok = crate::store::validate_profile_name(&ctx.profile).is_ok();
    checks.push(DoctorCheck {
        name: "profile".into(),
        ok: profile_ok,
        detail: if profile_ok {
            "valid profile name".into()
        } else {
            "invalid profile name".into()
        },
    });
    match check_private_dir(&ctx.paths.profile_state_dir) {
        Ok(detail) => checks.push(DoctorCheck {
            name: "state_directory".into(),
            ok: true,
            detail,
        }),
        Err(detail) => checks.push(DoctorCheck {
            name: "state_directory".into(),
            ok: false,
            detail,
        }),
    }
    let (
        credentials_ok,
        credentials_detail,
        approvals_ok,
        approvals_detail,
        policy_ok,
        policy_detail,
    ) = {
        let auth = inner.auth.lock().expect("auth mutex poisoned");
        let (credentials_ok, credentials_detail) = match &auth.credentials {
            Some(credentials) => match credentials.validate() {
                Ok(()) => (true, "credentials present and valid".to_owned()),
                Err(_) => (false, "stored credentials are invalid".to_owned()),
            },
            None => (true, "not logged in".to_owned()),
        };
        let (approvals_ok, approvals_detail) = match auth.approvals.validate() {
            Ok(()) => (
                true,
                format!("{} approved devices", auth.approvals.approved_devices.len()),
            ),
            Err(_) => (false, "stored approvals are invalid".to_owned()),
        };
        let (policy_ok, policy_detail) = match auth.policies.validate() {
            Ok(()) => (
                true,
                format!("{} service policies", auth.policies.policies.len()),
            ),
            Err(crate::store::StoreError::UnsupportedPolicy) => {
                (false, "unsupported authorization policy method".to_owned())
            }
            Err(_) => (false, "stored service policies are invalid".to_owned()),
        };
        (
            credentials_ok,
            credentials_detail,
            approvals_ok,
            approvals_detail,
            policy_ok,
            policy_detail,
        )
    };
    checks.push(DoctorCheck {
        name: "credentials".into(),
        ok: credentials_ok,
        detail: credentials_detail,
    });
    checks.push(DoctorCheck {
        name: "approvals".into(),
        ok: approvals_ok,
        detail: approvals_detail,
    });
    checks.push(DoctorCheck {
        name: "authorization_policy".into(),
        ok: policy_ok,
        detail: policy_detail,
    });
    if let Some(path) = config_path {
        match fs::symlink_metadata(path) {
            Ok(meta) => {
                if meta.file_type().is_symlink() || !meta.is_file() {
                    checks.push(DoctorCheck {
                        name: "config".into(),
                        ok: false,
                        detail: "configuration path is not a regular file".into(),
                    });
                } else {
                    match crate::store::validate_private_file(&meta) {
                        Ok(()) => checks.push(DoctorCheck {
                            name: "config".into(),
                            ok: true,
                            detail: "configuration file present".into(),
                        }),
                        Err(_) => checks.push(DoctorCheck {
                            name: "config".into(),
                            ok: false,
                            detail: "configuration file permissions are unsafe".into(),
                        }),
                    }
                }
            }
            Err(_) => checks.push(DoctorCheck {
                name: "config".into(),
                ok: false,
                detail: "configuration file is missing".into(),
            }),
        }
    } else {
        checks.push(DoctorCheck {
            name: "config".into(),
            ok: true,
            detail: "default configuration path not explicitly selected".into(),
        });
    }
    if network {
        match inner.backend.probe_network().await {
            Ok(detail) => checks.push(DoctorCheck {
                name: "network".into(),
                ok: true,
                detail,
            }),
            Err(error) => checks.push(DoctorCheck {
                name: "network".into(),
                ok: false,
                detail: error.to_string(),
            }),
        }
    } else {
        checks.push(DoctorCheck {
            name: "network".into(),
            ok: true,
            detail: "skipped (offline doctor)".into(),
        });
    }
    Ok(IpcResult::Doctor { checks })
}

async fn approver_add(
    inner: &Arc<EngineInner>,
    ctx: &EngineContext,
    device: &str,
) -> Result<IpcResult, EngineError> {
    validate_device(device)?;
    let (devices, _) = refresh_devices(inner, ctx).await?;
    let directory_device = devices
        .iter()
        .find(|entry| entry.device_id == device)
        .cloned()
        .ok_or_else(|| EngineError::TrustRequired("approver device is not known".into()))?;
    if !directory_device.verified {
        return Err(EngineError::TrustRequired(
            "approver device is not verified".into(),
        ));
    }
    let now = proto::now_ms();
    let record = approver_record_for(&directory_device, now)?;
    let approvals;
    {
        let mut auth = inner.auth.lock().expect("auth mutex poisoned");
        if !auth.is_approved(device) {
            return Err(EngineError::TrustRequired(
                "approver device must already be trusted locally".into(),
            ));
        }
        auth.sync_devices(&devices, now)?;
        let adapter = auth.ensure_adapter()?;
        let matrix_device = MatrixDeviceId::parse(device)
            .map_err(|err| EngineError::InvalidRequest(err.to_string()))?;
        adapter
            .enrollment
            .add_approver(&adapter.directory, &matrix_device)
            .map_err(|err| EngineError::AuthDenied(err.to_string()))?;
        auth.approvals
            .approvers
            .retain(|entry| entry.device_id != device);
        auth.approvals.approvers.push(record);
        approvals = auth.approvals.clone();
    }
    ctx.store
        .save_approvals(&approvals)
        .map_err(EngineError::Storage)?;
    let _ = inner.backend.sync_approvals(&approvals).await;
    Ok(IpcResult::ApproverAdded {
        device: device.to_owned(),
    })
}

fn approver_list(inner: &Arc<EngineInner>) -> Result<IpcResult, EngineError> {
    let auth = inner.auth.lock().expect("auth mutex poisoned");
    let mut approvers: Vec<String> = auth
        .approvals
        .approvers
        .iter()
        .map(|approver| approver.device_id.clone())
        .collect();
    approvers.sort();
    Ok(IpcResult::ApproverList { approvers })
}

async fn approver_remove(
    inner: &Arc<EngineInner>,
    actor_tx: &mpsc::Sender<ActorMsg>,
    ctx: &EngineContext,
    device: &str,
) -> Result<IpcResult, EngineError> {
    validate_device(device)?;
    let now = proto::now_ms();
    let (revoked_devices, approvals);
    {
        let mut auth = inner.auth.lock().expect("auth mutex poisoned");
        let (_record, revoked) = auth.remove_approver(device, now)?;
        revoked_devices = revoked;
        approvals = auth.approvals.clone();
    }
    ctx.store
        .save_approvals(&approvals)
        .map_err(EngineError::Storage)?;
    let _ = inner.backend.sync_approvals(&approvals).await;
    for revoked in &revoked_devices {
        if let Ok(core_device) = CoreDeviceId::new(revoked) {
            let (reply_tx, reply_rx) = oneshot::channel();
            if actor_tx
                .send(ActorMsg::CoreCommand {
                    command: CoreCommand::Revoke(core_device),
                    reply: reply_tx,
                })
                .await
                .is_ok()
            {
                let _ = reply_rx.await;
            }
        }
    }
    Ok(IpcResult::ApproverRemoved {
        device: device.to_owned(),
    })
}

async fn request_access(
    inner: &Arc<EngineInner>,
    ctx: &EngineContext,
    device: &str,
) -> Result<IpcResult, EngineError> {
    let _ = ctx;
    validate_device(device)?;
    {
        let auth = inner.auth.lock().expect("auth mutex poisoned");
        auth.credentials()?;
        if !auth.is_approved(device) {
            return Err(EngineError::TrustRequired(
                "access target must already be trusted locally".into(),
            ));
        }
    }
    let own_device = {
        let auth = inner.auth.lock().expect("auth mutex poisoned");
        auth.own_device_id()
            .ok_or_else(|| EngineError::LoginRequired("Matrix login is required".into()))?
    };
    let identity: Option<OwnIdentity> = inner.backend.own_identity().or_else(|| {
        let auth = inner.auth.lock().expect("auth mutex poisoned");
        auth.own_identity.clone()
    });
    let own_key = identity
        .and_then(|identity| identity.device_key)
        .ok_or_else(|| {
            EngineError::BackendUnavailable(
                "local device key is unavailable for delegated enrollment".into(),
            )
        })?;
    let now = proto::now_ms();
    let message = proto::enrollment_request(device, &own_device, &own_key, device, now)?;
    inner.backend.send_enrollment(device, message).await?;
    let request_id = proto::random_hex_16()?;
    {
        let mut auth = inner.auth.lock().expect("auth mutex poisoned");
        auth.outgoing_requests
            .insert(request_id.clone(), device.to_owned());
    }
    Ok(IpcResult::AccessRequested {
        request: request_id,
        device: device.to_owned(),
    })
}

fn approvals(inner: &Arc<EngineInner>) -> Result<IpcResult, EngineError> {
    let now = proto::now_ms();
    let mut auth = inner.auth.lock().expect("auth mutex poisoned");
    let requests = auth.pending_infos(now);
    Ok(IpcResult::Approvals { requests })
}

fn instance_from_boot_generation(value: u64) -> InstanceId {
    let mut bytes = [0u8; 16];
    bytes[8..].copy_from_slice(&value.to_be_bytes());
    InstanceId::new(&hex::encode(bytes)).expect("encoded instance id")
}

fn enrollment_decision(
    kind: EnrollmentKind,
    request: &PendingApproval,
    boot_generation: u64,
    now: u64,
) -> Result<EnrollmentMessage, EngineError> {
    let message = EnrollmentMessage {
        v: mxcat_protocol::PROTOCOL_VERSION,
        kind,
        id: proto::new_message_id()?,
        to: proto::proto_device(&request.requester_device)?,
        sent_ms: TimestampMs::from_millis(now),
        ttl_ms: mxcat_protocol::DurationMs::from_millis(proto::DEFAULT_ENROLLMENT_TTL_MS),
        request_id: Some(
            mxcat_protocol::RequestId::new(&request.request_id)
                .map_err(|err| EngineError::Protocol(err.to_string()))?,
        ),
        instance: Some(instance_from_boot_generation(boot_generation)),
        challenge: Some(
            ChallengeId::new(&request.challenge)
                .map_err(|err| EngineError::Protocol(err.to_string()))?,
        ),
        requester_device: Some(proto::proto_device(&request.requester_device)?),
        requester_key: Some(
            PeerKey::new(&request.requester_key)
                .map_err(|err| EngineError::Protocol(err.to_string()))?,
        ),
        approver: Some(proto::proto_device(&request.approver_device)?),
        confirmation_phrase: if kind == EnrollmentKind::EnrollmentDenial {
            None
        } else {
            Some(
                mxcat_protocol::ConfirmationPhrase::new(&request.confirmation_phrase)
                    .map_err(|err| EngineError::Protocol(err.to_string()))?,
            )
        },
        single_use: Some(true),
    };
    message
        .validate()
        .map_err(|err| EngineError::Protocol(err.to_string()))?;
    Ok(message)
}

async fn approve(
    inner: &Arc<EngineInner>,
    ctx: &EngineContext,
    request: &str,
) -> Result<IpcResult, EngineError> {
    if request.is_empty() || request.len() > 128 || request.chars().any(char::is_control) {
        return Err(EngineError::InvalidRequest("invalid request id".into()));
    }
    let now = proto::now_ms();
    let pending_snapshot = {
        let mut auth = inner.auth.lock().expect("auth mutex poisoned");
        auth.sweep_pending(now);
        auth.pending_requests
            .get(request)
            .cloned()
            .ok_or_else(|| EngineError::NotFound("unknown approval request".into()))?
    };
    let devices = inner.backend.list_devices().await?;
    let requester = devices
        .iter()
        .find(|device| device.device_id == pending_snapshot.requester_device)
        .ok_or_else(|| EngineError::AuthDenied("requesting device is no longer listed".into()))?;
    if !requester.verified {
        return Err(EngineError::AuthDenied(
            "requesting device is no longer Matrix-verified".into(),
        ));
    }
    let key_ok = requester
        .key
        .as_deref()
        .and_then(|key| DeviceKey::parse(key).ok())
        .is_some_and(|key| key.short_fingerprint() == pending_snapshot.requester_key_fingerprint);
    if !key_ok {
        return Err(EngineError::AuthDenied(
            "requesting device key changed since the access request".into(),
        ));
    }
    let (pending, approvals, boot_generation);
    {
        let mut auth = inner.auth.lock().expect("auth mutex poisoned");
        let (request_value, _) = auth.approve_pending(request, now)?;
        pending = request_value;
        approvals = auth.approvals.clone();
        boot_generation = auth.boot_generation;
    }
    ctx.store
        .save_approvals(&approvals)
        .map_err(EngineError::Storage)?;
    let _ = inner.backend.sync_approvals(&approvals).await;
    if let Ok(message) = enrollment_decision(
        EnrollmentKind::EnrollmentApproval,
        &pending,
        boot_generation,
        now,
    ) {
        let _ = inner
            .backend
            .send_enrollment(&pending.requester_device, message)
            .await;
    }
    Ok(IpcResult::Approved {
        request: request.to_owned(),
    })
}

async fn deny(
    inner: &Arc<EngineInner>,
    ctx: &EngineContext,
    request: &str,
) -> Result<IpcResult, EngineError> {
    let _ = ctx;
    if request.is_empty() || request.len() > 128 || request.chars().any(char::is_control) {
        return Err(EngineError::InvalidRequest("invalid request id".into()));
    }
    let now = proto::now_ms();
    let (pending, boot_generation);
    {
        let mut auth = inner.auth.lock().expect("auth mutex poisoned");
        auth.sweep_pending(now);
        let removed = auth
            .pending_requests
            .remove(request)
            .ok_or_else(|| EngineError::NotFound("unknown approval request".into()))?;
        pending = removed;
        boot_generation = auth.boot_generation;
    }
    if let Ok(message) = enrollment_decision(
        EnrollmentKind::EnrollmentDenial,
        &pending,
        boot_generation,
        now,
    ) {
        let _ = inner
            .backend
            .send_enrollment(&pending.requester_device, message)
            .await;
    }
    Ok(IpcResult::Denied {
        request: request.to_owned(),
    })
}

/// Apply one restored service policy record through the store.
pub fn persist_listener_policy(
    store: &dyn crate::store::StateStore,
    service: &str,
) -> Result<(), EngineError> {
    let record = AuthState::device_v1_policy(service);
    store
        .save_service_policy(&record)
        .map_err(EngineError::Storage)
}

/// Validate restored state without side effects.
pub fn validate_restored(state: &crate::store::RestoredState) -> Result<(), EngineError> {
    if let Some(credentials) = &state.credentials {
        credentials.validate().map_err(EngineError::Storage)?;
    }
    state.approvals.validate().map_err(EngineError::Storage)?;
    state.policies.validate().map_err(|err| {
        if matches!(err, crate::store::StoreError::UnsupportedPolicy) {
            EngineError::AuthUnsupported(
                "stored authorization policy uses an unsupported TOTP/unknown method".into(),
            )
        } else {
            EngineError::Storage(err)
        }
    })?;
    Ok(())
}

// Keep imports used for type documentation and later wiring stable.
#[allow(dead_code)]
fn _type_guards(
    _: &StoredCredentials,
    _: &ServicePolicyState,
    _: &ApproverRecord,
    _: &MatrixRequestId,
    _: &PendingApproval,
) {
}
