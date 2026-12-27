// SPDX-FileCopyrightText: 2026 mxcat contributors
// SPDX-License-Identifier: MPL-2.0

//! Non-job engine commands: identity, devices, trust, revoke, discovery,
//! logout, doctor and delegated enrollment administration.

use std::collections::BTreeSet;
use std::fs;
use std::path::Path;
use std::sync::{Arc, Mutex};

use mxcat_core::DeviceId as CoreDeviceId;
use mxcat_matrix::identity::{
    DeviceCodeAction, DeviceCodePoll, DeviceCodeStatus, DeviceDisplayName,
    DeviceId as MatrixDeviceId, DeviceKey, RequestId as MatrixRequestId, ServerName, UserId,
};
use mxcat_protocol::EnrollmentKind;
use tokio::sync::{mpsc, oneshot};
use tokio_util::sync::CancellationToken;

use super::actor::{ActorMsg, CoreCommand, VerificationView};
use super::approval;
use super::backend::{
    DeviceVerificationMark, DeviceVerificationState, InstalledSession, LoginConfirmation,
    LoginPollOutcome, LoginStartRequest, RestoreFailure, RestoreOutcome, RestoreSessionRequest,
    SharedBackend, VerificationOutcome, VerificationSnapshot, VerificationStatus,
    validate_homeserver_override,
};
use super::login::{PendingLogin, PriorLoginSession, map_device_code_error};
use super::state::{AuthState, PendingApproval, VerificationTrustSnapshot, approver_record_for};
use super::verify::{status_error, status_label};
use super::{EngineError, EngineInner, proto};
use crate::daemon::{EngineCommand, EngineContext};
use crate::ipc::{DeviceInfo, DoctorCheck, IpcResult, SasEmojiInfo};
use crate::store::{
    AccountBinding, ApprovalState, ApprovedDevice, ApproverRecord, AuditDecision, AuditRecord,
    SecretText, ServicePolicyRecord, ServicePolicyState, StoreError, StoredCredentials,
};
use crate::totp::{self, TOTP_AUTH_METHOD, TotpRuntimeError};

/// Commands that are safe or required while the encrypted profile store is
/// locked. Every other command fails closed with `STORE_LOCKED` before it can
/// touch directory data, backend sessions, approvals or audit state. Login
/// poll/cancel stay available so a flow cancelled by Lock reports `NOT_FOUND`,
/// and `TotpList` is the read-only vault status command that reports locked.
fn command_allowed_while_locked(command: &EngineCommand) -> bool {
    matches!(
        command,
        EngineCommand::Login { .. }
            | EngineCommand::LoginPoll { .. }
            | EngineCommand::LoginCancel { .. }
            | EngineCommand::Unlock { .. }
            | EngineCommand::Logout
            | EngineCommand::Doctor { .. }
            | EngineCommand::TotpList
            | EngineCommand::Lock
    )
}

/// Dispatch one non-job engine command.
pub async fn handle_command(
    inner: &Arc<EngineInner>,
    actor_tx: &mpsc::Sender<ActorMsg>,
    ctx: &EngineContext,
    command: EngineCommand,
) -> Result<IpcResult, EngineError> {
    if matches!(&command, EngineCommand::Lock) {
        return lock_command(inner, actor_tx, ctx).await;
    }
    // Commands that require an unlocked store hold a shared operation guard
    // for their full lifetime, so Lock either waits for them to finish before
    // it locks the store or they observe the locked state after Lock returns.
    // Commands allowed while locked (including in-flight LoginPoll cleanup)
    // use their own narrower serialization instead.
    let _operation = if command_allowed_while_locked(&command) {
        None
    } else {
        let guard = inner.operation_lock.read().await;
        if ctx.store.is_locked() {
            return Err(EngineError::StoreLocked(
                "profile store is locked; passphrase required".into(),
            ));
        }
        Some(guard)
    };
    match command {
        EngineCommand::Login {
            user,
            homeserver,
            passphrase,
            strict_isolation,
            device_name,
        } => {
            login(
                inner,
                ctx,
                &user,
                homeserver.as_deref(),
                passphrase.as_ref(),
                strict_isolation,
                device_name.as_deref(),
            )
            .await
        }
        EngineCommand::LoginPoll { login_id } => login_poll(inner, ctx, &login_id).await,
        EngineCommand::LoginCancel { login_id } => login_cancel(inner, &login_id).await,
        EngineCommand::Unlock { passphrase } => unlock(inner, ctx, &passphrase).await,
        EngineCommand::Devices => devices(inner, actor_tx, ctx).await,
        EngineCommand::Trust { device } => trust(inner, actor_tx, ctx, &device).await,
        EngineCommand::Revoke { device } => revoke(inner, actor_tx, ctx, &device).await,
        EngineCommand::Verify { device } => verify_start(inner, actor_tx, ctx, &device).await,
        EngineCommand::VerifyPoll {
            device,
            include_symbols,
        } => verify_poll(inner, actor_tx, ctx, &device, include_symbols).await,
        EngineCommand::VerifyRespond { device, confirm } => {
            verify_respond(inner, actor_tx, ctx, &device, confirm).await
        }
        EngineCommand::VerifyCancel { device } => verify_cancel(actor_tx, ctx, &device).await,
        EngineCommand::Discover {
            name,
            discovery_timeout_ms,
        } => discover(actor_tx, ctx, name, discovery_timeout_ms).await,
        EngineCommand::Logout => logout(inner, actor_tx, ctx).await,
        EngineCommand::Doctor {
            network,
            config_path,
        } => doctor(inner, ctx, network, config_path.as_deref()).await,
        EngineCommand::ApproverAdd { device } => approver_add(inner, actor_tx, ctx, &device).await,
        EngineCommand::ApproverList => approver_list(inner),
        EngineCommand::ApproverRemove { device } => {
            approver_remove(inner, actor_tx, ctx, &device).await
        }
        EngineCommand::RequestAccess { device } => request_access(inner, ctx, &device).await,
        EngineCommand::Approvals => approvals(inner),
        EngineCommand::Approve { request } => approve(inner, actor_tx, ctx, &request).await,
        EngineCommand::Deny { request } => deny(inner, ctx, &request).await,
        EngineCommand::TotpInit {
            name,
            issuer,
            account,
        } => totp_init(inner, ctx, &name, issuer.as_deref(), account.as_deref()).await,
        EngineCommand::TotpInitCancel {
            enrollment_id,
            nonce,
        } => totp_init_cancel(inner, ctx, &enrollment_id, &nonce).await,
        EngineCommand::TotpInitConfirm {
            enrollment_id,
            nonce,
            code,
        } => totp_init_confirm(inner, ctx, &enrollment_id, &nonce, &code).await,
        EngineCommand::TotpList => totp_list(inner, ctx).await,
        EngineCommand::TotpVerify { name, code } => totp_verify(inner, ctx, &name, &code).await,
        EngineCommand::TotpRotateBegin {
            name,
            issuer,
            account,
            current_code,
            recovery,
            confirm_recovery,
            reauth,
        } => {
            totp_rotate_begin(
                inner,
                ctx,
                &name,
                issuer.as_deref(),
                account.as_deref(),
                current_code.as_ref(),
                recovery,
                confirm_recovery,
                reauth.as_ref(),
            )
            .await
        }
        EngineCommand::TotpRotateConfirm {
            enrollment_id,
            nonce,
            code,
        } => totp_rotate_confirm(inner, actor_tx, ctx, &enrollment_id, &nonce, &code).await,
        EngineCommand::TotpRemove {
            name,
            code,
            confirmed,
        } => totp_remove(inner, ctx, &name, &code, confirmed).await,
        EngineCommand::TotpBind {
            service,
            factor,
            reauth,
        } => totp_bind(inner, actor_tx, ctx, &service, &factor, reauth.as_ref()).await,
        EngineCommand::TotpUnbind {
            service,
            reauth,
            confirmed,
        } => totp_unbind(inner, actor_tx, ctx, &service, reauth.as_ref(), confirmed).await,
        EngineCommand::TotpRespond { job, nonce, code } => {
            totp_respond(actor_tx, ctx, &job, &nonce, &code).await
        }
        EngineCommand::Lock => unreachable!("Lock is dispatched before the operation guard"),
    }
}

fn validate_device(value: &str) -> Result<CoreDeviceId, EngineError> {
    CoreDeviceId::new(value).map_err(EngineError::Core)
}

fn report_approval_failure(inner: &Arc<EngineInner>, error: EngineError) -> EngineError {
    inner.stop_admissions_for_approval_failure(error.to_string());
    error
}

fn save_approvals(
    inner: &Arc<EngineInner>,
    ctx: &EngineContext,
    approvals: &ApprovalState,
) -> Result<(), EngineError> {
    approval::persist_approvals(&inner.approval_gate, Some(ctx.store.as_ref()), approvals)
        .map_err(|error| report_approval_failure(inner, error))
}

fn save_audit(
    inner: &Arc<EngineInner>,
    ctx: &EngineContext,
    audit: &crate::store::AuditLog,
) -> Result<(), EngineError> {
    approval::persist_audit(&inner.approval_gate, Some(ctx.store.as_ref()), audit)
        .map_err(|error| report_approval_failure(inner, error))
}

fn save_device_trust(
    inner: &Arc<EngineInner>,
    ctx: &EngineContext,
    trust: &crate::store::DeviceTrustState,
) -> Result<(), EngineError> {
    approval::persist_device_trust(&inner.approval_gate, Some(ctx.store.as_ref()), trust)
        .map_err(|error| report_approval_failure(inner, error))
}

async fn sync_approvals(
    inner: &Arc<EngineInner>,
    ctx: &EngineContext,
    approvals: &ApprovalState,
) -> Result<(), EngineError> {
    approval::sync_approvals(
        &inner.approval_gate,
        &inner.backend,
        Some(ctx.store.as_ref()),
        approvals,
    )
    .await
    .map_err(|error| report_approval_failure(inner, error))
}

fn backend_own_key_fp(inner: &Arc<EngineInner>) -> Option<String> {
    inner
        .backend
        .own_identity()
        .and_then(|identity| identity.device_key)
        .and_then(|key| DeviceKey::parse(&key).ok())
        .map(|key| key.full_fingerprint())
}

fn local_key_fingerprint(inner: &Arc<EngineInner>, auth: &AuthState) -> Option<String> {
    auth.own_key_fingerprint()
        .or_else(|| backend_own_key_fp(inner))
}

fn simple_audit_record(
    timestamp_ms: u64,
    actor_device: impl Into<String>,
    decision: AuditDecision,
    requester_device: Option<String>,
    approver_device: Option<String>,
    listener_device: Option<String>,
    boot_generation: Option<u64>,
) -> AuditRecord {
    AuditRecord {
        timestamp_ms,
        actor_device: actor_device.into(),
        decision,
        request_id: None,
        challenge_id: None,
        requester_device,
        approver_device,
        listener_device,
        boot_generation,
    }
}

fn matrix_server_name(user: &str) -> Result<ServerName, EngineError> {
    let (_, server) = user
        .split_once(':')
        .ok_or_else(|| EngineError::InvalidRequest("invalid Matrix user id".into()))?;
    ServerName::parse(server).map_err(|err| EngineError::InvalidRequest(err.to_string()))
}

fn existing_session_is_coherent(inner: &Arc<EngineInner>) -> bool {
    let auth = inner.auth.lock().expect("auth mutex poisoned");
    let Some(credentials) = auth.credentials.as_ref() else {
        return false;
    };
    let Some(live) = inner.backend.live_session() else {
        return false;
    };
    auth.own_identity.as_ref() == Some(&live.identity)
        && auth.own_session_generation == Some(live.generation)
        && credentials.user_id == live.identity.user_id
        && credentials.device_id == live.identity.device_id
}

async fn capture_credential_state_snapshot(
    ctx: &EngineContext,
    inner: &Arc<EngineInner>,
) -> Result<super::CredentialStateSnapshot, EngineError> {
    let _credential = inner.credential_lock.lock().await;
    let auth = inner.auth.lock().expect("auth mutex poisoned");
    let stored = ctx.store.load_credentials().map_err(EngineError::Storage)?;
    Ok(super::credential_snapshot_locked(&auth, stored.as_ref()))
}

/// Cleanup after a failed login attempt. When the profile already had a
/// coherent bound session and only the new attempt failed, keep that session
/// intact instead of wiping stored credentials while leaving its live backend
/// attached. A freshly authenticated session that was already installed is
/// logged out/discarded by the caller before this runs. Otherwise clear only
/// the credential/trust generation observed when this failure began so a
/// newer login or credential install is never wiped by stale cleanup.
async fn clear_failed_login_session(
    ctx: &EngineContext,
    inner: &Arc<EngineInner>,
    preserve_existing_session: bool,
    snapshot: &super::CredentialStateSnapshot,
) -> Result<(), EngineError> {
    if preserve_existing_session && existing_session_is_coherent(inner) {
        return Ok(());
    }
    inner
        .clear_session_if_unchanged(ctx.store.as_ref(), snapshot)
        .await
        .map(|_| ())
}

struct UnlockActivityGuard<'a> {
    inner: &'a EngineInner,
}

impl<'a> UnlockActivityGuard<'a> {
    fn new(inner: &'a EngineInner) -> Self {
        inner.begin_unlock_activity();
        Self { inner }
    }
}

impl Drop for UnlockActivityGuard<'_> {
    fn drop(&mut self) {
        self.inner.end_unlock_activity();
    }
}

struct UnlockRelockGuard<'a> {
    store: &'a dyn crate::store::StateStore,
    totp: Option<Arc<crate::totp::TotpService>>,
    inner: &'a Arc<EngineInner>,
    snapshot: Option<super::CredentialStateSnapshot>,
    observed_live: Option<InstalledSession>,
    own_live: Option<InstalledSession>,
    /// Exclusive refresh gate held from before the temporary store unlock
    /// until after the relock in Drop. Field drop order releases it after the
    /// relock body runs.
    refresh_gate: Option<tokio::sync::OwnedRwLockWriteGuard<()>>,
    lock_store: bool,
    lock_totp: bool,
    armed: bool,
}

impl UnlockRelockGuard<'_> {
    fn disarm(&mut self) {
        self.armed = false;
        self.refresh_gate = None;
    }

    fn observe_snapshot(&mut self, snapshot: &super::CredentialStateSnapshot) {
        self.snapshot = Some(snapshot.clone());
    }

    fn record_own_live(&mut self, session: Option<InstalledSession>) {
        self.own_live = session;
    }

    fn live_matches(recorded: Option<&InstalledSession>, current: &InstalledSession) -> bool {
        recorded.is_some_and(|session| session == current || session.matches(current))
    }

    fn newer_owner_exists(&self) -> bool {
        if let Some(current) = self.inner.backend.live_session()
            && !Self::live_matches(self.observed_live.as_ref(), &current)
            && !Self::live_matches(self.own_live.as_ref(), &current)
        {
            return true;
        }
        let Some(snapshot) = &self.snapshot else {
            return false;
        };
        let Ok(auth) = self.inner.auth.lock() else {
            return false;
        };
        auth.credentials.is_some()
            && !super::credential_snapshot_unchanged(&auth, Some(self.store), snapshot)
    }
}

impl Drop for UnlockRelockGuard<'_> {
    fn drop(&mut self) {
        if !self.armed || self.newer_owner_exists() {
            return;
        }
        if self.lock_store {
            self.store.lock();
        }
        if self.lock_totp
            && let Some(totp) = &self.totp
        {
            totp.lock();
        }
    }
}

struct StoreRelockGuard {
    inner: Arc<EngineInner>,
    store: Arc<dyn crate::store::StateStore>,
    paths: crate::store::ProfilePaths,
    /// Exclusive refresh gate held from before the temporary store unlock
    /// until after the ordered relock completes. Explicit relock and Drop
    /// release it only after the synchronization body runs.
    refresh_gate: Option<tokio::sync::OwnedRwLockWriteGuard<()>>,
    armed: bool,
    snapshot: Option<super::CredentialStateSnapshot>,
}

impl StoreRelockGuard {
    fn new(
        inner: &Arc<EngineInner>,
        store: &Arc<dyn crate::store::StateStore>,
        paths: &crate::store::ProfilePaths,
    ) -> Self {
        Self {
            inner: Arc::clone(inner),
            store: Arc::clone(store),
            paths: paths.clone(),
            refresh_gate: None,
            armed: false,
            snapshot: None,
        }
    }

    fn set_refresh_gate(&mut self, gate: Option<tokio::sync::OwnedRwLockWriteGuard<()>>) {
        self.refresh_gate = gate;
    }

    fn arm(&mut self, snapshot: Option<super::CredentialStateSnapshot>) {
        self.armed = true;
        self.snapshot = snapshot;
    }

    fn set_snapshot(&mut self, snapshot: super::CredentialStateSnapshot) {
        if self.armed {
            self.snapshot = Some(snapshot);
        }
    }

    fn disarm(&mut self) {
        self.armed = false;
        self.snapshot = None;
        self.refresh_gate = None;
    }

    async fn relock(&mut self) {
        if !self.armed {
            self.refresh_gate = None;
            return;
        }
        let snapshot = self.snapshot.clone();
        apply_relock_ordered(
            Arc::clone(&self.inner),
            Arc::clone(&self.store),
            self.paths.clone(),
            snapshot,
        )
        .await;
        self.disarm();
    }
}

impl Drop for StoreRelockGuard {
    fn drop(&mut self) {
        if !self.armed {
            self.refresh_gate = None;
            return;
        }
        self.armed = false;
        let snapshot = self.snapshot.take();
        // Cancellation-safe fallback: when the command future is dropped on
        // client disconnect or daemon shutdown, first try the full ordered
        // synchronization without blocking. If any lock is contended, hand
        // the relock to an owned cleanup task that acquires the same ordered
        // locks and revalidates the ownership snapshot. The exclusive refresh
        // gate is held across the relock in both paths.
        if try_relock_immediate(
            self.inner.as_ref(),
            self.store.as_ref(),
            &self.paths,
            snapshot.as_ref(),
        ) {
            self.refresh_gate = None;
            return;
        }
        let inner = Arc::clone(&self.inner);
        let store = Arc::clone(&self.store);
        let paths = self.paths.clone();
        let refresh_gate = self.refresh_gate.take();
        let Ok(handle) = tokio::runtime::Handle::try_current() else {
            tracing::error!("login relock could not schedule cleanup without a tokio runtime");
            return;
        };
        handle.spawn(async move {
            apply_relock_ordered(inner, store, paths, snapshot).await;
            drop(refresh_gate);
        });
    }
}

fn apply_relock_locked(
    inner: &EngineInner,
    store: &dyn crate::store::StateStore,
    paths: &crate::store::ProfilePaths,
    snapshot: Option<&super::CredentialStateSnapshot>,
) {
    if let Some(snapshot) = snapshot {
        let auth = inner.auth.lock().expect("auth mutex poisoned");
        if auth.credentials.is_some()
            && !super::credential_snapshot_unchanged(&auth, Some(store), snapshot)
        {
            return;
        }
    }
    store.lock();
    if crate::totp::enabled() {
        inner.ensure_totp(paths).lock();
    }
}

async fn apply_relock_ordered(
    inner: Arc<EngineInner>,
    store: Arc<dyn crate::store::StateStore>,
    paths: crate::store::ProfilePaths,
    snapshot: Option<super::CredentialStateSnapshot>,
) {
    // Lock order: refresh_gate (held by caller when needed) ->
    // session_restore_lock -> credential_lock -> totp_policy_lock ->
    // store/TOTP inner locks. Holding these locks serializes this
    // failure-path relock with restore/refresh work and lets us skip locking
    // when another operation installed newer state. If an Unlock command is
    // already in flight (possibly with a captured snapshot but not yet in its
    // restore section), wait outside those locks for it to finish before
    // deciding whether to lock the store; otherwise relocking could lock the
    // store underneath that unlock's snapshot.
    loop {
        let _restore = inner.session_restore_lock.lock().await;
        let _credential = inner.credential_lock.lock().await;
        let _policy_guard = inner
            .totp_policy_lock
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if inner.has_active_unlock() {
            drop(_policy_guard);
            drop(_credential);
            drop(_restore);
            inner.wait_for_unlocks_idle().await;
            continue;
        }
        apply_relock_locked(&inner, store.as_ref(), &paths, snapshot.as_ref());
        return;
    }
}

fn try_relock_immediate(
    inner: &EngineInner,
    store: &dyn crate::store::StateStore,
    paths: &crate::store::ProfilePaths,
    snapshot: Option<&super::CredentialStateSnapshot>,
) -> bool {
    let Some(_restore) = inner.session_restore_lock.try_lock() else {
        return false;
    };
    let Some(_credential) = inner.credential_lock.try_lock() else {
        return false;
    };
    let _policy_guard = match inner.totp_policy_lock.try_lock() {
        Ok(guard) => guard,
        Err(std::sync::TryLockError::Poisoned(poisoned)) => poisoned.into_inner(),
        Err(std::sync::TryLockError::WouldBlock) => return false,
    };
    if inner.has_active_unlock() {
        return false;
    }
    apply_relock_locked(inner, store, paths, snapshot);
    true
}

fn capture_prior_login_session(
    inner: &Arc<EngineInner>,
    stored: Option<&StoredCredentials>,
    bound_account: Option<&str>,
    had_account_binding: bool,
) -> Option<PriorLoginSession> {
    let auth = inner.auth.lock().expect("auth mutex poisoned");
    let had_auth_credentials = auth.credentials.is_some();
    if let (Some(auth_credentials), Some(stored_credentials)) = (auth.credentials.as_ref(), stored)
        && super::auth_refresh::credential_fingerprint(auth_credentials)
            != super::auth_refresh::credential_fingerprint(stored_credentials)
    {
        return None;
    }
    let credentials = auth.credentials.clone().or_else(|| stored.cloned())?;
    let bound = auth
        .bound_account()
        .or_else(|| bound_account.map(str::to_owned));
    if let Some(bound) = bound
        && bound != credentials.user_id
    {
        return None;
    }
    let live = inner.backend.live_session();
    let session = live.as_ref().filter(|live| {
        auth.own_identity.as_ref() == Some(&live.identity)
            && auth.own_session_generation == Some(live.generation)
            && credentials.user_id == live.identity.user_id
            && credentials.device_id == live.identity.device_id
    });
    if let Some(live) = session {
        Some(PriorLoginSession {
            credentials,
            session: Some(live.clone()),
            had_auth_credentials,
            had_account_binding,
        })
    } else if live.is_none() {
        // Stored credentials matching the bound account are prior session
        // state even when no live backend session is attached, for example
        // after a daemon restart on a locked profile.
        Some(PriorLoginSession {
            credentials,
            session: None,
            had_auth_credentials,
            had_account_binding,
        })
    } else {
        None
    }
}

async fn cancel_pending_login(inner: &Arc<EngineInner>) {
    let pending = {
        let mut guard = inner.login.lock().await;
        guard.take()
    };
    if let Some(mut pending) = pending {
        let _ = pending.cancel();
    }
    let _ = inner.backend.cancel_login().await;
}

async fn restore_prior_login_session(
    ctx: &EngineContext,
    inner: &Arc<EngineInner>,
    prior: &PriorLoginSession,
    candidate_credentials: Option<&StoredCredentials>,
    snapshot: &super::CredentialStateSnapshot,
    passphrase: Option<&SecretText>,
    now: u64,
) -> Result<(), EngineError> {
    let live_before = inner.backend.live_session();
    let mut restored_session = prior.session.as_ref().and_then(|prior_session| {
        live_before
            .as_ref()
            .filter(|live| live.matches(prior_session))
            .cloned()
    });
    let prior_fingerprint = super::auth_refresh::credential_fingerprint(&prior.credentials);
    let current_auth_fingerprint = {
        let auth = inner.auth.lock().expect("auth mutex poisoned");
        auth.credentials
            .as_ref()
            .map(super::auth_refresh::credential_fingerprint)
    };
    // Do not attempt to install the prior session when newer credentials, a
    // logout, or a newer live installation already replaced it; a stale
    // rejected-login cleanup must not clobber a newer login. Profiles that
    // held no in-memory credentials before login (for example a locked store
    // unlocked for this flow) have no current fingerprint and may restore from
    // the persisted prior credentials.
    let can_attempt_restore = if prior.had_auth_credentials {
        current_auth_fingerprint.as_ref() == Some(&prior_fingerprint)
    } else {
        current_auth_fingerprint
            .as_ref()
            .is_none_or(|fingerprint| *fingerprint == prior_fingerprint)
    };
    let mut refreshed_credentials: Option<StoredCredentials> = None;
    let mut fail_closed = false;
    let mut fail_closed_error: Option<EngineError> = None;
    // A restore while the store is locked may rotate the single-use OAuth
    // refresh token. Allow it only when the in-memory credentials still match
    // the prior login (an in-flight Lock raced this cleanup), so the
    // locked-store branch below keeps the rotated credentials and live session
    // coherent for Unlock. A locked profile with no (or newer) in-memory
    // credentials skips restore entirely and stays untouched.
    let current_matches_prior = current_auth_fingerprint.as_ref() == Some(&prior_fingerprint);
    let store_locked_before_restore = ctx.store.is_locked();
    let allow_restore = if store_locked_before_restore {
        current_matches_prior
    } else {
        can_attempt_restore
    };
    if allow_restore && restored_session.is_none() && live_before.is_none() {
        let request = RestoreSessionRequest {
            credentials: prior.credentials.clone(),
            state_dir: Some(ctx.paths.profile_state_dir.clone()),
            passphrase: passphrase.cloned(),
            now_ms: now,
        };
        match inner.backend.restore_session(request).await {
            Ok(RestoreOutcome {
                session,
                refreshed_credentials: refreshed,
            }) => {
                refreshed_credentials = refreshed;
                if let Some(session) = session {
                    if session.identity.user_id == prior.credentials.user_id
                        && session.identity.device_id == prior.credentials.device_id
                    {
                        restored_session = Some(session);
                    } else {
                        let _ = inner.backend.logout_session(&session).await;
                    }
                }
            }
            Err(RestoreFailure {
                error,
                refreshed_credentials: rotated,
            }) => {
                tracing::debug!(
                    %error,
                    "could not restore prior Matrix session after rejected login"
                );
                if matches!(
                    error,
                    EngineError::LoginRequired(_)
                        | EngineError::AccountMismatch(_)
                        | EngineError::LoginAccountMismatch(_)
                ) {
                    // A terminal restore failure must not resurrect the prior
                    // consumed refresh token, even if the backend rotated it.
                    fail_closed = true;
                    fail_closed_error = Some(error);
                } else if let Some(rotated) = rotated {
                    match super::persist_refreshed_restore_on_failure(
                        inner,
                        Some(ctx.store.as_ref()),
                        snapshot,
                        &prior.credentials,
                        rotated,
                        now,
                    )
                    .await
                    {
                        Ok(_rotated_snapshot) => {}
                        Err(persist_error) => {
                            tracing::debug!(
                                %persist_error,
                                "failed to persist rotated credentials after rejected-login restore failure"
                            );
                            let _ = inner
                                .clear_session_if_unchanged(ctx.store.as_ref(), snapshot)
                                .await;
                            return Err(persist_error);
                        }
                    }
                }
            }
        }
    }
    let mut credentials = prior.credentials.clone();
    if !fail_closed && let Some(refreshed) = refreshed_credentials {
        let prepared = if let Some(session) = restored_session.as_ref() {
            super::prepare_refreshed_restore_credentials(
                inner,
                &prior.credentials,
                refreshed,
                Some(session),
                now,
            )
        } else {
            super::validate_refreshed_restore_credentials(inner, &prior.credentials, refreshed, now)
        };
        match prepared {
            Ok(prepared) => credentials = prepared,
            Err(error) => {
                tracing::debug!(
                    %error,
                    "discarding invalid rotated credentials after rejected login"
                );
                fail_closed = true;
                fail_closed_error = Some(error);
                if let Some(session) = restored_session.take() {
                    let _ = inner.backend.logout_session(&session).await;
                }
            }
        }
    }

    let mut stray_session = None;
    let mut failed_session = None;
    let mut restore_error = None;
    {
        let _credential = inner.credential_lock.lock().await;
        let _operation = inner.approval_gate.lock_raw().await;
        let mut auth = inner.auth.lock().expect("auth mutex poisoned");
        let candidate_fingerprint =
            candidate_credentials.map(super::auth_refresh::credential_fingerprint);
        let current_auth_fingerprint = auth
            .credentials
            .as_ref()
            .map(super::auth_refresh::credential_fingerprint);
        let store_locked = ctx.store.is_locked();
        let load_result = if store_locked {
            Ok(None)
        } else {
            ctx.store.load_credentials()
        };
        if store_locked {
            let current_matches_prior =
                current_auth_fingerprint.as_ref() == Some(&prior_fingerprint);
            if !current_matches_prior {
                // Newer credentials were installed or the session was cleared
                // concurrently; keep that state and detach the restored session
                // instead of resurrecting the prior login.
                stray_session = restored_session.take();
            } else if fail_closed {
                // Terminal restore failure raced with Lock. Fail closed in
                // memory, but preserve credentials.enc for a later Unlock or
                // restart as required for a runtime-locked store.
                auth.clear_session();
                drop(auth);
                inner.revoke_refresh_owner();
                failed_session = restored_session.take();
                restore_error = fail_closed_error.take();
            } else {
                // A concurrent Lock may have locked the store while the backend
                // poll/restore was in flight. Do not attempt credential persistence
                // and never take the fail-closed deletion path while locked:
                // credentials.enc must remain intact and loadable by a later
                // Unlock/restart. Keep in-memory auth and any restored live session
                // coherent and defer disk writes until the store is unlocked.
                let installed = credentials.clone();
                auth.account_binding = Some(installed.user_id.clone());
                auth.credentials = Some(installed);
                if let Some(session) = restored_session.take() {
                    auth.own_identity = Some(session.identity);
                    auth.own_session_generation = Some(session.generation);
                } else {
                    auth.own_identity = None;
                    auth.own_session_generation = None;
                }
                auth.bump_credentials_epoch();
                inner.revoke_refresh_owner();
                inner.reset_refresh_status_after_credentials_installed();
            }
        } else if fail_closed {
            let stored_fingerprint = match &load_result {
                Ok(stored) => stored
                    .as_ref()
                    .map(super::auth_refresh::credential_fingerprint),
                Err(_) => None,
            };
            let can_clear = if prior.had_auth_credentials {
                current_auth_fingerprint.as_ref() == Some(&prior_fingerprint)
            } else {
                match current_auth_fingerprint.as_ref() {
                    Some(fingerprint) => *fingerprint == prior_fingerprint,
                    None => match &load_result {
                        Ok(stored) => stored.as_ref().is_some_and(|stored| {
                            let fingerprint = super::auth_refresh::credential_fingerprint(stored);
                            fingerprint == prior_fingerprint
                                || candidate_fingerprint == Some(fingerprint)
                        }),
                        Err(_) => false,
                    },
                }
            };
            if !can_clear {
                stray_session = restored_session.take();
            } else {
                let expected = stored_fingerprint.or(Some(prior_fingerprint));
                auth.clear_session();
                drop(auth);
                inner.revoke_refresh_owner();
                let clear_result = inner.delete_credentials_fail_closed(
                    ctx.store.as_ref(),
                    expected,
                    super::LockedDeletionPolicy::Preserve,
                );
                failed_session = restored_session.take();
                match clear_result {
                    Ok(_) => restore_error = fail_closed_error.take(),
                    Err(clear_error) => {
                        tracing::debug!(
                            %clear_error,
                            "failed to clear credentials after terminal prior-session restore failure"
                        );
                        restore_error = Some(clear_error);
                    }
                }
            }
        } else {
            let persistence: Result<Option<bool>, EngineError> = (|| {
                let stored = load_result.map_err(EngineError::Storage)?;
                let stored_fingerprint = stored
                    .as_ref()
                    .map(super::auth_refresh::credential_fingerprint);
                let can_restore = if prior.had_auth_credentials {
                    current_auth_fingerprint == Some(prior_fingerprint)
                } else {
                    match current_auth_fingerprint {
                        Some(fingerprint) => fingerprint == prior_fingerprint,
                        None => stored_fingerprint.is_some_and(|fingerprint| {
                            fingerprint == prior_fingerprint
                                || candidate_fingerprint == Some(fingerprint)
                        }),
                    }
                };
                if !can_restore {
                    return Ok(None);
                }
                let target_fingerprint = super::auth_refresh::credential_fingerprint(&credentials);
                if stored_fingerprint != Some(target_fingerprint) {
                    ctx.store
                        .save_credentials(&credentials)
                        .map_err(EngineError::Storage)?;
                }
                let binding_present = match ctx
                    .store
                    .load_account_binding()
                    .map_err(EngineError::Storage)?
                {
                    None => {
                        if prior.had_account_binding {
                            ctx.store
                                .save_account_binding(&AccountBinding::new(
                                    credentials.user_id.clone(),
                                ))
                                .map_err(EngineError::Storage)?;
                            true
                        } else {
                            false
                        }
                    }
                    Some(binding) => {
                        binding.validate().map_err(EngineError::Storage)?;
                        if binding.user_id != credentials.user_id {
                            return Err(EngineError::AccountMismatch(
                                "persisted account binding belongs to a different Matrix account"
                                    .into(),
                            ));
                        }
                        true
                    }
                };
                Ok(Some(binding_present))
            })();
            match persistence {
                Ok(Some(binding_present)) => {
                    auth.account_binding = binding_present.then(|| credentials.user_id.clone());
                    auth.credentials = Some(credentials);
                    if let Some(session) = restored_session.take() {
                        auth.own_identity = Some(session.identity);
                        auth.own_session_generation = Some(session.generation);
                    } else {
                        auth.own_identity = None;
                        auth.own_session_generation = None;
                    }
                    auth.bump_credentials_epoch();
                    inner.revoke_refresh_owner();
                    inner.reset_refresh_status_after_credentials_installed();
                }
                Ok(None) => {
                    stray_session = restored_session.take();
                }
                Err(error) => {
                    tracing::debug!(
                        %error,
                        "failed to restore prior login session state after rejected login"
                    );
                    auth.clear_session();
                    drop(auth);
                    inner.revoke_refresh_owner();
                    if let Err(clear_error) = inner.delete_credentials_fail_closed(
                        ctx.store.as_ref(),
                        None,
                        super::LockedDeletionPolicy::Preserve,
                    ) {
                        tracing::debug!(
                            %clear_error,
                            "failed to clear credentials after failed prior-session restore"
                        );
                    }
                    failed_session = restored_session.take();
                    restore_error = Some(error);
                }
            }
        }
    }
    if let Some(session) = stray_session {
        let _ = inner.backend.logout_session(&session).await;
    }
    if let Some(session) = failed_session {
        let _ = inner.backend.logout_session(&session).await;
    }
    if let Some(error) = restore_error {
        return Err(error);
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn handle_rejected_login_candidate(
    ctx: &EngineContext,
    inner: &Arc<EngineInner>,
    candidate: Option<&InstalledSession>,
    candidate_credentials: Option<&StoredCredentials>,
    preserve_existing: bool,
    prior: Option<&PriorLoginSession>,
    passphrase: Option<&SecretText>,
    now: u64,
) -> Result<(), EngineError> {
    let snapshot = capture_credential_state_snapshot(ctx, inner).await?;
    if let Some(session) = candidate {
        let candidate_is_prior = prior
            .and_then(|prior| prior.session.as_ref())
            .is_some_and(|prior_session| session.matches(prior_session));
        if !candidate_is_prior {
            let _ = inner.backend.logout_session(session).await;
        }
    }
    let _ = inner.backend.cancel_login().await;
    if preserve_existing && let Some(prior) = prior {
        return restore_prior_login_session(
            ctx,
            inner,
            prior,
            candidate_credentials,
            &snapshot,
            passphrase,
            now,
        )
        .await;
    }
    clear_failed_login_session(ctx, inner, preserve_existing, &snapshot).await
}

fn validate_login_success(
    pending: &PendingLogin,
    confirmation: &LoginConfirmation,
    credentials: &StoredCredentials,
) -> Result<(), EngineError> {
    if confirmation.is_guest {
        return Err(EngineError::LoginAccountMismatch(
            "authorization returned a guest account".into(),
        ));
    }
    if confirmation.user_id != pending.user || credentials.user_id != pending.user {
        return Err(EngineError::LoginAccountMismatch(
            "authorization returned a different Matrix account".into(),
        ));
    }
    if confirmation.device_id.is_empty() || credentials.device_id != confirmation.device_id {
        return Err(EngineError::LoginAccountMismatch(
            "authorization returned inconsistent device metadata".into(),
        ));
    }
    if let Some(expected) = &pending.expected_device
        && expected != &confirmation.device_id
    {
        return Err(EngineError::LoginAccountMismatch(
            "authorization returned a different device id".into(),
        ));
    }
    if let Some(expected_homeserver) = &pending.homeserver
        && credentials.homeserver != *expected_homeserver
    {
        return Err(EngineError::LoginAccountMismatch(
            "authorization returned a different homeserver".into(),
        ));
    }
    credentials.validate().map_err(EngineError::Storage)?;
    if !credentials.has_oauth_session() {
        return Err(EngineError::Backend(
            "authorization did not return an SDK OAuth session".into(),
        ));
    }
    Ok(())
}

async fn login(
    inner: &Arc<EngineInner>,
    ctx: &EngineContext,
    user: &str,
    homeserver: Option<&str>,
    passphrase: Option<&SecretText>,
    strict_isolation: bool,
    device_name: Option<&str>,
) -> Result<IpcResult, EngineError> {
    UserId::parse(user).map_err(|err| EngineError::InvalidRequest(err.to_string()))?;
    let device_name = match device_name {
        Some(raw) => DeviceDisplayName::parse(raw)
            .map_err(|err| EngineError::InvalidRequest(err.to_string()))?,
        None => crate::default_device_display_name()
            .map_err(|err| EngineError::InvalidRequest(err.to_string()))?,
    };
    let server_name = matrix_server_name(user)?;
    let normalized_homeserver = match homeserver {
        Some(raw) => Some(
            validate_homeserver_override(&server_name, raw)?
                .base_url()
                .to_owned(),
        ),
        None => None,
    };
    if strict_isolation || ctx.strict_isolation {
        return Err(EngineError::StrictIsolationRefused(
            super::STRICT_ISOLATION_REFUSED_MESSAGE.to_owned(),
        ));
    }
    // Hold one start lock across validation, old-flow cancellation, backend
    // start and runtime pending installation. A concurrent start is rejected
    // as Busy instead of interleaving and pairing a runtime id with another
    // backend flow's device code / PKCE state.
    let _login_start = inner.login_start_lock.try_lock().map_err(|_| {
        EngineError::Busy("another login start is already in progress; retry".into())
    })?;
    let persisted_binding = ctx
        .store
        .load_account_binding()
        .map_err(EngineError::Storage)?;
    if let Some(binding) = &persisted_binding {
        binding.validate().map_err(EngineError::Storage)?;
    }
    let bound_before_unlock = {
        let auth = inner.auth.lock().expect("auth mutex poisoned");
        auth.bound_account().or_else(|| {
            persisted_binding
                .as_ref()
                .map(|binding| binding.user_id.clone())
        })
    };
    if let Some(bound) = &bound_before_unlock
        && bound != user
    {
        return Err(EngineError::AccountMismatch(
            "profile is already bound to a different Matrix account".into(),
        ));
    }
    let mut relock_guard = StoreRelockGuard::new(inner, &ctx.store, &ctx.paths);
    let result: Result<IpcResult, EngineError> = async {
        let stored = loop {
            // A passphrase temporarily unlocks a locked store for this login
            // attempt; StoreRelockGuard relocks on every early return. Hold the
            // exclusive refresh gate from before store.unlock until after that
            // relock so an automatic refresh cannot rotate credentials while
            // the key store is temporarily open and then fail to persist them
            // after relocking. Lock order: login_start_lock -> refresh_gate ->
            // credential_lock.
            let store_was_locked = ctx.store.is_locked();
            if passphrase.is_none() && store_was_locked {
                return Err(EngineError::StoreLocked(
                    "profile store is locked; provide its passphrase".into(),
                ));
            }
            let mut refresh_gate = if store_was_locked && passphrase.is_some() {
                Some(inner.refresh_gate.clone().write_owned().await)
            } else {
                None
            };
            // Hold credential_lock across lock-state check, unlock, credential
            // load and snapshot so a concurrent accepted Unlock cannot install
            // credentials/identity between a pre-read and ownership capture.
            let _credential = inner.credential_lock.lock().await;
            let store_is_locked = ctx.store.is_locked();
            if store_is_locked && passphrase.is_none() {
                return Err(EngineError::StoreLocked(
                    "profile store is locked; provide its passphrase".into(),
                ));
            }
            let relock_needed = store_is_locked && passphrase.is_some();
            if relock_needed && refresh_gate.is_none() {
                // Lock won the race and relocked the store after the initial
                // check. Retry after acquiring the exclusive gate, dropping
                // credential_lock first to preserve lock order.
                drop(_credential);
                continue;
            }
            if !relock_needed {
                refresh_gate = None;
            }
            if let Some(passphrase) = passphrase {
                // A durable revocation marker from a failed logout must not
                // poison a fresh authenticated login that will replace the
                // credentials and clear the marker on commit. A failed login
                // keeps it armed.
                ctx.store
                    .unlock_for_new_login(passphrase.expose())
                    .map_err(EngineError::Storage)?;
            }
            if relock_needed {
                // Arm before loading credentials so a load error still relocks.
                relock_guard.set_refresh_gate(refresh_gate.take());
                relock_guard.arm(None);
            }
            // A durable revocation marker means stale credentials must never be
            // restored, but it must not poison a fresh login that will atomically
            // overwrite them and clear the marker on commit.
            let stored = match ctx.store.load_credentials() {
                Ok(stored) => stored,
                Err(crate::store::StoreError::CredentialsRevoked(_)) => None,
                Err(error) => return Err(EngineError::Storage(error)),
            };
            if relock_needed {
                let auth = inner.auth.lock().expect("auth mutex poisoned");
                relock_guard
                    .set_snapshot(super::credential_snapshot_locked(&auth, stored.as_ref()));
            }
            if let Some(credentials) = &stored {
                credentials.validate().map_err(EngineError::Storage)?;
                if let Some(bound) = &bound_before_unlock
                    && bound != &credentials.user_id
                {
                    return Err(EngineError::AccountMismatch(
                        "stored credentials belong to a different Matrix account".into(),
                    ));
                }
                if credentials.user_id != user {
                    return Err(EngineError::AccountMismatch(
                        "stored credentials belong to a different Matrix account".into(),
                    ));
                }
            }
            break stored;
        };
        let had_live_session = inner.backend.live_session().is_some();
        let preserve_existing_session = {
            let auth = inner.auth.lock().expect("auth mutex poisoned");
            stored.is_some() || had_live_session || auth.credentials.is_some()
        };
        {
            let mut pending = inner.login.lock().await;
            if let Some(mut old) = pending.take() {
                let _ = old.cancel();
            }
        }
        let _ = inner.backend.cancel_login().await;
        let prior_session = capture_prior_login_session(
            inner,
            stored.as_ref(),
            bound_before_unlock.as_deref(),
            persisted_binding.is_some() || bound_before_unlock.is_some(),
        );
        let now = inner.now_ms();
        let login_id = proto::random_hex_16()?;
        let started = inner
            .backend
            .start_login(LoginStartRequest {
                user: user.to_owned(),
                homeserver: normalized_homeserver.clone(),
                passphrase: passphrase.cloned(),
                state_dir: Some(ctx.paths.profile_state_dir.clone()),
                device_name: Some(device_name),
                flow_id: login_id.clone(),
                now_ms: now,
            })
            .await?;
        let reported_homeserver = started.homeserver.clone().or(normalized_homeserver.clone());
        if let Some(credentials) = &started.credentials {
            let mut credentials = credentials.clone();
            inner.stamp_credentials_expiry(&mut credentials, now);
            let validation = (|| -> Result<(), EngineError> {
                if credentials.user_id != user {
                    return Err(EngineError::LoginAccountMismatch(
                        "authorization returned a different Matrix account".into(),
                    ));
                }
                credentials.validate().map_err(EngineError::Storage)?;
                if !credentials.has_oauth_session() {
                    return Err(EngineError::Backend(
                        "authorization did not return an SDK OAuth session".into(),
                    ));
                }
                if let Some(expected) = &reported_homeserver
                    && credentials.homeserver != *expected
                {
                    return Err(EngineError::LoginAccountMismatch(
                        "authorization returned a different homeserver".into(),
                    ));
                }
                if let Some(expected) = &started.expected_device
                    && expected != &credentials.device_id
                {
                    return Err(EngineError::LoginAccountMismatch(
                        "authorization returned a different device id".into(),
                    ));
                }
                Ok(())
            })();
            if let Err(error) = validation {
                let candidate = inner.backend.live_session();
                handle_rejected_login_candidate(
                    ctx,
                    inner,
                    candidate.as_ref(),
                    Some(&credentials),
                    preserve_existing_session,
                    prior_session.as_ref(),
                    passphrase,
                    now,
                )
                .await?;
                return Err(error);
            }
            let commit = {
                let _credential = inner.credential_lock.lock().await;
                let _operation = inner.approval_gate.lock_raw().await;
                (|| -> Result<(), EngineError> {
                    let live = inner.backend.live_session().ok_or_else(|| {
                        EngineError::Backend(
                            "synchronous login completed without an installed backend session".into(),
                        )
                    })?;
                    if live.identity.user_id != credentials.user_id
                        || live.identity.device_id != credentials.device_id
                    {
                        return Err(EngineError::LoginAccountMismatch(
                            "authorization returned inconsistent backend session metadata".into(),
                        ));
                    }
                    let persisted = ctx
                        .store
                        .load_account_binding()
                        .map_err(EngineError::Storage)?;
                    if let Some(binding) = &persisted {
                        binding.validate().map_err(EngineError::Storage)?;
                    }
                    {
                        let auth = inner.auth.lock().expect("auth mutex poisoned");
                        let bound = auth
                            .bound_account()
                            .or_else(|| persisted.as_ref().map(|binding| binding.user_id.clone()));
                        if let Some(bound) = bound
                            && bound != credentials.user_id
                        {
                            return Err(EngineError::AccountMismatch(
                                "profile is already bound to a different Matrix account".into(),
                            ));
                        }
                    }
                    let created_binding = persisted.is_none();
                    ctx.store
                        .save_credentials(&credentials)
                        .map_err(EngineError::Storage)?;
                    if created_binding {
                        ctx.store
                            .save_account_binding(&AccountBinding::new(credentials.user_id.clone()))
                            .map_err(EngineError::Storage)?;
                    }
                    let mut auth = inner.auth.lock().expect("auth mutex poisoned");
                    if let Err(error) = auth.install_login_session(
                        credentials.clone(),
                        live.identity.clone(),
                        live.generation,
                    ) {
                        drop(auth);
                        if created_binding && let Err(rollback) = ctx.store.delete_account_binding() {
                            tracing::error!(
                                %rollback,
                                "failed to roll back newly created account binding after login commit failure"
                            );
                        }
                        return Err(error);
                    }
                    inner.revoke_refresh_owner();
                    inner.reset_refresh_status_after_credentials_installed();
                    Ok(())
                })()
            };
            if let Err(error) = commit {
                let candidate = inner.backend.live_session();
                handle_rejected_login_candidate(
                    ctx,
                    inner,
                    candidate.as_ref(),
                    Some(&credentials),
                    preserve_existing_session,
                    prior_session.as_ref(),
                    passphrase,
                    now,
                )
                .await?;
                return Err(error);
            }
            relock_guard.disarm();
            return Ok(IpcResult::LoginStarted {
                scope_warning: Some(crate::ipc::SCOPE_WARNING.to_owned()),
                user: user.to_owned(),
                homeserver: reported_homeserver,
                state: started.state,
                method: Some(started.method),
                login_id: None,
                verification_uri: started.verification_uri,
                verification_uri_complete: started.verification_uri_complete,
                user_code: started.user_code,
                interval_ms: started.interval_ms,
                expires_at_ms: None,
            });
        }
        match (
            started.verification_uri.clone(),
            started.user_code.clone(),
            started.method.as_str(),
        ) {
            (Some(verification_uri), Some(user_code), "device_code") => {
                let mut pending = PendingLogin::new(
                    login_id.clone(),
                    user.to_owned(),
                    reported_homeserver.clone(),
                    started.expected_device.clone(),
                    started.state.clone(),
                    verification_uri,
                    started.verification_uri_complete.clone(),
                    user_code,
                    started.interval_ms,
                    started.expires_in_ms,
                    now,
                )?;
                pending.preserve_existing_session = preserve_existing_session;
                pending.owner_connection_id = Some(ctx.connection_id);
                pending.prior_session = prior_session.clone();
                pending.restore_passphrase = passphrase.cloned();
                let interval_ms = pending.interval_ms();
                let expires_at_ms = pending.expires_at_ms();
                let verification_uri = pending.verification_uri().unwrap_or_default().to_owned();
                let verification_uri_complete = pending.verification_uri_complete().map(str::to_owned);
                let user_code = pending.user_code().unwrap_or_default().to_owned();
                *inner.login.lock().await = Some(pending);
                relock_guard.disarm();
                Ok(IpcResult::LoginStarted {
                    scope_warning: Some(crate::ipc::SCOPE_WARNING.to_owned()),
                    user: user.to_owned(),
                    homeserver: reported_homeserver,
                    state: started.state,
                    method: Some("device_code".to_owned()),
                    login_id: Some(login_id),
                    verification_uri: Some(verification_uri),
                    verification_uri_complete,
                    user_code: Some(user_code),
                    interval_ms: Some(interval_ms),
                    expires_at_ms: Some(expires_at_ms),
                })
            }
            (Some(verification_uri), None, "browser_pkce") => {
                let mut pending = PendingLogin::new_browser_pkce(
                    login_id.clone(),
                    user.to_owned(),
                    reported_homeserver.clone(),
                    started.expected_device.clone(),
                    started.state.clone(),
                    verification_uri.clone(),
                    started.interval_ms,
                    started.expires_in_ms,
                    now,
                )?;
                pending.preserve_existing_session = preserve_existing_session;
                pending.owner_connection_id = Some(ctx.connection_id);
                pending.prior_session = prior_session.clone();
                pending.restore_passphrase = passphrase.cloned();
                let interval_ms = pending.interval_ms();
                let expires_at_ms = pending.expires_at_ms();
                *inner.login.lock().await = Some(pending);
                relock_guard.disarm();
                Ok(IpcResult::LoginStarted {
                    scope_warning: Some(crate::ipc::SCOPE_WARNING.to_owned()),
                    user: user.to_owned(),
                    homeserver: reported_homeserver,
                    state: started.state,
                    method: Some("browser_pkce".to_owned()),
                    login_id: Some(login_id),
                    verification_uri: Some(verification_uri),
                    verification_uri_complete: None,
                    user_code: None,
                    interval_ms: Some(interval_ms),
                    expires_at_ms: Some(expires_at_ms),
                })
            }
            (None, None, _) => {
                relock_guard.disarm();
                Ok(IpcResult::LoginStarted {
                    scope_warning: Some(crate::ipc::SCOPE_WARNING.to_owned()),
                    user: user.to_owned(),
                    homeserver: reported_homeserver,
                    state: started.state,
                    method: Some(started.method),
                    login_id: None,
                    verification_uri: None,
                    verification_uri_complete: None,
                    user_code: None,
                    interval_ms: None,
                    expires_at_ms: None,
                })
            }
            _ => Err(EngineError::Backend(
                "login backend returned an incomplete or inconsistent login prompt".into(),
            )),
        }
    }
    .await;
    match result {
        Ok(result) => {
            relock_guard.disarm();
            Ok(result)
        }
        Err(error) => {
            relock_guard.relock().await;
            Err(error)
        }
    }
}

fn login_pending_result(pending: &mut PendingLogin, now_ms: u64) -> Result<IpcResult, EngineError> {
    match pending.next_action(now_ms) {
        DeviceCodeAction::WaitUntil(next_poll_at_ms) => Ok(IpcResult::LoginPending {
            login_id: pending.id.clone(),
            user: pending.user.clone(),
            state: pending.status_label().to_owned(),
            next_poll_at_ms,
            interval_ms: pending.interval_ms(),
            expires_at_ms: pending.expires_at_ms(),
        }),
        DeviceCodeAction::Terminal(status) => match status {
            DeviceCodeStatus::Denied => {
                Err(EngineError::LoginDenied("authorization was denied".into()))
            }
            DeviceCodeStatus::Expired => Err(EngineError::LoginExpired("login expired".into())),
            DeviceCodeStatus::Cancelled => {
                Err(EngineError::LoginCancelled("login was cancelled".into()))
            }
            DeviceCodeStatus::Complete => Err(EngineError::LoginDenied(
                "login already completed; start a new login".into(),
            )),
            DeviceCodeStatus::Pending => Ok(IpcResult::LoginPending {
                login_id: pending.id.clone(),
                user: pending.user.clone(),
                state: pending.status_label().to_owned(),
                next_poll_at_ms: now_ms.saturating_add(pending.interval_ms()),
                interval_ms: pending.interval_ms(),
                expires_at_ms: pending.expires_at_ms(),
            }),
        },
        DeviceCodeAction::PollNow => Ok(IpcResult::LoginPending {
            login_id: pending.id.clone(),
            user: pending.user.clone(),
            state: pending.status_label().to_owned(),
            next_poll_at_ms: now_ms,
            interval_ms: pending.interval_ms(),
            expires_at_ms: pending.expires_at_ms(),
        }),
    }
}

async fn login_poll(
    inner: &Arc<EngineInner>,
    ctx: &EngineContext,
    login_id: &str,
) -> Result<IpcResult, EngineError> {
    let now = inner.now_ms();
    // Hold login_start_lock across the initial flow check and stale-flow
    // cleanup, then release it while the SDK poll runs so cancellation and a
    // new start are not blocked on homeserver I/O.
    let _login_start = inner.login_start_lock.lock().await;
    let mut cancel_backend = false;
    let mut poll_restore = None;
    let early = {
        let mut guard = inner.login.lock().await;
        let Some(pending) = guard.as_mut() else {
            return Err(EngineError::NotFound("no pending login flow".into()));
        };
        if pending.id != login_id {
            return Err(EngineError::NotFound("unknown login flow".into()));
        }
        let preserve_existing = pending.preserve_existing_session;
        let prior_session = pending.prior_session.clone();
        let restore_passphrase = pending.restore_passphrase.clone();
        match pending.next_action(now) {
            DeviceCodeAction::WaitUntil(_) => Some((
                login_pending_result(pending, now),
                preserve_existing,
                prior_session,
                restore_passphrase,
            )),
            DeviceCodeAction::Terminal(status) => {
                let id = pending.id.clone();
                *guard = None;
                cancel_backend = true;
                Some((
                    match status {
                        DeviceCodeStatus::Denied => {
                            Err(EngineError::LoginDenied("authorization was denied".into()))
                        }
                        DeviceCodeStatus::Expired => {
                            Err(EngineError::LoginExpired("device code expired".into()))
                        }
                        DeviceCodeStatus::Cancelled => {
                            Err(EngineError::LoginCancelled("login was cancelled".into()))
                        }
                        _ => Err(EngineError::LoginDenied(format!(
                            "login flow {id} already reached a terminal state"
                        ))),
                    },
                    preserve_existing,
                    prior_session,
                    restore_passphrase,
                ))
            }
            DeviceCodeAction::PollNow => {
                poll_restore = Some((
                    preserve_existing,
                    pending.prior_session.clone(),
                    pending.restore_passphrase.clone(),
                ));
                None
            }
        }
    };
    if let Some((result, preserve_existing, prior_session, restore_passphrase)) = early {
        if cancel_backend {
            let denied = matches!(result, Err(EngineError::LoginDenied(_)));
            if denied {
                handle_rejected_login_candidate(
                    ctx,
                    inner,
                    None,
                    None,
                    preserve_existing,
                    prior_session.as_ref(),
                    restore_passphrase.as_ref(),
                    now,
                )
                .await?;
            } else {
                let _ = inner.backend.cancel_login().await;
            }
        }
        return result;
    }
    drop(_login_start);
    let Some((restore_preserve, restore_prior, restore_passphrase)) = poll_restore else {
        return Err(EngineError::Backend(
            "login poll continued without restore context".into(),
        ));
    };
    let raw_outcome = inner.backend.poll_login(now, login_id).await;
    // Serialize with login start before revalidating the pending flow. A newer
    // Login may have cleared the old pending state and entered backend login
    // start while this poll was in flight; holding login_start_lock and the
    // login mutex (in the same lock order as Login/Logout/Lock) keeps stale
    // cleanup from cancelling or restoring over that newer backend flow.
    let _login_start = inner.login_start_lock.lock().await;
    let mut guard = inner.login.lock().await;
    let pending_status = guard.as_ref().map(|pending| pending.id == login_id);
    if pending_status.is_none() {
        // Keep the login mutex held through cleanup so neither a new pending
        // flow nor logout/lock can interleave while stale cleanup runs. If
        // this flow was removed because a newer replacement login completed
        // (or failed), do not run stale cleanup against the newer credentials
        // or live session. Only a successful candidate returned by this poll
        // still needs its orphan session logged out/restored.
        if let Ok(LoginPollOutcome::Success {
            session,
            credentials,
            ..
        }) = &raw_outcome
        {
            handle_rejected_login_candidate(
                ctx,
                inner,
                Some(session),
                Some(credentials),
                restore_preserve,
                restore_prior.as_ref(),
                restore_passphrase.as_ref(),
                now,
            )
            .await?;
        }
        return match raw_outcome {
            Ok(_) => Err(EngineError::NotFound(
                "login flow is no longer pending".into(),
            )),
            Err(error) => Err(error),
        };
    }
    if pending_status == Some(false) {
        drop(guard);
        if let Ok(LoginPollOutcome::Success { session, .. }) = &raw_outcome {
            let _ = inner.backend.logout_session(session).await;
        }
        return match raw_outcome {
            Ok(_) => Err(EngineError::NotFound("unknown login flow".into())),
            Err(error) => Err(error),
        };
    }
    let outcome = match raw_outcome {
        Ok(outcome) => outcome,
        Err(error) => {
            *guard = None;
            // Keep the login mutex held through cleanup so logout/lock
            // cannot clear credentials while a prior session is restored.
            let cleanup = handle_rejected_login_candidate(
                ctx,
                inner,
                None,
                None,
                restore_preserve,
                restore_prior.as_ref(),
                restore_passphrase.as_ref(),
                now,
            )
            .await;
            drop(guard);
            cleanup?;
            return Err(error);
        }
    };
    let pending = guard.as_mut().expect("pending login present");
    let preserve_existing = pending.preserve_existing_session;
    let prior_session = restore_prior;
    match outcome {
        LoginPollOutcome::Pending => {
            pending
                .on_poll_response(now, DeviceCodePoll::AuthorizationPending)
                .map_err(map_device_code_error)?;
            login_pending_result(pending, now)
        }
        LoginPollOutcome::SlowDown => {
            pending
                .on_poll_response(now, DeviceCodePoll::SlowDown)
                .map_err(map_device_code_error)?;
            login_pending_result(pending, now)
        }
        LoginPollOutcome::AccessDenied => {
            pending
                .on_poll_response(now, DeviceCodePoll::AccessDenied)
                .map_err(map_device_code_error)?;
            *guard = None;
            drop(guard);
            handle_rejected_login_candidate(
                ctx,
                inner,
                None,
                None,
                preserve_existing,
                prior_session.as_ref(),
                restore_passphrase.as_ref(),
                now,
            )
            .await?;
            Err(EngineError::LoginDenied("authorization was denied".into()))
        }
        LoginPollOutcome::ExpiredToken => {
            pending
                .on_poll_response(now, DeviceCodePoll::ExpiredToken)
                .map_err(map_device_code_error)?;
            *guard = None;
            drop(guard);
            let _ = inner.backend.cancel_login().await;
            Err(EngineError::LoginExpired("device code expired".into()))
        }
        LoginPollOutcome::AccountMismatch => {
            *guard = None;
            drop(guard);
            handle_rejected_login_candidate(
                ctx,
                inner,
                None,
                None,
                preserve_existing,
                prior_session.as_ref(),
                restore_passphrase.as_ref(),
                now,
            )
            .await?;
            Err(EngineError::LoginAccountMismatch(
                "authorization returned a different account or device; session cancelled".into(),
            ))
        }
        LoginPollOutcome::Failed(message) => {
            *guard = None;
            // A post-install cancellation may already have torn down and
            // logged out the candidate; restore the prior coherent session
            // while holding the login mutex as on other rejection paths.
            handle_rejected_login_candidate(
                ctx,
                inner,
                None,
                None,
                preserve_existing,
                prior_session.as_ref(),
                restore_passphrase.as_ref(),
                now,
            )
            .await?;
            drop(guard);
            Err(EngineError::Backend(message))
        }
        LoginPollOutcome::Success {
            confirmation,
            mut credentials,
            session,
        } => {
            inner.stamp_credentials_expiry(&mut credentials, now);
            let validation =
                validate_login_success(pending, &confirmation, &credentials).and_then(|()| {
                    if session.identity.user_id == confirmation.user_id
                        && session.identity.device_id == confirmation.device_id
                    {
                        Ok(())
                    } else {
                        Err(EngineError::LoginAccountMismatch(
                            "authorization returned inconsistent backend session metadata".into(),
                        ))
                    }
                });
            if let Err(error) = validation {
                *guard = None;
                // Keep the login mutex and start lock held through cleanup so
                // logout/lock or a new login cannot clear credentials while a
                // prior session is restored.
                handle_rejected_login_candidate(
                    ctx,
                    inner,
                    Some(&session),
                    Some(&credentials),
                    preserve_existing,
                    prior_session.as_ref(),
                    restore_passphrase.as_ref(),
                    now,
                )
                .await?;
                drop(guard);
                return Err(error);
            }
            let user = pending.user.clone();
            pending
                .on_poll_response(now, DeviceCodePoll::Success)
                .map_err(map_device_code_error)?;
            let flow_state = pending.status_label().to_owned();
            // Keep the runtime flow guard until the credentials and exact
            // session binding commit together so a concurrent cancel cannot
            // observe a completed poll without installed credentials or leave
            // an orphan installed session.
            let commit: Result<bool, EngineError> = {
                let _credential = inner.credential_lock.lock().await;
                let _operation = inner.approval_gate.lock_raw().await;
                if !inner
                    .backend
                    .live_session()
                    .is_some_and(|live| live.matches(&session))
                {
                    Ok(true)
                } else {
                    (|| -> Result<bool, EngineError> {
                        let mut auth = inner.auth.lock().expect("auth mutex poisoned");
                        let persisted = ctx
                            .store
                            .load_account_binding()
                            .map_err(EngineError::Storage)?;
                        if let Some(binding) = &persisted {
                            binding.validate().map_err(EngineError::Storage)?;
                        }
                        let bound = auth
                            .bound_account()
                            .or_else(|| persisted.as_ref().map(|binding| binding.user_id.clone()));
                        if let Some(bound) = bound
                            && bound != credentials.user_id
                        {
                            return Err(EngineError::AccountMismatch(
                                "profile is already bound to a different Matrix account".into(),
                            ));
                        }
                        let created_binding = persisted.is_none();
                        ctx.store
                            .save_credentials(&credentials)
                            .map_err(EngineError::Storage)?;
                        if created_binding {
                            ctx.store
                                .save_account_binding(&AccountBinding::new(
                                    credentials.user_id.clone(),
                                ))
                                .map_err(EngineError::Storage)?;
                        }
                        if let Err(error) = auth.install_login_session(
                            credentials.clone(),
                            session.identity.clone(),
                            session.generation,
                        ) {
                            drop(auth);
                            if created_binding
                                && let Err(rollback) = ctx.store.delete_account_binding()
                            {
                                tracing::error!(
                                    %rollback,
                                    "failed to roll back newly created account binding after login commit failure"
                                );
                            }
                            return Err(error);
                        }
                        inner.revoke_refresh_owner();
                        inner.reset_refresh_status_after_credentials_installed();
                        Ok(false)
                    })()
                }
            };
            *guard = None;
            match commit {
                Ok(true) => {
                    drop(guard);
                    drop(_login_start);
                    let _ = inner.backend.discard_session(&session).await;
                    return Err(EngineError::Busy(
                        "session state changed during login; retry".into(),
                    ));
                }
                Ok(false) => {
                    drop(guard);
                }
                Err(error) => {
                    // Hold the login mutex and start lock through cleanup so a
                    // racing logout/lock or login cannot clear the prior
                    // session midway.
                    handle_rejected_login_candidate(
                        ctx,
                        inner,
                        Some(&session),
                        Some(&credentials),
                        preserve_existing,
                        prior_session.as_ref(),
                        restore_passphrase.as_ref(),
                        now,
                    )
                    .await?;
                    drop(guard);
                    return Err(error);
                }
            }
            Ok(IpcResult::LoginCompleted {
                login_id: login_id.to_owned(),
                user,
                device: credentials.device_id,
                homeserver: credentials.homeserver,
                state: if flow_state == "complete" {
                    "complete".to_owned()
                } else {
                    flow_state
                },
            })
        }
    }
}

/// Cancel a pending login flow owned by a daemon connection on disconnect.
/// Mirrors explicit cancel without surfacing errors to the disconnected peer.
pub(crate) async fn cancel_login_for_connection(inner: &Arc<EngineInner>, connection_id: u64) {
    let _login_start = inner.login_start_lock.lock().await;
    let pending = {
        let mut guard = inner.login.lock().await;
        if guard
            .as_ref()
            .is_some_and(|pending| pending.owner_connection_id == Some(connection_id))
        {
            guard.take()
        } else {
            None
        }
    };
    if let Some(mut pending) = pending {
        let _ = pending.cancel();
        let _ = inner.backend.cancel_login().await;
    }
}

async fn login_cancel(inner: &Arc<EngineInner>, login_id: &str) -> Result<IpcResult, EngineError> {
    let _login_start = inner.login_start_lock.lock().await;
    let mut guard = inner.login.lock().await;
    let Some(mut pending) = guard.take() else {
        return Ok(IpcResult::LoginNotPending {
            login_id: login_id.to_owned(),
        });
    };
    if pending.id != login_id {
        *guard = Some(pending);
        return Err(EngineError::NotFound("unknown login flow".into()));
    }
    let cancel = pending.cancel();
    drop(guard);
    let _ = inner.backend.cancel_login().await;
    cancel?;
    Ok(IpcResult::LoginCancelled {
        login_id: login_id.to_owned(),
    })
}

async fn unlock(
    inner: &Arc<EngineInner>,
    ctx: &EngineContext,
    passphrase: &SecretText,
) -> Result<IpcResult, EngineError> {
    // The key-store unlock below holds credential_lock, which Lock also takes
    // around both store.lock and TOTP.lock, so store and TOTP key state move
    // as one atomic transition. ProfileStateStore's own operation lock also
    // serializes provider install/verification with store.lock and credential
    // reads/writes. The restore section keeps its existing
    // session_restore_lock -> credential_lock serialization.
    let (unlock_activity, relock_guard, credentials, mut snapshot, binding_missing) = loop {
        // A locked store is temporarily unlocked below and relocked by the
        // guard on every non-success path. Hold the exclusive refresh gate
        // from before store.unlock through that relock so an automatic
        // refresh cannot rotate credentials while the key store is open and
        // then fail to persist them after relocking. Acquire refresh_gate
        // before credential_lock/session_restore_lock (lock order:
        // refresh_gate -> session_restore_lock -> credential_lock ->
        // totp_policy_lock -> store/TOTP inner locks). An already-unlocked
        // store needs no refresh gate; mark the unlock active so a failed
        // login relock waits for it instead of locking the store underneath
        // its captured snapshot.
        let mut refresh_gate = if !ctx.store.key_material_unlocked() {
            Some(inner.refresh_gate.clone().write_owned().await)
        } else {
            None
        };
        let unlock_activity = UnlockActivityGuard::new(inner.as_ref());
        let _credential = inner.credential_lock.lock().await;
        let lock_store = !ctx.store.key_material_unlocked();
        if lock_store && refresh_gate.is_none() {
            // Lock won the race and relocked the store after the pre-check.
            // Retry after acquiring the exclusive gate, dropping
            // credential_lock and unlock activity first to preserve ordering.
            drop(_credential);
            drop(unlock_activity);
            continue;
        }
        if !lock_store {
            // Store is already unlocked, so no temporary relock will happen;
            // keep refresh able to run concurrently with restore.
            refresh_gate = None;
        }
        let totp = if crate::totp::enabled() {
            Some(inner.ensure_totp(&ctx.paths))
        } else {
            None
        };
        let lock_totp = totp.as_ref().is_some_and(|totp| !totp.is_unlocked());
        ctx.store
            .unlock(passphrase.expose())
            .map_err(EngineError::Storage)?;
        let mut relock_guard = UnlockRelockGuard {
            store: ctx.store.as_ref(),
            totp,
            inner,
            snapshot: None,
            observed_live: inner.backend.live_session(),
            own_live: None,
            refresh_gate: refresh_gate.take(),
            lock_store,
            lock_totp,
            armed: true,
        };
        if let Some(totp) = &relock_guard.totp {
            totp.unlock(passphrase.expose())
                .map_err(EngineError::Totp)?;
        }
        let persisted_binding = ctx
            .store
            .load_account_binding()
            .map_err(EngineError::Storage)?;
        if let Some(binding) = &persisted_binding {
            binding.validate().map_err(EngineError::Storage)?;
        }
        let mut stored_credentials = ctx.store.load_credentials().map_err(EngineError::Storage)?;
        let auth = inner.auth.lock().expect("auth mutex poisoned");
        // A refresh that completed while the store was locked kept its rotated
        // single-use credentials in memory. Persist them now that the key
        // store is unlocked before restoring from the stored generation.
        if let Some(pending) = auth.credentials.as_ref()
            && stored_credentials.as_ref() != Some(pending)
            && stored_credentials.as_ref().is_some_and(|stored| {
                stored.user_id == pending.user_id
                    && stored.device_id == pending.device_id
                    && super::homeserver_urls_equal(&stored.homeserver, &pending.homeserver)
            })
            && pending.has_oauth_session()
        {
            pending.validate().map_err(EngineError::Storage)?;
            ctx.store
                .save_credentials(pending)
                .map_err(EngineError::Storage)?;
            stored_credentials = Some(pending.clone());
        }
        let Some(credentials) = stored_credentials else {
            relock_guard.disarm();
            return Ok(IpcResult::Unlocked {
                user: None,
                device: None,
                homeserver: None,
            });
        };
        credentials.validate().map_err(EngineError::Storage)?;
        let bound = auth.bound_account().or_else(|| {
            persisted_binding
                .as_ref()
                .map(|binding| binding.user_id.clone())
        });
        if let Some(bound) = bound
            && bound != credentials.user_id
        {
            return Err(EngineError::AccountMismatch(
                "stored credentials belong to a different Matrix account".into(),
            ));
        }
        let missing = persisted_binding.is_none();
        let snapshot = super::credential_snapshot_locked(&auth, Some(&credentials));
        relock_guard.observe_snapshot(&snapshot);
        break (
            unlock_activity,
            relock_guard,
            credentials,
            snapshot,
            missing,
        );
    };
    let _unlock_activity = unlock_activity;
    let _restore = inner.session_restore_lock.lock().await;
    // Rebind after acquiring the restore lock so RAII relocking runs before
    // serialization is released on every error path.
    let mut relock_guard = relock_guard;
    {
        let _credential = inner.credential_lock.lock().await;
        let _operation = inner.approval_gate.lock_raw().await;
        let auth = inner.auth.lock().expect("auth mutex poisoned");
        if !super::credential_snapshot_unchanged(&auth, Some(ctx.store.as_ref()), &snapshot) {
            let has_credentials = auth.credentials.is_some();
            drop(auth);
            drop(_operation);
            drop(_credential);
            if has_credentials {
                relock_guard.disarm();
            }
            return Err(if has_credentials {
                EngineError::Busy("session state changed during unlock; retry".into())
            } else {
                EngineError::LoginRequired(
                    "session state changed during unlock; login required".into(),
                )
            });
        }
    }
    let request = RestoreSessionRequest {
        credentials: credentials.clone(),
        state_dir: Some(ctx.paths.profile_state_dir.clone()),
        passphrase: Some(passphrase.clone()),
        now_ms: inner.now_ms(),
    };
    let restored = match inner.backend.restore_session(request).await {
        Ok(restored) => restored,
        Err(failure) => {
            let RestoreFailure {
                error,
                refreshed_credentials,
            } = failure;
            let error = if let Some(refreshed) = refreshed_credentials {
                match super::persist_refreshed_restore_on_failure(
                    inner,
                    Some(ctx.store.as_ref()),
                    &snapshot,
                    &credentials,
                    refreshed,
                    inner.now_ms(),
                )
                .await
                {
                    Ok(refreshed_snapshot) => {
                        // Adopt only the rotated snapshot returned atomically
                        // under credential_lock. A concurrent login can still
                        // commit after that lock is released, so cleanup below
                        // must compare against this exact generation rather
                        // than re-reading whatever credentials are current.
                        relock_guard.observe_snapshot(&refreshed_snapshot);
                        snapshot = refreshed_snapshot;
                        error
                    }
                    Err(persist_error) => {
                        let _ = inner
                            .clear_session_if_unchanged(ctx.store.as_ref(), &snapshot)
                            .await;
                        return Err(persist_error);
                    }
                }
            } else {
                error
            };
            match error {
                EngineError::LoginRequired(message) | EngineError::AccountMismatch(message) => {
                    let cleared = inner
                        .clear_session_if_unchanged(ctx.store.as_ref(), &snapshot)
                        .await?;
                    if !cleared {
                        let has_credentials = inner
                            .auth
                            .lock()
                            .map(|auth| auth.credentials.is_some())
                            .unwrap_or(false);
                        if has_credentials {
                            relock_guard.disarm();
                        }
                        return Err(if has_credentials {
                            EngineError::Busy("session state changed during unlock; retry".into())
                        } else {
                            EngineError::LoginRequired(
                                "session state changed during unlock; login required".into(),
                            )
                        });
                    }
                    return Err(EngineError::LoginRequired(message));
                }
                EngineError::Busy(_) => {
                    let (unchanged, has_credentials) = {
                        let _credential = inner.credential_lock.lock().await;
                        let _operation = inner.approval_gate.lock_raw().await;
                        let auth = inner.auth.lock().expect("auth mutex poisoned");
                        (
                            super::credential_snapshot_unchanged(
                                &auth,
                                Some(ctx.store.as_ref()),
                                &snapshot,
                            ),
                            auth.credentials.is_some(),
                        )
                    };
                    if !unchanged {
                        if has_credentials {
                            relock_guard.disarm();
                        }
                        return Err(if has_credentials {
                            EngineError::Busy("session state changed during unlock; retry".into())
                        } else {
                            EngineError::LoginRequired(
                                "session state changed during unlock; login required".into(),
                            )
                        });
                    }
                    return Err(error);
                }
                error => return Err(error),
            }
        }
    };
    let RestoreOutcome {
        session: restored_session,
        refreshed_credentials,
    } = restored;
    relock_guard.record_own_live(restored_session.clone());
    let now = inner.now_ms();
    let mut installed_credentials = credentials.clone();
    let mut persistence_error: Option<EngineError> = None;
    let (accepted, has_credentials) = {
        let _credential = inner.credential_lock.lock().await;
        let _operation = inner.approval_gate.lock_raw().await;
        let mut auth = inner.auth.lock().expect("auth mutex poisoned");
        let live_matches = restored_session.as_ref().is_none_or(|session| {
            inner
                .backend
                .live_session()
                .is_some_and(|live| live.matches(session))
        });
        if super::credential_snapshot_unchanged(&auth, Some(ctx.store.as_ref()), &snapshot)
            && live_matches
        {
            if let Some(refreshed) = refreshed_credentials {
                match super::prepare_refreshed_restore_credentials(
                    inner,
                    &credentials,
                    refreshed,
                    restored_session.as_ref(),
                    now,
                ) {
                    Ok(prepared) => {
                        if let Err(error) = ctx.store.save_credentials(&prepared) {
                            persistence_error = Some(EngineError::Storage(error));
                        } else {
                            installed_credentials = prepared;
                        }
                    }
                    Err(error) => persistence_error = Some(error),
                }
            }
            if persistence_error.is_none()
                && binding_missing
                && let Err(error) = ctx.store.save_account_binding(&AccountBinding::new(
                    installed_credentials.user_id.clone(),
                ))
            {
                persistence_error = Some(EngineError::Storage(error));
            }
            if persistence_error.is_none() {
                auth.account_binding = Some(installed_credentials.user_id.clone());
                auth.credentials = Some(installed_credentials.clone());
                auth.own_identity = restored_session
                    .as_ref()
                    .map(|session| session.identity.clone());
                auth.own_session_generation =
                    restored_session.as_ref().map(|session| session.generation);
                auth.bump_credentials_epoch();
                inner.revoke_refresh_owner();
                inner.reset_refresh_status_after_credentials_installed();
                (true, true)
            } else {
                // Persistence failed after a refresh may already have replaced
                // the stored credentials. Clear session state and that exact
                // stored generation atomically under credential_lock instead
                // of validating a pre-refresh snapshot that no longer matches
                // disk and would skip cleanup.
                let expected_fingerprint =
                    super::auth_refresh::credential_fingerprint(&installed_credentials);
                auth.clear_session();
                drop(auth);
                inner.revoke_refresh_owner();
                if let Err(clear_error) = inner.delete_credentials_fail_closed(
                    ctx.store.as_ref(),
                    Some(expected_fingerprint),
                    super::LockedDeletionPolicy::Preserve,
                ) {
                    tracing::debug!(
                        %clear_error,
                        "failed to clear credentials after unlock persistence failure"
                    );
                }
                (false, false)
            }
        } else {
            if auth.credentials.is_none() {
                inner.revoke_refresh_owner();
            }
            (false, auth.credentials.is_some())
        }
    };
    if let Some(error) = persistence_error {
        if let Some(session) = &restored_session {
            let _ = inner.backend.logout_session(session).await;
        }
        return Err(error);
    }
    if !accepted {
        if let Some(session) = &restored_session {
            let _ = inner.backend.discard_session(session).await;
        }
        if has_credentials {
            relock_guard.disarm();
        }
        return Err(if has_credentials {
            EngineError::Busy("session state changed during unlock; retry".into())
        } else {
            EngineError::LoginRequired("session state changed during unlock; login required".into())
        });
    }
    relock_guard.disarm();
    Ok(IpcResult::Unlocked {
        user: Some(installed_credentials.user_id),
        device: Some(installed_credentials.device_id),
        homeserver: Some(installed_credentials.homeserver),
    })
}

fn validate_verify_device(device: &str) -> Result<MatrixDeviceId, EngineError> {
    MatrixDeviceId::parse(device)
        .map_err(|err| EngineError::InvalidRequest(format!("invalid device id: {err}")))
}

async fn query_verification(
    actor_tx: &mpsc::Sender<ActorMsg>,
    connection_id: u64,
    device: &str,
) -> Result<VerificationView, EngineError> {
    let (reply_tx, reply_rx) = oneshot::channel();
    actor_tx
        .send(ActorMsg::VerificationQuery {
            connection_id,
            device: device.to_owned(),
            reply: reply_tx,
        })
        .await
        .map_err(|_| EngineError::Daemon("engine actor stopped".into()))?;
    reply_rx
        .await
        .map_err(|_| EngineError::Daemon("engine actor stopped".into()))?
}

async fn finish_verification(actor_tx: &mpsc::Sender<ActorMsg>, connection_id: u64) {
    let _ = actor_tx
        .send(ActorMsg::VerificationFinish { connection_id })
        .await;
}

struct VerificationFinishGuard<'a> {
    actor_tx: &'a mpsc::Sender<ActorMsg>,
    connection_id: u64,
    finished: bool,
}

impl<'a> VerificationFinishGuard<'a> {
    fn new(actor_tx: &'a mpsc::Sender<ActorMsg>, connection_id: u64) -> Self {
        Self {
            actor_tx,
            connection_id,
            finished: false,
        }
    }

    async fn finish(mut self) {
        finish_verification(self.actor_tx, self.connection_id).await;
        self.finished = true;
    }
}

impl Drop for VerificationFinishGuard<'_> {
    fn drop(&mut self) {
        if self.finished {
            return;
        }
        let message = ActorMsg::VerificationFinish {
            connection_id: self.connection_id,
        };
        match self.actor_tx.try_send(message) {
            Ok(()) => {}
            Err(mpsc::error::TrySendError::Full(message)) => {
                if let Ok(handle) = tokio::runtime::Handle::try_current() {
                    let actor_tx = self.actor_tx.clone();
                    handle.spawn(async move {
                        let _ = actor_tx.send(message).await;
                    });
                }
            }
            Err(mpsc::error::TrySendError::Closed(_)) => {}
        }
    }
}

async fn complete_done_verification(
    inner: &Arc<EngineInner>,
    actor_tx: &mpsc::Sender<ActorMsg>,
    ctx: &EngineContext,
    device: &str,
    verification_id: &str,
    expected_key_fingerprint: &str,
    trust_snapshot: VerificationTrustSnapshot,
) -> Result<IpcResult, EngineError> {
    let finish = VerificationFinishGuard::new(actor_tx, ctx.connection_id);
    let completion = async {
        refresh_devices(inner, actor_tx, ctx).await?;
        complete_explicit_verification(
            inner,
            ctx,
            device,
            expected_key_fingerprint,
            trust_snapshot,
        )
        .await?;
        refresh_devices(inner, actor_tx, ctx).await?;
        Ok::<(), EngineError>(())
    }
    .await;
    match completion {
        Ok(()) => {
            finish.finish().await;
            Ok(IpcResult::VerifyCompleted {
                device: device.to_owned(),
            })
        }
        Err(error) => {
            let _ = tokio::time::timeout(
                std::time::Duration::from_secs(2),
                inner
                    .backend
                    .verification_cancel(verification_id.to_owned()),
            )
            .await;
            drop(finish);
            Err(error)
        }
    }
}

fn snapshot_error(snapshot: &VerificationSnapshot) -> Option<EngineError> {
    status_error(&snapshot.status)
}

async fn verify_start(
    inner: &Arc<EngineInner>,
    actor_tx: &mpsc::Sender<ActorMsg>,
    ctx: &EngineContext,
    device: &str,
) -> Result<IpcResult, EngineError> {
    let _matrix_device = validate_verify_device(device)?;
    let (devices, _, _, _) = refresh_devices(inner, actor_tx, ctx).await?;
    let own_device = {
        let auth = inner.auth.lock().expect("auth mutex poisoned");
        auth.own_device_id()
    };
    if own_device.as_deref() == Some(device) {
        return Err(EngineError::InvalidRequest(
            "cannot verify the current device itself".into(),
        ));
    }
    let target = devices
        .iter()
        .find(|entry| entry.device_id == device)
        .cloned()
        .ok_or_else(|| {
            EngineError::NotFound("target device is not known in this account".into())
        })?;
    if !target.verified && !target.cross_signed_by_owner {
        let error = EngineError::VerificationDenied(
            "target device is not Matrix-verified or cross-signed by its owner; verify it in Element first"
                .into(),
        );
        revoke_after_failed_verification(actor_tx, ctx.connection_id, device).await?;
        return Err(error);
    }
    let expected_key_fingerprint = match target
        .key
        .as_deref()
        .and_then(|key| DeviceKey::parse(key).ok())
    {
        Some(key) => key.full_fingerprint(),
        None => {
            return Err(EngineError::TrustRequired(
                "target device has no usable key for SAS verification".into(),
            ));
        }
    };
    let trust_snapshot = {
        let auth = inner.auth.lock().expect("auth mutex poisoned");
        auth.verification_trust_snapshot(device)
    };
    let initial = match inner.backend.verification_start(device.to_owned()).await {
        Ok(snapshot) => snapshot,
        Err(error) => {
            if verification_failure_revokes(&error) {
                revoke_after_failed_verification(actor_tx, ctx.connection_id, device).await?;
            }
            return Err(error);
        }
    };
    if let Some(error) = snapshot_error(&initial) {
        if verification_failure_revokes(&error) {
            revoke_after_failed_verification(actor_tx, ctx.connection_id, device).await?;
        }
        return Err(error);
    }
    let (decisions_tx, decisions_rx) = mpsc::unbounded_channel();
    let cancel = CancellationToken::new();
    let (reply_tx, reply_rx) = oneshot::channel();
    actor_tx
        .send(ActorMsg::VerificationStarted {
            connection_id: ctx.connection_id,
            device: device.to_owned(),
            expected_key_fingerprint,
            trust_snapshot,
            snapshot: initial.clone(),
            cancel,
            decisions_tx,
            decisions_rx,
            timeout_ms: inner.verification_timeout_ms,
            reply: reply_tx,
        })
        .await
        .map_err(|_| EngineError::Daemon("engine actor stopped".into()))?;
    reply_rx
        .await
        .map_err(|_| EngineError::Daemon("engine actor stopped".into()))??;
    Ok(IpcResult::VerifyWaiting {
        device: device.to_owned(),
        state: status_label(&initial.status).to_owned(),
    })
}

#[derive(Clone, Copy)]
enum VerificationRollbackAction {
    Restore(DeviceVerificationState),
    Reset,
}

struct VerificationRollbackGuard {
    backend: SharedBackend,
    auth: Arc<Mutex<AuthState>>,
    device: String,
    expected_key_fingerprint: String,
    session: Option<InstalledSession>,
    mark: DeviceVerificationMark,
    armed: bool,
}

impl VerificationRollbackGuard {
    fn arm(
        backend: SharedBackend,
        auth: Arc<Mutex<AuthState>>,
        device: String,
        expected_key_fingerprint: String,
        session: Option<InstalledSession>,
        mark: DeviceVerificationMark,
    ) -> Self {
        Self {
            backend,
            auth,
            device,
            expected_key_fingerprint,
            session,
            mark,
            armed: true,
        }
    }

    fn disarm(&mut self) {
        self.armed = false;
    }

    fn rollback_action(&self) -> Option<VerificationRollbackAction> {
        let target_reset = self
            .auth
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .device_verification_reset(&self.device);
        if target_reset {
            return Some(VerificationRollbackAction::Reset);
        }
        match self.mark {
            DeviceVerificationMark::AlreadyVerified => None,
            DeviceVerificationMark::Changed { previous } => {
                Some(VerificationRollbackAction::Restore(previous))
            }
        }
    }

    async fn rollback(&mut self) {
        if !self.armed {
            return;
        }
        let Some(action) = self.rollback_action() else {
            self.armed = false;
            return;
        };
        let result = perform_verification_rollback(
            &self.backend,
            &self.device,
            &self.expected_key_fingerprint,
            self.session.clone(),
            action,
        )
        .await;
        self.armed = false;
        if let Err(reset_error) = result {
            tracing::error!(
                %reset_error,
                device = %self.device,
                "failed to roll back backend verification"
            );
        }
    }
}

async fn perform_verification_rollback(
    backend: &SharedBackend,
    device: &str,
    expected_key_fingerprint: &str,
    session: Option<InstalledSession>,
    action: VerificationRollbackAction,
) -> Result<(), EngineError> {
    match action {
        VerificationRollbackAction::Restore(previous) => {
            backend
                .restore_device_verification(
                    device.to_owned(),
                    previous,
                    expected_key_fingerprint.to_owned(),
                    session,
                )
                .await
        }
        VerificationRollbackAction::Reset => {
            backend
                .reset_device_verification(device.to_owned(), session)
                .await
        }
    }
}

impl Drop for VerificationRollbackGuard {
    fn drop(&mut self) {
        if !self.armed {
            return;
        }
        let action = self.rollback_action();
        self.armed = false;
        let Some(action) = action else {
            return;
        };
        let backend = self.backend.clone();
        let device = self.device.clone();
        let expected_key_fingerprint = self.expected_key_fingerprint.clone();
        let session = self.session.clone();
        match tokio::runtime::Handle::try_current() {
            Ok(handle) => {
                handle.spawn(async move {
                    if let Err(reset_error) = perform_verification_rollback(
                        &backend,
                        &device,
                        &expected_key_fingerprint,
                        session,
                        action,
                    )
                    .await
                    {
                        tracing::error!(
                            %reset_error,
                            device = %device,
                            "failed to roll back backend verification after cancelled completion"
                        );
                    }
                });
            }
            Err(_) => {
                tracing::error!(
                    device = %self.device,
                    "verification completion dropped without a Tokio runtime; backend rollback skipped"
                );
            }
        }
    }
}

async fn complete_explicit_verification(
    inner: &Arc<EngineInner>,
    ctx: &EngineContext,
    device: &str,
    expected_key_fingerprint: &str,
    trust_snapshot: VerificationTrustSnapshot,
) -> Result<(), EngineError> {
    // Serialize backend verification commits with each other and with their
    // local trust commit order, but never hold the approval gate across the
    // backend await so concurrent trust mutations and actor messages proceed.
    let _verification = inner.verification_commit_lock.lock().await;
    let (credentials_epoch, trust_epoch) = {
        let _operation = inner.approval_gate.lock().await?;
        let mut auth = inner.auth.lock().expect("auth mutex poisoned");
        auth.credentials()?;
        auth.validate_device_verification(device, expected_key_fingerprint, trust_snapshot)?;
        (auth.credentials_epoch, auth.trust_epoch)
    };
    let backend_session = inner.backend.live_session();
    let mark = inner
        .backend
        .mark_device_verified(device.to_owned(), expected_key_fingerprint.to_owned())
        .await?;
    let mut rollback = VerificationRollbackGuard::arm(
        inner.backend.clone(),
        inner.auth.clone(),
        device.to_owned(),
        expected_key_fingerprint.to_owned(),
        backend_session,
        mark,
    );
    let operation = match inner.approval_gate.lock().await {
        Ok(operation) => operation,
        Err(error) => {
            rollback.rollback().await;
            return Err(error);
        }
    };
    let commit = {
        let mut auth = inner.auth.lock().expect("auth mutex poisoned");
        (|| -> Result<Option<crate::store::DeviceTrustState>, EngineError> {
            auth.credentials()?;
            if auth.credentials_epoch != credentials_epoch || auth.trust_epoch != trust_epoch {
                return Err(EngineError::TrustRequired(
                    "device trust state changed during verification; verify again".into(),
                ));
            }
            auth.validate_device_verification(device, expected_key_fingerprint, trust_snapshot)?;
            auth.mark_device_verified(device, expected_key_fingerprint, trust_snapshot)?;
            Ok(auth
                .take_device_trust_dirty()
                .then(|| auth.device_trust_snapshot()))
        })()
    };
    let trust_update = match commit {
        Ok(trust_update) => trust_update,
        Err(error) => {
            drop(operation);
            rollback.rollback().await;
            return Err(error);
        }
    };
    if let Some(trust) = &trust_update
        && let Err(error) = save_device_trust(inner, ctx, trust)
    {
        drop(operation);
        rollback.rollback().await;
        return Err(error);
    }
    rollback.disarm();
    drop(operation);
    Ok(())
}

fn verification_failure_revokes(error: &EngineError) -> bool {
    matches!(
        error,
        EngineError::VerificationMismatch(_) | EngineError::VerificationDenied(_)
    )
}

async fn revoke_after_failed_verification(
    actor_tx: &mpsc::Sender<ActorMsg>,
    connection_id: u64,
    device: &str,
) -> Result<(), EngineError> {
    let (reply_tx, reply_rx) = oneshot::channel();
    actor_tx
        .send(ActorMsg::VerificationRevoke {
            connection_id,
            device: device.to_owned(),
            reply: reply_tx,
        })
        .await
        .map_err(|_| EngineError::Daemon("engine actor stopped".into()))?;
    reply_rx
        .await
        .map_err(|_| EngineError::Daemon("engine actor stopped".into()))?
}

async fn verify_poll(
    inner: &Arc<EngineInner>,
    actor_tx: &mpsc::Sender<ActorMsg>,
    ctx: &EngineContext,
    device: &str,
    include_symbols: bool,
) -> Result<IpcResult, EngineError> {
    let _matrix_device = validate_verify_device(device)?;
    let view = query_verification(actor_tx, ctx.connection_id, device).await?;
    match view.outcome {
        VerificationOutcome::Failed(failure) => {
            let error = failure.into_engine_error();
            let revoke_result = if verification_failure_revokes(&error) {
                Some(revoke_after_failed_verification(actor_tx, ctx.connection_id, device).await)
            } else {
                None
            };
            finish_verification(actor_tx, ctx.connection_id).await;
            if let Some(result) = revoke_result {
                result?;
            }
            Err(error)
        }
        VerificationOutcome::Snapshot(snapshot) => match &snapshot.status {
            VerificationStatus::Requested
            | VerificationStatus::Accepted
            | VerificationStatus::Confirmed => Ok(IpcResult::VerifyWaiting {
                device: device.to_owned(),
                state: status_label(&snapshot.status).to_owned(),
            }),
            VerificationStatus::Prompt(prompt) => {
                if include_symbols {
                    Ok(IpcResult::VerifyPrompt {
                        device: device.to_owned(),
                        emojis: prompt
                            .emojis
                            .iter()
                            .map(|emoji| SasEmojiInfo {
                                symbol: emoji.symbol.clone(),
                                description: emoji.description.clone(),
                            })
                            .collect(),
                        decimals: prompt.decimals.to_vec(),
                    })
                } else {
                    Ok(IpcResult::VerifyPromptReady {
                        device: device.to_owned(),
                    })
                }
            }
            VerificationStatus::Done => {
                complete_done_verification(
                    inner,
                    actor_tx,
                    ctx,
                    device,
                    &snapshot.verification_id,
                    &view.expected_key_fingerprint,
                    view.trust_snapshot,
                )
                .await
            }
            VerificationStatus::Cancelled { .. } | VerificationStatus::TimedOut => {
                let error = status_error(&snapshot.status).unwrap_or_else(|| {
                    EngineError::VerificationCancelled("verification was cancelled".into())
                });
                let revoke_result = if verification_failure_revokes(&error) {
                    Some(
                        revoke_after_failed_verification(actor_tx, ctx.connection_id, device).await,
                    )
                } else {
                    None
                };
                finish_verification(actor_tx, ctx.connection_id).await;
                if let Some(result) = revoke_result {
                    result?;
                }
                Err(error)
            }
        },
    }
}

async fn verify_respond(
    inner: &Arc<EngineInner>,
    actor_tx: &mpsc::Sender<ActorMsg>,
    ctx: &EngineContext,
    device: &str,
    confirm: bool,
) -> Result<IpcResult, EngineError> {
    let _matrix_device = validate_verify_device(device)?;
    let (reply_tx, reply_rx) = oneshot::channel();
    actor_tx
        .send(ActorMsg::VerificationRespond {
            connection_id: ctx.connection_id,
            device: device.to_owned(),
            confirm,
            reply: reply_tx,
        })
        .await
        .map_err(|_| EngineError::Daemon("engine actor stopped".into()))?;
    let result = reply_rx
        .await
        .map_err(|_| EngineError::Daemon("engine actor stopped".into()))?;
    match result {
        Ok(view) => match view.outcome {
            VerificationOutcome::Failed(failure) => {
                let error = failure.into_engine_error();
                let revoke_result = if verification_failure_revokes(&error) {
                    Some(
                        revoke_after_failed_verification(actor_tx, ctx.connection_id, device).await,
                    )
                } else {
                    None
                };
                finish_verification(actor_tx, ctx.connection_id).await;
                if let Some(result) = revoke_result {
                    result?;
                }
                Err(error)
            }
            VerificationOutcome::Snapshot(snapshot) => {
                if let Some(error) = snapshot_error(&snapshot) {
                    let revoke_result = if verification_failure_revokes(&error) {
                        Some(
                            revoke_after_failed_verification(actor_tx, ctx.connection_id, device)
                                .await,
                        )
                    } else {
                        None
                    };
                    finish_verification(actor_tx, ctx.connection_id).await;
                    if let Some(result) = revoke_result {
                        result?;
                    }
                    return Err(error);
                }
                if matches!(&snapshot.status, VerificationStatus::Done) {
                    return complete_done_verification(
                        inner,
                        actor_tx,
                        ctx,
                        device,
                        &snapshot.verification_id,
                        &view.expected_key_fingerprint,
                        view.trust_snapshot,
                    )
                    .await;
                }
                Ok(IpcResult::VerifyWaiting {
                    device: device.to_owned(),
                    state: status_label(&snapshot.status).to_owned(),
                })
            }
        },
        Err(error) => {
            let revoke_result = if verification_failure_revokes(&error) {
                Some(revoke_after_failed_verification(actor_tx, ctx.connection_id, device).await)
            } else {
                None
            };
            // Wrong-device requests and confirmations before the SAS prompt
            // are rejected without terminating the active flow.
            let non_terminal = matches!(&error, EngineError::InvalidRequest(_))
                || matches!(
                    &error,
                    EngineError::VerificationUnsupported(message)
                        if message == "SAS symbols are not ready for confirmation"
                );
            if !non_terminal {
                finish_verification(actor_tx, ctx.connection_id).await;
            }
            if let Some(result) = revoke_result {
                result?;
            }
            Err(error)
        }
    }
}

async fn verify_cancel(
    actor_tx: &mpsc::Sender<ActorMsg>,
    ctx: &EngineContext,
    device: &str,
) -> Result<IpcResult, EngineError> {
    let _matrix_device = validate_verify_device(device)?;
    let (reply_tx, reply_rx) = oneshot::channel();
    actor_tx
        .send(ActorMsg::VerificationCancel {
            connection_id: ctx.connection_id,
            device: device.to_owned(),
            reply: reply_tx,
        })
        .await
        .map_err(|_| EngineError::Daemon("engine actor stopped".into()))?;
    reply_rx
        .await
        .map_err(|_| EngineError::Daemon("engine actor stopped".into()))??;
    Ok(IpcResult::VerifyCancelled {
        device: device.to_owned(),
    })
}

async fn refresh_devices(
    inner: &Arc<EngineInner>,
    actor_tx: &mpsc::Sender<ActorMsg>,
    ctx: &EngineContext,
) -> Result<
    (
        Vec<super::backend::DirectoryDevice>,
        ApprovalState,
        u64,
        Vec<String>,
    ),
    EngineError,
> {
    if ctx.store.is_locked() {
        return Err(EngineError::StoreLocked(
            "profile store is locked; passphrase required".into(),
        ));
    }
    let epoch_before = {
        let auth = inner.auth.lock().expect("auth mutex poisoned");
        auth.credentials()?;
        auth.trust_epoch
    };
    let devices = inner.backend.list_devices().await?;
    let now = proto::now_ms();
    let _operation = inner.approval_gate.lock().await?;
    let approvals_changed;
    let audit_changed;
    let approvals;
    let audit;
    let trust_update;
    let epoch;
    let revoked_devices;
    {
        let mut auth = inner.auth.lock().expect("auth mutex poisoned");
        auth.credentials()?;
        if auth.trust_epoch != epoch_before {
            return Err(EngineError::TrustRequired(
                "device trust state changed during refresh; retry".into(),
            ));
        }
        let outcome = auth.sync_devices_with_outcome(&devices, now)?;
        approvals_changed = outcome.approvals_changed;
        audit_changed = outcome.audit_changed;
        revoked_devices = outcome.revoked_devices;
        approvals = auth.approvals.clone();
        audit = auth.audit_log.clone();
        trust_update = if auth.take_device_trust_dirty() {
            Some(auth.device_trust_snapshot())
        } else {
            None
        };
        epoch = auth.trust_epoch;
    }
    let mut failure: Option<EngineError> = None;
    if approvals_changed
        && let Err(error) = save_approvals(inner, ctx, &approvals)
        && failure.is_none()
    {
        failure = Some(error);
    }
    if failure.is_none()
        && audit_changed
        && let Err(error) = save_audit(inner, ctx, &audit)
    {
        failure = Some(error);
    }
    if failure.is_none()
        && let Some(trust) = &trust_update
        && let Err(error) = save_device_trust(inner, ctx, trust)
    {
        failure = Some(error);
    }
    if failure.is_none()
        && let Err(error) = sync_approvals(inner, ctx, &approvals).await
    {
        failure = Some(error);
    }
    drop(_operation);
    // Revocation is fail-closed: an approval removal computed above must tear
    // down active core sessions even when a later persist or sync fails.
    if !revoked_devices.is_empty()
        && let Err(error) = revoke_core_devices(actor_tx, &revoked_devices).await
    {
        if failure.is_none() {
            failure = Some(error);
        } else {
            tracing::error!(%error, "failed to revoke core sessions after device refresh");
        }
    }
    if let Some(error) = failure {
        return Err(error);
    }
    Ok((devices, approvals, epoch, revoked_devices))
}

async fn revoke_core_devices(
    actor_tx: &mpsc::Sender<ActorMsg>,
    revoked_devices: &[String],
) -> Result<(), EngineError> {
    let mut failure: Option<EngineError> = None;
    for revoked in revoked_devices {
        if let Ok(core_device) = CoreDeviceId::new(revoked) {
            let result: Result<(), EngineError> = async {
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
                Ok(())
            }
            .await;
            if let Err(error) = result {
                tracing::error!(%error, device = %revoked, "failed to revoke core sessions");
                if failure.is_none() {
                    failure = Some(error);
                }
            }
        }
    }
    match failure {
        Some(error) => Err(error),
        None => Ok(()),
    }
}

async fn devices(
    inner: &Arc<EngineInner>,
    actor_tx: &mpsc::Sender<ActorMsg>,
    ctx: &EngineContext,
) -> Result<IpcResult, EngineError> {
    let (devices, _, _, _) = refresh_devices(inner, actor_tx, ctx).await?;
    let auth = inner.auth.lock().expect("auth mutex poisoned");
    let mut rows = Vec::with_capacity(devices.len());
    for device in devices {
        let approved = auth.is_approved(&device.device_id);
        let fingerprint = auth
            .approvals
            .approved_devices
            .iter()
            .find(|entry| entry.device_id == device.device_id)
            .map(|entry| super::state::display_short_fingerprint(&entry.key_fingerprint))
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
    actor_tx: &mpsc::Sender<ActorMsg>,
    ctx: &EngineContext,
    device: &str,
) -> Result<IpcResult, EngineError> {
    let device_id = validate_device(device)?;
    let (devices, _, snapshot_epoch, _) = refresh_devices(inner, actor_tx, ctx).await?;
    let own_device = {
        let auth = inner.auth.lock().expect("auth mutex poisoned");
        auth.own_device_id()
    };
    if own_device.as_deref() == Some(device) {
        return Err(EngineError::InvalidRequest(
            "cannot trust the current device itself".into(),
        ));
    }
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
    let fingerprint = key.full_fingerprint();
    let now = proto::now_ms();
    let backend_fp = backend_own_key_fp(inner);
    let _operation = inner.approval_gate.lock().await?;
    let (approvals, audit);
    {
        let mut auth = inner.auth.lock().expect("auth mutex poisoned");
        auth.credentials()?;
        if auth.own_device_id().as_deref() == Some(device) {
            return Err(EngineError::InvalidRequest(
                "cannot trust the current device itself".into(),
            ));
        }
        if auth.trust_epoch != snapshot_epoch {
            return Err(EngineError::TrustRequired(
                "device trust state changed while approving; retry".into(),
            ));
        }
        let current = auth
            .devices
            .get(device)
            .cloned()
            .ok_or_else(|| EngineError::TrustRequired("device is not known".into()))?;
        if !current.verified {
            return Err(EngineError::TrustRequired(
                "device key is not Matrix-verified".into(),
            ));
        }
        if current.key.as_deref() != Some(key_text) {
            return Err(EngineError::TrustRequired(
                "device key changed; fresh verification is required".into(),
            ));
        }
        let adapter = auth.ensure_adapter()?;
        let matrix_device = MatrixDeviceId::parse(device)
            .map_err(|err| EngineError::InvalidRequest(err.to_string()))?;
        let verified = adapter.directory.get(&matrix_device).is_some_and(|record| {
            !record.session_revoked
                && record.verification == mxcat_matrix::identity::VerificationState::Verified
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
        auth.bump_device_trust_generation(device);
        auth.bump_trust_epoch();
        let own_device = auth.own_device_id().unwrap_or_else(|| "local".to_owned());
        let boot_generation = auth.boot_generation;
        let own_fp = local_key_fingerprint(inner, &auth).or(backend_fp);
        let _ = own_fp;
        approvals = auth.approvals.clone();
        audit = auth.record_audit(simple_audit_record(
            now,
            own_device.clone(),
            AuditDecision::Approved,
            Some(device.to_owned()),
            None,
            Some(own_device),
            Some(boot_generation),
        ));
    }
    save_approvals(inner, ctx, &approvals)?;
    save_audit(inner, ctx, &audit)?;
    sync_approvals(inner, ctx, &approvals).await?;
    drop(_operation);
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
    validate_device(device)?;
    let now = proto::now_ms();
    let _operation = inner.approval_gate.lock().await?;
    let (approvals, audit, revoked_devices);
    {
        let _policy_guard = inner
            .totp_policy_lock
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let mut auth = inner.auth.lock().expect("auth mutex poisoned");
        let was_approver = auth.is_approver(device);
        let mut derived_grants = Vec::new();
        if was_approver && let Ok((_record, revoked)) = auth.remove_approver(device, now) {
            derived_grants = revoked;
        }
        let mut revoked_ids = BTreeSet::new();
        revoked_ids.insert(device.to_owned());
        revoked_ids.extend(derived_grants.iter().cloned());
        let mut removed_approved = Vec::new();
        auth.approvals.approved_devices.retain(|entry| {
            let remove = entry.device_id == device
                || entry
                    .delegated_by
                    .as_deref()
                    .is_some_and(|approver| revoked_ids.contains(approver));
            if remove {
                removed_approved.push(entry.device_id.clone());
            }
            !remove
        });
        for removed in removed_approved {
            if revoked_ids.insert(removed.clone()) {
                derived_grants.push(removed);
            }
        }
        let cancelled_for_audit = auth.cancel_pending_for_revoked(&revoked_ids);
        if let Some(adapter) = auth.adapter.as_mut() {
            for revoked in &revoked_ids {
                if let Ok(matrix_device) = MatrixDeviceId::parse(revoked) {
                    let _ = adapter.revoke_trust(&matrix_device);
                }
            }
        }
        auth.bump_device_trust_generation(device);
        for revoked in &derived_grants {
            auth.bump_device_trust_generation(revoked);
        }
        auth.bump_trust_epoch();
        let own_device = auth.own_device_id().unwrap_or_else(|| "local".to_owned());
        let boot_generation = auth.boot_generation;
        if was_approver {
            auth.audit_log.push(simple_audit_record(
                now,
                own_device.clone(),
                AuditDecision::ApproverRemoved,
                None,
                Some(device.to_owned()),
                Some(own_device.clone()),
                Some(boot_generation),
            ));
        }
        for pending in &cancelled_for_audit {
            auth.audit_log
                .push(pending.audit_record(now, &own_device, AuditDecision::Cancelled));
        }
        for revoked in &derived_grants {
            auth.audit_log.push(simple_audit_record(
                now,
                own_device.clone(),
                AuditDecision::Revoked,
                Some(revoked.clone()),
                Some(device.to_owned()),
                Some(own_device.clone()),
                Some(boot_generation),
            ));
        }
        auth.audit_log.push(simple_audit_record(
            now,
            own_device.clone(),
            AuditDecision::Revoked,
            Some(device.to_owned()),
            None,
            Some(own_device),
            Some(boot_generation),
        ));
        approvals = auth.approvals.clone();
        audit = auth.audit_log.clone();
        revoked_devices = revoked_ids.into_iter().collect::<Vec<_>>();
    }
    let persist_result = async {
        save_approvals(inner, ctx, &approvals)?;
        save_audit(inner, ctx, &audit)?;
        sync_approvals(inner, ctx, &approvals).await?;
        Ok::<(), EngineError>(())
    }
    .await;
    drop(_operation);
    let revoke_result = async {
        for revoked in &revoked_devices {
            if let Ok(core_device) = CoreDeviceId::new(revoked) {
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
            }
        }
        Ok::<(), EngineError>(())
    }
    .await;
    persist_result?;
    revoke_result?;
    Ok(IpcResult::Revoked {
        device: device.to_owned(),
    })
}

async fn discover(
    actor_tx: &mpsc::Sender<ActorMsg>,
    ctx: &EngineContext,
    name: Option<String>,
    discovery_timeout_ms: Option<u64>,
) -> Result<IpcResult, EngineError> {
    if let Some(name) = &name {
        mxcat_core::ServiceName::new(name).map_err(EngineError::Core)?;
    }
    let timeout_ms = discovery_timeout_ms.unwrap_or(3_000);
    if timeout_ms == 0 || timeout_ms > crate::ipc::MAX_DISCOVERY_TIMEOUT_MS {
        return Err(EngineError::InvalidRequest(format!(
            "discovery timeout must be between 1 and {} ms",
            crate::ipc::MAX_DISCOVERY_TIMEOUT_MS
        )));
    }
    let (reply_tx, reply_rx) = oneshot::channel();
    actor_tx
        .send(ActorMsg::Discover {
            connection_id: ctx.connection_id,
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
    // Serialize with login start through rejected-login restore, acquire the
    // credential lock, then release login_start_lock before the slow store
    // delete. A concurrent fresh login may then start and wait on
    // credential_lock instead of being rejected as busy while logout deletes.
    let _login_start = inner.login_start_lock.lock().await;
    // Cancel any pending interactive login flow before clearing the session so
    // an old poll cannot install credentials or a backend session after logout.
    cancel_pending_login(inner).await;
    // Invalidate session-bound trust and pending enrollment state under the
    // approval gate before actor cleanup or remote network I/O. Capture the
    // exact cleared backend session binding so a fresh login that installs a
    // new session during logout is never logged out.
    let credential = inner.credential_lock.lock().await;
    drop(_login_start);
    let outcome = inner
        .clear_session_for_logout(ctx.store.as_ref(), credential)
        .await;
    let (reply_tx, reply_rx) = oneshot::channel();
    actor_tx
        .send(ActorMsg::Logout { reply: reply_tx })
        .await
        .map_err(|_| EngineError::Daemon("engine actor stopped".into()))?;
    let _ = reply_rx.await;
    if crate::totp::enabled() {
        inner.ensure_totp(&ctx.paths).lock();
    }
    let mut remote_invalidation_incomplete = true;
    if outcome.had_state {
        let still_cleared = {
            let _credential = inner.credential_lock.lock().await;
            let auth = inner.auth.lock().expect("auth mutex poisoned");
            let store_clear = match ctx.store.load_credentials() {
                Ok(None) => true,
                Ok(Some(_)) => outcome.result.is_err(),
                Err(_) => outcome.result.is_err(),
            };
            // A concurrent empty logout/failed cleanup can advance the epoch
            // without installing a newer session. Decide from the actual
            // credential, identity and session binding state instead; the
            // guarded logout_session call still matches the exact generation.
            auth.credentials.is_none()
                && auth.own_identity.is_none()
                && auth.own_session_generation.is_none()
                && store_clear
        };
        if still_cleared {
            if let Some(session) = &outcome.session {
                match inner.backend.logout_session(session).await {
                    Ok(true) => remote_invalidation_incomplete = false,
                    Ok(false) => {
                        tracing::debug!(
                            "remote Matrix logout skipped: live session changed or detached"
                        );
                    }
                    Err(error) => {
                        tracing::debug!(%error, "remote Matrix logout did not complete");
                    }
                }
            } else {
                tracing::debug!(
                    "remote Matrix logout skipped: cleared session had no backend binding"
                );
            }
        } else {
            tracing::debug!("remote Matrix logout skipped: newer credentials or session installed");
        }
    }
    // On a cleanup error the in-memory session was still cleared; the guarded
    // remote logout was attempted fail-closed before propagating the failure.
    outcome.result?;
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
        effective_account,
        account_detail,
    ) = {
        let auth = inner.auth.lock().expect("auth mutex poisoned");
        let (credentials_ok, credentials_detail) = if ctx.store.is_locked() {
            (
                false,
                "profile store is locked (passphrase required)".to_owned(),
            )
        } else {
            match &auth.credentials {
                Some(credentials) => match credentials.validate() {
                    Ok(()) => (true, "credentials present and valid".to_owned()),
                    Err(_) => (false, "stored credentials are invalid".to_owned()),
                },
                None => (true, "not logged in".to_owned()),
            }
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
        let (effective_account, account_detail) = if ctx.store.is_locked() {
            (
                None,
                "locked (passphrase required to read effective account)".to_owned(),
            )
        } else if let Some(user) = auth.own_user_id() {
            let device = auth.own_device_id().unwrap_or_else(|| "-".to_owned());
            let homeserver = auth
                .credentials
                .as_ref()
                .map_or("-", |credentials| credentials.homeserver.as_str());
            (
                Some(user.clone()),
                format!("{user} device {device} at {homeserver}"),
            )
        } else {
            (None, "none (not logged in)".to_owned())
        };
        (
            credentials_ok,
            credentials_detail,
            approvals_ok,
            approvals_detail,
            policy_ok,
            policy_detail,
            effective_account,
            account_detail,
        )
    };
    checks.push(DoctorCheck {
        name: "credentials".into(),
        ok: credentials_ok,
        detail: credentials_detail,
    });
    let (refresh_ok, refresh_detail) = inner.auth_refresh_status().doctor_check();
    checks.push(DoctorCheck {
        name: "auth_refresh".into(),
        ok: refresh_ok,
        detail: refresh_detail,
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
    checks.push(DoctorCheck {
        name: "account".into(),
        ok: true,
        detail: account_detail,
    });
    let report = mxcat_matrix::privacy::PrivacyReport::default_report();
    let privacy_mode = "filtered_sync_only".to_owned();
    let isolation_mode = if ctx.strict_isolation {
        "strict_isolation_refused".to_owned()
    } else {
        "standard".to_owned()
    };
    let token_mode = "broad_oauth_client_scope".to_owned();
    checks.push(DoctorCheck {
        name: "privacy_mode".into(),
        ok: true,
        detail: format!(
            "{privacy_mode}; plaintext_room_fallback_disabled={}; server_enforced_isolation={}; dedicated_account_recommended={}",
            report.plaintext_room_fallback_disabled,
            report.server_enforced_isolation,
            report.dedicated_account_recommended,
        ),
    });
    checks.push(DoctorCheck {
        name: "isolation_mode".into(),
        ok: true,
        detail: format!(
            "{isolation_mode}; strict_isolation=unsupported_refused; dedicated_account_recommended={}",
            report.dedicated_account_recommended,
        ),
    });
    checks.push(DoctorCheck {
        name: "token_mode".into(),
        ok: true,
        detail: format!(
            "{token_mode} (urn:matrix:client:api:*); narrowed_server_grant=false; scope_warning=disclosed_before_login_and_trust"
        ),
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
    Ok(IpcResult::Doctor {
        checks,
        effective_account,
        privacy_mode: Some(privacy_mode),
        isolation_mode: Some(isolation_mode),
        token_mode: Some(token_mode),
    })
}

async fn approver_add(
    inner: &Arc<EngineInner>,
    actor_tx: &mpsc::Sender<ActorMsg>,
    ctx: &EngineContext,
    device: &str,
) -> Result<IpcResult, EngineError> {
    validate_device(device)?;
    let (devices, _, snapshot_epoch, _) = refresh_devices(inner, actor_tx, ctx).await?;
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
    let _ = approver_record_for(&directory_device, proto::now_ms())?;
    let now = proto::now_ms();
    let _operation = inner.approval_gate.lock().await?;
    let (approvals, audit);
    {
        let mut auth = inner.auth.lock().expect("auth mutex poisoned");
        auth.credentials()?;
        if auth.trust_epoch != snapshot_epoch {
            return Err(EngineError::TrustRequired(
                "device trust state changed while adding approver; retry".into(),
            ));
        }
        let current = auth
            .devices
            .get(device)
            .cloned()
            .ok_or_else(|| EngineError::TrustRequired("approver device is not known".into()))?;
        if !current.verified {
            return Err(EngineError::TrustRequired(
                "approver device is not verified".into(),
            ));
        }
        let record = approver_record_for(&current, now)?;
        let key = current
            .key
            .as_deref()
            .and_then(|key| DeviceKey::parse(key).ok())
            .ok_or_else(|| {
                EngineError::TrustRequired("approver device has no pinned key".into())
            })?;
        if auth.device_trust.is_reset(device)
            || !auth.is_root_approved_with_fingerprint(device, &record.key_fingerprint)
        {
            return Err(EngineError::TrustRequired(
                "approver device must already be directly approved locally".into(),
            ));
        }
        let adapter = auth.ensure_adapter()?;
        let matrix_device = MatrixDeviceId::parse(device)
            .map_err(|err| EngineError::InvalidRequest(err.to_string()))?;
        let verified = adapter.directory.get(&matrix_device).is_some_and(|record| {
            !record.session_revoked
                && record.verification == mxcat_matrix::identity::VerificationState::Verified
                && record.key.as_ref() == Some(&key)
        });
        if !verified {
            return Err(EngineError::TrustRequired(
                "approver device is not verified for the current key".into(),
            ));
        }
        adapter
            .enrollment
            .add_approver(&adapter.directory, &matrix_device)
            .map_err(|err| EngineError::AuthDenied(err.to_string()))?;
        auth.approvals
            .approvers
            .retain(|entry| entry.device_id != device);
        auth.approvals.approvers.push(record);
        auth.bump_device_trust_generation(device);
        auth.bump_trust_epoch();
        let own_device = auth.own_device_id().unwrap_or_else(|| "local".to_owned());
        let boot_generation = auth.boot_generation;
        approvals = auth.approvals.clone();
        audit = auth.record_audit(simple_audit_record(
            now,
            own_device.clone(),
            AuditDecision::ApproverAdded,
            None,
            Some(device.to_owned()),
            Some(own_device),
            Some(boot_generation),
        ));
    }
    save_approvals(inner, ctx, &approvals)?;
    save_audit(inner, ctx, &audit)?;
    sync_approvals(inner, ctx, &approvals).await?;
    drop(_operation);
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
    let _operation = inner.approval_gate.lock().await?;
    let (revoked_devices, approvals, audit);
    {
        let mut auth = inner.auth.lock().expect("auth mutex poisoned");
        let (_record, revoked) = auth.remove_approver(device, now)?;
        let own_device = auth.own_device_id().unwrap_or_else(|| "local".to_owned());
        let boot_generation = auth.boot_generation;
        auth.audit_log.push(simple_audit_record(
            now,
            own_device.clone(),
            AuditDecision::ApproverRemoved,
            None,
            Some(device.to_owned()),
            Some(own_device.clone()),
            Some(boot_generation),
        ));
        for revoked in &revoked {
            auth.audit_log.push(simple_audit_record(
                now,
                own_device.clone(),
                AuditDecision::Revoked,
                Some(revoked.clone()),
                Some(device.to_owned()),
                Some(own_device.clone()),
                Some(boot_generation),
            ));
        }
        audit = auth.audit_log.clone();
        revoked_devices = revoked;
        approvals = auth.approvals.clone();
    }
    let persist_result = async {
        save_approvals(inner, ctx, &approvals)?;
        save_audit(inner, ctx, &audit)?;
        sync_approvals(inner, ctx, &approvals).await?;
        Ok::<(), EngineError>(())
    }
    .await;
    drop(_operation);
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
    persist_result?;
    Ok(IpcResult::ApproverRemoved {
        device: device.to_owned(),
    })
}

async fn verify_own_device_fresh(
    inner: &Arc<EngineInner>,
    own_device: &str,
    own_key: &DeviceKey,
) -> Result<(), EngineError> {
    let devices = inner.backend.list_devices().await?;
    let own = devices
        .iter()
        .find(|entry| entry.device_id == own_device)
        .ok_or_else(|| {
            EngineError::TrustRequired(
                "current device is missing from the Matrix device directory".into(),
            )
        })?;
    if !own.verified {
        return Err(EngineError::TrustRequired(
            "current device is not Matrix-verified; verify it in Element first".into(),
        ));
    }
    let directory_key = own
        .key
        .as_deref()
        .and_then(|key| DeviceKey::parse(key).ok());
    if directory_key.as_ref() != Some(own_key) {
        return Err(EngineError::TrustRequired(
            "current device key does not match the verified Matrix device directory".into(),
        ));
    }
    Ok(())
}

async fn request_access(
    inner: &Arc<EngineInner>,
    ctx: &EngineContext,
    device: &str,
) -> Result<IpcResult, EngineError> {
    let _ = ctx;
    validate_device(device)?;
    let own_device;
    let own_key_fp;
    {
        let auth = inner.auth.lock().expect("auth mutex poisoned");
        auth.credentials()?;
        if !auth.is_approved(device) {
            return Err(EngineError::TrustRequired(
                "access target must already be trusted locally".into(),
            ));
        }
        own_device = auth
            .own_device_id()
            .ok_or_else(|| EngineError::LoginRequired("Matrix login is required".into()))?;
        own_key_fp = local_key_fingerprint(inner, &auth);
    }
    let own_key_text = inner
        .backend
        .own_identity()
        .and_then(|identity| identity.device_key)
        .ok_or_else(|| {
            EngineError::BackendUnavailable(
                "local device key is unavailable for delegated enrollment".into(),
            )
        })?;
    let own_key = DeviceKey::parse(&own_key_text)
        .map_err(|err| EngineError::Backend(format!("local device key is invalid: {err}")))?;
    let _ = own_key_fp;
    verify_own_device_fresh(inner, &own_device, &own_key).await?;
    let now = proto::now_ms();
    let message = proto::enrollment_request(device, &own_device, own_key.as_str(), device, now)?;
    let request_id = message.id.as_str().to_owned();
    {
        let mut auth = inner.auth.lock().expect("auth mutex poisoned");
        auth.insert_outgoing_request(request_id.clone(), device.to_owned(), now);
    }
    if let Err(error) = inner.backend.send_enrollment(device, message).await {
        let mut auth = inner.auth.lock().expect("auth mutex poisoned");
        auth.remove_outgoing_request(&request_id);
        return Err(error);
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

fn validate_local_approver(
    inner: &Arc<EngineInner>,
    auth: &AuthState,
    pending: &PendingApproval,
) -> Result<(String, String), EngineError> {
    auth.credentials()?;
    let own_device = auth
        .own_device_id()
        .ok_or_else(|| EngineError::LoginRequired("Matrix login is required".into()))?;
    if pending.approver_device != own_device {
        return Err(EngineError::AuthDenied(
            "only the named approver can decide this request".into(),
        ));
    }
    let own_fp = local_key_fingerprint(inner, auth).ok_or_else(|| {
        EngineError::BackendUnavailable(
            "local device key is unavailable for enrollment decision".into(),
        )
    })?;
    if !pending.approver_key_fingerprint.is_empty() && pending.approver_key_fingerprint != own_fp {
        return Err(EngineError::AuthDenied(
            "approver identity key changed since the request".into(),
        ));
    }
    if auth.is_approver(&own_device)
        && !auth.is_active_approver_with_fingerprint(&own_device, &own_fp)
    {
        return Err(EngineError::AuthDenied(
            "approver authority is not a directly approved local root".into(),
        ));
    }
    Ok((own_device, own_fp))
}

fn verify_requester_fresh(
    devices: &[super::backend::DirectoryDevice],
    pending: &PendingApproval,
) -> Result<(), EngineError> {
    let requester = devices
        .iter()
        .find(|device| device.device_id == pending.requester_device)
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
        .is_some_and(|key| key.full_fingerprint() == pending.requester_key_fingerprint);
    if !key_ok {
        return Err(EngineError::AuthDenied(
            "requesting device key changed since the access request".into(),
        ));
    }
    Ok(())
}

async fn approve(
    inner: &Arc<EngineInner>,
    actor_tx: &mpsc::Sender<ActorMsg>,
    ctx: &EngineContext,
    request: &str,
) -> Result<IpcResult, EngineError> {
    if request.is_empty() || request.len() > 128 || request.chars().any(char::is_control) {
        return Err(EngineError::InvalidRequest("invalid request id".into()));
    }
    let backend_fp = backend_own_key_fp(inner);
    let (devices, _, _, _) = refresh_devices(inner, actor_tx, ctx).await?;
    let now = proto::now_ms();
    let pending_snapshot = {
        let mut auth = inner.auth.lock().expect("auth mutex poisoned");
        auth.sweep_pending(now);
        auth.pending_requests
            .get(request)
            .cloned()
            .ok_or_else(|| EngineError::NotFound("unknown approval request".into()))?
    };
    verify_requester_fresh(&devices, &pending_snapshot)?;
    let (own_device, own_fp, local) = {
        let auth = inner.auth.lock().expect("auth mutex poisoned");
        let (device, fp) =
            validate_local_approver(inner, &auth, &pending_snapshot).or_else(|error| {
                if let Some(fp) = backend_fp.clone() {
                    let own = auth.own_device_id().unwrap_or_default();
                    let active = !auth.is_approver(&own)
                        || auth.is_active_approver_with_fingerprint(&own, &fp);
                    if pending_snapshot.approver_device == own
                        && !pending_snapshot.approver_key_fingerprint.is_empty()
                        && pending_snapshot.approver_key_fingerprint == fp
                        && active
                    {
                        return Ok((own, fp));
                    }
                }
                Err(error)
            })?;
        let local = pending_snapshot.listener_device == device;
        (device, fp, local)
    };
    let _ = own_fp;
    if local {
        let (pending, decision_now) = {
            let _operation = inner.approval_gate.lock().await?;
            let now = proto::now_ms();
            let (pending, approvals, audit) = {
                let mut auth = inner.auth.lock().expect("auth mutex poisoned");
                auth.sweep_pending(now);
                let (request_value, _) = auth.approve_pending(request, now)?;
                let approvals = auth.approvals.clone();
                let audit = auth.record_audit(request_value.audit_record(
                    now,
                    &own_device,
                    AuditDecision::Approved,
                ));
                (request_value, approvals, audit)
            };
            save_approvals(inner, ctx, &approvals)?;
            save_audit(inner, ctx, &audit)?;
            sync_approvals(inner, ctx, &approvals).await?;
            drop(_operation);
            (pending, now)
        };
        if let Ok(message) = proto::enrollment_confirmed(
            &pending.requester_device,
            &pending.request_id,
            pending.boot_generation,
            &pending.challenge,
            &pending.approver_device,
            decision_now,
        ) && let Err(error) = inner
            .backend
            .send_enrollment(&pending.requester_device, message)
            .await
        {
            tracing::debug!(%error, recipient=%pending.requester_device, "enrollment confirmation send failed");
        }
        return Ok(IpcResult::Approved {
            request: request.to_owned(),
        });
    }
    let (claimed, decision_now) = {
        let _operation = inner.approval_gate.lock().await?;
        let now = proto::now_ms();
        let mut auth = inner.auth.lock().expect("auth mutex poisoned");
        auth.sweep_pending(now);
        (auth.claim_pending_decision(request, "approved", now)?, now)
    };
    let message = proto::enrollment_decision(
        EnrollmentKind::EnrollmentApproval,
        &claimed.listener_device,
        &claimed.request_id,
        claimed.boot_generation,
        &claimed.challenge,
        &claimed.requester_device,
        &claimed.requester_key,
        &own_device,
        decision_now,
    )?;
    if let Err(error) = inner
        .backend
        .send_enrollment(&claimed.listener_device, message)
        .await
    {
        if let Ok(_operation) = inner.approval_gate.lock().await {
            let mut auth = inner.auth.lock().expect("auth mutex poisoned");
            auth.reopen_pending_decision(claimed);
        }
        return Err(error);
    }
    {
        let _operation = inner.approval_gate.lock().await?;
        let now = proto::now_ms();
        let audit = {
            let mut auth = inner.auth.lock().expect("auth mutex poisoned");
            auth.record_audit(claimed.audit_record(now, &own_device, AuditDecision::Approved))
        };
        save_audit(inner, ctx, &audit)?;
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
    if request.is_empty() || request.len() > 128 || request.chars().any(char::is_control) {
        return Err(EngineError::InvalidRequest("invalid request id".into()));
    }
    let now = proto::now_ms();
    let backend_fp = backend_own_key_fp(inner);
    let pending_snapshot = {
        let mut auth = inner.auth.lock().expect("auth mutex poisoned");
        auth.sweep_pending(now);
        auth.pending_requests
            .get(request)
            .cloned()
            .ok_or_else(|| EngineError::NotFound("unknown approval request".into()))?
    };
    let (own_device, own_fp, local) = {
        let auth = inner.auth.lock().expect("auth mutex poisoned");
        let (device, fp) =
            validate_local_approver(inner, &auth, &pending_snapshot).or_else(|error| {
                if let Some(fp) = backend_fp.clone() {
                    let own = auth.own_device_id().unwrap_or_default();
                    let active = !auth.is_approver(&own)
                        || auth.is_active_approver_with_fingerprint(&own, &fp);
                    if pending_snapshot.approver_device == own
                        && !pending_snapshot.approver_key_fingerprint.is_empty()
                        && pending_snapshot.approver_key_fingerprint == fp
                        && active
                    {
                        return Ok((own, fp));
                    }
                }
                Err(error)
            })?;
        let local = pending_snapshot.listener_device == device;
        (device, fp, local)
    };
    let _ = own_fp;
    if local {
        let (pending, decision_now) = {
            let _operation = inner.approval_gate.lock().await?;
            let now = proto::now_ms();
            let (pending, audit) = {
                let mut auth = inner.auth.lock().expect("auth mutex poisoned");
                auth.sweep_pending(now);
                let pending = auth.claim_pending_decision(request, "denied", now)?;
                let audit = auth.record_audit(pending.audit_record(
                    now,
                    &own_device,
                    AuditDecision::Denied,
                ));
                (pending, audit)
            };
            save_audit(inner, ctx, &audit)?;
            drop(_operation);
            (pending, now)
        };
        if let Ok(message) = proto::enrollment_decision(
            EnrollmentKind::EnrollmentDenial,
            &pending.requester_device,
            &pending.request_id,
            pending.boot_generation,
            &pending.challenge,
            &pending.requester_device,
            &pending.requester_key,
            &pending.approver_device,
            decision_now,
        ) && let Err(error) = inner
            .backend
            .send_enrollment(&pending.requester_device, message)
            .await
        {
            tracing::debug!(%error, recipient=%pending.requester_device, "enrollment denial send failed");
        }
        return Ok(IpcResult::Denied {
            request: request.to_owned(),
        });
    }
    let (claimed, decision_now) = {
        let _operation = inner.approval_gate.lock().await?;
        let now = proto::now_ms();
        let mut auth = inner.auth.lock().expect("auth mutex poisoned");
        auth.sweep_pending(now);
        (auth.claim_pending_decision(request, "denied", now)?, now)
    };
    let message = proto::enrollment_decision(
        EnrollmentKind::EnrollmentDenial,
        &claimed.listener_device,
        &claimed.request_id,
        claimed.boot_generation,
        &claimed.challenge,
        &claimed.requester_device,
        &claimed.requester_key,
        &own_device,
        decision_now,
    )?;
    if let Err(error) = inner
        .backend
        .send_enrollment(&claimed.listener_device, message)
        .await
    {
        if let Ok(_operation) = inner.approval_gate.lock().await {
            let mut auth = inner.auth.lock().expect("auth mutex poisoned");
            auth.reopen_pending_decision(claimed);
        }
        return Err(error);
    }
    {
        let _operation = inner.approval_gate.lock().await?;
        let now = proto::now_ms();
        let audit = {
            let mut auth = inner.auth.lock().expect("auth mutex poisoned");
            auth.record_audit(claimed.audit_record(now, &own_device, AuditDecision::Denied))
        };
        save_audit(inner, ctx, &audit)?;
    }
    Ok(IpcResult::Denied {
        request: request.to_owned(),
    })
}

fn require_totp_enabled() -> Result<(), EngineError> {
    if totp::enabled() {
        Ok(())
    } else {
        Err(EngineError::Totp(TotpRuntimeError::Unsupported))
    }
}

fn load_totp_policies(ctx: &EngineContext) -> Result<ServicePolicyState, EngineError> {
    ctx.store.load_service_policies().map_err(|err| {
        if matches!(err, StoreError::UnsupportedPolicy) {
            EngineError::AuthUnsupported(
                "stored authorization policy uses an unsupported TOTP/unknown method".into(),
            )
        } else {
            EngineError::Storage(err)
        }
    })
}

fn update_auth_policy_record(inner: &Arc<EngineInner>, record: ServicePolicyRecord) {
    if let Ok(mut auth) = inner.auth.lock() {
        auth.install_policy_record(record);
    }
}

async fn audit_totp_action(
    inner: &Arc<EngineInner>,
    ctx: &EngineContext,
    action: &'static str,
    approved: bool,
) -> Result<(), EngineError> {
    let _operation = inner
        .approval_gate
        .lock()
        .await
        .map_err(|error| report_approval_failure(inner, error))?;
    let now = proto::now_ms();
    let mut log = match ctx.store.load_audit_log() {
        Ok(log) => log,
        Err(error) => {
            let detail = format!("failed to load enrollment audit log: {error}");
            let error = inner.approval_gate.fail(detail, Some(ctx.store.as_ref()));
            return Err(report_approval_failure(inner, error));
        }
    };
    let record = AuditRecord {
        timestamp_ms: now,
        actor_device: "local-admin".to_owned(),
        decision: if approved {
            AuditDecision::Approved
        } else {
            AuditDecision::Denied
        },
        request_id: None,
        challenge_id: None,
        requester_device: Some(format!("totp:{action}")),
        approver_device: None,
        listener_device: Some("local-owner".to_owned()),
        boot_generation: None,
    };
    log.push(record);
    save_audit(inner, ctx, &log)?;
    if let Ok(mut auth) = inner.auth.lock() {
        auth.audit_log = log;
    }
    Ok(())
}

async fn notify_totp_policy_changed(actor_tx: &mpsc::Sender<ActorMsg>, services: Vec<String>) {
    let services: Vec<mxcat_core::ServiceName> = services
        .into_iter()
        .filter_map(|service| mxcat_core::ServiceName::new(&service).ok())
        .collect();
    if services.is_empty() {
        return;
    }
    let (reply, reply_rx) = oneshot::channel();
    if actor_tx
        .send(ActorMsg::TotpPolicyChanged { services, reply })
        .await
        .is_ok()
    {
        let _ = reply_rx.await;
    }
}

/// Queue a policy-change notification immediately after a durable commit.
///
/// The detached task owns its actor sender and does not depend on the client
/// request future, audit gate, connection liveness or audit persistence.
fn queue_totp_policy_changed(actor_tx: &mpsc::Sender<ActorMsg>, services: Vec<String>) {
    let services: Vec<mxcat_core::ServiceName> = services
        .into_iter()
        .filter_map(|service| mxcat_core::ServiceName::new(&service).ok())
        .collect();
    if services.is_empty() {
        return;
    }
    let actor_tx = actor_tx.clone();
    tokio::spawn(async move {
        let (reply, reply_rx) = oneshot::channel();
        if actor_tx
            .send(ActorMsg::TotpPolicyChanged { services, reply })
            .await
            .is_ok()
        {
            let _ = reply_rx.await;
        }
    });
}

async fn totp_init(
    inner: &Arc<EngineInner>,
    ctx: &EngineContext,
    name: &str,
    issuer: Option<&str>,
    account: Option<&str>,
) -> Result<IpcResult, EngineError> {
    require_totp_enabled()?;
    let service = inner.ensure_totp(&ctx.paths);
    let result = service
        .init_begin(
            name,
            issuer,
            account,
            ctx.connection_id,
            inner.totp_now_mono_ms(),
        )
        .map_err(EngineError::Totp);
    audit_totp_action(inner, ctx, "init", result.is_ok()).await?;
    let started = result?;
    Ok(IpcResult::TotpEnrollmentStarted {
        enrollment_id: started.enrollment_id,
        nonce: started.nonce,
        name: started.name,
        expires_in_ms: started.expires_in_ms,
        warning: started.warning,
    })
}

async fn totp_init_cancel(
    inner: &Arc<EngineInner>,
    ctx: &EngineContext,
    enrollment_id: &str,
    nonce: &str,
) -> Result<IpcResult, EngineError> {
    require_totp_enabled()?;
    let service = inner.ensure_totp(&ctx.paths);
    service
        .init_cancel(enrollment_id, nonce, ctx.connection_id)
        .map_err(EngineError::Totp)?;
    Ok(IpcResult::TotpEnrollmentCancelled {
        enrollment_id: enrollment_id.to_owned(),
    })
}

async fn totp_init_confirm(
    inner: &Arc<EngineInner>,
    ctx: &EngineContext,
    enrollment_id: &str,
    nonce: &str,
    code: &SecretText,
) -> Result<IpcResult, EngineError> {
    require_totp_enabled()?;
    let service = inner.ensure_totp(&ctx.paths);
    let now_unix = inner.totp_now_unix_secs()?;
    let result = service
        .init_confirm(
            enrollment_id,
            nonce,
            ctx.connection_id,
            code,
            now_unix,
            inner.totp_now_mono_ms(),
        )
        .map_err(EngineError::Totp);
    audit_totp_action(inner, ctx, "init_confirm", result.is_ok()).await?;
    let profile = result?;
    Ok(IpcResult::TotpProfile {
        name: profile.name,
        generation: profile.generation,
        bound_services: profile.bound_services,
        state: profile.state,
    })
}

async fn totp_list(
    inner: &Arc<EngineInner>,
    ctx: &EngineContext,
) -> Result<IpcResult, EngineError> {
    require_totp_enabled()?;
    let policies = load_totp_policies(ctx)?;
    let service = inner.ensure_totp(&ctx.paths);
    let _ = inner.totp_observe_clock();
    let clock_jump_warning = inner.totp_clock_jump_warning();
    let summary = service.list(&policies, inner.totp_now_mono_ms());
    Ok(IpcResult::TotpList {
        vault_state: summary.vault_state,
        backend: summary.backend,
        installation_id: summary.installation_id,
        profiles: summary.profiles,
        bindings: summary.bindings,
        clock_jump_warning: clock_jump_warning.or(summary.clock_jump_warning),
    })
}

async fn totp_verify(
    inner: &Arc<EngineInner>,
    ctx: &EngineContext,
    name: &str,
    code: &SecretText,
) -> Result<IpcResult, EngineError> {
    require_totp_enabled()?;
    let service = inner.ensure_totp(&ctx.paths);
    let now_unix = inner.totp_now_unix_secs()?;
    let now_rate = inner.totp_now_rate_secs();
    let result = service
        .verify_local(name, code, now_unix, now_rate, inner.totp_now_mono_ms())
        .map_err(EngineError::Totp);
    audit_totp_action(inner, ctx, "verify", result.is_ok()).await?;
    result?;
    Ok(IpcResult::TotpVerified {
        name: name.to_owned(),
    })
}

#[allow(clippy::too_many_arguments)]
async fn totp_rotate_begin(
    inner: &Arc<EngineInner>,
    ctx: &EngineContext,
    name: &str,
    issuer: Option<&str>,
    account: Option<&str>,
    current_code: Option<&SecretText>,
    recovery: bool,
    confirm_recovery: bool,
    reauth: Option<&SecretText>,
) -> Result<IpcResult, EngineError> {
    require_totp_enabled()?;
    if recovery {
        if current_code.is_some() || !confirm_recovery {
            return Err(EngineError::InvalidRequest(
                "recovery requires explicit confirmation and no current code".into(),
            ));
        }
    } else if confirm_recovery {
        return Err(EngineError::InvalidRequest(
            "confirm_recovery is only valid for explicit recovery".into(),
        ));
    } else if current_code.is_none() {
        return Err(EngineError::InvalidRequest(
            "normal rotation requires the current authenticator code".into(),
        ));
    }
    let service = inner.ensure_totp(&ctx.paths);
    let now_unix = if recovery {
        1
    } else {
        inner.totp_now_unix_secs()?
    };
    let now_rate = inner.totp_now_rate_secs();
    let result = service
        .rotate_begin(
            name,
            issuer,
            account,
            current_code,
            recovery,
            confirm_recovery,
            reauth,
            ctx.connection_id,
            now_unix,
            now_rate,
            inner.totp_now_mono_ms(),
        )
        .map_err(EngineError::Totp);
    audit_totp_action(
        inner,
        ctx,
        if recovery {
            "recovery_begin"
        } else {
            "rotate_begin"
        },
        result.is_ok(),
    )
    .await?;
    let started = result?;
    Ok(IpcResult::TotpEnrollmentStarted {
        enrollment_id: started.enrollment_id,
        nonce: started.nonce,
        name: started.name,
        expires_in_ms: started.expires_in_ms,
        warning: started.warning,
    })
}

async fn totp_rotate_confirm(
    inner: &Arc<EngineInner>,
    actor_tx: &mpsc::Sender<ActorMsg>,
    ctx: &EngineContext,
    enrollment_id: &str,
    nonce: &str,
    code: &SecretText,
) -> Result<IpcResult, EngineError> {
    require_totp_enabled()?;
    let service = inner.ensure_totp(&ctx.paths);
    let now_unix = inner.totp_now_unix_secs()?;
    let result = {
        let _policy_guard = inner
            .totp_policy_lock
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        service
            .rotate_confirm(
                enrollment_id,
                nonce,
                ctx.connection_id,
                code,
                now_unix,
                inner.totp_now_mono_ms(),
            )
            .map_err(EngineError::Totp)
    };
    if let Ok(outcome) = &result {
        // Notify as soon as the new generation is committed, before audit
        // persistence or a client disconnect can cancel this request future.
        queue_totp_policy_changed(actor_tx, outcome.invalidated_services.clone());
    }
    audit_totp_action(inner, ctx, "rotate_confirm", result.is_ok()).await?;
    let outcome = result?;
    Ok(IpcResult::TotpRotated {
        name: outcome.name,
        generation: outcome.generation,
        invalidated_services: outcome.invalidated_services,
    })
}

async fn totp_remove(
    inner: &Arc<EngineInner>,
    ctx: &EngineContext,
    name: &str,
    code: &SecretText,
    confirmed: bool,
) -> Result<IpcResult, EngineError> {
    require_totp_enabled()?;
    let service = inner.ensure_totp(&ctx.paths);
    let now_mono = inner.totp_now_mono_ms();
    if !service
        .bound_services(name, now_mono)
        .map_err(EngineError::Totp)?
        .is_empty()
    {
        return Err(EngineError::Totp(TotpRuntimeError::Bound));
    }
    let now_unix = inner.totp_now_unix_secs()?;
    let now_rate = inner.totp_now_rate_secs();
    let result = service
        .remove(name, code, confirmed, now_unix, now_rate, now_mono)
        .map_err(EngineError::Totp);
    audit_totp_action(inner, ctx, "remove", result.is_ok()).await?;
    result?;
    Ok(IpcResult::TotpRemoved {
        name: name.to_owned(),
    })
}

async fn ensure_service_stopped(
    inner: &Arc<EngineInner>,
    actor_tx: &mpsc::Sender<ActorMsg>,
    service: &mxcat_core::ServiceName,
) -> Result<(), EngineError> {
    if inner.local_job_active(service.as_str()) {
        return Err(EngineError::InvalidRequest(
            "service is active; stop it before changing its TOTP binding".into(),
        ));
    }
    let (reply_tx, reply_rx) = oneshot::channel();
    actor_tx
        .send(ActorMsg::ServiceActive {
            service: service.clone(),
            reply: reply_tx,
        })
        .await
        .map_err(|_| EngineError::Daemon("engine actor stopped".into()))?;
    let active = reply_rx
        .await
        .map_err(|_| EngineError::Daemon("engine actor stopped".into()))?;
    if active {
        return Err(EngineError::InvalidRequest(
            "service is active; stop it before changing its TOTP binding".into(),
        ));
    }
    Ok(())
}

async fn totp_bind(
    inner: &Arc<EngineInner>,
    actor_tx: &mpsc::Sender<ActorMsg>,
    ctx: &EngineContext,
    service_name: &str,
    factor: &str,
    reauth: Option<&SecretText>,
) -> Result<IpcResult, EngineError> {
    require_totp_enabled()?;
    let service_name = mxcat_core::ServiceName::new(service_name).map_err(EngineError::Core)?;
    let service = inner.ensure_totp(&ctx.paths);
    let _lifecycle = inner.lifecycle_lock.lock().await;
    ensure_service_stopped(inner, actor_tx, &service_name).await?;
    service
        .reauthenticate_admin(reauth)
        .map_err(EngineError::Totp)?;
    let (approved, outcome) = {
        let _policy_guard = inner
            .totp_policy_lock
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let now_mono = inner.totp_now_mono_ms();
        let previous = service
            .binding_snapshot(&service_name, now_mono)
            .map_err(EngineError::Totp)?;
        match service.bind_factor(&service_name, factor, reauth, now_mono) {
            Err(error) => (false, Err(EngineError::Totp(error))),
            Ok((binding, policy_generation)) => {
                let record = ServicePolicyRecord {
                    schema_version: crate::store::STATE_SCHEMA_VERSION,
                    service: service_name.as_str().to_owned(),
                    required_method: TOTP_AUTH_METHOD.to_owned(),
                    require_verified_device: true,
                };
                if let Err(error) = ctx.store.save_service_policy(&record) {
                    let rollback = service.restore_service_binding(
                        &service_name,
                        previous,
                        inner.totp_now_mono_ms(),
                    );
                    let error = if let Err(rollback) = rollback {
                        tracing::error!(%rollback, "TOTP bind policy rollback failed");
                        EngineError::Totp(TotpRuntimeError::Storage)
                    } else {
                        EngineError::Storage(error)
                    };
                    (false, Err(error))
                } else {
                    update_auth_policy_record(inner, record.clone());
                    (true, Ok((binding, policy_generation)))
                }
            }
        }
    };
    drop(_lifecycle);
    if approved {
        // Reconcile listeners and close sessions as soon as the policy commit
        // is durable, independent of audit persistence or request liveness.
        notify_totp_policy_changed(actor_tx, vec![service_name.as_str().to_owned()]).await;
    }
    audit_totp_action(inner, ctx, "bind", approved).await?;
    let (binding, policy_generation) = outcome?;
    Ok(IpcResult::TotpBound {
        service: service_name.as_str().to_owned(),
        factor: binding.factor().as_str().to_owned(),
        factor_generation: binding.factor_generation().get(),
        policy_generation,
    })
}

async fn totp_unbind(
    inner: &Arc<EngineInner>,
    actor_tx: &mpsc::Sender<ActorMsg>,
    ctx: &EngineContext,
    service_name: &str,
    reauth: Option<&SecretText>,
    confirmed: bool,
) -> Result<IpcResult, EngineError> {
    require_totp_enabled()?;
    let service_name = mxcat_core::ServiceName::new(service_name).map_err(EngineError::Core)?;
    let service = inner.ensure_totp(&ctx.paths);
    let _lifecycle = inner.lifecycle_lock.lock().await;
    ensure_service_stopped(inner, actor_tx, &service_name).await?;
    service
        .reauthenticate_admin(reauth)
        .map_err(EngineError::Totp)?;
    let (approved, outcome) = {
        let _policy_guard = inner
            .totp_policy_lock
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let now_mono = inner.totp_now_mono_ms();
        let previous = service
            .binding_snapshot(&service_name, now_mono)
            .map_err(EngineError::Totp)?;
        if let Err(error) = service.unbind_service(&service_name, reauth, confirmed, now_mono) {
            (false, Err(EngineError::Totp(error)))
        } else {
            let record = AuthState::device_v1_policy(service_name.as_str());
            if let Err(error) = ctx.store.save_service_policy(&record) {
                let rollback = service.restore_service_binding(
                    &service_name,
                    previous,
                    inner.totp_now_mono_ms(),
                );
                let error = if let Err(rollback) = rollback {
                    tracing::error!(%rollback, "TOTP unbind policy rollback failed");
                    EngineError::Totp(TotpRuntimeError::Storage)
                } else {
                    EngineError::Storage(error)
                };
                (false, Err(error))
            } else {
                update_auth_policy_record(inner, record);
                (true, Ok(()))
            }
        }
    };
    drop(_lifecycle);
    if approved {
        // Reconcile listeners and close sessions as soon as the policy commit
        // is durable, independent of audit persistence or request liveness.
        notify_totp_policy_changed(actor_tx, vec![service_name.as_str().to_owned()]).await;
    }
    audit_totp_action(inner, ctx, "unbind", approved).await?;
    outcome?;
    Ok(IpcResult::TotpUnbound {
        service: service_name.as_str().to_owned(),
    })
}

async fn totp_respond(
    actor_tx: &mpsc::Sender<ActorMsg>,
    ctx: &EngineContext,
    job: &str,
    nonce: &str,
    code: &SecretText,
) -> Result<IpcResult, EngineError> {
    require_totp_enabled()?;
    let (reply_tx, reply_rx) = oneshot::channel();
    actor_tx
        .send(ActorMsg::TotpRespond {
            connection_id: ctx.connection_id,
            job: job.to_owned(),
            nonce: nonce.to_owned(),
            code: code.clone(),
            reply: reply_tx,
        })
        .await
        .map_err(|_| EngineError::Daemon("engine actor stopped".into()))?;
    reply_rx
        .await
        .map_err(|_| EngineError::Daemon("engine actor stopped".into()))??;
    Ok(IpcResult::TotpResponded {
        job: job.to_owned(),
    })
}

async fn lock_command(
    inner: &Arc<EngineInner>,
    actor_tx: &mpsc::Sender<ActorMsg>,
    ctx: &EngineContext,
) -> Result<IpcResult, EngineError> {
    // Fence all unlocked-store commands before acquiring any lifecycle,
    // credential or approval lock so an in-flight backend await either
    // finishes before Lock proceeds or starts later and observes STORE_LOCKED.
    let _operation = inner.operation_lock.write().await;
    let _lifecycle = inner.lifecycle_lock.lock().await;
    // Serialize with login start so a flow cannot be installed after Lock's
    // cancellation pass and resume while the store is locked.
    let _login_start = inner.login_start_lock.lock().await;
    // A locked profile must not keep a pending login flow that could resume
    // and install credentials while the store is locked.
    cancel_pending_login(inner).await;
    let (reply_tx, reply_rx) = oneshot::channel();
    actor_tx
        .send(ActorMsg::Logout { reply: reply_tx })
        .await
        .map_err(|_| EngineError::Daemon("engine actor stopped".into()))?;
    let _ = reply_rx.await;
    // Wait for any in-flight refresh to finish and persist rotated credentials
    // before dropping the store key. New refresh callers queue behind this
    // exclusive gate and then observe the locked store.
    let _refresh_gate = inner.refresh_gate.write().await;
    {
        // Lock order: operation_lock -> lifecycle_lock -> login_start_lock ->
        // refresh_gate -> session_restore_lock -> credential_lock ->
        // totp_policy_lock -> store/TOTP inner locks. Holding
        // session_restore_lock serializes store.lock() with refresh
        // persistence and restore installation, and holding credential_lock
        // across both key-store changes makes store lock and TOTP key drop one
        // atomic transition with respect to unlock. Temporary unlock/relock
        // guards hold refresh_gate exclusively from before store.unlock until
        // after store.lock, so refresh and Lock cannot interleave with them.
        let _restore = inner.session_restore_lock.lock().await;
        let _credential = inner.credential_lock.lock().await;
        let _policy_guard = inner
            .totp_policy_lock
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        ctx.store.lock();
        if crate::totp::enabled() {
            inner.ensure_totp(&ctx.paths).lock();
        }
        if ctx.store.is_locked() && !inner.auth_refresh_status().is_terminal() {
            inner.set_auth_refresh_status(super::auth_refresh::AuthRefreshStatus::Locked);
        }
    }
    Ok(IpcResult::Locked)
}

/// Apply one restored service policy record through the store.
pub fn persist_listener_policy(
    store: &dyn crate::store::StateStore,
    service: &str,
) -> Result<(), EngineError> {
    let state = store
        .load_service_policies()
        .map_err(EngineError::Storage)?;
    if let Some(existing) = state
        .policies
        .iter()
        .find(|record| record.service == service)
        && existing.is_totp()
    {
        return Err(EngineError::AuthUnsupported(
            "stored authorization policy requires TOTP; refusing device-v1 downgrade".into(),
        ));
    }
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
    state.audit_log.validate().map_err(EngineError::Storage)?;
    state
        .device_trust
        .validate()
        .map_err(EngineError::Storage)?;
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
