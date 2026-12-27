// SPDX-FileCopyrightText: 2026 mxcat contributors
// SPDX-License-Identifier: MPL-2.0

//! Automatic OAuth access-token refresh scheduling.
//!
//! One background task per live engine wakes from an injected timer, compares
//! the injected wall clock with the modeled credential deadline, and refreshes
//! through the single-owner credential primitive. The modeled deadline is a
//! scheduling hint, never a hard logout: once it passes the scheduler attempts
//! a refresh first and only fails closed after a terminal server/auth result,
//! a missing refresh token, an identity mismatch, or a persistence failure.
//! Transient failures keep stored credentials and retry with bounded
//! exponential backoff. Unlock, startup restore and fresh login reset stale
//! status and wake the scheduler so a pending refresh is attempted even after
//! the daemon previously exited while idle. No shared lock is held across the
//! SDK/backend await: coordination uses an owner token, credential epoch and a
//! watch channel that shares the owner result or wakes waiters after logout,
//! fail-closed handling or a new login. Refreshed credentials are persisted
//! only if the observed credential generation is still current; tokens are
//! never logged or included in status/diagnostic text.

use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

use mxcat_matrix::refresh::{
    RefreshAction, RefreshDeadline, RefreshPolicy, decide_refresh, refresh_deadline, retry_delay_ms,
};
use sha2::{Digest, Sha256};
use tokio_util::sync::CancellationToken;

use super::backend::{InstalledSession, RefreshOutcome};
use super::state::AuthState;
use super::{EngineError, EngineInner};
use crate::store::{StateStore, StoredCredentials};

/// Automatic refresh policy type shared with the Matrix adapter policy module.
pub type AuthRefreshPolicy = RefreshPolicy;

pub use mxcat_matrix::refresh::{
    DEFAULT_OAUTH_ACCESS_TOKEN_LIFETIME_MS, DEFAULT_OAUTH_REFRESH_MARGIN_MS,
    DEFAULT_OAUTH_REFRESH_RETRY_MS, MAX_OAUTH_REFRESH_RETRY_MS, MAX_OAUTH_REFRESH_WAIT_MS,
};

/// Timer boundary for deterministic scheduler tests.
pub trait AuthRefreshTimer: Send + Sync {
    /// Wait up to `delay` for the next scheduling decision.
    fn wait<'a>(&'a self, delay: Duration) -> Pin<Box<dyn Future<Output = ()> + Send + 'a>>;
}

/// Production timer backed by the Tokio clock.
#[derive(Debug, Default)]
pub struct TokioAuthRefreshTimer;

impl AuthRefreshTimer for TokioAuthRefreshTimer {
    fn wait<'a>(&'a self, delay: Duration) -> Pin<Box<dyn Future<Output = ()> + Send + 'a>> {
        Box::pin(async move {
            tokio::time::sleep(delay).await;
        })
    }
}

/// Safe, secret-free automatic refresh state exposed to diagnostics/tests.
#[derive(Clone, Debug, PartialEq, Eq, Default)]
pub enum AuthRefreshStatus {
    /// No scheduled session is active.
    #[default]
    Idle,
    /// The profile store is locked; automatic refresh is paused.
    Locked,
    /// A pre-expiry refresh is scheduled.
    Scheduled {
        /// Timestamp when refresh should start.
        refresh_at_ms: u64,
        /// Modeled access-token expiry.
        expires_at_ms: u64,
    },
    /// A refresh is currently in flight.
    Refreshing {
        /// Modeled access-token expiry.
        expires_at_ms: u64,
    },
    /// A refresh succeeded and the next deadline is scheduled.
    Healthy {
        /// Completion timestamp of the last successful refresh.
        refreshed_at_ms: u64,
        /// Next scheduled refresh timestamp.
        refresh_at_ms: u64,
        /// Modeled access-token expiry.
        expires_at_ms: u64,
    },
    /// A transient refresh failure is waiting for a bounded retry.
    Retrying {
        /// Next retry timestamp.
        retry_at_ms: u64,
        /// Modeled access-token expiry.
        expires_at_ms: u64,
        /// Consecutive failure count.
        attempts: u32,
    },
    /// The backend reported terminal revocation or identity mismatch.
    Revoked {
        /// Timestamp when fail-closed handling ran.
        at_ms: u64,
    },
    /// Automatic refresh failed closed for another safe reason.
    FailedClosed {
        /// Timestamp when fail-closed handling ran.
        at_ms: u64,
        /// Fixed non-secret diagnostic category.
        reason: String,
    },
}

impl AuthRefreshStatus {
    /// Whether this status is a terminal fail-closed state.
    #[must_use]
    pub fn is_terminal(&self) -> bool {
        matches!(self, Self::Revoked { .. } | Self::FailedClosed { .. })
    }

    /// Doctor check pass flag and safe detail text.
    #[must_use]
    pub fn doctor_check(&self) -> (bool, String) {
        match self {
            Self::Idle => (true, "automatic refresh idle".to_owned()),
            Self::Locked => (true, "store locked; automatic refresh paused".to_owned()),
            Self::Scheduled { .. } => {
                (true, "automatic refresh scheduled before expiry".to_owned())
            }
            Self::Refreshing { .. } => (true, "automatic refresh in progress".to_owned()),
            Self::Healthy { .. } => (
                true,
                "last automatic refresh succeeded; next refresh scheduled".to_owned(),
            ),
            Self::Retrying { attempts, .. } => (
                false,
                format!("automatic refresh failed; retry scheduled after {attempts} attempts"),
            ),
            Self::Revoked { .. } => (false, "session revoked; login required".to_owned()),
            Self::FailedClosed { reason, .. } => {
                (false, format!("automatic refresh failed closed: {reason}"))
            }
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct CredentialFingerprint {
    saved_at_ms: u64,
    token_digest: [u8; 32],
}

pub(crate) fn credential_fingerprint(credentials: &StoredCredentials) -> CredentialFingerprint {
    let mut hasher = Sha256::new();
    hasher.update(credentials.access_token.expose().as_bytes());
    let token_digest: [u8; 32] = hasher.finalize().into();
    CredentialFingerprint {
        saved_at_ms: credentials.saved_at_ms,
        token_digest,
    }
}

/// Credential generation observed before a refresh backend call.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct RefreshSnapshot {
    epoch: u64,
    fingerprint: CredentialFingerprint,
}

impl RefreshSnapshot {
    fn new(epoch: u64, credentials: &StoredCredentials) -> Self {
        Self {
            epoch,
            fingerprint: credential_fingerprint(credentials),
        }
    }
}

/// Completion or revocation notification shared with refresh waiters.
#[derive(Clone, Debug)]
pub(crate) struct RefreshNotice {
    kind: RefreshNoticeKind,
}

#[derive(Clone, Debug)]
pub(crate) enum RefreshNoticeKind {
    Completed {
        snapshot: RefreshSnapshot,
        result: Option<Box<Result<StoredCredentials, EngineError>>>,
    },
    Invalidated,
}

/// Single-owner refresh coordination state. The owner token lets logout,
/// fail-closed handling and new logins revoke an in-flight owner so a stale
/// result can never overwrite the newer credential generation.
#[derive(Default)]
pub(crate) struct RefreshCoordinator {
    in_flight: Option<u64>,
    next_token: u64,
    waiters: usize,
}

/// Registration guard for a caller waiting on the in-flight refresh owner.
/// Counts the caller until the wait branch completes so tests can prove every
/// participant is queued behind the owner before releasing a backend gate.
struct RefreshWaiter<'a> {
    inner: &'a EngineInner,
    notice_rx: tokio::sync::watch::Receiver<Option<RefreshNotice>>,
}

impl Drop for RefreshWaiter<'_> {
    fn drop(&mut self) {
        let mut coordinator = self
            .inner
            .refresh_coordinator
            .lock()
            .expect("refresh coordinator mutex poisoned");
        coordinator.waiters = coordinator.waiters.saturating_sub(1);
        drop(coordinator);
        self.inner.refresh_waiter_notify.notify_waiters();
    }
}

enum SnapshotCheck {
    Current,
    Superseded(Option<StoredCredentials>),
}

fn check_refresh_snapshot_locked(auth: &AuthState, observed: RefreshSnapshot) -> SnapshotCheck {
    let current_matches = auth.credentials_epoch == observed.epoch
        && auth.credentials.as_ref().map(credential_fingerprint) == Some(observed.fingerprint);
    if current_matches {
        SnapshotCheck::Current
    } else {
        SnapshotCheck::Superseded(auth.credentials.clone())
    }
}

fn superseded_result(current: Option<StoredCredentials>) -> Result<StoredCredentials, EngineError> {
    match current {
        Some(credentials) => Ok(credentials),
        None => Err(EngineError::LoginRequired(
            "session state changed during refresh; login required".into(),
        )),
    }
}

enum FailClosedOutcome {
    Applied {
        deletion_error: Option<EngineError>,
        session: Option<InstalledSession>,
    },
    Superseded(Option<StoredCredentials>),
}

enum PersistOutcome {
    Installed(StoredCredentials),
    Locked,
    Superseded(Option<StoredCredentials>),
    BackendChanged,
    Failed(crate::store::StoreError),
}

#[derive(Default)]
struct RefreshTracker {
    snapshot: Option<RefreshSnapshot>,
    deadline: Option<RefreshDeadline>,
    attempts: u32,
    retry_at_ms: Option<u64>,
}

impl RefreshTracker {
    fn clear(&mut self) {
        self.snapshot = None;
        self.deadline = None;
        self.attempts = 0;
        self.retry_at_ms = None;
    }
}

struct RefreshOwnerGuard<'a> {
    inner: &'a EngineInner,
    token: u64,
    snapshot: RefreshSnapshot,
    finished: bool,
}

impl RefreshOwnerGuard<'_> {
    fn finish(mut self, result: Result<StoredCredentials, EngineError>) {
        self.finished = true;
        self.inner
            .publish_refresh_completion(self.token, self.snapshot, Some(result));
    }
}

impl Drop for RefreshOwnerGuard<'_> {
    fn drop(&mut self) {
        if self.finished {
            return;
        }
        self.inner
            .publish_refresh_completion(self.token, self.snapshot, None);
    }
}

impl EngineInner {
    /// Snapshot the safe automatic-refresh status.
    #[must_use]
    pub fn auth_refresh_status(&self) -> AuthRefreshStatus {
        self.auth_refresh_status.borrow().clone()
    }

    /// Subscribe to automatic-refresh status transitions.
    #[must_use]
    pub fn subscribe_auth_refresh_status(&self) -> tokio::sync::watch::Receiver<AuthRefreshStatus> {
        self.auth_refresh_status.subscribe()
    }

    pub(crate) fn set_auth_refresh_status(&self, status: AuthRefreshStatus) {
        self.auth_refresh_status.send_replace(status);
    }

    /// Reset stale terminal/retry refresh status and wake the scheduler after
    /// a fresh login, unlock or restore installs credentials.
    ///
    /// Callers hold `credential_lock` so a concurrent logout or fail-closed
    /// transition cannot interleave between the credential install and this
    /// reset. The watch update and wakeup permit are both synchronous and do
    /// not await while the lock is held.
    pub(crate) fn reset_refresh_status_after_credentials_installed(&self) {
        self.auth_refresh_status
            .send_replace(AuthRefreshStatus::Idle);
        self.refresh_wakeup.notify_one();
    }

    /// Discard a failed or rejected exact backend session without disturbing a
    /// newer live session that another operation may have installed. When no
    /// exact session binding is known, leave the backend untouched rather than
    /// tearing down an unrelated live session.
    pub(crate) async fn discard_backend_session(&self, session: Option<&InstalledSession>) {
        if let Some(session) = session {
            let _ = self.backend.discard_session(session).await;
        }
    }

    /// Fill a missing modeled access-token expiry from the configured lifetime.
    pub(crate) fn stamp_credentials_expiry(
        &self,
        credentials: &mut StoredCredentials,
        now_ms: u64,
    ) {
        if credentials.access_token_expires_at_ms.is_none() {
            credentials.access_token_expires_at_ms =
                Some(now_ms.saturating_add(self.refresh_policy.effective_lifetime_ms()));
        }
    }

    /// Revoke any in-flight refresh owner and wake waiters. Called under the
    /// auth lock whenever credentials are cleared or replaced outside the
    /// refresh path so a stale owner cannot publish a result or clear a newer
    /// owner's in-flight slot.
    pub(crate) fn revoke_refresh_owner(&self) {
        let mut coordinator = self
            .refresh_coordinator
            .lock()
            .expect("refresh coordinator mutex poisoned");
        coordinator.in_flight = None;
        self.refresh_notice.send_replace(Some(RefreshNotice {
            kind: RefreshNoticeKind::Invalidated,
        }));
    }

    fn publish_refresh_completion(
        &self,
        token: u64,
        snapshot: RefreshSnapshot,
        result: Option<Result<StoredCredentials, EngineError>>,
    ) {
        let mut coordinator = self
            .refresh_coordinator
            .lock()
            .expect("refresh coordinator mutex poisoned");
        if coordinator.in_flight != Some(token) {
            return;
        }
        coordinator.in_flight = None;
        self.refresh_notice.send_replace(Some(RefreshNotice {
            kind: RefreshNoticeKind::Completed {
                snapshot,
                result: result.map(Box::new),
            },
        }));
    }

    fn try_acquire_refresh_owner(
        &self,
        snapshot: RefreshSnapshot,
    ) -> Result<RefreshOwnerGuard<'_>, RefreshWaiter<'_>> {
        let mut coordinator = self
            .refresh_coordinator
            .lock()
            .expect("refresh coordinator mutex poisoned");
        if coordinator.in_flight.is_some() {
            // Subscribe to the notice channel while holding the coordinator
            // lock so an owner completion cannot be missed between observing
            // `in_flight` and registering for the wakeup.
            let waiter = RefreshWaiter {
                inner: self,
                notice_rx: self.refresh_notice.subscribe(),
            };
            coordinator.waiters += 1;
            drop(coordinator);
            self.refresh_waiter_notify.notify_waiters();
            return Err(waiter);
        }
        coordinator.next_token = coordinator.next_token.wrapping_add(1);
        let token = coordinator.next_token;
        coordinator.in_flight = Some(token);
        Ok(RefreshOwnerGuard {
            inner: self,
            token,
            snapshot,
            finished: false,
        })
    }

    /// Number of callers currently registered as waiters on an in-flight
    /// refresh owner.
    pub(crate) fn refresh_waiters(&self) -> usize {
        self.refresh_coordinator
            .lock()
            .expect("refresh coordinator mutex poisoned")
            .waiters
    }

    /// Wait until at least `minimum` callers are registered as refresh waiters.
    pub(crate) async fn wait_until_refresh_waiters(
        &self,
        minimum: usize,
        timeout: Duration,
    ) -> bool {
        let deadline = tokio::time::Instant::now() + timeout;
        loop {
            let notified = self.refresh_waiter_notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            if self.refresh_waiters() >= minimum {
                return true;
            }
            if tokio::time::timeout_at(deadline, notified).await.is_err() {
                return self.refresh_waiters() >= minimum;
            }
        }
    }

    fn credentials_snapshot(&self) -> Result<Option<StoredCredentials>, EngineError> {
        let auth = self.auth.lock().expect("auth mutex poisoned");
        Ok(auth.credentials.clone())
    }

    fn credentials_snapshot_with_epoch(
        &self,
    ) -> Result<Option<(StoredCredentials, u64)>, EngineError> {
        let auth = self.auth.lock().expect("auth mutex poisoned");
        Ok(auth
            .credentials
            .clone()
            .map(|credentials| (credentials, auth.credentials_epoch)))
    }

    fn check_refresh_superseded(
        &self,
        observed: RefreshSnapshot,
    ) -> Result<Option<Result<StoredCredentials, EngineError>>, EngineError> {
        let auth = self.auth.lock().expect("auth mutex poisoned");
        match check_refresh_snapshot_locked(&auth, observed) {
            SnapshotCheck::Current => Ok(None),
            SnapshotCheck::Superseded(current) => Ok(Some(superseded_result(current))),
        }
    }

    /// Atomically clear auth credentials, delete stored credentials and revoke
    /// any refresh owner. When `expected` is supplied the transition applies
    /// only if the observed credential generation is still current. The
    /// credential operation lock is held across the auth clear and the
    /// deletion/marker write so a concurrent fresh login cannot interleave.
    async fn apply_fail_closed_locked(
        &self,
        store: Option<&Arc<dyn StateStore>>,
        expected: Option<RefreshSnapshot>,
        status: AuthRefreshStatus,
    ) -> FailClosedOutcome {
        let _credential = self.credential_lock.lock().await;
        let cleared_fingerprint;
        let cleared_session;
        {
            let mut auth = self.auth.lock().expect("auth mutex poisoned");
            if let Some(expected) = expected
                && let SnapshotCheck::Superseded(current) =
                    check_refresh_snapshot_locked(&auth, expected)
            {
                return FailClosedOutcome::Superseded(current);
            }
            if let Some(store) = store
                && let Ok(Some(stored)) = store.load_credentials()
            {
                let stored_fingerprint = credential_fingerprint(&stored);
                let auth_matches = auth
                    .credentials
                    .as_ref()
                    .map(credential_fingerprint)
                    .is_some_and(|fingerprint| fingerprint == stored_fingerprint);
                if !auth_matches {
                    return FailClosedOutcome::Superseded(Some(stored));
                }
            }
            cleared_fingerprint = auth.credentials.as_ref().map(credential_fingerprint);
            cleared_session = match (&auth.own_identity, auth.own_session_generation) {
                (Some(identity), Some(generation)) => Some(InstalledSession {
                    identity: identity.clone(),
                    generation,
                }),
                _ => None,
            };
            auth.credentials = None;
            auth.own_identity = None;
            auth.own_session_generation = None;
            auth.bump_credentials_epoch();
            self.revoke_refresh_owner();
        }
        let deletion_error = store.and_then(|store| {
            self.delete_credentials_fail_closed(
                store.as_ref(),
                cleared_fingerprint,
                super::LockedDeletionPolicy::Delete,
            )
            .err()
        });
        let status = if deletion_error.is_some() {
            AuthRefreshStatus::FailedClosed {
                at_ms: self.now_ms(),
                reason: "credential deletion failed".to_owned(),
            }
        } else {
            status
        };
        // Publish the terminal status while still holding the credential
        // operation lock so a fresh login that acquires the lock next cannot
        // be overwritten with a stale failure state.
        self.set_auth_refresh_status(status);
        drop(_credential);
        // Match logout cleanup: active actor jobs, sessions, listeners and
        // core admissions must not outlive the cleared credentials.
        self.cleanup_actor_after_session_clear().await;
        FailClosedOutcome::Applied {
            deletion_error,
            session: cleared_session,
        }
    }

    async fn fail_refresh_closed(
        &self,
        store: &Arc<dyn StateStore>,
        observed: RefreshSnapshot,
        status: AuthRefreshStatus,
        log_event: &'static str,
        error: EngineError,
    ) -> Result<StoredCredentials, EngineError> {
        match self
            .apply_fail_closed_locked(Some(store), Some(observed), status)
            .await
        {
            FailClosedOutcome::Superseded(current) => superseded_result(current),
            FailClosedOutcome::Applied {
                deletion_error,
                session,
            } => {
                tracing::warn!(event = log_event, "automatic OAuth refresh failed closed");
                self.discard_backend_session(session.as_ref()).await;
                Err(deletion_error.unwrap_or(error))
            }
        }
    }

    async fn handle_refresh_backend_error(
        &self,
        store: &Arc<dyn StateStore>,
        observed: RefreshSnapshot,
        error: EngineError,
    ) -> Result<StoredCredentials, EngineError> {
        match error {
            EngineError::LoginRequired(message) => {
                let at_ms = self.now_ms();
                self.fail_refresh_closed(
                    store,
                    observed,
                    AuthRefreshStatus::Revoked { at_ms },
                    "session_revoked",
                    EngineError::LoginRequired(message),
                )
                .await
            }
            EngineError::LoginAccountMismatch(message) => {
                let at_ms = self.now_ms();
                self.fail_refresh_closed(
                    store,
                    observed,
                    AuthRefreshStatus::FailedClosed {
                        at_ms,
                        reason: "refreshed session changed account or device".to_owned(),
                    },
                    "refresh_identity_mismatch",
                    EngineError::LoginAccountMismatch(message),
                )
                .await
            }
            EngineError::Storage(error) => {
                let at_ms = self.now_ms();
                self.fail_refresh_closed(
                    store,
                    observed,
                    AuthRefreshStatus::FailedClosed {
                        at_ms,
                        reason: "refreshed credentials could not be persisted".to_owned(),
                    },
                    "refresh_persistence_failed",
                    EngineError::Storage(error),
                )
                .await
            }
            other => Err(other),
        }
    }

    /// Single-owner refresh primitive with no lock held across the backend await.
    ///
    /// Concurrent callers that observed the same credential generation wait for
    /// the owner to finish and then return the shared success or failure result
    /// without a second backend call. Logout, fail-closed handling and new
    /// logins bump the credential epoch and revoke the owner; a refresh result
    /// whose observed generation is no longer current is discarded instead of
    /// being persisted or overwriting newer state.
    pub(crate) async fn refresh_session_with_store(
        &self,
        store: &Arc<dyn StateStore>,
    ) -> Result<StoredCredentials, EngineError> {
        self.refresh_session_with_store_inner(store, None).await
    }

    /// Scheduler-initiated refresh. When another refresh installs a newer
    /// credential generation between the scheduler's due decision and this
    /// caller acquiring ownership, re-check the new deadline and skip a
    /// redundant backend call if the new credentials are not due yet.
    async fn refresh_session_with_store_scheduled(
        &self,
        store: &Arc<dyn StateStore>,
        expected: RefreshSnapshot,
        policy: RefreshPolicy,
    ) -> Result<StoredCredentials, EngineError> {
        self.refresh_session_with_store_inner(store, Some((expected, policy)))
            .await
    }

    async fn refresh_session_with_store_inner(
        &self,
        store: &Arc<dyn StateStore>,
        scheduled: Option<(RefreshSnapshot, RefreshPolicy)>,
    ) -> Result<StoredCredentials, EngineError> {
        if store.is_locked() {
            return Err(EngineError::StoreLocked(
                "profile store is locked; passphrase required".into(),
            ));
        }
        // Hold the shared refresh gate across the backend call and persistence
        // so Lock cannot drop the store key and temporary unlock/relock guards
        // cannot relock the store until rotated credentials are written to
        // disk. Lock order: refresh_gate -> session_restore_lock ->
        // credential_lock.
        let _refresh_gate = self.refresh_gate.read().await;
        if store.is_locked() {
            return Err(EngineError::StoreLocked(
                "profile store is locked; passphrase required".into(),
            ));
        }
        let initial = self
            .credentials_snapshot_with_epoch()?
            .ok_or_else(|| EngineError::LoginRequired("Matrix login is required".into()))?;
        let observed = RefreshSnapshot::new(initial.1, &initial.0);
        loop {
            match self.try_acquire_refresh_owner(observed) {
                Err(mut waiter) => {
                    if waiter.notice_rx.changed().await.is_err() {
                        return Err(EngineError::Daemon(
                            "refresh coordinator stopped unexpectedly".into(),
                        ));
                    }
                    let notice = waiter.notice_rx.borrow_and_update().clone();
                    if let Some(RefreshNotice { kind }) = notice {
                        match kind {
                            RefreshNoticeKind::Completed { snapshot, result } => {
                                if snapshot == observed
                                    && let Some(result) = result
                                {
                                    return *result;
                                }
                            }
                            RefreshNoticeKind::Invalidated => {}
                        }
                    }
                    drop(waiter);
                    match self.credentials_snapshot_with_epoch()? {
                        Some((credentials, epoch)) => {
                            if RefreshSnapshot::new(epoch, &credentials) != observed {
                                return Ok(credentials);
                            }
                        }
                        None => {
                            return Err(EngineError::LoginRequired(
                                "Matrix login is required".into(),
                            ));
                        }
                    }
                }
                Ok(guard) => {
                    let Some((current, epoch)) = self.credentials_snapshot_with_epoch()? else {
                        let error = EngineError::LoginRequired("Matrix login is required".into());
                        guard.finish(Err(error.clone()));
                        return Err(error);
                    };
                    if RefreshSnapshot::new(epoch, &current) != observed {
                        let result = Ok(current);
                        guard.finish(result.clone());
                        return result;
                    }
                    if let Some((expected, policy)) = scheduled
                        && observed != expected
                    {
                        let now = self.now_ms();
                        let deadline = refresh_deadline(
                            current.saved_at_ms,
                            current.access_token_expires_at_ms,
                            now,
                            policy,
                        );
                        if matches!(
                            decide_refresh(now, deadline, None),
                            RefreshAction::Wait { .. }
                        ) {
                            // A concurrent refresh installed newer credentials
                            // after the scheduler decided to refresh. Drop the
                            // owner without a result so waiting explicit callers
                            // retry, and skip the redundant backend call.
                            drop(guard);
                            return Ok(current);
                        }
                    }
                    let result = self.perform_refresh(store, current, observed).await;
                    guard.finish(result.clone());
                    return result;
                }
            }
        }
    }

    async fn perform_refresh(
        &self,
        store: &Arc<dyn StateStore>,
        current: StoredCredentials,
        observed: RefreshSnapshot,
    ) -> Result<StoredCredentials, EngineError> {
        let now = self.now_ms();
        let outcome = match self.backend.refresh_session(now).await {
            Ok(outcome) => outcome,
            Err(error) => {
                if let Some(result) = self.check_refresh_superseded(observed)? {
                    return result;
                }
                return self
                    .handle_refresh_backend_error(store, observed, error)
                    .await;
            }
        };
        match outcome {
            RefreshOutcome::Refreshed {
                confirmation,
                mut credentials,
            } => {
                let matches = !confirmation.is_guest
                    && confirmation.user_id == current.user_id
                    && confirmation.device_id == current.device_id
                    && credentials.user_id == current.user_id
                    && credentials.device_id == current.device_id
                    && super::homeserver_urls_equal(&credentials.homeserver, &current.homeserver)
                    && credentials.has_oauth_session();
                if !matches {
                    return self
                        .fail_refresh_closed(
                            store,
                            observed,
                            AuthRefreshStatus::FailedClosed {
                                at_ms: self.now_ms(),
                                reason: "refreshed session changed account or device, homeserver, OAuth session or guest status".to_owned(),
                            },
                            "refresh_identity_mismatch",
                            EngineError::LoginAccountMismatch(
                                "session refresh changed account, device, homeserver, OAuth session or guest status; login required".into(),
                            ),
                        )
                        .await;
                }
                let completed_at = self.now_ms();
                self.stamp_credentials_expiry(&mut credentials, completed_at);
                if let Err(error) = credentials.validate() {
                    return self
                        .fail_refresh_closed(
                            store,
                            observed,
                            AuthRefreshStatus::FailedClosed {
                                at_ms: completed_at,
                                reason: "refreshed credentials could not be persisted".to_owned(),
                            },
                            "refresh_persistence_failed",
                            EngineError::Storage(error),
                        )
                        .await;
                }
                let persist = self
                    .persist_refreshed_credentials(store, observed, credentials)
                    .await;
                match persist {
                    PersistOutcome::Installed(credentials) => Ok(credentials),
                    PersistOutcome::Locked => Err(self.locked_refresh_error()),
                    PersistOutcome::Superseded(current) => superseded_result(current),
                    PersistOutcome::BackendChanged => {
                        self.fail_refresh_closed(
                            store,
                            observed,
                            AuthRefreshStatus::FailedClosed {
                                at_ms: completed_at,
                                reason: "backend session changed during refresh".to_owned(),
                            },
                            "refresh_session_changed",
                            EngineError::LoginRequired(
                                "session changed during refresh; login required".into(),
                            ),
                        )
                        .await
                    }
                    PersistOutcome::Failed(error) => {
                        self.fail_refresh_closed(
                            store,
                            observed,
                            AuthRefreshStatus::FailedClosed {
                                at_ms: completed_at,
                                reason: "refreshed credentials could not be persisted".to_owned(),
                            },
                            "refresh_persistence_failed",
                            EngineError::Storage(error),
                        )
                        .await
                    }
                }
            }
            RefreshOutcome::RotatedUnconfirmed {
                mut credentials,
                message,
            } => {
                let matches = credentials.user_id == current.user_id
                    && credentials.device_id == current.device_id
                    && super::homeserver_urls_equal(&credentials.homeserver, &current.homeserver)
                    && credentials.has_oauth_session();
                if !matches {
                    return self
                        .fail_refresh_closed(
                            store,
                            observed,
                            AuthRefreshStatus::FailedClosed {
                                at_ms: self.now_ms(),
                                reason: "refreshed session changed account or device, homeserver or OAuth session".to_owned(),
                            },
                            "refresh_identity_mismatch",
                            EngineError::LoginAccountMismatch(
                                "session refresh changed account, device, homeserver or OAuth session; login required".into(),
                            ),
                        )
                        .await;
                }
                let completed_at = self.now_ms();
                self.stamp_credentials_expiry(&mut credentials, completed_at);
                if let Err(error) = credentials.validate() {
                    return self
                        .fail_refresh_closed(
                            store,
                            observed,
                            AuthRefreshStatus::FailedClosed {
                                at_ms: completed_at,
                                reason: "refreshed credentials could not be persisted".to_owned(),
                            },
                            "refresh_persistence_failed",
                            EngineError::Storage(error),
                        )
                        .await;
                }
                let persist = self
                    .persist_refreshed_credentials(store, observed, credentials)
                    .await;
                match persist {
                    PersistOutcome::Installed(_) => Err(EngineError::Backend(message)),
                    PersistOutcome::Locked => Err(self.locked_refresh_error()),
                    PersistOutcome::Superseded(current) => superseded_result(current),
                    PersistOutcome::BackendChanged => {
                        self.fail_refresh_closed(
                            store,
                            observed,
                            AuthRefreshStatus::FailedClosed {
                                at_ms: completed_at,
                                reason: "backend session changed during refresh".to_owned(),
                            },
                            "refresh_session_changed",
                            EngineError::LoginRequired(
                                "session changed during refresh; login required".into(),
                            ),
                        )
                        .await
                    }
                    PersistOutcome::Failed(error) => {
                        self.fail_refresh_closed(
                            store,
                            observed,
                            AuthRefreshStatus::FailedClosed {
                                at_ms: completed_at,
                                reason: "refreshed credentials could not be persisted".to_owned(),
                            },
                            "refresh_persistence_failed",
                            EngineError::Storage(error),
                        )
                        .await
                    }
                }
            }
            RefreshOutcome::Terminal { message } => {
                let at_ms = self.now_ms();
                if message.contains("missing refresh token") {
                    self.fail_refresh_closed(
                        store,
                        observed,
                        AuthRefreshStatus::FailedClosed {
                            at_ms,
                            reason: "refresh token missing; login required".to_owned(),
                        },
                        "refresh_token_missing",
                        EngineError::LoginRequired("refresh token missing; login required".into()),
                    )
                    .await
                } else {
                    self.fail_refresh_closed(
                        store,
                        observed,
                        AuthRefreshStatus::Revoked { at_ms },
                        "session_revoked",
                        EngineError::LoginRequired(format!(
                            "terminal session revocation: {message}; run mxcat login"
                        )),
                    )
                    .await
                }
            }
            RefreshOutcome::Transient { message } => {
                if let Some(result) = self.check_refresh_superseded(observed)? {
                    return result;
                }
                Err(EngineError::Network(message))
            }
        }
    }

    async fn persist_refreshed_credentials(
        &self,
        store: &Arc<dyn StateStore>,
        observed: RefreshSnapshot,
        credentials: StoredCredentials,
    ) -> PersistOutcome {
        // Serialize refresh persistence with speculative restore
        // installation and acceptance. Unlock/restore holds
        // `session_restore_lock` across the backend restore await,
        // so refresh cannot install new credentials while a restore
        // is about to replace or be judged against the live
        // generation. Lock order is session_restore_lock ->
        // credential_lock; the restore paths take credential_lock
        // only after this lock, so there is no inversion.
        let _restore = self.session_restore_lock.lock().await;
        let _credential = self.credential_lock.lock().await;
        let mut auth = self.auth.lock().expect("auth mutex poisoned");
        let backend_session = self.backend.live_session();
        let backend_changed = match (
            auth.own_session_generation,
            backend_session.as_ref().map(|session| session.generation),
        ) {
            (Some(expected), Some(current)) => expected != current,
            (Some(_), None) => true,
            (None, _) => false,
        };
        if let SnapshotCheck::Superseded(current) = check_refresh_snapshot_locked(&auth, observed) {
            return PersistOutcome::Superseded(current);
        }
        if backend_changed {
            // The backend session changed after the rotated credentials were
            // minted for the prior generation. Installing them against the
            // newer session would bind the wrong live generation, and
            // returning the prior credentials would claim success after the
            // single-use tokens were already consumed. Fail closed instead.
            return PersistOutcome::BackendChanged;
        }
        let identity = backend_session
            .as_ref()
            .map(|session| session.identity.clone())
            .or_else(|| auth.own_identity.clone());
        let generation = backend_session
            .map(|session| session.generation)
            .or(auth.own_session_generation);
        let install = |auth: &mut AuthState, credentials: StoredCredentials| {
            auth.credentials = Some(credentials.clone());
            auth.own_identity = identity.clone();
            auth.own_session_generation = generation;
            auth.bump_credentials_epoch();
            credentials
        };
        // Lock holds session_restore_lock across store.lock(), so a locked
        // store here means Lock won the race with an in-flight backend
        // refresh. Keep the rotated credentials in memory so the single-use
        // refresh token is not lost and pause instead of failing closed.
        if store.is_locked() {
            let _ = install(&mut auth, credentials);
            return PersistOutcome::Locked;
        }
        match store.save_credentials(&credentials) {
            Ok(()) => PersistOutcome::Installed(install(&mut auth, credentials)),
            Err(_) if store.is_locked() => {
                let _ = install(&mut auth, credentials);
                PersistOutcome::Locked
            }
            Err(error) => PersistOutcome::Failed(error),
        }
    }

    fn locked_refresh_error(&self) -> EngineError {
        if !self.auth_refresh_status().is_terminal() {
            self.set_auth_refresh_status(AuthRefreshStatus::Locked);
        }
        EngineError::StoreLocked("profile store is locked; refresh paused".into())
    }
}

fn store_snapshot(inner: &EngineInner) -> Option<Arc<dyn StateStore>> {
    inner
        .store
        .lock()
        .expect("store slot mutex poisoned")
        .clone()
}

async fn fail_closed(
    inner: &EngineInner,
    store: Option<&Arc<dyn StateStore>>,
    status: AuthRefreshStatus,
    log_event: &'static str,
    expected: Option<RefreshSnapshot>,
) {
    let FailClosedOutcome::Applied {
        deletion_error: _,
        session,
    } = inner
        .apply_fail_closed_locked(store, expected, status)
        .await
    else {
        return;
    };
    tracing::warn!(event = log_event, "automatic OAuth refresh failed closed");
    inner.discard_backend_session(session.as_ref()).await;
}

fn bounded_wait_ms(delay_ms: u64, policy: RefreshPolicy) -> u64 {
    delay_ms.min(policy.effective_max_wait_ms()).max(1)
}

/// Runs the automatic refresh scheduler until cancellation.
pub(crate) async fn run_auth_refresh_scheduler(
    inner: Arc<EngineInner>,
    timer: Arc<dyn AuthRefreshTimer>,
    cancel: CancellationToken,
) {
    let policy = inner.refresh_policy;
    let mut tracker = RefreshTracker::default();
    loop {
        if cancel.is_cancelled() {
            break;
        }
        let delay = scheduler_tick(&inner, policy, &mut tracker).await;
        if cancel.is_cancelled() {
            break;
        }
        let wake = inner.refresh_wakeup.notified();
        tokio::pin!(wake);
        tokio::select! {
            biased;
            () = cancel.cancelled() => break,
            () = &mut wake => {}
            () = timer.wait(delay) => {}
        }
    }
}

async fn scheduler_tick(
    inner: &Arc<EngineInner>,
    policy: RefreshPolicy,
    tracker: &mut RefreshTracker,
) -> Duration {
    let max_wait = Duration::from_millis(policy.effective_max_wait_ms());
    let Some(store) = store_snapshot(inner) else {
        if !inner.auth_refresh_status().is_terminal() {
            inner.set_auth_refresh_status(AuthRefreshStatus::Idle);
        }
        tracker.clear();
        return max_wait;
    };
    if store.is_locked() {
        if !inner.auth_refresh_status().is_terminal() {
            inner.set_auth_refresh_status(AuthRefreshStatus::Locked);
        }
        return max_wait;
    }
    let (credentials, epoch) = match inner.credentials_snapshot_with_epoch() {
        Ok(Some(value)) => value,
        Ok(None) => {
            if !inner.auth_refresh_status().is_terminal() {
                inner.set_auth_refresh_status(AuthRefreshStatus::Idle);
            }
            tracker.clear();
            return max_wait;
        }
        Err(_) => return max_wait,
    };
    let snapshot = RefreshSnapshot::new(epoch, &credentials);
    if tracker.snapshot != Some(snapshot) {
        let now_ms = inner.now_ms();
        tracker.snapshot = Some(snapshot);
        tracker.deadline = Some(refresh_deadline(
            credentials.saved_at_ms,
            credentials.access_token_expires_at_ms,
            now_ms,
            policy,
        ));
        tracker.attempts = 0;
        tracker.retry_at_ms = None;
    }
    let Some(deadline) = tracker.deadline else {
        return max_wait;
    };
    let now_ms = inner.now_ms();
    match decide_refresh(now_ms, deadline, tracker.retry_at_ms) {
        RefreshAction::Wait { delay_ms } => {
            let status = match tracker.retry_at_ms {
                Some(retry_at_ms) if now_ms < retry_at_ms => AuthRefreshStatus::Retrying {
                    retry_at_ms,
                    expires_at_ms: deadline.expires_at_ms,
                    attempts: tracker.attempts,
                },
                _ => match inner.auth_refresh_status() {
                    AuthRefreshStatus::Healthy {
                        refreshed_at_ms,
                        refresh_at_ms,
                        expires_at_ms,
                    } if refresh_at_ms == deadline.refresh_at_ms
                        && expires_at_ms == deadline.expires_at_ms =>
                    {
                        AuthRefreshStatus::Healthy {
                            refreshed_at_ms,
                            refresh_at_ms,
                            expires_at_ms,
                        }
                    }
                    _ => AuthRefreshStatus::Scheduled {
                        refresh_at_ms: deadline.refresh_at_ms,
                        expires_at_ms: deadline.expires_at_ms,
                    },
                },
            };
            inner.set_auth_refresh_status(status);
            Duration::from_millis(bounded_wait_ms(delay_ms, policy))
        }
        RefreshAction::Refresh => {
            inner.set_auth_refresh_status(AuthRefreshStatus::Refreshing {
                expires_at_ms: deadline.expires_at_ms,
            });
            tracing::debug!(
                expires_at_ms = deadline.expires_at_ms,
                attempts = tracker.attempts,
                "automatic OAuth access-token refresh starting"
            );
            let result = inner
                .refresh_session_with_store_scheduled(&store, snapshot, policy)
                .await;
            let completed_at = inner.now_ms();
            match result {
                Ok(_credentials) => {
                    let (new_snapshot, new_deadline) = match inner.credentials_snapshot_with_epoch()
                    {
                        Ok(Some((current, epoch))) => {
                            let deadline = refresh_deadline(
                                current.saved_at_ms,
                                current.access_token_expires_at_ms,
                                completed_at,
                                policy,
                            );
                            (RefreshSnapshot::new(epoch, &current), deadline)
                        }
                        _ => {
                            tracker.clear();
                            return max_wait;
                        }
                    };
                    tracker.snapshot = Some(new_snapshot);
                    tracker.deadline = Some(new_deadline);
                    tracker.attempts = 0;
                    tracker.retry_at_ms = None;
                    inner.set_auth_refresh_status(AuthRefreshStatus::Healthy {
                        refreshed_at_ms: completed_at,
                        refresh_at_ms: new_deadline.refresh_at_ms,
                        expires_at_ms: new_deadline.expires_at_ms,
                    });
                    match decide_refresh(completed_at, new_deadline, None) {
                        RefreshAction::Wait { delay_ms } => {
                            tracing::info!(
                                expires_at_ms = new_deadline.expires_at_ms,
                                refresh_at_ms = new_deadline.refresh_at_ms,
                                "automatic OAuth access token refreshed"
                            );
                            Duration::from_millis(bounded_wait_ms(delay_ms, policy))
                        }
                        RefreshAction::Refresh => {
                            // Refreshed credentials whose modeled deadline is
                            // already due (for example an explicit past
                            // timestamp) must not create a tight refresh loop.
                            // Back off before retrying and keep credentials.
                            let delay_ms = bounded_wait_ms(policy.retry_initial_ms, policy);
                            tracing::warn!(
                                expires_at_ms = new_deadline.expires_at_ms,
                                refresh_at_ms = new_deadline.refresh_at_ms,
                                retry_after_ms = delay_ms,
                                "refreshed credentials are already past modeled refresh deadline; backing off"
                            );
                            Duration::from_millis(delay_ms)
                        }
                    }
                }
                Err(error) => {
                    handle_refresh_error(
                        inner,
                        &store,
                        policy,
                        tracker,
                        deadline,
                        completed_at,
                        error,
                    )
                    .await
                }
            }
        }
    }
}

async fn handle_refresh_error(
    inner: &Arc<EngineInner>,
    store: &Arc<dyn StateStore>,
    policy: RefreshPolicy,
    tracker: &mut RefreshTracker,
    deadline: RefreshDeadline,
    now_ms: u64,
    error: EngineError,
) -> Duration {
    let max_wait = Duration::from_millis(policy.effective_max_wait_ms());
    match error {
        EngineError::StoreLocked(_) => {
            if !inner.auth_refresh_status().is_terminal() {
                inner.set_auth_refresh_status(AuthRefreshStatus::Locked);
            }
            max_wait
        }
        EngineError::LoginRequired(_) => {
            // Current-generation terminal revocation and backend LoginRequired
            // failures are failed closed inside perform_refresh. If credentials
            // were cleared/changed concurrently (logout/fail-closed/new login)
            // preserve that newer state instead of overwriting it.
            if !inner.auth_refresh_status().is_terminal()
                && matches!(inner.credentials_snapshot(), Ok(None))
            {
                inner.set_auth_refresh_status(AuthRefreshStatus::Idle);
            }
            tracker.clear();
            max_wait
        }
        EngineError::LoginAccountMismatch(_) | EngineError::Storage(_) => {
            // Deterministic identity mismatch or persistence failure was
            // already failed closed inside perform_refresh.
            tracker.clear();
            max_wait
        }
        EngineError::Network(_)
        | EngineError::Backend(_)
        | EngineError::BackendUnavailable(_)
        | EngineError::Daemon(_) => {
            // A transient network/server failure never deletes credentials,
            // even when the modeled refresh deadline has already passed.
            // Retry with bounded exponential backoff instead.
            tracker.attempts = tracker.attempts.saturating_add(1);
            let retry_at_ms = now_ms.saturating_add(retry_delay_ms(tracker.attempts, policy));
            tracker.retry_at_ms = Some(retry_at_ms);
            inner.set_auth_refresh_status(AuthRefreshStatus::Retrying {
                retry_at_ms,
                expires_at_ms: deadline.expires_at_ms,
                attempts: tracker.attempts,
            });
            tracing::warn!(
                attempts = tracker.attempts,
                retry_at_ms,
                expires_at_ms = deadline.expires_at_ms,
                "automatic OAuth refresh failed; retry scheduled"
            );
            let delay_ms = match decide_refresh(now_ms, deadline, Some(retry_at_ms)) {
                RefreshAction::Wait { delay_ms } => delay_ms,
                RefreshAction::Refresh => 1,
            };
            Duration::from_millis(bounded_wait_ms(delay_ms, policy))
        }
        _ => {
            fail_closed(
                inner,
                Some(store),
                AuthRefreshStatus::FailedClosed {
                    at_ms: now_ms,
                    reason: "automatic refresh failed".to_owned(),
                },
                "refresh_failed_closed",
                tracker.snapshot,
            )
            .await;
            tracker.clear();
            max_wait
        }
    }
}
