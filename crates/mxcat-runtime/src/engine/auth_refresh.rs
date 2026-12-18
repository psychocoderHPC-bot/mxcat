// SPDX-FileCopyrightText: 2026 mxcat contributors
// SPDX-License-Identifier: MPL-2.0

//! Automatic OAuth access-token refresh scheduling.
//!
//! One background task per live engine wakes from an injected timer, compares
//! the injected wall clock with the modeled credential deadline, and refreshes
//! through the single-owner credential primitive. No shared lock is held across
//! the SDK/backend await: coordination uses a short-lived in-flight flag and a
//! watch channel that wakes waiters after the owner completes. Refreshed
//! credentials are persisted through the profile store; tokens are never
//! logged or included in status/diagnostic text.

use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

use mxcat_matrix::refresh::{
    RefreshAction, RefreshDeadline, RefreshPolicy, decide_refresh, refresh_deadline, retry_delay_ms,
};
use sha2::{Digest, Sha256};
use tokio_util::sync::CancellationToken;

use super::backend::RefreshOutcome;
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
    /// The modeled token lifetime elapsed without a successful refresh.
    Expired {
        /// Timestamp when fail-closed handling ran.
        at_ms: u64,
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
        matches!(
            self,
            Self::Expired { .. } | Self::Revoked { .. } | Self::FailedClosed { .. }
        )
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
            Self::Expired { .. } => (false, "session expired; login required".to_owned()),
            Self::Revoked { .. } => (false, "session revoked; login required".to_owned()),
            Self::FailedClosed { reason, .. } => {
                (false, format!("automatic refresh failed closed: {reason}"))
            }
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
struct CredentialFingerprint {
    saved_at_ms: u64,
    token_digest: [u8; 32],
}

fn credential_fingerprint(credentials: &StoredCredentials) -> CredentialFingerprint {
    let mut hasher = Sha256::new();
    hasher.update(credentials.access_token.expose().as_bytes());
    let token_digest: [u8; 32] = hasher.finalize().into();
    CredentialFingerprint {
        saved_at_ms: credentials.saved_at_ms,
        token_digest,
    }
}

#[derive(Default)]
struct RefreshTracker {
    fingerprint: Option<CredentialFingerprint>,
    deadline: Option<RefreshDeadline>,
    attempts: u32,
    retry_at_ms: Option<u64>,
}

impl RefreshTracker {
    fn clear(&mut self) {
        self.fingerprint = None;
        self.deadline = None;
        self.attempts = 0;
        self.retry_at_ms = None;
    }
}

struct RefreshOwnerGuard<'a> {
    inner: &'a EngineInner,
}

impl Drop for RefreshOwnerGuard<'_> {
    fn drop(&mut self) {
        let mut in_flight = self
            .inner
            .refresh_in_flight
            .lock()
            .expect("refresh coordinator mutex poisoned");
        *in_flight = false;
        self.inner
            .refresh_generation
            .send_modify(|generation| *generation = generation.wrapping_add(1));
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

    fn try_acquire_refresh_owner(
        &self,
    ) -> Result<RefreshOwnerGuard<'_>, tokio::sync::watch::Receiver<u64>> {
        let mut in_flight = self
            .refresh_in_flight
            .lock()
            .expect("refresh coordinator mutex poisoned");
        if *in_flight {
            Err(self.refresh_generation.subscribe())
        } else {
            *in_flight = true;
            Ok(RefreshOwnerGuard { inner: self })
        }
    }

    fn credentials_snapshot(&self) -> Result<Option<StoredCredentials>, EngineError> {
        let auth = self.auth.lock().expect("auth mutex poisoned");
        Ok(auth.credentials.clone())
    }

    fn clear_auth_credentials(&self) {
        let mut auth = self.auth.lock().expect("auth mutex poisoned");
        auth.credentials = None;
        auth.own_identity = None;
    }

    /// Single-owner refresh primitive with no lock held across the backend await.
    ///
    /// Concurrent callers that observed the same credential generation wait for
    /// the owner to finish and then return the refreshed credentials without a
    /// second backend call. Terminal revocation and identity mismatch delete
    /// stored credentials and fail closed.
    pub(crate) async fn refresh_session_with_store(
        &self,
        store: &dyn StateStore,
    ) -> Result<StoredCredentials, EngineError> {
        if store.is_locked() {
            return Err(EngineError::StoreLocked(
                "profile store is locked; passphrase required".into(),
            ));
        }
        let snapshot = self
            .credentials_snapshot()?
            .ok_or_else(|| EngineError::LoginRequired("Matrix login is required".into()))?;
        loop {
            match self.try_acquire_refresh_owner() {
                Err(mut completed) => {
                    let _ = completed.changed().await;
                }
                Ok(guard) => {
                    let current = self.credentials_snapshot()?.ok_or_else(|| {
                        EngineError::LoginRequired("Matrix login is required".into())
                    })?;
                    if current.saved_at_ms != snapshot.saved_at_ms
                        || current.access_token.expose() != snapshot.access_token.expose()
                    {
                        drop(guard);
                        return Ok(current);
                    }
                    let result = self.perform_refresh(store, current).await;
                    drop(guard);
                    return result;
                }
            }
        }
    }

    async fn perform_refresh(
        &self,
        store: &dyn StateStore,
        current: StoredCredentials,
    ) -> Result<StoredCredentials, EngineError> {
        let now = self.now_ms();
        match self.backend.refresh_session(now).await? {
            RefreshOutcome::Refreshed {
                confirmation,
                mut credentials,
            } => {
                let matches = !confirmation.is_guest
                    && confirmation.user_id == current.user_id
                    && confirmation.device_id == current.device_id
                    && credentials.user_id == current.user_id
                    && credentials.device_id == current.device_id;
                if !matches {
                    let _ = store.delete_credentials();
                    self.clear_auth_credentials();
                    return Err(EngineError::LoginAccountMismatch(
                        "session refresh changed account or device; login required".into(),
                    ));
                }
                let completed_at = self.now_ms();
                self.stamp_credentials_expiry(&mut credentials, completed_at);
                credentials.validate().map_err(EngineError::Storage)?;
                store
                    .save_credentials(&credentials)
                    .map_err(EngineError::Storage)?;
                let identity = self.backend.own_identity().or_else(|| {
                    self.auth
                        .lock()
                        .expect("auth mutex poisoned")
                        .own_identity
                        .clone()
                });
                let mut auth = self.auth.lock().expect("auth mutex poisoned");
                auth.credentials = Some(credentials.clone());
                auth.own_identity = identity;
                Ok(credentials)
            }
            RefreshOutcome::Terminal { message } => {
                let _ = store.delete_credentials();
                self.clear_auth_credentials();
                Err(EngineError::LoginRequired(format!(
                    "terminal session revocation: {message}; run mxcat login"
                )))
            }
            RefreshOutcome::Transient { message } => Err(EngineError::Network(message)),
        }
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
) {
    let mut deletion_failed = false;
    if let Some(store) = store
        && store.delete_credentials().is_err()
    {
        deletion_failed = true;
    }
    inner.clear_auth_credentials();
    let status = if deletion_failed {
        AuthRefreshStatus::FailedClosed {
            at_ms: inner.now_ms(),
            reason: "credential deletion failed".to_owned(),
        }
    } else {
        status
    };
    inner.set_auth_refresh_status(status);
    tracing::warn!(event = log_event, "automatic OAuth refresh failed closed");
    let _ = inner.backend.shutdown().await;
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
        tokio::select! {
            biased;
            () = cancel.cancelled() => break,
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
    let credentials = match inner.credentials_snapshot() {
        Ok(Some(credentials)) => credentials,
        Ok(None) => {
            if !inner.auth_refresh_status().is_terminal() {
                inner.set_auth_refresh_status(AuthRefreshStatus::Idle);
            }
            tracker.clear();
            return max_wait;
        }
        Err(_) => return max_wait,
    };
    let fingerprint = credential_fingerprint(&credentials);
    if tracker.fingerprint != Some(fingerprint) {
        let now_ms = inner.now_ms();
        tracker.fingerprint = Some(fingerprint);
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
        RefreshAction::Expired => {
            fail_closed(
                inner,
                Some(&store),
                AuthRefreshStatus::Expired { at_ms: now_ms },
                "session_expired",
            )
            .await;
            tracker.clear();
            max_wait
        }
        RefreshAction::Wait { delay_ms } => {
            let status = match tracker.retry_at_ms {
                Some(retry_at_ms) if now_ms < retry_at_ms => AuthRefreshStatus::Retrying {
                    retry_at_ms,
                    expires_at_ms: deadline.expires_at_ms,
                    attempts: tracker.attempts,
                },
                _ => AuthRefreshStatus::Scheduled {
                    refresh_at_ms: deadline.refresh_at_ms,
                    expires_at_ms: deadline.expires_at_ms,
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
            let result = inner.refresh_session_with_store(store.as_ref()).await;
            let completed_at = inner.now_ms();
            match result {
                Ok(credentials) => {
                    let new_deadline = refresh_deadline(
                        credentials.saved_at_ms,
                        credentials.access_token_expires_at_ms,
                        completed_at,
                        policy,
                    );
                    tracker.fingerprint = Some(credential_fingerprint(&credentials));
                    tracker.deadline = Some(new_deadline);
                    tracker.attempts = 0;
                    tracker.retry_at_ms = None;
                    match decide_refresh(completed_at, new_deadline, None) {
                        RefreshAction::Expired => {
                            fail_closed(
                                inner,
                                Some(&store),
                                AuthRefreshStatus::Expired {
                                    at_ms: completed_at,
                                },
                                "refreshed_credential_expired",
                            )
                            .await;
                            tracker.clear();
                            max_wait
                        }
                        RefreshAction::Wait { delay_ms } => {
                            inner.set_auth_refresh_status(AuthRefreshStatus::Healthy {
                                refreshed_at_ms: completed_at,
                                refresh_at_ms: new_deadline.refresh_at_ms,
                                expires_at_ms: new_deadline.expires_at_ms,
                            });
                            tracing::info!(
                                expires_at_ms = new_deadline.expires_at_ms,
                                refresh_at_ms = new_deadline.refresh_at_ms,
                                "automatic OAuth access token refreshed"
                            );
                            Duration::from_millis(bounded_wait_ms(delay_ms, policy))
                        }
                        RefreshAction::Refresh => {
                            // A zero-length lifetime or clock jump left the new
                            // deadline immediately due; re-check on the next tick.
                            inner.set_auth_refresh_status(AuthRefreshStatus::Healthy {
                                refreshed_at_ms: completed_at,
                                refresh_at_ms: new_deadline.refresh_at_ms,
                                expires_at_ms: new_deadline.expires_at_ms,
                            });
                            Duration::from_millis(1)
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
            fail_closed(
                inner,
                Some(store),
                AuthRefreshStatus::Revoked { at_ms: now_ms },
                "session_revoked",
            )
            .await;
            tracker.clear();
            max_wait
        }
        EngineError::LoginAccountMismatch(_) => {
            fail_closed(
                inner,
                Some(store),
                AuthRefreshStatus::FailedClosed {
                    at_ms: now_ms,
                    reason: "refreshed session changed account or device".to_owned(),
                },
                "refresh_identity_mismatch",
            )
            .await;
            tracker.clear();
            max_wait
        }
        EngineError::Storage(_) => {
            fail_closed(
                inner,
                Some(store),
                AuthRefreshStatus::FailedClosed {
                    at_ms: now_ms,
                    reason: "refreshed credentials could not be persisted".to_owned(),
                },
                "refresh_persistence_failed",
            )
            .await;
            tracker.clear();
            max_wait
        }
        EngineError::Network(_)
        | EngineError::Backend(_)
        | EngineError::BackendUnavailable(_)
        | EngineError::Daemon(_) => {
            if now_ms >= deadline.expires_at_ms {
                fail_closed(
                    inner,
                    Some(store),
                    AuthRefreshStatus::Expired { at_ms: now_ms },
                    "session_expired",
                )
                .await;
                tracker.clear();
                return max_wait;
            }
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
                RefreshAction::Refresh | RefreshAction::Expired => 1,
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
            )
            .await;
            tracker.clear();
            max_wait
        }
    }
}
