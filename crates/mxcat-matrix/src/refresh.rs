// SPDX-FileCopyrightText: 2026 mxcat contributors
// SPDX-License-Identifier: MPL-2.0

//! Deterministic OAuth access-token refresh scheduling policy.
//!
//! The Matrix SDK session does not expose the server's access-token expiry, so
//! credentials carry an optional modeled expiry used only as a scheduling hint.
//! A modeled deadline never expires or deletes a session by itself: once the
//! refresh deadline passes, the runtime attempts an OAuth refresh and only
//! fails closed on a terminal server/auth result, a missing refresh token,
//! identity mismatch, or persistence failure. This module is pure policy and
//! clock arithmetic so the runtime scheduler and tests stay deterministic.

/// Default modeled OAuth access-token lifetime when no stored expiry exists.
pub const DEFAULT_OAUTH_ACCESS_TOKEN_LIFETIME_MS: u64 = 3_600_000;
/// Default refresh margin before the modeled expiry (5 minutes).
pub const DEFAULT_OAUTH_REFRESH_MARGIN_MS: u64 = 300_000;
/// Initial retry delay after a transient refresh failure.
pub const DEFAULT_OAUTH_REFRESH_RETRY_MS: u64 = 30_000;
/// Maximum backoff delay between transient refresh retries.
pub const MAX_OAUTH_REFRESH_RETRY_MS: u64 = 300_000;
/// Maximum scheduler wait between policy checks.
pub const MAX_OAUTH_REFRESH_WAIT_MS: u64 = 60_000;

/// Bounds and retry cadence for automatic access-token refresh.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RefreshPolicy {
    /// Modeled lifetime used when credentials omit a stored expiry.
    pub token_lifetime_ms: u64,
    /// Refresh lead time before the modeled expiry.
    pub refresh_margin_ms: u64,
    /// First retry delay after a transient failure.
    pub retry_initial_ms: u64,
    /// Retry delay ceiling.
    pub retry_max_ms: u64,
    /// Longest single timer wait before re-evaluating policy.
    pub max_wait_ms: u64,
}

impl Default for RefreshPolicy {
    fn default() -> Self {
        Self {
            token_lifetime_ms: DEFAULT_OAUTH_ACCESS_TOKEN_LIFETIME_MS,
            refresh_margin_ms: DEFAULT_OAUTH_REFRESH_MARGIN_MS,
            retry_initial_ms: DEFAULT_OAUTH_REFRESH_RETRY_MS,
            retry_max_ms: MAX_OAUTH_REFRESH_RETRY_MS,
            max_wait_ms: MAX_OAUTH_REFRESH_WAIT_MS,
        }
    }
}

impl RefreshPolicy {
    /// Effective token lifetime, never zero.
    #[must_use]
    pub fn effective_lifetime_ms(self) -> u64 {
        self.token_lifetime_ms.max(1)
    }

    /// Effective timer wait ceiling, never zero.
    #[must_use]
    pub fn effective_max_wait_ms(self) -> u64 {
        self.max_wait_ms.max(1)
    }
}

/// Modeled expiry and pre-expiry refresh timestamps for one credential record.
///
/// Both timestamps are scheduling hints. Neither is an authoritative
/// server-provided expiry, and passing either one never requires deleting
/// stored credentials without a refresh attempt.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RefreshDeadline {
    /// Modeled access-token expiry used to anchor the refresh schedule.
    pub expires_at_ms: u64,
    /// Time at which an automatic refresh should begin.
    pub refresh_at_ms: u64,
}

/// Computes the refresh deadline for credentials.
///
/// A stored optional expiry is used as a scheduling hint when present. There is
/// no authoritative server expiry in the current SDK session, so an explicit
/// timestamp in the past schedules an immediate refresh attempt rather than a
/// hard logout. Without a stored expiry, a fresh `saved_at_ms` anchors the
/// modeled lifetime, while an already stale timestamp (for example a legacy
/// fixture or a restored record without expiry metadata) anchors one bounded
/// lifetime at `now_ms` instead of being treated as immediately due.
#[must_use]
pub fn refresh_deadline(
    saved_at_ms: u64,
    explicit_expires_at_ms: Option<u64>,
    now_ms: u64,
    policy: RefreshPolicy,
) -> RefreshDeadline {
    let lifetime = policy.effective_lifetime_ms();
    let expires_at_ms = match explicit_expires_at_ms {
        Some(expires_at_ms) => expires_at_ms,
        None => {
            let anchor = saved_at_ms.min(now_ms);
            let from_anchor = anchor.saturating_add(lifetime);
            if now_ms >= from_anchor {
                now_ms.saturating_add(lifetime)
            } else {
                from_anchor
            }
        }
    };
    let margin = policy.refresh_margin_ms.min(expires_at_ms);
    RefreshDeadline {
        expires_at_ms,
        refresh_at_ms: expires_at_ms.saturating_sub(margin),
    }
}

/// Bounded exponential retry delay for the given 1-based attempt count.
#[must_use]
pub fn retry_delay_ms(attempts: u32, policy: RefreshPolicy) -> u64 {
    let initial = policy.retry_initial_ms.max(1);
    let maximum = policy.retry_max_ms.max(initial);
    let exponent = attempts.saturating_sub(1).min(31);
    initial.saturating_mul(1u64 << exponent).min(maximum)
}

/// Next scheduler action for the current clock and retry state.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RefreshAction {
    /// Wait for the bounded delay, then re-evaluate.
    Wait {
        /// Delay until the next policy check.
        delay_ms: u64,
    },
    /// The modeled refresh deadline is due (including after the modeled
    /// expiry) and no retry backoff blocks it; attempt a refresh.
    Refresh,
}

/// Decides whether to refresh now or wait for the next scheduling check.
///
/// A modeled expiry in the past still yields `Refresh`: the deadline is a
/// scheduling hint and the runtime attempts refresh before any fail-closed
/// decision. Retry backoff delays another attempt without changing the
/// credentials.
#[must_use]
pub fn decide_refresh(
    now_ms: u64,
    deadline: RefreshDeadline,
    retry_at_ms: Option<u64>,
) -> RefreshAction {
    if now_ms >= deadline.refresh_at_ms {
        if retry_at_ms.is_none_or(|retry| now_ms >= retry) {
            return RefreshAction::Refresh;
        }
        let wake = retry_at_ms.unwrap_or(deadline.refresh_at_ms);
        return RefreshAction::Wait {
            delay_ms: wake.saturating_sub(now_ms),
        };
    }
    let mut wake = deadline.refresh_at_ms;
    if let Some(retry) = retry_at_ms
        && now_ms < retry
    {
        wake = wake.min(retry);
    }
    RefreshAction::Wait {
        delay_ms: wake.saturating_sub(now_ms),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn short_policy() -> RefreshPolicy {
        RefreshPolicy {
            token_lifetime_ms: 1_000,
            refresh_margin_ms: 200,
            retry_initial_ms: 100,
            retry_max_ms: 350,
            max_wait_ms: 50,
        }
    }

    #[test]
    fn explicit_expiry_schedules_refresh_before_expiry() {
        let policy = short_policy();
        let deadline = refresh_deadline(10_000, Some(11_000), 10_000, policy);
        assert_eq!(deadline.expires_at_ms, 11_000);
        assert_eq!(deadline.refresh_at_ms, 10_800);
        assert_eq!(
            decide_refresh(10_799, deadline, None),
            RefreshAction::Wait { delay_ms: 1 }
        );
        assert_eq!(
            decide_refresh(10_800, deadline, None),
            RefreshAction::Refresh
        );
        // The modeled expiry is a scheduling hint, not a hard logout boundary.
        assert_eq!(
            decide_refresh(11_000, deadline, None),
            RefreshAction::Refresh
        );
        assert_eq!(
            decide_refresh(50_000, deadline, None),
            RefreshAction::Refresh
        );
    }

    #[test]
    fn missing_expiry_uses_fresh_or_anchored_lifetime() {
        let policy = short_policy();
        let fresh = refresh_deadline(10_000, None, 10_100, policy);
        assert_eq!(fresh.expires_at_ms, 11_000);
        assert_eq!(fresh.refresh_at_ms, 10_800);

        // A stale legacy timestamp must not expire the session at startup.
        let stale = refresh_deadline(5, None, 50_000, policy);
        assert_eq!(stale.expires_at_ms, 51_000);
        assert_eq!(stale.refresh_at_ms, 50_800);

        // A future saved timestamp is clamped to now instead of extending
        // the modeled lifetime beyond one bounded window.
        let future = refresh_deadline(100_000, None, 10_000, policy);
        assert_eq!(future.expires_at_ms, 11_000);
        assert_eq!(future.refresh_at_ms, 10_800);
    }

    #[test]
    fn retry_backoff_is_exponential_bounded_and_saturating() {
        let policy = short_policy();
        assert_eq!(retry_delay_ms(0, policy), 100);
        assert_eq!(retry_delay_ms(1, policy), 100);
        assert_eq!(retry_delay_ms(2, policy), 200);
        assert_eq!(retry_delay_ms(3, policy), 350);
        assert_eq!(retry_delay_ms(u32::MAX, policy), 350);
    }

    #[test]
    fn retry_backoff_saturates_large_initial_and_exponent() {
        let policy = RefreshPolicy {
            retry_initial_ms: 1u64 << 63,
            retry_max_ms: u64::MAX,
            ..short_policy()
        };
        assert_eq!(retry_delay_ms(1, policy), 1u64 << 63);
        assert_eq!(retry_delay_ms(2, policy), u64::MAX);
        assert_eq!(retry_delay_ms(3, policy), u64::MAX);
        assert_eq!(retry_delay_ms(64, policy), u64::MAX);

        let max_policy = RefreshPolicy {
            retry_initial_ms: u64::MAX,
            retry_max_ms: u64::MAX,
            ..short_policy()
        };
        assert_eq!(retry_delay_ms(2, max_policy), u64::MAX);
        assert_eq!(retry_delay_ms(u32::MAX, max_policy), u64::MAX);
    }

    #[test]
    fn retry_backoff_delays_refresh_past_modeled_expiry_without_expiring() {
        let policy = short_policy();
        let deadline = refresh_deadline(10_000, Some(11_000), 10_000, policy);
        assert_eq!(
            decide_refresh(10_850, deadline, Some(10_900)),
            RefreshAction::Wait { delay_ms: 50 }
        );
        assert_eq!(
            decide_refresh(10_950, deadline, Some(10_900)),
            RefreshAction::Refresh
        );
        // Past modeled expiry, retry backoff still gates the next attempt and
        // expiry itself never yields a terminal action.
        assert_eq!(
            decide_refresh(11_000, deadline, Some(11_200)),
            RefreshAction::Wait { delay_ms: 200 }
        );
        assert_eq!(
            decide_refresh(11_200, deadline, Some(11_200)),
            RefreshAction::Refresh
        );
    }
}
