// SPDX-FileCopyrightText: 2026 mxcat contributors
// SPDX-License-Identifier: MPL-2.0

//! Matrix TURN discovery response validation, in-memory credentials and
//! refresh scheduling. No network fetch is implemented here; the SDK adapter
//! performs the authenticated `GET /_matrix/client/v3/voip/turnServer` and
//! maps the response into [`TurnServerWire`].

use std::fmt;

use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::secure_store::SecretString;

/// Maximum refresh safety margin used by lease scheduling.
pub const TURN_REFRESH_MARGIN_MS: u64 = 30_000;

/// TURN URI scheme.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TurnScheme {
    Turn,
    Turns,
}

/// Advertised TURN transport.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TurnTransport {
    Udp,
    Tcp,
}

/// Parsed, validated TURN URI.
#[derive(Clone, PartialEq, Eq)]
pub struct TurnUri {
    raw: String,
    scheme: TurnScheme,
    host: String,
    port: u16,
    transport: TurnTransport,
    tls_required: bool,
}

fn redact_uri_userinfo(uri: &str) -> String {
    let Some((scheme, rest)) = uri.split_once(':') else {
        return uri.to_owned();
    };
    let (prefix, authority_and_rest) = if let Some(after) = rest.strip_prefix("//") {
        (format!("{scheme}://"), after)
    } else {
        (format!("{scheme}:"), rest)
    };
    let authority_end = authority_and_rest
        .find(['/', '?', '#'])
        .unwrap_or(authority_and_rest.len());
    let authority = &authority_and_rest[..authority_end];
    let Some(at) = authority.rfind('@') else {
        return uri.to_owned();
    };
    format!(
        "{prefix}<redacted>@{}{}",
        &authority[at + 1..],
        &authority_and_rest[authority_end..]
    )
}

impl fmt::Debug for TurnUri {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TurnUri")
            .field("raw", &redact_uri_userinfo(&self.raw))
            .field("scheme", &self.scheme)
            .field("host", &self.host)
            .field("port", &self.port)
            .field("transport", &self.transport)
            .field("tls_required", &self.tls_required)
            .finish()
    }
}

impl TurnUri {
    /// Parses a TURN/TURNS URI and respects scheme/TLS/transport restrictions.
    pub fn parse(uri: &str) -> Result<Self, TurnError> {
        if uri.is_empty()
            || uri.len() > 512
            || uri.chars().any(|c| c.is_whitespace() || c.is_control())
            || uri.contains('@')
            || uri.contains('/')
            || uri.contains('#')
        {
            return Err(TurnError::InvalidUri);
        }
        let (scheme, rest) = match uri.split_once(':') {
            Some((scheme, rest)) => (scheme.to_ascii_lowercase(), rest),
            None => return Err(TurnError::InvalidUri),
        };
        let (scheme, tls_required, default_port, default_transport) = match scheme.as_str() {
            "turn" => (TurnScheme::Turn, false, 3478u16, TurnTransport::Udp),
            "turns" => (TurnScheme::Turns, true, 5349u16, TurnTransport::Tcp),
            _ => return Err(TurnError::UnsupportedScheme),
        };
        let (authority, query) = match rest.split_once('?') {
            Some((authority, query)) => (authority, Some(query)),
            None => (rest, None),
        };
        if authority.is_empty() {
            return Err(TurnError::InvalidUri);
        }
        let (host, port) = parse_host_port(authority, default_port)?;
        let mut transport = default_transport;
        if let Some(query) = query {
            if query.is_empty() {
                return Err(TurnError::InvalidUri);
            }
            let mut seen_transport = false;
            for pair in query.split('&') {
                let (key, value) = pair.split_once('=').ok_or(TurnError::InvalidUri)?;
                if !key.eq_ignore_ascii_case("transport") || seen_transport {
                    return Err(TurnError::InvalidUri);
                }
                seen_transport = true;
                transport = match value.to_ascii_lowercase().as_str() {
                    "udp" => TurnTransport::Udp,
                    "tcp" => TurnTransport::Tcp,
                    _ => return Err(TurnError::UnsupportedTransport),
                };
            }
        }
        if scheme == TurnScheme::Turns && transport == TurnTransport::Udp {
            // Never downgrade or reinterpret TURNS as plain UDP TURN.
            return Err(TurnError::UnsupportedTransport);
        }
        Ok(Self {
            raw: uri.to_owned(),
            scheme,
            host,
            port,
            transport,
            tls_required,
        })
    }

    /// Original URI text.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.raw
    }

    /// Scheme.
    #[must_use]
    pub fn scheme(&self) -> TurnScheme {
        self.scheme
    }

    /// Host (without brackets for IPv6).
    #[must_use]
    pub fn host(&self) -> &str {
        &self.host
    }

    /// Port.
    #[must_use]
    pub fn port(&self) -> u16 {
        self.port
    }

    /// Transport.
    #[must_use]
    pub fn transport(&self) -> TurnTransport {
        self.transport
    }

    /// Whether TLS validation is mandatory for this URI.
    #[must_use]
    pub fn tls_required(&self) -> bool {
        self.tls_required
    }
}

fn parse_host_port(authority: &str, default_port: u16) -> Result<(String, u16), TurnError> {
    let (host, port_text) = if let Some(stripped) = authority.strip_prefix('[') {
        let end = stripped.find(']').ok_or(TurnError::InvalidUri)?;
        let host = &stripped[..end];
        let after = &stripped[end + 1..];
        if host.is_empty() || host.parse::<std::net::Ipv6Addr>().is_err() {
            return Err(TurnError::InvalidUri);
        }
        let port = if after.is_empty() {
            None
        } else {
            Some(after.strip_prefix(':').ok_or(TurnError::InvalidUri)?)
        };
        (host.to_owned(), port)
    } else {
        let (host, port) = if authority.contains(':') {
            let (host, port) = authority.rsplit_once(':').ok_or(TurnError::InvalidUri)?;
            // Multiple colons require IPv6 brackets.
            if host.contains(':') {
                return Err(TurnError::InvalidUri);
            }
            (host, Some(port))
        } else {
            (authority, None)
        };
        if !is_valid_hostname(host) {
            return Err(TurnError::InvalidUri);
        }
        (host.to_owned(), port)
    };
    let port = match port_text {
        Some(text) => {
            if text.is_empty() || !text.bytes().all(|b| b.is_ascii_digit()) {
                return Err(TurnError::InvalidUri);
            }
            let port: u16 = text.parse().map_err(|_| TurnError::InvalidUri)?;
            if port == 0 {
                return Err(TurnError::InvalidUri);
            }
            port
        }
        None => default_port,
    };
    Ok((host, port))
}

fn is_valid_hostname(host: &str) -> bool {
    !host.is_empty()
        && host.len() <= 253
        && host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
}

/// TURN errors. Messages never include passwords or full credentials.
#[derive(Clone, Debug, Error, PartialEq, Eq)]
pub enum TurnError {
    #[error("TURN response is malformed")]
    MalformedResponse,
    #[error("TURN response contains empty credentials or URI list")]
    InvalidCredentials,
    #[error("TURN URI is invalid")]
    InvalidUri,
    #[error("unsupported TURN URI scheme")]
    UnsupportedScheme,
    #[error("unsupported or downgraded TURN transport")]
    UnsupportedTransport,
    #[error("TURN TTL is invalid")]
    InvalidTtl,
    #[error("Matrix authentication is required to fetch TURN credentials")]
    AuthenticationRequired,
    #[error("TURN fetch failed: {0}")]
    Fetch(String),
}

/// Wire shape from `/_matrix/client/v3/voip/turnServer`.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TurnServerWire {
    pub username: String,
    pub password: String,
    pub uris: Vec<String>,
    pub ttl: u64,
}

impl fmt::Debug for TurnServerWire {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TurnServerWire")
            .field("username", &"<redacted>")
            .field("password", &"<redacted>")
            .field("uri_count", &self.uris.len())
            .field("ttl", &self.ttl)
            .finish()
    }
}

/// Validated TURN credentials held only in memory.
#[derive(Clone)]
pub struct TurnCredentials {
    username: String,
    password: SecretString,
    uris: Vec<TurnUri>,
    ttl_ms: u64,
}

impl fmt::Debug for TurnCredentials {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TurnCredentials")
            .field("username", &"<redacted>")
            .field("password", &"<redacted>")
            .field("uris", &self.uris)
            .field("ttl_ms", &self.ttl_ms)
            .finish()
    }
}

impl TurnCredentials {
    /// Username for the RTC adapter.
    #[must_use]
    pub fn username(&self) -> &str {
        &self.username
    }

    /// Password for the RTC adapter.
    #[must_use]
    pub fn password(&self) -> &str {
        self.password.expose()
    }

    /// Validated URIs.
    #[must_use]
    pub fn uris(&self) -> &[TurnUri] {
        &self.uris
    }

    /// Server-provided TTL in milliseconds.
    #[must_use]
    pub fn ttl_ms(&self) -> u64 {
        self.ttl_ms
    }

    /// Converts a wire response after validation.
    pub fn from_wire(wire: TurnServerWire) -> Result<Self, TurnError> {
        if wire.username.is_empty()
            || wire.password.is_empty()
            || wire.username.chars().any(|c| c.is_control())
            || wire.password.chars().any(|c| c.is_control())
            || wire.uris.is_empty()
            || wire.ttl == 0
        {
            return Err(if wire.ttl == 0 {
                TurnError::InvalidTtl
            } else {
                TurnError::InvalidCredentials
            });
        }
        let ttl_ms = wire.ttl.checked_mul(1_000).ok_or(TurnError::InvalidTtl)?;
        let mut uris = Vec::with_capacity(wire.uris.len());
        for uri in &wire.uris {
            uris.push(TurnUri::parse(uri)?);
        }
        Ok(Self {
            username: wire.username,
            password: SecretString::new(wire.password),
            uris,
            ttl_ms,
        })
    }

    /// Parses a JSON response body into validated credentials.
    pub fn parse_json(body: &str) -> Result<Self, TurnError> {
        let wire: TurnServerWire =
            serde_json::from_str(body).map_err(|_| TurnError::MalformedResponse)?;
        Self::from_wire(wire)
    }

    /// Ensures no `turns:` URI was downgraded or dropped.
    #[must_use]
    pub fn has_tls_uri(&self) -> bool {
        self.uris.iter().any(|uri| uri.tls_required())
    }
}

/// A time-bounded TURN credential lease.
#[derive(Clone, Debug)]
pub struct TurnLease {
    credentials: TurnCredentials,
    issued_at_ms: u64,
    expires_at_ms: u64,
    refresh_at_ms: u64,
}

impl TurnLease {
    /// Validates a wire response and creates a lease starting at `now_ms`.
    pub fn from_wire(wire: TurnServerWire, now_ms: u64) -> Result<Self, TurnError> {
        Ok(Self::new(TurnCredentials::from_wire(wire)?, now_ms))
    }

    /// Creates a lease starting at `now_ms`.
    #[must_use]
    pub fn new(credentials: TurnCredentials, now_ms: u64) -> Self {
        let ttl = credentials.ttl_ms;
        let expires_at_ms = now_ms.saturating_add(ttl);
        let margin = (ttl / 4).min(TURN_REFRESH_MARGIN_MS);
        let refresh_at_ms = expires_at_ms.saturating_sub(margin);
        Self {
            credentials,
            issued_at_ms: now_ms,
            expires_at_ms,
            refresh_at_ms,
        }
    }

    /// Credentials for the RTC adapter.
    #[must_use]
    pub fn credentials(&self) -> &TurnCredentials {
        &self.credentials
    }

    /// Issue timestamp.
    #[must_use]
    pub fn issued_at_ms(&self) -> u64 {
        self.issued_at_ms
    }

    /// Expiry timestamp.
    #[must_use]
    pub fn expires_at_ms(&self) -> u64 {
        self.expires_at_ms
    }

    /// Timestamp when refresh should start.
    #[must_use]
    pub fn refresh_at_ms(&self) -> u64 {
        self.refresh_at_ms
    }

    /// Remaining validity at `now_ms`.
    #[must_use]
    pub fn remaining_ms(&self, now_ms: u64) -> u64 {
        self.expires_at_ms.saturating_sub(now_ms)
    }

    /// Whether the credentials are expired at `now_ms`.
    #[must_use]
    pub fn is_expired(&self, now_ms: u64) -> bool {
        now_ms >= self.expires_at_ms
    }

    /// Whether a future allocation should refresh first.
    #[must_use]
    pub fn needs_refresh(&self, now_ms: u64) -> bool {
        now_ms >= self.refresh_at_ms
    }
}

/// Transport-neutral TURN fetcher implemented by the SDK adapter or tests.
pub trait TurnFetcher {
    /// Fetches the raw response fields from the authenticated endpoint.
    fn fetch_turn_server(&mut self) -> Result<TurnServerWire, TurnError>;
}

/// Outcome of acquiring credentials for a future allocation.
#[derive(Clone, Debug)]
pub enum TurnLeaseOutcome {
    /// Existing lease is still valid and does not need refresh.
    Valid(TurnLease),
    /// A fresh lease was fetched and validated.
    Refreshed(TurnLease),
    /// Refresh failed but the previous lease has not expired; caller decides
    /// whether to warn and continue or fail.
    RefreshFailedStillValid { lease: TurnLease, error: TurnError },
    /// No unexpired credentials are available.
    Unavailable(TurnError),
}

/// Trait exposed to the RTC adapter for obtaining TURN credentials for a
/// future allocation.
pub trait TurnCredentialProvider {
    /// Returns credentials or an explicit refresh/unavailability outcome.
    fn credentials_for_allocation(&mut self, now_ms: u64) -> TurnLeaseOutcome;
}

/// TURN credential lifecycle manager with injected time.
pub struct TurnService<F: TurnFetcher> {
    fetcher: F,
    lease: Option<TurnLease>,
}

impl<F: TurnFetcher> TurnService<F> {
    /// Creates a service with no cached lease.
    #[must_use]
    pub fn new(fetcher: F) -> Self {
        Self {
            fetcher,
            lease: None,
        }
    }

    /// Returns the cached lease, if any.
    #[must_use]
    pub fn cached_lease(&self) -> Option<&TurnLease> {
        self.lease.as_ref()
    }

    fn fetch_lease(&mut self, now_ms: u64) -> Result<TurnLease, TurnError> {
        let wire = self.fetcher.fetch_turn_server()?;
        let credentials = TurnCredentials::from_wire(wire)?;
        Ok(TurnLease::new(credentials, now_ms))
    }

    /// Returns credentials for a future allocation, refreshing before expiry.
    pub fn lease(&mut self, now_ms: u64) -> TurnLeaseOutcome {
        if let Some(lease) = &self.lease
            && !lease.is_expired(now_ms)
            && !lease.needs_refresh(now_ms)
        {
            return TurnLeaseOutcome::Valid(lease.clone());
        }
        match self.fetch_lease(now_ms) {
            Ok(new_lease) => {
                self.lease = Some(new_lease.clone());
                TurnLeaseOutcome::Refreshed(new_lease)
            }
            Err(error) => match &self.lease {
                Some(lease) if !lease.is_expired(now_ms) => {
                    TurnLeaseOutcome::RefreshFailedStillValid {
                        lease: lease.clone(),
                        error,
                    }
                }
                _ => TurnLeaseOutcome::Unavailable(error),
            },
        }
    }
}

impl<F: TurnFetcher> TurnCredentialProvider for TurnService<F> {
    fn credentials_for_allocation(&mut self, now_ms: u64) -> TurnLeaseOutcome {
        self.lease(now_ms)
    }
}

/// ICE configuration merge result. Matrix TURN never replaces local STUN.
#[derive(Clone, Debug)]
pub struct IceConfig {
    pub stun: Vec<String>,
    pub matrix_turn: Option<TurnLease>,
}

/// Adds Matrix-provided TURN credentials without replacing local STUN policy.
#[must_use]
pub fn apply_matrix_turn(local_stun: &[String], lease: TurnLease) -> IceConfig {
    IceConfig {
        stun: local_stun.to_vec(),
        matrix_turn: Some(lease),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::VecDeque;

    struct FakeFetcher {
        responses: VecDeque<Result<TurnServerWire, TurnError>>,
        calls: usize,
    }

    impl TurnFetcher for FakeFetcher {
        fn fetch_turn_server(&mut self) -> Result<TurnServerWire, TurnError> {
            self.calls += 1;
            self.responses
                .pop_front()
                .unwrap_or(Err(TurnError::Fetch("no response".into())))
        }
    }

    fn wire(ttl: u64) -> TurnServerWire {
        TurnServerWire {
            username: "turn-user".into(),
            password: "turn-secret".into(),
            uris: vec![
                "turn:turn.example.org:3478?transport=udp".into(),
                "turns:turn.example.org:5349?transport=tcp".into(),
            ],
            ttl,
        }
    }

    #[test]
    fn uri_validation_respects_scheme_tls_and_transport() {
        let turn = TurnUri::parse("turn:turn.example.org:3478?transport=udp").unwrap();
        assert_eq!(turn.scheme(), TurnScheme::Turn);
        assert_eq!(turn.port(), 3478);
        assert_eq!(turn.transport(), TurnTransport::Udp);
        assert!(!turn.tls_required());
        let turns = TurnUri::parse("turns:turn.example.org?transport=tcp").unwrap();
        assert_eq!(turns.scheme(), TurnScheme::Turns);
        assert_eq!(turns.port(), 5349);
        assert!(turns.tls_required());
        let ipv6 = TurnUri::parse("turn:[2001:db8::1]:3478?transport=tcp").unwrap();
        assert_eq!(ipv6.host(), "2001:db8::1");
        assert_eq!(ipv6.port(), 3478);
        assert_eq!(ipv6.transport(), TurnTransport::Tcp);
        assert_eq!(
            TurnUri::parse("turn:[example.com]:3478"),
            Err(TurnError::InvalidUri)
        );
        assert_eq!(
            TurnUri::parse("turn:[:::]:3478"),
            Err(TurnError::InvalidUri)
        );
        let mixed_case = TurnUri::parse("TURN:turn.example.org:3478?TRANSPORT=TCP").unwrap();
        assert_eq!(mixed_case.scheme(), TurnScheme::Turn);
        assert_eq!(mixed_case.transport(), TurnTransport::Tcp);
        // Never accept UDP downgrade for turns:.
        assert_eq!(
            TurnUri::parse("turns:turn.example.org:5349?transport=udp"),
            Err(TurnError::UnsupportedTransport)
        );
        assert_eq!(
            TurnUri::parse("http:turn.example.org"),
            Err(TurnError::UnsupportedScheme)
        );
        assert_eq!(
            TurnUri::parse("turn:user:pass@turn.example.org:3478"),
            Err(TurnError::InvalidUri)
        );
        assert_eq!(
            TurnUri::parse("turn:turn.example.org:0"),
            Err(TurnError::InvalidUri)
        );
        assert_eq!(
            TurnUri::parse("turn:turn.example.org:65536"),
            Err(TurnError::InvalidUri)
        );
        assert_eq!(
            TurnUri::parse("turn:turn.example.org:3478?transport=sctp"),
            Err(TurnError::UnsupportedTransport)
        );
    }

    #[test]
    fn response_parsing_validates_and_redacts_credentials() {
        let body = r#"{
            "username":"turn-user",
            "password":"turn-secret",
            "uris":["turn:turn.example.org:3478?transport=udp","turns:turn.example.org:5349?transport=tcp"],
            "ttl":120
        }"#;
        let creds = TurnCredentials::parse_json(body).unwrap();
        assert_eq!(creds.username(), "turn-user");
        assert_eq!(creds.password(), "turn-secret");
        assert_eq!(creds.ttl_ms(), 120_000);
        assert_eq!(creds.uris().len(), 2);
        assert!(creds.has_tls_uri());
        let debug = format!("{creds:?}");
        assert!(!debug.contains("turn-secret"));
        assert!(!debug.contains("turn-user"));
        let wire_debug = format!("{:?}", wire(60));
        assert!(!wire_debug.contains("turn-secret"));
        assert_eq!(
            TurnCredentials::parse_json(r#"{"username":"u","password":"p","uris":[],"ttl":60}"#)
                .unwrap_err(),
            TurnError::InvalidCredentials
        );
        assert_eq!(
            TurnCredentials::parse_json(
                r#"{"username":"u","password":"p","uris":["turn:h:1"],"ttl":0}"#
            )
            .unwrap_err(),
            TurnError::InvalidTtl
        );
        assert_eq!(
            TurnCredentials::parse_json(
                r#"{"username":"u","password":"p","uris":["turn:h:1"],"ttl":60,"extra":1}"#
            )
            .unwrap_err(),
            TurnError::MalformedResponse
        );
        assert_eq!(
            TurnCredentials::parse_json(
                r#"{"username":"u","password":"p","uris":["turn:h:3478?transport=udp"],"ttl":60}"#
            )
            .unwrap()
            .ttl_ms(),
            60_000
        );
    }

    #[test]
    fn turn_uri_and_lease_debug_redact_username_and_uri_userinfo() {
        let uri = TurnUri {
            raw: "turns:uri-user:uri-pass@turn.example.org:5349?transport=tcp".to_owned(),
            scheme: TurnScheme::Turns,
            host: "turn.example.org".to_owned(),
            port: 5349,
            transport: TurnTransport::Tcp,
            tls_required: true,
        };
        let uri_debug = format!("{uri:?}");
        assert!(!uri_debug.contains("uri-user"), "{uri_debug}");
        assert!(!uri_debug.contains("uri-pass"), "{uri_debug}");
        assert!(
            uri_debug.contains("<redacted>@turn.example.org"),
            "{uri_debug}"
        );

        let credentials = TurnCredentials {
            username: "lease-user".to_owned(),
            password: SecretString::new("lease-secret".to_owned()),
            uris: vec![uri],
            ttl_ms: 120_000,
        };
        let credentials_debug = format!("{credentials:?}");
        assert!(
            !credentials_debug.contains("lease-user"),
            "{credentials_debug}"
        );
        assert!(
            !credentials_debug.contains("lease-secret"),
            "{credentials_debug}"
        );
        assert!(
            !credentials_debug.contains("uri-user"),
            "{credentials_debug}"
        );
        assert!(
            !credentials_debug.contains("uri-pass"),
            "{credentials_debug}"
        );
        assert!(
            credentials_debug.contains("<redacted>@turn.example.org"),
            "{credentials_debug}"
        );

        let lease = TurnLease::new(credentials, 1_000);
        let lease_debug = format!("{lease:?}");
        assert!(!lease_debug.contains("lease-user"), "{lease_debug}");
        assert!(!lease_debug.contains("lease-secret"), "{lease_debug}");
        assert!(!lease_debug.contains("uri-user"), "{lease_debug}");
        assert!(!lease_debug.contains("uri-pass"), "{lease_debug}");
    }

    #[test]
    fn lease_refreshes_before_expiry_uses_injected_time_and_fails_closed() {
        let fetcher = FakeFetcher {
            responses: VecDeque::from([
                Ok(wire(120)),
                Err(TurnError::Fetch("down".into())),
                Ok(wire(120)),
                Err(TurnError::Fetch("down".into())),
            ]),
            calls: 0,
        };
        let mut service = TurnService::new(fetcher);
        // First fetch: ttl 120s, refresh margin 30s, refresh at 90s.
        match service.lease(1_000) {
            TurnLeaseOutcome::Refreshed(lease) => {
                assert_eq!(lease.expires_at_ms(), 121_000);
                assert_eq!(lease.refresh_at_ms(), 91_000);
                assert_eq!(lease.remaining_ms(2_000), 119_000);
            }
            other => panic!("unexpected outcome {other:?}"),
        }
        // Before refresh threshold: no fetch.
        match service.lease(90_999) {
            TurnLeaseOutcome::Valid(lease) => {
                assert_eq!(lease.expires_at_ms(), 121_000);
            }
            other => panic!("unexpected outcome {other:?}"),
        }
        // At refresh threshold: fetch attempted and fails; old lease still valid.
        match service.lease(91_000) {
            TurnLeaseOutcome::RefreshFailedStillValid { lease, error } => {
                assert_eq!(lease.expires_at_ms(), 121_000);
                assert_eq!(error, TurnError::Fetch("down".into()));
            }
            other => panic!("unexpected outcome {other:?}"),
        }
        // Next refresh succeeds.
        match service.lease(95_000) {
            TurnLeaseOutcome::Refreshed(lease) => {
                assert_eq!(lease.issued_at_ms(), 95_000);
                assert_eq!(lease.expires_at_ms(), 215_000);
            }
            other => panic!("unexpected outcome {other:?}"),
        }
        // Let it expire; refresh failure must fail closed.
        match service.lease(300_000) {
            TurnLeaseOutcome::Unavailable(error) => {
                assert_eq!(error, TurnError::Fetch("down".into()));
            }
            other => panic!("unexpected outcome {other:?}"),
        }
        assert_eq!(service.cached_lease().unwrap().expires_at_ms(), 215_000);
    }

    #[test]
    fn matrix_turn_never_replaces_local_stun() {
        let local = vec!["stun:stun.internal.example:3478".to_owned()];
        let lease = TurnLease::new(TurnCredentials::from_wire(wire(60)).unwrap(), 0);
        let config = apply_matrix_turn(&local, lease);
        assert_eq!(config.stun, local);
        assert!(config.matrix_turn.is_some());
        assert!(
            config
                .matrix_turn
                .as_ref()
                .unwrap()
                .credentials()
                .uris()
                .iter()
                .any(|uri| uri.tls_required())
        );
        let empty = apply_matrix_turn(&[], config.matrix_turn.unwrap());
        assert!(
            empty.stun.is_empty(),
            "no hidden public STUN defaults are appended"
        );
    }
}
