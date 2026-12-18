// SPDX-FileCopyrightText: 2026 mxcat contributors
// SPDX-License-Identifier: MPL-2.0

//! Local ICE/STUN/TURN network policy.
//!
//! The policy is self-contained: it does not depend on the WebRTC stack or on
//! Matrix/protocol types. It validates configured URIs, keeps Matrix TURN
//! credentials in memory behind a refresh callback trait, and resolves the
//! effective ICE server list without appending hidden public defaults.

use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::str::FromStr;
use std::sync::Arc;
use std::time::Duration;

use thiserror::Error;

/// Default public STUN URI used only when no explicit STUN selection is made.
pub const DEFAULT_STUN_URI: &str = "stun:stun.cloudflare.com:3478";

/// Policy and configuration validation errors.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum PolicyError {
    #[error("invalid STUN URI {0:?}: host and explicit port are required")]
    InvalidStunUri(String),
    #[error("unsupported STUN URI scheme in {0:?}")]
    UnsupportedStunScheme(String),
    #[error("STUN URI must not contain credentials: {0:?}")]
    StunCredentialsNotAllowed(String),
    #[error("STUN URI requires an explicit port: {0:?}")]
    StunMissingPort(String),
    #[error("invalid STUN host in {0:?}")]
    InvalidStunHost(String),
    #[error("STUN URI {uri:?} is incompatible with IP family {family:?}")]
    StunFamilyUnsupported { uri: String, family: IpFamily },
    #[error("invalid port in ICE URI {0:?}")]
    InvalidPort(String),
    #[error("invalid TURN URI {0:?}: {1}")]
    InvalidTurnUri(String, String),
    #[error("unsupported TURN URI scheme in {0:?}")]
    UnsupportedTurnScheme(String),
    #[error("TURN URI must not contain credentials: {0:?}")]
    TurnCredentialsNotAllowed(String),
    #[error("TURN URI uses unsupported transport {transport:?}: {uri:?}")]
    UnsupportedTurnTransport { uri: String, transport: String },
    #[error("TURN URI would downgrade TLS: {0:?}")]
    TurnTlsDowngrade(String),
    #[error("TURN credentials are missing: {0}")]
    TurnCredentialsMissing(String),
    #[error("TURN credentials are invalid: {0}")]
    TurnCredentialsInvalid(String),
    #[error("TURN credential TTL must be positive")]
    TurnInvalidTtl,
    #[error("TURN URI {uri:?} is incompatible with IP family {family:?}")]
    TurnFamilyUnsupported { uri: String, family: IpFamily },
    #[error("--relay-only requires effective --turn matrix")]
    RelayOnlyRequiresMatrixTurn,
    #[error("--relay-only rejects explicit --stun")]
    RelayOnlyRejectsExplicitStun,
    #[error("TURN provider unavailable: {0}")]
    TurnProviderUnavailable(String),
    #[error("invalid TURN mode {0:?}; expected off or matrix")]
    InvalidTurnMode(String),
    #[error("invalid IP family {0:?}; expected any, v4 or v6")]
    InvalidIpFamily(String),
}

/// Host part of an ICE server URI.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum IceHost {
    Dns(String),
    V4(Ipv4Addr),
    V6(Ipv6Addr),
}

impl IceHost {
    /// Whether this host can be used under the selected IP family filter.
    ///
    /// A DNS name is not resolved here; the WebRTC stack resolves it later.
    /// Literal addresses of the wrong family are rejected before use.
    pub fn matches_family(&self, family: IpFamily) -> bool {
        matches!(
            (self, family),
            (_, IpFamily::Any)
                | (IceHost::Dns(_), _)
                | (IceHost::V4(_), IpFamily::V4)
                | (IceHost::V6(_), IpFamily::V6)
        )
    }
}

/// STUN URI with a validated host and explicit port.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct StunServer {
    uri: String,
    host: IceHost,
    port: u16,
}

impl StunServer {
    /// Parse `stun:host:port` or `stun:[ipv6]:port`.
    pub fn parse(uri: &str) -> Result<Self, PolicyError> {
        validate_ascii_uri(uri, |_reason| PolicyError::InvalidStunUri(uri.to_owned()))?;
        let rest = if let Some(rest) = uri.strip_prefix("stun:") {
            rest
        } else {
            return Err(PolicyError::UnsupportedStunScheme(uri.to_owned()));
        };
        if rest.contains('@') {
            return Err(PolicyError::StunCredentialsNotAllowed(uri.to_owned()));
        }
        if rest.is_empty() {
            return Err(PolicyError::InvalidStunUri(uri.to_owned()));
        }
        if rest.contains('/') || rest.contains('?') || rest.contains('#') || rest.contains('%') {
            return Err(PolicyError::InvalidStunUri(uri.to_owned()));
        }
        let (host, port) = parse_host_port(rest, true).map_err(|err| match err {
            HostPortError::MissingPort => PolicyError::StunMissingPort(uri.to_owned()),
            HostPortError::InvalidPort => PolicyError::InvalidPort(uri.to_owned()),
            _ => PolicyError::InvalidStunHost(uri.to_owned()),
        })?;
        let port = port.ok_or_else(|| PolicyError::StunMissingPort(uri.to_owned()))?;
        Ok(Self {
            uri: uri.to_owned(),
            host,
            port,
        })
    }

    /// Original URI text, preserved unchanged.
    pub fn uri(&self) -> &str {
        &self.uri
    }

    /// Validated host.
    pub fn host(&self) -> &IceHost {
        &self.host
    }

    /// Validated non-zero port.
    pub fn port(&self) -> u16 {
        self.port
    }
}

/// Explicit STUN selection before policy resolution.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum StunOption {
    /// Built-in public default.
    #[default]
    Default,
    /// `--no-stun` or an empty configured array.
    Disabled,
    /// Replacement list; empty list also disables STUN.
    Replace(Vec<String>),
}

impl StunOption {
    /// Build a replacement list from `--stun` values.
    pub fn replacement<I, S>(uris: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        Self::Replace(uris.into_iter().map(Into::into).collect())
    }
}

/// TURN mode selected by the user.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum TurnMode {
    /// No TURN.
    #[default]
    Off,
    /// Use authenticated Matrix-provided TURN credentials.
    Matrix,
}

impl FromStr for TurnMode {
    type Err = PolicyError;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        match value {
            "off" => Ok(Self::Off),
            "matrix" => Ok(Self::Matrix),
            other => Err(PolicyError::InvalidTurnMode(other.to_owned())),
        }
    }
}

/// Exclusive ICE transport IP family filter.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum IpFamily {
    /// Both families as available.
    #[default]
    Any,
    /// IPv4 only.
    V4,
    /// IPv6 only.
    V6,
}

impl FromStr for IpFamily {
    type Err = PolicyError;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        match value {
            "any" => Ok(Self::Any),
            "v4" | "ipv4" | "4" => Ok(Self::V4),
            "v6" | "ipv6" | "6" => Ok(Self::V6),
            other => Err(PolicyError::InvalidIpFamily(other.to_owned())),
        }
    }
}

/// Validated local network policy for one endpoint.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NetworkPolicy {
    stun_servers: Vec<StunServer>,
    turn_mode: TurnMode,
    relay_only: bool,
    ip_family: IpFamily,
}

impl Default for NetworkPolicy {
    fn default() -> Self {
        Self::new(StunOption::Default, TurnMode::Off, false, IpFamily::Any)
            .expect("built-in network policy is valid")
    }
}

impl NetworkPolicy {
    /// Resolve policy from the explicit selection, rejecting conflicting relay-only
    /// combinations and validating every STUN URI.
    pub fn new(
        stun: StunOption,
        turn_mode: TurnMode,
        relay_only: bool,
        ip_family: IpFamily,
    ) -> Result<Self, PolicyError> {
        if relay_only {
            if turn_mode != TurnMode::Matrix {
                return Err(PolicyError::RelayOnlyRequiresMatrixTurn);
            }
            if matches!(&stun, StunOption::Replace(uris) if !uris.is_empty()) {
                return Err(PolicyError::RelayOnlyRejectsExplicitStun);
            }
        }

        let stun_servers = if relay_only {
            // Standalone STUN is suppressed in relay-only mode.
            Vec::new()
        } else {
            match stun {
                StunOption::Default => vec![StunServer::parse(DEFAULT_STUN_URI)?],
                StunOption::Disabled => Vec::new(),
                StunOption::Replace(uris) => {
                    let mut parsed = Vec::with_capacity(uris.len());
                    for uri in &uris {
                        parsed.push(StunServer::parse(uri)?);
                    }
                    parsed
                }
            }
        };
        for server in &stun_servers {
            if !server.host.matches_family(ip_family) {
                return Err(PolicyError::StunFamilyUnsupported {
                    uri: server.uri.clone(),
                    family: ip_family,
                });
            }
        }

        Ok(Self {
            stun_servers,
            turn_mode,
            relay_only,
            ip_family,
        })
    }

    /// Convenience constructor from explicit STUN URIs (empty disables STUN).
    pub fn from_stun_uris<I, S>(
        uris: I,
        turn_mode: TurnMode,
        relay_only: bool,
        ip_family: IpFamily,
    ) -> Result<Self, PolicyError>
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        let list: Vec<String> = uris.into_iter().map(Into::into).collect();
        let selection = if list.is_empty() {
            StunOption::Disabled
        } else {
            StunOption::Replace(list)
        };
        Self::new(selection, turn_mode, relay_only, ip_family)
    }

    /// Effective STUN servers for this policy.
    pub fn stun_servers(&self) -> &[StunServer] {
        &self.stun_servers
    }

    /// Effective STUN URI strings.
    pub fn stun_uris(&self) -> Vec<&str> {
        self.stun_servers.iter().map(StunServer::uri).collect()
    }

    /// Configured TURN mode.
    pub fn turn_mode(&self) -> TurnMode {
        self.turn_mode
    }

    /// Whether direct transport is forbidden.
    pub fn relay_only(&self) -> bool {
        self.relay_only
    }

    /// Configured IP family filter.
    pub fn ip_family(&self) -> IpFamily {
        self.ip_family
    }

    /// True when no STUN and no TURN are configured (LAN host candidates only).
    pub fn host_candidates_only(&self) -> bool {
        self.stun_servers.is_empty() && self.turn_mode == TurnMode::Off && !self.relay_only
    }

    /// Whether this policy contacts an external STUN or TURN service.
    ///
    /// Host-candidates-only policies still gather local candidates but contact
    /// no configured STUN/TURN host and therefore need no pre-gathering consent.
    pub fn contacts_external_ice_services(&self) -> bool {
        !self.stun_servers.is_empty() || self.turn_mode == TurnMode::Matrix
    }

    /// Build the pre-gathering disclosure for this policy.
    pub fn disclosure(&self) -> NetworkDisclosure {
        NetworkDisclosure {
            stun_servers: self
                .stun_servers
                .iter()
                .map(|server| server.uri.clone())
                .collect(),
            turn_mode: self.turn_mode,
            relay_only: self.relay_only,
            ip_family: self.ip_family,
        }
    }

    /// Whether a local candidate is allowed for this policy.
    pub fn allows_local_candidate(&self, is_relay: bool, address: Option<&str>) -> bool {
        if self.relay_only && !is_relay {
            return false;
        }
        self.allows_address_family(address)
    }

    /// Whether a remote address is permitted under the IP family filter.
    pub fn allows_address_family(&self, address: Option<&str>) -> bool {
        match self.ip_family {
            IpFamily::Any => true,
            IpFamily::V4 => address
                .and_then(|value| value.parse::<IpAddr>().ok())
                .is_some_and(|ip| ip.is_ipv4()),
            IpFamily::V6 => address
                .and_then(|value| value.parse::<IpAddr>().ok())
                .is_some_and(|ip| ip.is_ipv6()),
        }
    }

    /// Validate Matrix-provided TURN credentials against this policy.
    ///
    /// URI schemes, TLS, transport and literal address families are checked.
    /// Original `turns:` URIs are preserved and never downgraded.
    pub fn validate_turn_credentials(
        &self,
        credentials: &TurnCredentials,
    ) -> Result<ValidatedTurnCredentials, PolicyError> {
        if credentials.urls.is_empty() {
            return Err(PolicyError::TurnCredentialsInvalid(
                "Matrix response contained no TURN URIs".to_owned(),
            ));
        }
        if credentials.username.is_empty() || credentials.password.is_empty() {
            return Err(PolicyError::TurnCredentialsMissing(
                "username and password must both be non-empty".to_owned(),
            ));
        }
        if credentials
            .username
            .chars()
            .chain(credentials.password.chars())
            .any(|c| c.is_control())
        {
            return Err(PolicyError::TurnCredentialsInvalid(
                "credentials contain control characters".to_owned(),
            ));
        }
        if credentials.ttl.is_zero() {
            return Err(PolicyError::TurnInvalidTtl);
        }

        let mut parsed = Vec::with_capacity(credentials.urls.len());
        for uri in &credentials.urls {
            let turn = ParsedTurnUri::parse(uri)?;
            if !turn.host.matches_family(self.ip_family) {
                return Err(PolicyError::TurnFamilyUnsupported {
                    uri: uri.clone(),
                    family: self.ip_family,
                });
            }
            parsed.push(turn);
        }

        Ok(ValidatedTurnCredentials {
            uris: parsed,
            username: credentials.username.clone(),
            password: credentials.password.clone(),
            ttl: credentials.ttl,
        })
    }

    /// Resolve the effective ICE server list.
    ///
    /// In ordinary Matrix TURN mode, relay failures produce a warning and continue
    /// with configured direct candidates. In relay-only mode any failure is fatal.
    pub fn resolve_ice_servers(
        &self,
        provider: Option<&dyn TurnCredentialProvider>,
    ) -> Result<ResolvedIceServers, PolicyError> {
        let mut servers = Vec::new();
        let mut warnings = Vec::new();

        if !self.stun_servers.is_empty() {
            servers.push(IceServerSpec {
                urls: self
                    .stun_servers
                    .iter()
                    .map(|server| server.uri().to_owned())
                    .collect(),
                username: String::new(),
                credential: String::new(),
            });
        }

        let mut turn = None;
        if self.turn_mode == TurnMode::Matrix {
            let result = match provider {
                Some(provider) => provider
                    .credentials()
                    .map_err(|err| PolicyError::TurnProviderUnavailable(err.to_string()))
                    .and_then(|credentials| self.validate_turn_credentials(&credentials)),
                None => Err(PolicyError::TurnProviderUnavailable(
                    "no Matrix TURN credential provider configured".to_owned(),
                )),
            };
            match result {
                Ok(validated) => {
                    servers.push(validated.ice_server_spec());
                    turn = Some(validated);
                }
                Err(err) => {
                    if self.relay_only {
                        return Err(err);
                    }
                    let message =
                        format!("Matrix TURN unavailable; continuing without relay: {err}");
                    tracing::warn!("{message}");
                    warnings.push(message);
                }
            }
        }

        if self.relay_only && turn.is_none() {
            return Err(PolicyError::TurnProviderUnavailable(
                "relay-only requires an effective TURN relay".to_owned(),
            ));
        }

        Ok(ResolvedIceServers {
            servers,
            warnings,
            turn,
        })
    }
}

/// Credentials returned by the Matrix adapter, held only in memory.
#[derive(Clone, PartialEq, Eq)]
pub struct TurnCredentials {
    /// TURN or TURNS URIs as advertised by the homeserver.
    pub urls: Vec<String>,
    /// TURN username.
    pub username: String,
    /// TURN password; redacted from Debug output.
    pub password: String,
    /// Credential lifetime advertised by the homeserver.
    pub ttl: Duration,
}

impl fmt::Debug for TurnCredentials {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TurnCredentials")
            .field("urls", &self.urls)
            .field("username", &self.username)
            .field("password", &"<redacted>")
            .field("ttl", &self.ttl)
            .finish()
    }
}

impl TurnCredentials {
    /// Construct in-memory credentials.
    pub fn new(
        urls: impl IntoIterator<Item = impl Into<String>>,
        username: impl Into<String>,
        password: impl Into<String>,
        ttl: Duration,
    ) -> Self {
        Self {
            urls: urls.into_iter().map(Into::into).collect(),
            username: username.into(),
            password: password.into(),
            ttl,
        }
    }
}

/// Error returned by a Matrix TURN provider callback.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
#[error("{message}")]
pub struct TurnProviderError {
    /// Human-readable failure reason without secrets.
    pub message: String,
}

impl TurnProviderError {
    /// Create a provider error.
    pub fn new(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
        }
    }
}

/// Narrow boundary implemented by the Matrix adapter.
///
/// Implementations may return cached credentials or refresh them; the result is
/// kept only in memory and never serialized or logged.
pub trait TurnCredentialProvider: Send + Sync {
    /// Return current credentials, refreshing them if needed.
    fn credentials(&self) -> Result<TurnCredentials, TurnProviderError>;
}

/// In-memory refresh callback wrapper for [`TurnCredentialProvider`].
pub struct CallbackTurnProvider {
    callback: Arc<dyn Fn() -> Result<TurnCredentials, TurnProviderError> + Send + Sync>,
}

impl CallbackTurnProvider {
    /// Wrap a refresh callback.
    pub fn new(
        callback: impl Fn() -> Result<TurnCredentials, TurnProviderError> + Send + Sync + 'static,
    ) -> Self {
        Self {
            callback: Arc::new(callback),
        }
    }
}

impl TurnCredentialProvider for CallbackTurnProvider {
    fn credentials(&self) -> Result<TurnCredentials, TurnProviderError> {
        (self.callback)()
    }
}

/// Validated TURN credentials with parsed schemes and transports.
#[derive(Clone, PartialEq, Eq)]
pub struct ValidatedTurnCredentials {
    uris: Vec<ParsedTurnUri>,
    username: String,
    password: String,
    ttl: Duration,
}

impl fmt::Debug for ValidatedTurnCredentials {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ValidatedTurnCredentials")
            .field("uris", &self.uris)
            .field("username", &self.username)
            .field("password", &"<redacted>")
            .field("ttl", &self.ttl)
            .finish()
    }
}

impl ValidatedTurnCredentials {
    /// Original URI strings, with `turns:` preserved.
    pub fn uris(&self) -> Vec<&str> {
        self.uris.iter().map(|uri| uri.raw.as_str()).collect()
    }

    /// Whether any URI uses TLS (`turns:`).
    pub fn has_tls(&self) -> bool {
        self.uris.iter().any(|uri| uri.tls)
    }

    /// Advertised lifetime.
    pub fn ttl(&self) -> Duration {
        self.ttl
    }

    /// Neutral ICE server specification for the WebRTC adapter.
    pub fn ice_server_spec(&self) -> IceServerSpec {
        IceServerSpec {
            urls: self.uris().into_iter().map(str::to_owned).collect(),
            username: self.username.clone(),
            credential: self.password.clone(),
        }
    }
}

/// Neutral ICE server specification used before crossing into the WebRTC stack.
#[derive(Clone, PartialEq, Eq)]
pub struct IceServerSpec {
    /// STUN/TURN URIs.
    pub urls: Vec<String>,
    /// Optional TURN username.
    pub username: String,
    /// Optional TURN credential; redacted from Debug output.
    pub credential: String,
}

impl fmt::Debug for IceServerSpec {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("IceServerSpec")
            .field("urls", &self.urls)
            .field("username", &self.username)
            .field("credential", &"<redacted>")
            .finish()
    }
}

/// Effective ICE server list plus any non-fatal relay warnings.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedIceServers {
    /// Servers to pass to the WebRTC stack.
    pub servers: Vec<IceServerSpec>,
    /// Non-fatal warnings (ordinary Matrix mode only).
    pub warnings: Vec<String>,
    /// Validated TURN credentials if a relay is available.
    pub turn: Option<ValidatedTurnCredentials>,
}

impl ResolvedIceServers {
    /// Whether an effective TURN relay is configured.
    pub fn uses_relay(&self) -> bool {
        self.turn.is_some()
    }
}

/// Pre-gathering disclosure of the configured STUN/TURN hosts and the network
/// metadata that ICE gathering observes or discloses.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NetworkDisclosure {
    stun_servers: Vec<String>,
    turn_mode: TurnMode,
    relay_only: bool,
    ip_family: IpFamily,
}

impl NetworkDisclosure {
    /// Configured STUN URIs (scheme, host and explicit port).
    pub fn stun_servers(&self) -> &[String] {
        &self.stun_servers
    }

    /// Configured TURN mode.
    pub fn turn_mode(&self) -> TurnMode {
        self.turn_mode
    }

    /// Whether direct transport is forbidden.
    pub fn relay_only(&self) -> bool {
        self.relay_only
    }

    /// Configured IP family filter.
    pub fn ip_family(&self) -> IpFamily {
        self.ip_family
    }

    /// Whether confirmation is required before any network gathering.
    pub fn requires_confirmation(&self) -> bool {
        !self.stun_servers.is_empty() || self.turn_mode == TurnMode::Matrix
    }

    /// Metadata observed or contacted when candidates are gathered.
    pub fn observed_metadata(&self) -> Vec<String> {
        let mut metadata = Vec::new();
        if self.relay_only {
            metadata.push(
                "Relay-only suppresses non-relay local host and server-reflexive candidates; only relay IP addresses and ports are gathered for path selection, while Matrix still sees signaling routing metadata and direct peer connectivity checks may expose local network reachability."
                    .to_owned(),
            );
        } else {
            metadata.push(
                "Local host candidates expose local interface IP addresses and UDP ports to the direct peer; Matrix sees signaling routing metadata."
                    .to_owned(),
            );
        }
        if !self.stun_servers.is_empty() {
            metadata.push(
                "The configured STUN service observes your public source IP address, source UDP port, and request timing; server-reflexive candidates expose the observed public IP address and port to the peer."
                    .to_owned(),
            );
        }
        if self.turn_mode == TurnMode::Matrix {
            metadata.push(
                "Matrix TURN relay candidates expose relay IP addresses and ports; the TURN provider sees relayed traffic volume and endpoints. Actual relay hosts are fetched from the homeserver with authenticated GET /_matrix/client/v3/voip/turnServer after consent."
                    .to_owned(),
            );
        }
        metadata.push(
            "DTLS protects application payloads but not network metadata; TURN credentials and secrets stay in memory and are never displayed or logged."
                .to_owned(),
        );
        metadata
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TurnScheme {
    Turn,
    Turns,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TurnTransport {
    Udp,
    Tcp,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ParsedTurnUri {
    raw: String,
    scheme: TurnScheme,
    host: IceHost,
    port: Option<u16>,
    transport: TurnTransport,
    tls: bool,
}

impl ParsedTurnUri {
    fn parse(uri: &str) -> Result<Self, PolicyError> {
        validate_ascii_uri(uri, |reason| {
            PolicyError::InvalidTurnUri(uri.to_owned(), reason)
        })?;
        let (rest, scheme, tls) = if let Some(rest) = uri.strip_prefix("turns:") {
            (rest, TurnScheme::Turns, true)
        } else if let Some(rest) = uri.strip_prefix("turn:") {
            (rest, TurnScheme::Turn, false)
        } else {
            return Err(PolicyError::UnsupportedTurnScheme(uri.to_owned()));
        };
        if rest.contains('@') {
            return Err(PolicyError::TurnCredentialsNotAllowed(uri.to_owned()));
        }
        if rest.contains('/') || rest.contains('#') || rest.contains('%') {
            return Err(PolicyError::InvalidTurnUri(
                uri.to_owned(),
                "unexpected path, fragment or zone identifier".to_owned(),
            ));
        }

        let (authority, query) = match rest.split_once('?') {
            Some((authority, query)) => {
                if query.contains('?') {
                    return Err(PolicyError::InvalidTurnUri(
                        uri.to_owned(),
                        "multiple query separators".to_owned(),
                    ));
                }
                (authority, Some(query))
            }
            None => (rest, None),
        };

        let transport = match (query, tls) {
            (None, true) => TurnTransport::Tcp,
            (None, false) => TurnTransport::Udp,
            (Some(query), _) => {
                let Some(value) = query.strip_prefix("transport=") else {
                    return Err(PolicyError::UnsupportedTurnTransport {
                        uri: uri.to_owned(),
                        transport: query.to_owned(),
                    });
                };
                if value.contains('&') || value.is_empty() {
                    return Err(PolicyError::UnsupportedTurnTransport {
                        uri: uri.to_owned(),
                        transport: query.to_owned(),
                    });
                }
                match value {
                    "udp" => {
                        if tls {
                            return Err(PolicyError::TurnTlsDowngrade(uri.to_owned()));
                        }
                        TurnTransport::Udp
                    }
                    "tcp" => TurnTransport::Tcp,
                    other => {
                        return Err(PolicyError::UnsupportedTurnTransport {
                            uri: uri.to_owned(),
                            transport: other.to_owned(),
                        });
                    }
                }
            }
        };

        let (host, port) = parse_host_port(authority, false).map_err(|err| match err {
            HostPortError::InvalidPort => PolicyError::InvalidPort(uri.to_owned()),
            _ => PolicyError::InvalidTurnUri(uri.to_owned(), "invalid host".to_owned()),
        })?;

        Ok(Self {
            raw: uri.to_owned(),
            scheme,
            host,
            port,
            transport,
            tls,
        })
    }
}

fn validate_ascii_uri(
    uri: &str,
    make_error: impl Fn(String) -> PolicyError,
) -> Result<(), PolicyError> {
    if uri.is_empty() || !uri.is_ascii() || uri.chars().any(|c| c.is_whitespace() || c.is_control())
    {
        return Err(make_error(
            "URI must be non-empty printable ASCII".to_owned(),
        ));
    }
    Ok(())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum HostPortError {
    MissingHost,
    MissingPort,
    InvalidHost,
    InvalidPort,
    UnbracketedIpv6,
}

fn parse_host_port(
    authority: &str,
    require_port: bool,
) -> Result<(IceHost, Option<u16>), HostPortError> {
    if authority.is_empty() {
        return Err(HostPortError::MissingHost);
    }
    if authority.starts_with('[') {
        let Some(close) = authority.find(']') else {
            return Err(HostPortError::InvalidHost);
        };
        let inside = &authority[1..close];
        let ipv6: Ipv6Addr = inside.parse().map_err(|_| HostPortError::InvalidHost)?;
        let rest = &authority[close + 1..];
        let port = if rest.is_empty() {
            if require_port {
                return Err(HostPortError::MissingPort);
            }
            None
        } else {
            let Some(port_text) = rest.strip_prefix(':') else {
                return Err(HostPortError::InvalidHost);
            };
            Some(parse_port(port_text)?)
        };
        return Ok((IceHost::V6(ipv6), port));
    }

    if authority.contains('[') || authority.contains(']') {
        return Err(HostPortError::InvalidHost);
    }
    if authority.matches(':').count() > 1 {
        return Err(HostPortError::UnbracketedIpv6);
    }
    let (host_text, port_text) = match authority.split_once(':') {
        Some((host, port)) => (host, Some(port)),
        None => (authority, None),
    };
    if host_text.is_empty() {
        return Err(HostPortError::MissingHost);
    }
    if port_text.is_none() && require_port {
        return Err(HostPortError::MissingPort);
    }
    let port = match port_text {
        Some(text) => Some(parse_port(text)?),
        None => None,
    };
    let host = parse_host(host_text)?;
    Ok((host, port))
}

fn parse_port(text: &str) -> Result<u16, HostPortError> {
    if text.is_empty() || !text.bytes().all(|b| b.is_ascii_digit()) {
        return Err(HostPortError::InvalidPort);
    }
    let port: u16 = text.parse().map_err(|_| HostPortError::InvalidPort)?;
    if port == 0 {
        return Err(HostPortError::InvalidPort);
    }
    Ok(port)
}

fn parse_host(host: &str) -> Result<IceHost, HostPortError> {
    if host.is_empty() {
        return Err(HostPortError::MissingHost);
    }
    if host.contains(':') {
        return Err(HostPortError::UnbracketedIpv6);
    }
    if let Ok(ipv4) = host.parse::<Ipv4Addr>() {
        return Ok(IceHost::V4(ipv4));
    }
    if host.bytes().all(|b| b.is_ascii_digit() || b == b'.') {
        // Numeric dotted text that is not a canonical IPv4 address, e.g.
        // ambiguous abbreviations or out-of-range octets.
        return Err(HostPortError::InvalidHost);
    }
    validate_dns_name(host).map(IceHost::Dns)
}

fn validate_dns_name(host: &str) -> Result<String, HostPortError> {
    if host.is_empty() || host.len() > 253 {
        return Err(HostPortError::InvalidHost);
    }
    for label in host.split('.') {
        if label.is_empty() || label.len() > 63 {
            return Err(HostPortError::InvalidHost);
        }
        if label.starts_with('-') || label.ends_with('-') {
            return Err(HostPortError::InvalidHost);
        }
        if !label
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        {
            return Err(HostPortError::InvalidHost);
        }
    }
    Ok(host.to_owned())
}
