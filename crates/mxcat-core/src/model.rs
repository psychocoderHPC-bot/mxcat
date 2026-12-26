// SPDX-FileCopyrightText: 2026 mxcat contributors
// SPDX-License-Identifier: MPL-2.0

//! Validated service, endpoint, ICE and identity model types.
//!
//! This module contains pure data and validation only. It has no CLI,
//! Matrix, Android or wire-schema types. Stable identifiers are opaque
//! newtypes with explicit constructors, validation and redacted formatting
//! where a value may carry sensitive correlation data.

use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::num::NonZeroU16;
use std::str::FromStr;

use crate::auth::{AuthorizationMethod, is_reserved_totp_identifier};
use crate::error::{CoreError, CoreResult, ErrorCode};
use crate::totp::TotpBinding;

/// Validated duration stored as integer milliseconds.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct DurationMs(u64);

impl DurationMs {
    /// Zero duration. Only valid where the design explicitly allows it.
    pub const ZERO: Self = Self(0);

    /// Construct from already checked milliseconds.
    pub const fn from_millis(milliseconds: u64) -> Self {
        Self(milliseconds)
    }

    /// Construct from seconds with overflow checking.
    pub fn from_secs(seconds: u64) -> CoreResult<Self> {
        seconds
            .checked_mul(1_000)
            .map(Self)
            .ok_or_else(|| CoreError::invalid_spec("duration overflow"))
    }

    /// Duration in milliseconds.
    pub const fn as_millis(self) -> u64 {
        self.0
    }

    /// Whether this duration is zero.
    pub const fn is_zero(self) -> bool {
        self.0 == 0
    }

    /// Checked addition.
    pub fn checked_add(self, rhs: Self) -> CoreResult<Self> {
        self.0
            .checked_add(rhs.0)
            .map(Self)
            .ok_or_else(|| CoreError::invalid_spec("duration overflow"))
    }

    /// Checked multiplication.
    pub fn checked_mul(self, factor: u64) -> CoreResult<Self> {
        self.0
            .checked_mul(factor)
            .map(Self)
            .ok_or_else(|| CoreError::invalid_spec("duration overflow"))
    }

    /// Parse an unsigned duration with one `ms`, `s`, `m` or `h` unit.
    ///
    /// Bare numbers, negative values, overflow, missing or unknown units and
    /// zero are rejected.
    pub fn parse(input: &str) -> CoreResult<Self> {
        Self::parse_internal(input, false)
    }

    /// Like [`Self::parse`] but accepts `0ms`, `0s`, `0m` and `0h`.
    pub fn parse_allow_zero(input: &str) -> CoreResult<Self> {
        Self::parse_internal(input, true)
    }

    fn parse_internal(input: &str, allow_zero: bool) -> CoreResult<Self> {
        if input.is_empty() || !input.is_ascii() {
            return Err(CoreError::invalid_spec("invalid duration"));
        }
        let digits_len = input
            .bytes()
            .take_while(|byte| byte.is_ascii_digit())
            .count();
        if digits_len == 0 {
            return Err(CoreError::invalid_spec(
                "duration must start with unsigned digits",
            ));
        }
        let (digits, unit) = input.split_at(digits_len);
        let multiplier = match unit {
            "ms" => 1_u64,
            "s" => 1_000_u64,
            "m" => 60_000_u64,
            "h" => 3_600_000_u64,
            _ => {
                return Err(CoreError::invalid_spec(
                    "duration requires one unit: ms, s, m or h",
                ));
            }
        };
        let value: u64 = digits
            .parse()
            .map_err(|_| CoreError::invalid_spec("duration value overflow"))?;
        if value == 0 && !allow_zero {
            return Err(CoreError::invalid_spec("duration must be positive"));
        }
        let milliseconds = value
            .checked_mul(multiplier)
            .ok_or_else(|| CoreError::invalid_spec("duration overflow"))?;
        Ok(Self(milliseconds))
    }
}

/// Default heartbeat interval (20 s).
pub const DEFAULT_HEARTBEAT: DurationMs = DurationMs::from_millis(20_000);
/// Default lease timeout (120 s).
pub const DEFAULT_TIMEOUT: DurationMs = DurationMs::from_millis(120_000);
/// Default handshake deadline from grant through validated HELLO (30 s).
pub const DEFAULT_HANDSHAKE_TIMEOUT: DurationMs = DurationMs::from_millis(30_000);
/// Default busy-retry wait budget (150 s).
pub const DEFAULT_WAIT: DurationMs = DurationMs::from_millis(150_000);
/// Default discovery collection window (3 s).
pub const DEFAULT_DISCOVERY_TIMEOUT: DurationMs = DurationMs::from_millis(3_000);
/// Default bounded deadline for a pending policy decision (30 s).
pub const DEFAULT_PENDING_DECISION_TIMEOUT: DurationMs = DurationMs::from_millis(30_000);
/// Minimum lease timeout expressed in heartbeat intervals.
pub const MIN_TIMEOUT_HEARTBEATS: u64 = 3;
/// Maximum accepted handshake deadline (5 minutes), matching the protocol limit.
pub const MAX_HANDSHAKE_LIMIT_MS: u64 = 300_000;
/// Maximum accepted heartbeat interval (2 minutes), matching the protocol limit.
pub const MAX_HEARTBEAT_MS: u64 = 120_000;
/// Maximum accepted lease timeout (1 hour), matching the protocol limit.
pub const MAX_LEASE_TIMEOUT_MS: u64 = 3_600_000;

/// Default multi-client capacity.
pub const DEFAULT_MULTI_MAX_CLIENTS: u16 = 4;
/// Minimum multi-client capacity.
pub const MIN_MULTI_MAX_CLIENTS: u16 = 1;
/// Maximum multi-client capacity.
pub const MAX_MULTI_MAX_CLIENTS: u16 = 16;
/// Maximum service-name length in bytes.
pub const MAX_SERVICE_NAME_LEN: usize = 63;
/// Maximum Matrix device-ID length in bytes.
pub const MAX_DEVICE_ID_BYTES: usize = 255;
/// Default STUN URI.
pub const DEFAULT_STUN_URI: &str = "stun:stun.cloudflare.com:3478";

/// Validated, case-sensitive service name.
#[derive(Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct ServiceName(String);

impl ServiceName {
    /// Parse a service name matching `^[A-Za-z0-9][A-Za-z0-9._-]{0,62}$`.
    ///
    /// Reserved TOTP identifiers are rejected as service names as well.
    pub fn new(value: &str) -> CoreResult<Self> {
        if is_reserved_totp_identifier(value) {
            return Err(CoreError::invalid_spec(
                "service name is reserved for an unsupported authentication feature",
            ));
        }
        validate_service_name(value)?;
        Ok(Self(value.to_owned()))
    }

    /// Revalidate the stored name.
    pub fn validate(&self) -> CoreResult<()> {
        if is_reserved_totp_identifier(&self.0) {
            return Err(CoreError::invalid_spec(
                "service name is reserved for an unsupported authentication feature",
            ));
        }
        validate_service_name(&self.0)
    }

    /// Borrow the service name.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

fn validate_service_name(value: &str) -> CoreResult<()> {
    let bytes = value.as_bytes();
    if bytes.is_empty() || bytes.len() > MAX_SERVICE_NAME_LEN {
        return Err(CoreError::invalid_spec(
            "service name must be 1 to 63 ASCII characters",
        ));
    }
    if !bytes[0].is_ascii_alphanumeric() {
        return Err(CoreError::invalid_spec(
            "service name must start with an ASCII letter or digit",
        ));
    }
    if !bytes[1..]
        .iter()
        .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
    {
        return Err(CoreError::invalid_spec(
            "service name contains an unsupported character",
        ));
    }
    Ok(())
}

impl fmt::Display for ServiceName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl fmt::Debug for ServiceName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("ServiceName").field(&self.0).finish()
    }
}

impl FromStr for ServiceName {
    type Err = CoreError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::new(s)
    }
}

/// Listener capacity mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum Mode {
    /// One active or negotiating client session at a time.
    #[default]
    Exclusive,
    /// Multiple concurrent client sessions up to `max_clients`.
    Multi { max_clients: u16 },
}

impl Mode {
    /// Exclusive mode.
    pub const fn exclusive() -> Self {
        Self::Exclusive
    }

    /// Multi mode with the default capacity of four clients.
    pub const fn multi() -> Self {
        Self::Multi {
            max_clients: DEFAULT_MULTI_MAX_CLIENTS,
        }
    }

    /// Multi mode with an explicit capacity in `1..=16`.
    pub fn multi_with_limit(max_clients: u16) -> CoreResult<Self> {
        let mode = Self::Multi { max_clients };
        mode.validate()?;
        Ok(mode)
    }

    /// Validate capacity bounds.
    pub fn validate(self) -> CoreResult<()> {
        match self {
            Self::Exclusive => Ok(()),
            Self::Multi { max_clients }
                if (MIN_MULTI_MAX_CLIENTS..=MAX_MULTI_MAX_CLIENTS).contains(&max_clients) =>
            {
                Ok(())
            }
            Self::Multi { .. } => Err(CoreError::invalid_spec(
                "multi max-clients must be in the range 1 to 16",
            )),
        }
    }

    /// Capacity represented by this mode.
    pub const fn max_clients(self) -> u16 {
        match self {
            Self::Exclusive => 1,
            Self::Multi { max_clients } => max_clients,
        }
    }

    /// Whether this mode permits more than one client session.
    pub const fn is_multi(self) -> bool {
        matches!(self, Self::Multi { .. })
    }

    /// Resolve raw CLI selector flags into a validated mode.
    ///
    /// `--max-clients` is rejected in exclusive mode and requires `--multi`.
    pub fn from_cli_options(
        multi: bool,
        exclusive: bool,
        max_clients: Option<u16>,
    ) -> CoreResult<Self> {
        if multi && exclusive {
            return Err(CoreError::invalid_spec(
                "--multi and --exclusive are mutually exclusive",
            ));
        }
        if exclusive {
            if max_clients.is_some() {
                return Err(CoreError::invalid_spec(
                    "--max-clients is not valid in exclusive mode",
                ));
            }
            return Ok(Self::Exclusive);
        }
        if multi {
            return match max_clients {
                Some(value) => Self::multi_with_limit(value),
                None => Ok(Self::multi()),
            };
        }
        if max_clients.is_some() {
            return Err(CoreError::invalid_spec("--max-clients requires --multi"));
        }
        Ok(Self::Exclusive)
    }
}

/// Decimal TCP port in `1..=65535`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Port(NonZeroU16);

impl Port {
    /// Validate a nonzero port number.
    pub fn new(value: u16) -> CoreResult<Self> {
        NonZeroU16::new(value)
            .map(Self)
            .ok_or_else(|| CoreError::invalid_spec("port must be in the range 1 to 65535"))
    }

    /// Parse a decimal port in `1..=65535`.
    pub fn parse(input: &str) -> CoreResult<Self> {
        if input.is_empty() || !input.bytes().all(|byte| byte.is_ascii_digit()) {
            return Err(CoreError::invalid_spec(
                "port must be a decimal number in the range 1 to 65535",
            ));
        }
        let value: u16 = input
            .parse()
            .map_err(|_| CoreError::invalid_spec("port must be in the range 1 to 65535"))?;
        Self::new(value)
    }

    /// Numeric port value.
    pub const fn get(self) -> u16 {
        self.0.get()
    }
}

impl fmt::Display for Port {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0.get())
    }
}

impl FromStr for Port {
    type Err = CoreError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s)
    }
}

fn normalize_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V4(v4) => IpAddr::V4(v4),
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => IpAddr::V4(v4),
            None => IpAddr::V6(v6),
        },
    }
}

/// Normalize an IPv4-mapped IPv6 address and validate the v1 application
/// address policy.
///
/// Only loopback, RFC 1918 IPv4 and IPv6 unique-local addresses are permitted.
pub fn validate_application_addr(ip: IpAddr) -> CoreResult<IpAddr> {
    let normalized = normalize_ip(ip);
    let permitted = match normalized {
        IpAddr::V4(v4) => {
            let octets = v4.octets();
            v4.is_loopback()
                || octets[0] == 10
                || (octets[0] == 172 && (16..=31).contains(&octets[1]))
                || (octets[0] == 192 && octets[1] == 168)
        }
        IpAddr::V6(v6) => {
            if v6 == Ipv6Addr::LOCALHOST {
                true
            } else {
                let segments = v6.segments();
                (segments[0] & 0xfe00) == 0xfc00
            }
        }
    };
    if permitted {
        Ok(normalized)
    } else {
        Err(CoreError::invalid_spec(
            "application address must be loopback, RFC 1918 IPv4 or IPv6 unique-local",
        ))
    }
}

fn parse_canonical_ipv4(input: &str) -> Option<Ipv4Addr> {
    let mut octets = [0_u8; 4];
    let mut parts = input.split('.');
    for octet in &mut octets {
        let part = parts.next()?;
        if part.is_empty()
            || part.len() > 3
            || (part.len() > 1 && part.starts_with('0'))
            || !part.bytes().all(|byte| byte.is_ascii_digit())
        {
            return None;
        }
        *octet = part.parse().ok()?;
    }
    if parts.next().is_some() {
        return None;
    }
    Some(Ipv4Addr::from(octets))
}

fn looks_numeric_host(host: &str) -> bool {
    if host
        .bytes()
        .all(|byte| byte.is_ascii_digit() || byte == b'.')
    {
        return true;
    }
    host.split('.').all(|label| {
        if label.is_empty() {
            return false;
        }
        if label.bytes().all(|byte| byte.is_ascii_digit()) {
            return true;
        }
        let hex = label
            .strip_prefix("0x")
            .or_else(|| label.strip_prefix("0X"));
        hex.is_some_and(|rest| {
            !rest.is_empty() && rest.bytes().all(|byte| byte.is_ascii_hexdigit())
        })
    })
}

fn validate_dns_host(host: &str) -> CoreResult<()> {
    if host.is_empty() || host.len() > 253 || !host.is_ascii() {
        return Err(CoreError::invalid_spec(
            "DNS host must be 1 to 253 ASCII bytes",
        ));
    }
    if host.ends_with('.') {
        return Err(CoreError::invalid_spec(
            "DNS host must not end with a trailing dot",
        ));
    }
    if looks_numeric_host(host) {
        return Err(CoreError::invalid_spec(
            "ambiguous or malformed numeric host",
        ));
    }
    for label in host.split('.') {
        let bytes = label.as_bytes();
        if bytes.is_empty() || bytes.len() > 63 {
            return Err(CoreError::invalid_spec(
                "DNS host labels must be 1 to 63 characters",
            ));
        }
        if !bytes[0].is_ascii_alphanumeric() || !bytes[bytes.len() - 1].is_ascii_alphanumeric() {
            return Err(CoreError::invalid_spec(
                "DNS host labels must start and end with an ASCII letter or digit",
            ));
        }
        if !bytes
            .iter()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
        {
            return Err(CoreError::invalid_spec(
                "DNS host contains an unsupported character",
            ));
        }
    }
    Ok(())
}

fn reject_endpoint_forbidden_chars(input: &str) -> CoreResult<()> {
    if input.is_empty() || !input.is_ascii() {
        return Err(CoreError::invalid_spec(
            "endpoint must be non-empty ASCII host:port",
        ));
    }
    if input.bytes().any(|byte| {
        byte.is_ascii_control()
            || byte.is_ascii_whitespace()
            || matches!(byte, b'@' | b'/' | b'?' | b'#' | b'*' | b'%')
    }) {
        return Err(CoreError::invalid_spec(
            "endpoint contains a forbidden character, credential, path or wildcard",
        ));
    }
    Ok(())
}

/// Validated listener-side target endpoint.
///
/// Literal endpoints are validated against the application address policy.
/// DNS targets are syntax-checked here; the daemon validates every resolved
/// address with [`Self::validate_resolved_addr`] before pinning it.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct TargetEndpoint {
    kind: EndpointKind,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
enum EndpointKind {
    Literal(SocketAddr),
    Dns { host: String, port: Port },
}

impl TargetEndpoint {
    /// Parse an explicit `HOST:PORT` or bracketed `[IPv6]:PORT` endpoint.
    pub fn parse(input: &str) -> CoreResult<Self> {
        reject_endpoint_forbidden_chars(input)?;
        if let Some(rest) = input.strip_prefix('[') {
            let Some((inside, after)) = rest.split_once(']') else {
                return Err(CoreError::invalid_spec(
                    "bracketed IPv6 endpoint is missing closing bracket",
                ));
            };
            let Some(port_text) = after.strip_prefix(':') else {
                return Err(CoreError::invalid_spec(
                    "bracketed IPv6 endpoint requires an explicit port",
                ));
            };
            if inside.is_empty() || after.contains(']') {
                return Err(CoreError::invalid_spec("malformed bracketed IPv6 address"));
            }
            let ipv6: Ipv6Addr = inside
                .parse()
                .map_err(|_| CoreError::invalid_spec("invalid bracketed IPv6 address"))?;
            let port = Port::parse(port_text)?;
            let ip = validate_application_addr(IpAddr::V6(ipv6))?;
            return Ok(Self {
                kind: EndpointKind::Literal(SocketAddr::new(ip, port.get())),
            });
        }
        if input.contains('[') || input.contains(']') {
            return Err(CoreError::invalid_spec(
                "bracketed address must start the endpoint",
            ));
        }
        if input.matches(':').count() != 1 {
            return Err(CoreError::invalid_spec(
                "endpoint requires host:port with IPv6 in brackets",
            ));
        }
        let Some((host, port_text)) = input.split_once(':') else {
            return Err(CoreError::invalid_spec("endpoint requires host:port"));
        };
        if host.is_empty() {
            return Err(CoreError::invalid_spec("endpoint host is empty"));
        }
        let port = Port::parse(port_text)?;
        if let Some(v4) = parse_canonical_ipv4(host) {
            let ip = validate_application_addr(IpAddr::V4(v4))?;
            return Ok(Self {
                kind: EndpointKind::Literal(SocketAddr::new(ip, port.get())),
            });
        }
        if looks_numeric_host(host) {
            return Err(CoreError::invalid_spec(
                "ambiguous or malformed numeric host",
            ));
        }
        validate_dns_host(host)?;
        Ok(Self {
            kind: EndpointKind::Dns {
                host: host.to_owned(),
                port,
            },
        })
    }

    /// Construct a validated literal target endpoint.
    pub fn from_literal(addr: SocketAddr) -> CoreResult<Self> {
        let ip = validate_application_addr(addr.ip())?;
        Port::new(addr.port())?;
        Ok(Self {
            kind: EndpointKind::Literal(SocketAddr::new(ip, addr.port())),
        })
    }

    /// Construct a validated DNS target endpoint.
    pub fn from_dns(host: &str, port: Port) -> CoreResult<Self> {
        validate_dns_host(host)?;
        Ok(Self {
            kind: EndpointKind::Dns {
                host: host.to_owned(),
                port,
            },
        })
    }

    /// Target port.
    pub fn port(&self) -> Port {
        match &self.kind {
            EndpointKind::Literal(addr) => Port(
                NonZeroU16::new(addr.port())
                    .expect("validated literal target port must be non-zero"),
            ),
            EndpointKind::Dns { port, .. } => *port,
        }
    }

    /// Literal socket address when the target is not a DNS name.
    pub const fn as_literal(&self) -> Option<SocketAddr> {
        match &self.kind {
            EndpointKind::Literal(addr) => Some(*addr),
            EndpointKind::Dns { .. } => None,
        }
    }

    /// DNS host name when the target is not a literal address.
    pub fn dns_host(&self) -> Option<&str> {
        match &self.kind {
            EndpointKind::Literal(_) => None,
            EndpointKind::Dns { host, .. } => Some(host),
        }
    }

    /// Validate one resolved address before pinning it for a generation.
    pub fn validate_resolved_addr(&self, addr: IpAddr) -> CoreResult<IpAddr> {
        validate_application_addr(addr)
    }

    /// Validate a complete DNS answer set, rejecting empty and mixed sets.
    pub fn validate_resolved_addrs<I>(&self, addrs: I) -> CoreResult<()>
    where
        I: IntoIterator<Item = IpAddr>,
    {
        let mut any = false;
        for addr in addrs {
            any = true;
            self.validate_resolved_addr(addr)?;
        }
        if any {
            Ok(())
        } else {
            Err(CoreError::new(
                ErrorCode::NetworkFailure,
                "target resolution returned no addresses",
            ))
        }
    }

    /// Revalidate the target.
    pub fn validate(&self) -> CoreResult<()> {
        match &self.kind {
            EndpointKind::Literal(addr) => {
                validate_application_addr(addr.ip())?;
                Port::new(addr.port())?;
                Ok(())
            }
            EndpointKind::Dns { host, port } => {
                validate_dns_host(host)?;
                Port::new(port.get())?;
                Ok(())
            }
        }
    }
}

impl fmt::Display for TargetEndpoint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.kind {
            EndpointKind::Literal(addr) => write!(f, "{addr}"),
            EndpointKind::Dns { host, port } => write!(f, "{host}:{port}"),
        }
    }
}

/// Validated network interface selector.
#[derive(Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct InterfaceName(String);

impl InterfaceName {
    /// Validate a Linux interface name.
    pub fn new(value: &str) -> CoreResult<Self> {
        let bytes = value.as_bytes();
        if bytes.is_empty() || bytes.len() > 15 || !value.is_ascii() {
            return Err(CoreError::invalid_spec(
                "interface name must be 1 to 15 ASCII characters",
            ));
        }
        if bytes
            .iter()
            .any(|byte| !(byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-')))
        {
            return Err(CoreError::invalid_spec(
                "interface name contains an unsupported character",
            ));
        }
        Ok(Self(value.to_owned()))
    }

    /// Borrow the interface name.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for InterfaceName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl fmt::Debug for InterfaceName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("InterfaceName").field(&self.0).finish()
    }
}

/// Local bind specification for the connector.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct BindSpec {
    kind: BindKind,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
enum BindKind {
    Loopback {
        port: Option<Port>,
    },
    Literal(SocketAddr),
    Interface {
        name: InterfaceName,
        port: Option<Port>,
    },
}

impl Default for BindSpec {
    fn default() -> Self {
        Self::loopback(None)
    }
}

impl BindSpec {
    /// Loopback bind with an optional explicit port.
    pub const fn loopback(port: Option<Port>) -> Self {
        Self {
            kind: BindKind::Loopback { port },
        }
    }

    /// Explicit literal socket bind.
    pub fn from_literal(addr: SocketAddr) -> CoreResult<Self> {
        let ip = validate_application_addr(addr.ip())?;
        Port::new(addr.port())?;
        Ok(Self {
            kind: BindKind::Literal(SocketAddr::new(ip, addr.port())),
        })
    }

    /// Parse an explicit literal `IP:PORT` bind. DNS names are not accepted.
    pub fn parse(input: &str) -> CoreResult<Self> {
        let endpoint = TargetEndpoint::parse(input)?;
        match endpoint.as_literal() {
            Some(addr) => Self::from_literal(addr),
            None => Err(CoreError::invalid_spec(
                "bind must be a literal local IP address with explicit port",
            )),
        }
    }

    /// Named interface bind with an optional explicit port.
    pub fn interface(name: &str, port: Option<Port>) -> CoreResult<Self> {
        Ok(Self {
            kind: BindKind::Interface {
                name: InterfaceName::new(name)?,
                port,
            },
        })
    }

    /// Optional explicit port.
    pub fn port(&self) -> Option<Port> {
        match &self.kind {
            BindKind::Loopback { port } | BindKind::Interface { port, .. } => *port,
            BindKind::Literal(addr) => NonZeroU16::new(addr.port()).map(Port),
        }
    }

    /// Whether the bind targets loopback only.
    ///
    /// The Linux `lo` interface is treated as loopback before it is resolved
    /// so loopback source-policy rules apply consistently.
    pub fn is_loopback(&self) -> bool {
        match &self.kind {
            BindKind::Loopback { .. } => true,
            BindKind::Literal(addr) => addr.ip().is_loopback(),
            BindKind::Interface { name, .. } => name.as_str() == "lo",
        }
    }

    /// Address family expected for source-policy validation.
    pub const fn family(&self) -> IpFamily {
        match &self.kind {
            BindKind::Loopback { .. } | BindKind::Interface { .. } => IpFamily::V4,
            BindKind::Literal(addr) => match addr.ip() {
                IpAddr::V4(_) => IpFamily::V4,
                IpAddr::V6(_) => IpFamily::V6,
            },
        }
    }

    /// Validate the bind and the required source-prefix policy.
    pub fn validate_source_policy(&self, allowed_sources: &[SourcePrefix]) -> CoreResult<()> {
        self.validate()?;
        for source in allowed_sources {
            source.validate()?;
        }
        if self.is_loopback() {
            if !allowed_sources.is_empty() {
                return Err(CoreError::invalid_spec(
                    "--allow-from is rejected for a loopback bind",
                ));
            }
            return Ok(());
        }
        if allowed_sources.is_empty() {
            return Err(CoreError::invalid_spec(
                "a non-loopback bind requires at least one --allow-from CIDR",
            ));
        }
        let family = self.family();
        for source in allowed_sources {
            if source.family() != family {
                return Err(CoreError::invalid_spec(
                    "source prefix family must match the bind address family",
                ));
            }
        }
        Ok(())
    }

    /// Revalidate the stored bind.
    pub fn validate(&self) -> CoreResult<()> {
        match &self.kind {
            BindKind::Loopback { .. } => Ok(()),
            BindKind::Literal(addr) => {
                validate_application_addr(addr.ip())?;
                Port::new(addr.port())?;
                Ok(())
            }
            BindKind::Interface { name, .. } => {
                if let Some(port) = self.port() {
                    Port::new(port.get())?;
                }
                InterfaceName::new(name.as_str())?;
                Ok(())
            }
        }
    }
}

impl fmt::Display for BindSpec {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.kind {
            BindKind::Loopback { port: Some(port) } => write!(f, "127.0.0.1:{port}"),
            BindKind::Loopback { port: None } => f.write_str("127.0.0.1"),
            BindKind::Literal(addr) => write!(f, "{addr}"),
            BindKind::Interface {
                name,
                port: Some(port),
            } => write!(f, "interface:{name}:{port}"),
            BindKind::Interface { name, port: None } => write!(f, "interface:{name}"),
        }
    }
}

/// Validated source CIDR prefix restricted to private ranges.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct SourcePrefix {
    network: IpAddr,
    prefix_len: u8,
}

impl SourcePrefix {
    /// Parse and validate a private-range source CIDR.
    ///
    /// Catch-all, public, link-local, multicast, IPv4-mapped and cross-range
    /// prefixes are rejected.
    pub fn parse(input: &str) -> CoreResult<Self> {
        if input.is_empty() || !input.is_ascii() {
            return Err(CoreError::invalid_spec("source prefix must be ASCII CIDR"));
        }
        if input.bytes().any(|byte| {
            byte.is_ascii_control()
                || byte.is_ascii_whitespace()
                || matches!(byte, b'@' | b'?' | b'#' | b'*' | b'%' | b'[' | b']')
        }) {
            return Err(CoreError::invalid_spec(
                "source prefix contains a forbidden character",
            ));
        }
        let mut parts = input.split('/');
        let Some(addr_text) = parts.next() else {
            return Err(CoreError::invalid_spec("source prefix requires CIDR"));
        };
        let Some(prefix_text) = parts.next() else {
            return Err(CoreError::invalid_spec(
                "source prefix requires an explicit prefix length",
            ));
        };
        if parts.next().is_some()
            || prefix_text.is_empty()
            || !prefix_text.bytes().all(|byte| byte.is_ascii_digit())
        {
            return Err(CoreError::invalid_spec("malformed source CIDR"));
        }
        let prefix_len: u8 = prefix_text
            .parse()
            .map_err(|_| CoreError::invalid_spec("source prefix length overflow"))?;
        if prefix_len == 0 {
            return Err(CoreError::invalid_spec(
                "catch-all source prefix is rejected",
            ));
        }
        let (network, max_bits) = if addr_text.contains(':') {
            let v6: Ipv6Addr = addr_text
                .parse()
                .map_err(|_| CoreError::invalid_spec("invalid IPv6 source address"))?;
            if v6.to_ipv4_mapped().is_some() {
                return Err(CoreError::invalid_spec(
                    "IPv4-mapped IPv6 source prefix must be normalized to IPv4",
                ));
            }
            let network = mask_ip(IpAddr::V6(v6), prefix_len, 128)?;
            (network, 128_u8)
        } else {
            let Some(v4) = parse_canonical_ipv4(addr_text) else {
                return Err(CoreError::invalid_spec(
                    "invalid canonical IPv4 CIDR address",
                ));
            };
            let network = mask_ip(IpAddr::V4(v4), prefix_len, 32)?;
            (network, 32_u8)
        };
        if prefix_len > max_bits {
            return Err(CoreError::invalid_spec(
                "source prefix length exceeds address width",
            ));
        }
        if !prefix_is_private(network, prefix_len) {
            return Err(CoreError::invalid_spec(
                "source prefix must be inside RFC 1918 IPv4 or IPv6 unique-local space",
            ));
        }
        Ok(Self {
            network,
            prefix_len,
        })
    }

    /// Masked network address.
    pub const fn network(&self) -> IpAddr {
        self.network
    }

    /// Prefix length in bits.
    pub const fn prefix_len(&self) -> u8 {
        self.prefix_len
    }

    /// Address family of the prefix.
    pub const fn family(&self) -> IpFamily {
        match self.network {
            IpAddr::V4(_) => IpFamily::V4,
            IpAddr::V6(_) => IpFamily::V6,
        }
    }

    /// Whether an address is contained in this prefix.
    pub fn contains(&self, ip: IpAddr) -> bool {
        let ip = normalize_ip(ip);
        match (self.network, ip) {
            (IpAddr::V4(network), IpAddr::V4(ip)) => {
                let mask = mask_u32(self.prefix_len);
                (u32::from(network) & mask) == (u32::from(ip) & mask)
            }
            (IpAddr::V6(network), IpAddr::V6(ip)) => {
                let mask = mask_u128(self.prefix_len);
                (u128::from(network) & mask) == (u128::from(ip) & mask)
            }
            _ => false,
        }
    }

    /// Revalidate the stored prefix.
    pub fn validate(&self) -> CoreResult<()> {
        if self.prefix_len == 0 {
            return Err(CoreError::invalid_spec(
                "catch-all source prefix is rejected",
            ));
        }
        let width = match self.network {
            IpAddr::V4(_) => 32,
            IpAddr::V6(_) => 128,
        };
        if self.prefix_len > width || !prefix_is_private(self.network, self.prefix_len) {
            return Err(CoreError::invalid_spec(
                "source prefix is not a permitted private range",
            ));
        }
        Ok(())
    }
}

impl fmt::Display for SourcePrefix {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", self.network, self.prefix_len)
    }
}

fn mask_u32(prefix_len: u8) -> u32 {
    if prefix_len == 0 {
        0
    } else if prefix_len >= 32 {
        u32::MAX
    } else {
        u32::MAX << (32 - prefix_len)
    }
}

fn mask_u128(prefix_len: u8) -> u128 {
    if prefix_len == 0 {
        0
    } else if prefix_len >= 128 {
        u128::MAX
    } else {
        u128::MAX << (128 - prefix_len)
    }
}

fn mask_ip(ip: IpAddr, prefix_len: u8, width: u8) -> CoreResult<IpAddr> {
    if prefix_len > width {
        return Err(CoreError::invalid_spec(
            "source prefix length exceeds address width",
        ));
    }
    Ok(match ip {
        IpAddr::V4(v4) => IpAddr::V4(Ipv4Addr::from(u32::from(v4) & mask_u32(prefix_len))),
        IpAddr::V6(v6) => IpAddr::V6(Ipv6Addr::from(u128::from(v6) & mask_u128(prefix_len))),
    })
}

fn prefix_is_private(network: IpAddr, prefix_len: u8) -> bool {
    match network {
        IpAddr::V4(v4) => {
            let value = u32::from(v4);
            let ranges = [
                (u32::from(Ipv4Addr::new(10, 0, 0, 0)), 8_u8),
                (u32::from(Ipv4Addr::new(172, 16, 0, 0)), 12_u8),
                (u32::from(Ipv4Addr::new(192, 168, 0, 0)), 16_u8),
            ];
            ranges.iter().any(|(base, base_len)| {
                prefix_len >= *base_len && (value & mask_u32(*base_len)) == *base
            })
        }
        IpAddr::V6(v6) => {
            if prefix_len < 7 {
                return false;
            }
            let base = u128::from(Ipv6Addr::new(0xfc00, 0, 0, 0, 0, 0, 0, 0));
            (u128::from(v6) & mask_u128(7)) == base
        }
    }
}

/// ICE transport address-family filter.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum IpFamily {
    /// Automatic selection.
    #[default]
    Any,
    /// IPv4 only.
    V4,
    /// IPv6 only.
    V6,
}

impl IpFamily {
    /// Parse `any`, `v4` or `v6`.
    pub fn parse(input: &str) -> CoreResult<Self> {
        match input {
            "any" | "auto" => Ok(Self::Any),
            "v4" | "ipv4" => Ok(Self::V4),
            "v6" | "ipv6" => Ok(Self::V6),
            _ => Err(CoreError::invalid_spec("IP family must be any, v4 or v6")),
        }
    }

    /// Stable identifier.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Any => "any",
            Self::V4 => "v4",
            Self::V6 => "v6",
        }
    }
}

/// Matrix TURN relay mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum TurnMode {
    /// No TURN relays.
    #[default]
    Off,
    /// Use authenticated homeserver-provided TURN relays.
    Matrix,
}

impl TurnMode {
    /// Parse `off` or `matrix`.
    pub fn parse(input: &str) -> CoreResult<Self> {
        match input {
            "off" => Ok(Self::Off),
            "matrix" => Ok(Self::Matrix),
            _ => Err(CoreError::invalid_spec("TURN mode must be off or matrix")),
        }
    }

    /// Stable identifier.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Off => "off",
            Self::Matrix => "matrix",
        }
    }
}

impl fmt::Display for TurnMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Validated STUN URI.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct StunUri(String);

impl StunUri {
    /// Parse and validate a `stun:host:port` URI.
    ///
    /// Embedded credentials, unknown schemes, unbracketed IPv6 and missing
    /// ports are rejected.
    pub fn parse(input: &str) -> CoreResult<Self> {
        let canonical = parse_stun_uri(input)?;
        Ok(Self(canonical))
    }

    /// Revalidate the stored URI.
    pub fn validate(&self) -> CoreResult<()> {
        let canonical = parse_stun_uri(&self.0)?;
        if canonical == self.0 {
            Ok(())
        } else {
            Err(CoreError::invalid_spec("STUN URI is not canonical"))
        }
    }

    /// Borrow the canonical URI.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

fn parse_stun_uri(input: &str) -> CoreResult<String> {
    if input.is_empty() || !input.is_ascii() {
        return Err(CoreError::invalid_spec("STUN URI must be non-empty ASCII"));
    }
    if input.bytes().any(|byte| {
        byte.is_ascii_control()
            || byte.is_ascii_whitespace()
            || matches!(byte, b'@' | b'/' | b'?' | b'#' | b'*' | b'%')
    }) {
        return Err(CoreError::invalid_spec(
            "STUN URI contains a forbidden character or credential",
        ));
    }
    let Some(rest) = input.strip_prefix("stun:") else {
        return Err(CoreError::invalid_spec(
            "STUN URI must use the stun: scheme",
        ));
    };
    if rest.is_empty() {
        return Err(CoreError::invalid_spec("STUN URI requires a host and port"));
    }
    if let Some(bracketed) = rest.strip_prefix('[') {
        let Some((inside, after)) = bracketed.split_once(']') else {
            return Err(CoreError::invalid_spec(
                "bracketed STUN IPv6 address is missing closing bracket",
            ));
        };
        let Some(port_text) = after.strip_prefix(':') else {
            return Err(CoreError::invalid_spec(
                "STUN URI requires an explicit port",
            ));
        };
        if inside.is_empty() || after.contains(']') {
            return Err(CoreError::invalid_spec("invalid STUN IPv6 address"));
        }
        let ipv6: Ipv6Addr = inside
            .parse()
            .map_err(|_| CoreError::invalid_spec("invalid STUN IPv6 address"))?;
        let port = Port::parse(port_text)?;
        return Ok(format!("stun:[{ipv6}]:{}", port.get()));
    }
    if rest.contains('[') || rest.contains(']') {
        return Err(CoreError::invalid_spec(
            "bracketed STUN address must start the host",
        ));
    }
    if rest.matches(':').count() != 1 {
        return Err(CoreError::invalid_spec(
            "STUN URI requires host:port with IPv6 in brackets",
        ));
    }
    let Some((host, port_text)) = rest.split_once(':') else {
        return Err(CoreError::invalid_spec("STUN URI requires host:port"));
    };
    if host.is_empty() {
        return Err(CoreError::invalid_spec("STUN host is empty"));
    }
    let port = Port::parse(port_text)?;
    if let Some(v4) = parse_canonical_ipv4(host) {
        return Ok(format!("stun:{v4}:{}", port.get()));
    }
    if looks_numeric_host(host) {
        return Err(CoreError::invalid_spec(
            "ambiguous or malformed numeric STUN host",
        ));
    }
    validate_dns_host(host)?;
    Ok(format!("stun:{host}:{}", port.get()))
}

impl fmt::Display for StunUri {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// STUN server selection policy.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum StunPolicy {
    /// Built-in public default.
    #[default]
    Default,
    /// Explicit replacement list.
    Replacement(Vec<StunUri>),
    /// STUN disabled.
    Disabled,
}

impl StunPolicy {
    /// Build a replacement list. An empty list disables STUN.
    pub fn replacement<I, S>(uris: I) -> CoreResult<Self>
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        let mut parsed = Vec::new();
        for uri in uris {
            parsed.push(StunUri::parse(uri.as_ref())?);
        }
        if parsed.is_empty() {
            Ok(Self::Disabled)
        } else {
            Ok(Self::Replacement(parsed))
        }
    }

    /// Build from raw CLI selection, rejecting simultaneous `--stun` and
    /// `--no-stun`.
    pub fn from_cli<I, S>(stun_uris: I, no_stun: bool) -> CoreResult<Self>
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        let uris: Vec<String> = stun_uris
            .into_iter()
            .map(|uri| uri.as_ref().to_owned())
            .collect();
        if no_stun && !uris.is_empty() {
            return Err(CoreError::invalid_spec(
                "--stun and --no-stun cannot be combined",
            ));
        }
        if no_stun {
            return Ok(Self::Disabled);
        }
        if uris.is_empty() {
            return Ok(Self::Default);
        }
        Self::replacement(uris)
    }

    /// Build from an optional configured list; `Some(empty)` disables STUN.
    pub fn from_config<I, S>(configured: Option<I>) -> CoreResult<Self>
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        match configured {
            None => Ok(Self::Default),
            Some(iter) => Self::replacement(iter),
        }
    }

    /// STUN disabled explicitly.
    pub const fn disabled() -> Self {
        Self::Disabled
    }

    /// Whether STUN is disabled.
    pub const fn is_disabled(&self) -> bool {
        matches!(self, Self::Disabled)
    }

    /// Revalidate the policy.
    pub fn validate(&self) -> CoreResult<()> {
        match self {
            Self::Default | Self::Disabled => Ok(()),
            Self::Replacement(uris) => {
                if uris.is_empty() {
                    return Err(CoreError::invalid_spec(
                        "STUN replacement list must not be empty; use disabled",
                    ));
                }
                for uri in uris {
                    uri.validate()?;
                }
                Ok(())
            }
        }
    }
}

/// Complete validated ICE policy for one job.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IcePolicy {
    stun: StunPolicy,
    turn: TurnMode,
    relay_only: bool,
    ip_family: IpFamily,
}

impl Default for IcePolicy {
    fn default() -> Self {
        Self::default_policy()
    }
}

impl IcePolicy {
    /// Construct and validate an ICE policy.
    pub fn new(
        stun: StunPolicy,
        turn: TurnMode,
        relay_only: bool,
        ip_family: IpFamily,
    ) -> CoreResult<Self> {
        let policy = Self {
            stun,
            turn,
            relay_only,
            ip_family,
        };
        policy.validate()?;
        Ok(policy)
    }

    /// Built-in policy: default public STUN, TURN off, automatic family.
    pub fn default_policy() -> Self {
        Self {
            stun: StunPolicy::Default,
            turn: TurnMode::Off,
            relay_only: false,
            ip_family: IpFamily::Any,
        }
    }

    /// Resolve raw CLI options into a validated policy.
    pub fn from_cli_options<I, S>(
        stun_uris: I,
        no_stun: bool,
        turn: TurnMode,
        relay_only: bool,
        ip_family: IpFamily,
    ) -> CoreResult<Self>
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        let stun = StunPolicy::from_cli(stun_uris, no_stun)?;
        Self::new(stun, turn, relay_only, ip_family)
    }

    /// STUN selection.
    pub const fn stun(&self) -> &StunPolicy {
        &self.stun
    }

    /// TURN mode.
    pub const fn turn(&self) -> TurnMode {
        self.turn
    }

    /// Whether relay-only is enforced.
    pub const fn is_relay_only(&self) -> bool {
        self.relay_only
    }

    /// ICE address-family filter.
    pub const fn ip_family(&self) -> IpFamily {
        self.ip_family
    }

    /// Effective STUN URIs after relay-only suppression.
    pub fn effective_stun_uris(&self) -> Vec<String> {
        if self.relay_only {
            return Vec::new();
        }
        match &self.stun {
            StunPolicy::Default => vec![DEFAULT_STUN_URI.to_owned()],
            StunPolicy::Replacement(uris) => uris.iter().map(ToString::to_string).collect(),
            StunPolicy::Disabled => Vec::new(),
        }
    }

    /// Whether standalone STUN is effectively disabled.
    pub fn stun_effectively_disabled(&self) -> bool {
        self.relay_only || self.stun.is_disabled()
    }

    /// Revalidate the policy and cross-field constraints.
    pub fn validate(&self) -> CoreResult<()> {
        self.stun.validate()?;
        if self.relay_only {
            if self.turn != TurnMode::Matrix {
                return Err(CoreError::invalid_spec(
                    "--relay-only requires an effective --turn matrix policy",
                ));
            }
            if matches!(self.stun, StunPolicy::Replacement(_)) {
                return Err(CoreError::invalid_spec(
                    "--relay-only rejects an explicit --stun list",
                ));
            }
        }
        Ok(())
    }
}

fn validate_hex_id(value: &str) -> CoreResult<()> {
    if value.len() != 32 {
        return Err(CoreError::invalid_spec(
            "identifier must be exactly 32 lowercase hexadecimal characters",
        ));
    }
    if !value
        .bytes()
        .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    {
        return Err(CoreError::invalid_spec(
            "identifier must contain only lowercase hexadecimal characters",
        ));
    }
    Ok(())
}

macro_rules! define_hex_id {
    ($(#[$meta:meta])* $name:ident) => {
        $(#[$meta])*
        #[derive(Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
        pub struct $name(String);

        impl $name {
            /// Parse a 128-bit lowercase hexadecimal identifier.
            pub fn new(value: &str) -> CoreResult<Self> {
                validate_hex_id(value)?;
                Ok(Self(value.to_owned()))
            }

            /// Format 16 bytes as lowercase hexadecimal.
            pub fn from_bytes(bytes: [u8; 16]) -> Self {
                const HEX: &[u8; 16] = b"0123456789abcdef";
                let mut output = String::with_capacity(32);
                for byte in bytes {
                    output.push(HEX[(byte >> 4) as usize] as char);
                    output.push(HEX[(byte & 0x0f) as usize] as char);
                }
                Self(output)
            }

            /// Revalidate the stored identifier.
            pub fn validate(&self) -> CoreResult<()> {
                validate_hex_id(&self.0)
            }

            /// Borrow the identifier.
            pub fn as_str(&self) -> &str {
                &self.0
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(&self.0)
            }
        }

        impl fmt::Debug for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.debug_tuple(stringify!($name)).field(&self.0).finish()
            }
        }

        impl FromStr for $name {
            type Err = CoreError;

            fn from_str(s: &str) -> Result<Self, Self::Err> {
                Self::new(s)
            }
        }
    };
}

define_hex_id!(
    /// Granted session identifier (128-bit lowercase hex).
    SessionId
);
define_hex_id!(
    /// One connect attempt identifier (128-bit lowercase hex).
    AttemptId
);
define_hex_id!(
    /// Correlation identifier for a reply (128-bit lowercase hex).
    RequestId
);
define_hex_id!(
    /// Enrollment challenge identifier (128-bit lowercase hex).
    ChallengeId
);

/// Listener generation number. Zero is rejected.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Generation(u64);

impl Generation {
    /// Create a nonzero generation.
    pub fn new(value: u64) -> CoreResult<Self> {
        if value == 0 {
            return Err(CoreError::invalid_spec("generation must be nonzero"));
        }
        Ok(Self(value))
    }

    /// Numeric generation.
    pub const fn get(self) -> u64 {
        self.0
    }

    /// Checked successor generation.
    pub fn next(self) -> CoreResult<Self> {
        self.0
            .checked_add(1)
            .ok_or_else(|| CoreError::invalid_spec("generation overflow"))
            .and_then(Self::new)
    }
}

impl fmt::Display for Generation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

/// Opaque Matrix device identifier.
#[derive(Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct DeviceId(String);

impl DeviceId {
    /// Validate an opaque Matrix device ID.
    pub fn new(value: &str) -> CoreResult<Self> {
        let bytes = value.as_bytes();
        if bytes.is_empty() || bytes.len() > MAX_DEVICE_ID_BYTES {
            return Err(CoreError::invalid_spec(
                "device ID must be 1 to 255 printable ASCII bytes",
            ));
        }
        if !bytes.iter().all(u8::is_ascii_graphic) {
            return Err(CoreError::invalid_spec(
                "device ID must contain printable ASCII characters only",
            ));
        }
        Ok(Self(value.to_owned()))
    }

    /// Revalidate the stored device ID.
    pub fn validate(&self) -> CoreResult<()> {
        Self::new(&self.0).map(|_| ())
    }

    /// Borrow the device ID.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for DeviceId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl fmt::Debug for DeviceId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("DeviceId").field(&self.0).finish()
    }
}

impl FromStr for DeviceId {
    type Err = CoreError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::new(s)
    }
}

/// Local daemon job identifier.
#[derive(Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct JobId(String);

impl JobId {
    /// Validate a job identifier.
    pub fn new(value: &str) -> CoreResult<Self> {
        let bytes = value.as_bytes();
        if bytes.is_empty() || bytes.len() > 64 || !value.is_ascii() {
            return Err(CoreError::invalid_spec(
                "job ID must be 1 to 64 ASCII characters",
            ));
        }
        if !bytes[0].is_ascii_alphanumeric() {
            return Err(CoreError::invalid_spec(
                "job ID must start with an ASCII letter or digit",
            ));
        }
        if !bytes[1..]
            .iter()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
        {
            return Err(CoreError::invalid_spec(
                "job ID contains an unsupported character",
            ));
        }
        Ok(Self(value.to_owned()))
    }

    /// Borrow the job identifier.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for JobId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl fmt::Debug for JobId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("JobId").field(&self.0).finish()
    }
}

/// Verification state reported by the trusted Matrix adapter.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PeerVerification {
    /// Cross-signing verification succeeded for the pinned key.
    Verified,
    /// The peer key is not verified.
    Unverified,
    /// Verification state is unavailable or unknown.
    Unknown,
}

/// Explicit mxcat approval state for a verified peer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PeerApproval {
    /// Explicit local approval exists for the exact peer key.
    Approved,
    /// No approval exists.
    Unapproved,
    /// Approval state is unavailable or unknown.
    Unknown,
}

/// Opaque peer identity produced by the trusted Matrix adapter.
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct VerifiedPeer {
    device_id: DeviceId,
    key_fingerprint: String,
    verification: PeerVerification,
    approval: PeerApproval,
}

impl VerifiedPeer {
    /// Create a fully verified and explicitly approved peer.
    pub fn trusted(device_id: DeviceId, key_fingerprint: impl Into<String>) -> CoreResult<Self> {
        Self::from_adapter(
            device_id,
            key_fingerprint,
            PeerVerification::Verified,
            PeerApproval::Approved,
        )
    }

    /// Construct from trusted adapter observations.
    ///
    /// Only the trusted Matrix adapter should call this. The authorizer still
    /// checks every state explicitly and fails closed on unknown or weaker
    /// values.
    pub fn from_adapter(
        device_id: DeviceId,
        key_fingerprint: impl Into<String>,
        verification: PeerVerification,
        approval: PeerApproval,
    ) -> CoreResult<Self> {
        let fingerprint = key_fingerprint.into();
        if fingerprint.is_empty()
            || fingerprint.len() > 512
            || fingerprint
                .bytes()
                .any(|byte| byte.is_ascii_control() || byte.is_ascii_whitespace())
        {
            return Err(CoreError::invalid_spec(
                "peer key fingerprint must be non-empty printable token text",
            ));
        }
        Ok(Self {
            device_id,
            key_fingerprint: fingerprint,
            verification,
            approval,
        })
    }

    /// Peer device identifier.
    pub const fn device_id(&self) -> &DeviceId {
        &self.device_id
    }

    /// Verification state observed by the adapter.
    pub const fn verification(&self) -> PeerVerification {
        self.verification
    }

    /// Approval state observed by the adapter.
    pub const fn approval(&self) -> PeerApproval {
        self.approval
    }

    /// Bound verified peer key fingerprint used for authorization bindings.
    ///
    /// The trusted adapter supplies the full SHA-256 key fingerprint (or an
    /// equivalent exact key binding), never the short display fingerprint. The
    /// value is printable token text and is redacted from `Debug` output.
    pub fn key_fingerprint(&self) -> &str {
        &self.key_fingerprint
    }

    /// Whether the peer key is verified.
    pub const fn is_verified(&self) -> bool {
        matches!(self.verification, PeerVerification::Verified)
    }

    /// Whether explicit local approval exists.
    pub const fn is_approved(&self) -> bool {
        matches!(self.approval, PeerApproval::Approved)
    }
}

impl fmt::Debug for VerifiedPeer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VerifiedPeer")
            .field("device_id", &self.device_id)
            .field("verification", &self.verification)
            .field("approval", &self.approval)
            .field("key_fingerprint", &"<redacted>")
            .finish()
    }
}

impl fmt::Display for VerifiedPeer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "peer {}", self.device_id)
    }
}

/// Verified control-channel context presented to the policy layer.
#[derive(Clone)]
pub struct VerifiedSessionContext {
    session_id: SessionId,
    generation: Generation,
    peer: VerifiedPeer,
    dtls_bound: bool,
    method: AuthorizationMethod,
    decision_timeout: DurationMs,
}

impl VerifiedSessionContext {
    /// Construct a context bound to an authenticated control channel.
    pub fn new(
        session_id: SessionId,
        generation: Generation,
        peer: VerifiedPeer,
        dtls_bound: bool,
        method: AuthorizationMethod,
    ) -> CoreResult<Self> {
        let context = Self {
            session_id,
            generation,
            peer,
            dtls_bound,
            method,
            decision_timeout: DEFAULT_PENDING_DECISION_TIMEOUT,
        };
        context.validate()?;
        Ok(context)
    }

    /// Replace the bounded deadline for a pending policy decision.
    pub fn with_decision_timeout(mut self, timeout: DurationMs) -> CoreResult<Self> {
        self.decision_timeout = timeout;
        self.validate()?;
        Ok(self)
    }

    /// Session identifier.
    pub const fn session_id(&self) -> &SessionId {
        &self.session_id
    }

    /// Listener generation.
    pub const fn generation(&self) -> Generation {
        self.generation
    }

    /// Peer identity and trust state.
    pub const fn peer(&self) -> &VerifiedPeer {
        &self.peer
    }

    /// Whether the DTLS fingerprint is bound to this encrypted channel.
    pub const fn dtls_bound(&self) -> bool {
        self.dtls_bound
    }

    /// Authorization method requested in HELLO.
    pub const fn method(&self) -> &AuthorizationMethod {
        &self.method
    }

    /// Bounded pending-decision deadline.
    pub const fn decision_timeout(&self) -> DurationMs {
        self.decision_timeout
    }

    /// Revalidate context fields.
    pub fn validate(&self) -> CoreResult<()> {
        self.session_id.validate()?;
        if self.generation.get() == 0 {
            return Err(CoreError::invalid_spec("generation must be nonzero"));
        }
        if self.decision_timeout.is_zero() {
            return Err(CoreError::invalid_spec(
                "pending decision deadline must be positive",
            ));
        }
        Ok(())
    }
}

impl fmt::Debug for VerifiedSessionContext {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VerifiedSessionContext")
            .field("session_id", &self.session_id)
            .field("generation", &self.generation)
            .field("peer_device_id", self.peer.device_id())
            .field("dtls_bound", &self.dtls_bound)
            .field("method", &self.method.as_str())
            .field("decision_timeout", &self.decision_timeout)
            .finish()
    }
}

impl fmt::Display for VerifiedSessionContext {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "VerifiedSessionContext(session={}, generation={})",
            self.session_id, self.generation
        )
    }
}

/// Opaque handle to a pending authorization decision.
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct ChallengeHandle {
    challenge_id: ChallengeId,
    session_id: SessionId,
    generation: Generation,
    deadline: DurationMs,
}

impl ChallengeHandle {
    /// Create a pending-decision handle with a bounded deadline.
    pub fn new(
        challenge_id: ChallengeId,
        session_id: SessionId,
        generation: Generation,
        deadline: DurationMs,
    ) -> CoreResult<Self> {
        if deadline.is_zero() {
            return Err(CoreError::invalid_spec(
                "challenge deadline must be positive",
            ));
        }
        Ok(Self {
            challenge_id,
            session_id,
            generation,
            deadline,
        })
    }

    /// Challenge identifier.
    pub const fn challenge_id(&self) -> &ChallengeId {
        &self.challenge_id
    }

    /// Bound session identifier.
    pub const fn session_id(&self) -> &SessionId {
        &self.session_id
    }

    /// Bound listener generation.
    pub const fn generation(&self) -> Generation {
        self.generation
    }

    /// Decision deadline relative to authorization start.
    pub const fn deadline(&self) -> DurationMs {
        self.deadline
    }

    /// Whether evaluated elapsed time has reached the deadline.
    pub const fn is_expired(&self, elapsed: DurationMs) -> bool {
        elapsed.as_millis() >= self.deadline.as_millis()
    }
}

impl fmt::Debug for ChallengeHandle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ChallengeHandle")
            .field("session_id", &self.session_id)
            .field("generation", &self.generation)
            .field("deadline", &self.deadline)
            .field("challenge_id", &"<opaque>")
            .finish()
    }
}

impl fmt::Display for ChallengeHandle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "ChallengeHandle(session={}, generation={})",
            self.session_id, self.generation
        )
    }
}

/// Validated listener job specification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ListenSpec {
    /// Service name.
    pub name: ServiceName,
    /// Fixed target endpoint reachable only from the listener daemon.
    pub target: TargetEndpoint,
    /// Capacity mode.
    pub mode: Mode,
    /// Heartbeat interval.
    pub heartbeat: DurationMs,
    /// Lease timeout, at least three heartbeat intervals.
    pub timeout: DurationMs,
    /// Handshake deadline from grant through validated HELLO.
    pub handshake_timeout: DurationMs,
    /// Required authorization method (defaults to `device-v1`).
    pub authorization_method: AuthorizationMethod,
    /// Sticky TOTP binding metadata when `authorization_method` is `totp-v1`.
    pub totp_binding: Option<TotpBinding>,
    /// ICE policy.
    pub ice: IcePolicy,
}

impl ListenSpec {
    /// Create a listener specification with built-in defaults.
    pub fn new(name: ServiceName, target: TargetEndpoint) -> CoreResult<Self> {
        let spec = Self {
            name,
            target,
            mode: Mode::Exclusive,
            heartbeat: DEFAULT_HEARTBEAT,
            timeout: DEFAULT_TIMEOUT,
            handshake_timeout: DEFAULT_HANDSHAKE_TIMEOUT,
            authorization_method: AuthorizationMethod::DeviceV1,
            totp_binding: None,
            ice: IcePolicy::default_policy(),
        };
        spec.validate()?;
        Ok(spec)
    }

    /// Revalidate timing, mode, target and ICE constraints.
    pub fn validate(&self) -> CoreResult<()> {
        self.name.validate()?;
        self.target.validate()?;
        self.mode.validate()?;
        validate_positive("heartbeat", self.heartbeat)?;
        validate_positive("timeout", self.timeout)?;
        validate_positive("handshake timeout", self.handshake_timeout)?;
        validate_max("heartbeat interval", self.heartbeat, MAX_HEARTBEAT_MS)?;
        validate_max("lease timeout", self.timeout, MAX_LEASE_TIMEOUT_MS)?;
        validate_max(
            "handshake timeout",
            self.handshake_timeout,
            MAX_HANDSHAKE_LIMIT_MS,
        )?;
        match self.authorization_method {
            AuthorizationMethod::DeviceV1 => {
                if self.totp_binding.is_some() {
                    return Err(CoreError::invalid_spec(
                        "device-v1 listener policy cannot carry TOTP binding metadata",
                    ));
                }
            }
            AuthorizationMethod::TotpV1 => {
                let binding = self.totp_binding.as_ref().ok_or_else(|| {
                    CoreError::invalid_spec(
                        "totp-v1 listener policy requires sticky binding metadata",
                    )
                })?;
                binding.validate()?;
                if binding.service() != &self.name {
                    return Err(CoreError::invalid_spec(
                        "TOTP binding service does not match the listener service",
                    ));
                }
            }
            AuthorizationMethod::Unsupported(_) => {
                return Err(CoreError::auth_unsupported(
                    "listener authorization method is unsupported",
                ));
            }
        }
        let minimum_timeout = self.heartbeat.checked_mul(MIN_TIMEOUT_HEARTBEATS)?;
        if self.timeout < minimum_timeout {
            return Err(CoreError::invalid_spec(
                "timeout must be at least three heartbeat intervals",
            ));
        }
        self.ice.validate()?;
        Ok(())
    }

    /// Replace and validate the target endpoint.
    pub fn with_target(mut self, target: TargetEndpoint) -> CoreResult<Self> {
        self.target = target;
        self.validate()?;
        Ok(self)
    }

    /// Replace and validate the mode.
    pub fn with_mode(mut self, mode: Mode) -> CoreResult<Self> {
        self.mode = mode;
        self.validate()?;
        Ok(self)
    }

    /// Replace and validate the heartbeat interval.
    pub fn with_heartbeat(mut self, heartbeat: DurationMs) -> CoreResult<Self> {
        self.heartbeat = heartbeat;
        self.validate()?;
        Ok(self)
    }

    /// Replace and validate the lease timeout.
    pub fn with_timeout(mut self, timeout: DurationMs) -> CoreResult<Self> {
        self.timeout = timeout;
        self.validate()?;
        Ok(self)
    }

    /// Replace and validate the handshake timeout.
    pub fn with_handshake_timeout(mut self, timeout: DurationMs) -> CoreResult<Self> {
        self.handshake_timeout = timeout;
        self.validate()?;
        Ok(self)
    }

    /// Replace and validate the ICE policy.
    pub fn with_ice(mut self, ice: IcePolicy) -> CoreResult<Self> {
        self.ice = ice;
        self.validate()?;
        Ok(self)
    }

    /// Require TOTP authorization with sticky binding metadata.
    pub fn with_totp_binding(mut self, binding: TotpBinding) -> CoreResult<Self> {
        self.authorization_method = AuthorizationMethod::TotpV1;
        self.totp_binding = Some(binding);
        self.validate()?;
        Ok(self)
    }

    /// Required authorization method advertised in grants.
    pub const fn authorization_method(&self) -> &AuthorizationMethod {
        &self.authorization_method
    }

    /// Sticky TOTP binding metadata when TOTP is required.
    pub const fn totp_binding(&self) -> Option<&TotpBinding> {
        self.totp_binding.as_ref()
    }
}

/// Validated connector job specification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConnectSpec {
    /// Service name.
    pub name: ServiceName,
    /// Connector local bind.
    pub bind: BindSpec,
    /// Source restriction for a non-loopback bind.
    pub allowed_sources: Vec<SourcePrefix>,
    /// Optional selected remote device.
    pub peer: Option<DeviceId>,
    /// Busy-retry wait budget. Zero permits one attempt only.
    pub wait: DurationMs,
    /// Discovery collection window.
    pub discovery_timeout: DurationMs,
    /// ICE policy.
    pub ice: IcePolicy,
}

impl ConnectSpec {
    /// Create a connector specification with built-in defaults.
    pub fn new(name: ServiceName, bind: BindSpec) -> CoreResult<Self> {
        let spec = Self {
            name,
            bind,
            allowed_sources: Vec::new(),
            peer: None,
            wait: DEFAULT_WAIT,
            discovery_timeout: DEFAULT_DISCOVERY_TIMEOUT,
            ice: IcePolicy::default_policy(),
        };
        spec.validate()?;
        Ok(spec)
    }

    /// Create a connector specification with an explicit bind and source
    /// policy.
    pub fn new_with_sources(
        name: ServiceName,
        bind: BindSpec,
        allowed_sources: Vec<SourcePrefix>,
    ) -> CoreResult<Self> {
        let mut spec = Self::new(name, BindSpec::default())?;
        spec.bind = bind;
        spec.allowed_sources = allowed_sources;
        spec.validate()?;
        Ok(spec)
    }

    /// Replace and validate the local bind.
    pub fn with_bind(mut self, bind: BindSpec) -> CoreResult<Self> {
        self.bind = bind;
        self.validate()?;
        Ok(self)
    }

    /// Revalidate bind, source policy, timings and ICE constraints.
    pub fn validate(&self) -> CoreResult<()> {
        self.name.validate()?;
        self.bind.validate()?;
        self.bind.validate_source_policy(&self.allowed_sources)?;
        if let Some(peer) = &self.peer {
            peer.validate()?;
        }
        validate_positive("discovery timeout", self.discovery_timeout)?;
        self.ice.validate()?;
        Ok(())
    }

    /// Replace and validate the allowed source prefixes.
    pub fn with_allowed_sources(mut self, sources: Vec<SourcePrefix>) -> CoreResult<Self> {
        self.allowed_sources = sources;
        self.validate()?;
        Ok(self)
    }

    /// Replace and validate the selected peer.
    pub fn with_peer(mut self, peer: Option<DeviceId>) -> CoreResult<Self> {
        self.peer = peer;
        self.validate()?;
        Ok(self)
    }

    /// Replace and validate the wait budget.
    pub fn with_wait(mut self, wait: DurationMs) -> CoreResult<Self> {
        self.wait = wait;
        self.validate()?;
        Ok(self)
    }

    /// Replace and validate the discovery timeout.
    pub fn with_discovery_timeout(mut self, timeout: DurationMs) -> CoreResult<Self> {
        self.discovery_timeout = timeout;
        self.validate()?;
        Ok(self)
    }

    /// Replace and validate the ICE policy.
    pub fn with_ice(mut self, ice: IcePolicy) -> CoreResult<Self> {
        self.ice = ice;
        self.validate()?;
        Ok(self)
    }
}

fn validate_positive(name: &str, duration: DurationMs) -> CoreResult<()> {
    if duration.is_zero() {
        Err(CoreError::invalid_spec(format!("{name} must be positive")))
    } else {
        Ok(())
    }
}

fn validate_max(name: &str, duration: DurationMs, max_millis: u64) -> CoreResult<()> {
    if duration.as_millis() > max_millis {
        Err(CoreError::invalid_spec(format!(
            "{name} exceeds the protocol maximum of {max_millis} ms"
        )))
    } else {
        Ok(())
    }
}
