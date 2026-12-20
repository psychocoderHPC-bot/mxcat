// SPDX-FileCopyrightText: 2026 mxcat contributors
// SPDX-License-Identifier: MPL-2.0

//! Endpoint parsing, role validation and canonicalization for TCP jobs.
//!
//! Parsing is pure and runs both at the CLI boundary and again inside the
//! daemon. It distinguishes malformed input from addresses that are
//! syntactically valid but outside the v1 application address policy.

use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::str::FromStr;

use mxcat_core::model::validate_application_addr;
use mxcat_core::{BindSpec, CoreError, ErrorCode, ExitStatus, Port, SourcePrefix, TargetEndpoint};

/// Stable TCP adapter error code.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TcpErrorCode {
    /// Malformed endpoint, selector combination or argument value.
    InvalidEndpoint,
    /// Syntactically valid address outside the permitted application ranges.
    TargetAddressDenied,
    /// Explicit bind address is not currently assigned locally.
    BindNotLocal,
    /// Named interface has no unique eligible IPv4 address.
    BindAddressRequired,
    /// Non-loopback bind has no explicit source policy.
    SourcePolicyRequired,
    /// Local listen address is already in use.
    AddressInUse,
    /// Listener-side target hostname resolution failed.
    TargetResolutionFailed,
    /// Other local socket construction or I/O failure.
    LocalSocketFailure,
}

impl TcpErrorCode {
    /// Stable uppercase code string.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::InvalidEndpoint => "INVALID_ENDPOINT",
            Self::TargetAddressDenied => "TARGET_ADDRESS_DENIED",
            Self::BindNotLocal => "BIND_NOT_LOCAL",
            Self::BindAddressRequired => "BIND_ADDRESS_REQUIRED",
            Self::SourcePolicyRequired => "SOURCE_POLICY_REQUIRED",
            Self::AddressInUse => "ADDRESS_IN_USE",
            Self::TargetResolutionFailed => "TARGET_RESOLUTION_FAILED",
            Self::LocalSocketFailure => "LOCAL_SOCKET_FAILURE",
        }
    }
}

/// TCP endpoint, policy and socket error.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TcpError {
    /// Malformed endpoint, selector combination or argument value.
    InvalidEndpoint(String),
    /// Syntactically valid address outside the permitted application ranges.
    TargetAddressDenied(String),
    /// Explicit bind address is not currently assigned locally.
    BindNotLocal(String),
    /// Named interface has no unique eligible IPv4 address.
    BindAddressRequired(String),
    /// Non-loopback bind has no explicit source policy.
    SourcePolicyRequired(String),
    /// Local listen address is already in use.
    AddressInUse(String),
    /// Listener-side target hostname resolution failed.
    TargetResolutionFailed(String),
    /// Other local socket construction or I/O failure.
    LocalSocketFailure(String),
}

impl TcpError {
    /// Stable error code.
    pub const fn code(&self) -> TcpErrorCode {
        match self {
            Self::InvalidEndpoint(_) => TcpErrorCode::InvalidEndpoint,
            Self::TargetAddressDenied(_) => TcpErrorCode::TargetAddressDenied,
            Self::BindNotLocal(_) => TcpErrorCode::BindNotLocal,
            Self::BindAddressRequired(_) => TcpErrorCode::BindAddressRequired,
            Self::SourcePolicyRequired(_) => TcpErrorCode::SourcePolicyRequired,
            Self::AddressInUse(_) => TcpErrorCode::AddressInUse,
            Self::TargetResolutionFailed(_) => TcpErrorCode::TargetResolutionFailed,
            Self::LocalSocketFailure(_) => TcpErrorCode::LocalSocketFailure,
        }
    }

    /// Stable uppercase code string.
    pub const fn code_str(&self) -> &'static str {
        self.code().as_str()
    }

    /// Local diagnostic detail. Callers do not forward it to remote peers.
    pub fn detail(&self) -> &str {
        match self {
            Self::InvalidEndpoint(detail)
            | Self::TargetAddressDenied(detail)
            | Self::BindNotLocal(detail)
            | Self::BindAddressRequired(detail)
            | Self::SourcePolicyRequired(detail)
            | Self::AddressInUse(detail)
            | Self::TargetResolutionFailed(detail)
            | Self::LocalSocketFailure(detail) => detail,
        }
    }

    /// Corresponding broad core error code.
    pub const fn core_code(&self) -> ErrorCode {
        match self {
            Self::InvalidEndpoint(_)
            | Self::TargetAddressDenied(_)
            | Self::BindAddressRequired(_)
            | Self::SourcePolicyRequired(_) => ErrorCode::InvalidSpec,
            Self::BindNotLocal(_) | Self::AddressInUse(_) | Self::LocalSocketFailure(_) => {
                ErrorCode::LocalSocketFailure
            }
            Self::TargetResolutionFailed(_) => ErrorCode::NetworkFailure,
        }
    }

    /// Process exit status for local reporting.
    ///
    /// `BIND_ADDRESS_REQUIRED` keeps its specific code but maps to the local
    /// socket category documented for CLI and IPC consumers.
    pub const fn exit_status(&self) -> ExitStatus {
        match self {
            Self::BindAddressRequired(_) => ExitStatus::LocalSocket,
            _ => self.core_code().exit_status(),
        }
    }

    /// Convert into a core error while retaining the specific code in detail.
    pub fn to_core_error(&self) -> CoreError {
        CoreError::new(
            self.core_code(),
            format!("{}: {}", self.code_str(), self.detail()),
        )
    }
}

impl fmt::Display for TcpError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.code_str(), self.detail())
    }
}

impl std::error::Error for TcpError {}

impl From<TcpError> for CoreError {
    fn from(error: TcpError) -> Self {
        error.to_core_error()
    }
}

/// Result alias for the TCP endpoint policy layer.
pub type TcpResult<T> = Result<T, TcpError>;

/// Normalize an IPv4-mapped IPv6 address to IPv4.
pub fn normalize_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => IpAddr::V4(v4),
            None => IpAddr::V6(v6),
        },
        IpAddr::V4(v4) => IpAddr::V4(v4),
    }
}

/// Raw endpoint selector values shared by `listen` and `connect`.
///
/// Field order is irrelevant; the resolvers reject selectors that belong to
/// the other role or conflict with each other.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct EndpointSelectors {
    /// Explicit target endpoint for `listen`.
    pub target: Option<String>,
    /// Explicit literal bind for `connect`.
    pub bind: Option<String>,
    /// Named interface for `connect`.
    pub interface: Option<String>,
    /// Port-only shorthand.
    pub port: Option<String>,
}

impl EndpointSelectors {
    /// Build selector values for a listener command.
    pub fn listen(target: Option<&str>, port: Option<&str>) -> Self {
        Self {
            target: target.map(str::to_owned),
            bind: None,
            interface: None,
            port: port.map(str::to_owned),
        }
    }

    /// Build selector values for a connector command.
    pub fn connect(bind: Option<&str>, interface: Option<&str>, port: Option<&str>) -> Self {
        Self {
            target: None,
            bind: bind.map(str::to_owned),
            interface: interface.map(str::to_owned),
            port: port.map(str::to_owned),
        }
    }
}

/// Parse a decimal TCP port in `1..=65535`.
pub fn parse_port_value(input: &str) -> TcpResult<Port> {
    Port::parse(input).map_err(|error| {
        TcpError::InvalidEndpoint(format!(
            "invalid port: {}",
            error.detail().unwrap_or("must be in the range 1 to 65535")
        ))
    })
}

/// Parse and canonicalize a listener target endpoint.
///
/// Canonical dotted IPv4, bracketed IPv6 and DNS names are accepted. Numeric
/// abbreviations, unbracketed IPv6 with a port, zone IDs, URLs, credentials,
/// paths, CIDR targets and wildcards are rejected. Addresses outside the v1
/// loopback, RFC 1918 and IPv6 unique-local policy fail with
/// [`TcpError::TargetAddressDenied`].
pub fn parse_target_endpoint(input: &str) -> TcpResult<TargetEndpoint> {
    match parse_target_parts(input)? {
        ParsedEndpoint::Literal(addr) => TargetEndpoint::from_literal(addr).map_err(|error| {
            TcpError::TargetAddressDenied(format!(
                "target address denied: {}",
                error
                    .detail()
                    .unwrap_or("outside permitted application ranges")
            ))
        }),
        ParsedEndpoint::Dns { host, port } => {
            TargetEndpoint::from_dns(&host, port).map_err(|error| {
                TcpError::InvalidEndpoint(format!(
                    "invalid target endpoint: {}",
                    error.detail().unwrap_or("malformed host")
                ))
            })
        }
    }
}

/// Parse an explicit literal bind endpoint (`IP:PORT`).
///
/// DNS names, wildcard addresses, missing ports and addresses outside the
/// application policy are rejected. IPv4-mapped IPv6 is normalized to IPv4.
pub fn parse_bind_endpoint(input: &str) -> TcpResult<BindSpec> {
    match parse_target_parts(input)? {
        ParsedEndpoint::Literal(addr) => BindSpec::from_literal(addr).map_err(|error| {
            TcpError::TargetAddressDenied(format!(
                "bind address denied: {}",
                error
                    .detail()
                    .unwrap_or("outside permitted application ranges")
            ))
        }),
        ParsedEndpoint::Dns { .. } => Err(TcpError::InvalidEndpoint(
            "bind requires a literal local IP address with an explicit port".to_owned(),
        )),
    }
}

/// Parse repeated `--allow-from CIDR` values into validated private prefixes.
pub fn parse_allow_from<I, S>(inputs: I) -> TcpResult<Vec<SourcePrefix>>
where
    I: IntoIterator<Item = S>,
    S: AsRef<str>,
{
    let mut prefixes = Vec::new();
    for input in inputs {
        let prefix = SourcePrefix::parse(input.as_ref()).map_err(|error| {
            TcpError::InvalidEndpoint(format!(
                "invalid --allow-from entry: {}",
                error.detail().unwrap_or("rejected")
            ))
        })?;
        prefix.validate().map_err(|error| {
            TcpError::InvalidEndpoint(format!(
                "invalid --allow-from entry: {}",
                error.detail().unwrap_or("rejected")
            ))
        })?;
        prefixes.push(prefix);
    }
    Ok(prefixes)
}

/// Resolve and canonicalize listener selectors into a validated target.
pub fn resolve_listen_target(selectors: &EndpointSelectors) -> TcpResult<TargetEndpoint> {
    if selectors.bind.is_some() || selectors.interface.is_some() {
        return Err(TcpError::InvalidEndpoint(
            "--bind and --interface are only valid for connect".to_owned(),
        ));
    }
    match (&selectors.target, &selectors.port) {
        (Some(_), Some(_)) => Err(TcpError::InvalidEndpoint(
            "--port conflicts with an explicit --target".to_owned(),
        )),
        (Some(target), None) => parse_target_endpoint(target),
        (None, Some(port_text)) => {
            let port = parse_port_value(port_text)?;
            let addr = SocketAddr::from((Ipv4Addr::LOCALHOST, port.get()));
            parse_target_endpoint(&addr.to_string())
        }
        (None, None) => Err(TcpError::InvalidEndpoint(
            "listen requires --target HOST:PORT or -p PORT".to_owned(),
        )),
    }
}

/// Resolve and canonicalize connector selectors into a bind specification.
///
/// An omitted bind expands to loopback with the optional `-p` port; when the
/// port is also omitted, the offered target port is used later.
pub fn resolve_connect_bind(selectors: &EndpointSelectors) -> TcpResult<BindSpec> {
    if selectors.target.is_some() {
        return Err(TcpError::InvalidEndpoint(
            "--target is only valid for listen".to_owned(),
        ));
    }
    if selectors.bind.is_some() && selectors.interface.is_some() {
        return Err(TcpError::InvalidEndpoint(
            "--bind and --interface are mutually exclusive".to_owned(),
        ));
    }
    let port = match &selectors.port {
        Some(text) => Some(parse_port_value(text)?),
        None => None,
    };
    match (&selectors.bind, &selectors.interface) {
        (Some(bind), None) => {
            if port.is_some() {
                return Err(TcpError::InvalidEndpoint(
                    "--port conflicts with an explicit --bind".to_owned(),
                ));
            }
            parse_bind_endpoint(bind)
        }
        (None, Some(interface)) => BindSpec::interface(interface, port).map_err(|error| {
            TcpError::InvalidEndpoint(format!(
                "invalid interface name: {}",
                error.detail().unwrap_or("rejected")
            ))
        }),
        (None, None) => Ok(BindSpec::loopback(port)),
        (Some(_), Some(_)) => Err(TcpError::InvalidEndpoint(
            "--bind and --interface are mutually exclusive".to_owned(),
        )),
    }
}

enum ParsedEndpoint {
    Literal(SocketAddr),
    Dns { host: String, port: Port },
}

fn parse_target_parts(input: &str) -> TcpResult<ParsedEndpoint> {
    reject_forbidden_chars(input)?;
    if let Some(rest) = input.strip_prefix('[') {
        let Some((inside, after)) = rest.split_once(']') else {
            return Err(TcpError::InvalidEndpoint(
                "bracketed IPv6 endpoint is missing a closing bracket".to_owned(),
            ));
        };
        if after.contains('[') || after.contains(']') {
            return Err(TcpError::InvalidEndpoint(
                "malformed bracketed IPv6 endpoint".to_owned(),
            ));
        }
        let Some(port_text) = after.strip_prefix(':') else {
            return Err(TcpError::InvalidEndpoint(
                "bracketed IPv6 endpoint requires an explicit port".to_owned(),
            ));
        };
        if inside.is_empty() || port_text.is_empty() {
            return Err(TcpError::InvalidEndpoint(
                "malformed bracketed IPv6 endpoint".to_owned(),
            ));
        }
        let ipv6 = Ipv6Addr::from_str(inside)
            .map_err(|_| TcpError::InvalidEndpoint("invalid bracketed IPv6 address".to_owned()))?;
        let port = parse_port_value(port_text)?;
        let ip = validate_application_addr(IpAddr::V6(ipv6)).map_err(|_| {
            TcpError::TargetAddressDenied(
                "IPv6 address is outside loopback or unique-local space".to_owned(),
            )
        })?;
        return Ok(ParsedEndpoint::Literal(SocketAddr::new(ip, port.get())));
    }
    if input.contains('[') || input.contains(']') {
        return Err(TcpError::InvalidEndpoint(
            "bracketed address must start the endpoint".to_owned(),
        ));
    }
    let colon_count = input.bytes().filter(|byte| *byte == b':').count();
    if colon_count == 0 {
        return Err(TcpError::InvalidEndpoint(
            "endpoint requires an explicit host:port".to_owned(),
        ));
    }
    if colon_count != 1 {
        return Err(TcpError::InvalidEndpoint(
            "endpoint requires host:port with IPv6 in brackets".to_owned(),
        ));
    }
    let Some((host, port_text)) = input.split_once(':') else {
        return Err(TcpError::InvalidEndpoint(
            "endpoint requires host:port".to_owned(),
        ));
    };
    if host.is_empty() || port_text.is_empty() {
        return Err(TcpError::InvalidEndpoint(
            "endpoint requires a non-empty host and port".to_owned(),
        ));
    }
    let port = parse_port_value(port_text)?;
    if let Some(v4) = parse_canonical_ipv4(host) {
        let ip = validate_application_addr(IpAddr::V4(v4)).map_err(|_| {
            TcpError::TargetAddressDenied(
                "IPv4 address is outside loopback or RFC 1918 space".to_owned(),
            )
        })?;
        return Ok(ParsedEndpoint::Literal(SocketAddr::new(ip, port.get())));
    }
    if looks_numeric_host(host) {
        return Err(TcpError::InvalidEndpoint(
            "abbreviated or ambiguous numeric host is rejected".to_owned(),
        ));
    }
    validate_dns_host(host)?;
    Ok(ParsedEndpoint::Dns {
        host: host.to_ascii_lowercase(),
        port,
    })
}

fn reject_forbidden_chars(input: &str) -> TcpResult<()> {
    if input.is_empty() || !input.is_ascii() {
        return Err(TcpError::InvalidEndpoint(
            "endpoint must be non-empty ASCII host:port".to_owned(),
        ));
    }
    if input.bytes().any(|byte| {
        byte.is_ascii_control()
            || byte.is_ascii_whitespace()
            || matches!(byte, b'@' | b'/' | b'\\' | b'?' | b'#' | b'*' | b'%')
    }) {
        return Err(TcpError::InvalidEndpoint(
            "endpoint contains a forbidden character, credential, path, zone ID or wildcard"
                .to_owned(),
        ));
    }
    Ok(())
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

fn validate_dns_host(host: &str) -> TcpResult<()> {
    if host.is_empty() || host.len() > 253 || !host.is_ascii() {
        return Err(TcpError::InvalidEndpoint(
            "DNS host must be 1 to 253 ASCII bytes".to_owned(),
        ));
    }
    if host.ends_with('.') {
        return Err(TcpError::InvalidEndpoint(
            "DNS host must not end with a trailing dot".to_owned(),
        ));
    }
    if looks_numeric_host(host) {
        return Err(TcpError::InvalidEndpoint(
            "abbreviated or ambiguous numeric host is rejected".to_owned(),
        ));
    }
    for label in host.split('.') {
        let bytes = label.as_bytes();
        if bytes.is_empty() || bytes.len() > 63 {
            return Err(TcpError::InvalidEndpoint(
                "DNS host labels must be 1 to 63 characters".to_owned(),
            ));
        }
        if !bytes[0].is_ascii_alphanumeric() || !bytes[bytes.len() - 1].is_ascii_alphanumeric() {
            return Err(TcpError::InvalidEndpoint(
                "DNS host labels must start and end with an ASCII letter or digit".to_owned(),
            ));
        }
        if !bytes
            .iter()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
        {
            return Err(TcpError::InvalidEndpoint(
                "DNS host contains an unsupported character".to_owned(),
            ));
        }
    }
    Ok(())
}
