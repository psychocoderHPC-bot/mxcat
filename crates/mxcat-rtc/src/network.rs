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

use crate::stats::CandidateKind;

/// Default public STUN URI used only when no explicit STUN selection is made.
pub const DEFAULT_STUN_URI: &str = "stun:stun.cloudflare.com:3478";

/// Stable error token reported when strict local enforcement cannot be guaranteed
/// preventively by the selected backend.
pub const LOCAL_POLICY_UNSUPPORTED: &str = "LOCAL_POLICY_UNSUPPORTED";

/// Stable error token reported when a strict local policy is violated.
pub const LOCAL_POLICY_VIOLATION: &str = "LOCAL_POLICY_VIOLATION";

fn is_uri_token_byte(byte: u8) -> bool {
    // RFC 3986 schemes allow ALPHA / DIGIT / "+" / "-" / ".". Underscore is
    // not a scheme character, so a scheme-like token after `_` (for example
    // `prefix_turn:user:pass@host` in a diagnostic) must still be scanned.
    byte.is_ascii_alphanumeric() || matches!(byte, b'+' | b'-' | b'.')
}

fn is_known_uri_scheme_at(bytes: &[u8], start: usize) -> bool {
    if start >= bytes.len() || !bytes[start].is_ascii_alphabetic() {
        return false;
    }
    if start > 0 && is_uri_token_byte(bytes[start - 1]) {
        return false;
    }
    let mut end = start + 1;
    while end < bytes.len()
        && (bytes[end].is_ascii_alphanumeric() || matches!(bytes[end], b'+' | b'-' | b'.'))
    {
        end += 1;
    }
    if end >= bytes.len() || bytes[end] != b':' {
        return false;
    }
    let scheme = &bytes[start..end];
    [
        b"turn".as_slice(),
        b"turns".as_slice(),
        b"stun".as_slice(),
        b"stuns".as_slice(),
        b"http".as_slice(),
        b"https".as_slice(),
        b"ws".as_slice(),
        b"wss".as_slice(),
    ]
    .iter()
    .any(|known| scheme.eq_ignore_ascii_case(known))
}

fn is_lookahead_hard_stop(byte: u8) -> bool {
    byte.is_ascii_control() || byte.is_ascii_whitespace() || matches!(byte, b'"' | b',' | b';')
}

fn authority_looks_complete(bytes: &[u8]) -> bool {
    let Some(colon) = bytes.iter().rposition(|byte| *byte == b':') else {
        return false;
    };
    let host = &bytes[..colon];
    let port = &bytes[colon + 1..];
    !host.is_empty()
        && !port.is_empty()
        && port.iter().all(|byte| byte.is_ascii_digit())
        && host.iter().all(|byte| {
            byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'-' | b':' | b'[' | b']')
        })
}

fn comma_is_token_boundary(bytes: &[u8], next: usize) -> bool {
    if is_known_uri_scheme_at(bytes, next) {
        return true;
    }
    let mut end = next;
    while end < bytes.len() && !is_lookahead_hard_stop(bytes[end]) {
        end += 1;
    }
    let token = &bytes[next..end];
    // A token containing `@` may be a malformed credential continuation,
    // including one whose host omits the port. Treating it as a boundary fails
    // open, so keep such tokens inside the current URI candidate.
    !token.contains(&b'@')
}

/// Look across whitespace for a malformed credential continuation token
/// containing `@`. Bounded to that one token so ordinary contact text after a
/// complete host:port remains untouched.
fn whitespace_continuation_last_at(bytes: &[u8], whitespace_start: usize) -> Option<usize> {
    let mut next = whitespace_start;
    while next < bytes.len()
        && (bytes[next].is_ascii_control() || bytes[next].is_ascii_whitespace())
    {
        next += 1;
    }
    if next >= bytes.len() || is_known_uri_scheme_at(bytes, next) {
        return None;
    }
    let mut token_end = next;
    let mut saw_at = false;
    while token_end < bytes.len() && !is_lookahead_hard_stop(bytes[token_end]) {
        let token_byte = bytes[token_end];
        if saw_at && matches!(token_byte, b'/' | b'?' | b'#') {
            break;
        }
        if !saw_at && token_end > next && is_known_uri_scheme_at(bytes, token_end) {
            break;
        }
        if token_byte == b'@' {
            saw_at = true;
        }
        token_end += 1;
    }
    bytes[next..token_end]
        .iter()
        .rposition(|byte| *byte == b'@')
        .map(|offset| next + offset)
}

/// Find the last `@` belonging to the current malformed URI candidate.
///
/// The lookahead is bounded to the current URI/token so a later unrelated
/// `email@host` or second URI cannot redact the first URI and intervening text.
fn bounded_lookahead_last_at(
    bytes: &[u8],
    authority_start: usize,
    authority_end: usize,
) -> Option<usize> {
    let delimiter = *bytes.get(authority_end)?;
    if matches!(delimiter, b',' | b';') {
        return None;
    }
    let authority_is_complete = authority_looks_complete(&bytes[authority_start..authority_end]);
    if delimiter.is_ascii_control() || delimiter.is_ascii_whitespace() {
        let mut start = authority_end;
        while start < bytes.len()
            && (bytes[start].is_ascii_control() || bytes[start].is_ascii_whitespace())
        {
            start += 1;
        }
        if start >= bytes.len() || is_known_uri_scheme_at(bytes, start) {
            return None;
        }
        // Inspect the immediately following whitespace-delimited token even
        // when the prefix looks like a complete host:port: split credentials
        // such as `turn:user:1234 pass@host` can make the first fragment look
        // like a valid authority. Redact through its `@` when that token has
        // one, while leaving an unrelated following token (for example
        // `contact` in `turn:host:3478 contact email@host`) untouched.
        let mut end = start;
        let mut saw_at = false;
        while end < bytes.len() && !is_lookahead_hard_stop(bytes[end]) {
            let byte = bytes[end];
            if saw_at && matches!(byte, b'/' | b'?' | b'#') {
                break;
            }
            if !saw_at && end > start && is_known_uri_scheme_at(bytes, end) {
                break;
            }
            if byte == b'@' {
                saw_at = true;
            }
            end += 1;
        }
        let slice = &bytes[start..end];
        return slice
            .iter()
            .rposition(|byte| *byte == b'@')
            .map(|at| start + at);
    }

    // `/`, `?`, `#` and `"` are invalid delimiters inside a malformed
    // authority before `@`. When the pre-delimiter authority is not a
    // complete host:port, fail closed across delimiter runs instead of
    // stopping at fragments such as `/pass,more` or `"x"pass`.
    if !authority_is_complete {
        let mut end = authority_end;
        let mut saw_at = false;
        while end < bytes.len() {
            let byte = bytes[end];
            if byte.is_ascii_whitespace() {
                let continuation = whitespace_continuation_last_at(bytes, end);
                let current = bytes[authority_end..end]
                    .iter()
                    .rposition(|byte| *byte == b'@')
                    .map(|offset| authority_end + offset);
                return continuation.or(current);
            }
            if byte.is_ascii_control() {
                break;
            }
            if saw_at && matches!(byte, b'/' | b'?' | b'#') {
                break;
            }
            if !saw_at && end > authority_end && is_known_uri_scheme_at(bytes, end) {
                break;
            }
            if byte == b'@' {
                saw_at = true;
            }
            end += 1;
        }
        return bytes[authority_end..end]
            .iter()
            .rposition(|byte| *byte == b'@')
            .map(|offset| authority_end + offset);
    }

    // For a complete host:port, keep lookahead bounded to the current token.
    // A run of quote delimiters can separate split credential fragments, so
    // skip all consecutive quotes instead of only the first one.
    let mut end = authority_end;
    while end < bytes.len() && bytes[end] == b'"' {
        end += 1;
    }
    let mut saw_at = false;
    while end < bytes.len() && !is_lookahead_hard_stop(bytes[end]) {
        let byte = bytes[end];
        if saw_at && matches!(byte, b'/' | b'?' | b'#') {
            break;
        }
        if !saw_at && end > authority_end && is_known_uri_scheme_at(bytes, end) {
            break;
        }
        if byte == b'@' {
            saw_at = true;
        }
        end += 1;
    }
    if end < bytes.len() && bytes[end].is_ascii_whitespace() {
        let continuation = whitespace_continuation_last_at(bytes, end);
        let current = bytes[authority_end..end]
            .iter()
            .rposition(|byte| *byte == b'@')
            .map(|offset| authority_end + offset);
        return continuation.or(current);
    }
    bytes[authority_end..end]
        .iter()
        .rposition(|byte| *byte == b'@')
        .map(|offset| authority_end + offset)
}

/// Redact URI userinfo anywhere in a diagnostic string.
///
/// Policy errors and provider messages may contain a raw URI plus surrounding
/// text. Scan for scheme-like tokens and replace the authority userinfo before
/// the text can reach Display, Debug, IPC or logs.
fn redact_uri_userinfo_text(text: &str) -> String {
    let bytes = text.as_bytes();
    let mut out = String::with_capacity(text.len());
    let mut index = 0;
    let mut token_start = 0;
    while index < bytes.len() {
        let ch = text[index..].chars().next().expect("valid char boundary");
        let preceded_by_token = index > 0 && is_uri_token_byte(bytes[index - 1]);
        if !preceded_by_token {
            token_start = index;
        }
        if !ch.is_ascii_alphabetic()
            || (preceded_by_token && bytes[token_start].is_ascii_alphabetic())
        {
            out.push(ch);
            index += ch.len_utf8();
            continue;
        }
        let mut scheme_end = index + 1;
        while scheme_end < bytes.len()
            && (bytes[scheme_end].is_ascii_alphanumeric()
                || matches!(bytes[scheme_end], b'+' | b'-' | b'.'))
        {
            scheme_end += 1;
        }
        if scheme_end >= bytes.len() || bytes[scheme_end] != b':' {
            out.push_str(&text[index..scheme_end]);
            index = scheme_end;
            continue;
        }
        let mut authority_start = scheme_end + 1;
        if bytes.get(authority_start) == Some(&b'/')
            && bytes.get(authority_start + 1) == Some(&b'/')
        {
            authority_start += 2;
        }
        let mut authority_end = authority_start;
        while authority_end < bytes.len() {
            let byte = bytes[authority_end];
            // RFC 3986 userinfo may contain sub-delims such as `, ; ' ) }` and
            // IPv6 literals contain `]`; only actual authority delimiters,
            // double-quote, control and whitespace end the authority scan. A
            // diagnostic such as `turn:user;part,pass@host:3478` must redact
            // through the last `@` before the real delimiter. A comma or
            // semicolon after a complete host:port authority, or before
            // another URI scheme, separates diagnostics/tokens.
            if byte.is_ascii_control()
                || byte.is_ascii_whitespace()
                || matches!(byte, b'/' | b'?' | b'#' | b'"')
            {
                break;
            }
            if matches!(byte, b',' | b';')
                && (is_known_uri_scheme_at(bytes, authority_end + 1)
                    || (authority_looks_complete(&bytes[authority_start..authority_end])
                        && comma_is_token_boundary(bytes, authority_end + 1)))
            {
                break;
            }
            authority_end += 1;
        }
        let last_at = bytes[authority_start..authority_end]
            .iter()
            .rposition(|byte| *byte == b'@')
            .map(|offset| authority_start + offset);
        // Only look across an invalid delimiter when no `@` has appeared in
        // the current authority yet. Once userinfo is present, delimiters such
        // as `/` or `?` start path/query text and later `@` characters there
        // must stay untouched.
        let last_at = last_at.or_else(|| {
            (authority_end < bytes.len())
                .then(|| bounded_lookahead_last_at(bytes, authority_start, authority_end))
                .flatten()
        });
        if let Some(at) = last_at {
            out.push_str(&text[index..authority_start]);
            out.push_str("<redacted>@");
            let host_start = at + 1;
            let host_end = if at < authority_end {
                authority_end
            } else {
                let mut end = host_start;
                while end < bytes.len()
                    && !is_lookahead_hard_stop(bytes[end])
                    && !matches!(bytes[end], b'/' | b'?' | b'#')
                {
                    end += 1;
                }
                end
            };
            out.push_str(&text[host_start..host_end]);
            index = host_end;
            continue;
        }
        out.push_str(&text[index..authority_end]);
        index = authority_end;
    }
    out
}

fn redact_uri_userinfo(uri: &str) -> String {
    redact_uri_userinfo_text(uri)
}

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
    #[error("TURN URI uses TLS (turns:), which the pinned WebRTC backend does not support: {0:?}")]
    TurnTlsUnsupported(String),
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
    #[error("strict local signaling requires host candidates only with STUN disabled and TURN off")]
    LocalRequiresHostOnly,
    #[error(
        "strict local signaling rejects loopback interface {0} unless the explicit test loopback policy is used"
    )]
    LocalLoopbackRequiresTestMode(IpAddr),
    #[error(
        "strict local production policy rejects loopback candidates; use the explicit test loopback policy"
    )]
    LocalLoopbackCandidateNotAllowed,
    #[error("local loopback test policy requires a loopback interface address, got {0}")]
    LocalLoopbackTestRequiresLoopback(IpAddr),
    #[error(
        "local signaling interface address {0} is not a permitted private unicast interface address"
    )]
    LocalInterfaceAddressDenied(IpAddr),
    #[error("local signaling interface name is empty or contains invalid characters")]
    LocalInterfaceNameInvalid,
    #[error("invalid local or remote signaling subnet {0:?}: {1}")]
    InvalidSubnet(String, String),
    #[error("local signaling local subnets must not be empty")]
    LocalSubnetsEmpty,
    #[error("local signaling remote subnets must not be empty")]
    RemoteSubnetsEmpty,
    #[error("local signaling subnet {0} family does not match selected interface family {1:?}")]
    LocalSubnetFamilyMismatch(String, IpFamily),
    #[error("local signaling interface {0} is not contained in any allowed local subnet")]
    LocalInterfaceNotInSubnets(IpAddr),
    #[error(
        "local signaling address family {requested:?} is incompatible with selected interface family {interface:?}"
    )]
    LocalFamilyUnsupported {
        requested: IpFamily,
        interface: IpFamily,
    },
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
        if family == IpFamily::Any {
            return true;
        }
        match self {
            IceHost::Dns(_) => true,
            IceHost::V4(_) => family == IpFamily::V4,
            IceHost::V6(address) => {
                if address.to_ipv4_mapped().is_some() {
                    family == IpFamily::V4
                } else {
                    family == IpFamily::V6
                }
            }
        }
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
    ///
    /// The scheme is case-insensitive and canonicalized to lowercase in the
    /// stored URI, matching TURN URI canonicalization.
    pub fn parse(uri: &str) -> Result<Self, PolicyError> {
        let safe_uri = redact_uri_userinfo(uri);
        validate_ascii_uri(uri, |_reason| PolicyError::InvalidStunUri(safe_uri.clone()))?;
        let Some((scheme, rest)) = uri.split_once(':') else {
            return Err(PolicyError::UnsupportedStunScheme(safe_uri));
        };
        if !scheme.eq_ignore_ascii_case("stun") {
            return Err(PolicyError::UnsupportedStunScheme(safe_uri));
        }
        if rest.contains('@') {
            return Err(PolicyError::StunCredentialsNotAllowed(safe_uri));
        }
        if rest.is_empty() {
            return Err(PolicyError::InvalidStunUri(safe_uri));
        }
        if rest.contains('/') || rest.contains('?') || rest.contains('#') || rest.contains('%') {
            return Err(PolicyError::InvalidStunUri(safe_uri));
        }
        let (host, port) = parse_host_port(rest, true).map_err(|err| match err {
            HostPortError::MissingPort => PolicyError::StunMissingPort(safe_uri.clone()),
            HostPortError::InvalidPort => PolicyError::InvalidPort(safe_uri.clone()),
            _ => PolicyError::InvalidStunHost(safe_uri.clone()),
        })?;
        let port = port.ok_or(PolicyError::StunMissingPort(safe_uri))?;
        let canonical_host = canonical_host_text(&host);
        Ok(Self {
            uri: format!("stun:{canonical_host}:{port}"),
            host,
            port,
        })
    }

    /// Canonical lowercase-scheme URI with canonical host and port text.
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

fn normalize_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(value) => value
            .to_ipv4_mapped()
            .map(IpAddr::V4)
            .unwrap_or(IpAddr::V6(value)),
        other => other,
    }
}

fn family_of_ip(ip: IpAddr) -> IpFamily {
    match normalize_ip(ip) {
        IpAddr::V4(_) => IpFamily::V4,
        IpAddr::V6(_) => IpFamily::V6,
    }
}

fn mask_ip(ip: IpAddr, prefix: u8) -> IpAddr {
    match normalize_ip(ip) {
        IpAddr::V4(value) => {
            let mask = if prefix == 0 {
                0
            } else {
                u32::MAX << (32 - u32::from(prefix))
            };
            IpAddr::V4(Ipv4Addr::from(u32::from(value) & mask))
        }
        IpAddr::V6(value) => {
            let mask = if prefix == 0 {
                0
            } else {
                u128::MAX << (128 - u32::from(prefix))
            };
            IpAddr::V6(Ipv6Addr::from(u128::from(value) & mask))
        }
    }
}

fn subnet_is_permitted(network: IpAddr, prefix: u8) -> bool {
    match normalize_ip(network) {
        IpAddr::V4(value) => {
            let net = u32::from(value);
            let host_mask = u32::MAX.checked_shr(u32::from(prefix)).unwrap_or(0);
            let last = net | host_mask;
            const BLOCKS: [(u32, u8); 4] = [
                (0x0a00_0000, 8),  // 10.0.0.0/8
                (0xac10_0000, 12), // 172.16.0.0/12
                (0xc0a8_0000, 16), // 192.168.0.0/16
                (0x7f00_0000, 8),  // 127.0.0.0/8 (test-only)
            ];
            BLOCKS.iter().any(|(base, block_prefix)| {
                if prefix < *block_prefix {
                    return false;
                }
                let block_host_mask = u32::MAX.checked_shr(u32::from(*block_prefix)).unwrap_or(0);
                let block_last = *base | block_host_mask;
                net >= *base && last <= block_last
            })
        }
        IpAddr::V6(value) => {
            let segments = value.segments();
            let in_ula = prefix >= 7 && (segments[0] & 0xfe00) == 0xfc00;
            let loopback = prefix == 128 && value == Ipv6Addr::LOCALHOST;
            in_ula || loopback
        }
    }
}

fn subnet_is_loopback(network: IpAddr) -> bool {
    match normalize_ip(network) {
        IpAddr::V4(value) => value.octets()[0] == 127,
        IpAddr::V6(value) => value == Ipv6Addr::LOCALHOST,
    }
}

fn is_link_local_ip(ip: IpAddr) -> bool {
    match normalize_ip(ip) {
        IpAddr::V4(value) => value.is_link_local(),
        IpAddr::V6(value) => (value.segments()[0] & 0xffc0) == 0xfe80,
    }
}

fn interface_address_is_permitted(ip: IpAddr) -> bool {
    let ip = normalize_ip(ip);
    if ip.is_unspecified() || ip.is_multicast() || is_link_local_ip(ip) {
        return false;
    }
    match ip {
        IpAddr::V4(value) => {
            if value.is_broadcast() {
                return false;
            }
            let octets = value.octets();
            value.is_loopback()
                || octets[0] == 10
                || (octets[0] == 172 && (16..=31).contains(&octets[1]))
                || (octets[0] == 192 && octets[1] == 168)
        }
        IpAddr::V6(value) => value.is_loopback() || (value.segments()[0] & 0xfe00) == 0xfc00,
    }
}

fn validate_interface_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 64
        && name
            .bytes()
            .all(|byte| byte.is_ascii_graphic() && !byte.is_ascii_whitespace())
}

/// One CIDR subnet permitted in strict local signaling mode.
///
/// Only RFC 1918 IPv4, IPv6 unique-local (`fc00::/7`) and, for explicit test
/// loopback policies, loopback CIDRs parse successfully. Host bits are
/// normalized to the network address.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct IpSubnet {
    network: IpAddr,
    prefix_len: u8,
}

impl IpSubnet {
    /// Parse a private/loopback CIDR such as `10.77.0.0/30` or `fd00::/64`.
    pub fn parse(text: &str) -> Result<Self, PolicyError> {
        let Some((address_text, prefix_text)) = text.split_once('/') else {
            return Err(PolicyError::InvalidSubnet(
                text.to_owned(),
                "expected CIDR address/prefix".to_owned(),
            ));
        };
        let address: IpAddr = address_text.parse().map_err(|_| {
            PolicyError::InvalidSubnet(text.to_owned(), "invalid literal IP address".to_owned())
        })?;
        if prefix_text.is_empty() || !prefix_text.bytes().all(|byte| byte.is_ascii_digit()) {
            return Err(PolicyError::InvalidSubnet(
                text.to_owned(),
                "invalid prefix length".to_owned(),
            ));
        }
        let prefix: u16 = prefix_text.parse().map_err(|_| {
            PolicyError::InvalidSubnet(text.to_owned(), "invalid prefix length".to_owned())
        })?;
        let address = normalize_ip(address);
        let max_prefix = match address {
            IpAddr::V4(_) => 32u16,
            IpAddr::V6(_) => 128u16,
        };
        if prefix == 0 || prefix > max_prefix {
            return Err(PolicyError::InvalidSubnet(
                text.to_owned(),
                format!("prefix length must be in 1..={max_prefix}"),
            ));
        }
        let prefix = prefix as u8;
        let network = mask_ip(address, prefix);
        if !subnet_is_permitted(network, prefix) {
            return Err(PolicyError::InvalidSubnet(
                text.to_owned(),
                "subnet must be entirely within a private RFC 1918, unique-local, or loopback range"
                    .to_owned(),
            ));
        }
        Ok(Self {
            network,
            prefix_len: prefix,
        })
    }

    /// Normalized network address.
    pub fn network(&self) -> IpAddr {
        self.network
    }

    /// Prefix length.
    pub fn prefix_len(&self) -> u8 {
        self.prefix_len
    }

    /// Address family of this subnet.
    pub fn family(&self) -> IpFamily {
        family_of_ip(self.network)
    }

    /// Whether the subnet contains this literal address.
    pub fn contains(&self, ip: IpAddr) -> bool {
        let ip = normalize_ip(ip);
        if family_of_ip(ip) != self.family() {
            return false;
        }
        mask_ip(ip, self.prefix_len) == self.network
    }

    fn is_loopback(&self) -> bool {
        subnet_is_loopback(self.network)
    }
}

impl FromStr for IpSubnet {
    type Err = PolicyError;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        Self::parse(value)
    }
}

impl fmt::Display for IpSubnet {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", self.network, self.prefix_len)
    }
}

/// Violation of a strict local signaling ICE policy.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum LocalPolicyViolation {
    /// No selected ICE candidate pair exists yet or anymore.
    #[error("no selected ICE candidate pair is available")]
    MissingSelectedPair,
    /// The selected pair statistics are not verified as direct host-to-host.
    #[error("selected ICE candidate pair is not verified as direct host-to-host")]
    UnverifiedSelectedPair,
    /// Local gathering produced no allowed host candidate.
    #[error("no allowed local ICE host candidate was gathered")]
    NoAllowedLocalCandidate,
    /// Local selected candidate type is peer-reflexive.
    #[error("peer-reflexive local path is forbidden by strict local policy")]
    PeerReflexiveLocalPath,
    /// Local selected candidate type is not host.
    #[error("local selected candidate type {0:?} is not host")]
    NonHostLocal(CandidateKind),
    /// Remote selected candidate type is peer-reflexive.
    #[error("peer-reflexive remote path is forbidden by strict local policy")]
    PeerReflexiveRemotePath,
    /// Remote selected candidate type is not host.
    #[error("remote selected candidate type {0:?} is not host")]
    NonHostRemote(CandidateKind),
    /// Selected candidate address is missing.
    #[error("missing selected {side} candidate address")]
    MissingAddress { side: &'static str },
    /// Selected candidate address is not a literal IP.
    #[error("invalid selected {side} candidate address {address:?}")]
    InvalidAddress { side: &'static str, address: String },
    /// Selected candidate address family is not allowed.
    #[error("selected {side} candidate address {address:?} has a disallowed address family")]
    AddressFamilyMismatch { side: &'static str, address: String },
    /// Selected local address does not equal the configured interface address.
    #[error("selected local address {observed:?} does not match selected interface {expected:?}")]
    LocalAddressNotInterface { observed: String, expected: String },
    /// Selected local address is not allowed by policy.
    #[error("selected local address {0:?} is disallowed by strict local policy")]
    LocalAddressDisallowed(String),
    /// Selected remote address is not allowed by policy.
    #[error("selected remote address {0:?} is disallowed by strict local policy")]
    RemoteAddressDisallowed(String),
    /// Selected pair protocol is not UDP.
    #[error("selected {side} protocol {protocol:?} is not UDP")]
    ProtocolNotUdp {
        side: &'static str,
        protocol: Option<String>,
    },
    /// Candidate line in remote SDP is malformed.
    #[error("malformed remote SDP candidate line")]
    MalformedCandidateLine,
}

fn parse_selected_address(
    side: &'static str,
    address: Option<&str>,
) -> Result<IpAddr, LocalPolicyViolation> {
    let Some(text) = address else {
        return Err(LocalPolicyViolation::MissingAddress { side });
    };
    let ip = text
        .parse::<IpAddr>()
        .map_err(|_| LocalPolicyViolation::InvalidAddress {
            side,
            address: text.to_owned(),
        })?;
    Ok(normalize_ip(ip))
}

fn protocol_is_udp(protocol: Option<&str>) -> bool {
    protocol.is_some_and(|value| value.eq_ignore_ascii_case("udp"))
}

/// Strict local signaling ICE policy for one selected interface.
///
/// The policy binds one concrete interface address, permits only UDP host
/// candidates in the selected family, restricts local candidates to the
/// selected interface address and remote candidates to configured private
/// subnets, and validates the selected candidate pair before streams are
/// admitted. Loopback is rejected unless constructed through
/// [`LocalRtcPolicy::loopback_for_tests`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LocalRtcPolicy {
    interface_ip: IpAddr,
    interface_name: Option<String>,
    local_subnets: Vec<IpSubnet>,
    remote_subnets: Vec<IpSubnet>,
    local_family: IpFamily,
    remote_family: IpFamily,
    loopback_test_mode: bool,
    strict: bool,
}

impl LocalRtcPolicy {
    /// Build a strict production local policy for a selected private interface.
    pub fn new(
        interface_ip: IpAddr,
        interface_name: Option<String>,
        local_subnets: impl IntoIterator<Item = IpSubnet>,
        remote_subnets: impl IntoIterator<Item = IpSubnet>,
    ) -> Result<Self, PolicyError> {
        Self::build(
            interface_ip,
            interface_name,
            local_subnets,
            remote_subnets,
            false,
        )
    }

    /// Build an explicit loopback test policy.
    ///
    /// This is the only constructor that accepts a loopback interface or
    /// loopback CIDRs. Production local mode rejects loopback.
    pub fn loopback_for_tests(
        interface_ip: IpAddr,
        interface_name: Option<String>,
        local_subnets: impl IntoIterator<Item = IpSubnet>,
        remote_subnets: impl IntoIterator<Item = IpSubnet>,
    ) -> Result<Self, PolicyError> {
        Self::build(
            interface_ip,
            interface_name,
            local_subnets,
            remote_subnets,
            true,
        )
    }

    fn build(
        interface_ip: IpAddr,
        interface_name: Option<String>,
        local_subnets: impl IntoIterator<Item = IpSubnet>,
        remote_subnets: impl IntoIterator<Item = IpSubnet>,
        loopback_test_mode: bool,
    ) -> Result<Self, PolicyError> {
        let interface_ip = normalize_ip(interface_ip);
        if let Some(name) = &interface_name
            && !validate_interface_name(name)
        {
            return Err(PolicyError::LocalInterfaceNameInvalid);
        }
        if !interface_address_is_permitted(interface_ip) {
            return Err(PolicyError::LocalInterfaceAddressDenied(interface_ip));
        }
        if interface_ip.is_loopback() && !loopback_test_mode {
            return Err(PolicyError::LocalLoopbackRequiresTestMode(interface_ip));
        }
        if loopback_test_mode && !interface_ip.is_loopback() {
            return Err(PolicyError::LocalLoopbackTestRequiresLoopback(interface_ip));
        }
        let interface_family = family_of_ip(interface_ip);
        let local_subnets: Vec<IpSubnet> = local_subnets.into_iter().collect();
        let remote_subnets: Vec<IpSubnet> = remote_subnets.into_iter().collect();
        if local_subnets.is_empty() {
            return Err(PolicyError::LocalSubnetsEmpty);
        }
        if remote_subnets.is_empty() {
            return Err(PolicyError::RemoteSubnetsEmpty);
        }
        for subnet in &local_subnets {
            if subnet.family() != interface_family {
                return Err(PolicyError::LocalSubnetFamilyMismatch(
                    subnet.to_string(),
                    interface_family,
                ));
            }
            if subnet.is_loopback() && !loopback_test_mode {
                return Err(PolicyError::LocalLoopbackRequiresTestMode(interface_ip));
            }
        }
        for subnet in &remote_subnets {
            if subnet.family() != interface_family {
                return Err(PolicyError::LocalSubnetFamilyMismatch(
                    subnet.to_string(),
                    interface_family,
                ));
            }
            if subnet.is_loopback() && !loopback_test_mode {
                return Err(PolicyError::LocalLoopbackRequiresTestMode(interface_ip));
            }
        }
        if !local_subnets
            .iter()
            .any(|subnet| subnet.contains(interface_ip))
        {
            return Err(PolicyError::LocalInterfaceNotInSubnets(interface_ip));
        }
        Ok(Self {
            interface_ip,
            interface_name,
            local_subnets,
            remote_subnets,
            local_family: interface_family,
            remote_family: interface_family,
            loopback_test_mode,
            strict: true,
        })
    }

    /// Selected local interface IP address.
    pub fn interface_ip(&self) -> IpAddr {
        self.interface_ip
    }

    /// Optional selected local interface name.
    pub fn interface_name(&self) -> Option<&str> {
        self.interface_name.as_deref()
    }

    /// Allowed local interface subnets.
    pub fn local_subnets(&self) -> &[IpSubnet] {
        &self.local_subnets
    }

    /// Allowed remote peer subnets.
    pub fn remote_subnets(&self) -> &[IpSubnet] {
        &self.remote_subnets
    }

    /// Selected interface address family used as the local family filter.
    pub fn interface_family(&self) -> IpFamily {
        family_of_ip(self.interface_ip)
    }

    /// Allowed local candidate address family.
    pub fn allowed_local_family(&self) -> IpFamily {
        self.local_family
    }

    /// Allowed remote candidate address family.
    pub fn allowed_remote_family(&self) -> IpFamily {
        self.remote_family
    }

    /// Whether this policy is the explicit loopback test pattern.
    pub fn is_loopback_test(&self) -> bool {
        self.loopback_test_mode
    }

    /// Whether strict enforcement is required.
    pub fn strict(&self) -> bool {
        self.strict
    }

    /// Restrict permitted local and remote candidate families.
    ///
    /// Strict local mode binds one interface address, so both filters must
    /// equal that interface family. Other values are rejected rather than
    /// silently weakened.
    pub fn with_allowed_families(
        mut self,
        local_family: IpFamily,
        remote_family: IpFamily,
    ) -> Result<Self, PolicyError> {
        let interface = self.interface_family();
        if local_family != interface || remote_family != interface {
            let requested = if local_family != interface {
                local_family
            } else {
                remote_family
            };
            return Err(PolicyError::LocalFamilyUnsupported {
                requested,
                interface,
            });
        }
        self.local_family = local_family;
        self.remote_family = remote_family;
        Ok(self)
    }

    /// Mark the policy as strict or non-strict.
    ///
    /// The RTC adapter currently supports strict mode only; a non-strict
    /// policy reports `LOCAL_POLICY_UNSUPPORTED` before session creation.
    pub fn with_strict(mut self, strict: bool) -> Self {
        self.strict = strict;
        self
    }

    /// Whether this policy allows the literal local candidate address.
    ///
    /// Strict local mode permits only the selected interface address; other
    /// addresses in the local subnet are rejected.
    pub fn allows_local_address(&self, ip: IpAddr) -> bool {
        let ip = normalize_ip(ip);
        self.local_family == family_of_ip(ip)
            && self.interface_family() == family_of_ip(ip)
            && (!ip.is_loopback() || self.loopback_test_mode)
            && ip == self.interface_ip
            && self.local_subnets.iter().any(|subnet| subnet.contains(ip))
    }

    /// Whether this policy allows the literal remote candidate address.
    pub fn allows_remote_address(&self, ip: IpAddr) -> bool {
        let ip = normalize_ip(ip);
        if self.remote_family != family_of_ip(ip) || self.interface_family() != family_of_ip(ip) {
            return false;
        }
        if ip.is_unspecified() || ip.is_multicast() || is_link_local_ip(ip) {
            return false;
        }
        if ip.is_loopback() && !self.loopback_test_mode {
            return false;
        }
        self.remote_subnets.iter().any(|subnet| subnet.contains(ip))
    }

    /// Validate a local candidate type and address.
    pub fn check_local_candidate(
        &self,
        kind: CandidateKind,
        address: Option<&str>,
    ) -> Result<(), LocalPolicyViolation> {
        match kind {
            CandidateKind::Host => {}
            CandidateKind::PeerReflexive => {
                return Err(LocalPolicyViolation::PeerReflexiveLocalPath);
            }
            other => return Err(LocalPolicyViolation::NonHostLocal(other)),
        }
        let ip = parse_selected_address("local", address)?;
        if family_of_ip(ip) != self.interface_family() {
            return Err(LocalPolicyViolation::AddressFamilyMismatch {
                side: "local",
                address: ip.to_string(),
            });
        }
        if ip != self.interface_ip {
            return Err(LocalPolicyViolation::LocalAddressNotInterface {
                observed: ip.to_string(),
                expected: self.interface_ip.to_string(),
            });
        }
        if !self.allows_local_address(ip) {
            return Err(LocalPolicyViolation::LocalAddressDisallowed(ip.to_string()));
        }
        Ok(())
    }

    /// Validate a remote candidate type and address.
    pub fn check_remote_candidate(
        &self,
        kind: CandidateKind,
        address: Option<&str>,
    ) -> Result<(), LocalPolicyViolation> {
        match kind {
            CandidateKind::PeerReflexive => {
                return Err(LocalPolicyViolation::PeerReflexiveRemotePath);
            }
            CandidateKind::Host => {}
            other => return Err(LocalPolicyViolation::NonHostRemote(other)),
        }
        let ip = parse_selected_address("remote", address)?;
        if family_of_ip(ip) != self.remote_family || family_of_ip(ip) != self.interface_family() {
            return Err(LocalPolicyViolation::AddressFamilyMismatch {
                side: "remote",
                address: ip.to_string(),
            });
        }
        if !self.allows_remote_address(ip) {
            return Err(LocalPolicyViolation::RemoteAddressDisallowed(
                ip.to_string(),
            ));
        }
        Ok(())
    }

    /// Validate selected local and remote candidate evidence at connection time.
    pub fn check_selected_pair(
        &self,
        local_kind: CandidateKind,
        local_address: Option<&str>,
        local_protocol: Option<&str>,
        remote_kind: CandidateKind,
        remote_address: Option<&str>,
        remote_protocol: Option<&str>,
    ) -> Result<(), LocalPolicyViolation> {
        match local_kind {
            CandidateKind::Host => {}
            CandidateKind::PeerReflexive => {
                return Err(LocalPolicyViolation::PeerReflexiveLocalPath);
            }
            other => return Err(LocalPolicyViolation::NonHostLocal(other)),
        }
        self.check_local_candidate(local_kind, local_address)?;
        match remote_kind {
            CandidateKind::Host => {}
            CandidateKind::PeerReflexive if self.loopback_test_mode => {}
            CandidateKind::PeerReflexive => {
                return Err(LocalPolicyViolation::PeerReflexiveRemotePath);
            }
            other => return Err(LocalPolicyViolation::NonHostRemote(other)),
        }
        if remote_kind == CandidateKind::PeerReflexive && self.loopback_test_mode {
            self.check_remote_candidate(CandidateKind::Host, remote_address)?;
        } else {
            self.check_remote_candidate(remote_kind, remote_address)?;
        }
        if !protocol_is_udp(local_protocol) {
            return Err(LocalPolicyViolation::ProtocolNotUdp {
                side: "local",
                protocol: local_protocol.map(str::to_owned),
            });
        }
        if !protocol_is_udp(remote_protocol) {
            return Err(LocalPolicyViolation::ProtocolNotUdp {
                side: "remote",
                protocol: remote_protocol.map(str::to_owned),
            });
        }
        Ok(())
    }
}

/// Validated local network policy for one endpoint.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NetworkPolicy {
    stun_servers: Vec<StunServer>,
    turn_mode: TurnMode,
    relay_only: bool,
    ip_family: IpFamily,
    local: Option<LocalRtcPolicy>,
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
                    uri: redact_uri_userinfo(&server.uri),
                    family: ip_family,
                });
            }
        }

        Ok(Self {
            stun_servers,
            turn_mode,
            relay_only,
            ip_family,
            local: None,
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

    /// Build a strict local host-only policy from a local RTC policy.
    pub fn local(local: LocalRtcPolicy) -> Result<Self, PolicyError> {
        let family = local.interface_family();
        Self::new(StunOption::Disabled, TurnMode::Off, false, family)?.with_local_policy(local)
    }

    /// Attach a strict local signaling RTC policy.
    ///
    /// Local modes require host candidates only: STUN disabled, TURN off and
    /// no relay-only mode. A configured family filter must match the selected
    /// interface family.
    pub fn with_local_policy(mut self, local: LocalRtcPolicy) -> Result<Self, PolicyError> {
        if !self.host_candidates_only() {
            return Err(PolicyError::LocalRequiresHostOnly);
        }
        let interface_family = local.interface_family();
        match self.ip_family {
            IpFamily::Any => self.ip_family = interface_family,
            family if family == interface_family => {}
            requested => {
                return Err(PolicyError::LocalFamilyUnsupported {
                    requested,
                    interface: interface_family,
                });
            }
        }
        self.local = Some(local);
        Ok(self)
    }

    /// Strict local signaling RTC policy, if configured.
    pub fn local_policy(&self) -> Option<&LocalRtcPolicy> {
        self.local.as_ref()
    }

    /// Whether this policy is in strict local signaling mode.
    pub fn is_local_only(&self) -> bool {
        self.local.is_some()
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
            local_policy: self.local.clone(),
        }
    }

    /// Whether a local candidate is allowed for this policy.
    pub fn allows_local_candidate(&self, is_relay: bool, address: Option<&str>) -> bool {
        if let Some(local) = &self.local {
            if is_relay {
                return false;
            }
            let Some(ip) = address.and_then(|value| value.parse::<IpAddr>().ok()) else {
                return false;
            };
            return local.allows_local_address(normalize_ip(ip));
        }
        if self.relay_only && !is_relay {
            return false;
        }
        self.allows_address_family(address)
    }

    /// Whether a typed local candidate is allowed for this policy.
    ///
    /// In strict local mode only host candidates on the selected interface
    /// are allowed. In Matrix mode this preserves the existing relay/family
    /// filter behavior.
    pub fn allows_local_candidate_kind(&self, kind: CandidateKind, address: Option<&str>) -> bool {
        if let Some(local) = &self.local {
            return local.check_local_candidate(kind, address).is_ok();
        }
        self.allows_local_candidate(kind.is_relay(), address)
    }

    /// Validate a typed remote candidate for this policy.
    pub fn check_remote_candidate(
        &self,
        kind: CandidateKind,
        address: Option<&str>,
    ) -> Result<(), LocalPolicyViolation> {
        if let Some(local) = &self.local {
            return local.check_remote_candidate(kind, address);
        }
        if self.allows_address_family(address) {
            Ok(())
        } else {
            Err(LocalPolicyViolation::RemoteAddressDisallowed(
                address.unwrap_or("").to_owned(),
            ))
        }
    }

    /// Whether a typed remote candidate is allowed for this policy.
    pub fn allows_remote_candidate_kind(&self, kind: CandidateKind, address: Option<&str>) -> bool {
        if let Some(local) = &self.local {
            return local.check_remote_candidate(kind, address).is_ok();
        }
        self.allows_address_family(address)
    }

    /// Validate the selected local/remote pair evidence against the policy.
    ///
    /// Non-local policies always return `Ok(())`; local policies require a
    /// verified host-to-host UDP pair on the selected interface and an allowed
    /// remote subnet.
    pub fn validate_selected_pair(
        &self,
        local_kind: CandidateKind,
        local_address: Option<&str>,
        local_protocol: Option<&str>,
        remote_kind: CandidateKind,
        remote_address: Option<&str>,
        remote_protocol: Option<&str>,
    ) -> Result<(), LocalPolicyViolation> {
        let Some(local) = &self.local else {
            return Ok(());
        };
        local.check_selected_pair(
            local_kind,
            local_address,
            local_protocol,
            remote_kind,
            remote_address,
            remote_protocol,
        )
    }

    /// Whether a remote address is permitted under the IP family filter.
    pub fn allows_address_family(&self, address: Option<&str>) -> bool {
        if let Some(local) = &self.local {
            let Some(ip) = address.and_then(|value| value.parse::<IpAddr>().ok()) else {
                return false;
            };
            let ip = normalize_ip(ip);
            return family_of_ip(ip) == local.allowed_remote_family()
                && family_of_ip(ip) == local.interface_family();
        }
        match self.ip_family {
            IpFamily::Any => true,
            IpFamily::V4 => address
                .and_then(|value| value.parse::<IpAddr>().ok())
                .is_some_and(|ip| normalize_ip(ip).is_ipv4()),
            IpFamily::V6 => address
                .and_then(|value| value.parse::<IpAddr>().ok())
                .is_some_and(|ip| normalize_ip(ip).is_ipv6()),
        }
    }

    /// Validate Matrix-provided TURN credentials against this policy.
    ///
    /// URI schemes, transport and literal address families are checked.
    /// `turns:` requires a TLS-capable relayer; the pinned WebRTC backend does
    /// not implement secure TURN, so TLS URIs are rejected explicitly instead
    /// of being accepted and skipped during gathering.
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
                    uri: redact_uri_userinfo(uri),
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
                    .map_err(|err| {
                        PolicyError::TurnProviderUnavailable(redact_uri_userinfo_text(
                            &err.to_string(),
                        ))
                    })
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
        let urls: Vec<String> = self
            .urls
            .iter()
            .map(|uri| redact_uri_userinfo(uri))
            .collect();
        f.debug_struct("TurnCredentials")
            .field("urls", &urls)
            .field("username", &"<redacted>")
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
    /// Create a provider error with URI userinfo redacted.
    pub fn new(message: impl Into<String>) -> Self {
        Self {
            message: redact_uri_userinfo_text(&message.into()),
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
            .field("username", &"<redacted>")
            .field("password", &"<redacted>")
            .field("ttl", &self.ttl)
            .finish()
    }
}

impl ValidatedTurnCredentials {
    /// Original validated URI strings.
    pub fn uris(&self) -> Vec<&str> {
        self.uris.iter().map(|uri| uri.raw.as_str()).collect()
    }

    /// Whether any URI uses TLS (`turns:`).
    ///
    /// Policy validation rejects `turns:` on the pinned backend, so validated
    /// credentials currently always report `false`.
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
            urls: self.uris.iter().map(ParsedTurnUri::canonical_uri).collect(),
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
        let urls: Vec<String> = self
            .urls
            .iter()
            .map(|uri| redact_uri_userinfo(uri))
            .collect();
        f.debug_struct("IceServerSpec")
            .field("urls", &urls)
            .field("username", &"<redacted>")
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
    local_policy: Option<LocalRtcPolicy>,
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

    /// Strict local signaling policy, if configured.
    pub fn local_policy(&self) -> Option<&LocalRtcPolicy> {
        self.local_policy.as_ref()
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
        if let Some(local) = &self.local_policy {
            metadata.push(format!(
                "Strict local signaling binds only the selected interface {} and filters ICE to UDP host candidates in family {:?}; stack mDNS is disabled and remote candidates are restricted to configured private subnets.",
                local.interface_ip(),
                local.interface_family()
            ));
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

fn canonical_host_text(host: &IceHost) -> String {
    match host {
        IceHost::Dns(name) => name.to_ascii_lowercase(),
        IceHost::V4(address) => address.to_string(),
        IceHost::V6(address) => format!("[{address}]"),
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

#[derive(Clone, PartialEq, Eq)]
struct ParsedTurnUri {
    raw: String,
    scheme: TurnScheme,
    host: IceHost,
    port: Option<u16>,
    transport: TurnTransport,
    tls: bool,
}

impl fmt::Debug for ParsedTurnUri {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ParsedTurnUri")
            .field("raw", &redact_uri_userinfo(&self.raw))
            .field("scheme", &self.scheme)
            .field("host", &self.host)
            .field("port", &self.port)
            .field("transport", &self.transport)
            .field("tls", &self.tls)
            .finish()
    }
}

impl ParsedTurnUri {
    /// Canonical lowercase URI passed to the WebRTC stack.
    ///
    /// Matrix permits case-insensitive scheme and transport query values, while
    /// the pinned `rtc-ice` parser compares the `transport` key and value
    /// case-sensitively. Rebuild the URI from validated components so accepted
    /// input such as `TURN:host:3478?TRANSPORT=UDP` cannot fail later in the
    /// stack.
    fn canonical_uri(&self) -> String {
        let scheme = match self.scheme {
            TurnScheme::Turn => "turn",
            TurnScheme::Turns => "turns",
        };
        let host = canonical_host_text(&self.host);
        let port = match self.port {
            Some(port) => format!(":{port}"),
            None => String::new(),
        };
        let transport = match self.transport {
            TurnTransport::Udp => "udp",
            TurnTransport::Tcp => "tcp",
        };
        format!("{scheme}:{host}{port}?transport={transport}")
    }

    fn parse(uri: &str) -> Result<Self, PolicyError> {
        let safe_uri = redact_uri_userinfo(uri);
        validate_ascii_uri(uri, |reason| {
            PolicyError::InvalidTurnUri(safe_uri.clone(), reason)
        })?;
        let Some((scheme_text, rest)) = uri.split_once(':') else {
            return Err(PolicyError::UnsupportedTurnScheme(safe_uri));
        };
        let (scheme, tls) = if scheme_text.eq_ignore_ascii_case("turns") {
            (TurnScheme::Turns, true)
        } else if scheme_text.eq_ignore_ascii_case("turn") {
            (TurnScheme::Turn, false)
        } else {
            return Err(PolicyError::UnsupportedTurnScheme(safe_uri));
        };
        if rest.contains('@') {
            return Err(PolicyError::TurnCredentialsNotAllowed(safe_uri));
        }
        if rest.contains('/') || rest.contains('#') || rest.contains('%') {
            return Err(PolicyError::InvalidTurnUri(
                safe_uri,
                "unexpected path, fragment or zone identifier".to_owned(),
            ));
        }

        let (authority, query) = match rest.split_once('?') {
            Some((authority, query)) => {
                if query.contains('?') {
                    return Err(PolicyError::InvalidTurnUri(
                        safe_uri,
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
                let Some((key, value)) = query.split_once('=') else {
                    return Err(PolicyError::UnsupportedTurnTransport {
                        uri: safe_uri,
                        transport: query.to_owned(),
                    });
                };
                if !key.eq_ignore_ascii_case("transport")
                    || value.contains('&')
                    || value.contains('=')
                    || value.is_empty()
                {
                    return Err(PolicyError::UnsupportedTurnTransport {
                        uri: safe_uri,
                        transport: query.to_owned(),
                    });
                }
                match value.to_ascii_lowercase().as_str() {
                    "udp" => {
                        if tls {
                            return Err(PolicyError::TurnTlsDowngrade(safe_uri));
                        }
                        TurnTransport::Udp
                    }
                    "tcp" => TurnTransport::Tcp,
                    _ => {
                        return Err(PolicyError::UnsupportedTurnTransport {
                            uri: safe_uri,
                            transport: value.to_owned(),
                        });
                    }
                }
            }
        };
        if tls {
            return Err(PolicyError::TurnTlsUnsupported(safe_uri));
        }

        let (host, port) = parse_host_port(authority, false).map_err(|err| match err {
            HostPortError::InvalidPort => PolicyError::InvalidPort(safe_uri.clone()),
            _ => PolicyError::InvalidTurnUri(safe_uri.clone(), "invalid host".to_owned()),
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
        let host = ipv6
            .to_ipv4_mapped()
            .map(IceHost::V4)
            .unwrap_or(IceHost::V6(ipv6));
        return Ok((host, port));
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
