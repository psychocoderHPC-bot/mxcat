// SPDX-FileCopyrightText: 2026 mxcat contributors
// SPDX-License-Identifier: MPL-2.0

//! Transport-neutral Matrix identity, login, credential and device policy
//! logic.
//!
//! The real Matrix SDK adapter is compiled only with the non-default `sdk`
//! feature. This module contains the deterministic parts that must behave the
//! same in tests and production: well-known validation, OAuth device-code
//! scheduling, credential persistence, refresh ownership, terminal revocation
//! and the pinned verified device directory.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::str::FromStr;
use std::sync::Mutex;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;

use crate::secure_store::{SecureStore, StoreError};

/// Matrix server name (for example `example.org` or `example.org:8448`).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct ServerName(String);

impl ServerName {
    /// Validates and stores a server name.
    pub fn parse(value: &str) -> Result<Self, IdentityError> {
        let trimmed = value.trim();
        if trimmed.is_empty()
            || trimmed.len() > 255
            || trimmed != value
            || trimmed.contains("://")
            || trimmed.contains('/')
            || trimmed.contains('@')
            || trimmed.contains('?')
            || trimmed.contains('#')
            || trimmed.chars().any(|c| c.is_whitespace() || c.is_control())
        {
            return Err(IdentityError::InvalidServerName);
        }
        // Require the value to be a strict host[:port] authority so characters
        // such as `\` or `%` cannot be reinterpreted as URL delimiters when the
        // server name is interpolated into well-known URLs.
        parse_authority(trimmed).map_err(|_| IdentityError::InvalidServerName)?;
        Ok(Self(trimmed.to_ascii_lowercase()))
    }

    /// Returns the canonical server name.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for ServerName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Matrix user identifier. Only same-account devices are trusted.
///
/// The localpart preserves its original casing, while the server name is
/// stored in canonical lowercase form because Matrix server names are
/// case-insensitive.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(transparent)]
pub struct UserId(String);

impl UserId {
    /// Validates a Matrix user identifier of the form `@local:server` and
    /// canonicalizes the server-name casing.
    pub fn parse(value: &str) -> Result<Self, IdentityError> {
        let rest = value
            .strip_prefix('@')
            .ok_or(IdentityError::InvalidUserId)?;
        let (local, server) = rest.split_once(':').ok_or(IdentityError::InvalidUserId)?;
        if local.is_empty()
            || server.is_empty()
            || value.len() > 255
            || value.chars().any(|c| c.is_whitespace() || c.is_control())
        {
            return Err(IdentityError::InvalidUserId);
        }
        let server = ServerName::parse(server).map_err(|_| IdentityError::InvalidUserId)?;
        Ok(Self(format!("@{local}:{}", server.as_str())))
    }

    /// Returns the identifier text.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl<'de> Deserialize<'de> for UserId {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        let value = String::deserialize(deserializer)?;
        Self::parse(&value).map_err(serde::de::Error::custom)
    }
}

impl fmt::Display for UserId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl FromStr for UserId {
    type Err = IdentityError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s)
    }
}

/// Opaque Matrix device identifier. The adapter never parses its contents.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct DeviceId(String);

impl DeviceId {
    /// Validates an opaque device identifier.
    pub fn parse(value: &str) -> Result<Self, IdentityError> {
        if value.is_empty()
            || value.len() > 255
            || value.chars().any(|c| c.is_whitespace() || c.is_control())
        {
            return Err(IdentityError::InvalidDeviceId);
        }
        Ok(Self(value.to_owned()))
    }

    /// Returns the device identifier text.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for DeviceId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl FromStr for DeviceId {
    type Err = IdentityError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s)
    }
}

/// Maximum Matrix device display name length in Unicode scalar values.
pub const MAX_DEVICE_DISPLAY_NAME_CHARS: usize = 100;

/// Human-readable Matrix device display name. Labels only, never authority.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct DeviceDisplayName(String);

impl DeviceDisplayName {
    /// Validates a device display name: non-empty, 1..=100 characters, no
    /// leading/trailing whitespace and no control characters.
    pub fn parse(value: &str) -> Result<Self, IdentityError> {
        let chars = value.chars().count();
        if chars == 0
            || chars > MAX_DEVICE_DISPLAY_NAME_CHARS
            || value.trim() != value
            || value.chars().any(char::is_control)
        {
            return Err(IdentityError::InvalidDeviceDisplayName);
        }
        Ok(Self(value.to_owned()))
    }

    /// Returns the display name text.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for DeviceDisplayName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl FromStr for DeviceDisplayName {
    type Err = IdentityError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s)
    }
}

/// Builds the default device display name `mxcat on <hostname>`.
///
/// `hostname` is an already-read OS hostname candidate. Whitespace and control
/// characters, empty values, `@`/`:`/path/bracket separators and IP literals
/// are rejected; the hostname is truncated to keep the complete display name
/// within [`MAX_DEVICE_DISPLAY_NAME_CHARS`]. If no usable hostname remains, the
/// result falls back to `mxcat`. The function only uses the hostname, never an
/// OS username, profile name or Matrix user ID.
pub fn default_device_display_name(
    hostname: Option<&str>,
) -> Result<DeviceDisplayName, IdentityError> {
    let fallback = "mxcat";
    let hostname = hostname.and_then(sanitize_hostname);
    let candidate = match hostname {
        Some(hostname) => {
            let fixed = fallback.chars().count() + " on ".chars().count();
            let remaining = MAX_DEVICE_DISPLAY_NAME_CHARS.saturating_sub(fixed);
            if remaining == 0 {
                fallback.to_owned()
            } else {
                let truncated: String = hostname.chars().take(remaining).collect();
                let truncated = truncated.trim_end_matches(['.', '-', '_']);
                if truncated.is_empty() {
                    fallback.to_owned()
                } else {
                    format!("{fallback} on {truncated}")
                }
            }
        }
        None => fallback.to_owned(),
    };
    DeviceDisplayName::parse(&candidate)
}

fn sanitize_hostname(raw: &str) -> Option<String> {
    let trimmed = raw.trim().trim_end_matches('.');
    if trimmed.is_empty()
        || trimmed.chars().any(|c| c.is_control() || c.is_whitespace())
        || trimmed.chars().any(|c| {
            matches!(
                c,
                '@' | ':' | '/' | '\\' | '[' | ']' | '(' | ')' | '<' | '>' | '"' | '\''
            )
        })
        || trimmed.parse::<std::net::IpAddr>().is_ok()
    {
        return None;
    }
    Some(trimmed.to_owned())
}

/// Opaque pinned device key material (for example the Curve25519 key from the
/// authenticated Olm encryption metadata). Never displayed in full in logs.
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct DeviceKey(String);

impl DeviceKey {
    /// Validates a device key string.
    pub fn parse(value: &str) -> Result<Self, IdentityError> {
        if value.is_empty()
            || value.len() > 512
            || value.chars().any(|c| c.is_whitespace() || c.is_control())
        {
            return Err(IdentityError::InvalidDeviceKey);
        }
        Ok(Self(value.to_owned()))
    }

    /// Returns the key text. Callers must not log it.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Full SHA-256 fingerprint (64 lowercase hex characters) used for
    /// authorization, approval and persistence bindings. Never use the short
    /// display fingerprint for an authorization decision.
    #[must_use]
    pub fn full_fingerprint(&self) -> String {
        hex::encode(Sha256::digest(self.0.as_bytes()))
    }

    /// Short human-comparable display fingerprint (48 bits displayed as three
    /// groups). This value is for display only and must never be compared as an
    /// authorization or approval binding.
    #[must_use]
    pub fn short_fingerprint(&self) -> String {
        let digest = Sha256::digest(self.0.as_bytes());
        short_display_fingerprint(&hex::encode(&digest[..6])).expect("12 hex chars")
    }
}

/// Format the first 12 hex characters of a full SHA-256 fingerprint as the
/// short human-comparable display string. Returns `None` unless `full` is a
/// 64-character lowercase hexadecimal SHA-256 fingerprint.
#[must_use]
pub fn short_display_fingerprint_from_sha256(full: &str) -> Option<String> {
    if full.len() != 64
        || !full
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    {
        return None;
    }
    short_display_fingerprint(&full[..12])
}

fn short_display_fingerprint(hex: &str) -> Option<String> {
    if hex.len() != 12 {
        return None;
    }
    Some(format!("{}-{}-{}", &hex[0..4], &hex[4..8], &hex[8..12]))
}

impl fmt::Debug for DeviceKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "DeviceKey({})", self.short_fingerprint())
    }
}

/// Login/identity errors.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum IdentityError {
    #[error("invalid Matrix server name")]
    InvalidServerName,
    #[error("invalid Matrix user identifier")]
    InvalidUserId,
    #[error("invalid Matrix device identifier")]
    InvalidDeviceId,
    #[error("invalid Matrix device display name")]
    InvalidDeviceDisplayName,
    #[error("invalid device key")]
    InvalidDeviceKey,
    #[error("homeserver URL must use HTTPS without credentials, query or fragment")]
    InvalidHomeserverUrl,
    #[error("explicit homeserver URL authority does not match the Matrix server name")]
    HomeserverServerMismatch,
    #[error("well-known response does not contain m.homeserver.base_url")]
    MissingHomeserverBaseUrl,
    #[error("well-known or metadata response is malformed")]
    MalformedJson,
    #[error("authorization metadata URL is not HTTPS")]
    InsecureAuthMetadataUrl,
    #[error("account or device mismatch after login; session cancelled")]
    AccountMismatch,
    #[error("device verification failed; approval not granted")]
    VerificationFailed,
    #[error("device is not verified and cannot be trusted")]
    NotVerified,
    #[error("cannot trust the current device itself")]
    OwnDevice,
    #[error("device key does not match the current directory key")]
    KeyMismatch,
    #[error("unknown device")]
    UnknownDevice,
    #[error("device session was revoked")]
    DeviceRevoked,
    #[error("no active Matrix session; login required")]
    LoginRequired,
    #[error("credential refresh failed: {0}")]
    RefreshFailed(String),
    #[error("secure store error: {0}")]
    Store(#[from] StoreError),
}

/// A parsed HTTPS URL with strict validation.
#[derive(Clone, Debug, PartialEq, Eq)]
struct ParsedHttpsUrl {
    authority: String,
    normalized: String,
    host: String,
}

fn parse_https_url(input: &str) -> Result<ParsedHttpsUrl, IdentityError> {
    parse_https_url_with_query(input, false)
}

fn parse_https_url_with_query(
    input: &str,
    allow_query: bool,
) -> Result<ParsedHttpsUrl, IdentityError> {
    if input.is_empty()
        || input.chars().any(|c| c.is_whitespace() || c.is_control())
        || (!allow_query && input.contains('?'))
        || input.contains('#')
    {
        return Err(IdentityError::InvalidHomeserverUrl);
    }
    let scheme_len = input
        .find("://")
        .ok_or(IdentityError::InvalidHomeserverUrl)?;
    if !input[..scheme_len].eq_ignore_ascii_case("https") {
        return Err(IdentityError::InvalidHomeserverUrl);
    }
    let rest = &input[scheme_len + 3..];
    if rest.is_empty() {
        return Err(IdentityError::InvalidHomeserverUrl);
    }
    let authority_end = rest.find(['/', '?']).unwrap_or(rest.len());
    let (authority, suffix) = rest.split_at(authority_end);
    if authority.is_empty() || authority.contains('@') {
        return Err(IdentityError::InvalidHomeserverUrl);
    }
    let (host, port) = parse_authority(authority)?;
    // Normalize away the redundant default HTTPS port so the resolved base
    // URL matches the SDK URL parser, which drops an explicit `:443`.
    let port = port.filter(|port| *port != 443);
    let mut normalized = String::from("https://");
    normalized.push_str(&host.to_ascii_lowercase());
    if let Some(port) = port {
        normalized.push(':');
        normalized.push_str(&port.to_string());
    }
    if let Some(query_index) = suffix.find('?') {
        normalized.push_str(suffix[..query_index].trim_end_matches('/'));
        normalized.push_str(&suffix[query_index..]);
    } else {
        normalized.push_str(suffix.trim_end_matches('/'));
    }
    let host = host.to_ascii_lowercase();
    let mut display_authority = host.clone();
    if let Some(port) = port {
        display_authority.push(':');
        display_authority.push_str(&port.to_string());
    }
    Ok(ParsedHttpsUrl {
        authority: display_authority,
        normalized,
        host,
    })
}

fn parse_authority(authority: &str) -> Result<(String, Option<u16>), IdentityError> {
    let (host, port_text, bracketed) = if let Some(stripped) = authority.strip_prefix('[') {
        let end = stripped
            .find(']')
            .ok_or(IdentityError::InvalidHomeserverUrl)?;
        let host = &stripped[..end];
        host.parse::<std::net::Ipv6Addr>()
            .map_err(|_| IdentityError::InvalidHomeserverUrl)?;
        let after = &stripped[end + 1..];
        let port = if after.is_empty() {
            None
        } else {
            let value = after
                .strip_prefix(':')
                .ok_or(IdentityError::InvalidHomeserverUrl)?;
            Some(value)
        };
        (format!("[{host}]"), port, true)
    } else {
        if authority.contains(['[', ']']) {
            return Err(IdentityError::InvalidHomeserverUrl);
        }
        match authority.split_once(':') {
            Some((host, port)) => {
                if port.contains(':') {
                    return Err(IdentityError::InvalidHomeserverUrl);
                }
                (host.to_owned(), Some(port), false)
            }
            None => (authority.to_owned(), None, false),
        }
    };
    if !bracketed
        && (host.is_empty()
            || !host
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
            || host.starts_with('.')
            || host.ends_with('.'))
    {
        return Err(IdentityError::InvalidHomeserverUrl);
    }
    let port = match port_text {
        Some(text) => {
            if text.is_empty() || !text.bytes().all(|b| b.is_ascii_digit()) {
                return Err(IdentityError::InvalidHomeserverUrl);
            }
            let port: u16 = text
                .parse()
                .map_err(|_| IdentityError::InvalidHomeserverUrl)?;
            if port == 0 {
                return Err(IdentityError::InvalidHomeserverUrl);
            }
            Some(port)
        }
        None => None,
    };
    Ok((host, port))
}

/// Normalizes a validated HTTPS homeserver base URL for equality checks.
///
/// The normalized form lowercases the host, removes a redundant HTTPS default
/// port (`:443`), removes trailing path slashes and rejects cleartext URLs,
/// credentials, queries and fragments.
pub fn normalize_homeserver_base_url(input: &str) -> Result<String, IdentityError> {
    let parsed = parse_https_url(input)?;
    let mut normalized = parsed.normalized;
    if let Some(rest) = normalized.strip_prefix("https://") {
        let authority_end = rest.find('/').unwrap_or(rest.len());
        let (authority, path) = rest.split_at(authority_end);
        if let Some(without_port) = authority.strip_suffix(":443") {
            normalized = format!("https://{without_port}{path}");
        }
    }
    Ok(normalized)
}

/// Resolved Matrix homeserver and its displayed authority.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResolvedHomeserver {
    server_name: ServerName,
    base_url: String,
    authority: String,
}

impl ResolvedHomeserver {
    /// Returns the original server name.
    #[must_use]
    pub fn server_name(&self) -> &ServerName {
        &self.server_name
    }

    /// Returns the validated HTTPS base URL without a trailing slash.
    #[must_use]
    pub fn base_url(&self) -> &str {
        &self.base_url
    }

    /// Returns the authority (host and optional port) for display.
    #[must_use]
    pub fn authority(&self) -> &str {
        &self.authority
    }
}

/// Extracts the host authority from a Matrix server name.
///
/// Matrix server names may include an explicit port, for example
/// `example.org:8448` or `[2001:db8::1]:8448`.
fn server_name_host(server: &ServerName) -> String {
    let text = server.as_str();
    if let Some(stripped) = text.strip_prefix('[')
        && let Some(end) = stripped.find(']')
    {
        return text[..end + 2].to_ascii_lowercase();
    }
    if let Some((host, port)) = text.rsplit_once(':')
        && !host.contains(':')
        && !port.is_empty()
        && port.bytes().all(|byte| byte.is_ascii_digit())
    {
        return host.to_ascii_lowercase();
    }
    text.to_ascii_lowercase()
}

/// Whether an explicit HTTPS base-URL host belongs to the Matrix server name.
///
/// The host must equal the server-name host or be a subdomain beneath it.
/// Ports, paths, scheme and TLS validation are handled by [`parse_https_url`].
fn host_matches_server(host: &str, server: &ServerName) -> bool {
    let host = host.to_ascii_lowercase();
    let server_host = server_name_host(server);
    if host == server_host {
        return true;
    }
    if server_host.starts_with('[') || server_host.is_empty() {
        return false;
    }
    host.len() > server_host.len()
        && host.ends_with(&format!(".{server_host}"))
        && !host.starts_with('.')
}

/// Validates an explicit HTTPS homeserver base-URL override for `server`.
///
/// No network or well-known request is performed. Cleartext URLs, credentials,
/// query or fragment components, invalid authorities and hosts outside the
/// Matrix server-name domain are rejected.
pub fn resolve_explicit_homeserver(
    server: &ServerName,
    base_url: &str,
) -> Result<ResolvedHomeserver, IdentityError> {
    let parsed = parse_https_url(base_url)?;
    if !host_matches_server(&parsed.host, server) {
        return Err(IdentityError::HomeserverServerMismatch);
    }
    Ok(ResolvedHomeserver {
        server_name: server.clone(),
        base_url: parsed.normalized,
        authority: parsed.authority,
    })
}

/// Builds the well-known URL for a server name.
pub fn well_known_url(server: &ServerName) -> String {
    format!("https://{}/.well-known/matrix/client", server.as_str())
}

/// Parses and validates `/.well-known/matrix/client`.
pub fn parse_well_known(
    server: &ServerName,
    body: &str,
) -> Result<ResolvedHomeserver, IdentityError> {
    let value: serde_json::Value =
        serde_json::from_str(body).map_err(|_| IdentityError::MalformedJson)?;
    let base_url = value
        .get("m.homeserver")
        .and_then(|v| v.get("base_url"))
        .and_then(|v| v.as_str())
        .ok_or(IdentityError::MissingHomeserverBaseUrl)?;
    let parsed = parse_https_url(base_url)?;
    Ok(ResolvedHomeserver {
        server_name: server.clone(),
        base_url: parsed.normalized,
        authority: parsed.authority,
    })
}

/// Builds `auth_metadata` URL.
#[must_use]
pub fn auth_metadata_url(homeserver: &ResolvedHomeserver) -> String {
    format!("{}/_matrix/client/v1/auth_metadata", homeserver.base_url)
}

/// Validated authorization server metadata from `GET /_matrix/client/v1/auth_metadata`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AuthMetadata {
    issuer: Option<String>,
    authorization_endpoint: Option<String>,
    token_endpoint: Option<String>,
    device_authorization_endpoint: Option<String>,
    registration_endpoint: Option<String>,
    grant_types_supported: Vec<String>,
    code_challenge_methods_supported: Vec<String>,
}

impl AuthMetadata {
    /// Parses and validates auth metadata.
    pub fn parse(body: &str) -> Result<Self, IdentityError> {
        let value: serde_json::Value =
            serde_json::from_str(body).map_err(|_| IdentityError::MalformedJson)?;
        let object = value.as_object().ok_or(IdentityError::MalformedJson)?;
        let string_field = |key: &str| -> Result<Option<String>, IdentityError> {
            match object.get(key) {
                None | Some(serde_json::Value::Null) => Ok(None),
                Some(serde_json::Value::String(s)) => {
                    validate_https_endpoint(s, key != "issuer")?;
                    Ok(Some(s.clone()))
                }
                Some(_) => Err(IdentityError::MalformedJson),
            }
        };
        let issuer = string_field("issuer")?;
        let authorization_endpoint = string_field("authorization_endpoint")?;
        let token_endpoint = string_field("token_endpoint")?;
        let device_authorization_endpoint = string_field("device_authorization_endpoint")?;
        let registration_endpoint = string_field("registration_endpoint")?;
        let list_field = |key: &str| -> Result<Vec<String>, IdentityError> {
            match object.get(key) {
                None => Ok(Vec::new()),
                Some(serde_json::Value::Array(items)) => {
                    let mut out = Vec::with_capacity(items.len());
                    for item in items {
                        out.push(
                            item.as_str()
                                .ok_or(IdentityError::MalformedJson)?
                                .to_owned(),
                        );
                    }
                    Ok(out)
                }
                Some(_) => Err(IdentityError::MalformedJson),
            }
        };
        Ok(Self {
            issuer,
            authorization_endpoint,
            token_endpoint,
            device_authorization_endpoint,
            registration_endpoint,
            grant_types_supported: list_field("grant_types_supported")?,
            code_challenge_methods_supported: list_field("code_challenge_methods_supported")?,
        })
    }

    /// Whether OAuth device-code (RFC 8628) is advertised.
    #[must_use]
    pub fn device_code_supported(&self) -> bool {
        self.device_authorization_endpoint.is_some()
            && self
                .grant_types_supported
                .iter()
                .any(|g| g == "urn:ietf:params:oauth:grant-type:device_code")
    }

    /// Whether OAuth authorization-code with PKCE (S256) is advertised.
    #[must_use]
    pub fn browser_pkce_supported(&self) -> bool {
        self.authorization_endpoint.is_some()
            && self.token_endpoint.is_some()
            && self
                .code_challenge_methods_supported
                .iter()
                .any(|m| m.eq_ignore_ascii_case("S256"))
    }

    /// Returns displayable endpoint fields (never tokens).
    #[must_use]
    pub fn device_authorization_endpoint(&self) -> Option<&str> {
        self.device_authorization_endpoint.as_deref()
    }

    /// Returns the issuer for diagnostics.
    #[must_use]
    pub fn issuer(&self) -> Option<&str> {
        self.issuer.as_deref()
    }

    /// Returns supported grant types for diagnostics.
    #[must_use]
    pub fn grant_types_supported(&self) -> &[String] {
        &self.grant_types_supported
    }
}

fn validate_https_endpoint(value: &str, allow_query: bool) -> Result<(), IdentityError> {
    // Matrix/OAuth metadata endpoints may include paths and (except for the
    // issuer identifier) query components, but never credentials, fragments or
    // malformed authorities.
    parse_https_url_with_query(value, allow_query)
        .map_err(|_| IdentityError::InsecureAuthMetadataUrl)?;
    Ok(())
}

/// This workspace builds `matrix-sdk` without the `sso-login` feature, so
/// legacy SDK SSO is not available. Callers must use the explicit diagnostic
/// returned by [`choose_login_method`] when device-code and PKCE are absent.
pub const LEGACY_SSO_AVAILABLE: bool = false;

/// Login method decision when device-code is unavailable.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum LoginMethod {
    /// OAuth 2.0 device authorization grant (RFC 8628).
    DeviceCode,
    /// OAuth 2.0 authorization code with PKCE in a browser.
    OAuthBrowserPkce,
    /// Legacy Matrix SSO (only when the SDK build supports it).
    LegacySso,
    /// No supported method; diagnostic is safe to print.
    Unsupported { diagnostic: String },
}

/// Chooses login method without silently falling back to password scraping.
#[must_use]
pub fn choose_login_method(metadata: &AuthMetadata, legacy_sso_available: bool) -> LoginMethod {
    if metadata.device_code_supported() {
        LoginMethod::DeviceCode
    } else if metadata.browser_pkce_supported() {
        LoginMethod::OAuthBrowserPkce
    } else if legacy_sso_available {
        LoginMethod::LegacySso
    } else {
        LoginMethod::Unsupported {
            diagnostic: "homeserver advertises neither OAuth device-code nor PKCE browser login, and legacy SSO is unavailable in this build; configure a supported OAuth homeserver or a client that provides SSO".to_owned(),
        }
    }
}

/// Outcome of one device-code token poll.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DeviceCodePoll {
    AuthorizationPending,
    SlowDown,
    AccessDenied,
    ExpiredToken,
    Success,
}

/// Terminal device-code login state.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DeviceCodeStatus {
    Pending,
    Complete,
    Denied,
    Expired,
    Cancelled,
}

/// Scheduler action returned before a poll.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DeviceCodeAction {
    PollNow,
    WaitUntil(u64),
    Terminal(DeviceCodeStatus),
}

/// Errors from device-code scheduling.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum DeviceCodeError {
    #[error("device-code login already reached a terminal state")]
    Terminal,
    #[error("device-code login was cancelled")]
    Cancelled,
    #[error("device code expired")]
    Expired,
    #[error("device-code login prompt contains invalid control characters")]
    InvalidPrompt,
}

const DEFAULT_POLL_INTERVAL_MS: u64 = 5_000;
const SLOW_DOWN_INCREMENT_MS: u64 = 5_000;

/// Validates the user-visible device-code prompt fields with the same strict
/// HTTPS, authority/userinfo and control-character rules used by
/// [`DeviceCodeFlow::new`]. Both verification URIs must be HTTPS without
/// credentials or fragments; the complete URI may include a query.
pub fn validate_device_code_prompt(
    verification_uri: &str,
    verification_uri_complete: Option<&str>,
    user_code: &str,
) -> Result<(), DeviceCodeError> {
    if verification_uri.is_empty()
        || user_code.is_empty()
        || user_code.chars().any(char::is_control)
        || verification_uri.chars().any(char::is_control)
        || verification_uri_complete
            .is_some_and(|uri| uri.is_empty() || uri.chars().any(char::is_control))
    {
        return Err(DeviceCodeError::InvalidPrompt);
    }
    if parse_https_url(verification_uri).is_err()
        || verification_uri_complete
            .is_some_and(|uri| parse_https_url_with_query(uri, true).is_err())
    {
        return Err(DeviceCodeError::InvalidPrompt);
    }
    Ok(())
}

/// RFC 8628 device-code polling state machine.
///
/// `Debug` redacts the internal device code; only the verification URI and
/// user code are safe to display.
pub struct DeviceCodeFlow {
    verification_uri: String,
    verification_uri_complete: Option<String>,
    user_code: String,
    device_code: String,
    expires_at_ms: u64,
    interval_ms: u64,
    next_poll_ms: u64,
    status: DeviceCodeStatus,
}

impl DeviceCodeFlow {
    /// Creates a flow from the device authorization response.
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        verification_uri: String,
        verification_uri_complete: Option<String>,
        user_code: String,
        device_code: String,
        expires_in_ms: u64,
        interval_ms: Option<u64>,
        now_ms: u64,
    ) -> Result<Self, DeviceCodeError> {
        if verification_uri.is_empty() || user_code.is_empty() || device_code.is_empty() {
            return Err(DeviceCodeError::Terminal);
        }
        validate_device_code_prompt(
            &verification_uri,
            verification_uri_complete.as_deref(),
            &user_code,
        )?;
        let interval = interval_ms.unwrap_or(DEFAULT_POLL_INTERVAL_MS).max(1_000);
        Ok(Self {
            verification_uri,
            verification_uri_complete,
            user_code,
            device_code,
            expires_at_ms: now_ms.saturating_add(expires_in_ms),
            interval_ms: interval,
            next_poll_ms: now_ms.saturating_add(interval),
            status: DeviceCodeStatus::Pending,
        })
    }

    /// Public verification URL to display.
    #[must_use]
    pub fn verification_uri(&self) -> &str {
        &self.verification_uri
    }

    /// Optional complete verification URL.
    #[must_use]
    pub fn verification_uri_complete(&self) -> Option<&str> {
        self.verification_uri_complete.as_deref()
    }

    /// Human user code to display. Never contains the device code.
    #[must_use]
    pub fn user_code(&self) -> &str {
        &self.user_code
    }

    /// Expiry timestamp.
    #[must_use]
    pub fn expires_at_ms(&self) -> u64 {
        self.expires_at_ms
    }

    /// Current status.
    #[must_use]
    pub fn status(&self) -> DeviceCodeStatus {
        self.status
    }

    /// Current polling interval.
    #[must_use]
    pub fn interval_ms(&self) -> u64 {
        self.interval_ms
    }

    /// Returns what to do at `now_ms`, enforcing expiry and interval.
    pub fn next_action(&mut self, now_ms: u64) -> DeviceCodeAction {
        if self.status != DeviceCodeStatus::Pending {
            return DeviceCodeAction::Terminal(self.status);
        }
        if now_ms >= self.expires_at_ms {
            self.status = DeviceCodeStatus::Expired;
            return DeviceCodeAction::Terminal(DeviceCodeStatus::Expired);
        }
        if now_ms < self.next_poll_ms {
            return DeviceCodeAction::WaitUntil(self.next_poll_ms.min(self.expires_at_ms));
        }
        DeviceCodeAction::PollNow
    }

    /// Applies a token endpoint poll response at `now_ms`.
    pub fn on_poll_response(
        &mut self,
        now_ms: u64,
        response: DeviceCodePoll,
    ) -> Result<(), DeviceCodeError> {
        if self.status != DeviceCodeStatus::Pending {
            return Err(match self.status {
                DeviceCodeStatus::Expired => DeviceCodeError::Expired,
                DeviceCodeStatus::Cancelled => DeviceCodeError::Cancelled,
                _ => DeviceCodeError::Terminal,
            });
        }
        if now_ms >= self.expires_at_ms {
            self.status = DeviceCodeStatus::Expired;
            return Err(DeviceCodeError::Expired);
        }
        match response {
            DeviceCodePoll::AuthorizationPending => {
                self.next_poll_ms = now_ms.saturating_add(self.interval_ms);
                Ok(())
            }
            DeviceCodePoll::SlowDown => {
                self.interval_ms = self.interval_ms.saturating_add(SLOW_DOWN_INCREMENT_MS);
                self.next_poll_ms = now_ms.saturating_add(self.interval_ms);
                Ok(())
            }
            DeviceCodePoll::AccessDenied => {
                self.status = DeviceCodeStatus::Denied;
                Ok(())
            }
            DeviceCodePoll::ExpiredToken => {
                self.status = DeviceCodeStatus::Expired;
                Ok(())
            }
            DeviceCodePoll::Success => {
                self.status = DeviceCodeStatus::Complete;
                Ok(())
            }
        }
    }

    /// Cancels the flow. No further polling is allowed.
    pub fn cancel(&mut self) -> Result<(), DeviceCodeError> {
        if self.status != DeviceCodeStatus::Pending {
            return Err(match self.status {
                DeviceCodeStatus::Expired => DeviceCodeError::Expired,
                DeviceCodeStatus::Cancelled => DeviceCodeError::Cancelled,
                _ => DeviceCodeError::Terminal,
            });
        }
        self.status = DeviceCodeStatus::Cancelled;
        Ok(())
    }
}

impl fmt::Debug for DeviceCodeFlow {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DeviceCodeFlow")
            .field("verification_uri", &self.verification_uri)
            .field("user_code", &self.user_code)
            .field("device_code_len", &self.device_code.len())
            .field("expires_at_ms", &self.expires_at_ms)
            .field("interval_ms", &self.interval_ms)
            .field("status", &self.status)
            .finish()
    }
}

/// `whoami` confirmation data.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WhoAmI {
    pub user_id: UserId,
    pub device_id: Option<DeviceId>,
    pub is_guest: bool,
}

/// Persisted session credentials. `Debug` redacts all token material.
#[derive(Clone, Serialize, Deserialize)]
pub struct Credentials {
    pub user_id: UserId,
    pub device_id: DeviceId,
    pub homeserver: String,
    pub access_token: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub refresh_token: Option<String>,
    /// Serialized SDK OAuth session when present (contains tokens).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub oauth_session_json: Option<String>,
    pub saved_at_ms: u64,
}

impl fmt::Debug for Credentials {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Credentials")
            .field("user_id", &self.user_id)
            .field("device_id", &self.device_id)
            .field("homeserver", &self.homeserver)
            .field("access_token", &"<redacted>")
            .field("refresh_token", &"<redacted>")
            .field("oauth_session_json", &"<redacted>")
            .field("saved_at_ms", &self.saved_at_ms)
            .finish()
    }
}

/// Refresh failure classification.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum RefreshError {
    #[error("terminal session revocation: {0}")]
    Terminal(String),
    #[error("transient refresh failure: {0}")]
    Transient(String),
}

/// Credential manager errors.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum CredentialError {
    #[error(transparent)]
    Store(#[from] StoreError),
    #[error("stored credentials are malformed")]
    MalformedCredentials,
    #[error(transparent)]
    Identity(#[from] IdentityError),
    #[error("credential refresh failed")]
    RefreshFailed(String),
    #[error("login required")]
    LoginRequired,
}

const CREDENTIALS_KEY: &str = "credentials";
/// Stored at the credentials key before deletion so a failed delete cannot
/// re-expose revoked credentials to a new manager.
const CREDENTIAL_REVOCATION_TOMBSTONE: &[u8] = b"mxcat-credential-revocation-v1";

struct CredentialState {
    credentials: Option<Credentials>,
    generation: u64,
    loaded: bool,
    revoked: bool,
    /// Rotated credentials retained in memory whose backing-store write did
    /// not complete. A later refresh retries persistence before rotating
    /// again so a consumed refresh token is never reused.
    persist_pending: bool,
}

/// Atomic credential persistence and single-owner refresh coordinator.
pub struct CredentialManager<S: SecureStore> {
    store: S,
    state: Mutex<CredentialState>,
    refresh_lock: Mutex<()>,
    #[cfg(test)]
    post_current_hook: Mutex<Option<Box<dyn Fn() + Send>>>,
}

fn validate_credentials(credentials: &Credentials) -> Result<(), CredentialError> {
    UserId::parse(credentials.user_id.as_str()).map_err(CredentialError::Identity)?;
    DeviceId::parse(credentials.device_id.as_str()).map_err(CredentialError::Identity)?;
    if credentials.access_token.is_empty() {
        return Err(CredentialError::MalformedCredentials);
    }
    if let Some(session) = credentials.oauth_session_json.as_deref() {
        if session.is_empty() || session.len() > 1_048_576 {
            return Err(CredentialError::MalformedCredentials);
        }
        let value: serde_json::Value =
            serde_json::from_str(session).map_err(|_| CredentialError::MalformedCredentials)?;
        if let Some(object) = value.as_object() {
            let session_user = object.get("user_id");
            let session_device = object.get("device_id");
            if session_user.is_some() || session_device.is_some() {
                let session_user = session_user
                    .and_then(serde_json::Value::as_str)
                    .ok_or(CredentialError::MalformedCredentials)?;
                let session_device = session_device
                    .and_then(serde_json::Value::as_str)
                    .ok_or(CredentialError::MalformedCredentials)?;
                let session_user = UserId::parse(session_user)
                    .map_err(|_| CredentialError::Identity(IdentityError::AccountMismatch))?;
                if session_user != credentials.user_id
                    || session_device != credentials.device_id.as_str()
                {
                    return Err(IdentityError::AccountMismatch.into());
                }
            }
        }
    }
    normalize_homeserver_base_url(&credentials.homeserver).map_err(CredentialError::Identity)?;
    Ok(())
}

fn homeservers_equal(left: &str, right: &str) -> bool {
    match (
        normalize_homeserver_base_url(left),
        normalize_homeserver_base_url(right),
    ) {
        (Ok(left), Ok(right)) => left == right,
        _ => false,
    }
}

fn credentials_same_identity(left: &Credentials, right: &Credentials) -> bool {
    left.user_id == right.user_id
        && left.device_id == right.device_id
        && homeservers_equal(&left.homeserver, &right.homeserver)
}

impl<S: SecureStore> CredentialManager<S> {
    /// Creates a manager over a secure store.
    #[must_use]
    pub fn new(store: S) -> Self {
        Self {
            store,
            state: Mutex::new(CredentialState {
                credentials: None,
                generation: 0,
                loaded: false,
                revoked: false,
                persist_pending: false,
            }),
            refresh_lock: Mutex::new(()),
            #[cfg(test)]
            post_current_hook: Mutex::new(None),
        }
    }

    fn ensure_loaded_locked(&self, state: &mut CredentialState) -> Result<(), CredentialError> {
        if state.loaded {
            return Ok(());
        }
        if state.revoked {
            return Ok(());
        }
        let raw = self.store.load(CREDENTIALS_KEY)?;
        if raw.as_deref() == Some(CREDENTIAL_REVOCATION_TOMBSTONE) {
            state.credentials = None;
            state.loaded = true;
            state.revoked = true;
            state.persist_pending = false;
            state.generation = state.generation.wrapping_add(1);
            return Ok(());
        }
        let credentials = match raw {
            Some(bytes) => {
                let credentials = serde_json::from_slice::<Credentials>(&bytes)
                    .map_err(|_| CredentialError::MalformedCredentials)?;
                validate_credentials(&credentials)?;
                Some(credentials)
            }
            None => None,
        };
        state.credentials = credentials;
        state.loaded = true;
        state.persist_pending = false;
        Ok(())
    }

    fn persist_pending_locked(&self, state: &mut CredentialState) -> Result<(), CredentialError> {
        if !state.persist_pending {
            return Ok(());
        }
        let bytes = match state.credentials.as_ref() {
            Some(credentials) => serde_json::to_vec(credentials)
                .map_err(|_| CredentialError::MalformedCredentials)?,
            None => {
                state.persist_pending = false;
                return Ok(());
            }
        };
        self.store.save(CREDENTIALS_KEY, &bytes)?;
        state.persist_pending = false;
        Ok(())
    }

    fn retry_pending_best_effort_locked(&self, state: &mut CredentialState) {
        if state.persist_pending && !state.revoked {
            let _ = self.persist_pending_locked(state);
        }
    }

    /// Loads stored credentials. Corrupt entries fail closed.
    pub fn load(&self) -> Result<Option<Credentials>, CredentialError> {
        let mut state = self.state.lock().expect("credential state lock");
        self.ensure_loaded_locked(&mut state)?;
        Ok(state.credentials.clone())
    }

    /// Confirms returned account/device/homeserver through `whoami` before
    /// persisting. The state lock serializes confirmation, refresh completion,
    /// logout and terminal revocation with the backing store writes.
    pub fn confirm_and_persist(
        &self,
        expected_user: &UserId,
        expected_device: &DeviceId,
        whoami: &WhoAmI,
        credentials: Credentials,
    ) -> Result<(), CredentialError> {
        let matches = whoami.user_id == *expected_user
            && whoami.device_id.as_ref() == Some(expected_device)
            && !whoami.is_guest
            && credentials.user_id == *expected_user
            && credentials.device_id == *expected_device;
        validate_credentials(&credentials)?;
        let mut state = self.state.lock().expect("credential state lock");
        if !matches {
            self.revoke_credentials_locked(&mut state)?;
            return Err(IdentityError::AccountMismatch.into());
        }
        self.ensure_loaded_locked(&mut state)?;
        if !state.revoked
            && let Some(existing) = &state.credentials
            && !homeservers_equal(&existing.homeserver, &credentials.homeserver)
        {
            self.revoke_credentials_locked(&mut state)?;
            return Err(IdentityError::AccountMismatch.into());
        }
        let bytes =
            serde_json::to_vec(&credentials).map_err(|_| CredentialError::MalformedCredentials)?;
        self.store.save(CREDENTIALS_KEY, &bytes)?;
        state.credentials = Some(credentials);
        state.generation = state.generation.wrapping_add(1);
        state.loaded = true;
        state.revoked = false;
        state.persist_pending = false;
        Ok(())
    }

    /// Fails closed in memory, persists a revocation tombstone, and removes
    /// the credentials entry. Delete or save failures are propagated so a
    /// caller cannot treat an unpersisted revocation as success; when only
    /// deletion fails, the persisted tombstone still hides old credentials
    /// from a fresh manager. The caller holds the state mutation lock.
    fn revoke_credentials_locked(
        &self,
        state: &mut CredentialState,
    ) -> Result<(), CredentialError> {
        let save_result = self
            .store
            .save(CREDENTIALS_KEY, CREDENTIAL_REVOCATION_TOMBSTONE);
        let delete_result = self.store.delete(CREDENTIALS_KEY);
        state.credentials = None;
        state.loaded = true;
        state.revoked = true;
        state.persist_pending = false;
        state.generation = state.generation.wrapping_add(1);
        match (save_result, delete_result) {
            (Ok(()), Ok(())) => Ok(()),
            (Ok(()), Err(error)) => Err(error.into()),
            (Err(_), Ok(())) => Ok(()),
            (Err(save_error), Err(_delete_error)) => Err(save_error.into()),
        }
    }

    fn revoke_credentials(&self) -> Result<(), CredentialError> {
        let mut state = self.state.lock().expect("credential state lock");
        self.revoke_credentials_locked(&mut state)
    }

    /// Returns the current credentials and their generation.
    pub fn current(&self) -> Result<(Credentials, u64), CredentialError> {
        let mut state = self.state.lock().expect("credential state lock");
        self.ensure_loaded_locked(&mut state)?;
        if state.revoked {
            return Err(CredentialError::LoginRequired);
        }
        let credentials = state
            .credentials
            .clone()
            .ok_or(CredentialError::LoginRequired)?;
        Ok((credentials, state.generation))
    }

    /// Refreshes only if no other owner already advanced `expected_generation`
    /// for the same account identity as `expected`.
    ///
    /// The refresh lock serializes callers; only the first owner calls the
    /// refresher. State mutation and backing-store persistence are serialized
    /// under the state lock, which is rechecked after the refresher returns so
    /// a concurrent logout, revocation or newer login cannot be overwritten.
    pub fn refresh_single_owner<F>(
        &self,
        expected: &Credentials,
        expected_generation: u64,
        refresher: F,
    ) -> Result<Credentials, CredentialError>
    where
        F: FnOnce(&Credentials) -> Result<Credentials, RefreshError>,
    {
        let _guard = self.refresh_lock.lock().expect("refresh lock");
        let held = self.current()?;
        #[cfg(test)]
        {
            let hook = self
                .post_current_hook
                .lock()
                .expect("post-current hook lock")
                .take();
            if let Some(hook) = hook {
                hook();
            }
        }
        if !credentials_same_identity(&held.0, expected) {
            return Err(IdentityError::AccountMismatch.into());
        }
        if held.1 != expected_generation {
            // Another owner already refreshed the same identity; do not call
            // the refresher again. Recheck the state under the lock because a
            // concurrent logout, revocation or newer login may have landed
            // since `current()` released it, then best-effort persist any
            // rotated credentials whose earlier store write failed.
            let mut state = self.state.lock().expect("credential state lock");
            self.ensure_loaded_locked(&mut state)?;
            if state.revoked || state.credentials.is_none() {
                return Err(CredentialError::LoginRequired);
            }
            let current = state
                .credentials
                .clone()
                .ok_or(CredentialError::LoginRequired)?;
            if !credentials_same_identity(&current, &held.0) {
                return Err(IdentityError::AccountMismatch.into());
            }
            self.retry_pending_best_effort_locked(&mut state);
            return Ok(current);
        }
        // If the previous owner rotated credentials but could not persist them,
        // retry persistence before consuming the new refresh token again.
        let retry_pending = {
            let state = self.state.lock().expect("credential state lock");
            state.persist_pending
                && !state.revoked
                && state.generation == held.1
                && state
                    .credentials
                    .as_ref()
                    .is_some_and(|current| credentials_same_identity(current, &held.0))
        };
        if retry_pending {
            let mut state = self.state.lock().expect("credential state lock");
            if state.persist_pending
                && !state.revoked
                && state.generation == held.1
                && state
                    .credentials
                    .as_ref()
                    .is_some_and(|current| credentials_same_identity(current, &held.0))
            {
                self.persist_pending_locked(&mut state)?;
            }
        }
        match refresher(&held.0) {
            Ok(new_credentials) => {
                let mut state = self.state.lock().expect("credential state lock");
                self.ensure_loaded_locked(&mut state)?;
                if state.revoked || state.credentials.is_none() {
                    return Err(CredentialError::LoginRequired);
                }
                if state.generation != held.1 {
                    let current = state
                        .credentials
                        .clone()
                        .ok_or(CredentialError::LoginRequired)?;
                    if !credentials_same_identity(&current, &held.0) {
                        return Err(IdentityError::AccountMismatch.into());
                    }
                    self.retry_pending_best_effort_locked(&mut state);
                    return Ok(current);
                }
                let matches = credentials_same_identity(&new_credentials, &held.0)
                    && validate_credentials(&new_credentials).is_ok();
                if !matches {
                    self.revoke_credentials_locked(&mut state)?;
                    return Err(IdentityError::AccountMismatch.into());
                }
                let bytes = serde_json::to_vec(&new_credentials)
                    .map_err(|_| CredentialError::MalformedCredentials)?;
                // Retain the rotated credentials and advance the generation
                // before attempting persistence. If the write fails (including
                // CommittedAfterSyncFailure, where the entry may be on disk),
                // memory keeps the new refresh token and marks it for retry
                // instead of falling back to the consumed old token.
                state.credentials = Some(new_credentials.clone());
                state.generation = state.generation.wrapping_add(1);
                state.loaded = true;
                state.revoked = false;
                state.persist_pending = true;
                match self.store.save(CREDENTIALS_KEY, &bytes) {
                    Ok(()) => {
                        state.persist_pending = false;
                        Ok(new_credentials)
                    }
                    Err(error) => Err(error.into()),
                }
            }
            Err(error) => {
                let mut state = self.state.lock().expect("credential state lock");
                self.ensure_loaded_locked(&mut state)?;
                if state.revoked || state.credentials.is_none() {
                    return Err(CredentialError::LoginRequired);
                }
                if state.generation != held.1 {
                    let current = state
                        .credentials
                        .clone()
                        .ok_or(CredentialError::LoginRequired)?;
                    if !credentials_same_identity(&current, &held.0) {
                        return Err(IdentityError::AccountMismatch.into());
                    }
                    self.retry_pending_best_effort_locked(&mut state);
                    return Ok(current);
                }
                match error {
                    RefreshError::Terminal(reason) => {
                        self.revoke_credentials_locked(&mut state)?;
                        Err(CredentialError::RefreshFailed(format!(
                            "terminal revocation: {reason}"
                        )))
                    }
                    RefreshError::Transient(reason) => Err(CredentialError::RefreshFailed(reason)),
                }
            }
        }
    }

    /// Clears credentials and requires login again.
    pub fn record_terminal_revocation(&self) -> Result<(), CredentialError> {
        self.revoke_credentials()
    }

    /// Explicit logout clears credentials and requires login again.
    pub fn logout(&self) -> Result<(), CredentialError> {
        self.revoke_credentials()
    }
}

/// Device verification state.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum VerificationState {
    Unverified,
    Verified,
    Reset,
}

/// Device approval state. Approval is distinct from Matrix session state.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ApprovalState {
    None,
    LocalApproved {
        approved_at_ms: u64,
    },
    DelegatedApproved {
        approved_at_ms: u64,
        approver_device: DeviceId,
        request_id: RequestId,
    },
}

impl ApprovalState {
    /// Whether this state grants mxcat access.
    #[must_use]
    pub fn is_approved(&self) -> bool {
        !matches!(self, Self::None)
    }

    /// Whether this state is a direct local approval (never delegated).
    #[must_use]
    pub fn is_locally_approved(&self) -> bool {
        matches!(self, Self::LocalApproved { .. })
    }
}

/// 128-bit lowercase hex request identifier.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct RequestId(String);

impl RequestId {
    /// Parses a lowercase 32-hex-character identifier.
    pub fn parse(value: &str) -> Result<Self, IdentityError> {
        if !crate::is_lowercase_hex_32(value) {
            return Err(IdentityError::InvalidDeviceId);
        }
        Ok(Self(value.to_owned()))
    }

    /// Builds from 16 random bytes.
    #[must_use]
    pub fn from_bytes(bytes: [u8; 16]) -> Self {
        Self(hex::encode(bytes))
    }

    /// Returns the hex representation.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for RequestId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Stored device directory record.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct DeviceRecord {
    pub device_id: DeviceId,
    pub label: Option<String>,
    pub key: Option<DeviceKey>,
    pub verification: VerificationState,
    pub pinned_key: Option<DeviceKey>,
    pub approval: ApprovalState,
    pub session_revoked: bool,
    /// Whether the current key is cross-signed by the account owner. This is
    /// tracked separately from [`Self::verification`] and never grants trust.
    #[serde(default)]
    pub cross_signed_by_owner: bool,
}

impl DeviceRecord {
    /// Short fingerprint for display.
    #[must_use]
    pub fn short_fingerprint(&self) -> Option<String> {
        self.key.as_ref().map(DeviceKey::short_fingerprint)
    }

    /// Whether the device is verified with the matching key.
    #[must_use]
    pub fn is_verified_with_key(&self, key: &DeviceKey) -> bool {
        !self.session_revoked
            && self.verification == VerificationState::Verified
            && self.key.as_ref() == Some(key)
    }

    /// Whether the device is approved, verified and pinned to `key`.
    #[must_use]
    pub fn is_approved_with_key(&self, key: &DeviceKey) -> bool {
        self.is_verified_with_key(key)
            && self.approval.is_approved()
            && self.pinned_key.as_ref() == Some(key)
    }

    /// Whether the device is directly locally approved, verified and pinned to
    /// `key`. Delegated grants never satisfy this check.
    #[must_use]
    pub fn is_locally_approved_with_key(&self, key: &DeviceKey) -> bool {
        self.is_approved_with_key(key) && self.approval.is_locally_approved()
    }
}

/// Result of a directory update that may invalidate approvals and attempts.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DeviceUpdate {
    pub device_id: Option<DeviceId>,
    pub key_changed: bool,
    pub verification_reset: bool,
    pub approval_removed: bool,
    pub session_revoked: bool,
    pub epoch: u64,
}

impl DeviceUpdate {
    /// Whether consumption/enrollment attempts involving this device must be
    /// cancelled.
    #[must_use]
    pub fn cancels_attempts(&self) -> bool {
        self.key_changed || self.verification_reset || self.approval_removed || self.session_revoked
    }
}

/// Public summary for `mxcat devices` and CLI rendering.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceSummary {
    pub device_id: DeviceId,
    pub label: Option<String>,
    pub verified: bool,
    pub cross_signed_by_owner: bool,
    pub verification_reset: bool,
    pub approved: bool,
    pub delegated: bool,
    pub session_revoked: bool,
    pub short_fingerprint: Option<String>,
}

/// Local same-account device directory with pinned verified keys and approvals.
#[derive(Clone, Debug)]
pub struct DeviceDirectory {
    devices: BTreeMap<DeviceId, DeviceRecord>,
    /// Devices whose current verification came from an explicit local
    /// verification rather than directory state.
    locally_verified: BTreeSet<DeviceId>,
    epoch: u64,
}

impl Default for DeviceDirectory {
    fn default() -> Self {
        Self::new()
    }
}

impl DeviceDirectory {
    /// Creates an empty directory.
    #[must_use]
    pub fn new() -> Self {
        Self {
            devices: BTreeMap::new(),
            locally_verified: BTreeSet::new(),
            epoch: 0,
        }
    }

    /// Monotonic change epoch.
    #[must_use]
    pub fn epoch(&self) -> u64 {
        self.epoch
    }

    fn bump_epoch(&mut self) -> u64 {
        self.epoch = self.epoch.wrapping_add(1);
        self.epoch
    }

    /// Returns a record.
    #[must_use]
    pub fn get(&self, device_id: &DeviceId) -> Option<&DeviceRecord> {
        self.devices.get(device_id)
    }

    /// Lists all devices in deterministic order.
    #[must_use]
    pub fn list(&self) -> Vec<DeviceSummary> {
        self.devices
            .values()
            .map(|record| DeviceSummary {
                device_id: record.device_id.clone(),
                label: record.label.clone(),
                verified: record.verification == VerificationState::Verified,
                cross_signed_by_owner: record.cross_signed_by_owner,
                verification_reset: record.verification == VerificationState::Reset,
                approved: record.approval.is_approved(),
                delegated: matches!(record.approval, ApprovalState::DelegatedApproved { .. }),
                session_revoked: record.session_revoked,
                short_fingerprint: record.short_fingerprint(),
            })
            .collect()
    }

    /// Updates a device from a directory/key query.
    ///
    /// Key changes and verification loss remove approvals, unpin the key and
    /// force a fresh verification. A key change is never auto-approved even if
    /// the query also reports a verified flag.
    pub fn update_device(
        &mut self,
        device_id: DeviceId,
        label: Option<String>,
        key: Option<DeviceKey>,
        verified_by_matrix: bool,
        cross_signed_by_owner: bool,
    ) -> DeviceUpdate {
        let mut update = DeviceUpdate {
            device_id: Some(device_id.clone()),
            ..DeviceUpdate::default()
        };
        let existing = self.devices.get(&device_id).cloned();
        let (key_changed, verification_reset) = match &existing {
            Some(record) => {
                let key_changed = record.key.as_ref() != key.as_ref();
                let dropped_verification =
                    record.verification == VerificationState::Verified && !verified_by_matrix;
                (key_changed, key_changed || dropped_verification)
            }
            None => (false, false),
        };
        update.key_changed = key_changed;
        update.verification_reset = verification_reset;
        let mut record = existing.unwrap_or(DeviceRecord {
            device_id: device_id.clone(),
            label: None,
            key: None,
            verification: VerificationState::Unverified,
            pinned_key: None,
            approval: ApprovalState::None,
            session_revoked: false,
            cross_signed_by_owner: false,
        });
        record.label = label;
        record.key = key;
        record.cross_signed_by_owner = cross_signed_by_owner && !record.session_revoked;
        if key_changed || verification_reset {
            if record.approval.is_approved() || record.pinned_key.is_some() {
                update.approval_removed = true;
            }
            record.approval = ApprovalState::None;
            record.pinned_key = None;
            record.verification = VerificationState::Reset;
        } else if record.verification != VerificationState::Reset {
            record.verification = if verified_by_matrix {
                VerificationState::Verified
            } else {
                VerificationState::Unverified
            };
        }
        self.locally_verified.remove(&device_id);
        self.devices.insert(device_id, record);
        if key_changed || verification_reset {
            update.epoch = self.bump_epoch();
        } else {
            update.epoch = self.epoch;
        }
        update
    }

    /// Updates a device from a directory fetch while preserving existing local
    /// approval, pinned key and revocation state when the fetched key is
    /// unchanged.
    ///
    /// Used when a local verification or approval change raced a delayed
    /// directory fetch. Explicit local verification is preserved when the
    /// fetched directory reports verification loss, but directory-derived
    /// verification is not: it fails closed by resetting verification,
    /// approval and pin. A changed, added or removed key falls back to the
    /// normal [`Self::update_device`] reset behavior.
    pub fn update_device_preserving_local_trust(
        &mut self,
        device_id: DeviceId,
        label: Option<String>,
        key: Option<DeviceKey>,
        verified_by_matrix: bool,
        cross_signed_by_owner: bool,
    ) -> DeviceUpdate {
        let locally_verified = self.locally_verified.contains(&device_id);
        let preserve = self.devices.get(&device_id).is_some_and(|record| {
            record.key == key
                && (verified_by_matrix
                    || record.verification != VerificationState::Verified
                    || locally_verified)
        });
        if !preserve {
            return self.update_device(
                device_id,
                label,
                key,
                verified_by_matrix,
                cross_signed_by_owner,
            );
        }
        if let Some(record) = self.devices.get_mut(&device_id) {
            record.label = label;
            record.cross_signed_by_owner = cross_signed_by_owner && !record.session_revoked;
            if verified_by_matrix && record.verification != VerificationState::Reset {
                record.verification = VerificationState::Verified;
            }
        }
        DeviceUpdate {
            device_id: Some(device_id),
            epoch: self.epoch,
            ..DeviceUpdate::default()
        }
    }

    /// Records explicit verification result. Failed verification never grants
    /// or preserves approval.
    pub fn mark_verified(
        &mut self,
        device_id: &DeviceId,
        key: &DeviceKey,
        passed: bool,
    ) -> Result<DeviceUpdate, IdentityError> {
        let mut update = DeviceUpdate {
            device_id: Some(device_id.clone()),
            ..DeviceUpdate::default()
        };
        let record = self
            .devices
            .get_mut(device_id)
            .ok_or(IdentityError::UnknownDevice)?;
        if record.session_revoked {
            return Err(IdentityError::DeviceRevoked);
        }
        if record.key.as_ref() != Some(key) {
            return Err(IdentityError::KeyMismatch);
        }
        if !passed {
            if record.approval.is_approved() || record.pinned_key.is_some() {
                update.approval_removed = true;
            }
            record.approval = ApprovalState::None;
            record.pinned_key = None;
            record.verification = VerificationState::Reset;
            self.locally_verified.remove(device_id);
            update.verification_reset = true;
            update.epoch = self.bump_epoch();
            return Err(IdentityError::VerificationFailed);
        }
        record.verification = VerificationState::Verified;
        self.locally_verified.insert(device_id.clone());
        update.epoch = self.epoch;
        Ok(update)
    }

    /// Restores a previously captured verification state after a failed
    /// explicit verification mark.
    ///
    /// Restoring to a non-verified state clears approval, pinned key and local
    /// verification provenance so the directory remains internally consistent
    /// and can be persisted. Restoring to verified never grants local
    /// verification provenance; an existing provenance entry is left as-is.
    /// Session revocation is left untouched.
    pub fn restore_verification(
        &mut self,
        device_id: &DeviceId,
        verification: VerificationState,
    ) -> Result<DeviceUpdate, IdentityError> {
        let mut update = DeviceUpdate {
            device_id: Some(device_id.clone()),
            ..DeviceUpdate::default()
        };
        let record = self
            .devices
            .get_mut(device_id)
            .ok_or(IdentityError::UnknownDevice)?;
        if record.session_revoked {
            update.epoch = self.epoch;
            return Ok(update);
        }
        if record.verification == verification {
            update.epoch = self.epoch;
            return Ok(update);
        }
        if verification != VerificationState::Verified {
            if record.approval.is_approved() || record.pinned_key.is_some() {
                update.approval_removed = true;
            }
            record.approval = ApprovalState::None;
            record.pinned_key = None;
            self.locally_verified.remove(device_id);
        }
        record.verification = verification;
        update.verification_reset = verification == VerificationState::Reset;
        update.epoch = self.bump_epoch();
        Ok(update)
    }

    /// Marks Matrix verification reset (fresh verification required).
    pub fn reset_verification(
        &mut self,
        device_id: &DeviceId,
    ) -> Result<DeviceUpdate, IdentityError> {
        let mut update = DeviceUpdate {
            device_id: Some(device_id.clone()),
            ..DeviceUpdate::default()
        };
        let record = self
            .devices
            .get_mut(device_id)
            .ok_or(IdentityError::UnknownDevice)?;
        if record.approval.is_approved() || record.pinned_key.is_some() {
            update.approval_removed = true;
        }
        record.approval = ApprovalState::None;
        record.pinned_key = None;
        record.verification = VerificationState::Reset;
        self.locally_verified.remove(device_id);
        update.verification_reset = true;
        update.epoch = self.bump_epoch();
        Ok(update)
    }

    /// Local `trust` operation: pins a verified key and grants approval. It
    /// never verifies or overrides failed verification.
    pub fn trust_device(
        &mut self,
        device_id: &DeviceId,
        key: &DeviceKey,
        now_ms: u64,
    ) -> Result<(), IdentityError> {
        let record = self
            .devices
            .get_mut(device_id)
            .ok_or(IdentityError::UnknownDevice)?;
        if record.session_revoked {
            return Err(IdentityError::DeviceRevoked);
        }
        if record.verification != VerificationState::Verified || record.key.as_ref() != Some(key) {
            return Err(IdentityError::NotVerified);
        }
        record.pinned_key = Some(key.clone());
        record.approval = ApprovalState::LocalApproved {
            approved_at_ms: now_ms,
        };
        self.bump_epoch();
        Ok(())
    }

    /// Persists a delegated approval only for a verified key matching the
    /// current directory. The resulting grant cannot be re-delegated.
    pub fn apply_delegated_grant(
        &mut self,
        device_id: &DeviceId,
        key: &DeviceKey,
        approver_device: DeviceId,
        request_id: RequestId,
        now_ms: u64,
    ) -> Result<(), IdentityError> {
        let record = self
            .devices
            .get_mut(device_id)
            .ok_or(IdentityError::UnknownDevice)?;
        if record.session_revoked {
            return Err(IdentityError::DeviceRevoked);
        }
        if record.verification != VerificationState::Verified || record.key.as_ref() != Some(key) {
            return Err(IdentityError::NotVerified);
        }
        if record.approval.is_locally_approved() {
            // A delegated grant never downgrades a direct local approval, so
            // removing the approver cannot revoke a locally approved device.
            return Ok(());
        }
        record.pinned_key = Some(key.clone());
        record.approval = ApprovalState::DelegatedApproved {
            approved_at_ms: now_ms,
            approver_device,
            request_id,
        };
        self.bump_epoch();
        Ok(())
    }

    /// Revokes mxcat approval without touching Matrix session state.
    pub fn revoke_trust(&mut self, device_id: &DeviceId) -> Result<bool, IdentityError> {
        let record = self
            .devices
            .get_mut(device_id)
            .ok_or(IdentityError::UnknownDevice)?;
        let had = record.approval.is_approved();
        record.approval = ApprovalState::None;
        record.pinned_key = None;
        if had {
            self.bump_epoch();
        }
        Ok(had)
    }

    /// Marks a Matrix session as revoked and removes approval/pin. This is a
    /// separate operation from [`Self::revoke_trust`].
    pub fn revoke_matrix_session(
        &mut self,
        device_id: &DeviceId,
    ) -> Result<DeviceUpdate, IdentityError> {
        let mut update = DeviceUpdate {
            device_id: Some(device_id.clone()),
            ..DeviceUpdate::default()
        };
        let record = self
            .devices
            .get_mut(device_id)
            .ok_or(IdentityError::UnknownDevice)?;
        update.approval_removed = record.approval.is_approved() || record.pinned_key.is_some();
        record.session_revoked = true;
        record.approval = ApprovalState::None;
        record.pinned_key = None;
        record.verification = VerificationState::Reset;
        record.cross_signed_by_owner = false;
        self.locally_verified.remove(device_id);
        update.verification_reset = true;
        update.session_revoked = true;
        update.epoch = self.bump_epoch();
        Ok(update)
    }

    /// Whether a peer device may send protocol signaling.
    #[must_use]
    pub fn is_approved_with_key(&self, device_id: &DeviceId, key: &DeviceKey) -> bool {
        self.devices
            .get(device_id)
            .is_some_and(|record| record.is_approved_with_key(key))
    }

    /// Whether a same-account device is verified and matches `key`.
    #[must_use]
    pub fn is_verified_with_key(&self, device_id: &DeviceId, key: &DeviceKey) -> bool {
        self.devices
            .get(device_id)
            .is_some_and(|record| record.is_verified_with_key(key))
    }

    /// Revokes all delegated grants derived from an approver, including any
    /// legacy transitive descendants. Local approvals remain intact. Returns
    /// the number of revoked grants.
    pub fn revoke_derived_grants(&mut self, approver_device: &DeviceId) -> usize {
        self.revoke_derived_grants_with_ids(approver_device).len()
    }

    /// Revokes all delegated grants derived from an approver and returns the
    /// affected device IDs in deterministic order.
    pub(crate) fn revoke_derived_grants_with_ids(
        &mut self,
        approver_device: &DeviceId,
    ) -> Vec<DeviceId> {
        let mut sources = BTreeSet::new();
        sources.insert(approver_device.clone());
        let mut revoked_ids = BTreeSet::new();
        loop {
            let mut added = false;
            for (device_id, record) in &self.devices {
                if sources.contains(device_id) || revoked_ids.contains(device_id) {
                    continue;
                }
                if let ApprovalState::DelegatedApproved {
                    approver_device: source,
                    ..
                } = &record.approval
                    && sources.contains(source)
                {
                    revoked_ids.insert(device_id.clone());
                    added = true;
                }
            }
            if !added {
                break;
            }
            sources.extend(revoked_ids.iter().cloned());
        }
        let mut revoked = Vec::with_capacity(revoked_ids.len());
        for device_id in revoked_ids {
            if let Some(record) = self.devices.get_mut(&device_id) {
                record.approval = ApprovalState::None;
                record.pinned_key = None;
                revoked.push(device_id);
            }
        }
        if !revoked.is_empty() {
            self.bump_epoch();
        }
        revoked
    }

    /// Persists the directory as versioned JSON for the encrypted store.
    pub fn to_json(&self) -> Result<String, IdentityError> {
        #[derive(Serialize)]
        struct Snapshot<'a> {
            version: u8,
            epoch: u64,
            devices: Vec<&'a DeviceRecord>,
            locally_verified: Vec<&'a DeviceId>,
        }
        serde_json::to_string(&Snapshot {
            version: 1,
            epoch: self.epoch,
            devices: self.devices.values().collect(),
            locally_verified: self.locally_verified.iter().collect(),
        })
        .map_err(|_| IdentityError::MalformedJson)
    }

    /// Restores a directory from versioned JSON, validating opaque IDs.
    pub fn from_json(body: &str) -> Result<Self, IdentityError> {
        #[derive(Deserialize)]
        struct RawRecord {
            device_id: String,
            label: Option<String>,
            key: Option<String>,
            verification: VerificationState,
            pinned_key: Option<String>,
            approval: RawApproval,
            session_revoked: bool,
            #[serde(default)]
            cross_signed_by_owner: bool,
        }
        #[derive(Deserialize)]
        #[serde(tag = "kind", rename_all = "snake_case")]
        enum RawApproval {
            None,
            LocalApproved {
                approved_at_ms: u64,
            },
            DelegatedApproved {
                approved_at_ms: u64,
                approver_device: String,
                request_id: String,
            },
        }
        #[derive(Deserialize)]
        struct RawSnapshot {
            version: u8,
            epoch: u64,
            devices: Vec<RawRecord>,
            #[serde(default)]
            locally_verified: Vec<String>,
        }
        let snapshot: RawSnapshot =
            serde_json::from_str(body).map_err(|_| IdentityError::MalformedJson)?;
        if snapshot.version != 1 {
            return Err(IdentityError::MalformedJson);
        }
        let mut directory = Self {
            devices: BTreeMap::new(),
            locally_verified: BTreeSet::new(),
            epoch: snapshot.epoch,
        };
        for raw in snapshot.devices {
            let device_id = DeviceId::parse(&raw.device_id)?;
            let key = raw.key.as_deref().map(DeviceKey::parse).transpose()?;
            let pinned_key = raw
                .pinned_key
                .as_deref()
                .map(DeviceKey::parse)
                .transpose()?;
            let approval = match raw.approval {
                RawApproval::None => ApprovalState::None,
                RawApproval::LocalApproved { approved_at_ms } => {
                    ApprovalState::LocalApproved { approved_at_ms }
                }
                RawApproval::DelegatedApproved {
                    approved_at_ms,
                    approver_device,
                    request_id,
                } => ApprovalState::DelegatedApproved {
                    approved_at_ms,
                    approver_device: DeviceId::parse(&approver_device)?,
                    request_id: RequestId::parse(&request_id)?,
                },
            };
            // Fail closed if a stored approval lacks matching verification/key.
            let valid_approval = if approval.is_approved() {
                pinned_key.is_some()
                    && key.is_some()
                    && pinned_key == key
                    && raw.verification == VerificationState::Verified
                    && !raw.session_revoked
            } else {
                true
            };
            if !valid_approval {
                return Err(IdentityError::MalformedJson);
            }
            directory.devices.insert(
                device_id.clone(),
                DeviceRecord {
                    device_id,
                    label: raw.label,
                    key,
                    verification: raw.verification,
                    pinned_key,
                    approval,
                    session_revoked: raw.session_revoked,
                    cross_signed_by_owner: raw.cross_signed_by_owner,
                },
            );
        }
        for raw_id in snapshot.locally_verified {
            let device_id = DeviceId::parse(&raw_id)?;
            let valid = directory.devices.get(&device_id).is_some_and(|record| {
                record.verification == VerificationState::Verified && !record.session_revoked
            });
            if !valid {
                return Err(IdentityError::MalformedJson);
            }
            directory.locally_verified.insert(device_id);
        }
        Ok(directory)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;

    #[test]
    fn device_display_name_validates_bounds_whitespace_and_controls() {
        let valid = DeviceDisplayName::parse("mxcat@laptop").unwrap();
        assert_eq!(valid.as_str(), "mxcat@laptop");
        assert_eq!(valid.to_string(), "mxcat@laptop");
        assert_eq!(
            "mxcat@work".parse::<DeviceDisplayName>().unwrap().as_str(),
            "mxcat@work"
        );
        let max = "é".repeat(MAX_DEVICE_DISPLAY_NAME_CHARS);
        assert!(DeviceDisplayName::parse(&max).is_ok());
        let mut invalid_names = vec![
            String::new(),
            " ".to_owned(),
            " mxcat".to_owned(),
            "mxcat ".to_owned(),
            "mx\ncat".to_owned(),
            "mxcat\tname".to_owned(),
            "mxcat\0name".to_owned(),
            "x".repeat(MAX_DEVICE_DISPLAY_NAME_CHARS + 1),
            format!("{}x", "é".repeat(MAX_DEVICE_DISPLAY_NAME_CHARS)),
        ];
        for invalid in invalid_names.drain(..) {
            assert_eq!(
                DeviceDisplayName::parse(&invalid),
                Err(IdentityError::InvalidDeviceDisplayName),
                "input {invalid:?}"
            );
        }
        assert_eq!(
            default_device_display_name(Some("laptop"))
                .unwrap()
                .as_str(),
            "mxcat on laptop"
        );
        assert_eq!(
            default_device_display_name(Some("my-host"))
                .unwrap()
                .as_str(),
            "mxcat on my-host"
        );
        assert_eq!(
            default_device_display_name(Some("laptop."))
                .unwrap()
                .as_str(),
            "mxcat on laptop"
        );
        for bad in [
            None,
            Some(""),
            Some("   "),
            Some("host name"),
            Some("host\nname"),
            Some("user@host"),
            Some("host:8448"),
            Some("192.0.2.10"),
            Some("2001:db8::1"),
            Some("host/path"),
        ] {
            assert_eq!(
                default_device_display_name(bad).unwrap().as_str(),
                "mxcat",
                "hostname {bad:?}"
            );
        }
        let long = "a".repeat(MAX_DEVICE_DISPLAY_NAME_CHARS + 50);
        let truncated = default_device_display_name(Some(&long)).unwrap();
        assert_eq!(
            truncated.as_str().chars().count(),
            MAX_DEVICE_DISPLAY_NAME_CHARS
        );
        assert!(truncated.as_str().starts_with("mxcat on aaaa"));
        assert!(!truncated.as_str().contains("profile"));
    }

    #[derive(Clone)]
    struct MemStore {
        inner: Arc<Mutex<BTreeMap<String, Vec<u8>>>>,
    }

    impl SecureStore for MemStore {
        fn load(&self, name: &str) -> Result<Option<Vec<u8>>, StoreError> {
            Ok(self.inner.lock().unwrap().get(name).cloned())
        }
        fn save(&self, name: &str, bytes: &[u8]) -> Result<(), StoreError> {
            self.inner
                .lock()
                .unwrap()
                .insert(name.to_owned(), bytes.to_vec());
            Ok(())
        }
        fn delete(&self, name: &str) -> Result<(), StoreError> {
            self.inner.lock().unwrap().remove(name);
            Ok(())
        }
    }

    fn mem_store() -> MemStore {
        MemStore {
            inner: Arc::new(Mutex::new(BTreeMap::new())),
        }
    }

    #[test]
    fn server_name_and_user_id_reject_url_authority_confusion() {
        for valid in ["example.org", "example.org:8448", "[2001:db8::1]:8448"] {
            let server = ServerName::parse(valid).unwrap();
            let url = well_known_url(&server);
            let parsed = parse_https_url(&url).unwrap();
            assert_eq!(
                parsed.host,
                server_name_host(&server),
                "well-known URL host must match validated server {valid:?}"
            );
            assert!(
                url.starts_with(&format!("https://{}/", server.as_str())),
                "well-known URL must keep the server as its authority"
            );
        }
        for invalid in [
            "\\evil.example",
            "evil.example\\@good.example",
            "example.org\\",
            "example%2eorg",
            "example.org%",
            "example.org:bad",
            "example.org:0",
            "example.org:99999",
            "user@example.org",
            "example.org/path",
            "example.org?x=1",
            "example.org#frag",
            "[2001:db8::1",
            "2001:db8::1",
        ] {
            assert_eq!(
                ServerName::parse(invalid),
                Err(IdentityError::InvalidServerName),
                "server name {invalid:?} must be rejected"
            );
        }
        for invalid in [
            "@alice:\\evil.example",
            "@alice:evil.example\\",
            "@alice:example%2eorg",
            "@alice:example.org/path",
            "@alice:example.org:bad",
        ] {
            assert_eq!(
                UserId::parse(invalid),
                Err(IdentityError::InvalidUserId),
                "user ID {invalid:?} must be rejected"
            );
        }
        assert!(UserId::parse("@alice:example.org:8448").is_ok());
    }

    #[test]
    fn user_id_canonicalizes_server_name_case_but_preserves_localpart_case() {
        let canonical = UserId::parse("@alice:example.org").unwrap();
        let mixed_server = UserId::parse("@alice:Example.ORG").unwrap();
        assert_eq!(mixed_server, canonical);
        assert_eq!(mixed_server.as_str(), "@alice:example.org");
        assert_eq!(mixed_server.to_string(), "@alice:example.org");
        assert_eq!(
            UserId::parse("@alice:EXAMPLE.ORG:8448").unwrap().as_str(),
            "@alice:example.org:8448"
        );
        assert_eq!(
            serde_json::from_str::<UserId>("\"@alice:Example.ORG\"").unwrap(),
            canonical
        );

        let upper_local = UserId::parse("@Alice:example.org").unwrap();
        assert_ne!(upper_local, canonical);
        assert_eq!(upper_local.as_str(), "@Alice:example.org");
        assert_eq!(
            UserId::parse("@Alice:Example.ORG").unwrap(),
            upper_local,
            "server casing must not affect the distinct localpart identity"
        );
    }

    #[test]
    fn mixed_case_server_user_id_confirms_and_persists_credentials() {
        let store = mem_store();
        let manager = CredentialManager::new(store);
        let expected = UserId::parse("@alice:Example.ORG").unwrap();
        let device = DeviceId::parse("DEVICE1").unwrap();
        let whoami = WhoAmI {
            user_id: UserId::parse("@alice:example.org").unwrap(),
            device_id: Some(device.clone()),
            is_guest: false,
        };
        let credentials = Credentials {
            user_id: UserId::parse("@alice:EXAMPLE.ORG").unwrap(),
            device_id: device.clone(),
            homeserver: "https://matrix.example.org".into(),
            access_token: "secret-token".into(),
            refresh_token: None,
            oauth_session_json: None,
            saved_at_ms: 1,
        };
        manager
            .confirm_and_persist(&expected, &device, &whoami, credentials)
            .unwrap();
        let (current, _) = manager.current().unwrap();
        assert_eq!(current.user_id.as_str(), "@alice:example.org");

        let wrong_local = UserId::parse("@Alice:example.org").unwrap();
        let wrong_credentials = Credentials {
            user_id: wrong_local.clone(),
            device_id: device.clone(),
            homeserver: "https://matrix.example.org".into(),
            access_token: "secret-token".into(),
            refresh_token: None,
            oauth_session_json: None,
            saved_at_ms: 2,
        };
        assert!(matches!(
            manager.confirm_and_persist(&wrong_local, &device, &whoami, wrong_credentials),
            Err(CredentialError::Identity(IdentityError::AccountMismatch))
        ));
    }

    #[test]
    fn well_known_requires_https_and_reports_authority() {
        let server = ServerName::parse("example.org").unwrap();
        assert_eq!(
            well_known_url(&server),
            "https://example.org/.well-known/matrix/client"
        );
        let resolved = parse_well_known(
            &server,
            r#"{"m.homeserver":{"base_url":"https://matrix.example.org:8448/"}}"#,
        )
        .unwrap();
        assert_eq!(resolved.base_url(), "https://matrix.example.org:8448");
        assert_eq!(resolved.authority(), "matrix.example.org:8448");
        assert_eq!(
            auth_metadata_url(&resolved),
            "https://matrix.example.org:8448/_matrix/client/v1/auth_metadata"
        );
        assert!(
            parse_well_known(
                &server,
                r#"{"m.homeserver":{"base_url":"http://matrix.example.org"}}"#
            )
            .is_err()
        );
        assert!(
            parse_well_known(
                &server,
                r#"{"m.homeserver":{"base_url":"https://user:pass@example.org"}}"#
            )
            .is_err()
        );
    }

    #[test]
    fn explicit_homeserver_override_requires_https_and_matching_authority() {
        let server = ServerName::parse("example.org").unwrap();
        let resolved =
            resolve_explicit_homeserver(&server, "https://matrix.example.org:8448/base/").unwrap();
        assert_eq!(resolved.server_name(), &server);
        assert_eq!(resolved.base_url(), "https://matrix.example.org:8448/base");
        assert_eq!(resolved.authority(), "matrix.example.org:8448");
        assert_eq!(
            resolve_explicit_homeserver(&server, "https://EXAMPLE.ORG/")
                .unwrap()
                .authority(),
            "example.org"
        );
        let port_server = ServerName::parse("example.org:8448").unwrap();
        assert_eq!(
            resolve_explicit_homeserver(&port_server, "https://matrix.example.org:9443")
                .unwrap()
                .authority(),
            "matrix.example.org:9443"
        );
        let default_port =
            resolve_explicit_homeserver(&server, "https://matrix.example.org:443/base/").unwrap();
        assert_eq!(default_port.base_url(), "https://matrix.example.org/base");
        assert_eq!(default_port.authority(), "matrix.example.org");
        let v6_server = ServerName::parse("[2001:db8::1]:8448").unwrap();
        assert_eq!(
            resolve_explicit_homeserver(&v6_server, "https://[2001:db8::1]:8448")
                .unwrap()
                .authority(),
            "[2001:db8::1]:8448"
        );
        for (server, url) in [
            ("example.org", "http://matrix.example.org"),
            ("example.org", "https://user:pass@matrix.example.org"),
            ("example.org", "https://matrix.example.org/?query=1"),
            ("example.org", "https://matrix.example.org/#fragment"),
            ("example.org", "https://matrix.example.org:0"),
            ("example.org", "https://matrix.example.org:99999"),
            ("example.org", "not-a-url"),
            ("example.org", "https://evil.example.com"),
            ("example.org", "https://notexample.org"),
            ("example.org", "https://example.org.evil.com"),
            ("example.org", "https://.example.org"),
            ("[2001:db8::1]", "https://[2001:db8::2]"),
        ] {
            let server = ServerName::parse(server).unwrap();
            assert!(
                resolve_explicit_homeserver(&server, url).is_err(),
                "{url} must be rejected for {server}"
            );
        }
        assert_eq!(
            resolve_explicit_homeserver(&server, "https://evil.example.com"),
            Err(IdentityError::HomeserverServerMismatch)
        );
    }

    #[test]
    fn auth_metadata_and_login_choice() {
        let body = r#"{
            "issuer":"https://auth.example.org",
            "authorization_endpoint":"https://auth.example.org/auth",
            "token_endpoint":"https://auth.example.org/token",
            "device_authorization_endpoint":"https://auth.example.org/device",
            "grant_types_supported":["authorization_code","refresh_token","urn:ietf:params:oauth:grant-type:device_code"],
            "code_challenge_methods_supported":["S256"]
        }"#;
        let metadata = AuthMetadata::parse(body).unwrap();
        assert!(metadata.device_code_supported());
        assert_eq!(
            choose_login_method(&metadata, false),
            LoginMethod::DeviceCode
        );
        let no_device = body.replace(",\"urn:ietf:params:oauth:grant-type:device_code\"", "");
        let metadata = AuthMetadata::parse(&no_device).unwrap();
        assert!(!metadata.device_code_supported());
        assert_eq!(
            choose_login_method(&metadata, false),
            LoginMethod::OAuthBrowserPkce
        );
        let metadata = AuthMetadata::parse("{}").unwrap();
        assert!(matches!(
            choose_login_method(&metadata, false),
            LoginMethod::Unsupported { .. }
        ));
        assert!(AuthMetadata::parse(r#"{"issuer":"http://auth.example.org"}"#).is_err());
        let query_endpoint = r#"{"authorization_endpoint":"https://auth.example.org/authorize?client_id=mxcat","token_endpoint":"https://auth.example.org/token?tenant=1","code_challenge_methods_supported":["S256"]}"#;
        let metadata = AuthMetadata::parse(query_endpoint).unwrap();
        assert!(metadata.browser_pkce_supported());
        assert_eq!(
            AuthMetadata::parse(r#"{"issuer":"https://auth.example.org?tenant=1"}"#),
            Err(IdentityError::InsecureAuthMetadataUrl)
        );
        for url in [
            "https://",
            "https:///path",
            "https://auth.example.org:0",
            "https://auth.example.org:99999",
            "https://auth.example.org:443:8443",
            "https://auth.example.org:port",
            "https://auth.example.org:",
            "https://:443",
            "https://[dead]",
            "https://[2001:db8::1",
            "https://[2001:db8::1]extra",
            "https://2001:db8::1",
            "https://2001:db8::1:8448",
            "https://[]",
            "https://user:pass@auth.example.org",
            "https://auth.example.org/#fragment",
            "https://auth.example.org/path#fragment",
            "https://.auth.example.org",
            "HTTPS://auth.example.org/device\n",
        ] {
            let body = format!(
                r#"{{"authorization_endpoint":{}}}"#,
                serde_json::Value::String(url.to_owned())
            );
            assert_eq!(
                AuthMetadata::parse(&body),
                Err(IdentityError::InsecureAuthMetadataUrl),
                "{url:?} must be rejected"
            );
        }
    }

    #[test]
    fn https_url_allows_at_in_path_and_query_but_rejects_userinfo() {
        let parsed = parse_https_url("https://auth.example.org/user@example").unwrap();
        assert_eq!(parsed.authority, "auth.example.org");
        assert_eq!(parsed.normalized, "https://auth.example.org/user@example");
        let parsed = parse_https_url_with_query(
            "https://auth.example.org/authorize?login_hint=alice@example.org",
            true,
        )
        .unwrap();
        assert_eq!(parsed.authority, "auth.example.org");
        assert_eq!(
            parsed.normalized,
            "https://auth.example.org/authorize?login_hint=alice@example.org"
        );
        let metadata = AuthMetadata::parse(
            r#"{"authorization_endpoint":"https://auth.example.org/authorize?login_hint=alice@example.org","token_endpoint":"https://auth.example.org/token","code_challenge_methods_supported":["S256"]}"#,
        )
        .unwrap();
        assert!(metadata.browser_pkce_supported());
        for url in [
            "https://user@auth.example.org",
            "https://user:pass@auth.example.org",
            "https://auth.example.org@evil.example.org",
            "https://auth.example.org:443@evil.example.org",
        ] {
            assert_eq!(
                parse_https_url(url),
                Err(IdentityError::InvalidHomeserverUrl),
                "{url:?} must be rejected"
            );
            assert_eq!(
                parse_https_url_with_query(url, true),
                Err(IdentityError::InvalidHomeserverUrl),
                "{url:?} must be rejected"
            );
        }
    }

    #[test]
    fn device_code_polling_interval_slow_down_cancel_expiry() {
        let mut flow = DeviceCodeFlow::new(
            "https://auth.example.org/device".into(),
            None,
            "ABCD-EFGH".into(),
            "internal-device-code-secret".into(),
            30_000,
            Some(5_000),
            1_000,
        )
        .unwrap();
        assert!(!format!("{flow:?}").contains("internal-device-code-secret"));
        assert_eq!(flow.next_action(1_000), DeviceCodeAction::WaitUntil(6_000));
        assert_eq!(flow.next_action(6_000), DeviceCodeAction::PollNow);
        flow.on_poll_response(6_000, DeviceCodePoll::AuthorizationPending)
            .unwrap();
        assert_eq!(flow.next_action(6_000), DeviceCodeAction::WaitUntil(11_000));
        assert_eq!(flow.next_action(11_000), DeviceCodeAction::PollNow);
        flow.on_poll_response(11_000, DeviceCodePoll::SlowDown)
            .unwrap();
        assert_eq!(flow.interval_ms(), 10_000);
        assert_eq!(
            flow.next_action(15_000),
            DeviceCodeAction::WaitUntil(21_000)
        );
        assert_eq!(
            flow.next_action(31_000),
            DeviceCodeAction::Terminal(DeviceCodeStatus::Expired)
        );
        assert_eq!(
            flow.on_poll_response(31_000, DeviceCodePoll::Success),
            Err(DeviceCodeError::Expired)
        );

        let mut denied = DeviceCodeFlow::new(
            "https://auth.example.org/device".into(),
            None,
            "CODE".into(),
            "secret".into(),
            30_000,
            None,
            0,
        )
        .unwrap();
        denied
            .on_poll_response(5_000, DeviceCodePoll::AccessDenied)
            .unwrap();
        assert_eq!(denied.status(), DeviceCodeStatus::Denied);
        assert_eq!(
            denied.next_action(6_000),
            DeviceCodeAction::Terminal(DeviceCodeStatus::Denied)
        );

        let mut cancelled = DeviceCodeFlow::new(
            "https://auth.example.org/device".into(),
            None,
            "CODE".into(),
            "secret".into(),
            30_000,
            None,
            0,
        )
        .unwrap();
        cancelled.cancel().unwrap();
        assert_eq!(
            cancelled.next_action(1_000),
            DeviceCodeAction::Terminal(DeviceCodeStatus::Cancelled)
        );
    }

    #[test]
    fn device_code_wait_until_is_clamped_to_expiry() {
        let mut flow = DeviceCodeFlow::new(
            "https://auth.example.org/device".into(),
            None,
            "ABCD-EFGH".into(),
            "internal-device-code-secret".into(),
            1_000,
            Some(5_000),
            0,
        )
        .unwrap();
        assert_eq!(flow.expires_at_ms(), 1_000);
        assert_eq!(flow.next_action(0), DeviceCodeAction::WaitUntil(1_000));
        assert_eq!(
            flow.next_action(1_000),
            DeviceCodeAction::Terminal(DeviceCodeStatus::Expired)
        );
    }

    #[test]
    fn device_code_prompt_rejects_control_characters() {
        for user_code in ["BAD\u{1b}[31m", "BAD\nCODE", "BAD\rCODE", "BAD\u{9b}CODE"] {
            let result = DeviceCodeFlow::new(
                "https://auth.example.org/device".into(),
                None,
                user_code.into(),
                "internal-device-code-secret".into(),
                30_000,
                None,
                0,
            );
            assert_eq!(result.err(), Some(DeviceCodeError::InvalidPrompt));
        }
        for uri in [
            "https://auth.example.org/device\u{1b}",
            "https://auth.example.org/device\n",
        ] {
            let result = DeviceCodeFlow::new(
                uri.into(),
                None,
                "ABCD-EFGH".into(),
                "internal-device-code-secret".into(),
                30_000,
                None,
                0,
            );
            assert_eq!(result.err(), Some(DeviceCodeError::InvalidPrompt));
        }
        let result = DeviceCodeFlow::new(
            "https://auth.example.org/device".into(),
            Some("https://auth.example.org/device\r".into()),
            "ABCD-EFGH".into(),
            "internal-device-code-secret".into(),
            30_000,
            None,
            0,
        );
        assert_eq!(result.err(), Some(DeviceCodeError::InvalidPrompt));
    }

    #[test]
    fn device_code_flow_requires_strict_https_verification_uris() {
        for uri in [
            "http://auth.example.org/device",
            "javascript:alert(1)",
            "data:text/html,<script>alert(1)</script>",
            "not-a-url",
            "https://",
            "https://auth.example.org:0/device",
            "https://user:pass@auth.example.org/device",
            "https://auth.example.org/device#fragment",
            "https://auth.example.org/dev ice",
            "https://auth.example.org/device?user_code=ABCD",
        ] {
            let result = DeviceCodeFlow::new(
                uri.into(),
                None,
                "ABCD-EFGH".into(),
                "internal-device-code-secret".into(),
                30_000,
                None,
                0,
            );
            assert_eq!(
                result.err(),
                Some(DeviceCodeError::InvalidPrompt),
                "verification_uri {uri:?} must be rejected"
            );
        }
        for uri in [
            "http://auth.example.org/device?user_code=ABCD",
            "javascript:alert(1)",
            "data:text/html,<script>alert(1)</script>",
            "not-a-url",
            "https://",
            "https://user:pass@auth.example.org/device?user_code=ABCD",
            "https://auth.example.org/device?user_code=ABCD#fragment",
            "https://auth.example.org/device?user code=ABCD",
        ] {
            let result = DeviceCodeFlow::new(
                "https://auth.example.org/device".into(),
                Some(uri.into()),
                "ABCD-EFGH".into(),
                "internal-device-code-secret".into(),
                30_000,
                None,
                0,
            );
            assert_eq!(
                result.err(),
                Some(DeviceCodeError::InvalidPrompt),
                "verification_uri_complete {uri:?} must be rejected"
            );
        }
        let complete =
            "https://auth.example.org/device?user_code=ABCD-EFGH&login_hint=alice@example.org";
        let flow = DeviceCodeFlow::new(
            "https://auth.example.org/device".into(),
            Some(complete.into()),
            "ABCD-EFGH".into(),
            "internal-device-code-secret".into(),
            30_000,
            None,
            0,
        )
        .unwrap();
        assert_eq!(flow.verification_uri(), "https://auth.example.org/device");
        assert_eq!(flow.verification_uri_complete(), Some(complete));
    }

    #[test]
    fn credential_persistence_whoami_confirmation_and_single_refresh_owner() {
        let manager = CredentialManager::new(mem_store());
        let user = UserId::parse("@alice:example.org").unwrap();
        let device = DeviceId::parse("DEVICE1").unwrap();
        let creds = Credentials {
            user_id: user.clone(),
            device_id: device.clone(),
            homeserver: "https://matrix.example.org".into(),
            access_token: "secret-token".into(),
            refresh_token: Some("secret-refresh".into()),
            oauth_session_json: None,
            saved_at_ms: 1,
        };
        assert!(!format!("{creds:?}").contains("secret-token"));
        let wrong = WhoAmI {
            user_id: user.clone(),
            device_id: Some(DeviceId::parse("OTHER").unwrap()),
            is_guest: false,
        };
        assert!(matches!(
            manager.confirm_and_persist(&user, &device, &wrong, creds.clone()),
            Err(CredentialError::Identity(IdentityError::AccountMismatch))
        ));
        assert!(matches!(manager.load(), Ok(None)));
        assert!(matches!(
            manager.current(),
            Err(CredentialError::LoginRequired)
        ));

        let ok = WhoAmI {
            user_id: user.clone(),
            device_id: Some(device.clone()),
            is_guest: false,
        };
        manager
            .confirm_and_persist(&user, &device, &ok, creds.clone())
            .unwrap();
        let (current, generation) = manager.current().unwrap();
        assert_eq!(current.access_token, "secret-token");

        let mut calls = 0usize;
        let refreshed = manager
            .refresh_single_owner(&current, generation, |_old| {
                calls += 1;
                let mut new = creds.clone();
                new.access_token = "new-secret-token".into();
                new.saved_at_ms = 2;
                Ok(new)
            })
            .unwrap();
        assert_eq!(calls, 1);
        assert_eq!(refreshed.access_token, "new-secret-token");
        // A concurrent owner that saw the old generation must not refresh again.
        let second = manager
            .refresh_single_owner(&current, generation, |_old| {
                calls += 1;
                Err(RefreshError::Transient("must not run".into()))
            })
            .unwrap();
        assert_eq!(calls, 1);
        assert_eq!(second.access_token, "new-secret-token");

        let terminal = manager.refresh_single_owner(&current, generation + 1, |_old| {
            Err(RefreshError::Terminal("revoked".into()))
        });
        assert!(terminal.is_err());
        assert!(matches!(manager.load(), Ok(None)));
        assert!(matches!(
            manager.current(),
            Err(CredentialError::LoginRequired)
        ));
        assert!(matches!(
            manager.refresh_single_owner(&current, generation + 2, |_| Ok(creds.clone())),
            Err(CredentialError::LoginRequired)
        ));
    }

    #[test]
    fn load_rejects_malformed_serialized_credentials() {
        let valid = serde_json::json!({
            "user_id": "@alice:example.org",
            "device_id": "DEVICE1",
            "homeserver": "https://matrix.example.org",
            "access_token": "secret-token",
            "refresh_token": "secret-refresh",
            "saved_at_ms": 1
        });
        let invalid_cases = [
            ("user_id", serde_json::json!("not-a-user")),
            ("user_id", serde_json::json!("@alice:bad server")),
            ("device_id", serde_json::json!("bad device")),
            ("device_id", serde_json::json!("")),
            ("homeserver", serde_json::json!("http://matrix.example.org")),
            (
                "homeserver",
                serde_json::json!("https://matrix.example.org?x=1"),
            ),
            ("access_token", serde_json::json!("")),
            ("oauth_session_json", serde_json::json!("")),
        ];
        for (field, value) in invalid_cases {
            let mut malformed = valid.clone();
            malformed[field] = value;
            let store = mem_store();
            store
                .save("credentials", &serde_json::to_vec(&malformed).unwrap())
                .unwrap();
            let manager = CredentialManager::new(store);
            assert!(
                manager.load().is_err(),
                "malformed {field} must fail closed"
            );
        }
        let store = mem_store();
        store
            .save("credentials", &serde_json::to_vec(&valid).unwrap())
            .unwrap();
        let loaded = CredentialManager::new(store).load().unwrap().unwrap();
        assert_eq!(loaded.user_id, UserId::parse("@alice:example.org").unwrap());
        assert_eq!(loaded.access_token, "secret-token");
    }

    #[test]
    fn load_rejects_oauth_session_metadata_identity_mismatch() {
        let creds = sample_credentials("https://matrix.example.org", "secret-token");
        let mut mismatched = creds.clone();
        mismatched.oauth_session_json = Some(
            serde_json::json!({
                "client_id": "client",
                "user_id": "@alice:example.org",
                "device_id": "OTHER-DEVICE",
                "access_token": "secret-token"
            })
            .to_string(),
        );
        let store = mem_store();
        store
            .save("credentials", &serde_json::to_vec(&mismatched).unwrap())
            .unwrap();
        let manager = CredentialManager::new(store);
        assert!(matches!(
            manager.load(),
            Err(CredentialError::Identity(IdentityError::AccountMismatch))
        ));

        let mut mismatched_user = creds.clone();
        mismatched_user.oauth_session_json = Some(
            serde_json::json!({
                "client_id": "client",
                "user_id": "@bob:example.org",
                "device_id": "DEVICE1",
                "access_token": "secret-token"
            })
            .to_string(),
        );
        let store = mem_store();
        store
            .save(
                "credentials",
                &serde_json::to_vec(&mismatched_user).unwrap(),
            )
            .unwrap();
        let manager = CredentialManager::new(store);
        assert!(matches!(
            manager.load(),
            Err(CredentialError::Identity(IdentityError::AccountMismatch))
        ));
    }

    #[test]
    fn load_accepts_oauth_session_metadata_with_mixed_case_server_name() {
        let creds = sample_credentials("https://matrix.example.org", "secret-token");
        let mut mixed = creds.clone();
        mixed.oauth_session_json = Some(
            serde_json::json!({
                "client_id": "client",
                "user_id": "@alice:Example.ORG",
                "device_id": "DEVICE1",
                "access_token": "secret-token"
            })
            .to_string(),
        );
        let store = mem_store();
        store
            .save("credentials", &serde_json::to_vec(&mixed).unwrap())
            .unwrap();
        let loaded = CredentialManager::new(store)
            .load()
            .expect("mixed-case server name must canonicalize")
            .expect("credentials present");
        assert_eq!(loaded.user_id, UserId::parse("@alice:example.org").unwrap());
        assert_eq!(loaded.access_token, "secret-token");
    }

    #[derive(Clone)]
    struct DeleteFailingStore {
        inner: Arc<Mutex<BTreeMap<String, Vec<u8>>>>,
    }

    impl SecureStore for DeleteFailingStore {
        fn load(&self, name: &str) -> Result<Option<Vec<u8>>, StoreError> {
            Ok(self.inner.lock().unwrap().get(name).cloned())
        }
        fn save(&self, name: &str, bytes: &[u8]) -> Result<(), StoreError> {
            self.inner
                .lock()
                .unwrap()
                .insert(name.to_owned(), bytes.to_vec());
            Ok(())
        }
        fn delete(&self, _name: &str) -> Result<(), StoreError> {
            Err(StoreError::Unavailable("delete failed".into()))
        }
    }

    #[test]
    fn revocation_survives_delete_failure_for_new_managers() {
        let backing = Arc::new(Mutex::new(BTreeMap::new()));
        let manager = CredentialManager::new(DeleteFailingStore {
            inner: Arc::clone(&backing),
        });
        let user = UserId::parse("@alice:example.org").unwrap();
        let device = DeviceId::parse("DEVICE1").unwrap();
        let creds = Credentials {
            user_id: user.clone(),
            device_id: device.clone(),
            homeserver: "https://matrix.example.org".into(),
            access_token: "secret-token".into(),
            refresh_token: Some("secret-refresh".into()),
            oauth_session_json: None,
            saved_at_ms: 1,
        };
        let ok = WhoAmI {
            user_id: user.clone(),
            device_id: Some(device.clone()),
            is_guest: false,
        };
        manager
            .confirm_and_persist(&user, &device, &ok, creds.clone())
            .unwrap();
        let error = manager
            .record_terminal_revocation()
            .expect_err("delete failure must be propagated");
        assert!(matches!(
            error,
            CredentialError::Store(StoreError::Unavailable(_))
        ));
        assert!(matches!(
            manager.current(),
            Err(CredentialError::LoginRequired)
        ));

        let reopened = CredentialManager::new(DeleteFailingStore {
            inner: Arc::clone(&backing),
        });
        assert!(
            reopened.load().unwrap().is_none(),
            "new manager must not load old credentials after failed delete"
        );
        assert!(matches!(
            reopened.current(),
            Err(CredentialError::LoginRequired)
        ));
    }

    fn sample_credentials(homeserver: &str, token: &str) -> Credentials {
        Credentials {
            user_id: UserId::parse("@alice:example.org").unwrap(),
            device_id: DeviceId::parse("DEVICE1").unwrap(),
            homeserver: homeserver.to_owned(),
            access_token: token.to_owned(),
            refresh_token: Some("secret-refresh".to_owned()),
            oauth_session_json: Some("{\"session\":\"seeded\"}".to_owned()),
            saved_at_ms: 1,
        }
    }

    fn sample_whoami() -> WhoAmI {
        WhoAmI {
            user_id: UserId::parse("@alice:example.org").unwrap(),
            device_id: Some(DeviceId::parse("DEVICE1").unwrap()),
            is_guest: false,
        }
    }

    #[derive(Clone)]
    struct FailOnceStore {
        inner: Arc<Mutex<BTreeMap<String, Vec<u8>>>>,
        fail_next: Arc<Mutex<Option<StoreError>>>,
    }

    impl FailOnceStore {
        fn new() -> Self {
            Self {
                inner: Arc::new(Mutex::new(BTreeMap::new())),
                fail_next: Arc::new(Mutex::new(None)),
            }
        }

        fn fail_next(&self, error: StoreError) {
            *self.fail_next.lock().unwrap() = Some(error);
        }

        fn raw(&self, name: &str) -> Option<Vec<u8>> {
            self.inner.lock().unwrap().get(name).cloned()
        }
    }

    impl SecureStore for FailOnceStore {
        fn load(&self, name: &str) -> Result<Option<Vec<u8>>, StoreError> {
            Ok(self.inner.lock().unwrap().get(name).cloned())
        }
        fn save(&self, name: &str, bytes: &[u8]) -> Result<(), StoreError> {
            if let Some(error) = self.fail_next.lock().unwrap().take() {
                if matches!(&error, StoreError::CommittedAfterSyncFailure(_)) {
                    self.inner
                        .lock()
                        .unwrap()
                        .insert(name.to_owned(), bytes.to_vec());
                }
                return Err(error);
            }
            self.inner
                .lock()
                .unwrap()
                .insert(name.to_owned(), bytes.to_vec());
            Ok(())
        }
        fn delete(&self, name: &str) -> Result<(), StoreError> {
            self.inner.lock().unwrap().remove(name);
            Ok(())
        }
    }

    #[test]
    fn refresh_retains_rotated_credentials_when_save_fails_and_repersists() {
        let store = FailOnceStore::new();
        let manager = CredentialManager::new(store.clone());
        let user = UserId::parse("@alice:example.org").unwrap();
        let device = DeviceId::parse("DEVICE1").unwrap();
        let mut old = sample_credentials("https://matrix.example.org", "old-access");
        old.refresh_token = Some("old-refresh".into());
        manager
            .confirm_and_persist(&user, &device, &sample_whoami(), old.clone())
            .unwrap();
        let (current, generation) = manager.current().unwrap();
        assert_eq!(current.refresh_token.as_deref(), Some("old-refresh"));

        let mut rotated = sample_credentials("https://matrix.example.org", "new-access");
        rotated.refresh_token = Some("new-refresh".into());
        rotated.saved_at_ms = 2;
        store.fail_next(StoreError::Io("transient write failure".into()));
        let mut calls = 0;
        let error = manager
            .refresh_single_owner(&current, generation, |seen| {
                calls += 1;
                assert_eq!(seen.refresh_token.as_deref(), Some("old-refresh"));
                Ok(rotated.clone())
            })
            .unwrap_err();
        assert_eq!(calls, 1);
        assert!(matches!(error, CredentialError::Store(StoreError::Io(_))));

        // Rotated credentials stay usable in memory with an advanced generation.
        let (retained, retained_generation) = manager.current().unwrap();
        assert_eq!(retained.access_token, "new-access");
        assert_eq!(retained.refresh_token.as_deref(), Some("new-refresh"));
        assert_eq!(retained_generation, generation.wrapping_add(1));
        assert_eq!(manager.load().unwrap().unwrap().access_token, "new-access");
        let stored: Credentials =
            serde_json::from_slice(&store.raw("credentials").unwrap()).unwrap();
        assert_eq!(stored.access_token, "old-access");

        // A stale-generation retry does not call the refresher with the old
        // token and re-persists the retained rotated credentials.
        let mut stale_called = false;
        let stale = manager
            .refresh_single_owner(&current, generation, |_| {
                stale_called = true;
                Err(RefreshError::Transient("must not run".into()))
            })
            .unwrap();
        assert!(!stale_called);
        assert_eq!(stale.access_token, "new-access");
        let stored: Credentials =
            serde_json::from_slice(&store.raw("credentials").unwrap()).unwrap();
        assert_eq!(stored.access_token, "new-access");
        assert_eq!(stored.refresh_token.as_deref(), Some("new-refresh"));

        // A subsequent refresh uses the new refresh token, not the old one.
        let mut third = sample_credentials("https://matrix.example.org", "third-access");
        third.refresh_token = Some("third-refresh".into());
        third.saved_at_ms = 3;
        let refreshed = manager
            .refresh_single_owner(&retained, retained_generation, |seen| {
                assert_eq!(seen.refresh_token.as_deref(), Some("new-refresh"));
                Ok(third.clone())
            })
            .unwrap();
        assert_eq!(refreshed.access_token, "third-access");
        let stored: Credentials =
            serde_json::from_slice(&store.raw("credentials").unwrap()).unwrap();
        assert_eq!(stored.refresh_token.as_deref(), Some("third-refresh"));
    }

    #[test]
    fn refresh_retains_rotated_credentials_after_committed_sync_failure() {
        let store = FailOnceStore::new();
        let manager = CredentialManager::new(store.clone());
        let user = UserId::parse("@alice:example.org").unwrap();
        let device = DeviceId::parse("DEVICE1").unwrap();
        let mut old = sample_credentials("https://matrix.example.org", "old-access");
        old.refresh_token = Some("old-refresh".into());
        manager
            .confirm_and_persist(&user, &device, &sample_whoami(), old)
            .unwrap();
        let (current, generation) = manager.current().unwrap();

        let mut rotated = sample_credentials("https://matrix.example.org", "new-access");
        rotated.refresh_token = Some("new-refresh".into());
        rotated.saved_at_ms = 2;
        store.fail_next(StoreError::CommittedAfterSyncFailure(
            "injected sync failure".into(),
        ));
        let error = manager
            .refresh_single_owner(&current, generation, |seen| {
                assert_eq!(seen.refresh_token.as_deref(), Some("old-refresh"));
                Ok(rotated.clone())
            })
            .unwrap_err();
        assert!(matches!(
            error,
            CredentialError::Store(StoreError::CommittedAfterSyncFailure(_))
        ));

        // The store may already have committed the new entry; memory must keep
        // the same rotated credentials instead of the consumed old token.
        let (retained, retained_generation) = manager.current().unwrap();
        assert_eq!(retained.access_token, "new-access");
        assert_eq!(retained.refresh_token.as_deref(), Some("new-refresh"));
        assert_eq!(retained_generation, generation.wrapping_add(1));
        let reopened = CredentialManager::new(store.clone());
        let stored = reopened.load().unwrap().expect("committed entry visible");
        assert_eq!(stored.access_token, "new-access");
        assert_eq!(stored.refresh_token.as_deref(), Some("new-refresh"));

        let mut stale_called = false;
        let stale = manager
            .refresh_single_owner(&current, generation, |_| {
                stale_called = true;
                Err(RefreshError::Transient("must not run".into()))
            })
            .unwrap();
        assert!(!stale_called);
        assert_eq!(stale.access_token, "new-access");
        let stored: Credentials =
            serde_json::from_slice(&store.raw("credentials").unwrap()).unwrap();
        assert_eq!(stored.refresh_token.as_deref(), Some("new-refresh"));
    }

    #[test]
    fn logout_during_inflight_refresh_cannot_be_overwritten() {
        let store = mem_store();
        let manager = CredentialManager::new(store.clone());
        let user = UserId::parse("@alice:example.org").unwrap();
        let device = DeviceId::parse("DEVICE1").unwrap();
        let creds = sample_credentials("https://matrix.example.org", "old-token");
        manager
            .confirm_and_persist(&user, &device, &sample_whoami(), creds.clone())
            .unwrap();
        let (current, generation) = manager.current().unwrap();
        let result = manager.refresh_single_owner(&current, generation, |_old| {
            manager.logout().expect("logout inside refresher");
            let mut new = sample_credentials("https://matrix.example.org", "new-token");
            new.saved_at_ms = 2;
            Ok(new)
        });
        assert!(matches!(result, Err(CredentialError::LoginRequired)));
        assert!(matches!(manager.load(), Ok(None)));
        assert!(matches!(
            manager.current(),
            Err(CredentialError::LoginRequired)
        ));
        let reopened = CredentialManager::new(store);
        assert!(reopened.load().unwrap().is_none());
        assert!(matches!(
            reopened.current(),
            Err(CredentialError::LoginRequired)
        ));
    }

    #[test]
    fn transient_refresh_error_after_concurrent_logout_requires_login() {
        let store = mem_store();
        let manager = CredentialManager::new(store.clone());
        let user = UserId::parse("@alice:example.org").unwrap();
        let device = DeviceId::parse("DEVICE1").unwrap();
        manager
            .confirm_and_persist(
                &user,
                &device,
                &sample_whoami(),
                sample_credentials("https://matrix.example.org", "old-token"),
            )
            .unwrap();
        let (current, generation) = manager.current().unwrap();
        let result = manager.refresh_single_owner(&current, generation, |_old| {
            manager.logout().expect("logout inside refresher");
            Err(RefreshError::Transient("network timeout".into()))
        });
        assert!(matches!(result, Err(CredentialError::LoginRequired)));
        assert!(matches!(manager.load(), Ok(None)));
        assert!(matches!(
            manager.current(),
            Err(CredentialError::LoginRequired)
        ));
        let reopened = CredentialManager::new(store);
        assert!(reopened.load().unwrap().is_none());
    }

    #[test]
    fn transient_refresh_error_after_account_switch_returns_mismatch() {
        let store = mem_store();
        let manager = CredentialManager::new(store.clone());
        let user = UserId::parse("@alice:example.org").unwrap();
        let device = DeviceId::parse("DEVICE1").unwrap();
        manager
            .confirm_and_persist(
                &user,
                &device,
                &sample_whoami(),
                sample_credentials("https://matrix.example.org", "old-token"),
            )
            .unwrap();
        let (current, generation) = manager.current().unwrap();
        let result = manager.refresh_single_owner(&current, generation, |_old| {
            let other_user = UserId::parse("@bob:example.org").unwrap();
            let other_device = DeviceId::parse("DEVICE2").unwrap();
            let other_whoami = WhoAmI {
                user_id: other_user.clone(),
                device_id: Some(other_device.clone()),
                is_guest: false,
            };
            manager
                .confirm_and_persist(
                    &other_user,
                    &other_device,
                    &other_whoami,
                    Credentials {
                        user_id: other_user.clone(),
                        device_id: other_device.clone(),
                        homeserver: "https://matrix.example.org".into(),
                        access_token: "other-account-token".into(),
                        refresh_token: None,
                        oauth_session_json: None,
                        saved_at_ms: 2,
                    },
                )
                .expect("concurrent login for another account");
            Err(RefreshError::Transient("network timeout".into()))
        });
        assert!(matches!(
            result,
            Err(CredentialError::Identity(IdentityError::AccountMismatch))
        ));
        let (current, _) = manager.current().unwrap();
        assert_eq!(current.user_id.as_str(), "@bob:example.org");
        assert_eq!(current.device_id.as_str(), "DEVICE2");
        assert_eq!(current.access_token, "other-account-token");
    }

    #[test]
    fn transient_refresh_error_after_same_identity_advance_returns_current() {
        let store = mem_store();
        let manager = CredentialManager::new(store);
        let user = UserId::parse("@alice:example.org").unwrap();
        let device = DeviceId::parse("DEVICE1").unwrap();
        manager
            .confirm_and_persist(
                &user,
                &device,
                &sample_whoami(),
                sample_credentials("https://matrix.example.org", "old-token"),
            )
            .unwrap();
        let (current, generation) = manager.current().unwrap();
        let result = manager.refresh_single_owner(&current, generation, |_old| {
            manager
                .confirm_and_persist(
                    &user,
                    &device,
                    &sample_whoami(),
                    sample_credentials("https://matrix.example.org", "newer-token"),
                )
                .expect("concurrent newer same-identity login");
            Err(RefreshError::Transient("network timeout".into()))
        });
        let returned = result.expect("advanced same-identity generation must be returned");
        assert_eq!(returned.access_token, "newer-token");
    }

    #[test]
    fn transient_refresh_error_without_state_change_is_refresh_failed() {
        let store = mem_store();
        let manager = CredentialManager::new(store);
        let user = UserId::parse("@alice:example.org").unwrap();
        let device = DeviceId::parse("DEVICE1").unwrap();
        manager
            .confirm_and_persist(
                &user,
                &device,
                &sample_whoami(),
                sample_credentials("https://matrix.example.org", "old-token"),
            )
            .unwrap();
        let (current, generation) = manager.current().unwrap();
        let result = manager.refresh_single_owner(&current, generation, |_old| {
            Err(RefreshError::Transient("network timeout".into()))
        });
        assert!(matches!(
            result,
            Err(CredentialError::RefreshFailed(ref reason)) if reason == "network timeout"
        ));
        let (current, _) = manager.current().unwrap();
        assert_eq!(current.access_token, "old-token");
    }

    #[test]
    fn inflight_refresh_cannot_return_credentials_for_another_identity() {
        for terminal in [false, true] {
            let store = mem_store();
            let manager = CredentialManager::new(store.clone());
            let user = UserId::parse("@alice:example.org").unwrap();
            let device = DeviceId::parse("DEVICE1").unwrap();
            manager
                .confirm_and_persist(
                    &user,
                    &device,
                    &sample_whoami(),
                    sample_credentials("https://matrix.example.org", "old-token"),
                )
                .unwrap();
            let (current, generation) = manager.current().unwrap();
            let result = manager.refresh_single_owner(&current, generation, |_old| {
                let other_user = UserId::parse("@bob:example.org").unwrap();
                let other_device = DeviceId::parse("DEVICE2").unwrap();
                let other_whoami = WhoAmI {
                    user_id: other_user.clone(),
                    device_id: Some(other_device.clone()),
                    is_guest: false,
                };
                manager
                    .confirm_and_persist(
                        &other_user,
                        &other_device,
                        &other_whoami,
                        Credentials {
                            user_id: other_user.clone(),
                            device_id: other_device.clone(),
                            homeserver: "https://matrix.example.org".into(),
                            access_token: "other-account-token".into(),
                            refresh_token: None,
                            oauth_session_json: None,
                            saved_at_ms: 2,
                        },
                    )
                    .expect("concurrent login for another account");
                if terminal {
                    Err(RefreshError::Terminal("revoked".into()))
                } else {
                    Ok(sample_credentials(
                        "https://matrix.example.org",
                        "refreshed-old-account",
                    ))
                }
            });
            assert!(
                matches!(
                    result,
                    Err(CredentialError::Identity(IdentityError::AccountMismatch))
                ),
                "refresh must not return credentials for a replaced identity (terminal={terminal})"
            );
            let (current, _) = manager.current().unwrap();
            assert_eq!(current.user_id.as_str(), "@bob:example.org");
            assert_eq!(current.device_id.as_str(), "DEVICE2");
            assert_eq!(current.access_token, "other-account-token");
            let reopened = CredentialManager::new(store);
            let restored = reopened.load().unwrap().expect("new login stays persisted");
            assert_eq!(restored.user_id.as_str(), "@bob:example.org");
        }
    }

    #[test]
    fn refresh_rejects_another_account_that_advanced_generation_before_call() {
        let store = mem_store();
        let manager = CredentialManager::new(store);
        let alice = UserId::parse("@alice:example.org").unwrap();
        let alice_device = DeviceId::parse("DEVICE1").unwrap();
        manager
            .confirm_and_persist(
                &alice,
                &alice_device,
                &sample_whoami(),
                sample_credentials("https://matrix.example.org", "old-token"),
            )
            .unwrap();
        let (alice_credentials, alice_generation) = manager.current().unwrap();

        let bob = UserId::parse("@bob:example.org").unwrap();
        let bob_device = DeviceId::parse("DEVICE2").unwrap();
        let bob_whoami = WhoAmI {
            user_id: bob.clone(),
            device_id: Some(bob_device.clone()),
            is_guest: false,
        };
        let bob_credentials = Credentials {
            user_id: bob.clone(),
            device_id: bob_device.clone(),
            homeserver: "https://matrix.example.org".into(),
            access_token: "bob-token".into(),
            refresh_token: None,
            oauth_session_json: None,
            saved_at_ms: 2,
        };
        manager
            .confirm_and_persist(&bob, &bob_device, &bob_whoami, bob_credentials)
            .unwrap();

        let mut refresher_called = false;
        let result = manager.refresh_single_owner(&alice_credentials, alice_generation, |_old| {
            refresher_called = true;
            Err(RefreshError::Transient("must not run".into()))
        });
        assert!(matches!(
            result,
            Err(CredentialError::Identity(IdentityError::AccountMismatch))
        ));
        assert!(
            !refresher_called,
            "identity mismatch must fail before refresh"
        );
        let (current, _) = manager.current().unwrap();
        assert_eq!(current.user_id.as_str(), "@bob:example.org");
        assert_eq!(current.access_token, "bob-token");
    }

    #[test]
    fn logout_delete_failure_blocks_new_manager_restore() {
        let backing = Arc::new(Mutex::new(BTreeMap::new()));
        let manager = CredentialManager::new(DeleteFailingStore {
            inner: Arc::clone(&backing),
        });
        let user = UserId::parse("@alice:example.org").unwrap();
        let device = DeviceId::parse("DEVICE1").unwrap();
        manager
            .confirm_and_persist(
                &user,
                &device,
                &sample_whoami(),
                sample_credentials("https://matrix.example.org", "old-token"),
            )
            .unwrap();
        let error = manager
            .logout()
            .expect_err("delete failure must be propagated");
        assert!(matches!(
            error,
            CredentialError::Store(StoreError::Unavailable(_))
        ));
        assert!(matches!(
            manager.current(),
            Err(CredentialError::LoginRequired)
        ));
        let reopened = CredentialManager::new(DeleteFailingStore {
            inner: Arc::clone(&backing),
        });
        assert!(reopened.load().unwrap().is_none());
        assert!(matches!(
            reopened.current(),
            Err(CredentialError::LoginRequired)
        ));
    }

    #[test]
    fn refresh_rejects_changed_homeserver() {
        let store = mem_store();
        let manager = CredentialManager::new(store.clone());
        let user = UserId::parse("@alice:example.org").unwrap();
        let device = DeviceId::parse("DEVICE1").unwrap();
        manager
            .confirm_and_persist(
                &user,
                &device,
                &sample_whoami(),
                sample_credentials("https://matrix.example.org", "old-token"),
            )
            .unwrap();
        let (current, generation) = manager.current().unwrap();
        let changed = sample_credentials("https://other.example.org", "new-token");
        let result = manager.refresh_single_owner(&current, generation, |_old| Ok(changed));
        assert!(matches!(
            result,
            Err(CredentialError::Identity(IdentityError::AccountMismatch))
        ));
        assert!(matches!(
            manager.current(),
            Err(CredentialError::LoginRequired)
        ));
        let reopened = CredentialManager::new(store);
        assert!(
            reopened.load().unwrap().is_none(),
            "revoked credentials must not restore"
        );
        assert!(matches!(
            reopened.current(),
            Err(CredentialError::LoginRequired)
        ));
    }

    #[test]
    fn refresh_accepts_equivalent_normalized_homeserver_and_confirm_binds_homeserver() {
        let store = mem_store();
        let manager = CredentialManager::new(store.clone());
        let user = UserId::parse("@alice:example.org").unwrap();
        let device = DeviceId::parse("DEVICE1").unwrap();
        manager
            .confirm_and_persist(
                &user,
                &device,
                &sample_whoami(),
                sample_credentials("https://matrix.example.org/", "old-token"),
            )
            .unwrap();
        let (current, generation) = manager.current().unwrap();
        let refreshed = sample_credentials("https://MATRIX.example.org:443", "new-token");
        let result = manager
            .refresh_single_owner(&current, generation, |_old| Ok(refreshed.clone()))
            .unwrap();
        assert_eq!(result.access_token, "new-token");
        // Confirmation must reject a different bound homeserver and revoke.
        let mismatch = manager.confirm_and_persist(
            &user,
            &device,
            &sample_whoami(),
            sample_credentials("https://other.example.org", "third-token"),
        );
        assert!(matches!(
            mismatch,
            Err(CredentialError::Identity(IdentityError::AccountMismatch))
        ));
        assert!(matches!(
            manager.current(),
            Err(CredentialError::LoginRequired)
        ));
        let invalid = manager.confirm_and_persist(
            &user,
            &device,
            &sample_whoami(),
            sample_credentials("http://cleartext.example.org", "fourth-token"),
        );
        assert!(matches!(
            invalid,
            Err(CredentialError::Identity(
                IdentityError::InvalidHomeserverUrl
            ))
        ));
    }

    #[test]
    fn stale_generation_mismatch_rechecks_logout_and_other_account_after_current() {
        for logout in [true, false] {
            let store = mem_store();
            let manager = Arc::new(CredentialManager::new(store.clone()));
            let user = UserId::parse("@alice:example.org").unwrap();
            let device = DeviceId::parse("DEVICE1").unwrap();
            manager
                .confirm_and_persist(
                    &user,
                    &device,
                    &sample_whoami(),
                    sample_credentials("https://matrix.example.org", "old-token"),
                )
                .unwrap();
            let (original, original_generation) = manager.current().unwrap();
            // Advance generation while keeping Alice so the caller's expected
            // generation is stale before entering the mismatch branch.
            manager
                .refresh_single_owner(&original, original_generation, |_old| {
                    Ok(sample_credentials(
                        "https://matrix.example.org",
                        "rotated-token",
                    ))
                })
                .unwrap();
            let (entered_tx, entered_rx) = std::sync::mpsc::channel();
            let (release_tx, release_rx) = std::sync::mpsc::channel();
            *manager.post_current_hook.lock().unwrap() = Some(Box::new(move || {
                entered_tx.send(()).unwrap();
                release_rx.recv().unwrap();
            }));
            let refresh_manager = Arc::clone(&manager);
            let expected = original.clone();
            let handle = std::thread::spawn(move || {
                refresh_manager.refresh_single_owner(&expected, original_generation, |_| {
                    panic!("stale-generation refresh must not call the refresher");
                })
            });
            entered_rx
                .recv()
                .expect("refresh thread must reach the post-current barrier");
            if logout {
                manager.logout().unwrap();
            } else {
                let other_user = UserId::parse("@bob:example.org").unwrap();
                let other_device = DeviceId::parse("DEVICE2").unwrap();
                let other_whoami = WhoAmI {
                    user_id: other_user.clone(),
                    device_id: Some(other_device.clone()),
                    is_guest: false,
                };
                manager
                    .confirm_and_persist(
                        &other_user,
                        &other_device,
                        &other_whoami,
                        Credentials {
                            user_id: other_user.clone(),
                            device_id: other_device.clone(),
                            homeserver: "https://matrix.example.org".into(),
                            access_token: "other-account-token".into(),
                            refresh_token: None,
                            oauth_session_json: None,
                            saved_at_ms: 2,
                        },
                    )
                    .expect("concurrent login for another account");
            }
            release_tx.send(()).unwrap();
            let result = handle.join().unwrap();
            if logout {
                assert!(
                    matches!(result, Err(CredentialError::LoginRequired)),
                    "stale-generation refresh must not return credentials after logout"
                );
                assert!(matches!(
                    manager.current(),
                    Err(CredentialError::LoginRequired)
                ));
                let reopened = CredentialManager::new(store);
                assert!(reopened.load().unwrap().is_none());
            } else {
                assert!(matches!(
                    result,
                    Err(CredentialError::Identity(IdentityError::AccountMismatch))
                ));
                let (current, _) = manager.current().unwrap();
                assert_eq!(current.user_id.as_str(), "@bob:example.org");
                assert_eq!(current.device_id.as_str(), "DEVICE2");
                assert_eq!(current.access_token, "other-account-token");
                let reopened = CredentialManager::new(store);
                let restored = reopened.load().unwrap().expect("new login stays persisted");
                assert_eq!(restored.user_id.as_str(), "@bob:example.org");
            }
        }
    }

    #[test]
    fn trust_requires_verified_key_and_key_change_resets_approval() {
        let mut directory = DeviceDirectory::new();
        let device = DeviceId::parse("PEER1").unwrap();
        let key1 = DeviceKey::parse("curve-key-one").unwrap();
        let key2 = DeviceKey::parse("curve-key-two").unwrap();
        directory.update_device(
            device.clone(),
            Some("Phone".into()),
            Some(key1.clone()),
            false,
            false,
        );
        // Unverified cannot be trusted.
        assert!(matches!(
            directory.trust_device(&device, &key1, 10),
            Err(IdentityError::NotVerified)
        ));
        directory.mark_verified(&device, &key1, true).unwrap();
        // Explicit failed verification removes any approval and cannot be overridden.
        directory.trust_device(&device, &key1, 20).unwrap();
        assert!(directory.is_approved_with_key(&device, &key1));
        assert!(matches!(
            directory.mark_verified(&device, &key1, false),
            Err(IdentityError::VerificationFailed)
        ));
        assert!(!directory.is_approved_with_key(&device, &key1));
        assert!(matches!(
            directory.trust_device(&device, &key1, 30),
            Err(IdentityError::NotVerified)
        ));
        // Fresh verification restores verifiability, then trust pins key1.
        directory.update_device(
            device.clone(),
            Some("Phone".into()),
            Some(key1.clone()),
            true,
            false,
        );
        // Reset state requires explicit fresh verification.
        directory.mark_verified(&device, &key1, true).unwrap();
        directory.trust_device(&device, &key1, 40).unwrap();
        assert!(directory.is_approved_with_key(&device, &key1));
        // Key change removes approval and forces fresh verification.
        let update = directory.update_device(
            device.clone(),
            Some("Phone".into()),
            Some(key2.clone()),
            true,
            false,
        );
        assert!(update.key_changed);
        assert!(update.verification_reset);
        assert!(update.approval_removed);
        assert!(!directory.is_approved_with_key(&device, &key1));
        assert!(!directory.is_verified_with_key(&device, &key2));
        directory.mark_verified(&device, &key2, true).unwrap();
        directory.trust_device(&device, &key2, 50).unwrap();
        assert!(directory.is_approved_with_key(&device, &key2));
        let json = directory.to_json().unwrap();
        let restored = DeviceDirectory::from_json(&json).unwrap();
        assert!(restored.is_approved_with_key(&device, &key2));
        assert_eq!(restored.epoch(), directory.epoch());
        assert!(
            DeviceKey::parse("curve-key-two")
                .unwrap()
                .short_fingerprint()
                .contains('-')
        );
        // Revoking approval is distinct from revoking the Matrix session.
        assert!(directory.revoke_trust(&device).unwrap());
        assert!(!directory.is_approved_with_key(&device, &key2));
        assert!(directory.is_verified_with_key(&device, &key2));
        let revoked = directory.revoke_matrix_session(&device).unwrap();
        assert!(revoked.session_revoked);
        assert!(!directory.is_verified_with_key(&device, &key2));
    }

    #[test]
    fn cross_signed_state_is_tracked_without_trust_or_approval() {
        let mut directory = DeviceDirectory::new();
        let device = DeviceId::parse("ELEMENT").unwrap();
        let key = DeviceKey::parse("curve-key-element").unwrap();

        // Owner-cross-signed but not yet Matrix-verified: recorded, but still
        // unverified and unapprovable.
        let update = directory.update_device(
            device.clone(),
            Some("Element".into()),
            Some(key.clone()),
            false,
            true,
        );
        assert!(!update.verification_reset);
        let record = directory.get(&device).unwrap();
        assert!(record.cross_signed_by_owner);
        assert_eq!(record.verification, VerificationState::Unverified);
        assert!(matches!(
            directory.trust_device(&device, &key, 10),
            Err(IdentityError::NotVerified)
        ));
        let summary = directory
            .list()
            .into_iter()
            .find(|summary| summary.device_id == device)
            .unwrap();
        assert!(!summary.verified);
        assert!(summary.cross_signed_by_owner);
        assert!(!summary.approved);

        // The cross-signing flag survives persistence without granting trust.
        let restored = DeviceDirectory::from_json(&directory.to_json().unwrap()).unwrap();
        assert!(restored.get(&device).unwrap().cross_signed_by_owner);
        assert!(!restored.is_verified_with_key(&device, &key));

        // The flag follows the refreshed Matrix state in both directions.
        directory.update_device(
            device.clone(),
            Some("Element".into()),
            Some(key.clone()),
            false,
            false,
        );
        assert!(!directory.get(&device).unwrap().cross_signed_by_owner);
        directory.update_device(
            device.clone(),
            Some("Element".into()),
            Some(key.clone()),
            true,
            true,
        );
        let record = directory.get(&device).unwrap();
        assert!(record.cross_signed_by_owner);
        assert_eq!(record.verification, VerificationState::Verified);

        // Revoking the Matrix session clears the cross-signing state.
        directory.revoke_matrix_session(&device).unwrap();
        let record = directory.get(&device).unwrap();
        assert!(record.session_revoked);
        assert!(!record.cross_signed_by_owner);
    }

    #[test]
    fn delegated_grants_are_revoked_by_approver_but_local_approvals_remain() {
        let mut directory = DeviceDirectory::new();
        let approver = DeviceId::parse("ADMIN").unwrap();
        let approver_key = DeviceKey::parse("admin-key").unwrap();
        let local = DeviceId::parse("LOCAL").unwrap();
        let local_key = DeviceKey::parse("local-key").unwrap();
        let peer = DeviceId::parse("PEER").unwrap();
        let peer_key = DeviceKey::parse("peer-key").unwrap();
        for (id, key) in [
            (&approver, &approver_key),
            (&local, &local_key),
            (&peer, &peer_key),
        ] {
            directory.update_device(id.clone(), None, Some(key.clone()), false, false);
            directory.mark_verified(id, key, true).unwrap();
        }
        directory.trust_device(&local, &local_key, 1).unwrap();
        let request = RequestId::from_bytes([7u8; 16]);
        directory
            .apply_delegated_grant(&peer, &peer_key, approver.clone(), request, 2)
            .unwrap();
        assert!(directory.list().iter().any(|d| d.delegated));
        assert_eq!(directory.revoke_derived_grants(&approver), 1);
        assert!(!directory.is_approved_with_key(&peer, &peer_key));
        assert!(directory.is_approved_with_key(&local, &local_key));
    }

    #[test]
    fn preserving_local_trust_requires_local_verification_provenance() {
        let mut directory = DeviceDirectory::new();
        let device = DeviceId::parse("PEER").unwrap();
        let key = DeviceKey::parse("curve-key-peer").unwrap();

        // A directory-verified device with a racing approval-only mutation
        // must fail closed when the delayed fetch reports verification loss.
        directory.update_device(device.clone(), None, Some(key.clone()), true, true);
        assert!(directory.get(&device).unwrap().is_verified_with_key(&key));
        directory.trust_device(&device, &key, 10).unwrap();
        let update = directory.update_device_preserving_local_trust(
            device.clone(),
            Some("Phone".into()),
            Some(key.clone()),
            false,
            false,
        );
        assert!(update.verification_reset);
        assert!(update.approval_removed);
        let record = directory.get(&device).unwrap();
        assert_eq!(record.verification, VerificationState::Reset);
        assert!(!record.is_verified_with_key(&key));
        assert!(!record.is_approved_with_key(&key));
        assert!(!record.cross_signed_by_owner);

        // Explicit local verification survives the same delayed fetch and
        // retains its provenance across persistence.
        directory.mark_verified(&device, &key, true).unwrap();
        let mut restored = DeviceDirectory::from_json(&directory.to_json().unwrap()).unwrap();
        let update = restored.update_device_preserving_local_trust(
            device.clone(),
            None,
            Some(key.clone()),
            false,
            false,
        );
        assert!(!update.verification_reset);
        let record = restored.get(&device).unwrap();
        assert_eq!(record.verification, VerificationState::Verified);
        assert!(record.is_verified_with_key(&key));
    }

    #[test]
    fn restore_verification_reconciles_provenance_and_roundtrips() {
        let mut directory = DeviceDirectory::new();
        let device = DeviceId::parse("PEER").unwrap();
        let key = DeviceKey::parse("curve-key-peer").unwrap();
        directory.update_device(device.clone(), None, Some(key.clone()), false, false);
        directory.mark_verified(&device, &key, true).unwrap();
        directory.trust_device(&device, &key, 10).unwrap();

        let epoch_before = directory.epoch();
        let update = directory
            .restore_verification(&device, VerificationState::Unverified)
            .unwrap();
        assert!(update.approval_removed);
        assert_eq!(update.epoch, directory.epoch());
        assert_ne!(update.epoch, epoch_before);
        let record = directory.get(&device).unwrap();
        assert_eq!(record.verification, VerificationState::Unverified);
        assert_eq!(record.approval, ApprovalState::None);
        assert!(record.pinned_key.is_none());
        assert!(!directory.locally_verified.contains(&device));

        let restored = DeviceDirectory::from_json(&directory.to_json().unwrap()).unwrap();
        let record = restored.get(&device).unwrap();
        assert_eq!(record.verification, VerificationState::Unverified);
        assert_eq!(record.approval, ApprovalState::None);
        assert!(record.pinned_key.is_none());
        assert!(!restored.locally_verified.contains(&device));
        assert!(!restored.is_approved_with_key(&device, &key));

        // Restoring verified later must not recreate local provenance, so a
        // delayed directory fetch that reports verification loss resets trust.
        let update = directory
            .restore_verification(&device, VerificationState::Verified)
            .unwrap();
        assert!(!update.approval_removed);
        assert_eq!(update.epoch, directory.epoch());
        assert!(!directory.locally_verified.contains(&device));
        let update = directory.update_device_preserving_local_trust(
            device.clone(),
            None,
            Some(key.clone()),
            false,
            false,
        );
        assert!(update.verification_reset);
        let record = directory.get(&device).unwrap();
        assert_eq!(record.verification, VerificationState::Reset);
        assert!(!record.is_verified_with_key(&key));
        DeviceDirectory::from_json(&directory.to_json().unwrap()).unwrap();
    }

    #[test]
    fn restore_verification_reset_clears_approval_and_pin_after_directory_fetch() {
        let mut directory = DeviceDirectory::new();
        let device = DeviceId::parse("PEER").unwrap();
        let key = DeviceKey::parse("curve-key-peer").unwrap();
        directory.update_device(device.clone(), None, Some(key.clone()), true, true);
        assert!(!directory.locally_verified.contains(&device));
        directory.trust_device(&device, &key, 10).unwrap();
        assert!(!directory.locally_verified.contains(&device));

        let epoch_before = directory.epoch();
        let update = directory
            .restore_verification(&device, VerificationState::Reset)
            .unwrap();
        assert!(update.verification_reset);
        assert!(update.approval_removed);
        assert_eq!(update.epoch, directory.epoch());
        assert_ne!(update.epoch, epoch_before);
        let record = directory.get(&device).unwrap();
        assert_eq!(record.verification, VerificationState::Reset);
        assert_eq!(record.approval, ApprovalState::None);
        assert!(record.pinned_key.is_none());
        assert!(!directory.locally_verified.contains(&device));

        let restored = DeviceDirectory::from_json(&directory.to_json().unwrap()).unwrap();
        let record = restored.get(&device).unwrap();
        assert_eq!(record.verification, VerificationState::Reset);
        assert_eq!(record.approval, ApprovalState::None);
        assert!(record.pinned_key.is_none());
        assert!(!restored.is_approved_with_key(&device, &key));

        // Restoring verified after reset clears no approval because none
        // remains, and grants no local verification provenance.
        let update = directory
            .restore_verification(&device, VerificationState::Verified)
            .unwrap();
        assert!(!update.approval_removed);
        assert_eq!(update.epoch, directory.epoch());
        let record = directory.get(&device).unwrap();
        assert_eq!(record.verification, VerificationState::Verified);
        assert_eq!(record.approval, ApprovalState::None);
        assert!(record.pinned_key.is_none());
        assert!(!directory.locally_verified.contains(&device));
        let update = directory.update_device_preserving_local_trust(
            device.clone(),
            Some("Phone".into()),
            Some(key.clone()),
            false,
            false,
        );
        assert!(update.verification_reset);
        assert_eq!(
            directory.get(&device).unwrap().verification,
            VerificationState::Reset
        );
        DeviceDirectory::from_json(&directory.to_json().unwrap()).unwrap();
    }

    #[test]
    fn restore_verification_after_revocation_is_noop_and_roundtrips() {
        let mut directory = DeviceDirectory::new();
        let device = DeviceId::parse("PEER").unwrap();
        let key = DeviceKey::parse("curve-key-peer").unwrap();
        directory.update_device(device.clone(), None, Some(key.clone()), false, false);
        directory.mark_verified(&device, &key, true).unwrap();
        directory.trust_device(&device, &key, 10).unwrap();
        let revoked = directory.revoke_matrix_session(&device).unwrap();
        assert!(revoked.session_revoked);

        let epoch_before = directory.epoch();
        for verification in [VerificationState::Unverified, VerificationState::Verified] {
            let update = directory
                .restore_verification(&device, verification)
                .unwrap();
            assert!(!update.verification_reset);
            assert!(!update.approval_removed);
            assert_eq!(update.epoch, epoch_before);
            let record = directory.get(&device).unwrap();
            assert!(record.session_revoked);
            assert_eq!(record.verification, VerificationState::Reset);
            assert_eq!(record.approval, ApprovalState::None);
            assert!(record.pinned_key.is_none());
            assert!(!directory.locally_verified.contains(&device));
        }

        let restored = DeviceDirectory::from_json(&directory.to_json().unwrap()).unwrap();
        let record = restored.get(&device).unwrap();
        assert!(record.session_revoked);
        assert_eq!(record.verification, VerificationState::Reset);
        assert_eq!(record.approval, ApprovalState::None);
        assert!(record.pinned_key.is_none());
        assert!(!restored.locally_verified.contains(&device));
    }

    #[test]
    fn delegated_grant_preserves_local_and_revoke_derived_is_transitive() {
        let mut directory = DeviceDirectory::new();
        let root = DeviceId::parse("ROOT").unwrap();
        let root_key = DeviceKey::parse("root-key").unwrap();
        let mid = DeviceId::parse("MID").unwrap();
        let mid_key = DeviceKey::parse("mid-key").unwrap();
        let leaf = DeviceId::parse("LEAF").unwrap();
        let leaf_key = DeviceKey::parse("leaf-key").unwrap();
        let local = DeviceId::parse("LOCAL").unwrap();
        let local_key = DeviceKey::parse("local-key").unwrap();
        for (id, key) in [
            (&root, &root_key),
            (&mid, &mid_key),
            (&leaf, &leaf_key),
            (&local, &local_key),
        ] {
            directory.update_device(id.clone(), None, Some(key.clone()), false, false);
            directory.mark_verified(id, key, true).unwrap();
        }
        directory.trust_device(&local, &local_key, 1).unwrap();
        directory
            .apply_delegated_grant(
                &mid,
                &mid_key,
                root.clone(),
                RequestId::from_bytes([1u8; 16]),
                2,
            )
            .unwrap();
        directory
            .apply_delegated_grant(
                &leaf,
                &leaf_key,
                mid.clone(),
                RequestId::from_bytes([2u8; 16]),
                3,
            )
            .unwrap();
        directory
            .apply_delegated_grant(
                &local,
                &local_key,
                root.clone(),
                RequestId::from_bytes([3u8; 16]),
                4,
            )
            .unwrap();
        assert!(matches!(
            directory.get(&local).unwrap().approval,
            ApprovalState::LocalApproved { .. }
        ));
        assert_eq!(directory.revoke_derived_grants(&root), 2);
        assert!(!directory.is_approved_with_key(&mid, &mid_key));
        assert!(!directory.is_approved_with_key(&leaf, &leaf_key));
        assert!(directory.is_approved_with_key(&local, &local_key));
    }
}
