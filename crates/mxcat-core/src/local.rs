// SPDX-FileCopyrightText: 2026 mxcat contributors
// SPDX-License-Identifier: MPL-2.0

//! Local certificate identity, verified local principals, local listener
//! authorization and authenticated local discovery.
//!
//! Local signaling never manufactures Matrix device identifiers or Matrix
//! trust state. Identity comes from mutual TLS against a disposable local
//! trust root, verified DNS SANs and a channel proof bound to the certificate
//! public-key fingerprint. Local authorization implements the existing
//! [`SessionAuthorizer`] / [`AuthorizedSession`] capability path with a
//! separate method and policy; it cannot grant `device-v1` and delegates
//! Matrix policy to the unchanged Matrix authorizer.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::path::{Path, PathBuf};
use std::str::FromStr;

use crate::auth::{
    Admission, AuthorizedSession, DenialCode, SessionAuthorizer, is_reserved_totp_identifier,
};
use crate::error::{CoreError, CoreResult};
use crate::model::{
    DEFAULT_PENDING_DECISION_TIMEOUT, DurationMs, Generation, Mode, Port, RequestId, ServiceName,
    SessionId, VerifiedPeer, VerifiedSessionContext,
};
use crate::signaling::{MAX_LOCAL_DISCOVERY_OFFERS, PeerEndpoint, SIGNALING_ALPN};

/// Stable local authorization method identifier for mutual TLS identities.
pub const LOCAL_AUTH_METHOD: &str = "local-mtls-v1";
/// Trust root file name inside an identity directory.
pub const LOCAL_CA_FILE: &str = "ca.pem";
/// Leaf certificate file name inside an identity directory.
pub const LOCAL_CERT_FILE: &str = "cert.pem";
/// Private key file name inside an identity directory.
pub const LOCAL_KEY_FILE: &str = "key.pem";
/// Expected peer-name file inside an identity directory.
pub const LOCAL_PEER_NAME_FILE: &str = "peer-name";
/// Maximum identity directory path reference length in bytes.
pub const MAX_LOCAL_IDENTITY_PATH_BYTES: usize = 4096;
/// Maximum local peer DNS name length in bytes.
pub const MAX_LOCAL_PEER_NAME_BYTES: usize = 253;
/// Maximum expected peer names accepted from one peer-name file.
pub const MAX_LOCAL_PEER_NAMES: usize = 32;
/// Maximum DNS SAN names accepted on one certificate evidence record.
pub const MAX_LOCAL_CERTIFICATE_DNS_NAMES: usize = 16;
/// Length of a SHA-256 fingerprint or channel binding in lowercase hex.
pub const LOCAL_SHA256_HEX_LEN: usize = 64;

/// Local peer role determining the required TLS certificate usage.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum LocalRole {
    /// Listener side; presents `serverAuth`, verifies connector `clientAuth`.
    Listener,
    /// Connector side; presents `clientAuth`, verifies listener `serverAuth`.
    Connector,
}

impl LocalRole {
    /// Stable role identifier.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Listener => "listener",
            Self::Connector => "connector",
        }
    }

    /// Extended key usage required for this role's own certificate.
    pub const fn tls_usage(self) -> &'static str {
        match self {
            Self::Listener => "serverAuth",
            Self::Connector => "clientAuth",
        }
    }

    /// Role expected for the authenticated peer.
    pub const fn peer_role(self) -> Self {
        match self {
            Self::Listener => Self::Connector,
            Self::Connector => Self::Listener,
        }
    }

    /// Extended key usage required for the authenticated peer certificate.
    pub const fn peer_tls_usage(self) -> &'static str {
        self.peer_role().tls_usage()
    }
}

fn validate_hex_sha256(value: &str, what: &'static str) -> CoreResult<()> {
    if value.len() != LOCAL_SHA256_HEX_LEN
        || !value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    {
        return Err(CoreError::invalid_spec(format!(
            "{what} must be 64 lowercase hexadecimal characters"
        )));
    }
    Ok(())
}

/// Validated expected peer DNS SAN name (for example `listener.mxcat.test`).
///
/// ASCII hostnames are normalized to lowercase. Matrix user or device
/// identifiers contain characters outside the hostname grammar and are
/// rejected instead of being reinterpreted as local identities.
#[derive(Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct LocalPeerName(String);

impl LocalPeerName {
    /// Parse and validate an expected peer DNS SAN.
    pub fn new(value: &str) -> CoreResult<Self> {
        if value.is_empty() || value.len() > MAX_LOCAL_PEER_NAME_BYTES || !value.is_ascii() {
            return Err(CoreError::invalid_spec(
                "local peer name must be 1 to 253 ASCII bytes",
            ));
        }
        if value.ends_with('.') {
            return Err(CoreError::invalid_spec(
                "local peer name must not end with a trailing dot",
            ));
        }
        if value.bytes().any(|byte| {
            byte.is_ascii_control()
                || byte.is_ascii_whitespace()
                || matches!(byte, b'@' | b':' | b'/' | b'*' | b'+' | b'=' | b'%')
        }) {
            return Err(CoreError::invalid_spec(
                "local peer name must be a DNS SAN hostname, not a Matrix identifier",
            ));
        }
        let lowered = value.to_ascii_lowercase();
        let mut labels = 0usize;
        for label in lowered.split('.') {
            labels += 1;
            let bytes = label.as_bytes();
            if bytes.is_empty() || bytes.len() > 63 {
                return Err(CoreError::invalid_spec(
                    "local peer name labels must be 1 to 63 characters",
                ));
            }
            if !bytes[0].is_ascii_alphanumeric() || !bytes[bytes.len() - 1].is_ascii_alphanumeric()
            {
                return Err(CoreError::invalid_spec(
                    "local peer name labels must start and end with a letter or digit",
                ));
            }
            if !bytes
                .iter()
                .all(|byte| byte.is_ascii_alphanumeric() || *byte == b'-')
            {
                return Err(CoreError::invalid_spec(
                    "local peer name contains an unsupported DNS character",
                ));
            }
        }
        let last = lowered.rsplit('.').next().unwrap_or("");
        if last.bytes().all(|byte| byte.is_ascii_digit()) {
            return Err(CoreError::invalid_spec(
                "local peer name must be a DNS name, not an IP literal",
            ));
        }
        if labels == 0 {
            return Err(CoreError::invalid_spec("local peer name is empty"));
        }
        Ok(Self(lowered))
    }

    /// Revalidate the stored peer name.
    pub fn validate(&self) -> CoreResult<()> {
        let parsed = Self::new(&self.0)?;
        if parsed.0 != self.0 {
            return Err(CoreError::invalid_spec(
                "local peer name is not in canonical lowercase form",
            ));
        }
        Ok(())
    }

    /// Canonical lowercase DNS name.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for LocalPeerName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl fmt::Debug for LocalPeerName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("LocalPeerName").field(&self.0).finish()
    }
}

impl FromStr for LocalPeerName {
    type Err = CoreError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::new(s)
    }
}

/// Bounded non-empty set of explicitly expected peer DNS SANs.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct ExpectedPeerNames(Vec<LocalPeerName>);

impl ExpectedPeerNames {
    /// Construct from already validated peer names, rejecting empty lists and
    /// duplicates.
    pub fn new<I>(names: I) -> CoreResult<Self>
    where
        I: IntoIterator<Item = LocalPeerName>,
    {
        let names: Vec<LocalPeerName> = names.into_iter().collect();
        if names.is_empty() {
            return Err(CoreError::invalid_spec(
                "expected peer name list must not be empty",
            ));
        }
        if names.len() > MAX_LOCAL_PEER_NAMES {
            return Err(CoreError::invalid_spec(
                "expected peer name list exceeds the bounded maximum",
            ));
        }
        let mut seen = BTreeSet::new();
        for name in &names {
            name.validate()?;
            if !seen.insert(name.clone()) {
                return Err(CoreError::invalid_spec(
                    "expected peer name list contains a duplicate",
                ));
            }
        }
        Ok(Self(names))
    }

    /// Parse the `peer-name` file format: one peer DNS SAN per line.
    ///
    /// An optional final newline is accepted. Blank lines, surrounding
    /// whitespace and duplicates are rejected.
    pub fn parse_lines(text: &str) -> CoreResult<Self> {
        if text.is_empty() {
            return Err(CoreError::invalid_spec("expected peer name file is empty"));
        }
        let mut names = Vec::new();
        for line in text.lines() {
            if line.is_empty() || line.trim() != line {
                return Err(CoreError::invalid_spec(
                    "expected peer name file lines must be non-empty without surrounding whitespace",
                ));
            }
            names.push(LocalPeerName::new(line)?);
        }
        Self::new(names)
    }

    /// Validate every stored peer name.
    pub fn validate(&self) -> CoreResult<()> {
        if self.0.is_empty() || self.0.len() > MAX_LOCAL_PEER_NAMES {
            return Err(CoreError::invalid_spec(
                "expected peer name list is empty or exceeds the bounded maximum",
            ));
        }
        let mut seen = BTreeSet::new();
        for name in &self.0 {
            name.validate()?;
            if !seen.insert(name) {
                return Err(CoreError::invalid_spec(
                    "expected peer name list contains a duplicate",
                ));
            }
        }
        Ok(())
    }

    /// Borrow the expected names in configured order.
    pub fn as_slice(&self) -> &[LocalPeerName] {
        &self.0
    }

    /// Number of expected peer names.
    pub fn len(&self) -> usize {
        self.0.len()
    }

    /// Whether the list is empty (never true after validation).
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// Whether an exact canonical peer name is expected.
    pub fn contains(&self, name: &LocalPeerName) -> bool {
        self.0.contains(name)
    }
}

/// Local identity directory reference.
///
/// This holds only a path reference; certificate, key and trust material are
/// loaded and permission-checked by the local transport adapter. Private keys
/// never enter core types, diagnostics or serialized messages.
#[derive(Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct IdentityDir(String);

impl IdentityDir {
    /// Validate a directory path reference.
    pub fn new(value: impl Into<String>) -> CoreResult<Self> {
        let value = value.into();
        if value.is_empty() || value.len() > MAX_LOCAL_IDENTITY_PATH_BYTES {
            return Err(CoreError::invalid_spec(
                "identity directory path must be 1 to 4096 bytes",
            ));
        }
        if value.chars().any(|ch| ch == '\0' || ch.is_ascii_control()) {
            return Err(CoreError::invalid_spec(
                "identity directory path contains a control character",
            ));
        }
        if value.trim() != value {
            return Err(CoreError::invalid_spec(
                "identity directory path must not have surrounding whitespace",
            ));
        }
        Ok(Self(value))
    }

    /// Revalidate the stored directory reference.
    pub fn validate(&self) -> CoreResult<()> {
        let parsed = Self::new(self.0.clone())?;
        if parsed.0 != self.0 {
            return Err(CoreError::invalid_spec(
                "identity directory reference is not canonical",
            ));
        }
        Ok(())
    }

    /// Borrow the directory path reference.
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Borrow as a filesystem path.
    pub fn as_path(&self) -> &Path {
        Path::new(&self.0)
    }

    /// Path to the disposable trust root (`ca.pem`).
    pub fn ca_path(&self) -> PathBuf {
        self.as_path().join(LOCAL_CA_FILE)
    }

    /// Path to the role certificate (`cert.pem`).
    pub fn cert_path(&self) -> PathBuf {
        self.as_path().join(LOCAL_CERT_FILE)
    }

    /// Path to the private key (`key.pem`).
    pub fn key_path(&self) -> PathBuf {
        self.as_path().join(LOCAL_KEY_FILE)
    }

    /// Path to the expected peer-name file (`peer-name`).
    pub fn peer_name_path(&self) -> PathBuf {
        self.as_path().join(LOCAL_PEER_NAME_FILE)
    }
}

impl fmt::Display for IdentityDir {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl fmt::Debug for IdentityDir {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("IdentityDir").field(&self.0).finish()
    }
}

impl FromStr for IdentityDir {
    type Err = CoreError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::new(s)
    }
}

/// SHA-256 certificate public-key fingerprint used to bind local grants.
#[derive(Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct CertificateFingerprint(String);

impl CertificateFingerprint {
    /// Parse a 64-character lowercase hexadecimal SHA-256 fingerprint.
    pub fn new(value: &str) -> CoreResult<Self> {
        validate_hex_sha256(value, "certificate fingerprint")?;
        Ok(Self(value.to_owned()))
    }

    /// Encode 32 fingerprint bytes as lowercase hexadecimal.
    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        const HEX: &[u8; 16] = b"0123456789abcdef";
        let mut output = String::with_capacity(LOCAL_SHA256_HEX_LEN);
        for byte in bytes {
            output.push(HEX[(byte >> 4) as usize] as char);
            output.push(HEX[(byte & 0x0f) as usize] as char);
        }
        Self(output)
    }

    /// Revalidate the stored fingerprint.
    pub fn validate(&self) -> CoreResult<()> {
        validate_hex_sha256(&self.0, "certificate fingerprint")
    }

    /// Borrow the canonical lowercase hex fingerprint for binding checks.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for CertificateFingerprint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("<certificate-fingerprint>")
    }
}

impl fmt::Debug for CertificateFingerprint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("CertificateFingerprint(<redacted>)")
    }
}

/// SHA-256 TLS channel binding/exporter value for one authenticated stream.
#[derive(Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct ChannelBinding(String);

impl ChannelBinding {
    /// Parse a 64-character lowercase hexadecimal channel binding.
    pub fn new(value: &str) -> CoreResult<Self> {
        validate_hex_sha256(value, "channel binding")?;
        Ok(Self(value.to_owned()))
    }

    /// Encode 32 binding bytes as lowercase hexadecimal.
    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        const HEX: &[u8; 16] = b"0123456789abcdef";
        let mut output = String::with_capacity(LOCAL_SHA256_HEX_LEN);
        for byte in bytes {
            output.push(HEX[(byte >> 4) as usize] as char);
            output.push(HEX[(byte & 0x0f) as usize] as char);
        }
        Self(output)
    }

    /// Revalidate the stored channel binding.
    pub fn validate(&self) -> CoreResult<()> {
        validate_hex_sha256(&self.0, "channel binding")
    }

    /// Borrow the canonical lowercase hex channel binding.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for ChannelBinding {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("<channel-binding>")
    }
}

impl fmt::Debug for ChannelBinding {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ChannelBinding(<redacted>)")
    }
}

/// Proof that one authenticated TLS stream used the expected ALPN and bound a
/// certificate public-key fingerprint to its channel binding.
#[derive(Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct LocalChannelProof {
    alpn: String,
    certificate_fingerprint: CertificateFingerprint,
    channel_binding: ChannelBinding,
}

impl LocalChannelProof {
    /// Construct a channel proof for ALPN `mxcat-signal/1`.
    pub fn new(
        alpn: &str,
        certificate_fingerprint: CertificateFingerprint,
        channel_binding: ChannelBinding,
    ) -> CoreResult<Self> {
        certificate_fingerprint.validate()?;
        channel_binding.validate()?;
        let proof = Self {
            alpn: alpn.to_owned(),
            certificate_fingerprint,
            channel_binding,
        };
        proof.validate()?;
        Ok(proof)
    }

    /// Revalidate ALPN, fingerprint and channel binding.
    pub fn validate(&self) -> CoreResult<()> {
        if self.alpn != SIGNALING_ALPN {
            return Err(CoreError::auth_denied(
                "local channel proof ALPN does not match mxcat-signal/1",
            ));
        }
        self.certificate_fingerprint.validate()?;
        self.channel_binding.validate()?;
        Ok(())
    }

    /// Negotiated ALPN identifier.
    pub fn alpn(&self) -> &str {
        &self.alpn
    }

    /// Fingerprint bound to the authenticated channel.
    pub const fn certificate_fingerprint(&self) -> &CertificateFingerprint {
        &self.certificate_fingerprint
    }

    /// Channel binding value bound to the authenticated channel.
    pub const fn channel_binding(&self) -> &ChannelBinding {
        &self.channel_binding
    }
}

impl fmt::Debug for LocalChannelProof {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LocalChannelProof")
            .field("alpn", &self.alpn)
            .field("certificate_fingerprint", &"<redacted>")
            .field("channel_binding", &"<redacted>")
            .finish()
    }
}

/// Verified facts produced by the local TLS adapter before principal creation.
#[derive(Clone)]
pub struct LocalCertificateEvidence {
    local_role: LocalRole,
    certificate_dns_names: Vec<LocalPeerName>,
    certificate_fingerprint: CertificateFingerprint,
    channel_proof: LocalChannelProof,
}

impl LocalCertificateEvidence {
    /// Construct verified TLS evidence and check fingerprint/proof binding.
    pub fn new(
        local_role: LocalRole,
        certificate_dns_names: Vec<LocalPeerName>,
        certificate_fingerprint: CertificateFingerprint,
        channel_proof: LocalChannelProof,
    ) -> CoreResult<Self> {
        let evidence = Self {
            local_role,
            certificate_dns_names,
            certificate_fingerprint,
            channel_proof,
        };
        evidence.validate()?;
        Ok(evidence)
    }

    /// Revalidate SANs, fingerprint and channel proof binding.
    pub fn validate(&self) -> CoreResult<()> {
        if self.certificate_dns_names.is_empty()
            || self.certificate_dns_names.len() > MAX_LOCAL_CERTIFICATE_DNS_NAMES
        {
            return Err(CoreError::invalid_spec(
                "local certificate DNS SAN list is empty or exceeds the bounded maximum",
            ));
        }
        let mut seen = BTreeSet::new();
        for name in &self.certificate_dns_names {
            name.validate()?;
            if !seen.insert(name) {
                return Err(CoreError::invalid_spec(
                    "local certificate DNS SAN list contains a duplicate",
                ));
            }
        }
        self.certificate_fingerprint.validate()?;
        self.channel_proof.validate()?;
        if self.channel_proof.certificate_fingerprint() != &self.certificate_fingerprint {
            return Err(CoreError::auth_denied(
                "local channel proof is not bound to the certificate public-key fingerprint",
            ));
        }
        Ok(())
    }

    /// Local role whose TLS connection produced this evidence.
    pub const fn local_role(&self) -> LocalRole {
        self.local_role
    }

    /// DNS SAN names present on the verified certificate.
    pub fn certificate_dns_names(&self) -> &[LocalPeerName] {
        &self.certificate_dns_names
    }

    /// Certificate public-key fingerprint.
    pub const fn certificate_fingerprint(&self) -> &CertificateFingerprint {
        &self.certificate_fingerprint
    }

    /// Channel proof bound to the fingerprint.
    pub const fn channel_proof(&self) -> &LocalChannelProof {
        &self.channel_proof
    }

    /// Match an expected peer name and produce a verified local principal.
    pub fn verify(
        self,
        expected_peer_names: &ExpectedPeerNames,
    ) -> CoreResult<VerifiedCertificate> {
        self.validate()?;
        expected_peer_names.validate()?;
        let matched = expected_peer_names
            .as_slice()
            .iter()
            .find(|expected| self.certificate_dns_names.contains(expected))
            .cloned()
            .ok_or_else(|| {
                CoreError::auth_denied(
                    "local certificate DNS SAN does not match any expected peer name",
                )
            })?;
        Ok(VerifiedCertificate {
            peer_name: matched,
            fingerprint: self.certificate_fingerprint,
            peer_role: self.local_role.peer_role(),
            proof: self.channel_proof,
        })
    }
}

impl fmt::Debug for LocalCertificateEvidence {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LocalCertificateEvidence")
            .field("local_role", &self.local_role)
            .field("certificate_dns_names", &self.certificate_dns_names)
            .field("certificate_fingerprint", &"<redacted>")
            .field("channel_proof", &"<redacted>")
            .finish()
    }
}

/// Produce a verified local certificate principal from TLS evidence.
pub fn verify_local_certificate(
    evidence: LocalCertificateEvidence,
    expected_peer_names: &ExpectedPeerNames,
) -> CoreResult<VerifiedCertificate> {
    evidence.verify(expected_peer_names)
}

/// Verified local certificate principal bound to proof and public-key
/// fingerprint. It never carries a Matrix device identifier.
#[derive(Clone)]
pub struct VerifiedCertificate {
    peer_name: LocalPeerName,
    fingerprint: CertificateFingerprint,
    peer_role: LocalRole,
    proof: LocalChannelProof,
}

impl VerifiedCertificate {
    /// Revalidate the principal and its proof/fingerprint binding.
    pub fn validate(&self) -> CoreResult<()> {
        self.peer_name.validate()?;
        self.fingerprint.validate()?;
        self.proof.validate()?;
        if self.proof.certificate_fingerprint() != &self.fingerprint {
            return Err(CoreError::auth_denied(
                "local principal proof is not bound to its certificate fingerprint",
            ));
        }
        Ok(())
    }

    /// Verified expected peer DNS SAN.
    pub const fn peer_name(&self) -> &LocalPeerName {
        &self.peer_name
    }

    /// Verified certificate public-key fingerprint.
    pub const fn fingerprint(&self) -> &CertificateFingerprint {
        &self.fingerprint
    }

    /// Role of the authenticated peer.
    pub const fn peer_role(&self) -> LocalRole {
        self.peer_role
    }

    /// Authenticated channel proof bound to the fingerprint.
    pub const fn proof(&self) -> &LocalChannelProof {
        &self.proof
    }

    /// Compact peer summary used for ambiguity reporting and deduplication.
    pub fn summary(&self) -> LocalPeerSummary {
        LocalPeerSummary {
            peer_name: self.peer_name.clone(),
            fingerprint: self.fingerprint.clone(),
        }
    }
}

impl PartialEq for VerifiedCertificate {
    fn eq(&self, other: &Self) -> bool {
        self.peer_name == other.peer_name
            && self.fingerprint == other.fingerprint
            && self.peer_role == other.peer_role
            && self.proof == other.proof
    }
}

impl Eq for VerifiedCertificate {}

impl std::hash::Hash for VerifiedCertificate {
    fn hash<H: std::hash::Hasher>(&self, state: &mut H) {
        self.peer_name.hash(state);
        self.fingerprint.hash(state);
        self.peer_role.hash(state);
        self.proof.hash(state);
    }
}

impl PartialOrd for VerifiedCertificate {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for VerifiedCertificate {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        (
            &self.peer_name,
            &self.fingerprint,
            self.peer_role,
            &self.proof,
        )
            .cmp(&(
                &other.peer_name,
                &other.fingerprint,
                other.peer_role,
                &other.proof,
            ))
    }
}

impl fmt::Debug for VerifiedCertificate {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VerifiedCertificate")
            .field("peer_name", &self.peer_name)
            .field("peer_role", &self.peer_role)
            .field("fingerprint", &"<redacted>")
            .field("proof", &"<redacted>")
            .finish()
    }
}

impl fmt::Display for VerifiedCertificate {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "local certificate peer {}", self.peer_name)
    }
}

/// Stable local peer summary for ordering and ambiguity diagnostics.
#[derive(Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct LocalPeerSummary {
    peer_name: LocalPeerName,
    fingerprint: CertificateFingerprint,
}

impl LocalPeerSummary {
    /// Derived from a verified local certificate.
    pub fn from_principal(principal: &VerifiedCertificate) -> Self {
        principal.summary()
    }

    /// Verified peer name.
    pub const fn peer_name(&self) -> &LocalPeerName {
        &self.peer_name
    }

    /// Certificate fingerprint bound to the peer.
    pub const fn fingerprint(&self) -> &CertificateFingerprint {
        &self.fingerprint
    }
}

impl fmt::Debug for LocalPeerSummary {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LocalPeerSummary")
            .field("peer_name", &self.peer_name)
            .field("fingerprint", &"<redacted>")
            .finish()
    }
}

impl fmt::Display for LocalPeerSummary {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.peer_name)
    }
}

/// Authenticated principal kind for status and diagnostics.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PrincipalKind {
    /// Verified Matrix device peer.
    Matrix,
    /// Verified local certificate peer.
    Local,
}

impl PrincipalKind {
    /// Stable lowercase identifier for status output.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Matrix => "matrix",
            Self::Local => "local",
        }
    }
}

/// Authenticated peer principal used by signaling backends.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum Principal {
    /// Existing verified Matrix device peer.
    Matrix(VerifiedPeer),
    /// Verified local certificate peer.
    Local(VerifiedCertificate),
}

impl Principal {
    /// Principal kind identifier.
    pub const fn kind(&self) -> PrincipalKind {
        match self {
            Self::Matrix(_) => PrincipalKind::Matrix,
            Self::Local(_) => PrincipalKind::Local,
        }
    }

    /// Whether this is a local certificate principal.
    pub const fn is_local(&self) -> bool {
        matches!(self, Self::Local(_))
    }

    /// Whether this is a Matrix device principal.
    pub const fn is_matrix(&self) -> bool {
        matches!(self, Self::Matrix(_))
    }
}

/// Local authorization method identifier.
#[derive(Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum LocalAuthorizationMethod {
    /// Mutual TLS certificate identity for disposable local lab signaling.
    LocalMtlsV1,
    /// Any other received identifier, kept so the authorizer can deny it.
    Unsupported(String),
}

impl LocalAuthorizationMethod {
    /// Canonical identifier for local mutual TLS authorization.
    pub const LOCAL_MTLS_V1_ID: &'static str = LOCAL_AUTH_METHOD;

    /// Parse a configured local method identifier.
    ///
    /// Reserved TOTP identifiers preserve the existing `AUTH_UNSUPPORTED`
    /// rejection. Matrix `device-v1`, unknown methods and any non-local policy
    /// return `LOCAL_POLICY_UNSUPPORTED`.
    pub fn parse(value: &str) -> CoreResult<Self> {
        if is_reserved_totp_identifier(value) {
            return Err(CoreError::auth_unsupported(format!(
                "reserved TOTP identifier `{value}` is unsupported"
            )));
        }
        if value == Self::LOCAL_MTLS_V1_ID {
            Ok(Self::LocalMtlsV1)
        } else {
            Err(CoreError::local_policy_unsupported(format!(
                "local authorization method `{value}` is not supported"
            )))
        }
    }

    /// Represent a received method identifier so the authorizer can deny it.
    pub fn from_identifier(value: &str) -> Self {
        if value == Self::LOCAL_MTLS_V1_ID {
            Self::LocalMtlsV1
        } else {
            Self::Unsupported(value.to_owned())
        }
    }

    /// Stable identifier string.
    pub fn as_str(&self) -> &str {
        match self {
            Self::LocalMtlsV1 => Self::LOCAL_MTLS_V1_ID,
            Self::Unsupported(value) => value,
        }
    }

    /// Whether this method is executable by the local authorizer.
    pub fn is_supported(&self) -> bool {
        matches!(self, Self::LocalMtlsV1)
    }
}

impl fmt::Display for LocalAuthorizationMethod {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl fmt::Debug for LocalAuthorizationMethod {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("LocalAuthorizationMethod")
            .field(&self.as_str())
            .finish()
    }
}

impl FromStr for LocalAuthorizationMethod {
    type Err = CoreError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s)
    }
}

/// Verified local session context presented to local listener authorization.
#[derive(Clone)]
pub struct LocalSessionContext {
    session_id: SessionId,
    generation: Generation,
    principal: VerifiedCertificate,
    dtls_bound: bool,
    method: LocalAuthorizationMethod,
    decision_timeout: DurationMs,
}

impl LocalSessionContext {
    /// Construct a context bound to an authenticated local TLS channel.
    pub fn new(
        session_id: SessionId,
        generation: Generation,
        principal: VerifiedCertificate,
        dtls_bound: bool,
        method: LocalAuthorizationMethod,
    ) -> CoreResult<Self> {
        let context = Self {
            session_id,
            generation,
            principal,
            dtls_bound,
            method,
            decision_timeout: DEFAULT_PENDING_DECISION_TIMEOUT,
        };
        context.validate()?;
        Ok(context)
    }

    /// Replace the bounded deadline for a pending local policy decision.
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

    /// Verified local certificate principal.
    pub const fn principal(&self) -> &VerifiedCertificate {
        &self.principal
    }

    /// Whether the DTLS fingerprint is bound to the authenticated stream.
    pub const fn dtls_bound(&self) -> bool {
        self.dtls_bound
    }

    /// Requested local authorization method.
    pub const fn method(&self) -> &LocalAuthorizationMethod {
        &self.method
    }

    /// Bounded pending-decision deadline.
    pub const fn decision_timeout(&self) -> DurationMs {
        self.decision_timeout
    }

    /// Revalidate the session context and principal proof binding.
    pub fn validate(&self) -> CoreResult<()> {
        self.session_id.validate()?;
        if self.generation.get() == 0 {
            return Err(CoreError::invalid_spec("generation must be nonzero"));
        }
        self.principal.validate()?;
        if self.decision_timeout.is_zero() {
            return Err(CoreError::invalid_spec(
                "pending decision deadline must be positive",
            ));
        }
        Ok(())
    }
}

impl fmt::Debug for LocalSessionContext {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LocalSessionContext")
            .field("session_id", &self.session_id)
            .field("generation", &self.generation)
            .field("peer_name", self.principal.peer_name())
            .field("dtls_bound", &self.dtls_bound)
            .field("method", &self.method.as_str())
            .field("decision_timeout", &self.decision_timeout)
            .finish()
    }
}

impl fmt::Display for LocalSessionContext {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "LocalSessionContext(session={}, generation={})",
            self.session_id, self.generation
        )
    }
}

/// Local listener authorization policy.
///
/// Only the local mutual TLS method is executable. Matrix `device-v1` and
/// reserved TOTP policies are rejected rather than weakened.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LocalListenerPolicy {
    allowed_peers: ExpectedPeerNames,
    pending_decision_timeout: DurationMs,
}

impl LocalListenerPolicy {
    /// Create a local policy from explicitly expected peer DNS names.
    pub fn new(allowed_peers: ExpectedPeerNames) -> CoreResult<Self> {
        let policy = Self {
            allowed_peers,
            pending_decision_timeout: DEFAULT_PENDING_DECISION_TIMEOUT,
        };
        policy.validate()?;
        Ok(policy)
    }

    /// Parse a configured method identifier and reject non-local policies.
    pub fn from_method_identifier(
        identifier: &str,
        allowed_peers: ExpectedPeerNames,
    ) -> CoreResult<Self> {
        let method = LocalAuthorizationMethod::parse(identifier)?;
        if method != LocalAuthorizationMethod::LocalMtlsV1 {
            return Err(CoreError::local_policy_unsupported(
                "local listener policy only supports local-mtls-v1",
            ));
        }
        Self::new(allowed_peers)
    }

    /// Set the bounded deadline for a pending local policy decision.
    pub fn with_pending_decision_timeout(mut self, timeout: DurationMs) -> CoreResult<Self> {
        self.pending_decision_timeout = timeout;
        self.validate()?;
        Ok(self)
    }

    /// Required authorization method (always `local-mtls-v1`).
    pub const fn required_method(&self) -> LocalAuthorizationMethod {
        LocalAuthorizationMethod::LocalMtlsV1
    }

    /// Explicitly expected peer DNS names.
    pub const fn allowed_peers(&self) -> &ExpectedPeerNames {
        &self.allowed_peers
    }

    /// Bounded pending-decision deadline.
    pub const fn pending_decision_timeout(&self) -> DurationMs {
        self.pending_decision_timeout
    }

    /// Whether a verified peer name is explicitly allowed.
    pub fn is_peer_approved(&self, peer_name: &LocalPeerName) -> bool {
        self.allowed_peers.contains(peer_name)
    }

    /// Revalidate policy requirements.
    pub fn validate(&self) -> CoreResult<()> {
        self.allowed_peers.validate()?;
        if self.pending_decision_timeout.is_zero() {
            return Err(CoreError::invalid_spec(
                "pending decision deadline must be positive",
            ));
        }
        Ok(())
    }
}

#[derive(Debug)]
struct IssuedLocalSession {
    session: AuthorizedSession,
    generation: Generation,
    principal: VerifiedCertificate,
}

/// Fail-closed local listener authorization policy.
#[derive(Debug)]
pub struct LocalAuthorizer {
    policy: LocalListenerPolicy,
    expected_peer_role: LocalRole,
    issued: BTreeMap<SessionId, IssuedLocalSession>,
    revoked_peers: BTreeSet<LocalPeerName>,
}

impl LocalAuthorizer {
    /// Construct a listener-side authorizer from a validated local listener
    /// policy, expecting authenticated connector principals.
    pub fn new(policy: LocalListenerPolicy) -> CoreResult<Self> {
        Self::new_for_local_role(policy, LocalRole::Listener)
    }

    /// Construct an authorizer for one side of the local TLS connection.
    ///
    /// The expected authenticated peer role is the opposite of `local_role`:
    /// listeners authorize connectors and connectors authorize listeners.
    pub fn new_for_local_role(
        policy: LocalListenerPolicy,
        local_role: LocalRole,
    ) -> CoreResult<Self> {
        policy.validate()?;
        Ok(Self {
            policy,
            expected_peer_role: local_role.peer_role(),
            issued: BTreeMap::new(),
            revoked_peers: BTreeSet::new(),
        })
    }

    /// Listener policy currently in force.
    pub const fn policy(&self) -> &LocalListenerPolicy {
        &self.policy
    }

    /// Authenticated peer role required by this authorizer.
    pub const fn expected_peer_role(&self) -> LocalRole {
        self.expected_peer_role
    }

    /// Invalidate one session capability while keeping policy state.
    pub fn invalidate_session(&mut self, session_id: &SessionId) -> bool {
        if let Some(issued) = self.issued.remove(session_id) {
            issued.session.invalidate();
            true
        } else {
            false
        }
    }

    /// Invalidate every issued capability.
    pub fn invalidate_all(&mut self) -> usize {
        let count = self.issued.len();
        for (_, issued) in std::mem::take(&mut self.issued) {
            issued.session.invalidate();
        }
        count
    }

    /// Revoke one verified peer name and invalidate its live capabilities.
    ///
    /// A revoked name remains denied by [`Self::authorize_local`] even for
    /// fresh session identifiers and therefore cannot be re-approved by a new
    /// authenticated context using the same certificate name.
    pub fn revoke_peer(&mut self, peer_name: &LocalPeerName) -> usize {
        self.revoked_peers.insert(peer_name.clone());
        let mut invalidated = 0;
        self.issued.retain(|_, issued| {
            if issued.principal.peer_name() == peer_name {
                issued.session.invalidate();
                invalidated += 1;
                false
            } else {
                true
            }
        });
        invalidated
    }

    /// Number of currently issued live capabilities.
    pub fn live_session_count(&self) -> usize {
        self.issued
            .values()
            .filter(|issued| issued.session.is_live())
            .count()
    }

    /// Authorize one local session context directly.
    pub fn authorize_local(&mut self, context: LocalSessionContext) -> Admission {
        if context.validate().is_err() {
            return Admission::Denied(DenialCode::InvalidContext);
        }
        if !context.method().is_supported() || context.method() != &self.policy.required_method() {
            return Admission::Denied(DenialCode::UnsupportedMethod);
        }
        if !context.dtls_bound() {
            return Admission::Denied(DenialCode::DtlsNotBound);
        }
        let principal = context.principal();
        if principal.peer_role() != self.expected_peer_role {
            return Admission::Denied(DenialCode::UnapprovedPeer);
        }
        if self.revoked_peers.contains(principal.peer_name())
            || !self.policy.is_peer_approved(principal.peer_name())
        {
            return Admission::Denied(DenialCode::UnapprovedPeer);
        }
        let session_id = context.session_id().clone();
        let generation = context.generation();
        if let Some(existing) = self.issued.get(&session_id) {
            if existing.generation > generation {
                return Admission::Denied(DenialCode::StaleSession);
            }
            if existing.generation == generation
                && existing.principal == *principal
                && existing.session.is_live()
            {
                return Admission::Granted(existing.session.clone());
            }
            if existing.generation == generation && existing.session.is_live() {
                return Admission::Denied(DenialCode::DuplicateSession);
            }
            if let Some(old) = self.issued.remove(&session_id) {
                old.session.invalidate();
            }
        }
        let session = AuthorizedSession::mint(session_id.clone(), generation);
        self.issued.insert(
            session_id,
            IssuedLocalSession {
                session: session.clone(),
                generation,
                principal: principal.clone(),
            },
        );
        Admission::Granted(session)
    }
}

impl SessionAuthorizer for LocalAuthorizer {
    /// Matrix contexts are never granted by the local authorizer.
    fn begin(&mut self, _context: VerifiedSessionContext) -> Admission {
        Admission::Denied(DenialCode::UnsupportedMethod)
    }

    fn cancel(&mut self, session_id: SessionId) {
        let _ = self.invalidate_session(&session_id);
    }

    fn begin_local(&mut self, context: LocalSessionContext) -> Admission {
        self.authorize_local(context)
    }
}

/// Untrusted signaling endpoint returned by local discovery.
///
/// Addresses are not identity proof; only successful TLS authentication
/// produces a [`VerifiedCertificate`] principal.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct UntrustedEndpoint {
    addr: PeerEndpoint,
    interface: Option<crate::model::InterfaceName>,
}

impl UntrustedEndpoint {
    /// Validate and construct an untrusted discovered endpoint.
    pub fn new(
        addr: std::net::SocketAddr,
        interface: Option<crate::model::InterfaceName>,
    ) -> CoreResult<Self> {
        if let Some(interface) = &interface {
            crate::model::InterfaceName::new(interface.as_str())?;
        }
        Ok(Self {
            addr: PeerEndpoint::from_socket_addr(addr)?,
            interface,
        })
    }

    /// Revalidate the endpoint address and interface.
    pub fn validate(&self) -> CoreResult<()> {
        self.addr.validate()?;
        if let Some(interface) = &self.interface {
            crate::model::InterfaceName::new(interface.as_str())?;
        }
        Ok(())
    }

    /// Discovered signaling socket address (untrusted).
    pub const fn socket_addr(&self) -> std::net::SocketAddr {
        self.addr.socket_addr()
    }

    /// Optional local interface on which the endpoint was discovered.
    pub const fn interface(&self) -> Option<&crate::model::InterfaceName> {
        self.interface.as_ref()
    }
}

/// Verified local service offer after authenticated direct discovery.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LocalDiscoveryOffer {
    service: ServiceName,
    request_id: RequestId,
    generation: Generation,
    principal: VerifiedCertificate,
    port: Port,
    mode: Mode,
    available: bool,
}

impl LocalDiscoveryOffer {
    /// Construct a local offer candidate from an authenticated peer.
    pub fn new(
        service: ServiceName,
        request_id: RequestId,
        generation: Generation,
        principal: VerifiedCertificate,
        port: Port,
        mode: Mode,
        available: bool,
    ) -> Self {
        Self {
            service,
            request_id,
            generation,
            principal,
            port,
            mode,
            available,
        }
    }

    /// Validate service, identifiers, mode and principal proof binding.
    pub fn validate(&self) -> CoreResult<()> {
        self.service.validate()?;
        self.request_id.validate()?;
        self.principal.validate()?;
        if self.principal.peer_role() != LocalRole::Listener {
            return Err(CoreError::auth_denied(
                "local discovery offer principal is not a listener",
            ));
        }
        self.mode.validate()?;
        Port::new(self.port.get())?;
        Ok(())
    }

    /// Offered service name.
    pub const fn service(&self) -> &ServiceName {
        &self.service
    }

    /// Correlated discovery request identifier.
    pub const fn request_id(&self) -> &RequestId {
        &self.request_id
    }

    /// Listener generation this offer belongs to.
    pub const fn generation(&self) -> Generation {
        self.generation
    }

    /// Verified local principal of the offering listener.
    pub const fn principal(&self) -> &VerifiedCertificate {
        &self.principal
    }

    /// Verified peer DNS name of the offering listener.
    pub const fn peer_name(&self) -> &LocalPeerName {
        self.principal.peer_name()
    }

    /// Listener target port; never the target host.
    pub const fn port(&self) -> Port {
        self.port
    }

    /// Listener capacity mode.
    pub const fn mode(&self) -> Mode {
        self.mode
    }

    /// Whether capacity is currently available for a new reservation.
    pub const fn available(&self) -> bool {
        self.available
    }
}

/// Outcome of resolving authenticated local offers for one service.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LocalDiscoveryResolution {
    /// No verified local offer matched the queried service and pin.
    Empty,
    /// Exactly one verified local owner matched.
    Single(LocalDiscoveryOffer),
    /// Several verified local owners matched.
    Ambiguous {
        /// Queried service name.
        service: ServiceName,
        /// Sorted summaries of matching local principals.
        peers: Vec<LocalPeerSummary>,
    },
}

/// Bounded offer book for one local discovery window.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct LocalDiscoveryOffers {
    entries: BTreeMap<(ServiceName, LocalPeerSummary), LocalDiscoveryOffer>,
}

impl LocalDiscoveryOffers {
    /// Create an empty local offer book.
    pub fn new() -> Self {
        Self::default()
    }

    /// Number of retained offers.
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Whether no offer is retained.
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Insert a validated local offer candidate.
    ///
    /// A newer listener generation for the same service and verified local
    /// principal replaces an older one. Invalid or stale duplicates are
    /// ignored and at most [`MAX_LOCAL_DISCOVERY_OFFERS`] entries are kept.
    pub fn insert(&mut self, offer: LocalDiscoveryOffer) -> bool {
        if offer.validate().is_err() {
            return false;
        }
        let key = (offer.service.clone(), offer.principal.summary());
        if let Some(existing) = self.entries.get_mut(&key) {
            if offer.generation > existing.generation {
                *existing = offer;
                true
            } else {
                false
            }
        } else if self.entries.len() >= MAX_LOCAL_DISCOVERY_OFFERS {
            false
        } else {
            self.entries.insert(key, offer);
            true
        }
    }

    /// Drop all offers from one verified local principal summary.
    pub fn remove_peer(&mut self, peer: &LocalPeerSummary) -> usize {
        let before = self.entries.len();
        self.entries.retain(|(_, key_peer), _| key_peer != peer);
        before - self.entries.len()
    }

    /// Resolve one named service, optionally pinned to one local peer summary.
    pub fn resolve(
        &self,
        service: &ServiceName,
        pinned: Option<&LocalPeerSummary>,
    ) -> LocalDiscoveryResolution {
        let matching: Vec<&LocalDiscoveryOffer> = self
            .entries
            .iter()
            .filter(|((entry_service, _), _)| entry_service == service)
            .map(|(_, offer)| offer)
            .filter(|offer| pinned.is_none_or(|peer| offer.principal.summary() == *peer))
            .collect();
        match matching.as_slice() {
            [] => LocalDiscoveryResolution::Empty,
            [only] => LocalDiscoveryResolution::Single((*only).clone()),
            _ => LocalDiscoveryResolution::Ambiguous {
                service: service.clone(),
                peers: matching
                    .iter()
                    .map(|offer| offer.principal.summary())
                    .collect(),
            },
        }
    }

    /// All offers for one service in deterministic local peer order.
    pub fn for_service(&self, service: &ServiceName) -> Vec<LocalDiscoveryOffer> {
        self.entries
            .iter()
            .filter(|((entry_service, _), _)| entry_service == service)
            .map(|(_, offer)| offer.clone())
            .collect()
    }

    /// All retained offers in deterministic `(service, peer)` order.
    pub fn list(&self) -> Vec<LocalDiscoveryOffer> {
        self.entries.values().cloned().collect()
    }
}
