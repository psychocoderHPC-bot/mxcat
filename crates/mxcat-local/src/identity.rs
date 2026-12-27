// SPDX-FileCopyrightText: 2026 mxcat contributors
// SPDX-License-Identifier: MPL-2.0

//! Validated identity directories and verified certificate principals.
//!
//! The identity directory contract is `0700` directory, `ca.pem`, `cert.pem`,
//! `key.pem` and `peer-name` regular files owned by the effective user. The
//! private key must be `0600`. Symlinks are rejected for the directory and
//! every entry. Private key material is never formatted in `Debug` output or
//! errors and is zeroed on drop.

use std::fmt;
use std::fs::{self, File};
use std::io::Read;
use std::os::fd::AsFd;
use std::os::unix::fs::MetadataExt;
use std::path::{Component, Path};

use nix::errno::Errno;
use nix::fcntl::{OFlag, open, openat};
use nix::sys::stat::Mode;
use rustls_pki_types::pem::PemObject;
use rustls_pki_types::{CertificateDer, PrivateKeyDer};
use sha2::{Digest, Sha256};
use x509_parser::extensions::GeneralName;
use zeroize::Zeroizing;

use crate::error::{IdentityError, LocalError, LocalResult};

/// Trust root file name.
pub const CA_FILE: &str = "ca.pem";
/// Role certificate file name.
pub const CERT_FILE: &str = "cert.pem";
/// Role private key file name.
pub const KEY_FILE: &str = "key.pem";
/// Expected peer DNS SAN list file name.
pub const PEER_NAME_FILE: &str = "peer-name";

/// Maximum identity directory mode bits accepted (`0700`).
pub const IDENTITY_DIR_MODE: u32 = 0o700;
/// Exact private key mode bits required (`0600`).
pub const PRIVATE_KEY_MODE: u32 = 0o600;
/// Maximum bytes read from any identity file.
pub const MAX_IDENTITY_FILE_BYTES: u64 = 64 * 1024;
/// Maximum expected peer names accepted from `peer-name`.
pub const MAX_PEER_NAMES: usize = 32;

/// SHA-256 fingerprint of a verified certificate public key (SPKI DER).
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Fingerprint([u8; 32]);

impl Fingerprint {
    /// Construct from raw digest bytes.
    pub const fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    /// Raw digest bytes.
    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    /// Lowercase hexadecimal rendering.
    pub fn to_hex(self) -> String {
        hex::encode(self.0)
    }
}

impl fmt::Display for Fingerprint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&hex::encode(self.0))
    }
}

impl fmt::Debug for Fingerprint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Fingerprint({})", self.to_hex())
    }
}

/// Certificate role usage required for local mTLS.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CertUsage {
    /// TLS server (listener) certificate.
    Server,
    /// TLS client (connector) certificate.
    Client,
}

impl CertUsage {
    const fn extension_name(self) -> &'static str {
        match self {
            Self::Server => "serverAuth",
            Self::Client => "clientAuth",
        }
    }
}

/// Inspected leaf certificate properties relevant to local authentication.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CertificateInfo {
    /// SHA-256 of SubjectPublicKeyInfo DER.
    pub fingerprint: Fingerprint,
    /// DNS subject alternative names, lowercased.
    pub dns_sans: Vec<String>,
    /// Whether serverAuth EKU is present.
    pub server_auth: bool,
    /// Whether clientAuth EKU is present.
    pub client_auth: bool,
    /// Whether the certificate is currently within its validity window.
    pub currently_valid: bool,
    /// Whether the certificate is a CA certificate.
    pub is_ca: bool,
}

/// A peer whose certificate chain was verified by rustls and whose leaf
/// matched the explicitly configured DNS SAN and role EKU.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedPeer {
    /// Matched configured DNS SAN (lowercase).
    pub name: String,
    /// SHA-256 fingerprint of the peer certificate public key.
    pub fingerprint: Fingerprint,
}

impl VerifiedPeer {
    /// Whether the verified peer matches a configured fingerprint.
    pub fn matches_fingerprint(&self, fingerprint: &Fingerprint) -> bool {
        self.fingerprint == *fingerprint
    }
}

/// Inspect a DER certificate leaf without trusting it.
pub fn inspect_certificate(der: &[u8]) -> Result<CertificateInfo, IdentityError> {
    let (remainder, cert) = x509_parser::parse_x509_certificate(der)
        .map_err(|_| IdentityError::InvalidCertificate(CERT_FILE))?;
    if !remainder.is_empty() {
        return Err(IdentityError::InvalidCertificate(CERT_FILE));
    }
    let mut dns_sans = Vec::new();
    if let Some(san) = cert
        .subject_alternative_name()
        .map_err(|_| IdentityError::InvalidCertificate(CERT_FILE))?
    {
        for name in &san.value.general_names {
            if let GeneralName::DNSName(name) = name {
                let normalized = validate_dns_name(name)
                    .map_err(|_| IdentityError::InvalidCertificate(CERT_FILE))?;
                if !dns_sans.contains(&normalized) {
                    dns_sans.push(normalized);
                }
            }
        }
    }
    let eku = cert
        .extended_key_usage()
        .map_err(|_| IdentityError::InvalidCertificate(CERT_FILE))?;
    let (server_auth, client_auth) = match eku {
        Some(ext) => (ext.value.server_auth, ext.value.client_auth),
        None => (false, false),
    };
    let spki = cert.public_key();
    let digest = Sha256::digest(spki.raw);
    let mut bytes = [0u8; 32];
    bytes.copy_from_slice(&digest);
    Ok(CertificateInfo {
        fingerprint: Fingerprint::from_bytes(bytes),
        dns_sans,
        server_auth,
        client_auth,
        currently_valid: cert.validity().is_valid(),
        is_ca: cert.is_ca(),
    })
}

fn validate_dns_name(value: &str) -> Result<String, IdentityError> {
    let value = value.strip_suffix('.').unwrap_or(value);
    if value.is_empty() || value.len() > 253 || !value.is_ascii() {
        return Err(IdentityError::InvalidPeerNames);
    }
    if value.parse::<std::net::IpAddr>().is_ok() {
        return Err(IdentityError::InvalidPeerNames);
    }
    for label in value.split('.') {
        if label.is_empty() || label.len() > 63 {
            return Err(IdentityError::InvalidPeerNames);
        }
        if label.starts_with('-') || label.ends_with('-') {
            return Err(IdentityError::InvalidPeerNames);
        }
        if !label
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        {
            return Err(IdentityError::InvalidPeerNames);
        }
    }
    Ok(value.to_ascii_lowercase())
}

/// Check certificate role usage, validity, leaf status and SAN expectations.
pub fn verify_certificate_info(
    info: &CertificateInfo,
    usage: CertUsage,
    allowed_names: &[String],
) -> LocalResult<VerifiedPeer> {
    if info.is_ca {
        return Err(LocalError::Identity(IdentityError::UnexpectedCa));
    }
    if !info.currently_valid {
        return Err(LocalError::PeerRejected("certificate validity"));
    }
    let has_usage = match usage {
        CertUsage::Server => info.server_auth,
        CertUsage::Client => info.client_auth,
    };
    if !has_usage {
        return Err(LocalError::Identity(IdentityError::WrongExtendedKeyUsage(
            usage.extension_name(),
        )));
    }
    if info.dns_sans.is_empty() {
        return Err(LocalError::Identity(IdentityError::MissingSan));
    }
    let matched = info
        .dns_sans
        .iter()
        .find(|san| allowed_names.iter().any(|allowed| allowed == *san))
        .cloned()
        .ok_or(LocalError::Identity(IdentityError::SanMismatch))?;
    Ok(VerifiedPeer {
        name: matched,
        fingerprint: info.fingerprint,
    })
}

/// Inspect a peer leaf certificate and bind it to an allowed configured name.
pub fn verify_peer_certificate(
    leaf: &CertificateDer<'_>,
    usage: CertUsage,
    allowed_names: &[String],
) -> LocalResult<VerifiedPeer> {
    let info = inspect_certificate(leaf.as_ref())?;
    verify_certificate_info(&info, usage, allowed_names)
}

struct SecretKey {
    key: Zeroizing<PrivateKeyDer<'static>>,
}

impl SecretKey {
    fn from_pem(pem: &[u8]) -> Result<Self, IdentityError> {
        let key = Zeroizing::new(
            PrivateKeyDer::from_pem_slice(pem).map_err(|_| IdentityError::InvalidPem(KEY_FILE))?,
        );
        match &*key {
            PrivateKeyDer::Pkcs1(_) | PrivateKeyDer::Sec1(_) | PrivateKeyDer::Pkcs8(_) => {}
            _ => return Err(IdentityError::UnsupportedKey),
        }
        Ok(Self { key })
    }

    fn to_der(&self) -> PrivateKeyDer<'static> {
        self.key.clone_key()
    }
}

impl fmt::Debug for SecretKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SecretKey([redacted])")
    }
}

// The wrapped PrivateKeyDer implements zeroize::Zeroize using volatile writes;
// Zeroizing invokes it on drop. Copies handed to rustls are owned by rustls.
impl zeroize::ZeroizeOnDrop for SecretKey {}

/// Validated local identity loaded from an identity directory.
pub struct Identity {
    ca_certificates: Vec<CertificateDer<'static>>,
    certificate_chain: Vec<CertificateDer<'static>>,
    key: SecretKey,
    peer_names: Vec<String>,
    leaf: CertificateInfo,
}

impl fmt::Debug for Identity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Identity")
            .field("peer_names", &self.peer_names)
            .field("fingerprint", &self.leaf.fingerprint)
            .field("key", &"[redacted]")
            .finish()
    }
}

impl Identity {
    /// Load and validate an identity directory.
    ///
    /// Every path component is opened with `O_NOFOLLOW` and verified as a
    /// directory from descriptor metadata, starting from `/` for absolute
    /// paths or the current directory for relative paths, so a symlinked
    /// directory cannot be reached through trailing separators or `.`/`..`
    /// components. Each entry is opened relative to the
    /// validated directory descriptor with `O_NOFOLLOW`, validated using
    /// descriptor metadata, and read from the same descriptor. This closes
    /// path-swap and symlink TOCTOU windows between validation and reading.
    pub fn load(dir: impl AsRef<Path>) -> Result<Self, IdentityError> {
        let dir_file = open_identity_dir(dir.as_ref())?;

        let mut ca_bytes = Vec::new();
        read_identity_file_at(&dir_file, CA_FILE, false, &mut ca_bytes)?;
        let mut cert_bytes = Vec::new();
        read_identity_file_at(&dir_file, CERT_FILE, false, &mut cert_bytes)?;
        let mut key_bytes = Zeroizing::new(Vec::new());
        read_identity_file_at(&dir_file, KEY_FILE, true, &mut key_bytes)?;
        let mut peer_bytes = Vec::new();
        read_identity_file_at(&dir_file, PEER_NAME_FILE, false, &mut peer_bytes)?;

        let ca_certificates = CertificateDer::pem_slice_iter(&ca_bytes)
            .collect::<Result<Vec<_>, _>>()
            .map_err(|_| IdentityError::InvalidPem(CA_FILE))?
            .into_iter()
            .map(|cert| cert.into_owned())
            .collect::<Vec<_>>();
        if ca_certificates.is_empty() {
            return Err(IdentityError::InvalidPem(CA_FILE));
        }
        let mut cert_iter = CertificateDer::pem_slice_iter(&cert_bytes)
            .collect::<Result<Vec<_>, _>>()
            .map_err(|_| IdentityError::InvalidPem(CERT_FILE))?
            .into_iter();
        let leaf_der = cert_iter
            .next()
            .ok_or(IdentityError::InvalidPem(CERT_FILE))?
            .into_owned();
        let mut certificate_chain = vec![leaf_der.clone()];
        certificate_chain.extend(cert_iter.map(|cert| cert.into_owned()));
        let leaf = inspect_certificate(leaf_der.as_ref())?;
        if !leaf.currently_valid {
            return Err(IdentityError::Expired);
        }
        let key = SecretKey::from_pem(&key_bytes[..])?;
        let peer_names = parse_peer_names(&peer_bytes)?;

        Ok(Self {
            ca_certificates,
            certificate_chain,
            key,
            peer_names,
            leaf,
        })
    }

    /// Configured expected peer DNS SANs, lowercase.
    pub fn peer_names(&self) -> &[String] {
        &self.peer_names
    }

    /// Own leaf public-key fingerprint.
    pub fn fingerprint(&self) -> Fingerprint {
        self.leaf.fingerprint
    }

    /// Own leaf certificate metadata.
    pub fn leaf_info(&self) -> &CertificateInfo {
        &self.leaf
    }

    /// Own leaf certificate DER bytes.
    pub fn leaf_certificate(&self) -> &CertificateDer<'static> {
        &self.certificate_chain[0]
    }

    /// Expected listener name for a client identity.
    pub fn expected_server_name(&self) -> Result<&str, IdentityError> {
        if self.peer_names.len() == 1 {
            Ok(&self.peer_names[0])
        } else {
            Err(IdentityError::PeerNameNotSingle)
        }
    }

    pub(crate) fn ca_certificates(&self) -> &[CertificateDer<'static>] {
        &self.ca_certificates
    }

    pub(crate) fn certificate_chain(&self) -> Vec<CertificateDer<'static>> {
        self.certificate_chain.clone()
    }

    pub(crate) fn private_key(&self) -> PrivateKeyDer<'static> {
        self.key.to_der()
    }

    /// Validate that the own certificate is usable for the requested role.
    pub fn validate_for_usage(&self, usage: CertUsage) -> LocalResult<()> {
        if self.leaf.is_ca {
            return Err(LocalError::Identity(IdentityError::UnexpectedCa));
        }
        if !self.leaf.currently_valid {
            return Err(LocalError::Identity(IdentityError::Expired));
        }
        let ok = match usage {
            CertUsage::Server => self.leaf.server_auth,
            CertUsage::Client => self.leaf.client_auth,
        };
        if !ok {
            return Err(LocalError::Identity(IdentityError::WrongExtendedKeyUsage(
                usage.extension_name(),
            )));
        }
        if self.leaf.dns_sans.is_empty() {
            return Err(LocalError::Identity(IdentityError::MissingSan));
        }
        if self.peer_names.is_empty() {
            return Err(LocalError::Identity(IdentityError::NoPeerNames));
        }
        Ok(())
    }
}

/// Parse the bounded `peer-name` file (one DNS name per non-empty line).
pub fn parse_peer_names(bytes: &[u8]) -> Result<Vec<String>, IdentityError> {
    if bytes.is_empty() {
        return Err(IdentityError::NoPeerNames);
    }
    let text = std::str::from_utf8(bytes).map_err(|_| IdentityError::InvalidPeerNames)?;
    let mut names = Vec::new();
    for line in text.lines() {
        let line = line.trim_end_matches('\r');
        if line.is_empty() || line.trim() != line {
            return Err(IdentityError::InvalidPeerNames);
        }
        let name = validate_dns_name(line)?;
        if names.contains(&name) {
            return Err(IdentityError::InvalidPeerNames);
        }
        names.push(name);
        if names.len() > MAX_PEER_NAMES {
            return Err(IdentityError::TooManyPeerNames);
        }
    }
    if names.is_empty() {
        return Err(IdentityError::NoPeerNames);
    }
    Ok(names)
}

fn uid_matches(uid: u32, euid: u32) -> bool {
    uid == euid
}

fn check_owner(meta: &fs::Metadata, file: &'static str) -> Result<(), IdentityError> {
    let euid = nix::unistd::geteuid().as_raw();
    if !uid_matches(meta.uid(), euid) {
        return Err(IdentityError::UnsafeOwner(file));
    }
    Ok(())
}

fn classify_dir_open_error(errno: Errno) -> IdentityError {
    match errno {
        Errno::ELOOP => IdentityError::Symlink("identity directory"),
        Errno::ENOENT => IdentityError::Missing("identity directory"),
        Errno::ENOTDIR => IdentityError::NotDirectory,
        _ => IdentityError::ReadFailed("identity directory"),
    }
}

fn open_identity_dir_component(dir: &File, component: &Path) -> Result<File, IdentityError> {
    // O_DIRECTORY makes Linux report ENOTDIR for a final symlink before
    // O_NOFOLLOW can report ELOOP. Open without O_DIRECTORY so symlinked
    // components fail with ELOOP, then reject non-directories via metadata.
    let flags = OFlag::O_RDONLY
        | OFlag::O_NOFOLLOW
        | OFlag::O_CLOEXEC
        | OFlag::O_NONBLOCK
        | OFlag::O_NOCTTY;
    let fd =
        openat(dir.as_fd(), component, flags, Mode::empty()).map_err(classify_dir_open_error)?;
    let file = File::from(fd);
    let meta = file
        .metadata()
        .map_err(|_| IdentityError::ReadFailed("identity directory"))?;
    if !meta.is_dir() {
        return Err(IdentityError::NotDirectory);
    }
    Ok(file)
}

fn open_identity_dir(dir: &Path) -> Result<File, IdentityError> {
    let base_flags = OFlag::O_RDONLY | OFlag::O_DIRECTORY | OFlag::O_CLOEXEC;
    let mut components = dir.components().peekable();
    let mut current = match components.peek() {
        Some(Component::RootDir) => {
            components.next();
            let fd =
                open(Path::new("/"), base_flags, Mode::empty()).map_err(classify_dir_open_error)?;
            File::from(fd)
        }
        Some(_) => {
            let fd =
                open(Path::new("."), base_flags, Mode::empty()).map_err(classify_dir_open_error)?;
            File::from(fd)
        }
        None => return Err(IdentityError::Missing("identity directory")),
    };
    for component in components {
        match component {
            Component::CurDir => {}
            Component::Normal(part) => {
                current = open_identity_dir_component(&current, Path::new(part))?;
            }
            Component::ParentDir => {
                current = open_identity_dir_component(&current, Path::new(".."))?;
            }
            Component::RootDir => {
                let fd = open(Path::new("/"), base_flags, Mode::empty())
                    .map_err(classify_dir_open_error)?;
                current = File::from(fd);
            }
            Component::Prefix(_) => return Err(IdentityError::NotDirectory),
        }
    }
    let meta = current
        .metadata()
        .map_err(|_| IdentityError::ReadFailed("identity directory"))?;
    if !meta.is_dir() {
        return Err(IdentityError::NotDirectory);
    }
    check_owner(&meta, "identity directory")?;
    let dir_mode = meta.mode() & 0o7777;
    if dir_mode != IDENTITY_DIR_MODE {
        return Err(IdentityError::UnsafePermissions {
            file: "identity directory",
            mode: dir_mode,
        });
    }
    Ok(current)
}

fn open_identity_entry(dir: &File, name: &'static str) -> Result<File, IdentityError> {
    let flags = OFlag::O_RDONLY
        | OFlag::O_NOFOLLOW
        | OFlag::O_CLOEXEC
        | OFlag::O_NONBLOCK
        | OFlag::O_NOCTTY;
    let fd = openat(dir.as_fd(), name, flags, Mode::empty()).map_err(|errno| match errno {
        Errno::ELOOP => IdentityError::Symlink(name),
        Errno::ENOENT => IdentityError::Missing(name),
        Errno::ENOTDIR => IdentityError::NotRegularFile(name),
        _ => IdentityError::ReadFailed(name),
    })?;
    Ok(File::from(fd))
}

fn validate_identity_metadata(
    meta: &fs::Metadata,
    name: &'static str,
    is_key: bool,
) -> Result<(), IdentityError> {
    if meta.file_type().is_symlink() {
        return Err(IdentityError::Symlink(name));
    }
    if !meta.is_file() {
        return Err(IdentityError::NotRegularFile(name));
    }
    check_owner(meta, name)?;
    if meta.len() > MAX_IDENTITY_FILE_BYTES {
        return Err(IdentityError::FileTooLarge(name));
    }
    let mode = meta.mode() & 0o7777;
    if is_key {
        if mode != PRIVATE_KEY_MODE {
            return Err(IdentityError::UnsafePermissions { file: name, mode });
        }
    } else if mode & 0o7000 != 0 || mode & 0o022 != 0 || mode & 0o111 != 0 {
        return Err(IdentityError::UnsafePermissions { file: name, mode });
    }
    Ok(())
}

fn read_identity_file_at_with<F: FnOnce()>(
    dir: &File,
    name: &'static str,
    is_key: bool,
    out: &mut Vec<u8>,
    after_validate: F,
) -> Result<(), IdentityError> {
    let file = open_identity_entry(dir, name)?;
    let meta = file
        .metadata()
        .map_err(|_| IdentityError::ReadFailed(name))?;
    validate_identity_metadata(&meta, name, is_key)?;
    after_validate();
    out.clear();
    let mut limited = (&file).take(MAX_IDENTITY_FILE_BYTES + 1);
    limited
        .read_to_end(out)
        .map_err(|_| IdentityError::ReadFailed(name))?;
    if out.len() as u64 > MAX_IDENTITY_FILE_BYTES {
        return Err(IdentityError::FileTooLarge(name));
    }
    Ok(())
}

fn read_identity_file_at(
    dir: &File,
    name: &'static str,
    is_key: bool,
    out: &mut Vec<u8>,
) -> Result<(), IdentityError> {
    read_identity_file_at_with(dir, name, is_key, out, || {})
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ownership_comparison_rejects_foreign_uid() {
        assert!(uid_matches(1000, 1000));
        assert!(!uid_matches(1000, 0));
        assert!(!uid_matches(0, 1000));
    }

    #[test]
    fn secret_key_and_pem_buffers_use_zeroizing_wrappers() {
        fn assert_zeroize_on_drop<T: zeroize::ZeroizeOnDrop>() {}
        assert_zeroize_on_drop::<SecretKey>();
        assert_zeroize_on_drop::<Zeroizing<Vec<u8>>>();
        let mut pem = Zeroizing::new(b"secret-key-material".to_vec());
        zeroize::Zeroize::zeroize(&mut pem[..]);
        assert!(pem.iter().all(|byte| *byte == 0));
    }

    #[test]
    fn descriptor_read_keeps_validated_inode_across_path_swap() {
        use std::os::unix::fs::{PermissionsExt, symlink};
        use std::sync::atomic::{AtomicU64, Ordering};

        static NEXT: AtomicU64 = AtomicU64::new(0);
        let root = std::env::temp_dir().join(format!(
            "mxcat-identity-descriptor-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&root).expect("create temp dir");
        fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).expect("chmod temp dir");
        let original = b"ORIGINAL VALIDATED KEY MATERIAL";
        let key_path = root.join(KEY_FILE);
        fs::write(&key_path, original).expect("write key");
        fs::set_permissions(&key_path, fs::Permissions::from_mode(0o600)).expect("chmod key");
        let swapped_target = root.join("swapped-secret.pem");
        fs::write(&swapped_target, b"SWAPPED SECRET MUST NOT BE READ").expect("write target");
        fs::set_permissions(&swapped_target, fs::Permissions::from_mode(0o600))
            .expect("chmod target");

        let dir = open_identity_dir(&root).expect("open identity dir");
        let mut out = zeroize::Zeroizing::new(Vec::new());
        read_identity_file_at_with(&dir, KEY_FILE, true, &mut out, || {
            fs::remove_file(&key_path).expect("remove original");
            symlink(&swapped_target, &key_path).expect("swap to symlink");
        })
        .expect("read original opened descriptor");
        assert_eq!(&out[..], original);
        assert!(!out.windows(7).any(|window| window == b"SWAPPED"));
        // A subsequent open must reject the swapped symlink itself.
        let mut after = Vec::new();
        assert_eq!(
            read_identity_file_at(&dir, KEY_FILE, true, &mut after),
            Err(IdentityError::Symlink(KEY_FILE))
        );
        fs::remove_dir_all(&root).expect("cleanup temp dir");
    }

    #[cfg(unix)]
    #[test]
    fn load_rejects_fifo_entry_promptly() {
        use nix::unistd::mkfifo;
        use std::os::unix::fs::PermissionsExt;
        use std::sync::atomic::{AtomicU64, Ordering};
        use std::time::Instant;

        static NEXT: AtomicU64 = AtomicU64::new(0);
        let root = std::env::temp_dir().join(format!(
            "mxcat-identity-fifo-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&root).expect("create temp dir");
        fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).expect("chmod temp dir");
        mkfifo(&root.join(CA_FILE), Mode::from_bits_truncate(0o600)).expect("create fifo");

        let started = Instant::now();
        assert!(matches!(
            Identity::load(&root),
            Err(IdentityError::NotRegularFile(CA_FILE))
        ));
        assert!(started.elapsed() < std::time::Duration::from_secs(2));
        fs::remove_dir_all(&root).expect("cleanup temp dir");
    }

    #[test]
    fn dns_name_validation_normalizes_and_rejects_bad_names() {
        assert_eq!(
            validate_dns_name("Listener.Mxcat.Test").unwrap(),
            "listener.mxcat.test"
        );
        assert_eq!(
            validate_dns_name("listener.mxcat.test.").unwrap(),
            "listener.mxcat.test"
        );
        for bad in [
            "",
            "*.mxcat.test",
            "-bad.test",
            "bad-.test",
            "127.0.0.1",
            "a..b",
            "a.mxcat.test..",
            ".",
            "a b",
        ] {
            assert!(validate_dns_name(bad).is_err(), "{bad:?}");
        }
    }
}
