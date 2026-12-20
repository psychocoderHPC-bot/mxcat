// SPDX-FileCopyrightText: 2026 mxcat contributors
// SPDX-License-Identifier: MPL-2.0

//! Safe, bounded error types for local signaling.
//!
//! No variant stores private key material, PEM text or raw peer payloads.

use std::io::ErrorKind;

use mxcat_protocol::{ProtocolError, RefusalReason};

/// Identity directory validation failure.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum IdentityError {
    /// A path in the identity directory is a symlink.
    #[error("{0} must not be a symlink")]
    Symlink(&'static str),
    /// The identity directory path is not a directory.
    #[error("identity directory is not a directory")]
    NotDirectory,
    /// A required or supported entry is not a regular file.
    #[error("{0} is not a regular file")]
    NotRegularFile(&'static str),
    /// A required file is missing.
    #[error("missing required file: {0}")]
    Missing(&'static str),
    /// File or directory permissions are unsafe.
    #[error("{file} has unsafe permissions {mode:#o}")]
    UnsafePermissions {
        /// File or directory name.
        file: &'static str,
        /// Observed permission bits.
        mode: u32,
    },
    /// File or directory owner is not the effective user.
    #[error("{0} is owned by a different user")]
    UnsafeOwner(&'static str),
    /// Reading an identity file failed.
    #[error("failed to read {0}")]
    ReadFailed(&'static str),
    /// A file exceeds the bounded identity file size.
    #[error("{0} exceeds the identity file size limit")]
    FileTooLarge(&'static str),
    /// Peer-name file is malformed, empty or too long.
    #[error("invalid peer-name file")]
    InvalidPeerNames,
    /// PEM parsing failed for an identity file.
    #[error("invalid PEM in {0}")]
    InvalidPem(&'static str),
    /// X.509 certificate parsing failed.
    #[error("invalid certificate in {0}")]
    InvalidCertificate(&'static str),
    /// Certificate is expired.
    #[error("certificate is expired")]
    Expired,
    /// Certificate is not yet valid.
    #[error("certificate is not yet valid")]
    NotYetValid,
    /// Certificate lacks the required extended key usage.
    #[error("certificate lacks required {0} extended key usage")]
    WrongExtendedKeyUsage(&'static str),
    /// Certificate is a CA certificate where a leaf is required.
    #[error("leaf certificate must not be a CA")]
    UnexpectedCa,
    /// Certificate has no DNS subject alternative name.
    #[error("certificate has no DNS subject alternative name")]
    MissingSan,
    /// Peer certificate SAN is not the configured expected name.
    #[error("peer certificate SAN does not match configured peer name")]
    SanMismatch,
    /// Expected server name file must contain exactly one name.
    #[error("client identity peer-name must contain exactly one listener name")]
    PeerNameNotSingle,
    /// No expected peer names are configured.
    #[error("peer-name file is empty")]
    NoPeerNames,
    /// Too many peer names are configured.
    #[error("too many peer names configured")]
    TooManyPeerNames,
    /// Private key format is unsupported.
    #[error("unsupported private key format")]
    UnsupportedKey,
}

/// Length-prefixed frame failure.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum FrameError {
    /// Declared frame length exceeds the absolute frame ceiling.
    #[error("frame length {len} exceeds limit {max}")]
    TooLarge {
        /// Declared length.
        len: usize,
        /// Maximum accepted length.
        max: usize,
    },
    /// Zero-length frame is invalid.
    #[error("zero-length frame is invalid")]
    ZeroLength,
    /// Peer closed the stream before a complete frame arrived.
    #[error("truncated frame")]
    UnexpectedEof,
    /// Frame bytes are not valid UTF-8.
    #[error("frame is not valid UTF-8")]
    InvalidUtf8,
    /// Stream I/O failed.
    #[error("frame I/O error: {0:?}")]
    Io(ErrorKind),
}

/// Top-level local transport error.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum LocalError {
    /// Identity directory validation failed.
    #[error(transparent)]
    Identity(#[from] IdentityError),
    /// Frame encoding or decoding failed.
    #[error(transparent)]
    Frame(FrameError),
    /// Envelope validation failed.
    #[error(transparent)]
    Protocol(#[from] ProtocolError),
    /// TLS configuration or handshake failed.
    #[error("TLS failure: {0}")]
    Tls(String),
    /// A bounded operation timed out.
    #[error("operation timed out: {0}")]
    Timeout(&'static str),
    /// Outbound TCP connect failed.
    #[error("connect error: {0:?}")]
    Connect(ErrorKind),
    /// Peer closed the connection.
    #[error("connection closed")]
    ConnectionClosed,
    /// Listener pending-handshake cap is full.
    #[error("pending handshake limit reached")]
    PendingHandshakeLimit,
    /// Listener session capacity cap is full.
    #[error("session capacity limit reached")]
    SessionLimit,
    /// Requested service is not registered by this listener.
    #[error("no such service")]
    NoSuchService,
    /// Listener generation does not match the current listener.
    #[error("stale listener generation")]
    StaleInstance,
    /// Exclusive service is busy.
    #[error("service busy; retry after {retry_after_ms} ms")]
    Busy {
        /// Server-provided retry delay.
        retry_after_ms: u64,
    },
    /// Listener refused the request with a stable reason.
    #[error("request refused: {reason:?}")]
    Refused {
        /// Stable refusal reason.
        reason: RefusalReason,
        /// Optional retry delay.
        retry_after_ms: Option<u64>,
    },
    /// Peer certificate is not acceptable.
    #[error("peer authentication failed: {0}")]
    PeerRejected(&'static str),
    /// Verified peer fingerprint has been revoked.
    #[error("peer fingerprint revoked")]
    Revoked,
    /// Peer sent an envelope not allowed in the current state or role.
    #[error("unexpected envelope: {0}")]
    UnexpectedEnvelope(&'static str),
    /// OS or application identity rejected the endpoint address.
    #[error("endpoint rejected: {0}")]
    EndpointRejected(&'static str),
    /// Two or more trusted listeners matched.
    #[error("AMBIGUOUS: multiple trusted listeners matched")]
    Ambiguous,
    /// No trusted listener matched.
    #[error("no trusted listener matched")]
    NoTrustedListener,
    /// Randomness source failed.
    #[error("system randomness failed")]
    Randomness,
    /// Listener was shut down.
    #[error("listener shut down")]
    Shutdown,
    /// Interface or mDNS discovery failure with safe diagnostic text.
    #[error("mDNS error: {0}")]
    Mdns(String),
}

/// Convenience result alias.
pub type LocalResult<T> = Result<T, LocalError>;

fn is_connection_closed_kind(kind: ErrorKind) -> bool {
    matches!(
        kind,
        ErrorKind::UnexpectedEof | ErrorKind::ConnectionReset | ErrorKind::BrokenPipe
    )
}

impl From<std::io::Error> for LocalError {
    fn from(value: std::io::Error) -> Self {
        let kind = value.kind();
        if is_connection_closed_kind(kind) {
            Self::ConnectionClosed
        } else {
            Self::Frame(FrameError::Io(kind))
        }
    }
}

impl From<FrameError> for LocalError {
    fn from(value: FrameError) -> Self {
        match value {
            FrameError::UnexpectedEof => Self::ConnectionClosed,
            FrameError::Io(kind) if is_connection_closed_kind(kind) => Self::ConnectionClosed,
            other => Self::Frame(other),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn connection_close_io_kinds_map_to_connection_closed() {
        for kind in [
            ErrorKind::UnexpectedEof,
            ErrorKind::ConnectionReset,
            ErrorKind::BrokenPipe,
        ] {
            assert_eq!(
                LocalError::from(std::io::Error::from(kind)),
                LocalError::ConnectionClosed
            );
            assert_eq!(
                LocalError::from(FrameError::Io(kind)),
                LocalError::ConnectionClosed
            );
        }
        assert_eq!(
            LocalError::from(FrameError::UnexpectedEof),
            LocalError::ConnectionClosed
        );
    }

    #[test]
    fn frame_corruption_stays_a_frame_error() {
        assert_eq!(
            LocalError::from(std::io::Error::from(ErrorKind::InvalidData)),
            LocalError::Frame(FrameError::Io(ErrorKind::InvalidData))
        );
        assert_eq!(
            LocalError::from(FrameError::InvalidUtf8),
            LocalError::Frame(FrameError::InvalidUtf8)
        );
        assert_eq!(
            LocalError::from(FrameError::ZeroLength),
            LocalError::Frame(FrameError::ZeroLength)
        );
        assert_eq!(
            LocalError::from(FrameError::TooLarge { len: 9, max: 8 }),
            LocalError::Frame(FrameError::TooLarge { len: 9, max: 8 })
        );
    }
}
