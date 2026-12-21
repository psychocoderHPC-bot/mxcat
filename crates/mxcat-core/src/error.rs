// SPDX-FileCopyrightText: 2026 mxcat contributors
// SPDX-License-Identifier: MPL-2.0

//! Stable core error codes, process exit statuses and recovery metadata.
//!
//! The CLI maps [`CoreError::exit_status`] directly onto the process exit
//! status defined by the design. The stable [`ErrorCode::as_str`] value is
//! suitable for local diagnostics and JSON error events; it never carries
//! credentials, endpoints or peer payloads.

use std::fmt;

/// Process exit status contract from the design's output section.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum ExitStatus {
    /// Clean stop.
    Success = 0,
    /// Invalid command-line input or job specification.
    InvalidInput = 2,
    /// Login or trust is required before the operation can proceed.
    LoginOrTrustRequired = 3,
    /// No live matching response was received.
    NoResponse = 4,
    /// Several live owners match and selection is ambiguous.
    Ambiguous = 5,
    /// Service is busy or the queue deadline elapsed.
    Busy = 6,
    /// Negotiation, ICE or general network failure.
    NegotiationOrNetwork = 7,
    /// Local TCP socket or bind failure.
    LocalSocket = 8,
    /// Daemon or storage failure.
    DaemonOrStorage = 9,
    /// Session authorization denied or unsupported.
    AuthorizationDenied = 10,
    /// Foreground command interrupted by the user.
    Interrupted = 130,
}

impl ExitStatus {
    /// Every defined exit status in numeric order.
    pub const ALL: [Self; 11] = [
        Self::Success,
        Self::InvalidInput,
        Self::LoginOrTrustRequired,
        Self::NoResponse,
        Self::Ambiguous,
        Self::Busy,
        Self::NegotiationOrNetwork,
        Self::LocalSocket,
        Self::DaemonOrStorage,
        Self::AuthorizationDenied,
        Self::Interrupted,
    ];

    /// Numeric process exit status.
    pub const fn code(self) -> u8 {
        self as u8
    }

    /// Map a numeric status back onto the contract.
    pub const fn from_code(code: u8) -> Option<Self> {
        match code {
            0 => Some(Self::Success),
            2 => Some(Self::InvalidInput),
            3 => Some(Self::LoginOrTrustRequired),
            4 => Some(Self::NoResponse),
            5 => Some(Self::Ambiguous),
            6 => Some(Self::Busy),
            7 => Some(Self::NegotiationOrNetwork),
            8 => Some(Self::LocalSocket),
            9 => Some(Self::DaemonOrStorage),
            10 => Some(Self::AuthorizationDenied),
            130 => Some(Self::Interrupted),
            _ => None,
        }
    }
}

/// Stable, machine-readable core error code.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ErrorCode {
    /// Invalid specification, configuration or value.
    InvalidSpec,
    /// Matrix login is required.
    LoginRequired,
    /// Explicit peer trust approval is required.
    TrustRequired,
    /// No live matching response arrived.
    NoResponse,
    /// Several peers or jobs match.
    Ambiguous,
    /// Service is busy or the wait budget elapsed.
    Busy,
    /// WebRTC negotiation or handshake failed.
    NegotiationFailed,
    /// General network failure.
    NetworkFailure,
    /// No permitted or reachable ICE path exists.
    NoIcePath,
    /// Local socket creation, bind or I/O failure.
    LocalSocketFailure,
    /// Background daemon failure.
    DaemonFailure,
    /// State storage failure.
    StorageFailure,
    /// Session authorization was denied.
    AuthDenied,
    /// Required authorization method or feature is unsupported.
    AuthUnsupported,
    /// Local signaling policy cannot be enforced or is unsupported.
    LocalPolicyUnsupported,
    /// A local end-to-end session requires an ICE interface selector.
    IceInterfaceRequired,
    /// Foreground operation interrupted.
    Interrupted,
}

impl ErrorCode {
    /// Stable uppercase code string.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::InvalidSpec => "INVALID_SPEC",
            Self::LoginRequired => "LOGIN_REQUIRED",
            Self::TrustRequired => "TRUST_REQUIRED",
            Self::NoResponse => "NO_RESPONSE",
            Self::Ambiguous => "AMBIGUOUS",
            Self::Busy => "BUSY",
            Self::NegotiationFailed => "NEGOTIATION_FAILED",
            Self::NetworkFailure => "NETWORK_FAILURE",
            Self::NoIcePath => "NO_ICE_PATH",
            Self::LocalSocketFailure => "LOCAL_SOCKET_FAILURE",
            Self::DaemonFailure => "DAEMON_FAILURE",
            Self::StorageFailure => "STORAGE_FAILURE",
            Self::AuthDenied => "AUTH_DENIED",
            Self::AuthUnsupported => "AUTH_UNSUPPORTED",
            Self::LocalPolicyUnsupported => "LOCAL_POLICY_UNSUPPORTED",
            Self::IceInterfaceRequired => "ICE_INTERFACE_REQUIRED",
            Self::Interrupted => "INTERRUPTED",
        }
    }

    /// Exit status this code maps to.
    pub const fn exit_status(self) -> ExitStatus {
        match self {
            Self::InvalidSpec => ExitStatus::InvalidInput,
            Self::LoginRequired | Self::TrustRequired => ExitStatus::LoginOrTrustRequired,
            Self::NoResponse => ExitStatus::NoResponse,
            Self::Ambiguous => ExitStatus::Ambiguous,
            Self::Busy => ExitStatus::Busy,
            Self::NegotiationFailed | Self::NetworkFailure | Self::NoIcePath => {
                ExitStatus::NegotiationOrNetwork
            }
            Self::LocalSocketFailure => ExitStatus::LocalSocket,
            Self::DaemonFailure | Self::StorageFailure => ExitStatus::DaemonOrStorage,
            Self::AuthDenied | Self::AuthUnsupported | Self::LocalPolicyUnsupported => {
                ExitStatus::AuthorizationDenied
            }
            Self::IceInterfaceRequired => ExitStatus::InvalidInput,
            Self::Interrupted => ExitStatus::Interrupted,
        }
    }

    /// Concrete default recovery metadata for this code.
    pub const fn default_recovery(self) -> RecoveryAction {
        match self {
            Self::InvalidSpec => RecoveryAction {
                action: "Correct the invalid option or value and retry.",
                retryable: false,
            },
            Self::LoginRequired => RecoveryAction {
                action: "Run `mxcat login` and complete device verification.",
                retryable: false,
            },
            Self::TrustRequired => RecoveryAction {
                action: "Verify and explicitly approve the peer with `mxcat trust --device ID`.",
                retryable: false,
            },
            Self::NoResponse => RecoveryAction {
                action: "Check that the peer is online, trusted and reachable, then retry.",
                retryable: true,
            },
            Self::Ambiguous => RecoveryAction {
                action: "Select exactly one owner with `--device ID` and retry.",
                retryable: false,
            },
            Self::Busy => RecoveryAction {
                action: "Wait for the current session to release or retry within the wait budget.",
                retryable: true,
            },
            Self::NegotiationFailed => RecoveryAction {
                action: "Retry the connection and inspect network diagnostics.",
                retryable: true,
            },
            Self::NetworkFailure => RecoveryAction {
                action: "Check network connectivity and retry.",
                retryable: true,
            },
            Self::NoIcePath => RecoveryAction {
                action: "Configure a reachable STUN or Matrix TURN path and retry.",
                retryable: true,
            },
            Self::LocalSocketFailure => RecoveryAction {
                action: "Choose an available local address and port, then retry.",
                retryable: false,
            },
            Self::DaemonFailure => RecoveryAction {
                action: "Restart the mxcat daemon and retry.",
                retryable: true,
            },
            Self::StorageFailure => RecoveryAction {
                action: "Check state directory permissions and storage health, then retry.",
                retryable: true,
            },
            Self::AuthDenied => RecoveryAction {
                action: "Do not retry; review peer approval and listener policy.",
                retryable: false,
            },
            Self::AuthUnsupported => RecoveryAction {
                action: "Rebuild mxcat with the `totp-v1` Cargo feature for TOTP, or use Matrix signaling; local signaling only supports `local-mtls-v1` and never weakens required TOTP.",
                retryable: false,
            },
            Self::LocalPolicyUnsupported => RecoveryAction {
                action: "Use a supported local policy; local modes reject Matrix STUN/TURN and Matrix authorization policy.",
                retryable: false,
            },
            Self::IceInterfaceRequired => RecoveryAction {
                action: "Pass --ice-interface IFNAME for a local end-to-end session.",
                retryable: false,
            },
            Self::Interrupted => RecoveryAction {
                action: "Review job status and retry if needed.",
                retryable: true,
            },
        }
    }
}

/// Actionable recovery metadata attached to every error.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RecoveryAction {
    /// Human-readable concrete recovery step.
    pub action: &'static str,
    /// Whether retrying the same operation unchanged may succeed.
    pub retryable: bool,
}

/// Core error with a stable code, optional detail and recovery metadata.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CoreError {
    code: ErrorCode,
    detail: Option<String>,
    recovery: RecoveryAction,
}

/// Result alias used throughout `mxcat-core`.
pub type CoreResult<T> = Result<T, CoreError>;

impl CoreError {
    /// Create an error with a detail string and the code's default recovery.
    pub fn new(code: ErrorCode, detail: impl Into<String>) -> Self {
        Self {
            code,
            detail: Some(detail.into()),
            recovery: code.default_recovery(),
        }
    }

    /// Create an error without additional detail.
    pub fn from_code(code: ErrorCode) -> Self {
        Self {
            code,
            detail: None,
            recovery: code.default_recovery(),
        }
    }

    /// Replace the recovery metadata.
    pub fn with_recovery(mut self, recovery: RecoveryAction) -> Self {
        self.recovery = recovery;
        self
    }

    /// Stable error code.
    pub const fn code(&self) -> ErrorCode {
        self.code
    }

    /// Stable uppercase code string.
    pub const fn code_str(&self) -> &'static str {
        self.code.as_str()
    }

    /// Process exit status derived from the stable code.
    pub const fn exit_status(&self) -> ExitStatus {
        self.code.exit_status()
    }

    /// Numeric process exit status.
    pub const fn exit_code(&self) -> u8 {
        self.exit_status().code()
    }

    /// Recovery metadata.
    pub const fn recovery(&self) -> &RecoveryAction {
        &self.recovery
    }

    /// Optional human-readable detail.
    pub fn detail(&self) -> Option<&str> {
        self.detail.as_deref()
    }

    /// Whether the operation may succeed when retried unchanged.
    pub const fn is_retryable(&self) -> bool {
        self.recovery.retryable
    }

    /// Invalid specification error.
    pub fn invalid_spec(detail: impl Into<String>) -> Self {
        Self::new(ErrorCode::InvalidSpec, detail)
    }

    /// Authorization denied error.
    pub fn auth_denied(detail: impl Into<String>) -> Self {
        Self::new(ErrorCode::AuthDenied, detail)
    }

    /// Unsupported authorization method or reserved feature.
    pub fn auth_unsupported(detail: impl Into<String>) -> Self {
        Self::new(ErrorCode::AuthUnsupported, detail)
    }

    /// Local signaling policy cannot be enforced or is unsupported.
    pub fn local_policy_unsupported(detail: impl Into<String>) -> Self {
        Self::new(ErrorCode::LocalPolicyUnsupported, detail)
    }

    /// Local full-session start requires an ICE interface selector.
    pub fn ice_interface_required(detail: impl Into<String>) -> Self {
        Self::new(ErrorCode::IceInterfaceRequired, detail)
    }

    /// Local discovery found several trusted matching listeners.
    pub fn local_ambiguous(detail: impl Into<String>) -> Self {
        Self::new(ErrorCode::Ambiguous, detail).with_recovery(RecoveryAction {
            action: "Select a known endpoint with explicit direct signaling mode.",
            retryable: false,
        })
    }

    /// Local discovery or startup deadline elapsed without a trusted peer.
    pub fn local_discovery_timeout(detail: impl Into<String>) -> Self {
        Self::new(ErrorCode::NoResponse, detail).with_recovery(RecoveryAction {
            action: "Check the listener endpoint, interface and startup timeout, then retry.",
            retryable: true,
        })
    }
}

impl fmt::Display for CoreError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.detail {
            Some(detail) => write!(f, "{}: {detail}", self.code.as_str()),
            None => f.write_str(self.code.as_str()),
        }
    }
}

impl std::error::Error for CoreError {}
