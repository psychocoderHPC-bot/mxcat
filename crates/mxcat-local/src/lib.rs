// SPDX-FileCopyrightText: 2026 mxcat contributors
// SPDX-License-Identifier: MPL-2.0

//! Feature-gated local signaling transport for direct authenticated mxcat
//! signaling.
//!
//! The crate implements identity directory validation, mutual TLS with ALPN
//! `mxcat-signal/1`, a bounded length-prefixed UTF-8 JSON envelope protocol,
//! direct listener/client state with bounded retry, and an optional mDNS
//! discovery adapter behind the `mdns` feature, which is supported only on
//! Linux. It never carries application bytes and never writes private keys to
//! errors or `Debug` output.

#![forbid(unsafe_code)]

#[cfg(not(unix))]
compile_error!("mxcat-local requires a Unix platform (Linux or Android)");

// Android cross-checks enable all features but disable the Linux-only mDNS
// adapter, so only reject the feature on other non-Linux targets.
#[cfg(all(feature = "mdns", not(any(target_os = "linux", target_os = "android"))))]
compile_error!("mxcat-local's `mdns` feature is supported only on Linux");

pub mod channel;
pub mod direct;
pub mod endpoint;
pub mod envelope;
pub mod error;
pub mod frame;
pub mod identity;
pub mod tls;

#[cfg(all(feature = "mdns", target_os = "linux"))]
pub mod mdns;

pub use channel::SignalChannel;
pub use direct::{
    DEFAULT_BUSY_RETRY_MS, DEFAULT_HANDSHAKE_LIMIT_MS, DEFAULT_HEARTBEAT_MS,
    DEFAULT_LEASE_TIMEOUT_MS, DEFAULT_MAX_PENDING_HANDSHAKES, DEFAULT_MAX_SESSIONS,
    DEFAULT_MULTI_MAX_CLIENTS, DIRECT_RETRY_INITIAL, DIRECT_RETRY_MAX, DirectBackoff, DirectClient,
    DirectListener, DiscoveryOffer, GrantTiming, ListenerConfig, ListenerStatus, ServiceConfig,
    Session, is_transient_transport_error,
};
pub use endpoint::{
    InterfaceError, InterfaceIpv4Prefix, interface_ipv4, interface_ipv4_prefix,
    interface_loopback_ipv4_for_tests, interface_loopback_ipv4_prefix_for_tests,
    ipv4_netmask_prefix_len, ipv4_network, is_permitted_local_ip, is_private_ipv4,
    validate_bind_endpoint, validate_peer_endpoint,
};
pub use envelope::{
    Envelope, EnvelopeKind, EnvelopeRole, IceTracker, LocalAuthMethod, fresh_attempt_id,
    fresh_instance_id, fresh_message_id, fresh_request_id, fresh_session_id,
};
pub use error::{FrameError, IdentityError, LocalError, LocalResult};
pub use frame::{
    LENGTH_PREFIX_BYTES, MAX_LOGICAL_MESSAGE_BYTES, MAX_SIGNAL_FRAME_BYTES, decode_envelope,
    encode_envelope, read_frame, write_frame,
};
pub use identity::{
    CA_FILE, CERT_FILE, CertUsage, CertificateInfo, Fingerprint, IDENTITY_DIR_MODE, Identity,
    KEY_FILE, MAX_IDENTITY_FILE_BYTES, MAX_PEER_NAMES, PEER_NAME_FILE, PRIVATE_KEY_MODE,
    VerifiedPeer, inspect_certificate, parse_peer_names, verify_certificate_info,
    verify_peer_certificate,
};
pub use tls::{SIGNAL_ALPN, TLS_HANDSHAKE_TIMEOUT};
