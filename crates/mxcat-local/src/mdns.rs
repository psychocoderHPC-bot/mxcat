// SPDX-FileCopyrightText: 2026 mxcat contributors
// SPDX-License-Identifier: MPL-2.0

//! Linux mDNS/DNS-SD discovery adapter over authenticated direct signaling.
//!
//! Advertisements use `_mxcat._tcp.local.`, a unique random instance label and
//! `.local.` host name, the actual signaling port and a minimal TXT record
//! containing only `v=1`. Service names are never placed in announcements;
//! browsers authenticate each candidate over mutual TLS and query the exact
//! service name only after authentication.

use std::collections::{HashMap, HashSet, VecDeque};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use mdns_sd::{DaemonStatus, IfKind, ResolvedService, ServiceDaemon, ServiceEvent, ServiceInfo};
use tokio::sync::Semaphore;
use tokio::task::JoinSet;
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;

use mxcat_protocol::{InstanceId, Port, ServiceName};

use crate::direct::{DirectClient, DiscoveryOffer, probe_offer};
use crate::endpoint::{InterfaceError, interface_ipv4, interface_ipv4_prefix, is_private_ipv4};
use crate::error::LocalError;
use crate::identity::{Fingerprint, VerifiedPeer};

/// DNS-SD service type for local mxcat signaling discovery.
pub const SERVICE_TYPE: &str = "_mxcat._tcp.local.";
/// Minimal TXT version key.
pub const TXT_VERSION_KEY: &str = "v";
/// Minimal TXT version value.
pub const TXT_VERSION_VALUE: &str = "1";
/// Maximum resolved endpoint candidates collected per discovery.
pub const MAX_MDNS_CANDIDATES: usize = 32;
/// Maximum concurrent TLS/auth probes for candidate endpoints.
pub const MAX_CONCURRENT_MDNS_PROBES: usize = 4;

/// mDNS adapter error with diagnostic guidance.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum MdnsError {
    /// Interface selection or lookup failed.
    #[error("mDNS interface error: {0}")]
    Interface(#[from] InterfaceError),
    /// Daemon or socket startup failed.
    #[error("mDNS unavailable: {0}")]
    Unavailable(&'static str),
    /// Interface scope or socket sharing could not be guaranteed, with
    /// Avahi/bind/join diagnostic detail.
    #[error("mDNS scope unavailable ({0}); use explicit direct signaling mode with --peer IP:PORT")]
    ScopeUnavailable(String),
    /// A resolved announcement had invalid TXT, port or address metadata.
    #[error("invalid mDNS announcement metadata")]
    InvalidMetadata,
    /// Candidate limit exceeded.
    #[error("mDNS candidate limit exceeded")]
    CandidateLimitExceeded,
    /// No trusted listener matched.
    #[error("no trusted listener matched")]
    NoTrustedListener,
    /// More than one trusted listener matched.
    #[error("AMBIGUOUS: multiple trusted listeners matched; use explicit direct mode")]
    Ambiguous,
    /// Configured subnet does not contain the selected interface IPv4 address.
    #[error("configured mDNS subnet does not contain selected interface IPv4 address")]
    SubnetMismatch,
    /// Discovery was cancelled.
    #[error("mDNS discovery cancelled")]
    Cancelled,
    /// Local transport/configuration error.
    #[error(transparent)]
    Local(#[from] LocalError),
}

/// Diagnostic snapshot for mDNS scope and Avahi coexistence.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MdnsStatus {
    /// Selected interface name.
    pub interface: String,
    /// Selected interface IPv4 address.
    pub interface_ipv4: Ipv4Addr,
    /// Whether an Avahi daemon pid file is present (never modified).
    pub avahi_detected: bool,
    /// Whether the IPv4 multicast socket is bound.
    pub ipv4_socket_bound: bool,
    /// Whether the IPv6 multicast socket is bound.
    pub ipv6_socket_bound: bool,
    /// IPv4 socket bind error, if any.
    pub ipv4_bind_error: Option<String>,
    /// IPv6 socket bind error, if any.
    pub ipv6_bind_error: Option<String>,
    /// Whether the selected interface is listed as enabled.
    pub interface_enabled: bool,
    /// Whether IPv4 multicast group membership joined on the interface.
    pub ipv4_joined: Option<bool>,
    /// IPv4 join error, if any.
    pub join_error: Option<String>,
    /// Whether the selected interface scope is usable.
    pub scoped_ok: bool,
    /// Whether the daemon interface membership includes the selected IPv4.
    pub ipv4_membership_matches: bool,
    /// Explicit direct-mode suggestion when scope is unavailable.
    pub direct_mode_suggestion: Option<&'static str>,
}

impl MdnsStatus {
    /// Human-readable scope diagnostics including Avahi detection, socket
    /// bind errors, interface enablement and multicast join state.
    pub fn diagnostic(&self) -> String {
        let joined = match self.ipv4_joined {
            Some(true) => "true",
            Some(false) => "false",
            None => "unknown",
        };
        format!(
            "interface={} ipv4={} avahi_detected={} ipv4_socket_bound={} ipv6_socket_bound={} ipv4_bind_error={} ipv6_bind_error={} interface_enabled={} ipv4_joined={} ipv4_membership_matches={} join_error={}",
            self.interface,
            self.interface_ipv4,
            self.avahi_detected,
            self.ipv4_socket_bound,
            self.ipv6_socket_bound,
            self.ipv4_bind_error.as_deref().unwrap_or("none"),
            self.ipv6_bind_error.as_deref().unwrap_or("none"),
            self.interface_enabled,
            joined,
            self.ipv4_membership_matches,
            self.join_error.as_deref().unwrap_or("none"),
        )
    }

    /// Convert a failed scope check into a detailed diagnostic error.
    pub fn scope_error(&self) -> MdnsError {
        let avahi = if self.avahi_detected {
            "; Avahi pid file detected, coexistence is unverified"
        } else {
            ""
        };
        MdnsError::ScopeUnavailable(format!("{}{}", self.diagnostic(), avahi))
    }
}

/// Unescaped DNS-SD announcement fixture.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MdnsAnnouncement {
    /// Service instance fullname.
    pub fullname: String,
    /// Service host name.
    pub hostname: String,
    /// SRV port.
    pub port: u16,
    /// TXT `v` property value.
    pub txt_version: Option<String>,
    /// Advertised IPv4 addresses.
    pub addresses: Vec<Ipv4Addr>,
}

impl MdnsAnnouncement {
    /// Convert a resolved DNS-SD service to the untrusted announcement fixture.
    pub fn from_resolved(resolved: &ResolvedService) -> Self {
        let mut addresses = resolved.get_addresses_v4().into_iter().collect::<Vec<_>>();
        addresses.sort();
        Self {
            fullname: resolved.get_fullname().to_owned(),
            hostname: resolved.get_hostname().to_owned(),
            port: resolved.get_port(),
            txt_version: resolved
                .get_property_val_str(TXT_VERSION_KEY)
                .map(str::to_owned),
            addresses,
        }
    }
}

/// Deduplicated untrusted endpoint candidate.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct MdnsCandidate {
    /// Unescaped instance label.
    pub instance_label: String,
    /// Escaped fullname.
    pub fullname: String,
    /// Hostname.
    pub hostname: String,
    /// Candidate numeric endpoint.
    pub endpoint: SocketAddr,
}

const MAX_DNS_LABEL_BYTES: usize = 63;
const MAX_DNS_NAME_BYTES: usize = 255;

/// Strip an ASCII suffix case-insensitively while preserving the prefix's
/// original text.
fn strip_suffix_ascii_case<'a>(value: &'a str, suffix: &str) -> Option<&'a str> {
    let split = value.len().checked_sub(suffix.len())?;
    if !value.is_char_boundary(split) {
        return None;
    }
    value[split..]
        .eq_ignore_ascii_case(suffix)
        .then_some(&value[..split])
}

/// Extract the single unescaped instance label from a fullname for
/// [`SERVICE_TYPE`]. The service type suffix is compared case-insensitively
/// per DNS rules; the returned label keeps its reported case. Names with no
/// instance label, a missing label separator or additional labels before the
/// service type are rejected.
fn parse_instance_fullname(fullname: &str) -> Option<String> {
    let label = strip_suffix_ascii_case(fullname, SERVICE_TYPE)?.strip_suffix('.')?;
    if label.is_empty() || label.contains('.') {
        return None;
    }
    let unescaped = mdns_sd::instance_name_unescaped(fullname);
    if unescaped.is_empty() || unescaped.len() > MAX_DNS_LABEL_BYTES || unescaped.contains('.') {
        return None;
    }
    Some(unescaped)
}

fn valid_host_label(label: &str) -> bool {
    !label.is_empty()
        && label.len() <= MAX_DNS_LABEL_BYTES
        && !label.starts_with('-')
        && !label.ends_with('-')
        && label
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
}

/// Validate a DNS-SD host name: escaped-dot-aware label splitting, nonempty
/// LDH labels of at most 63 bytes, total wire length of at most 255 bytes and
/// a real (unescaped) `local.` suffix compared case-insensitively.
fn validate_hostname(hostname: &str) -> bool {
    if hostname.is_empty() || hostname.len() > MAX_DNS_NAME_BYTES {
        return false;
    }
    let Some(body) = hostname.strip_suffix('.') else {
        return false;
    };
    if body.is_empty() {
        return false;
    }
    let mut labels: Vec<String> = Vec::new();
    let mut current = String::new();
    let mut wire_bytes = 1usize; // root label terminator
    let mut chars = body.chars().peekable();
    while let Some(ch) = chars.next() {
        match ch {
            '\\' => {
                let Some(&next) = chars.peek() else {
                    return false;
                };
                if next != '.' && next != '\\' {
                    return false;
                }
                chars.next();
                current.push(next);
            }
            '.' => {
                if !valid_host_label(&current) {
                    return false;
                }
                wire_bytes += current.len() + 1;
                if wire_bytes > MAX_DNS_NAME_BYTES {
                    return false;
                }
                labels.push(std::mem::take(&mut current));
            }
            _ => current.push(ch),
        }
    }
    if !valid_host_label(&current) {
        return false;
    }
    wire_bytes += current.len() + 1;
    if wire_bytes > MAX_DNS_NAME_BYTES {
        return false;
    }
    labels.push(current);
    labels.len() >= 2
        && labels
            .last()
            .is_some_and(|label| label.eq_ignore_ascii_case("local"))
}

/// Parse a DNS-SD announcement into bounded untrusted endpoint candidates.
///
/// Requires TXT `v=1`, a nonzero service port, and at least one private or
/// link-local non-loopback IPv4 address.
pub fn parse_candidates(announcement: &MdnsAnnouncement) -> Result<Vec<MdnsCandidate>, MdnsError> {
    if announcement.txt_version.as_deref() != Some(TXT_VERSION_VALUE) {
        return Err(MdnsError::InvalidMetadata);
    }
    let port = Port::new(announcement.port).map_err(|_| MdnsError::InvalidMetadata)?;
    if !validate_hostname(&announcement.hostname) {
        return Err(MdnsError::InvalidMetadata);
    }
    let instance_label =
        parse_instance_fullname(&announcement.fullname).ok_or(MdnsError::InvalidMetadata)?;
    let mut addresses = announcement
        .addresses
        .iter()
        .copied()
        .filter(|ip| {
            is_private_ipv4(*ip) && !ip.is_loopback() && !ip.is_unspecified() && !ip.is_multicast()
        })
        .collect::<Vec<_>>();
    addresses.sort();
    addresses.dedup();
    if addresses.is_empty() {
        return Err(MdnsError::InvalidMetadata);
    }
    Ok(addresses
        .into_iter()
        .map(|ip| MdnsCandidate {
            instance_label: instance_label.clone(),
            fullname: announcement.fullname.clone(),
            hostname: announcement.hostname.clone(),
            endpoint: SocketAddr::new(std::net::IpAddr::V4(ip), port.get()),
        })
        .collect())
}

/// IPv4 subnet filter applied before any mDNS candidate probe.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MdnsIpv4Subnet {
    network: Ipv4Addr,
    prefix_len: u8,
}

impl MdnsIpv4Subnet {
    /// Build a masked IPv4 subnet filter. Prefix lengths above 32 are rejected.
    pub fn new(network: Ipv4Addr, prefix_len: u8) -> Option<Self> {
        if prefix_len > 32 {
            return None;
        }
        let mask = if prefix_len == 0 {
            0
        } else {
            u32::MAX << (32 - prefix_len)
        };
        Some(Self {
            network: Ipv4Addr::from(u32::from(network) & mask),
            prefix_len,
        })
    }

    /// Derive the masked IPv4 subnet of the selected interface.
    pub fn for_interface(interface: &str) -> Result<Self, MdnsError> {
        let prefix = interface_ipv4_prefix(interface)?;
        Self::new(prefix.network, prefix.prefix_len)
            .ok_or(MdnsError::Interface(InterfaceError::InvalidPrefix))
    }

    /// Whether the address is inside this subnet.
    pub fn contains(&self, address: Ipv4Addr) -> bool {
        let mask = if self.prefix_len == 0 {
            0
        } else {
            u32::MAX << (32 - self.prefix_len)
        };
        (u32::from(address) & mask) == u32::from(self.network)
    }
}

/// Bounded candidate collector: skips local instance/host, applies the
/// configured IPv4 subnet filter before accounting, and deduplicates
/// endpoints.
#[derive(Debug)]
pub struct DiscoveryCollector {
    local_instance: Option<String>,
    local_hostname: Option<String>,
    seen_endpoints: HashSet<SocketAddr>,
    total: usize,
    max_candidates: usize,
    subnet: Option<MdnsIpv4Subnet>,
}

impl DiscoveryCollector {
    /// Create a collector with bounded candidate total.
    pub fn new(
        local_instance: Option<String>,
        local_hostname: Option<String>,
        max_candidates: usize,
    ) -> Self {
        Self {
            local_instance,
            local_hostname,
            seen_endpoints: HashSet::new(),
            total: 0,
            max_candidates: max_candidates.max(1),
            subnet: None,
        }
    }

    /// Restrict collected candidates to one IPv4 lab subnet before probing.
    pub fn with_subnet(mut self, subnet: MdnsIpv4Subnet) -> Self {
        self.subnet = Some(subnet);
        self
    }

    /// Fold one announcement and return newly discovered candidates.
    pub fn push_announcement(
        &mut self,
        announcement: &MdnsAnnouncement,
    ) -> Result<Vec<MdnsCandidate>, MdnsError> {
        let instance_label = mdns_sd::instance_name_unescaped(&announcement.fullname);
        if self
            .local_instance
            .as_deref()
            .is_some_and(|local| local.eq_ignore_ascii_case(&instance_label))
        {
            return Ok(Vec::new());
        }
        if self.local_hostname.as_deref().is_some_and(|local| {
            local
                .trim_end_matches('.')
                .eq_ignore_ascii_case(announcement.hostname.trim_end_matches('.'))
        }) {
            return Ok(Vec::new());
        }
        let parsed = parse_candidates(announcement)?;
        let mut fresh = Vec::new();
        for candidate in parsed {
            if let Some(subnet) = self.subnet {
                match candidate.endpoint.ip() {
                    std::net::IpAddr::V4(address) if subnet.contains(address) => {}
                    _ => continue,
                }
            }
            if self.seen_endpoints.contains(&candidate.endpoint) {
                continue;
            }
            fresh.push(candidate);
        }
        // Check the whole batch before mutating collector state so a candidate
        // overflow neither counts nor remembers earlier candidates that the
        // caller discards on the error.
        if self.total.saturating_add(fresh.len()) > self.max_candidates {
            return Err(MdnsError::CandidateLimitExceeded);
        }
        for candidate in &fresh {
            self.seen_endpoints.insert(candidate.endpoint);
        }
        self.total += fresh.len();
        Ok(fresh)
    }

    /// Number of collected candidates.
    pub fn total(&self) -> usize {
        self.total
    }
}

/// Verified matching mDNS listener.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MdnsMatch {
    /// Numeric endpoint that authenticated.
    pub endpoint: SocketAddr,
    /// Exact service offer returned after authentication.
    pub offer: DiscoveryOffer,
    /// Verified listener certificate principal.
    pub peer: VerifiedPeer,
}

/// Deduplicate trusted matches by listener generation and certificate
/// fingerprint, then require exactly one trusted listener.
pub fn select_single_trusted(matches: Vec<MdnsMatch>) -> Result<MdnsMatch, MdnsError> {
    let mut unique: HashMap<(InstanceId, Fingerprint), MdnsMatch> = HashMap::new();
    for candidate in matches {
        let key = (candidate.offer.instance.clone(), candidate.peer.fingerprint);
        unique.entry(key).or_insert(candidate);
    }
    match unique.len() {
        0 => Err(MdnsError::NoTrustedListener),
        1 => Ok(unique.into_values().next().expect("one entry")),
        _ => Err(MdnsError::Ambiguous),
    }
}

/// Configuration for high-level mDNS discovery.
#[derive(Clone, Debug)]
pub struct MdnsDiscoveryConfig {
    /// Selected local multicast-capable interface.
    pub interface: String,
    /// Identity directory validated before any multicast activity.
    pub identity_dir: PathBuf,
    /// Exact service name to query after authentication.
    pub service: ServiceName,
    /// Startup/discovery deadline.
    pub deadline: Instant,
    /// Local instance label to skip.
    pub local_instance_label: Option<String>,
    /// Local host name to skip.
    pub local_hostname: Option<String>,
    /// Candidate limit.
    pub max_candidates: usize,
}

impl MdnsDiscoveryConfig {
    /// Create a discovery configuration.
    pub fn new(
        interface: impl Into<String>,
        identity_dir: impl Into<PathBuf>,
        service: ServiceName,
        deadline: Instant,
    ) -> Self {
        Self {
            interface: interface.into(),
            identity_dir: identity_dir.into(),
            service,
            deadline,
            local_instance_label: None,
            local_hostname: None,
            max_candidates: MAX_MDNS_CANDIDATES,
        }
    }
}

fn avahi_detected() -> bool {
    standard_path_exists("/run/avahi-daemon/pid")
        || standard_path_exists("/var/run/avahi-daemon/pid")
}

fn standard_path_exists(path: &str) -> bool {
    std::path::Path::new(path).exists()
}

fn random_label() -> Result<String, MdnsError> {
    let mut bytes = [0u8; 8];
    getrandom::fill(&mut bytes).map_err(|_| MdnsError::Unavailable("random label"))?;
    Ok(format!("mxcat-{}", hex::encode(bytes)))
}

/// RAII guard around one `mdns-sd` daemon. `mdns-sd` 0.23.1 does not shut its
/// daemon thread and sockets down on drop, so every startup error path and
/// dropped discovery future must send and await shutdown explicitly.
struct MdnsDaemonGuard {
    daemon: Option<ServiceDaemon>,
}

impl MdnsDaemonGuard {
    fn new() -> Result<Self, MdnsError> {
        ServiceDaemon::new()
            .map(|daemon| Self {
                daemon: Some(daemon),
            })
            .map_err(|_| MdnsError::Unavailable("daemon socket setup"))
    }

    fn daemon(&self) -> &ServiceDaemon {
        self.daemon
            .as_ref()
            .expect("mDNS daemon guard must be active")
    }

    fn stop_browse(&self, service_type: &str) {
        if let Some(daemon) = &self.daemon {
            let _ = daemon.stop_browse(service_type);
        }
    }

    fn unregister(&self, fullname: &str) {
        if let Some(daemon) = &self.daemon
            && let Ok(receiver) = daemon.unregister(fullname)
        {
            // Drop paths must never block an async worker thread. The daemon
            // processes unregister before shutdown in queue order.
            let _ = receiver.try_recv();
        }
    }

    async fn unregister_async(&self, fullname: &str) {
        if let Some(daemon) = &self.daemon
            && let Ok(receiver) = daemon.unregister(fullname)
        {
            let _ = tokio::time::timeout(Duration::from_secs(2), receiver.recv_async()).await;
        }
    }

    fn take_shutdown_receiver(&mut self) -> Option<mdns_sd::Receiver<DaemonStatus>> {
        shutdown_slot_with_retry(
            &mut self.daemon,
            |daemon| daemon.shutdown(),
            sync_shutdown_retry_wait,
        )
    }

    async fn take_shutdown_receiver_async(
        &mut self,
        cancel: Option<&CancellationToken>,
    ) -> Result<Option<mdns_sd::Receiver<DaemonStatus>>, ()> {
        for attempt in 0..SHUTDOWN_RETRY_LIMIT {
            match attempt_daemon_shutdown(&mut self.daemon, |daemon| daemon.shutdown()) {
                ShutdownAttempt::Accepted(receiver) => return Ok(Some(receiver)),
                ShutdownAttempt::Stopped | ShutdownAttempt::Failed => return Ok(None),
                ShutdownAttempt::Again => {
                    if attempt + 1 >= SHUTDOWN_RETRY_LIMIT {
                        break;
                    }
                    if cancel.is_some_and(CancellationToken::is_cancelled) {
                        return Err(());
                    }
                    tokio::time::sleep(shutdown_retry_delay(attempt)).await;
                    if cancel.is_some_and(CancellationToken::is_cancelled) {
                        return Err(());
                    }
                }
            }
        }
        Ok(None)
    }

    fn shutdown(&mut self) {
        if let Some(receiver) = self.take_shutdown_receiver() {
            let _ = receiver.try_recv();
        }
    }

    async fn shutdown_async(&mut self) {
        let receiver = self
            .take_shutdown_receiver_async(None)
            .await
            .unwrap_or(None);
        if let Some(receiver) = receiver {
            let _ = tokio::time::timeout(DAEMON_RESPONSE_TIMEOUT, receiver.recv_async()).await;
        }
    }

    async fn shutdown_async_cancellable(&mut self, cancel: &CancellationToken) -> bool {
        let Ok(Some(receiver)) = self.take_shutdown_receiver_async(Some(cancel)).await else {
            return !cancel.is_cancelled();
        };
        match await_daemon_response(receiver.recv_async(), cancel).await {
            DaemonResponse::Cancelled => false,
            DaemonResponse::Received(_) | DaemonResponse::TimedOut => true,
        }
    }
}

const SHUTDOWN_RETRY_LIMIT: u32 = 16;
const SHUTDOWN_RETRY_BASE: Duration = Duration::from_millis(1);
const SHUTDOWN_RETRY_MAX: Duration = Duration::from_millis(4);

fn shutdown_retry_delay(attempt: u32) -> Duration {
    let shift = attempt.min(4);
    let delay = SHUTDOWN_RETRY_BASE.saturating_mul(1u32 << shift);
    delay.min(SHUTDOWN_RETRY_MAX)
}

fn sync_shutdown_retry_wait(attempt: u32) {
    std::thread::yield_now();
    if attempt > 0 {
        std::thread::sleep(shutdown_retry_delay(attempt));
    }
}

enum ShutdownAttempt<R> {
    Accepted(R),
    Stopped,
    Again,
    Failed,
}

fn attempt_daemon_shutdown<T, R>(
    slot: &mut Option<T>,
    shutdown: impl FnOnce(&T) -> mdns_sd::Result<R>,
) -> ShutdownAttempt<R> {
    let result = {
        let Some(daemon) = slot.as_ref() else {
            return ShutdownAttempt::Stopped;
        };
        shutdown(daemon)
    };
    match result {
        Ok(receiver) => {
            slot.take();
            ShutdownAttempt::Accepted(receiver)
        }
        Err(mdns_sd::Error::DaemonShutdown) => {
            // The daemon thread has already exited; releasing the handle is safe.
            slot.take();
            ShutdownAttempt::Stopped
        }
        Err(mdns_sd::Error::Again) => ShutdownAttempt::Again,
        Err(_) => ShutdownAttempt::Failed,
    }
}

fn shutdown_slot_with_retry<T, R>(
    slot: &mut Option<T>,
    mut shutdown: impl FnMut(&T) -> mdns_sd::Result<R>,
    mut wait: impl FnMut(u32),
) -> Option<R> {
    for attempt in 0..SHUTDOWN_RETRY_LIMIT {
        match attempt_daemon_shutdown(slot, |daemon| shutdown(daemon)) {
            ShutdownAttempt::Accepted(receiver) => return Some(receiver),
            ShutdownAttempt::Stopped | ShutdownAttempt::Failed => return None,
            ShutdownAttempt::Again => {
                if attempt + 1 < SHUTDOWN_RETRY_LIMIT {
                    wait(attempt);
                }
            }
        }
    }
    None
}

impl Drop for MdnsDaemonGuard {
    fn drop(&mut self) {
        self.shutdown();
    }
}

fn configure_scope(daemon: &ServiceDaemon, interface: &str) -> Result<(), MdnsError> {
    daemon.disable_interface(IfKind::All).map_err(|error| {
        MdnsError::ScopeUnavailable(format!("disable all interfaces failed: {error}"))
    })?;
    daemon
        .enable_interface(IfKind::Name(interface.to_owned()))
        .map_err(|error| {
            MdnsError::ScopeUnavailable(format!("enable interface {interface} failed: {error}"))
        })?;
    Ok(())
}

const DAEMON_RESPONSE_TIMEOUT: Duration = Duration::from_secs(2);

enum DaemonResponse<T> {
    Received(T),
    TimedOut,
    Cancelled,
}

async fn await_daemon_response<T>(
    future: impl std::future::Future<Output = Result<T, mdns_sd::RecvError>>,
    cancel: &CancellationToken,
) -> DaemonResponse<T> {
    tokio::select! {
        biased;
        () = cancel.cancelled() => DaemonResponse::Cancelled,
        result = tokio::time::timeout(DAEMON_RESPONSE_TIMEOUT, future) => match result {
            Ok(Ok(value)) => DaemonResponse::Received(value),
            Ok(Err(_)) | Err(_) => DaemonResponse::TimedOut,
        }
    }
}

fn mdns_status_from_daemon(
    status: DaemonStatus,
    interface: &str,
    interface_ipv4: Ipv4Addr,
    require_membership: bool,
) -> Result<MdnsStatus, MdnsError> {
    let running = match status {
        DaemonStatus::Running(running) => running,
        _ => return Err(MdnsError::Unavailable("daemon shutdown")),
    };
    let ipv4_socket_bound = running.ipv4_socket().is_bound();
    let ipv6_socket_bound = running.ipv6_socket().is_bound();
    let ipv4_bind_error = running.ipv4_socket().bind_error().map(str::to_owned);
    let ipv6_bind_error = running.ipv6_socket().bind_error().map(str::to_owned);
    let enabled = running
        .enabled_intfs()
        .iter()
        .find(|intf| intf.name() == interface);
    let interface_enabled = enabled.is_some();
    let membership = enabled.and_then(|intf| intf.ipv4());
    let (ipv4_joined, join_error) = match membership {
        Some(membership) => (
            Some(membership.is_joined()),
            membership.join_error().map(str::to_owned),
        ),
        None => (Some(false), Some("interface not joined".to_owned())),
    };
    let ipv4_membership_matches = membership
        .is_some_and(|membership| membership.addrs().contains(&IpAddr::V4(interface_ipv4)));
    let scoped_ok = ipv4_socket_bound
        && interface_enabled
        && ipv4_joined == Some(true)
        && (!require_membership || ipv4_membership_matches);
    Ok(MdnsStatus {
        interface: interface.to_owned(),
        interface_ipv4,
        avahi_detected: avahi_detected(),
        ipv4_socket_bound,
        ipv6_socket_bound,
        ipv4_bind_error,
        ipv6_bind_error,
        interface_enabled,
        ipv4_joined,
        join_error,
        ipv4_membership_matches,
        scoped_ok,
        direct_mode_suggestion: if scoped_ok {
            None
        } else {
            Some("use explicit direct signaling mode with --peer IP:PORT")
        },
    })
}

fn daemon_status(
    daemon: &ServiceDaemon,
    interface: &str,
    interface_ipv4: Ipv4Addr,
    require_membership: bool,
) -> Result<MdnsStatus, MdnsError> {
    let receiver = daemon
        .status()
        .map_err(|_| MdnsError::Unavailable("status query"))?;
    let status = receiver
        .recv_timeout(DAEMON_RESPONSE_TIMEOUT)
        .map_err(|_| MdnsError::Unavailable("status timeout"))?;
    mdns_status_from_daemon(status, interface, interface_ipv4, require_membership)
}

async fn daemon_status_async(
    daemon: &ServiceDaemon,
    interface: &str,
    interface_ipv4: Ipv4Addr,
    require_membership: bool,
    cancel: &CancellationToken,
) -> Result<MdnsStatus, MdnsError> {
    if cancel.is_cancelled() {
        return Err(MdnsError::Cancelled);
    }
    let receiver = daemon
        .status()
        .map_err(|_| MdnsError::Unavailable("status query"))?;
    let status = match await_daemon_response(receiver.recv_async(), cancel).await {
        DaemonResponse::Received(status) => status,
        DaemonResponse::TimedOut => return Err(MdnsError::Unavailable("status timeout")),
        DaemonResponse::Cancelled => return Err(MdnsError::Cancelled),
    };
    mdns_status_from_daemon(status, interface, interface_ipv4, require_membership)
}

/// Build the minimal DNS-SD announcement fixture for one interface.
pub fn build_service_info(
    interface: &str,
    interface_ipv4: Ipv4Addr,
    service_port: Port,
    instance_label: &str,
    hostname: &str,
) -> Result<ServiceInfo, MdnsError> {
    if interface.is_empty()
        || instance_label.is_empty()
        || instance_label.len() > MAX_DNS_LABEL_BYTES
        || instance_label.contains('.')
        || !validate_hostname(hostname)
    {
        return Err(MdnsError::InvalidMetadata);
    }
    let properties = [(TXT_VERSION_KEY, TXT_VERSION_VALUE)];
    let mut info = ServiceInfo::new(
        SERVICE_TYPE,
        instance_label,
        hostname,
        std::net::IpAddr::V4(interface_ipv4),
        service_port.get(),
        &properties[..],
    )
    .map_err(|_| MdnsError::InvalidMetadata)?;
    info.set_interfaces(vec![IfKind::Name(interface.to_owned())]);
    info.set_requires_probe(true);
    Ok(info)
}

/// Active mDNS advertisement with a unique random instance and host name.
pub struct MdnsAdvertiser {
    daemon: Option<MdnsDaemonGuard>,
    fullname: String,
    instance_label: String,
    hostname: String,
    interface: String,
    interface_ipv4: Ipv4Addr,
    service_port: Port,
    require_membership: bool,
    shutdown_done: bool,
}

impl MdnsAdvertiser {
    /// Bind the mDNS daemon scope and advertise the signaling port.
    ///
    /// No service name is accepted or published; TXT contains only `v=1`.
    pub fn start(interface: &str, service_port: Port) -> Result<Self, MdnsError> {
        let interface_ipv4 = interface_ipv4(interface)?;
        Self::start_with_ipv4_inner(interface, interface_ipv4, service_port, true)
    }

    /// Bind the mDNS daemon scope and advertise a pre-selected bound IPv4.
    ///
    /// The selected address must be the eligible private IPv4 of `interface`
    /// and must appear in the daemon interface membership. Runtime listeners
    /// use this to advertise the exact address their signaling socket bound.
    pub fn start_with_ipv4(
        interface: &str,
        interface_ipv4: Ipv4Addr,
        service_port: Port,
    ) -> Result<Self, MdnsError> {
        Self::start_with_ipv4_inner(interface, interface_ipv4, service_port, true)
    }

    /// Test fixture helper: advertise a synthetic same-link A record on a
    /// scoped interface without requiring membership of that address on the
    /// local host. Production code must use [`Self::start`] or
    /// [`Self::start_with_ipv4`].
    #[doc(hidden)]
    pub fn fixture_advertise_ipv4(
        interface: &str,
        advertised_ipv4: Ipv4Addr,
        service_port: Port,
    ) -> Result<Self, MdnsError> {
        Self::start_with_ipv4_inner(interface, advertised_ipv4, service_port, false)
    }

    /// Async advertisement startup with prompt cancellation during scope
    /// verification.
    pub async fn start_async(
        interface: &str,
        service_port: Port,
        cancel: &CancellationToken,
    ) -> Result<Self, MdnsError> {
        let interface_ipv4 = interface_ipv4(interface)?;
        Self::start_with_ipv4_async_inner(interface, interface_ipv4, service_port, true, cancel)
            .await
    }

    /// Async advertisement startup for a pre-selected bound IPv4 with prompt
    /// cancellation during scope verification.
    pub async fn start_with_ipv4_async(
        interface: &str,
        interface_ipv4: Ipv4Addr,
        service_port: Port,
        cancel: &CancellationToken,
    ) -> Result<Self, MdnsError> {
        Self::start_with_ipv4_async_inner(interface, interface_ipv4, service_port, true, cancel)
            .await
    }

    fn start_with_ipv4_inner(
        interface: &str,
        interface_ipv4: Ipv4Addr,
        service_port: Port,
        require_membership: bool,
    ) -> Result<Self, MdnsError> {
        if !is_private_ipv4(interface_ipv4) {
            return Err(MdnsError::Interface(InterfaceError::NoAddress));
        }
        let instance_label = random_label()?;
        let hostname = format!("{}.local.", random_label()?);
        let daemon = MdnsDaemonGuard::new()?;
        configure_scope(daemon.daemon(), interface)?;
        let info = build_service_info(
            interface,
            interface_ipv4,
            service_port,
            &instance_label,
            &hostname,
        )?;
        // Verify the scoped interface before registering, so an unusable
        // scope never publishes an advertisement.
        let status = daemon_status(
            daemon.daemon(),
            interface,
            interface_ipv4,
            require_membership,
        )?;
        if !status.scoped_ok {
            return Err(status.scope_error());
        }
        let fullname = info.get_fullname().to_owned();
        daemon
            .daemon()
            .register(info)
            .map_err(|_| MdnsError::Unavailable("service registration"))?;
        Ok(Self {
            daemon: Some(daemon),
            fullname,
            instance_label,
            hostname,
            interface: interface.to_owned(),
            interface_ipv4,
            service_port,
            require_membership,
            shutdown_done: false,
        })
    }

    async fn start_with_ipv4_async_inner(
        interface: &str,
        interface_ipv4: Ipv4Addr,
        service_port: Port,
        require_membership: bool,
        cancel: &CancellationToken,
    ) -> Result<Self, MdnsError> {
        if cancel.is_cancelled() {
            return Err(MdnsError::Cancelled);
        }
        if !is_private_ipv4(interface_ipv4) {
            return Err(MdnsError::Interface(InterfaceError::NoAddress));
        }
        let instance_label = random_label()?;
        let hostname = format!("{}.local.", random_label()?);
        let daemon = MdnsDaemonGuard::new()?;
        configure_scope(daemon.daemon(), interface)?;
        let info = build_service_info(
            interface,
            interface_ipv4,
            service_port,
            &instance_label,
            &hostname,
        )?;
        // Verify the scoped interface before registering, so an unusable
        // scope never publishes an advertisement.
        let status = daemon_status_async(
            daemon.daemon(),
            interface,
            interface_ipv4,
            require_membership,
            cancel,
        )
        .await?;
        if !status.scoped_ok {
            return Err(status.scope_error());
        }
        if cancel.is_cancelled() {
            return Err(MdnsError::Cancelled);
        }
        let fullname = info.get_fullname().to_owned();
        daemon
            .daemon()
            .register(info)
            .map_err(|_| MdnsError::Unavailable("service registration"))?;
        Ok(Self {
            daemon: Some(daemon),
            fullname,
            instance_label,
            hostname,
            interface: interface.to_owned(),
            interface_ipv4,
            service_port,
            require_membership,
            shutdown_done: false,
        })
    }

    /// Service instance fullname.
    pub fn fullname(&self) -> &str {
        &self.fullname
    }

    /// Random instance label.
    pub fn instance_label(&self) -> &str {
        &self.instance_label
    }

    /// Random host name.
    pub fn hostname(&self) -> &str {
        &self.hostname
    }

    /// Selected interface.
    pub fn interface(&self) -> &str {
        &self.interface
    }

    /// Advertised signaling port.
    pub fn service_port(&self) -> Port {
        self.service_port
    }

    /// Current status and Avahi/scope diagnostics.
    pub fn status(&self) -> Result<MdnsStatus, MdnsError> {
        let daemon = self
            .daemon
            .as_ref()
            .ok_or(MdnsError::Unavailable("advertiser shut down"))?;
        daemon_status(
            daemon.daemon(),
            &self.interface,
            self.interface_ipv4,
            self.require_membership,
        )
    }

    fn shutdown_internal(&mut self) {
        if self.shutdown_done {
            return;
        }
        self.shutdown_done = true;
        if let Some(mut daemon) = self.daemon.take() {
            daemon.unregister(&self.fullname);
            daemon.shutdown();
        }
    }

    async fn shutdown_internal_async(&mut self) {
        if self.shutdown_done {
            return;
        }
        self.shutdown_done = true;
        if let Some(mut daemon) = self.daemon.take() {
            daemon.unregister_async(&self.fullname).await;
            daemon.shutdown_async().await;
        }
    }

    /// Remove the advertisement and shut down the daemon.
    pub async fn shutdown(mut self) -> Result<(), MdnsError> {
        self.shutdown_internal_async().await;
        Ok(())
    }
}

impl Drop for MdnsAdvertiser {
    fn drop(&mut self) {
        self.shutdown_internal();
    }
}

/// Interface-scoped mDNS browser.
pub struct MdnsBrowser {
    daemon: MdnsDaemonGuard,
    receiver: mdns_sd::Receiver<ServiceEvent>,
    interface: String,
    interface_ipv4: Ipv4Addr,
}

impl MdnsBrowser {
    /// Start browsing `_mxcat._tcp.local.` on one selected interface only.
    pub fn start(interface: &str) -> Result<Self, MdnsError> {
        let interface_ipv4 = interface_ipv4(interface)?;
        let daemon = MdnsDaemonGuard::new()?;
        configure_scope(daemon.daemon(), interface)?;
        // Verify the scoped interface before browsing, so an unusable scope
        // never sends multicast queries.
        let status = daemon_status(daemon.daemon(), interface, interface_ipv4, true)?;
        if !status.scoped_ok {
            return Err(status.scope_error());
        }
        let receiver = daemon
            .daemon()
            .browse(SERVICE_TYPE)
            .map_err(|_| MdnsError::Unavailable("browse"))?;
        Ok(Self {
            daemon,
            receiver,
            interface: interface.to_owned(),
            interface_ipv4,
        })
    }

    /// Async scope-verified browser startup with prompt cancellation.
    pub async fn start_async(
        interface: &str,
        cancel: &CancellationToken,
    ) -> Result<Self, MdnsError> {
        if cancel.is_cancelled() {
            return Err(MdnsError::Cancelled);
        }
        let interface_ipv4 = interface_ipv4(interface)?;
        let daemon = MdnsDaemonGuard::new()?;
        configure_scope(daemon.daemon(), interface)?;
        // Verify the scoped interface before browsing, so an unusable scope
        // never sends multicast queries.
        let status =
            daemon_status_async(daemon.daemon(), interface, interface_ipv4, true, cancel).await?;
        if !status.scoped_ok {
            return Err(status.scope_error());
        }
        if cancel.is_cancelled() {
            return Err(MdnsError::Cancelled);
        }
        let receiver = daemon
            .daemon()
            .browse(SERVICE_TYPE)
            .map_err(|_| MdnsError::Unavailable("browse"))?;
        Ok(Self {
            daemon,
            receiver,
            interface: interface.to_owned(),
            interface_ipv4,
        })
    }

    /// Current status and Avahi/scope diagnostics.
    pub fn status(&self) -> Result<MdnsStatus, MdnsError> {
        daemon_status(
            self.daemon.daemon(),
            &self.interface,
            self.interface_ipv4,
            true,
        )
    }

    fn stop_browse(&self) {
        self.daemon.stop_browse(SERVICE_TYPE);
    }

    fn shutdown_prompt(&mut self) {
        self.stop_browse();
        self.daemon.shutdown();
    }

    async fn shutdown_internal(mut self, cancel: &CancellationToken) -> bool {
        self.stop_browse();
        self.daemon.shutdown_async_cancellable(cancel).await
    }
}

impl Drop for MdnsBrowser {
    fn drop(&mut self) {
        self.shutdown_prompt();
    }
}

/// Discover one trusted matching listener over interface-scoped mDNS.
///
/// Identity is validated before any multicast socket is created. Resolved
/// announcements are untrusted; each candidate is authenticated over fresh
/// mutual TLS before the exact service name is sent. Untrusted advertisements
/// are ignored. Two distinct trusted matching listeners yield `Ambiguous`.
pub async fn discover_mdns(config: &MdnsDiscoveryConfig) -> Result<MdnsMatch, MdnsError> {
    let subnet = MdnsIpv4Subnet::for_interface(&config.interface)?;
    let cancel = CancellationToken::new();
    discover_mdns_scoped_cancellable(config, Some(subnet), &cancel).await
}

/// Discover one trusted matching listener, filtering resolved candidates to
/// an optional IPv4 lab subnet before any TLS probe or service-name exchange.
pub async fn discover_mdns_scoped(
    config: &MdnsDiscoveryConfig,
    subnet: Option<MdnsIpv4Subnet>,
) -> Result<MdnsMatch, MdnsError> {
    let cancel = CancellationToken::new();
    discover_mdns_scoped_cancellable(config, subnet, &cancel).await
}

/// Discover one trusted matching listener with prompt cancellation.
///
/// The configured subnet must contain the selected interface IPv4 address.
/// Only candidates that acquire one of the bounded probe permits are spawned;
/// remaining candidates wait in a bounded queue and are drained while active
/// probes complete. Cancellation aborts probes and stops the browser without
/// blocking the async runtime on daemon acknowledgements.
pub async fn discover_mdns_scoped_cancellable(
    config: &MdnsDiscoveryConfig,
    subnet: Option<MdnsIpv4Subnet>,
    cancel: &CancellationToken,
) -> Result<MdnsMatch, MdnsError> {
    let client = DirectClient::from_identity_dir(&config.identity_dir)?;
    let interface_ipv4 = interface_ipv4(&config.interface)?;
    let subnet = match subnet {
        Some(subnet) if subnet.contains(interface_ipv4) => subnet,
        Some(_) => return Err(MdnsError::SubnetMismatch),
        None => MdnsIpv4Subnet::for_interface(&config.interface)?,
    };
    if cancel.is_cancelled() {
        return Err(MdnsError::Cancelled);
    }
    let mut browser = MdnsBrowser::start_async(&config.interface, cancel).await?;
    let mut collector = DiscoveryCollector::new(
        config.local_instance_label.clone(),
        config.local_hostname.clone(),
        config.max_candidates,
    )
    .with_subnet(subnet);
    let semaphore = Arc::new(Semaphore::new(MAX_CONCURRENT_MDNS_PROBES));
    let mut pending: VecDeque<MdnsCandidate> = VecDeque::new();
    let mut probes: JoinSet<Option<MdnsMatch>> = JoinSet::new();
    let mut matches: Vec<MdnsMatch> = Vec::new();
    let deadline = config.deadline;
    loop {
        if cancel.is_cancelled() {
            probes.abort_all();
            while probes.join_next().await.is_some() {}
            browser.shutdown_prompt();
            return Err(MdnsError::Cancelled);
        }
        spawn_pending_probes(
            &mut pending,
            &mut probes,
            &semaphore,
            &client,
            &config.service,
        );
        tokio::select! {
            biased;
            () = cancel.cancelled() => {
                probes.abort_all();
                while probes.join_next().await.is_some() {}
                browser.shutdown_prompt();
                return Err(MdnsError::Cancelled);
            }
            _ = tokio::time::sleep_until(deadline) => break,
            joined = probes.join_next(), if !probes.is_empty() => {
                if let Some(Ok(Some(found))) = joined {
                    matches.push(found);
                }
            }
            event = browser.receiver.recv_async() => {
                match event {
                    Ok(ServiceEvent::ServiceResolved(resolved)) => {
                        let announcement = MdnsAnnouncement::from_resolved(&resolved);
                        let Ok(candidates) = collector.push_announcement(&announcement) else {
                            continue;
                        };
                        pending.extend(candidates);
                    }
                    Ok(_) => {}
                    Err(_) => break,
                }
            }
        }
    }
    // Stop accepting new announcements and detach the browse receiver before
    // draining admitted candidates, so browse events cannot keep queueing
    // outside the bounded collector while probes run. Each probe owns its
    // independent TLS handshake timeout, so queued probes are not clipped by
    // one shared drain timeout. Cancellation aborts probing promptly and stops
    // the browser without waiting for daemon acknowledgement.
    let drain_cancelled = {
        let drain = async {
            loop {
                spawn_pending_probes(
                    &mut pending,
                    &mut probes,
                    &semaphore,
                    &client,
                    &config.service,
                );
                let Some(joined) = probes.join_next().await else {
                    break;
                };
                if let Ok(Some(found)) = joined {
                    matches.push(found);
                }
            }
        };
        run_deadline_drain(|| browser.stop_browse(), cancel, drain).await
    };
    if drain_cancelled {
        probes.abort_all();
        while probes.join_next().await.is_some() {}
        browser.shutdown_prompt();
        return Err(MdnsError::Cancelled);
    }
    // Race cancellation against the final daemon shutdown acknowledgement so
    // a token fired at the end of discovery still returns promptly.
    if !browser.shutdown_internal(cancel).await {
        return Err(MdnsError::Cancelled);
    }
    select_single_trusted(matches)
}

async fn run_deadline_drain(
    stop_browse: impl FnOnce(),
    cancel: &CancellationToken,
    drain: impl std::future::Future<Output = ()>,
) -> bool {
    stop_browse();
    tokio::pin!(drain);
    tokio::select! {
        biased;
        () = cancel.cancelled() => true,
        () = &mut drain => false,
    }
}

fn spawn_pending_probes(
    pending: &mut VecDeque<MdnsCandidate>,
    probes: &mut JoinSet<Option<MdnsMatch>>,
    semaphore: &Arc<Semaphore>,
    client: &DirectClient,
    service: &ServiceName,
) {
    while !pending.is_empty() {
        let Ok(permit) = semaphore.clone().try_acquire_owned() else {
            break;
        };
        let Some(candidate) = pending.pop_front() else {
            break;
        };
        let client = client.clone();
        let service = service.clone();
        probes.spawn(async move {
            let _permit = permit;
            // Probe authentication is a handshake step with its own
            // independent timeout; the startup deadline bounds endpoint
            // appearance only.
            let timeout_budget = crate::tls::TLS_HANDSHAKE_TIMEOUT;
            let (offer, peer) = probe_offer(&client, candidate.endpoint, &service, timeout_budget)
                .await
                .ok()?;
            if offer.service != service {
                return None;
            }
            Some(MdnsMatch {
                endpoint: candidate.endpoint,
                offer,
                peer,
            })
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shutdown_retains_daemon_handle_and_retries_while_queue_is_full() {
        use std::sync::Arc;
        use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};

        struct FakeDaemon {
            dropped: Arc<AtomicBool>,
        }
        impl Drop for FakeDaemon {
            fn drop(&mut self) {
                self.dropped.store(true, Ordering::SeqCst);
            }
        }

        let dropped = Arc::new(AtomicBool::new(false));
        let mut slot = Some(FakeDaemon {
            dropped: dropped.clone(),
        });
        let attempts = AtomicU32::new(0);
        let waits = AtomicU32::new(0);
        let receiver = shutdown_slot_with_retry(
            &mut slot,
            |_| {
                let n = attempts.fetch_add(1, Ordering::SeqCst) + 1;
                if n < 3 {
                    Err(mdns_sd::Error::Again)
                } else {
                    Ok(())
                }
            },
            |_| {
                waits.fetch_add(1, Ordering::SeqCst);
            },
        );
        assert_eq!(receiver, Some(()));
        assert_eq!(attempts.load(Ordering::SeqCst), 3);
        assert_eq!(waits.load(Ordering::SeqCst), 2);
        assert!(slot.is_none());
        assert!(dropped.load(Ordering::SeqCst));

        let dropped = Arc::new(AtomicBool::new(false));
        let mut slot = Some(FakeDaemon {
            dropped: dropped.clone(),
        });
        let attempts = AtomicU32::new(0);
        let receiver: Option<()> = shutdown_slot_with_retry(
            &mut slot,
            |_| {
                attempts.fetch_add(1, Ordering::SeqCst);
                Err(mdns_sd::Error::Again)
            },
            |_| {},
        );
        assert!(receiver.is_none());
        assert_eq!(attempts.load(Ordering::SeqCst), SHUTDOWN_RETRY_LIMIT);
        assert!(slot.is_some(), "handle must be retained after retries");
        assert!(
            !dropped.load(Ordering::SeqCst),
            "daemon handle must not be dropped when shutdown fails"
        );
    }

    #[test]
    fn shutdown_releases_handle_when_daemon_already_stopped() {
        struct FakeDaemon;
        let mut slot = Some(FakeDaemon);
        let receiver: Option<()> =
            shutdown_slot_with_retry(&mut slot, |_| Err(mdns_sd::Error::DaemonShutdown), |_| {});
        assert!(receiver.is_none());
        assert!(slot.is_none());
    }

    #[test]
    fn random_labels_are_unique_bounded_and_ascii() {
        let a = random_label().unwrap();
        let b = random_label().unwrap();
        assert_ne!(a, b);
        assert!(a.starts_with("mxcat-"));
        assert!(a.len() <= 63);
        assert!(
            a.bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
        );
        let host = format!("{}.local.", random_label().unwrap());
        assert!(host.ends_with(".local."));
        assert!(host.len() <= 255);
    }

    #[test]
    fn avahi_detection_is_read_only_boolean() {
        let _ = avahi_detected();
        assert!(!standard_path_exists("/definitely/not/a/real/avahi/pid"));
    }

    #[test]
    fn scope_status_diagnostic_includes_avahi_bind_and_join_details() {
        let status = MdnsStatus {
            interface: "eth0".to_owned(),
            interface_ipv4: Ipv4Addr::new(10, 77, 1, 2),
            avahi_detected: true,
            ipv4_socket_bound: false,
            ipv6_socket_bound: false,
            ipv4_bind_error: Some("address in use".to_owned()),
            ipv6_bind_error: Some("permission denied".to_owned()),
            interface_enabled: true,
            ipv4_joined: Some(false),
            join_error: Some("no such device".to_owned()),
            ipv4_membership_matches: false,
            scoped_ok: false,
            direct_mode_suggestion: Some("use explicit direct signaling mode with --peer IP:PORT"),
        };
        let diagnostic = status.diagnostic();
        assert!(diagnostic.contains("avahi_detected=true"));
        assert!(diagnostic.contains("address in use"));
        assert!(diagnostic.contains("permission denied"));
        assert!(diagnostic.contains("no such device"));
        let error = status.scope_error().to_string();
        assert!(error.contains("Avahi"));
        assert!(error.contains("address in use"));
        assert!(error.contains("explicit direct signaling mode"));
    }

    fn mdns_daemon_thread_count() -> Option<usize> {
        let mut count = 0;
        for entry in std::fs::read_dir("/proc/self/task").ok()?.flatten() {
            let Ok(comm) = std::fs::read_to_string(entry.path().join("comm")) else {
                continue;
            };
            if comm.trim_end() == "mDNS_daemon" {
                count += 1;
            }
        }
        Some(count)
    }

    fn wait_for_mdns_daemon_threads(expected: usize, context: &str) {
        let deadline = std::time::Instant::now() + Duration::from_secs(2);
        loop {
            let count = mdns_daemon_thread_count().expect("read mDNS daemon thread count");
            if count == expected {
                return;
            }
            assert!(
                std::time::Instant::now() < deadline,
                "{context}: expected {expected} mDNS daemon threads, observed {count}"
            );
            std::thread::sleep(Duration::from_millis(10));
        }
    }

    #[test]
    fn daemon_guard_shuts_down_on_error_and_drop_without_thread_leak() {
        let Some(baseline) = mdns_daemon_thread_count() else {
            return;
        };
        let Ok(mut probe) = MdnsDaemonGuard::new() else {
            // mDNS daemon sockets are unavailable in this environment.
            return;
        };
        probe.shutdown();
        drop(probe);
        wait_for_mdns_daemon_threads(baseline, "probe shutdown");
        for _ in 0..8 {
            let result: Result<(), MdnsError> = (|| {
                let guard = MdnsDaemonGuard::new()?;
                let _ = configure_scope(guard.daemon(), "mxcat-no-such-interface");
                Err(MdnsError::Unavailable("injected startup failure"))
            })();
            assert!(result.is_err());
        }
        wait_for_mdns_daemon_threads(baseline, "failing startup drop");
        let after = mdns_daemon_thread_count().unwrap_or(baseline);
        assert_eq!(
            after, baseline,
            "mDNS daemon threads leaked across failing startups"
        );
    }

    #[tokio::test]
    async fn await_daemon_response_returns_cancelled_promptly() {
        let cancel = CancellationToken::new();
        cancel.cancel();
        let pending: std::future::Pending<Result<DaemonStatus, mdns_sd::RecvError>> =
            std::future::pending();
        let started = std::time::Instant::now();
        let response = await_daemon_response(pending, &cancel).await;
        assert!(matches!(response, DaemonResponse::Cancelled));
        assert!(started.elapsed() < Duration::from_millis(250));
    }

    #[tokio::test(start_paused = true)]
    async fn await_daemon_response_times_out_after_bounded_wait() {
        let cancel = CancellationToken::new();
        let pending: std::future::Pending<Result<DaemonStatus, mdns_sd::RecvError>> =
            std::future::pending();
        let response = await_daemon_response(pending, &cancel).await;
        assert!(matches!(response, DaemonResponse::TimedOut));
    }

    #[tokio::test]
    async fn deadline_drain_stops_browse_before_polling_drain() {
        let cancel = CancellationToken::new();
        let events = Arc::new(std::sync::Mutex::new(Vec::<&'static str>::new()));
        let drain_events = events.clone();
        let cancelled = run_deadline_drain(
            || events.lock().unwrap().push("stop-browse"),
            &cancel,
            async move {
                drain_events.lock().unwrap().push("drain-start");
                drain_events.lock().unwrap().push("drain-done");
            },
        )
        .await;
        assert!(!cancelled);
        assert_eq!(
            *events.lock().unwrap(),
            vec!["stop-browse", "drain-start", "drain-done"]
        );

        let cancel = CancellationToken::new();
        cancel.cancel();
        let events = Arc::new(std::sync::Mutex::new(Vec::<&'static str>::new()));
        let drain_events = events.clone();
        let cancelled = run_deadline_drain(
            || events.lock().unwrap().push("stop-browse"),
            &cancel,
            async move {
                drain_events.lock().unwrap().push("drain-start");
            },
        )
        .await;
        assert!(cancelled);
        assert_eq!(*events.lock().unwrap(), vec!["stop-browse"]);
    }

    #[tokio::test]
    async fn cancelled_async_starts_fail_before_daemon_work() {
        let cancel = CancellationToken::new();
        cancel.cancel();
        let port = Port::new(19000).unwrap();
        assert_eq!(
            MdnsAdvertiser::start_with_ipv4_async(
                "mxcat-no-such-interface",
                Ipv4Addr::new(10, 77, 0, 1),
                port,
                &cancel,
            )
            .await
            .err(),
            Some(MdnsError::Cancelled)
        );
        assert_eq!(
            MdnsBrowser::start_async("mxcat-no-such-interface", &cancel)
                .await
                .err(),
            Some(MdnsError::Cancelled)
        );
    }

    #[test]
    fn subnet_filter_handles_16_and_30_prefixes() {
        let wide = MdnsIpv4Subnet::new(Ipv4Addr::new(10, 77, 0, 0), 16).unwrap();
        assert!(wide.contains(Ipv4Addr::new(10, 77, 200, 9)));
        assert!(!wide.contains(Ipv4Addr::new(10, 78, 0, 1)));
        let narrow = MdnsIpv4Subnet::new(Ipv4Addr::new(10, 77, 1, 0), 30).unwrap();
        assert!(narrow.contains(Ipv4Addr::new(10, 77, 1, 1)));
        assert!(!narrow.contains(Ipv4Addr::new(10, 77, 1, 4)));
    }

    fn fixture_announcement(fullname: &str) -> MdnsAnnouncement {
        MdnsAnnouncement {
            fullname: fullname.to_owned(),
            hostname: "host.local.".to_owned(),
            port: 19000,
            txt_version: Some(TXT_VERSION_VALUE.to_owned()),
            addresses: vec![Ipv4Addr::new(10, 77, 0, 1)],
        }
    }

    #[test]
    fn fullname_requires_single_instance_label() {
        let valid = fixture_announcement("mxcat-a._mxcat._tcp.local.");
        assert!(parse_candidates(&valid).is_ok());

        let overlong = format!("{}._mxcat._tcp.local.", "a".repeat(64));
        for fullname in [
            "_mxcat._tcp.local.",
            "a.b._mxcat._tcp.local.",
            "a_mxcat._tcp.local.",
            "._mxcat._tcp.local.",
            r"a\.b._mxcat._tcp.local.",
            overlong.as_str(),
        ] {
            assert_eq!(
                parse_candidates(&fixture_announcement(fullname)),
                Err(MdnsError::InvalidMetadata),
                "{fullname}"
            );
        }
    }

    #[test]
    fn parse_candidates_validates_dns_sd_hostname() {
        let long_label = format!("{}.local.", "a".repeat(64));
        let long_total = format!(
            "{}.{}.{}.{}.local.",
            "a".repeat(63),
            "b".repeat(63),
            "c".repeat(63),
            "d".repeat(63)
        );
        for hostname in [
            "",
            ".local.",
            "bad..local.",
            "host.example",
            r"host\.local.",
            r"host\q.local.",
            "bad host.local.",
            "bad_host.local.",
            "host-.local.",
            "-host.local.",
            long_label.as_str(),
            long_total.as_str(),
        ] {
            let mut announcement = fixture_announcement("mxcat-a._mxcat._tcp.local.");
            announcement.hostname = hostname.to_owned();
            assert_eq!(
                parse_candidates(&announcement),
                Err(MdnsError::InvalidMetadata),
                "{hostname}"
            );
        }
    }

    #[test]
    fn parse_candidates_accepts_mixed_case_dns_sd_names_and_preserves_labels() {
        let mut announcement = fixture_announcement("Mxcat-A._MXCAT._TCP.LOCAL.");
        announcement.hostname = "Host.LOCAL.".to_owned();
        let candidates = parse_candidates(&announcement).expect("mixed-case announcement");
        assert_eq!(candidates.len(), 1);
        assert_eq!(candidates[0].instance_label, "Mxcat-A");
        assert_eq!(candidates[0].fullname, "Mxcat-A._MXCAT._TCP.LOCAL.");
        assert_eq!(candidates[0].hostname, "Host.LOCAL.");

        let mut collector = DiscoveryCollector::new(
            Some("Mxcat-Local".to_owned()),
            Some("Mxcat-Host.LOCAL.".to_owned()),
            4,
        );
        let local_instance = announcement_with(
            "mxcat-local._mxcat._tcp.local.",
            "remote-host.local.",
            Ipv4Addr::new(10, 0, 0, 2),
        );
        assert!(
            collector
                .push_announcement(&local_instance)
                .unwrap()
                .is_empty()
        );
        let local_host = announcement_with(
            "mxcat-other._mxcat._tcp.local.",
            "mxcat-host.local.",
            Ipv4Addr::new(10, 0, 0, 2),
        );
        assert!(collector.push_announcement(&local_host).unwrap().is_empty());
        let remote = announcement_with(
            "mxcat-remote._MXCAT._TCP.LOCAL.",
            "Remote-Host.LOCAL.",
            Ipv4Addr::new(10, 0, 0, 3),
        );
        assert_eq!(collector.push_announcement(&remote).unwrap().len(), 1);
    }

    fn announcement_with(fullname: &str, hostname: &str, address: Ipv4Addr) -> MdnsAnnouncement {
        MdnsAnnouncement {
            fullname: fullname.to_owned(),
            hostname: hostname.to_owned(),
            port: 19000,
            txt_version: Some(TXT_VERSION_VALUE.to_owned()),
            addresses: vec![address],
        }
    }

    #[test]
    fn build_service_info_validates_dns_sd_hostname() {
        let port = Port::new(19000).unwrap();
        let ip = Ipv4Addr::new(10, 77, 0, 1);
        assert!(build_service_info("eth0", ip, port, "label", "host.local.").is_ok());

        let long_label = format!("{}.local.", "a".repeat(64));
        let long_total = format!(
            "{}.{}.{}.{}.local.",
            "a".repeat(63),
            "b".repeat(63),
            "c".repeat(63),
            "d".repeat(63)
        );
        for hostname in [
            ".local.",
            "bad..local.",
            "host.example",
            r"host\.local.",
            r"host\q.local.",
            "bad host.local.",
            "bad_host.local.",
            "host-.local.",
            "-host.local.",
            long_label.as_str(),
            long_total.as_str(),
        ] {
            assert_eq!(
                build_service_info("eth0", ip, port, "label", hostname).err(),
                Some(MdnsError::InvalidMetadata),
                "{hostname}"
            );
        }
    }
}
