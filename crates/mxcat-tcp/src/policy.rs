// SPDX-FileCopyrightText: 2026 mxcat contributors
// SPDX-License-Identifier: MPL-2.0

//! Listener target pinning, interface selection, source filtering and local
//! bind policy.
//!
//! Target hostnames are resolved once per listener generation using the
//! daemon's resolver. The complete answer set is validated and then pinned as
//! socket addresses. Connection code consumes only the pin set and never
//! resolves the original hostname again. The local-owner detail hooks in this
//! module are not for remote offers, SDP, OPEN frames or redacted logs.

use std::fmt;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV4, SocketAddrV6, ToSocketAddrs};
use std::time::Duration;

use mxcat_core::model::{InterfaceName, IpFamily, validate_application_addr};
use mxcat_core::{BindSpec, Generation, Port, SourcePrefix, TargetEndpoint};

use crate::endpoint::{TcpError, TcpResult, normalize_ip};

/// Default overall budget for one listener-to-target connection attempt set.
pub const DEFAULT_TARGET_CONNECT_BUDGET: Duration = Duration::from_secs(5);

/// Local warning shown before accepting clients on a non-loopback bind.
pub const LAN_SHARING_WARNING: &str = "LAN sharing warning: this connector socket is reachable from other devices on the local network. Those devices share this workstation's authorized mxcat session and are not individually authenticated by mxcat; rely on source filtering, host firewall rules, application authentication and application TLS.";

/// Mockable listener-side hostname resolver.
pub trait TargetResolver: Send + Sync {
    /// Resolve a DNS host to all returned IP addresses.
    fn resolve(&self, host: &str, port: Port) -> TcpResult<Vec<IpAddr>>;
}

/// Real OS resolver used during listener setup.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct OsTargetResolver;

impl TargetResolver for OsTargetResolver {
    fn resolve(&self, host: &str, port: Port) -> TcpResult<Vec<IpAddr>> {
        let addrs = (host, port.get()).to_socket_addrs().map_err(|_| {
            TcpError::TargetResolutionFailed(
                "OS resolver failed for the target hostname".to_owned(),
            )
        })?;
        Ok(addrs.map(|addr| addr.ip()).collect())
    }
}

/// Configuration for one listener target pin.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TargetPinConfig {
    connect_budget: Duration,
}

impl Default for TargetPinConfig {
    fn default() -> Self {
        Self {
            connect_budget: DEFAULT_TARGET_CONNECT_BUDGET,
        }
    }
}

impl TargetPinConfig {
    /// Built-in five-second connect budget.
    pub fn new() -> Self {
        Self::default()
    }

    /// Override the overall budget. Zero is rejected.
    pub fn with_connect_budget(mut self, budget: Duration) -> TcpResult<Self> {
        if budget.is_zero() {
            return Err(TcpError::InvalidEndpoint(
                "target connect budget must be positive".to_owned(),
            ));
        }
        self.connect_budget = budget;
        Ok(self)
    }

    /// Configured overall connect budget.
    pub const fn connect_budget(&self) -> Duration {
        self.connect_budget
    }
}

/// Local-owner-only view of a pinned target, including host and addresses.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LocalTargetDetail {
    /// Original DNS host or literal IP for local diagnostics.
    pub host: Option<String>,
    /// Fixed target port.
    pub port: Port,
    /// Listener generation this pin belongs to.
    pub generation: Generation,
    /// Pinned socket addresses for this generation.
    pub addresses: Vec<SocketAddr>,
    /// Overall connect budget for retries over this pin set.
    pub connect_budget: Duration,
}

/// Pure retry plan over pinned socket addresses with an overall deadline.
///
/// Connection code uses [`Self::attempt`] with elapsed time measured from the
/// start of the attempt set. It never receives a resolver or a hostname.
#[derive(Clone, PartialEq, Eq)]
pub struct PinnedConnectPlan {
    addresses: Vec<SocketAddr>,
    generation: Generation,
    budget: Duration,
}

impl PinnedConnectPlan {
    /// Pinned addresses eligible for connection attempts.
    pub fn addresses(&self) -> &[SocketAddr] {
        &self.addresses
    }

    /// Listener generation bound into this pin plan.
    pub const fn generation(&self) -> Generation {
        self.generation
    }

    /// Overall connection budget.
    pub const fn budget(&self) -> Duration {
        self.budget
    }

    /// Whether time remains in the overall connect budget.
    pub fn has_budget(&self, elapsed: Duration) -> bool {
        elapsed < self.budget
    }

    /// Next pinned address to try, or `None` when the budget is exhausted.
    ///
    /// Retries cycle only through the pinned set. No hostname lookup occurs.
    pub fn attempt(&self, attempt_index: usize, elapsed: Duration) -> Option<SocketAddr> {
        if self.addresses.is_empty() || elapsed >= self.budget {
            return None;
        }
        self.addresses
            .get(attempt_index % self.addresses.len())
            .copied()
    }
}

impl fmt::Debug for PinnedConnectPlan {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PinnedConnectPlan")
            .field("generation", &self.generation)
            .field("address_count", &self.addresses.len())
            .field("budget", &self.budget)
            .finish()
    }
}

/// Target addresses resolved and approved for one listener generation.
#[derive(Clone, PartialEq, Eq)]
pub struct PinnedTarget {
    endpoint: TargetEndpoint,
    generation: Generation,
    port: Port,
    addresses: Vec<SocketAddr>,
    connect_budget: Duration,
}

impl PinnedTarget {
    /// Resolve and pin a target for one listener generation.
    ///
    /// Literal endpoints never call the resolver. DNS answers are validated as
    /// a complete set; any forbidden answer rejects the whole set with
    /// [`TcpError::TargetAddressDenied`]. An empty or failed lookup returns
    /// [`TcpError::TargetResolutionFailed`].
    pub fn resolve(
        endpoint: &TargetEndpoint,
        resolver: &dyn TargetResolver,
        generation: Generation,
        config: &TargetPinConfig,
    ) -> TcpResult<Self> {
        if config.connect_budget.is_zero() {
            return Err(TcpError::InvalidEndpoint(
                "target connect budget must be positive".to_owned(),
            ));
        }
        endpoint.validate().map_err(|error| {
            if endpoint
                .as_literal()
                .is_some_and(|addr| Port::new(addr.port()).is_err())
            {
                TcpError::InvalidEndpoint(format!(
                    "invalid target endpoint: {}",
                    error.detail().unwrap_or("malformed port")
                ))
            } else if endpoint.as_literal().is_some() {
                TcpError::TargetAddressDenied(format!(
                    "target address denied: {}",
                    error
                        .detail()
                        .unwrap_or("outside permitted application ranges")
                ))
            } else {
                TcpError::InvalidEndpoint(format!(
                    "invalid target endpoint: {}",
                    error.detail().unwrap_or("malformed host")
                ))
            }
        })?;
        let port = endpoint.port();
        let mut addresses = Vec::new();
        if let Some(literal) = endpoint.as_literal() {
            let ip = validate_application_addr(literal.ip()).map_err(|_| {
                TcpError::TargetAddressDenied(
                    "literal target address is outside permitted application ranges".to_owned(),
                )
            })?;
            addresses.push(SocketAddr::new(ip, port.get()));
        } else {
            let Some(host) = endpoint.dns_host() else {
                return Err(TcpError::InvalidEndpoint(
                    "target endpoint has neither a literal address nor a DNS host".to_owned(),
                ));
            };
            let resolved = resolver.resolve(host, port)?;
            if resolved.is_empty() {
                return Err(TcpError::TargetResolutionFailed(
                    "target hostname resolved to no addresses".to_owned(),
                ));
            }
            let mut approved = Vec::with_capacity(resolved.len());
            for ip in resolved {
                let normalized = validate_application_addr(ip).map_err(|_| {
                    TcpError::TargetAddressDenied(
                        "target resolution returned a forbidden address; the whole answer set is rejected"
                            .to_owned(),
                    )
                })?;
                let addr = SocketAddr::new(normalized, port.get());
                if !approved.contains(&addr) {
                    approved.push(addr);
                }
            }
            addresses = approved;
        }
        if addresses.is_empty() {
            return Err(TcpError::TargetResolutionFailed(
                "target resolved to no approved addresses".to_owned(),
            ));
        }
        Ok(Self {
            endpoint: endpoint.clone(),
            generation,
            port,
            addresses,
            connect_budget: config.connect_budget,
        })
    }

    /// Listener generation bound into this pin.
    pub const fn generation(&self) -> Generation {
        self.generation
    }

    /// Fixed target port.
    pub const fn port(&self) -> Port {
        self.port
    }

    /// Pinned socket addresses for this generation.
    pub fn addresses(&self) -> &[SocketAddr] {
        &self.addresses
    }

    /// Alias for [`Self::addresses`] for connection code.
    pub fn pinned_addresses(&self) -> &[SocketAddr] {
        &self.addresses
    }

    /// Overall connect budget for retries over this pin set.
    pub const fn connect_budget(&self) -> Duration {
        self.connect_budget
    }

    /// Build a reconnect-free retry plan over the pinned addresses.
    pub fn connect_plan(&self) -> PinnedConnectPlan {
        PinnedConnectPlan {
            addresses: self.addresses.clone(),
            generation: self.generation,
            budget: self.connect_budget,
        }
    }

    /// Local-owner-only detail including host and pinned addresses.
    pub fn local_owner_detail(&self) -> LocalTargetDetail {
        LocalTargetDetail {
            host: self
                .endpoint
                .dns_host()
                .map(str::to_owned)
                .or_else(|| self.endpoint.as_literal().map(|addr| addr.ip().to_string())),
            port: self.port,
            generation: self.generation,
            addresses: self.addresses.clone(),
            connect_budget: self.connect_budget,
        }
    }

    /// Redacted summary safe for local logs and diagnostics.
    pub fn redacted_summary(&self) -> String {
        format!(
            "target(<redacted> port={} generation={})",
            self.port, self.generation
        )
    }

    /// Revalidate the pin without resolving anything.
    pub fn validate(&self) -> TcpResult<()> {
        if self.connect_budget.is_zero() || self.addresses.is_empty() {
            return Err(TcpError::InvalidEndpoint(
                "invalid pinned target".to_owned(),
            ));
        }
        for addr in &self.addresses {
            let normalized = validate_application_addr(addr.ip()).map_err(|_| {
                TcpError::TargetAddressDenied(
                    "pinned target address is outside permitted application ranges".to_owned(),
                )
            })?;
            if normalized != addr.ip() || addr.port() != self.port.get() {
                return Err(TcpError::InvalidEndpoint(
                    "pinned target address is not canonical".to_owned(),
                ));
            }
        }
        Ok(())
    }
}

impl fmt::Debug for PinnedTarget {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PinnedTarget")
            .field("generation", &self.generation)
            .field("port", &self.port)
            .field("address_count", &self.addresses.len())
            .field("target", &"<redacted>")
            .field("connect_budget", &self.connect_budget)
            .finish()
    }
}

impl fmt::Display for PinnedTarget {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.redacted_summary())
    }
}

/// Listener target state pinned for one generation.
///
/// [`Self::renew`] with the current generation returns without invoking the
/// resolver. A newer generation resolves and validates the complete answer
/// set again; a failed new resolution leaves the old pin untouched.
#[derive(Clone)]
pub struct ListenerTargetPin {
    endpoint: TargetEndpoint,
    generation: Generation,
    pinned: PinnedTarget,
}

impl ListenerTargetPin {
    /// Resolve and establish the initial pin for one listener generation.
    pub fn establish(
        endpoint: TargetEndpoint,
        resolver: &dyn TargetResolver,
        generation: Generation,
        config: &TargetPinConfig,
    ) -> TcpResult<Self> {
        let pinned = PinnedTarget::resolve(&endpoint, resolver, generation, config)?;
        Ok(Self {
            endpoint,
            generation,
            pinned,
        })
    }

    /// Current listener generation.
    pub const fn generation(&self) -> Generation {
        self.generation
    }

    /// Current pinned target.
    pub const fn pinned(&self) -> &PinnedTarget {
        &self.pinned
    }

    /// Retry plan over the current pin set.
    pub fn connect_plan(&self) -> PinnedConnectPlan {
        self.pinned.connect_plan()
    }

    /// Redacted summary safe for local logs and diagnostics.
    pub fn redacted_summary(&self) -> String {
        format!(
            "listener-target(generation={} port={})",
            self.generation,
            self.pinned.port()
        )
    }

    /// Renew the pin for a listener generation.
    ///
    /// The same generation keeps the existing pin without resolving. A stale
    /// generation is rejected. A newer generation re-resolves the stored
    /// endpoint through the daemon resolver and atomically replaces the pin.
    pub fn renew(
        &mut self,
        resolver: &dyn TargetResolver,
        generation: Generation,
        config: &TargetPinConfig,
    ) -> TcpResult<()> {
        if generation == self.generation {
            return Ok(());
        }
        if generation < self.generation {
            return Err(TcpError::InvalidEndpoint(
                "listener generation is older than the current pin".to_owned(),
            ));
        }
        let pinned = PinnedTarget::resolve(&self.endpoint, resolver, generation, config)?;
        self.generation = generation;
        self.pinned = pinned;
        Ok(())
    }

    /// Replace the configured target for a strictly newer listener generation.
    pub fn renew_with_target(
        &mut self,
        endpoint: TargetEndpoint,
        resolver: &dyn TargetResolver,
        generation: Generation,
        config: &TargetPinConfig,
    ) -> TcpResult<()> {
        if generation <= self.generation {
            return Err(TcpError::InvalidEndpoint(
                "changing the target requires a new listener generation".to_owned(),
            ));
        }
        let pinned = PinnedTarget::resolve(&endpoint, resolver, generation, config)?;
        self.endpoint = endpoint;
        self.generation = generation;
        self.pinned = pinned;
        Ok(())
    }
}

impl fmt::Debug for ListenerTargetPin {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ListenerTargetPin")
            .field("generation", &self.generation)
            .field("pinned", &self.pinned)
            .finish()
    }
}

impl fmt::Display for ListenerTargetPin {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.redacted_summary())
    }
}

/// Mockable local interface address lookup.
pub trait InterfaceLookup: Send + Sync {
    /// All addresses currently assigned to one named interface.
    fn interface_addresses(&self, interface: &str) -> TcpResult<Vec<IpAddr>>;
    /// All addresses currently assigned to any local interface.
    fn local_addresses(&self) -> TcpResult<Vec<IpAddr>>;
}

/// Real OS interface lookup backed by `getifaddrs`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct OsInterfaceLookup;

impl InterfaceLookup for OsInterfaceLookup {
    fn interface_addresses(&self, interface: &str) -> TcpResult<Vec<IpAddr>> {
        #[cfg(any(target_os = "linux", target_os = "android"))]
        {
            collect_os_addresses(Some(interface)).map_err(|error| {
                TcpError::BindAddressRequired(format!(
                    "OS interface address lookup failed: {error}"
                ))
            })
        }
        #[cfg(not(any(target_os = "linux", target_os = "android")))]
        {
            let _ = interface;
            Err(TcpError::BindAddressRequired(
                "OS interface lookup is unsupported on this platform".to_owned(),
            ))
        }
    }

    fn local_addresses(&self) -> TcpResult<Vec<IpAddr>> {
        #[cfg(any(target_os = "linux", target_os = "android"))]
        {
            collect_os_addresses(None).map_err(|error| {
                TcpError::BindNotLocal(format!("OS local address lookup failed: {error}"))
            })
        }
        #[cfg(not(any(target_os = "linux", target_os = "android")))]
        {
            Err(TcpError::BindNotLocal(
                "OS local address lookup is unsupported on this platform".to_owned(),
            ))
        }
    }
}

#[cfg(any(target_os = "linux", target_os = "android"))]
fn collect_os_addresses(filter: Option<&str>) -> Result<Vec<IpAddr>, nix::errno::Errno> {
    let mut addresses = Vec::new();
    for ifaddr in nix::ifaddrs::getifaddrs()? {
        if let Some(name) = filter
            && ifaddr.interface_name != name
        {
            continue;
        }
        let Some(address) = ifaddr.address else {
            continue;
        };
        if let Some(v4) = address.as_sockaddr_in() {
            addresses.push(IpAddr::V4(v4.ip()));
        } else if let Some(v6) = address.as_sockaddr_in6() {
            addresses.push(IpAddr::V6(v6.ip()));
        }
    }
    Ok(addresses)
}

/// Resolve a named interface to exactly one eligible IPv4 address.
///
/// Eligible means IPv4 after mapped normalization and inside the permitted
/// application address policy. Zero or several eligible addresses fail with
/// [`TcpError::BindAddressRequired`] suggesting `--bind`; the lookup never
/// silently chooses a network interface address.
pub fn resolve_interface_v4(name: &str, lookup: &dyn InterfaceLookup) -> TcpResult<Ipv4Addr> {
    InterfaceName::new(name).map_err(|error| {
        TcpError::InvalidEndpoint(format!(
            "invalid interface name: {}",
            error.detail().unwrap_or("rejected")
        ))
    })?;
    let addresses = lookup.interface_addresses(name)?;
    let mut eligible: Vec<Ipv4Addr> = Vec::new();
    for address in addresses {
        let normalized = normalize_ip(address);
        if let IpAddr::V4(v4) = normalized
            && validate_application_addr(IpAddr::V4(v4)).is_ok()
            && !eligible.contains(&v4)
        {
            eligible.push(v4);
        }
    }
    match eligible.as_slice() {
        [only] => Ok(*only),
        [] => Err(TcpError::BindAddressRequired(format!(
            "interface `{name}` has no eligible IPv4 address; specify --bind IP:PORT"
        ))),
        _ => Err(TcpError::BindAddressRequired(format!(
            "interface `{name}` has more than one eligible IPv4 address; specify --bind IP:PORT"
        ))),
    }
}

/// Source admission decision for one accepted TCP peer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SourceDecision {
    /// Peer may proceed toward stream authorization and target connection.
    Allowed,
    /// Peer must be dropped before any stream or target connection is made.
    Denied,
}

impl SourceDecision {
    /// Whether the peer is allowed.
    pub const fn is_allowed(self) -> bool {
        matches!(self, Self::Allowed)
    }

    /// Whether the peer is denied.
    pub const fn is_denied(self) -> bool {
        matches!(self, Self::Denied)
    }
}

/// Local source restriction for a prepared bind.
#[derive(Clone, PartialEq, Eq)]
pub struct SourcePolicy {
    kind: SourcePolicyKind,
}

#[derive(Clone, PartialEq, Eq)]
enum SourcePolicyKind {
    Loopback,
    Restricted(Vec<SourcePrefix>),
}

impl SourcePolicy {
    fn loopback() -> Self {
        Self {
            kind: SourcePolicyKind::Loopback,
        }
    }

    /// Restricted source policy requiring at least one validated prefix.
    pub fn restricted(prefixes: Vec<SourcePrefix>) -> TcpResult<Self> {
        if prefixes.is_empty() {
            return Err(TcpError::SourcePolicyRequired(
                "a non-loopback bind requires at least one --allow-from CIDR".to_owned(),
            ));
        }
        for prefix in &prefixes {
            prefix.validate().map_err(|error| {
                TcpError::InvalidEndpoint(format!(
                    "invalid --allow-from entry: {}",
                    error.detail().unwrap_or("rejected")
                ))
            })?;
        }
        Ok(Self {
            kind: SourcePolicyKind::Restricted(prefixes),
        })
    }

    /// Whether this is the implicit loopback-only policy.
    pub const fn is_loopback(&self) -> bool {
        matches!(&self.kind, SourcePolicyKind::Loopback)
    }

    /// Explicit allowed source prefixes; empty for a loopback bind.
    pub fn prefixes(&self) -> &[SourcePrefix] {
        match &self.kind {
            SourcePolicyKind::Loopback => &[],
            SourcePolicyKind::Restricted(prefixes) => prefixes,
        }
    }

    /// Apply the source filter to an actual accepted TCP peer address.
    pub fn apply_source_filter(&self, peer_ip: IpAddr) -> SourceDecision {
        let peer = normalize_ip(peer_ip);
        let allowed = match &self.kind {
            SourcePolicyKind::Loopback => peer.is_loopback(),
            SourcePolicyKind::Restricted(prefixes) => {
                prefixes.iter().any(|prefix| prefix.contains(peer))
            }
        };
        if allowed {
            SourceDecision::Allowed
        } else {
            SourceDecision::Denied
        }
    }

    /// Whether the peer is allowed.
    pub fn allows(&self, peer_ip: IpAddr) -> bool {
        self.apply_source_filter(peer_ip).is_allowed()
    }

    fn local_description(&self) -> String {
        match &self.kind {
            SourcePolicyKind::Loopback => "loopback only".to_owned(),
            SourcePolicyKind::Restricted(prefixes) => prefixes
                .iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>()
                .join(", "),
        }
    }
}

impl fmt::Debug for SourcePolicy {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.kind {
            SourcePolicyKind::Loopback => f.write_str("SourcePolicy(loopback)"),
            SourcePolicyKind::Restricted(prefixes) => f
                .debug_struct("SourcePolicy")
                .field("kind", &"restricted")
                .field("prefix_count", &prefixes.len())
                .finish(),
        }
    }
}

/// Effective local bind after interface and port resolution.
#[derive(Clone, PartialEq, Eq)]
pub struct EffectiveBind {
    addr: SocketAddr,
    port: Port,
    policy: SourcePolicy,
    interface: Option<InterfaceName>,
}

impl EffectiveBind {
    /// Canonical socket address to bind.
    pub const fn socket_addr(&self) -> SocketAddr {
        self.addr
    }

    /// Canonical bind IP address.
    pub const fn ip(&self) -> IpAddr {
        self.addr.ip()
    }

    /// Explicit or offered local port.
    pub const fn port(&self) -> Port {
        self.port
    }

    /// Selected interface when the bind came from `--interface`.
    pub const fn interface(&self) -> Option<&InterfaceName> {
        self.interface.as_ref()
    }

    /// Source policy applied to accepted peers.
    pub const fn source_policy(&self) -> &SourcePolicy {
        &self.policy
    }

    /// Apply the source filter to an accepted peer address.
    pub fn apply_source_filter(&self, peer_ip: IpAddr) -> SourceDecision {
        self.policy.apply_source_filter(peer_ip)
    }

    /// Whether the effective bind address is loopback.
    pub fn is_loopback(&self) -> bool {
        self.addr.ip().is_loopback()
    }

    /// Local-owner-only effective bind description for startup display.
    pub fn effective_bind_description(&self) -> String {
        let mut description = self.addr.to_string();
        if let Some(interface) = &self.interface {
            description.push_str(&format!(" on interface {interface}"));
        }
        description.push_str(&format!(
            " (allowed sources: {})",
            self.policy.local_description()
        ));
        description
    }

    /// Redacted bind description safe for logs.
    pub fn redacted_bind_description(&self) -> String {
        format!("<redacted>:{}", self.port)
    }

    /// LAN-sharing warning for local display on a non-loopback bind.
    pub fn lan_sharing_warning(&self) -> Option<String> {
        if self.is_loopback() {
            None
        } else {
            Some(format!(
                "{LAN_SHARING_WARNING} Effective bind: {}.",
                self.effective_bind_description()
            ))
        }
    }

    /// Construct the canonical local listening socket for this bind.
    pub fn bind_listener(&self) -> TcpResult<BoundTcpListener> {
        bind_tcp_listener(self)
    }

    /// Check whether the bound address is still assigned locally.
    ///
    /// Interface binds check the selected interface; other binds check the
    /// host's current local address set. Runtime code stops the job when the
    /// result is [`BoundAddressStatus::Removed`].
    pub fn check_address(&self, lookup: &dyn InterfaceLookup) -> TcpResult<BoundAddressStatus> {
        let ip = normalize_ip(self.addr.ip());
        let addresses = if let Some(interface) = &self.interface {
            lookup.interface_addresses(interface.as_str())?
        } else {
            lookup.local_addresses()?
        };
        let present = addresses
            .into_iter()
            .map(normalize_ip)
            .any(|address| address == ip);
        Ok(if present {
            BoundAddressStatus::Present
        } else {
            BoundAddressStatus::Removed
        })
    }
}

impl fmt::Debug for EffectiveBind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EffectiveBind")
            .field("bind", &"<redacted>")
            .field("port", &self.port)
            .field("loopback", &self.is_loopback())
            .field("interface_selected", &self.interface.is_some())
            .field("source_policy", &self.policy)
            .finish()
    }
}

impl fmt::Display for EffectiveBind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.redacted_bind_description())
    }
}

/// Whether a bound local address remains assigned.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum BoundAddressStatus {
    /// Address is still assigned to the host or selected interface.
    Present,
    /// Address disappeared; runtime code must stop the job.
    Removed,
}

impl BoundAddressStatus {
    /// Whether the status requires stopping the job.
    pub const fn requires_stop(self) -> bool {
        matches!(self, Self::Removed)
    }

    /// Whether the address is still present.
    pub const fn is_present(self) -> bool {
        matches!(self, Self::Present)
    }
}

/// Created local TCP listener plus its effective bind policy.
pub struct BoundTcpListener {
    listener: std::net::TcpListener,
    bind: EffectiveBind,
}

impl BoundTcpListener {
    /// Borrow the standard listening socket, for example to set nonblocking
    /// mode before adopting it into an async runtime.
    pub const fn listener(&self) -> &std::net::TcpListener {
        &self.listener
    }

    /// Canonical local address assigned to the socket.
    pub fn local_addr(&self) -> TcpResult<SocketAddr> {
        self.listener.local_addr().map_err(|error| {
            TcpError::LocalSocketFailure(format!("listener local address unavailable: {error}"))
        })
    }

    /// Effective bind policy for accepted peers.
    pub const fn effective_bind(&self) -> &EffectiveBind {
        &self.bind
    }

    /// Check whether the bound address is still assigned locally.
    pub fn check_address(&self, lookup: &dyn InterfaceLookup) -> TcpResult<BoundAddressStatus> {
        self.bind.check_address(lookup)
    }

    /// Whether the underlying socket has `IPV6_V6ONLY` enabled.
    ///
    /// IPv4 sockets report `false`.
    pub fn ipv6_only(&self) -> TcpResult<bool> {
        match self.bind.addr {
            SocketAddr::V4(_) => Ok(false),
            SocketAddr::V6(_) => {
                #[cfg(any(target_os = "linux", target_os = "android"))]
                {
                    nix::sys::socket::getsockopt(
                        &self.listener,
                        nix::sys::socket::sockopt::Ipv6V6Only,
                    )
                    .map_err(|error| {
                        TcpError::LocalSocketFailure(format!("socket option query failed: {error}"))
                    })
                }
                #[cfg(not(any(target_os = "linux", target_os = "android")))]
                {
                    Err(TcpError::LocalSocketFailure(
                        "socket option query is unsupported on this platform".to_owned(),
                    ))
                }
            }
        }
    }

    /// Consume the guard and return the listening socket.
    pub fn into_std(self) -> std::net::TcpListener {
        self.listener
    }
}

impl fmt::Debug for BoundTcpListener {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BoundTcpListener")
            .field("bind", &self.bind)
            .finish()
    }
}

#[derive(Debug)]
enum BindDescriptor {
    DefaultLoopback,
    Socket(SocketAddr),
    Interface { name: String },
}

fn describe_bind(bind: &BindSpec) -> TcpResult<BindDescriptor> {
    bind.validate().map_err(|error| {
        TcpError::InvalidEndpoint(format!(
            "invalid bind: {}",
            error.detail().unwrap_or("rejected")
        ))
    })?;
    let rendered = bind.to_string();
    let port = bind.port();
    if let Some(rest) = rendered.strip_prefix("interface:") {
        let name = match port {
            Some(port) => rest
                .strip_suffix(&format!(":{port}"))
                .ok_or_else(|| TcpError::InvalidEndpoint("malformed interface bind".to_owned()))?,
            None => rest,
        };
        InterfaceName::new(name).map_err(|error| {
            TcpError::InvalidEndpoint(format!(
                "invalid interface name: {}",
                error.detail().unwrap_or("rejected")
            ))
        })?;
        return Ok(BindDescriptor::Interface {
            name: name.to_owned(),
        });
    }
    if rendered == "127.0.0.1" && port.is_none() && bind.is_loopback() {
        return Ok(BindDescriptor::DefaultLoopback);
    }
    let addr: SocketAddr = rendered
        .parse()
        .map_err(|_| TcpError::InvalidEndpoint("unsupported bind representation".to_owned()))?;
    Ok(BindDescriptor::Socket(addr))
}

/// Validate a bind selection and its source-policy requirements before
/// interface resolution.
///
/// This applies the same loopback, required-source and address-family rules as
/// [`prepare_bind`] and returns stable TCP adapter error codes. The `lo`
/// interface is treated as loopback before resolution; every other interface
/// is treated as non-loopback until [`prepare_bind`] resolves its address.
pub fn validate_source_policy(bind: &BindSpec, allowed_sources: &[SourcePrefix]) -> TcpResult<()> {
    bind.validate().map_err(|error| {
        TcpError::InvalidEndpoint(format!(
            "invalid bind: {}",
            error.detail().unwrap_or("rejected")
        ))
    })?;
    for source in allowed_sources {
        source.validate().map_err(|error| {
            TcpError::InvalidEndpoint(format!(
                "invalid --allow-from entry: {}",
                error.detail().unwrap_or("rejected")
            ))
        })?;
    }
    if bind.is_loopback() {
        if !allowed_sources.is_empty() {
            return Err(TcpError::InvalidEndpoint(
                "--allow-from is rejected for a loopback bind".to_owned(),
            ));
        }
        return Ok(());
    }
    if allowed_sources.is_empty() {
        return Err(TcpError::SourcePolicyRequired(
            "a non-loopback bind requires at least one --allow-from CIDR".to_owned(),
        ));
    }
    let family = bind.family();
    for source in allowed_sources {
        if source.family() != family {
            return Err(TcpError::InvalidEndpoint(
                "source prefix family must match the bind address family".to_owned(),
            ));
        }
    }
    Ok(())
}

/// Resolve a bind specification into the canonical local socket and policy.
///
/// The effective address must already be assigned locally. Explicit IP binds
/// check the host address set; interface binds select exactly one eligible
/// IPv4 address from the named interface. A non-loopback bind requires at
/// least one explicit private-range `--allow-from` prefix of the same family;
/// a loopback bind rejects `--allow-from`.
pub fn prepare_bind(
    bind: &BindSpec,
    allowed_sources: &[SourcePrefix],
    offered_port: Option<Port>,
    lookup: &dyn InterfaceLookup,
) -> TcpResult<EffectiveBind> {
    for prefix in allowed_sources {
        prefix.validate().map_err(|error| {
            TcpError::InvalidEndpoint(format!(
                "invalid --allow-from entry: {}",
                error.detail().unwrap_or("rejected")
            ))
        })?;
    }
    let descriptor = describe_bind(bind)?;
    let port = bind.port().or(offered_port).ok_or_else(|| {
        TcpError::InvalidEndpoint(
            "local port is required when no offered target port is available".to_owned(),
        )
    })?;
    let (ip, interface) = match descriptor {
        BindDescriptor::DefaultLoopback => {
            let loopback = IpAddr::V4(Ipv4Addr::LOCALHOST);
            ensure_local_ip(loopback, lookup)?;
            (loopback, None)
        }
        BindDescriptor::Socket(addr) => {
            let ip = validate_application_addr(addr.ip()).map_err(|_| {
                TcpError::TargetAddressDenied(
                    "bind address is outside permitted application ranges".to_owned(),
                )
            })?;
            ensure_local_ip(ip, lookup)?;
            (ip, None)
        }
        BindDescriptor::Interface { name } => {
            let v4 = resolve_interface_v4(&name, lookup)?;
            let interface = InterfaceName::new(&name).map_err(|error| {
                TcpError::InvalidEndpoint(format!(
                    "invalid interface name: {}",
                    error.detail().unwrap_or("rejected")
                ))
            })?;
            (IpAddr::V4(v4), Some(interface))
        }
    };
    let policy = if ip.is_loopback() {
        if !allowed_sources.is_empty() {
            return Err(TcpError::InvalidEndpoint(
                "--allow-from is rejected for a loopback bind".to_owned(),
            ));
        }
        SourcePolicy::loopback()
    } else {
        if allowed_sources.is_empty() {
            return Err(TcpError::SourcePolicyRequired(
                "a non-loopback bind requires at least one --allow-from CIDR".to_owned(),
            ));
        }
        let family = match ip {
            IpAddr::V4(_) => IpFamily::V4,
            IpAddr::V6(_) => IpFamily::V6,
        };
        for prefix in allowed_sources {
            prefix.validate().map_err(|error| {
                TcpError::InvalidEndpoint(format!(
                    "invalid --allow-from entry: {}",
                    error.detail().unwrap_or("rejected")
                ))
            })?;
            if prefix.family() != family {
                return Err(TcpError::InvalidEndpoint(
                    "source prefix family must match the bind address family".to_owned(),
                ));
            }
        }
        SourcePolicy::restricted(allowed_sources.to_vec())?
    };
    Ok(EffectiveBind {
        addr: SocketAddr::new(ip, port.get()),
        port,
        policy,
        interface,
    })
}

fn ensure_local_ip(ip: IpAddr, lookup: &dyn InterfaceLookup) -> TcpResult<()> {
    let target = normalize_ip(ip);
    let addresses = lookup.local_addresses()?;
    if addresses
        .into_iter()
        .map(normalize_ip)
        .any(|address| address == target)
    {
        Ok(())
    } else {
        Err(TcpError::BindNotLocal(format!(
            "bind address {target} is not assigned locally"
        )))
    }
}

/// Create a local listening socket with IPv6-only set for IPv6 binds.
pub fn bind_tcp_listener(bind: &EffectiveBind) -> TcpResult<BoundTcpListener> {
    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        let listener = create_os_listener(bind.addr)?;
        Ok(BoundTcpListener {
            listener,
            bind: bind.clone(),
        })
    }
    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    {
        let _ = bind;
        Err(TcpError::LocalSocketFailure(
            "socket binding is unsupported on this platform".to_owned(),
        ))
    }
}

#[cfg(any(target_os = "linux", target_os = "android"))]
fn create_os_listener(addr: SocketAddr) -> TcpResult<std::net::TcpListener> {
    use std::os::fd::AsRawFd;

    use nix::errno::Errno;
    use nix::sys::socket::{
        AddressFamily, Backlog, SockFlag, SockProtocol, SockType, SockaddrIn, SockaddrIn6, bind,
        listen, setsockopt, socket,
        sockopt::{Ipv6V6Only, ReuseAddr},
    };

    fn map_errno(error: Errno) -> TcpError {
        match error {
            Errno::EADDRINUSE => {
                TcpError::AddressInUse("local bind address is already in use".to_owned())
            }
            Errno::EADDRNOTAVAIL => TcpError::BindNotLocal(
                "requested bind address is not available on this host".to_owned(),
            ),
            other => TcpError::LocalSocketFailure(format!("socket operation failed: {other}")),
        }
    }

    let domain = match addr {
        SocketAddr::V4(_) => AddressFamily::Inet,
        SocketAddr::V6(_) => AddressFamily::Inet6,
    };
    let fd = socket(
        domain,
        SockType::Stream,
        SockFlag::SOCK_CLOEXEC,
        SockProtocol::Tcp,
    )
    .map_err(map_errno)?;
    setsockopt(&fd, ReuseAddr, &true).map_err(map_errno)?;
    match addr {
        SocketAddr::V4(v4) => {
            let sockaddr = SockaddrIn::from(v4);
            bind(fd.as_raw_fd(), &sockaddr).map_err(map_errno)?;
        }
        SocketAddr::V6(v6) => {
            setsockopt(&fd, Ipv6V6Only, &true).map_err(map_errno)?;
            let sockaddr = SockaddrIn6::from(v6);
            bind(fd.as_raw_fd(), &sockaddr).map_err(map_errno)?;
        }
    }
    let backlog = Backlog::new(128).map_err(map_errno)?;
    listen(&fd, backlog).map_err(map_errno)?;
    Ok(std::net::TcpListener::from(fd))
}

/// Convenience re-export for callers that build an address from raw parts.
pub fn canonical_socket_addr(ip: IpAddr, port: Port) -> SocketAddr {
    let ip = normalize_ip(ip);
    match ip {
        IpAddr::V4(v4) => SocketAddr::V4(SocketAddrV4::new(v4, port.get())),
        IpAddr::V6(v6) => SocketAddr::V6(SocketAddrV6::new(v6, port.get(), 0, 0)),
    }
}
