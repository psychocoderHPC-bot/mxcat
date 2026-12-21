// SPDX-FileCopyrightText: 2026 mxcat contributors
// SPDX-License-Identifier: MPL-2.0

//! Typed signaling backend selection and local signaling policy specifications.
//!
//! Matrix remains the default backend. Local `direct` and `mdns` modes are
//! explicit, never selected as a fallback, and carry validated local policy
//! inputs: signaling bind/peer endpoints, multicast/ICE interface selectors,
//! mDNS signaling port, identity directory reference and startup deadline.
//!
//! Local modes ignore inherited Matrix STUN defaults, require TURN off and
//! reject explicit STUN URIs, Matrix TURN and relay-only policies with
//! `LOCAL_POLICY_UNSUPPORTED`.

use std::fmt;
use std::net::{IpAddr, SocketAddr};
use std::str::FromStr;

use crate::error::{CoreError, CoreResult};
use crate::local::IdentityDir;
use crate::model::{
    DurationMs, IcePolicy, InterfaceName, IpFamily, SourcePrefix, StunPolicy, TurnMode,
    validate_application_addr,
};

/// ALPN protocol identifier for the authenticated direct signaling stream.
pub const SIGNALING_ALPN: &str = "mxcat-signal/1";
/// Default local connect/discover startup deadline (15 s).
pub const DEFAULT_LOCAL_STARTUP_TIMEOUT: DurationMs = DurationMs::from_millis(15_000);
/// Minimum local connect/discover startup deadline (100 ms).
pub const MIN_LOCAL_STARTUP_TIMEOUT: DurationMs = DurationMs::from_millis(100);
/// Maximum local connect/discover startup deadline (3600 s).
pub const MAX_LOCAL_STARTUP_TIMEOUT: DurationMs = DurationMs::from_millis(3_600_000);
/// TLS handshake deadline applied within the local startup budget (5 s).
pub const LOCAL_TLS_HANDSHAKE_TIMEOUT: DurationMs = DurationMs::from_millis(5_000);
/// Minimum local connection retry backoff (100 ms).
pub const LOCAL_RETRY_BACKOFF_MIN: DurationMs = DurationMs::from_millis(100);
/// Maximum local connection retry backoff (1 s).
pub const LOCAL_RETRY_BACKOFF_MAX: DurationMs = DurationMs::from_millis(1_000);
/// DNS-SD service type advertised by local mDNS listeners.
pub const MDNS_SERVICE_TYPE: &str = "_mxcat._tcp.local.";
/// Minimal mDNS TXT record retained for local discovery.
pub const MDNS_TXT_VERSION: &str = "v=1";
/// Required suffix for unique mDNS host names.
pub const MDNS_HOST_SUFFIX: &str = ".local.";
/// Default mDNS listener signaling port; zero requests an ephemeral port.
pub const MDNS_DEFAULT_SIGNAL_PORT: u16 = 0;
/// Maximum DNS-SD instance label length in bytes.
pub const MAX_MDNS_INSTANCE_LABEL_LEN: usize = 63;
/// Default random per-listener instance label length in bytes.
pub const MDNS_INSTANCE_LABEL_DEFAULT_LEN: usize = 16;
/// Maximum untrusted discovery candidates retained for one query.
pub const MAX_LOCAL_DISCOVERY_CANDIDATES: usize = 32;
/// Maximum concurrent mDNS probes issued per discovery query.
pub const MAX_CONCURRENT_LOCAL_PROBES: usize = 8;
/// Maximum trusted local offers retained for one discovery window.
pub const MAX_LOCAL_DISCOVERY_OFFERS: usize = 64;
/// Maximum concurrent pending local handshakes.
///
/// Matches `mxcat_protocol::MAX_PENDING_SIGNAL_HANDSHAKES` and the local
/// transport defaults documented in `docs/local-signaling.md`.
pub const MAX_PENDING_LOCAL_HANDSHAKES: usize = 16;
/// Size of fresh local listener/request identifiers in bytes.
pub const LOCAL_ID_BYTES: usize = 16;
/// Size of fresh local listener/request identifiers in lowercase hex.
pub const LOCAL_ID_HEX_LEN: usize = 32;

/// Signaling backend selection. Matrix is the built-in default.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum SignalingMode {
    /// Existing Matrix encrypted signaling and approval workflow.
    #[default]
    Matrix,
    /// Explicit authenticated direct signaling endpoint; never browses multicast.
    Direct,
    /// DNS-SD discovery plus authenticated direct signaling.
    Mdns,
}

impl SignalingMode {
    /// Parse the explicit `--signaling` selector.
    ///
    /// `memory` is deliberately rejected: memory transports are test-only and
    /// have no public command-line selector.
    pub fn parse(value: &str) -> CoreResult<Self> {
        match value {
            "matrix" => Ok(Self::Matrix),
            "direct" => Ok(Self::Direct),
            "mdns" => Ok(Self::Mdns),
            "memory" => Err(CoreError::invalid_spec(
                "`memory` signaling is test-only and has no public mode",
            )),
            _ => Err(CoreError::invalid_spec(
                "signaling mode must be matrix, direct or mdns",
            )),
        }
    }

    /// Stable selector string.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Matrix => "matrix",
            Self::Direct => "direct",
            Self::Mdns => "mdns",
        }
    }

    /// Whether this is an explicit local signaling mode.
    pub const fn is_local(self) -> bool {
        !matches!(self, Self::Matrix)
    }
}

impl fmt::Display for SignalingMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for SignalingMode {
    type Err = CoreError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s)
    }
}

/// Job role for a signaling specification.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SignalingRole {
    /// Listener service owner.
    Listen,
    /// Connector requesting a service.
    Connect,
    /// Discovery-only query without reservation or session.
    Discover,
}

impl SignalingRole {
    /// Stable role identifier.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Listen => "listen",
            Self::Connect => "connect",
            Self::Discover => "discover",
        }
    }

    /// Whether this role resolves a remote endpoint and honors the startup deadline.
    pub const fn is_remote(self) -> bool {
        matches!(self, Self::Connect | Self::Discover)
    }
}

/// Matrix signaling specification.
///
/// The Matrix backend keeps the existing Matrix policy and ICE behavior
/// unchanged; this type exists so [`SignalingSpec`] has an explicit default.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct MatrixSpec;

impl MatrixSpec {
    /// Construct the default Matrix specification.
    pub const fn new() -> Self {
        Self
    }

    /// Revalidate the Matrix specification.
    pub const fn validate(&self) -> CoreResult<()> {
        Ok(())
    }
}

/// Validate a direct signaling bind or peer address.
///
/// Local signaling permits loopback, RFC 1918 IPv4, IPv6 unique-local and
/// IPv4 link-local unicast addresses (`169.254.0.0/16`). IPv6 link-local
/// addresses (`fe80::/10`) are rejected because their interface scope ID
/// cannot be represented by `IpAddr` and the endpoint types do not preserve a
/// zone identifier. IPv4-mapped IPv6 addresses are normalized before the
/// policy check. Wildcards, broadcast, multicast and public addresses remain
/// rejected. Application targets continue to use [`validate_application_addr`],
/// which rejects link-local addresses.
pub fn validate_signal_addr(ip: IpAddr) -> CoreResult<IpAddr> {
    let normalized = match ip {
        IpAddr::V4(v4) => IpAddr::V4(v4),
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => IpAddr::V4(v4),
            None => IpAddr::V6(v6),
        },
    };
    let permitted = match normalized {
        IpAddr::V4(v4) => {
            !v4.is_unspecified()
                && !v4.is_broadcast()
                && !v4.is_multicast()
                && (v4.is_link_local() || validate_application_addr(IpAddr::V4(v4)).is_ok())
        }
        IpAddr::V6(v6) => {
            !v6.is_unspecified()
                && !v6.is_multicast()
                && validate_application_addr(IpAddr::V6(v6)).is_ok()
        }
    };
    if permitted {
        Ok(normalized)
    } else if matches!(normalized, IpAddr::V6(v6) if v6.is_unicast_link_local()) {
        Err(CoreError::invalid_spec(
            "IPv6 link-local signaling addresses are unsupported because interface scope IDs are not preserved",
        ))
    } else {
        Err(CoreError::invalid_spec(
            "signaling address must be loopback, RFC 1918 IPv4, IPv6 unique-local or IPv4 link-local unicast",
        ))
    }
}

fn parse_numeric_socket_addr(input: &str, what: &str) -> CoreResult<SocketAddr> {
    if input.is_empty() || !input.is_ascii() {
        return Err(CoreError::invalid_spec(format!(
            "{what} must be a numeric IP:PORT endpoint"
        )));
    }
    if input.bytes().any(|byte| {
        byte.is_ascii_control()
            || byte.is_ascii_whitespace()
            || matches!(byte, b'@' | b'/' | b'?' | b'#' | b'*' | b'%')
    }) {
        return Err(CoreError::invalid_spec(format!(
            "{what} contains a forbidden character or credential"
        )));
    }
    let (ip, port_text) = if let Some(rest) = input.strip_prefix('[') {
        let Some((inside, after)) = rest.split_once(']') else {
            return Err(CoreError::invalid_spec(format!(
                "bracketed IPv6 {what} is missing closing bracket"
            )));
        };
        if inside.is_empty() || after.contains(']') {
            return Err(CoreError::invalid_spec(format!(
                "malformed bracketed IPv6 {what}"
            )));
        }
        let Some(port_text) = after.strip_prefix(':') else {
            return Err(CoreError::invalid_spec(format!(
                "{what} requires an explicit port"
            )));
        };
        let ipv6: std::net::Ipv6Addr = inside
            .parse()
            .map_err(|_| CoreError::invalid_spec(format!("invalid IPv6 {what} address")))?;
        (IpAddr::V6(ipv6), port_text)
    } else {
        if input.contains('[') || input.contains(']') {
            return Err(CoreError::invalid_spec(format!(
                "bracketed address must start the {what} endpoint"
            )));
        }
        if input.matches(':').count() != 1 {
            return Err(CoreError::invalid_spec(format!(
                "{what} requires numeric IP:PORT with IPv6 in brackets"
            )));
        }
        let Some((host, port_text)) = input.split_once(':') else {
            return Err(CoreError::invalid_spec(format!("{what} requires IP:PORT")));
        };
        if host.is_empty() {
            return Err(CoreError::invalid_spec(format!("{what} host is empty")));
        }
        let ip: IpAddr = host.parse().map_err(|_| {
            CoreError::invalid_spec(format!("{what} requires a numeric IP address"))
        })?;
        (ip, port_text)
    };
    if port_text.is_empty() || !port_text.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err(CoreError::invalid_spec(format!(
            "{what} port must be a decimal number in the range 0 to 65535"
        )));
    }
    let port: u16 = port_text.parse().map_err(|_| {
        CoreError::invalid_spec(format!("{what} port must be in the range 0 to 65535"))
    })?;
    let ip = validate_signal_addr(ip).map_err(|_| {
        CoreError::invalid_spec(format!(
            "{what} must be a loopback, RFC 1918 IPv4, IPv6 unique-local or IPv4 link-local unicast address; IPv6 link-local is unsupported"
        ))
    })?;
    Ok(SocketAddr::new(ip, port))
}

/// Validated direct listener signaling bind endpoint.
///
/// Numeric loopback, RFC 1918 IPv4, IPv6 unique-local and IPv4 link-local
/// unicast addresses are accepted. Wildcards, broadcast, multicast, public and
/// IPv6 link-local addresses are rejected. Port zero requires the explicit
/// test-harness constructor.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct SignalBind {
    addr: SocketAddr,
    ephemeral: bool,
}

impl SignalBind {
    /// Parse `IP:PORT` for a direct listener. Nonzero ports only.
    pub fn parse(input: &str) -> CoreResult<Self> {
        Self::parse_internal(input, false)
    }

    /// Parse `IP:PORT` for a test harness that consumes the actual bound port.
    ///
    /// Port zero is accepted only through this constructor.
    pub fn parse_for_test_harness(input: &str) -> CoreResult<Self> {
        Self::parse_internal(input, true)
    }

    fn parse_internal(input: &str, allow_zero: bool) -> CoreResult<Self> {
        let addr = parse_numeric_socket_addr(input, "signal bind")?;
        Self::from_socket_addr_internal(addr, allow_zero)
    }

    /// Construct from a literal socket address with a nonzero port.
    pub fn from_socket_addr(addr: SocketAddr) -> CoreResult<Self> {
        Self::from_socket_addr_internal(addr, false)
    }

    /// Construct from a literal socket address for a test harness.
    pub fn from_socket_addr_for_test_harness(addr: SocketAddr) -> CoreResult<Self> {
        Self::from_socket_addr_internal(addr, true)
    }

    fn from_socket_addr_internal(addr: SocketAddr, allow_zero: bool) -> CoreResult<Self> {
        let ip = validate_signal_addr(addr.ip()).map_err(|_| {
            CoreError::invalid_spec(
                "signal bind must be a loopback, RFC 1918 IPv4, IPv6 unique-local or IPv4 link-local unicast address; IPv6 link-local is unsupported",
            )
        })?;
        let addr = SocketAddr::new(ip, addr.port());
        if addr.port() == 0 && !allow_zero {
            return Err(CoreError::invalid_spec(
                "signal bind port must be nonzero; port 0 is test-harness only",
            ));
        }
        Ok(Self {
            addr,
            ephemeral: addr.port() == 0,
        })
    }

    /// Revalidate the bind endpoint and port policy.
    pub fn validate(&self) -> CoreResult<()> {
        let ip = validate_signal_addr(self.addr.ip()).map_err(|_| {
            CoreError::invalid_spec(
                "signal bind must be loopback, private or IPv4 link-local unicast; IPv6 link-local is unsupported",
            )
        })?;
        if ip != self.addr.ip() {
            return Err(CoreError::invalid_spec(
                "signal bind address must already be normalized",
            ));
        }
        if self.addr.port() == 0 && !self.ephemeral {
            return Err(CoreError::invalid_spec(
                "signal bind port zero requires test-harness mode",
            ));
        }
        Ok(())
    }

    /// Bound socket address (port zero when ephemeral).
    pub const fn socket_addr(&self) -> SocketAddr {
        self.addr
    }

    /// Selected local IP address.
    pub const fn ip(&self) -> IpAddr {
        self.addr.ip()
    }

    /// Selected port, possibly zero for a test harness.
    pub const fn port(&self) -> u16 {
        self.addr.port()
    }

    /// Whether the listen socket uses an OS-assigned ephemeral port.
    pub const fn is_ephemeral(&self) -> bool {
        self.ephemeral
    }
}

impl fmt::Display for SignalBind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.addr)
    }
}

/// Validated direct connector or discover peer signaling endpoint.
///
/// The peer must be a numeric unicast address with a nonzero port. Loopback,
/// RFC 1918 IPv4, IPv6 unique-local and IPv4 link-local unicast addresses are
/// accepted. Public, wildcard, broadcast, multicast, DNS and IPv6 link-local
/// endpoints are rejected. A peer endpoint is signaling metadata and is never
/// an application destination.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct PeerEndpoint {
    addr: SocketAddr,
}

impl PeerEndpoint {
    /// Parse a numeric unicast `IP:PORT` peer endpoint.
    pub fn parse(input: &str) -> CoreResult<Self> {
        let addr = parse_numeric_socket_addr(input, "peer endpoint")?;
        Self::from_socket_addr(addr)
    }

    /// Construct from a validated literal peer socket address.
    pub fn from_socket_addr(addr: SocketAddr) -> CoreResult<Self> {
        if addr.port() == 0 {
            return Err(CoreError::invalid_spec(
                "peer endpoint port must be nonzero",
            ));
        }
        let ip = validate_signal_addr(addr.ip()).map_err(|_| {
            CoreError::invalid_spec(
                "peer endpoint must be loopback, RFC 1918 IPv4, IPv6 unique-local or IPv4 link-local unicast; IPv6 link-local is unsupported",
            )
        })?;
        Ok(Self {
            addr: SocketAddr::new(ip, addr.port()),
        })
    }

    /// Revalidate the peer endpoint.
    pub fn validate(&self) -> CoreResult<()> {
        if self.addr.port() == 0 {
            return Err(CoreError::invalid_spec(
                "peer endpoint port must be nonzero",
            ));
        }
        let ip = validate_signal_addr(self.addr.ip()).map_err(|_| {
            CoreError::invalid_spec(
                "peer endpoint must be loopback, private or IPv4 link-local unicast; IPv6 link-local is unsupported",
            )
        })?;
        if ip != self.addr.ip() {
            return Err(CoreError::invalid_spec(
                "peer endpoint address must already be normalized",
            ));
        }
        Ok(())
    }

    /// Peer socket address.
    pub const fn socket_addr(&self) -> SocketAddr {
        self.addr
    }

    /// Peer IP address.
    pub const fn ip(&self) -> IpAddr {
        self.addr.ip()
    }

    /// Peer signaling port.
    pub const fn port(&self) -> u16 {
        self.addr.port()
    }
}

impl fmt::Display for PeerEndpoint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.addr)
    }
}

impl FromStr for PeerEndpoint {
    type Err = CoreError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s)
    }
}

/// Validated mDNS listener signaling port. Zero requests an ephemeral port.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct MdnsSignalPort(u16);

impl MdnsSignalPort {
    /// Construct from a numeric port in `0..=65535`.
    pub const fn new(value: u16) -> Self {
        Self(value)
    }

    /// Parse a decimal port in `0..=65535`.
    pub fn parse(input: &str) -> CoreResult<Self> {
        if input.is_empty() || !input.bytes().all(|byte| byte.is_ascii_digit()) {
            return Err(CoreError::invalid_spec(
                "mDNS signal port must be a decimal number in the range 0 to 65535",
            ));
        }
        let value: u16 = input.parse().map_err(|_| {
            CoreError::invalid_spec("mDNS signal port must be in the range 0 to 65535")
        })?;
        Ok(Self(value))
    }

    /// Numeric port value.
    pub const fn get(self) -> u16 {
        self.0
    }

    /// Whether the listener requests an OS-assigned ephemeral port.
    pub const fn is_ephemeral(self) -> bool {
        self.0 == 0
    }
}

impl fmt::Display for MdnsSignalPort {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

fn validate_startup_timeout(timeout: DurationMs) -> CoreResult<()> {
    if timeout.as_millis() < MIN_LOCAL_STARTUP_TIMEOUT.as_millis()
        || timeout.as_millis() > MAX_LOCAL_STARTUP_TIMEOUT.as_millis()
    {
        return Err(CoreError::invalid_spec(format!(
            "startup timeout must be between {}ms and {}ms",
            MIN_LOCAL_STARTUP_TIMEOUT.as_millis(),
            MAX_LOCAL_STARTUP_TIMEOUT.as_millis()
        )));
    }
    Ok(())
}

/// Validated direct signaling policy for one job role.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DirectSpec {
    role: SignalingRole,
    bind: Option<SignalBind>,
    peer: Option<PeerEndpoint>,
    ice_interface: Option<InterfaceName>,
    identity_dir: IdentityDir,
    startup_timeout: Option<DurationMs>,
}

impl DirectSpec {
    /// Direct listener specification with the required signaling bind.
    pub fn listener(
        bind: SignalBind,
        identity_dir: IdentityDir,
        ice_interface: Option<InterfaceName>,
    ) -> CoreResult<Self> {
        let spec = Self {
            role: SignalingRole::Listen,
            bind: Some(bind),
            peer: None,
            ice_interface,
            identity_dir,
            startup_timeout: None,
        };
        spec.validate()?;
        Ok(spec)
    }

    /// Direct connector specification with the required peer endpoint.
    pub fn connector(
        peer: PeerEndpoint,
        identity_dir: IdentityDir,
        ice_interface: Option<InterfaceName>,
        startup_timeout: Option<DurationMs>,
    ) -> CoreResult<Self> {
        Self::remote(
            SignalingRole::Connect,
            peer,
            identity_dir,
            ice_interface,
            startup_timeout,
        )
    }

    /// Direct discovery-only specification with the required peer endpoint.
    pub fn discover(
        peer: PeerEndpoint,
        identity_dir: IdentityDir,
        ice_interface: Option<InterfaceName>,
        startup_timeout: Option<DurationMs>,
    ) -> CoreResult<Self> {
        Self::remote(
            SignalingRole::Discover,
            peer,
            identity_dir,
            ice_interface,
            startup_timeout,
        )
    }

    fn remote(
        role: SignalingRole,
        peer: PeerEndpoint,
        identity_dir: IdentityDir,
        ice_interface: Option<InterfaceName>,
        startup_timeout: Option<DurationMs>,
    ) -> CoreResult<Self> {
        let spec = Self {
            role,
            bind: None,
            peer: Some(peer),
            ice_interface,
            identity_dir,
            startup_timeout: Some(startup_timeout.unwrap_or(DEFAULT_LOCAL_STARTUP_TIMEOUT)),
        };
        spec.validate()?;
        Ok(spec)
    }

    /// Revalidate role-specific option combinations and values.
    pub fn validate(&self) -> CoreResult<()> {
        self.identity_dir.validate()?;
        if let Some(bind) = &self.bind {
            bind.validate()?;
        }
        if let Some(peer) = &self.peer {
            peer.validate()?;
        }
        if let Some(interface) = &self.ice_interface {
            InterfaceName::new(interface.as_str())?;
        }
        match self.role {
            SignalingRole::Listen => {
                if self.bind.is_none() {
                    return Err(CoreError::invalid_spec(
                        "--signal-bind is required for a direct listener",
                    ));
                }
                if self.peer.is_some() {
                    return Err(CoreError::invalid_spec(
                        "--peer is only valid for direct connect or discover",
                    ));
                }
                if self.startup_timeout.is_some() {
                    return Err(CoreError::invalid_spec(
                        "--startup-timeout is only valid for local connect or discover",
                    ));
                }
            }
            SignalingRole::Connect | SignalingRole::Discover => {
                if self.bind.is_some() {
                    return Err(CoreError::invalid_spec(
                        "--signal-bind is only valid for a direct listener",
                    ));
                }
                if self.peer.is_none() {
                    return Err(CoreError::invalid_spec(
                        "--peer is required for direct connect or discover",
                    ));
                }
                match self.startup_timeout {
                    Some(timeout) => validate_startup_timeout(timeout)?,
                    None => {
                        return Err(CoreError::invalid_spec(
                            "startup timeout is required for local connect or discover",
                        ));
                    }
                }
            }
        }
        Ok(())
    }

    /// Role of this direct job.
    pub const fn role(&self) -> SignalingRole {
        self.role
    }

    /// Optional direct listener signal bind.
    pub const fn bind(&self) -> Option<&SignalBind> {
        self.bind.as_ref()
    }

    /// Optional direct connector or discover peer endpoint.
    pub const fn peer(&self) -> Option<&PeerEndpoint> {
        self.peer.as_ref()
    }

    /// Optional explicit ICE interface selector.
    pub const fn ice_interface(&self) -> Option<&InterfaceName> {
        self.ice_interface.as_ref()
    }

    /// Local identity directory reference.
    pub const fn identity_dir(&self) -> &IdentityDir {
        &self.identity_dir
    }

    /// Optional startup deadline (present for connect/discover only).
    pub const fn startup_timeout(&self) -> Option<DurationMs> {
        self.startup_timeout
    }

    /// Require an explicit ICE interface before beginning a full local session.
    ///
    /// Discovery-only listener operation may omit the interface; reserving and
    /// negotiating a WebRTC session fails with `ICE_INTERFACE_REQUIRED`.
    pub fn require_ice_interface_for_session(&self) -> CoreResult<&InterfaceName> {
        self.ice_interface.as_ref().ok_or_else(|| {
            CoreError::ice_interface_required(
                "local end-to-end session requires --ice-interface IFNAME",
            )
        })
    }
}

/// Validated mDNS signaling policy for one job role.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MdnsSpec {
    role: SignalingRole,
    signal_interface: InterfaceName,
    signal_port: Option<MdnsSignalPort>,
    ice_interface: Option<InterfaceName>,
    identity_dir: IdentityDir,
    startup_timeout: Option<DurationMs>,
    lab_subnet: Option<SourcePrefix>,
}

impl MdnsSpec {
    /// mDNS listener specification with the required multicast interface.
    pub fn listener(
        signal_interface: InterfaceName,
        signal_port: Option<MdnsSignalPort>,
        ice_interface: Option<InterfaceName>,
        identity_dir: IdentityDir,
    ) -> CoreResult<Self> {
        let spec = Self {
            role: SignalingRole::Listen,
            signal_interface,
            signal_port: Some(signal_port.unwrap_or(MdnsSignalPort::new(MDNS_DEFAULT_SIGNAL_PORT))),
            ice_interface,
            identity_dir,
            startup_timeout: None,
            lab_subnet: None,
        };
        spec.validate()?;
        Ok(spec)
    }

    /// mDNS connector specification with the required multicast interface.
    pub fn connector(
        signal_interface: InterfaceName,
        ice_interface: Option<InterfaceName>,
        identity_dir: IdentityDir,
        startup_timeout: Option<DurationMs>,
    ) -> CoreResult<Self> {
        Self::remote(
            SignalingRole::Connect,
            signal_interface,
            ice_interface,
            identity_dir,
            startup_timeout,
        )
    }

    /// mDNS discovery-only specification with the required multicast interface.
    pub fn discover(
        signal_interface: InterfaceName,
        ice_interface: Option<InterfaceName>,
        identity_dir: IdentityDir,
        startup_timeout: Option<DurationMs>,
    ) -> CoreResult<Self> {
        Self::remote(
            SignalingRole::Discover,
            signal_interface,
            ice_interface,
            identity_dir,
            startup_timeout,
        )
    }

    fn remote(
        role: SignalingRole,
        signal_interface: InterfaceName,
        ice_interface: Option<InterfaceName>,
        identity_dir: IdentityDir,
        startup_timeout: Option<DurationMs>,
    ) -> CoreResult<Self> {
        let spec = Self {
            role,
            signal_interface,
            signal_port: None,
            ice_interface,
            identity_dir,
            startup_timeout: Some(startup_timeout.unwrap_or(DEFAULT_LOCAL_STARTUP_TIMEOUT)),
            lab_subnet: None,
        };
        spec.validate()?;
        Ok(spec)
    }

    /// Constrain mDNS resolved and advertised addresses to one lab subnet.
    pub fn with_lab_subnet(mut self, subnet: SourcePrefix) -> CoreResult<Self> {
        subnet.validate()?;
        if subnet.family() != IpFamily::V4 {
            return Err(CoreError::invalid_spec(
                "mDNS v1 signal interface policy uses one private IPv4 lab subnet",
            ));
        }
        self.lab_subnet = Some(subnet);
        self.validate()?;
        Ok(self)
    }

    /// Revalidate role-specific option combinations and values.
    pub fn validate(&self) -> CoreResult<()> {
        InterfaceName::new(self.signal_interface.as_str())?;
        self.identity_dir.validate()?;
        if let Some(interface) = &self.ice_interface {
            InterfaceName::new(interface.as_str())?;
        }
        if let Some(subnet) = self.lab_subnet {
            subnet.validate()?;
            if subnet.family() != IpFamily::V4 {
                return Err(CoreError::invalid_spec("mDNS v1 lab subnet must be IPv4"));
            }
        }
        match self.role {
            SignalingRole::Listen => {
                if self.signal_port.is_none() {
                    return Err(CoreError::invalid_spec(
                        "mDNS listener requires a signal port (0 for ephemeral)",
                    ));
                }
                if self.startup_timeout.is_some() {
                    return Err(CoreError::invalid_spec(
                        "--startup-timeout is only valid for local connect or discover",
                    ));
                }
            }
            SignalingRole::Connect | SignalingRole::Discover => {
                if self.signal_port.is_some() {
                    return Err(CoreError::invalid_spec(
                        "--signal-port is only valid for an mDNS listener",
                    ));
                }
                match self.startup_timeout {
                    Some(timeout) => validate_startup_timeout(timeout)?,
                    None => {
                        return Err(CoreError::invalid_spec(
                            "startup timeout is required for local connect or discover",
                        ));
                    }
                }
            }
        }
        Ok(())
    }

    /// Role of this mDNS job.
    pub const fn role(&self) -> SignalingRole {
        self.role
    }

    /// Required local multicast interface.
    pub const fn signal_interface(&self) -> &InterfaceName {
        &self.signal_interface
    }

    /// Optional listener signaling port (`0` requests an ephemeral port).
    pub const fn signal_port(&self) -> Option<MdnsSignalPort> {
        self.signal_port
    }

    /// Explicit ICE interface when selected.
    pub const fn ice_interface(&self) -> Option<&InterfaceName> {
        self.ice_interface.as_ref()
    }

    /// Effective ICE interface, defaulting to the signal interface.
    pub fn effective_ice_interface(&self) -> &InterfaceName {
        self.ice_interface
            .as_ref()
            .unwrap_or(&self.signal_interface)
    }

    /// Local identity directory reference.
    pub const fn identity_dir(&self) -> &IdentityDir {
        &self.identity_dir
    }

    /// Optional startup deadline (present for connect/discover only).
    pub const fn startup_timeout(&self) -> Option<DurationMs> {
        self.startup_timeout
    }

    /// Optional configured lab subnet constraint.
    pub const fn lab_subnet(&self) -> Option<SourcePrefix> {
        self.lab_subnet
    }
}

/// Validated signaling backend specification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SignalingSpec {
    /// Existing Matrix backend (default).
    Matrix(MatrixSpec),
    /// Explicit authenticated direct signaling.
    Direct(DirectSpec),
    /// DNS-SD discovery plus authenticated direct signaling.
    Mdns(MdnsSpec),
}

impl Default for SignalingSpec {
    fn default() -> Self {
        Self::Matrix(MatrixSpec::new())
    }
}

impl SignalingSpec {
    /// Default Matrix specification.
    pub const fn matrix() -> Self {
        Self::Matrix(MatrixSpec::new())
    }

    /// Selected signaling mode.
    pub const fn mode(&self) -> SignalingMode {
        match self {
            Self::Matrix(_) => SignalingMode::Matrix,
            Self::Direct(_) => SignalingMode::Direct,
            Self::Mdns(_) => SignalingMode::Mdns,
        }
    }

    /// Whether this is the default Matrix backend.
    pub const fn is_matrix(&self) -> bool {
        matches!(self, Self::Matrix(_))
    }

    /// Whether this is an explicit local backend.
    pub const fn is_local(&self) -> bool {
        !self.is_matrix()
    }

    /// Local job role, or `None` for the Matrix backend.
    pub const fn role(&self) -> Option<SignalingRole> {
        match self {
            Self::Matrix(_) => None,
            Self::Direct(spec) => Some(spec.role()),
            Self::Mdns(spec) => Some(spec.role()),
        }
    }

    /// Revalidate the selected specification.
    pub fn validate(&self) -> CoreResult<()> {
        match self {
            Self::Matrix(spec) => spec.validate(),
            Self::Direct(spec) => spec.validate(),
            Self::Mdns(spec) => spec.validate(),
        }
    }

    /// Resolve the effective ICE policy for this signaling backend.
    ///
    /// Matrix returns the validated requested policy unchanged. Local modes
    /// ignore inherited Matrix STUN defaults, default to STUN disabled and
    /// TURN off, and reject explicit STUN URIs, Matrix TURN and relay-only
    /// with `LOCAL_POLICY_UNSUPPORTED`.
    pub fn effective_ice_policy(&self, requested: &IcePolicy) -> CoreResult<IcePolicy> {
        match self {
            Self::Matrix(_) => {
                requested.validate()?;
                Ok(requested.clone())
            }
            Self::Direct(_) | Self::Mdns(_) => resolve_local_ice_policy(requested),
        }
    }

    /// Require an effective ICE interface before a full local session.
    ///
    /// Returns `ICE_INTERFACE_REQUIRED` for a direct spec without
    /// `--ice-interface`; mDNS always resolves to the signal interface.
    /// The Matrix backend has no local ICE-interface requirement and returns
    /// `None`.
    pub fn local_ice_interface_for_session(&self) -> CoreResult<Option<&InterfaceName>> {
        match self {
            Self::Matrix(_) => Ok(None),
            Self::Direct(spec) => spec.require_ice_interface_for_session().map(Some),
            Self::Mdns(spec) => Ok(Some(spec.effective_ice_interface())),
        }
    }
}

/// Resolve and validate a local-mode ICE policy.
pub fn resolve_local_ice_policy(requested: &IcePolicy) -> CoreResult<IcePolicy> {
    requested.validate()?;
    if requested.is_relay_only() {
        return Err(CoreError::local_policy_unsupported(
            "local signaling rejects --relay-only",
        ));
    }
    if requested.turn() != TurnMode::Off {
        return Err(CoreError::local_policy_unsupported(
            "local signaling requires --turn off",
        ));
    }
    match requested.stun() {
        StunPolicy::Default | StunPolicy::Disabled => {}
        StunPolicy::Replacement(_) => {
            return Err(CoreError::local_policy_unsupported(
                "local signaling rejects explicit --stun URIs",
            ));
        }
    }
    IcePolicy::new(
        StunPolicy::Disabled,
        TurnMode::Off,
        false,
        requested.ip_family(),
    )
}
