// SPDX-FileCopyrightText: 2026 mxcat contributors
// SPDX-License-Identifier: MPL-2.0

//! Local-mode endpoint policy and interface selection.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use nix::ifaddrs::getifaddrs;
use nix::net::if_::InterfaceFlags;

use crate::error::{LocalError, LocalResult};

/// Interface selection failure.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum InterfaceError {
    /// Interface name is absent or invalid.
    #[error("interface not found")]
    NotFound,
    /// Interface is down or not multicast capable.
    #[error("interface is not up or is not multicast capable")]
    NotEligible,
    /// Interface has no eligible private IPv4 address.
    #[error("interface has no eligible private IPv4 address")]
    NoAddress,
    /// Interface has more than one eligible private IPv4 address.
    #[error("interface has multiple eligible private IPv4 addresses")]
    Ambiguous,
    /// Interface address lookup failed.
    #[error("interface lookup failed")]
    LookupFailed,
}

/// Private/link-local IPv4 address eligible for local signaling or discovery.
pub fn is_private_ipv4(addr: Ipv4Addr) -> bool {
    addr.is_private() || addr.is_link_local()
}

fn is_private_ipv6(addr: Ipv6Addr) -> bool {
    let first = addr.segments()[0];
    (first & 0xfe00) == 0xfc00 || (first & 0xffc0) == 0xfe80
}

/// Whether an address is permitted as a local signaling bind or peer endpoint.
///
/// Loopback, RFC 1918 private, link-local and IPv6 unique-local/link-local
/// addresses are permitted. Unspecified, multicast, broadcast and public
/// global unicast addresses are rejected.
pub fn is_permitted_local_ip(addr: IpAddr) -> bool {
    match addr {
        IpAddr::V4(v4) => {
            !v4.is_unspecified()
                && !v4.is_broadcast()
                && !v4.is_multicast()
                && (v4.is_loopback() || is_private_ipv4(v4))
        }
        IpAddr::V6(v6) => {
            if let Some(mapped) = v6.to_ipv4_mapped() {
                return is_permitted_local_ip(IpAddr::V4(mapped));
            }
            !v6.is_unspecified() && !v6.is_multicast() && (v6.is_loopback() || is_private_ipv6(v6))
        }
    }
}

/// Validate a listener signaling bind address. Port zero is allowed for tests.
pub fn validate_bind_endpoint(addr: SocketAddr) -> LocalResult<()> {
    if !is_permitted_local_ip(addr.ip()) {
        return Err(LocalError::EndpointRejected(
            "bind address must be loopback or private/link-local",
        ));
    }
    Ok(())
}

/// Validate a direct peer endpoint. The port must be nonzero.
pub fn validate_peer_endpoint(addr: SocketAddr) -> LocalResult<()> {
    if addr.port() == 0 {
        return Err(LocalError::EndpointRejected("peer port must be nonzero"));
    }
    validate_bind_endpoint(addr)
}

/// Resolve the single eligible private IPv4 address of an interface.
///
/// The interface must exist, be up, be multicast capable, and carry exactly
/// one private or link-local IPv4 address. Loopback addresses are not eligible
/// for mDNS interface selection.
pub fn interface_ipv4(interface: &str) -> Result<Ipv4Addr, InterfaceError> {
    if interface.is_empty() || interface.len() > 64 || !interface.is_ascii() {
        return Err(InterfaceError::NotFound);
    }
    let mut seen_interface = false;
    let mut addresses = Vec::new();
    let mut eligible_flag = false;
    let iter = getifaddrs().map_err(|_| InterfaceError::LookupFailed)?;
    for ifaddr in iter {
        if ifaddr.interface_name != interface {
            continue;
        }
        seen_interface = true;
        let up = ifaddr.flags.contains(InterfaceFlags::IFF_UP);
        let multicast = ifaddr.flags.contains(InterfaceFlags::IFF_MULTICAST);
        if !up || !multicast {
            continue;
        }
        eligible_flag = true;
        if let Some(address) = ifaddr.address
            && let Some(sin) = address.as_sockaddr_in()
        {
            let ip = sin.ip();
            if is_private_ipv4(ip) && !addresses.contains(&ip) {
                addresses.push(ip);
            }
        }
    }
    if !seen_interface {
        return Err(InterfaceError::NotFound);
    }
    if !eligible_flag {
        return Err(InterfaceError::NotEligible);
    }
    match addresses.len() {
        0 => Err(InterfaceError::NoAddress),
        1 => Ok(addresses[0]),
        _ => Err(InterfaceError::Ambiguous),
    }
}

/// Resolve the single loopback IPv4 address of an interface for explicit test
/// harnesses only.
///
/// Production local signaling must use [`interface_ipv4`] and therefore rejects
/// loopback interfaces. This constructor validates that the selected interface
/// actually exists, is up, and owns exactly one loopback IPv4 address.
pub fn interface_loopback_ipv4_for_tests(interface: &str) -> Result<Ipv4Addr, InterfaceError> {
    if interface.is_empty() || interface.len() > 64 || !interface.is_ascii() {
        return Err(InterfaceError::NotFound);
    }
    let mut seen_interface = false;
    let mut addresses = Vec::new();
    let mut eligible_flag = false;
    let iter = getifaddrs().map_err(|_| InterfaceError::LookupFailed)?;
    for ifaddr in iter {
        if ifaddr.interface_name != interface {
            continue;
        }
        seen_interface = true;
        if !ifaddr.flags.contains(InterfaceFlags::IFF_UP) {
            continue;
        }
        eligible_flag = true;
        if let Some(address) = ifaddr.address
            && let Some(sin) = address.as_sockaddr_in()
        {
            let ip = sin.ip();
            if ip.is_loopback() && !addresses.contains(&ip) {
                addresses.push(ip);
            }
        }
    }
    if !seen_interface {
        return Err(InterfaceError::NotFound);
    }
    if !eligible_flag {
        return Err(InterfaceError::NotEligible);
    }
    match addresses.len() {
        0 => Err(InterfaceError::NoAddress),
        1 => Ok(addresses[0]),
        _ => Err(InterfaceError::Ambiguous),
    }
}
