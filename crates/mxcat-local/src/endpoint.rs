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
    /// Interface IPv4 netmask is missing, invalid or non-contiguous.
    #[error("interface IPv4 prefix is unavailable or invalid")]
    InvalidPrefix,
    /// Interface address lookup failed.
    #[error("interface lookup failed")]
    LookupFailed,
}

/// Selected interface IPv4 address and masked network prefix.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InterfaceIpv4Prefix {
    /// Interface IPv4 address.
    pub address: Ipv4Addr,
    /// Masked network address for [`Self::prefix_len`].
    pub network: Ipv4Addr,
    /// Prefix length derived from the interface netmask.
    pub prefix_len: u8,
}

impl InterfaceIpv4Prefix {
    /// Whether `address` lies inside this interface network prefix.
    pub fn contains(&self, address: Ipv4Addr) -> bool {
        ipv4_network(address, self.prefix_len).is_some_and(|network| network == self.network)
    }
}

/// Convert a contiguous IPv4 netmask into a prefix length.
///
/// Catch-all `/0` and non-contiguous masks are rejected.
pub fn ipv4_netmask_prefix_len(netmask: Ipv4Addr) -> Option<u8> {
    let mask = u32::from(netmask);
    let prefix = mask.leading_ones();
    if prefix == 0 || prefix > 32 {
        return None;
    }
    let expected = if prefix == 32 {
        u32::MAX
    } else {
        u32::MAX << (32 - prefix)
    };
    (mask == expected).then_some(prefix as u8)
}

/// Mask an IPv4 address with a prefix length.
pub fn ipv4_network(address: Ipv4Addr, prefix_len: u8) -> Option<Ipv4Addr> {
    if prefix_len > 32 {
        return None;
    }
    let mask = if prefix_len == 0 {
        0
    } else if prefix_len == 32 {
        u32::MAX
    } else {
        u32::MAX << (32 - prefix_len)
    };
    Some(Ipv4Addr::from(u32::from(address) & mask))
}

/// Private/link-local IPv4 address eligible for local signaling or discovery.
pub fn is_private_ipv4(addr: Ipv4Addr) -> bool {
    addr.is_private() || addr.is_link_local()
}

fn is_unique_local_ipv6(addr: Ipv6Addr) -> bool {
    let first = addr.segments()[0];
    (first & 0xfe00) == 0xfc00
}

/// Whether an address is permitted as a local signaling bind or peer endpoint.
///
/// Loopback, RFC 1918 private, IPv4 link-local and IPv6 unique-local addresses
/// are permitted. Unspecified, multicast, broadcast, public and IPv6 link-local
/// addresses are rejected because IPv6 link-local scope IDs are not preserved.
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
            !v6.is_unspecified()
                && !v6.is_multicast()
                && (v6.is_loopback() || is_unique_local_ipv6(v6))
        }
    }
}

/// Validate a listener signaling bind address. Port zero is allowed for tests.
pub fn validate_bind_endpoint(addr: SocketAddr) -> LocalResult<()> {
    if !is_permitted_local_ip(addr.ip()) {
        return Err(LocalError::EndpointRejected(
            "bind address must be loopback, private or IPv4 link-local",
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

fn resolve_interface_ipv4_prefix(
    interface: &str,
    loopback: bool,
) -> Result<InterfaceIpv4Prefix, InterfaceError> {
    if interface.is_empty() || interface.len() > 64 || !interface.is_ascii() {
        return Err(InterfaceError::NotFound);
    }
    let mut seen_interface = false;
    let mut entries: Vec<InterfaceIpv4Prefix> = Vec::new();
    let mut eligible_flag = false;
    let iter = getifaddrs().map_err(|_| InterfaceError::LookupFailed)?;
    for ifaddr in iter {
        if ifaddr.interface_name != interface {
            continue;
        }
        seen_interface = true;
        let up = ifaddr.flags.contains(InterfaceFlags::IFF_UP);
        if loopback {
            if !up {
                continue;
            }
            eligible_flag = true;
        } else {
            let multicast = ifaddr.flags.contains(InterfaceFlags::IFF_MULTICAST);
            if !up || !multicast {
                continue;
            }
            eligible_flag = true;
        }
        if let Some(address) = ifaddr.address
            && let Some(sin) = address.as_sockaddr_in()
        {
            let ip = sin.ip();
            let matches = if loopback {
                ip.is_loopback()
            } else {
                is_private_ipv4(ip)
            };
            if !matches {
                continue;
            }
            let netmask = ifaddr
                .netmask
                .as_ref()
                .and_then(|mask| mask.as_sockaddr_in())
                .map(|mask| mask.ip())
                .ok_or(InterfaceError::InvalidPrefix)?;
            let prefix_len =
                ipv4_netmask_prefix_len(netmask).ok_or(InterfaceError::InvalidPrefix)?;
            let network = ipv4_network(ip, prefix_len).ok_or(InterfaceError::InvalidPrefix)?;
            let entry = InterfaceIpv4Prefix {
                address: ip,
                network,
                prefix_len,
            };
            if let Some(existing) = entries.iter().find(|entry| entry.address == ip) {
                if existing.network != network || existing.prefix_len != prefix_len {
                    return Err(InterfaceError::Ambiguous);
                }
            } else {
                entries.push(entry);
            }
        }
    }
    if !seen_interface {
        return Err(InterfaceError::NotFound);
    }
    if !eligible_flag {
        return Err(InterfaceError::NotEligible);
    }
    match entries.len() {
        0 => Err(InterfaceError::NoAddress),
        1 => Ok(entries[0]),
        _ => Err(InterfaceError::Ambiguous),
    }
}

/// Resolve the single eligible private IPv4 address of an interface.
///
/// The interface must exist, be up, be multicast capable, and carry exactly
/// one private or link-local IPv4 address. Loopback addresses are not eligible
/// for mDNS interface selection.
pub fn interface_ipv4(interface: &str) -> Result<Ipv4Addr, InterfaceError> {
    resolve_interface_ipv4_prefix(interface, false).map(|prefix| prefix.address)
}

/// Resolve the single eligible private IPv4 address and interface prefix.
///
/// The prefix is derived from the interface netmask, not a hardcoded `/24`.
pub fn interface_ipv4_prefix(interface: &str) -> Result<InterfaceIpv4Prefix, InterfaceError> {
    resolve_interface_ipv4_prefix(interface, false)
}

/// Resolve the single loopback IPv4 address of an interface for explicit test
/// harnesses only.
///
/// Production local signaling must use [`interface_ipv4`] and therefore rejects
/// loopback interfaces. This constructor validates that the selected interface
/// actually exists, is up, and owns exactly one loopback IPv4 address.
pub fn interface_loopback_ipv4_for_tests(interface: &str) -> Result<Ipv4Addr, InterfaceError> {
    resolve_interface_ipv4_prefix(interface, true).map(|prefix| prefix.address)
}

/// Resolve the single loopback IPv4 address and interface prefix for explicit
/// test harnesses only.
pub fn interface_loopback_ipv4_prefix_for_tests(
    interface: &str,
) -> Result<InterfaceIpv4Prefix, InterfaceError> {
    resolve_interface_ipv4_prefix(interface, true)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn netmask_prefix_derivation_supports_16_24_and_30_and_rejects_non_contiguous() {
        assert_eq!(
            ipv4_netmask_prefix_len(Ipv4Addr::new(255, 255, 0, 0)),
            Some(16)
        );
        assert_eq!(
            ipv4_netmask_prefix_len(Ipv4Addr::new(255, 255, 255, 0)),
            Some(24)
        );
        assert_eq!(
            ipv4_netmask_prefix_len(Ipv4Addr::new(255, 255, 255, 252)),
            Some(30)
        );
        assert_eq!(
            ipv4_netmask_prefix_len(Ipv4Addr::new(255, 255, 255, 255)),
            Some(32)
        );
        assert_eq!(ipv4_netmask_prefix_len(Ipv4Addr::new(0, 0, 0, 0)), None);
        assert_eq!(ipv4_netmask_prefix_len(Ipv4Addr::new(255, 0, 255, 0)), None);
        assert_eq!(
            ipv4_netmask_prefix_len(Ipv4Addr::new(255, 255, 255, 127)),
            None
        );
    }

    #[test]
    fn interface_prefix_network_masking_handles_16_and_30() {
        let wide = Ipv4Addr::new(10, 77, 200, 9);
        assert_eq!(ipv4_network(wide, 16), Some(Ipv4Addr::new(10, 77, 0, 0)));
        let narrow = Ipv4Addr::new(10, 77, 1, 2);
        assert_eq!(ipv4_network(narrow, 30), Some(Ipv4Addr::new(10, 77, 1, 0)));
        assert_eq!(ipv4_network(narrow, 33), None);
        let prefix = InterfaceIpv4Prefix {
            address: narrow,
            network: Ipv4Addr::new(10, 77, 1, 0),
            prefix_len: 30,
        };
        assert!(prefix.contains(Ipv4Addr::new(10, 77, 1, 1)));
        assert!(!prefix.contains(Ipv4Addr::new(10, 77, 1, 4)));
    }
}
