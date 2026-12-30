//! Addresses on this host: loopback ports free for a server to bind, where probes send from, and
//! the address this host routes toward public resolvers.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

pub fn loopback(port: u16) -> SocketAddr {
    SocketAddr::from(([127, 0, 0, 1], port))
}

pub fn free_port() -> u16 {
    onetdns_core::test_sockets::free_addr().port()
}

/// Loopback in the listener's family, where the probes come from.
pub fn probe_source(addr: &SocketAddr) -> IpAddr {
    if addr.is_ipv4() {
        IpAddr::V4(Ipv4Addr::LOCALHOST)
    } else {
        IpAddr::V6(Ipv6Addr::LOCALHOST)
    }
}

/// Public resolvers whose routes tell which address this host sends from.
pub const PUBLIC_V4: IpAddr = IpAddr::V4(Ipv4Addr::new(9, 9, 9, 9));
pub const PUBLIC_V6: IpAddr = IpAddr::V6(Ipv6Addr::new(0x2620, 0xfe, 0, 0, 0, 0, 0, 0xfe));

/// The address this host sends from toward `public`, if it has a route there.
pub fn route_source(public: IpAddr) -> Option<IpAddr> {
    let socket = onetdns_core::udp::connect(SocketAddr::new(public, 53)).ok()?;
    socket.local_addr().ok().map(|local| local.ip())
}

/// A `query_source` that reaches `public`: loopback where this host has no route there.
pub fn outgoing_source(public: IpAddr) -> String {
    let loopback = match public {
        IpAddr::V4(_) => IpAddr::V4(Ipv4Addr::LOCALHOST),
        IpAddr::V6(_) => IpAddr::V6(Ipv6Addr::LOCALHOST),
    };
    route_source(public).unwrap_or(loopback).to_string()
}
