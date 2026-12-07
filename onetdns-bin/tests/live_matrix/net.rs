//! Addresses on this host: loopback ports free for a server to bind, where probes send from, and
//! the address this host routes toward public resolvers.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpListener, UdpSocket};

pub fn loopback(port: u16) -> SocketAddr {
    SocketAddr::from(([127, 0, 0, 1], port))
}

/// Released at once for the server to bind. Taken in turn from below the ephemeral ranges, so
/// neither an outgoing socket nor a later call gets the port before the server binds it.
pub fn free_port() -> u16 {
    use std::sync::atomic::{AtomicU32, Ordering};
    const FIRST: u32 = 20000;
    const COUNT: u32 = 12000;
    static NEXT: AtomicU32 = AtomicU32::new(0);
    let start = std::process::id();
    for _ in 0..COUNT {
        let offset = start.wrapping_add(NEXT.fetch_add(1, Ordering::Relaxed)) % COUNT;
        let port = u16::try_from(FIRST + offset).unwrap();
        if TcpListener::bind(("127.0.0.1", port)).is_ok()
            && UdpSocket::bind(("127.0.0.1", port)).is_ok()
        {
            return port;
        }
    }
    panic!("빈 포트를 찾지 못했습니다");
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
    let bind = if public.is_ipv4() {
        "0.0.0.0:0"
    } else {
        "[::]:0"
    };
    let socket = UdpSocket::bind(bind).ok()?;
    socket.connect((public, 53)).ok()?;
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
