//! Outgoing connections: the source address a query leaves from, and TCP to an upstream directly or
//! through SOCKS5.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Instant;

use onetdns_core::tcp::DeadlineTcp;

use crate::socks5;
use crate::upstream::Endpoint;
use crate::{io_err, ForwardError};

type QuerySource = (Option<std::net::Ipv4Addr>, Option<std::net::Ipv6Addr>);

/// Source addresses for upstream sockets, from config.
static QUERY_SRC: std::sync::LazyLock<onetdns_core::SnapshotCell<QuerySource>> =
    std::sync::LazyLock::new(|| onetdns_core::SnapshotCell::from_pointee((None, None)));

/// Pins the route on multihomed hosts.
pub fn set_query_source(v4: Option<std::net::Ipv4Addr>, v6: Option<std::net::Ipv6Addr>) {
    QUERY_SRC.store(Arc::new((v4, v6)));
}

/// Matches the destination's family; port 0.
fn pick_bind(
    upstream: SocketAddr,
    v4: Option<std::net::Ipv4Addr>,
    v6: Option<std::net::Ipv6Addr>,
) -> SocketAddr {
    if upstream.is_ipv4() {
        (v4.unwrap_or(std::net::Ipv4Addr::UNSPECIFIED), 0).into()
    } else {
        (v6.unwrap_or(std::net::Ipv6Addr::UNSPECIFIED), 0).into()
    }
}

pub fn outgoing_bind(upstream: SocketAddr) -> SocketAddr {
    let (v4, v6) = *QUERY_SRC.load();
    pick_bind(upstream, v4, v6)
}

/// All TCP connections in this crate go through here: DeadlineTcp::connect picks no source address
/// and would ignore query_source.
pub(crate) fn connect_upstream(
    addr: SocketAddr,
    deadline: Instant,
) -> std::io::Result<DeadlineTcp> {
    let left = onetdns_core::tcp::time_left(deadline)?;
    let stream = onetdns_core::tcp::connect_from(addr, outgoing_bind(addr), left)?;
    // With Nagle on, a query written while the previous one is unacknowledged waits for the
    // server's delayed ACK.
    let _ = stream.set_nodelay(true);
    Ok(DeadlineTcp::new(stream, deadline))
}

/// The TCP connection a DoT or DoH upstream runs over.
pub(crate) fn connect_stream(
    endpoint: &Endpoint,
    deadline: Instant,
) -> Result<DeadlineTcp, ForwardError> {
    match endpoint {
        Endpoint::Direct(addr) => connect_upstream(*addr, deadline).map_err(io_err),
        Endpoint::Socks5 { proxy, host, port } => socks5::connect(proxy, host, *port, deadline),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, Ipv6Addr, TcpListener};
    use std::time::Duration;

    #[test]
    fn upstream_connections_send_without_waiting_for_acks() {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let stream = connect_upstream(
            listener.local_addr().unwrap(),
            Instant::now() + Duration::from_secs(3),
        )
        .unwrap();
        assert!(stream.get_ref().nodelay().unwrap());
    }

    #[test]
    fn query_source_bind_selection() {
        let v4srv: SocketAddr = "8.8.8.8:53".parse().unwrap();
        let v6srv: SocketAddr = "[2001:4860:4860::8888]:53".parse().unwrap();

        assert_eq!(pick_bind(v4srv, None, None).ip(), Ipv4Addr::UNSPECIFIED);
        assert_eq!(pick_bind(v6srv, None, None).ip(), Ipv6Addr::UNSPECIFIED);

        let s4 = Ipv4Addr::new(10, 1, 2, 3);
        assert_eq!(pick_bind(v4srv, Some(s4), None).ip(), s4);

        assert_eq!(pick_bind(v6srv, Some(s4), None).ip(), Ipv6Addr::UNSPECIFIED);

        assert_eq!(pick_bind(v4srv, Some(s4), None).port(), 0);
    }
}
