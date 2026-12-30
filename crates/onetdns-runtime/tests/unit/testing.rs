use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4, UdpSocket};
use std::sync::Arc;
use std::time::Duration;

use onetdns_proto::{Message, Name, RecordType};

use crate::{Handler, Server, ServerConfig};

pub(crate) const LOOPBACK: SocketAddr = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0));

/// A server whose `workers` workers all read one loopback socket, and a client for it.
pub(crate) fn server<H: Handler>(
    handler: Arc<H>,
    workers: usize,
    reactor: bool,
) -> (Server, UdpSocket, SocketAddr) {
    // Port 0 gets a single socket whatever the worker count.
    let server = Server::bind(LOOPBACK, handler, config(workers, reactor)).unwrap();
    let addr = server.udp_addr().unwrap();
    (server, loopback_client(), addr)
}

pub(crate) fn config(workers: usize, reactor: bool) -> ServerConfig {
    ServerConfig {
        tcp: false,
        udp_workers: workers,
        pin_cores: false,
        poll_interval: Duration::from_millis(100),
        udp_reactor: reactor,
        ..Default::default()
    }
}

pub(crate) fn loopback_client() -> UdpSocket {
    let client = onetdns_core::udp::bind(LOOPBACK).unwrap();
    client
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    client
}

pub(crate) fn query_wire(id: u16, name: &str) -> Vec<u8> {
    let query = Message::query(id, Name::from_str(name).unwrap(), RecordType::A);
    query.try_encode().unwrap()
}

/// Answers `packet` with itself, the response bit set.
#[cfg(unix)]
pub(crate) fn echo(packet: &[u8], out: &mut onetdns_proto::Writer) -> crate::LaneDisposition {
    out.clear();
    out.push_bytes(packet);
    out.buf[2] |= 0x80;
    crate::LaneDisposition::Respond
}
