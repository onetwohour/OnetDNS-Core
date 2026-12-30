//! The DHCPv6 socket: reading requests and sending the replies.

use std::net::{Ipv6Addr, SocketAddr};
use std::time::Duration;

use onetdns_core::signal::Signal;

use super::message::{leases_in, Request, DHCP6_RECV_CAPACITY};
use super::pool::{save_unlocked, Lease6Pool};
use super::reply::handle;
use super::Dhcp6Config;
use crate::dhcp::{recv_queued, LEASE_FILE_RETRY, MAX_REQUEST_BATCH};

/// Link-local group where directly attached clients find relays and servers.
const DHCP6_CLIENT_MULTICAST: Ipv6Addr = Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 1, 2);

/// Joins the direct-client group on the chosen link.
fn join_dhcp6_multicast_with<F>(interface_index: u32, mut join: F) -> std::io::Result<()>
where
    F: FnMut(&Ipv6Addr, u32) -> std::io::Result<()>,
{
    join(&DHCP6_CLIENT_MULTICAST, interface_index)
}

/// Replies to direct clients go to UDP 546 whatever the source port.
fn direct_client_destination(mut peer: SocketAddr) -> SocketAddr {
    peer.set_port(546);
    peer
}

pub fn spawn_dhcp6(
    cfg: Dhcp6Config,
    port: u16,
    pool: std::sync::Arc<std::sync::Mutex<Lease6Pool>>,
    shutdown: std::sync::Arc<Signal>,
) -> std::io::Result<std::thread::JoinHandle<()>> {
    use onetdns_core::MutexExt;
    let sock = onetdns_core::udp::bind((Ipv6Addr::UNSPECIFIED, port))?;
    join_dhcp6_multicast_with(cfg.interface_index, |group, interface| {
        sock.join_multicast_v6(group, interface)
    })?;
    onetdns_core::info!(
        event = "dhcp6.multicast_joined",
        group = %DHCP6_CLIENT_MULTICAST,
        interface = cfg.interface_index,
        "Joined the DHCPv6 client multicast group"
    );
    std::thread::Builder::new()
        .name("dhcp6".into())
        .spawn(move || {
            let mut buf = vec![0u8; DHCP6_RECV_CAPACITY];
            let answer = |packet: &[u8], peer: SocketAddr| -> Option<(SocketAddr, Vec<u8>)> {
                let request = Request::parse(packet)?;
                let reply = handle(&request, &mut pool.lock_recover(), &cfg)?;
                Some((direct_client_destination(peer), reply))
            };
            let mut replies = Vec::new();
            let mut saved = false;
            while !shutdown.is_raised() {
                // With the port ours, no other process still answers from the lease file.
                if !pool.lock_recover().take_lease_file() {
                    shutdown.sleep(LEASE_FILE_RETRY);
                    continue;
                }
                shutdown.wait_readable(&sock, if saved { Duration::MAX } else { LEASE_FILE_RETRY });
                // Requests that arrived together share one lease file write.
                for _ in 0..MAX_REQUEST_BATCH {
                    match recv_queued(&sock, &mut buf) {
                        Ok((n, peer)) => replies.extend(answer(&buf[..n], peer)),
                        Err(error) => {
                            if error.kind() != std::io::ErrorKind::WouldBlock {
                                onetdns_core::warn!(event = "dhcp6.recv_failed", %error, "Failed to receive a DHCPv6 request");
                            }
                            break;
                        }
                    }
                }
                saved = save_unlocked(&pool);
                pool.lock_recover()
                    .count_from_now(replies.iter().map(|(_, reply)| reply.as_slice()));
                for (destination, reply) in replies.drain(..) {
                    if !sendable(&reply, saved) {
                        continue;
                    }
                    if let Err(error) = sock.send_to(&reply, destination) {
                        onetdns_core::warn!(event = "dhcp6.send_failed", peer = %destination, %error, "Failed to send a DHCPv6 reply; the device will not get an address");
                    }
                }
            }
        })
}

/// [`dhcp::socket::sendable`](crate::dhcp::socket::sendable) for a DHCPv6 reply.
fn sendable(reply: &[u8], saved: bool) -> bool {
    saved || leases_in(reply).is_none_or(|(_, mut leases)| leases.next().is_none())
}

#[cfg(test)]
#[path = "../../tests/unit/dhcp6/socket.rs"]
mod tests;
