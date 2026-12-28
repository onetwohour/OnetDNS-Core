//! The DHCPv6 socket: reading requests and sending the replies.

use std::net::{Ipv6Addr, SocketAddr};
use std::time::Duration;

use super::message::{leases_in, Request, DHCP6_RECV_CAPACITY};
use super::pool::{save_unlocked, Lease6Pool};
use super::reply::handle;
use super::Dhcp6Config;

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
    shutdown: std::sync::Arc<std::sync::atomic::AtomicBool>,
) -> std::io::Result<std::thread::JoinHandle<()>> {
    use onetdns_core::MutexExt;
    use std::sync::atomic::Ordering;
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
    let wait = onetdns_core::udp::RecvWait::new(crate::dhcp::SHUTDOWN_POLL);
    wait.install(&sock)?;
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
            while !shutdown.load(Ordering::Relaxed) {
                // With the port ours, no other process still answers from the lease file.
                if !pool.lock_recover().take_lease_file() {
                    std::thread::sleep(crate::dhcp::SHUTDOWN_POLL);
                    continue;
                }
                match wait.recv_from(&sock, &mut buf) {
                    Ok((n, peer)) => {
                        replies.extend(answer(&buf[..n], peer));
                        // Requests that arrived meanwhile share one lease file write.
                        for _ in 1..crate::dhcp::MAX_REQUEST_BATCH {
                            if !onetdns_core::poll::readable(&sock, Duration::ZERO).unwrap_or(false) {
                                break;
                            }
                            let Ok((n, peer)) = sock.recv_from(&mut buf) else {
                                break;
                            };
                            replies.extend(answer(&buf[..n], peer));
                        }
                    }
                    Err(error) => {
                        if !matches!(
                            error.kind(),
                            std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                        ) {
                            onetdns_core::warn!(event = "dhcp6.recv_failed", %error, "Failed to receive a DHCPv6 request");
                        }
                    }
                }
                let saved = save_unlocked(&pool);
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
mod tests {
    use super::*;
    use crate::dhcp6::message::{ADVERTISE, OPT_CLIENT_ID, REPLY};
    use crate::dhcp6::testing::{ia_na_option, Message};

    #[test]
    fn a_reply_giving_a_lease_the_file_does_not_hold_stays_back() {
        let message = |msg_type, lease: bool| {
            let mut options = vec![(OPT_CLIENT_ID, b"client".to_vec())];
            if lease {
                options.push(ia_na_option([0; 4], "2001:db8::100".parse().unwrap()));
            }
            Message {
                msg_type,
                txid: [1, 2, 3],
                options,
            }
            .encode()
        };
        assert!(!sendable(&message(REPLY, true), false));
        assert!(sendable(&message(REPLY, true), true));
        assert!(sendable(&message(REPLY, false), false));
        assert!(sendable(&message(ADVERTISE, true), false));
    }

    #[test]
    /// All_DHCP_Relay_Agents_and_Servers on the chosen link.
    fn multicast_join_uses_rfc_group_and_selected_interface() {
        let mut joined = Vec::new();
        join_dhcp6_multicast_with(17, |group, interface| {
            joined.push((*group, interface));
            Ok(())
        })
        .unwrap();

        assert_eq!(joined, vec![("ff02::1:2".parse::<Ipv6Addr>().unwrap(), 17)]);
    }

    #[test]
    /// Answers a direct client on any source port at 546, keeping the scope.
    fn direct_client_reply_uses_port_546_and_preserves_scope() {
        let peer = std::net::SocketAddr::V6(std::net::SocketAddrV6::new(
            "fe80::1234".parse().unwrap(),
            62_000,
            77,
            17,
        ));

        let destination = direct_client_destination(peer);

        let std::net::SocketAddr::V6(destination) = destination else {
            panic!("DHCPv6 client destination must stay IPv6");
        };
        assert_eq!(destination.ip(), &"fe80::1234".parse::<Ipv6Addr>().unwrap());
        assert_eq!(destination.port(), 546);
        assert_eq!(destination.flowinfo(), 77);
        assert_eq!(destination.scope_id(), 17);
    }
}
