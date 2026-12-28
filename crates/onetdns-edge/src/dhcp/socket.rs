//! The DHCPv4 socket: reading requests and sending each reply where RFC 2131 says.

use std::net::Ipv4Addr;
use std::time::Duration;

use onetdns_core::to_hex;

use super::message::{
    parse_client_request, standard_dhcp4_datagram_len, DhcpMessage, ACK, BROADCAST_FLAG,
    DHCP4_RECV_CAPACITY, NAK,
};
use super::pool::{save_unlocked, LeasePool};
use super::reply::handle;
use super::DhcpConfig;

/// Whether a reply can go through the IP stack or needs a direct link-layer send.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ReplyTarget {
    Udp(std::net::SocketAddr),
    /// A client with no address yet: its `yiaddr` and Ethernet destination.
    InitialUnicast {
        ip: Ipv4Addr,
        mac: [u8; 6],
    },
}

/// Picks the RFC 2131 IP and link-layer destination from the request and the reply.
fn reply_target(req: &DhcpMessage, reply: &DhcpMessage) -> ReplyTarget {
    if req.giaddr != Ipv4Addr::UNSPECIFIED {
        ReplyTarget::Udp(std::net::SocketAddr::from((req.giaddr, 67)))
    } else if reply.msg_type() == Some(NAK) {
        ReplyTarget::Udp(std::net::SocketAddr::from((Ipv4Addr::BROADCAST, 68)))
    } else if req.ciaddr != Ipv4Addr::UNSPECIFIED {
        ReplyTarget::Udp(std::net::SocketAddr::from((req.ciaddr, 68)))
    } else if req.flags & BROADCAST_FLAG != 0 {
        ReplyTarget::Udp(std::net::SocketAddr::from((Ipv4Addr::BROADCAST, 68)))
    } else if onetdns_core::mac::names_device(req.chaddr) {
        ReplyTarget::InitialUnicast {
            ip: reply.yiaddr,
            mac: req.chaddr,
        }
    } else {
        ReplyTarget::Udp(std::net::SocketAddr::from((Ipv4Addr::BROADCAST, 68)))
    }
}

/// When the link-layer unicast fails, sends once more by broadcast, as RFC 2131 allows.
fn send_initial_with_fallback<U, B>(unicast: U, broadcast: B) -> std::io::Result<bool>
where
    U: FnOnce() -> std::io::Result<()>,
    B: FnOnce() -> std::io::Result<()>,
{
    if unicast().is_ok() {
        Ok(true)
    } else {
        broadcast()?;
        Ok(false)
    }
}

/// Relayed requests come to the server address directly, whatever the interface. Accepts the
/// request when either interface is unknown.
fn from_served_link(giaddr: Ipv4Addr, arrival: Option<u32>, served: Option<u32>) -> bool {
    if giaddr != Ipv4Addr::UNSPECIFIED {
        return true;
    }
    match (arrival, served) {
        (Some(arrival), Some(served)) => arrival == served,
        _ => true,
    }
}

pub fn spawn_dhcp(
    cfg: DhcpConfig,
    port: u16,
    pool: std::sync::Arc<std::sync::Mutex<LeasePool>>,
    shutdown: std::sync::Arc<std::sync::atomic::AtomicBool>,
) -> std::io::Result<std::thread::JoinHandle<()>> {
    use onetdns_core::MutexExt;
    let sock = super::l2::bind_server_socket(cfg.server_ip, port)?;
    sock.set_broadcast(true)?;
    let wait = onetdns_core::udp::RecvWait::new(SHUTDOWN_POLL);
    wait.install(&sock)?;
    std::thread::Builder::new().name("dhcp".into()).spawn(move || {
        let mut buf = vec![0u8; DHCP4_RECV_CAPACITY];
        let mut served = super::l2::served_interface(cfg.server_ip);
        let mut answer = |packet: &[u8], arrival: Option<u32>| -> Option<(DhcpMessage, DhcpMessage)> {
            let n = standard_dhcp4_datagram_len(packet.len())?;
            let req = parse_client_request(&packet[..n])?;
            if !from_served_link(req.giaddr, arrival, served) {
                // Interface indexes change when an interface is recreated, so look it up
                // once more first.
                served = super::l2::served_interface(cfg.server_ip);
                if !from_served_link(req.giaddr, arrival, served) {
                    return None;
                }
            }
            let reply = handle(&req, &mut pool.lock_recover(), &cfg)?;
            Some((req, reply))
        };
        let mut replies = Vec::new();
        while !shutdown.load(std::sync::atomic::Ordering::Relaxed) {
            // With the port ours, no other process still answers from the lease file.
            if !pool.lock_recover().take_lease_file() {
                std::thread::sleep(SHUTDOWN_POLL);
                continue;
            }
            match super::l2::recv_request(&sock, wait, &mut buf) {
                Ok((n, arrival)) => {
                    replies.extend(answer(&buf[..n], arrival));
                    // Requests that arrived meanwhile share one lease file write.
                    for _ in 1..MAX_REQUEST_BATCH {
                        let Ok((n, arrival)) = super::l2::try_recv_request(&sock, &mut buf) else {
                            break;
                        };
                        replies.extend(answer(&buf[..n], arrival));
                    }
                }
                Err(error) => {
                    if !matches!(
                        error.kind(),
                        std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                    ) {
                        onetdns_core::warn!(event = "dhcp4.recv_failed", %error, "Failed to receive a DHCP request");
                    }
                }
            }
            // Also writes changes made elsewhere, such as HA sync, if their caller has not.
            let saved = save_unlocked(&pool);
            for (req, reply) in replies.drain(..) {
                if !sendable(&reply, saved) {
                    continue;
                }
                send_reply(&sock, &cfg, port, &req, &reply);
                if gives_lease(&reply) {
                    onetdns_core::debug!(event = "dhcp4.lease_issued", ip = %reply.yiaddr, active = pool.lock_recover().active(), "Issued a DHCP lease");
                }
            }
        }
    })
}

/// Whether `reply` goes out after a lease file write that `saved` tells of: a lease the file does
/// not hold would go to another device after a restart. A client not answered asks again.
fn sendable(reply: &DhcpMessage, saved: bool) -> bool {
    saved || !gives_lease(reply)
}

fn gives_lease(reply: &DhcpMessage) -> bool {
    reply.msg_type() == Some(ACK) && reply.yiaddr != Ipv4Addr::UNSPECIFIED
}

/// Replies wait for the lease file write; a larger batch delays the first reply only by handling,
/// which takes microseconds per request.
pub(crate) const MAX_REQUEST_BATCH: usize = 256;

/// How long a receive loop waits at most before it checks for shutdown again.
pub(crate) const SHUTDOWN_POLL: Duration = Duration::from_millis(500);

fn send_reply(
    sock: &std::net::UdpSocket,
    cfg: &DhcpConfig,
    port: u16,
    req: &DhcpMessage,
    reply: &DhcpMessage,
) {
    let wire = reply.encode();
    let target = reply_target(req, reply);
    let sent = match target {
        ReplyTarget::Udp(destination)
            if destination.ip() == std::net::IpAddr::V4(Ipv4Addr::BROADCAST) =>
        {
            super::l2::send_broadcast(sock, cfg.server_ip, destination.port(), &wire).map(|_| true)
        }
        ReplyTarget::Udp(destination) => sock.send_to(&wire, destination).map(|_| true),
        ReplyTarget::InitialUnicast { ip, mac } => send_initial_with_fallback(
            || {
                super::l2::send_initial_unicast(sock, cfg.server_ip, port, ip, mac, &wire)
                    .map_err(|error| {
                        onetdns_core::warn!(event = "dhcp4.initial_unicast_fallback", ip = %ip, mac = %to_hex(&mac), %error, "Cannot send L2 unicast to a client without an address; resending as broadcast");
                        error
                    })
            },
            || super::l2::send_broadcast(sock, cfg.server_ip, 68, &wire),
        ),
    };
    if let Err(error) = sent {
        onetdns_core::warn!(event = "dhcp4.send_failed", target = ?target, mac = %to_hex(&req.chaddr), %error, "Failed to send a DHCP reply; the device will not get an address");
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dhcp::message::OFFER;
    use crate::dhcp::reply::build_reply;
    use crate::dhcp::testing::{cfg, discover};

    #[test]
    fn a_lease_the_file_does_not_hold_stays_back() {
        let c = cfg();
        let req = discover([0x02, 2, 3, 4, 5, 6]);
        let ip = Ipv4Addr::new(192, 168, 1, 100);
        let ack = build_reply(&req, ACK, ip, &c);
        assert!(!sendable(&ack, false), "저장하지 못한 임대를 알립니다");
        assert!(sendable(&ack, true));
        for other in [
            build_reply(&req, OFFER, ip, &c),
            build_reply(&req, NAK, Ipv4Addr::UNSPECIFIED, &c),
            build_reply(&req, ACK, Ipv4Addr::UNSPECIFIED, &c),
        ] {
            assert!(sendable(&other, false), "{:?}", other.msg_type());
        }
    }

    #[test]
    fn reply_ip_destination_follows_the_rfc_matrix() {
        let c = cfg();
        let mut req = discover([0x02, 2, 3, 4, 5, 6]);
        let mut reply = build_reply(&req, OFFER, Ipv4Addr::new(192, 168, 1, 100), &c);

        req.giaddr = Ipv4Addr::new(192, 168, 2, 1);
        assert_eq!(
            reply_target(&req, &reply),
            ReplyTarget::Udp(std::net::SocketAddr::from((req.giaddr, 67)))
        );

        req.giaddr = Ipv4Addr::UNSPECIFIED;
        req.ciaddr = Ipv4Addr::new(192, 168, 1, 42);
        assert_eq!(
            reply_target(&req, &reply),
            ReplyTarget::Udp(std::net::SocketAddr::from((req.ciaddr, 68)))
        );

        req.ciaddr = Ipv4Addr::UNSPECIFIED;
        req.flags = BROADCAST_FLAG;
        assert_eq!(
            reply_target(&req, &reply),
            ReplyTarget::Udp(std::net::SocketAddr::from((Ipv4Addr::BROADCAST, 68)))
        );

        req.flags = 0;
        assert_eq!(
            reply_target(&req, &reply),
            ReplyTarget::InitialUnicast {
                ip: reply.yiaddr,
                mac: req.chaddr,
            }
        );

        req.ciaddr = Ipv4Addr::new(192, 168, 1, 42);
        reply = build_reply(&req, NAK, Ipv4Addr::UNSPECIFIED, &c);
        assert_eq!(
            reply_target(&req, &reply),
            ReplyTarget::Udp(std::net::SocketAddr::from((Ipv4Addr::BROADCAST, 68)))
        );
    }

    #[test]
    fn initial_client_reply_requires_link_layer_delivery() {
        let c = cfg();
        let mac = [0x02, 0, 0, 0, 0, 1];
        let mut req = discover(mac);
        req.flags = 0;
        let reply = build_reply(&req, OFFER, Ipv4Addr::new(192, 168, 1, 100), &c);

        assert_eq!(
            reply_target(&req, &reply),
            ReplyTarget::InitialUnicast {
                ip: reply.yiaddr,
                mac,
            }
        );
    }

    #[test]
    fn initial_unicast_failure_falls_back_to_broadcast() {
        let attempts = std::cell::RefCell::new(Vec::new());
        let used_unicast = send_initial_with_fallback(
            || {
                attempts.borrow_mut().push("unicast");
                Err(std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    "neighbor pin denied",
                ))
            },
            || {
                attempts.borrow_mut().push("broadcast");
                Ok(())
            },
        )
        .unwrap();

        assert!(!used_unicast);
        assert_eq!(*attempts.borrow(), ["unicast", "broadcast"]);
    }

    #[test]
    fn invalid_initial_client_mac_uses_broadcast() {
        let c = cfg();
        for mac in [[0; 6], [0x01, 0, 0, 0, 0, 1], [0xff; 6]] {
            let mut req = discover(mac);
            req.flags = 0;
            let reply = build_reply(&req, OFFER, Ipv4Addr::new(192, 168, 1, 100), &c);
            assert_eq!(
                reply_target(&req, &reply),
                ReplyTarget::Udp(std::net::SocketAddr::from((Ipv4Addr::BROADCAST, 68)))
            );
        }
    }

    #[test]
    fn requests_from_other_links_are_dropped() {
        let direct = Ipv4Addr::UNSPECIFIED;
        let relay = Ipv4Addr::new(10, 0, 0, 1);
        assert!(from_served_link(direct, Some(3), Some(3)));
        assert!(!from_served_link(direct, Some(2), Some(3)));
        assert!(from_served_link(relay, Some(2), Some(3)));
        assert!(from_served_link(direct, None, Some(3)));
        assert!(from_served_link(direct, Some(2), None));
    }
}
