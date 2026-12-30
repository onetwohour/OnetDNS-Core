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
