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
