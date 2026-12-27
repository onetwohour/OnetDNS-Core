//! What a pool offers is what a request for it gets.

use super::*;

#[test]
/// Off its static lease, a client gets a NAK for an address outside the range.
fn an_address_kept_from_a_removed_reservation_is_not_offered_again() {
    let c = cfg();
    let mut pool = LeasePool::new(&c);
    let server = Some(c.server_ip.octets());
    let (leased, offered) = (mac_for(1), mac_for(2));
    for (mac, last) in [(leased, 200), (offered, 201)] {
        let ip = u32::from(Ipv4Addr::new(192, 168, 1, last));
        pool.add_reservation(ClientIdentity::Hardware(mac), ip, None)
            .unwrap()
            .write()
            .unwrap();
        let offer = handle(&discover(mac), &mut pool, &c).unwrap();
        assert_eq!(u32::from(offer.yiaddr), ip);
    }
    let ack = handle(&request(leased, [192, 168, 1, 200], server), &mut pool, &c).unwrap();
    assert_eq!(ack.msg_type(), Some(ACK));

    for mac in [leased, offered] {
        pool.remove_reservation(&ClientIdentity::Hardware(mac))
            .unwrap()
            .unwrap()
            .write()
            .unwrap();
        let offer = handle(&discover(mac), &mut pool, &c).unwrap();
        assert!(
            pool.in_dynamic_range(u32::from(offer.yiaddr)),
            "요청하면 NAK 를 받을 {} 를 다시 제안했습니다",
            offer.yiaddr
        );
        let ack = handle(&request(mac, offer.yiaddr.octets(), server), &mut pool, &c).unwrap();
        assert_eq!(ack.msg_type(), Some(ACK));
    }
}

#[test]
/// The new offer takes the place of the one held, so the client needs no room of its own.
fn a_full_table_replaces_an_offer_a_request_would_not_get() {
    let c = cfg();
    let mut pool = capped(&c);
    let (identity, mac) = (identity_for(1), mac_for(1));
    let reserved = u32::from(Ipv4Addr::new(192, 168, 1, 200));
    pool.add_reservation(identity.clone(), reserved, None)
        .unwrap()
        .write()
        .unwrap();
    assert!(handle(&discover(mac), &mut pool, &c).is_some());
    let removed = pool.remove_reservation(&identity).unwrap().unwrap();
    removed.write().unwrap();
    fill_offers(&mut pool, 0);

    let offer =
        handle(&discover(mac), &mut pool, &c).expect("가득 찬 표가 쥔 제안을 바꾸지 않았습니다");
    assert!(
        pool.in_dynamic_range(u32::from(offer.yiaddr)),
        "{}",
        offer.yiaddr
    );
    assert_eq!(pool.dynamic_entries(), CAP);
}
