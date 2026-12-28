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

#[test]
/// An offer keeps its address for its whole time, also past a lease that ends sooner; a lease that
/// outlasts the offer keeps the address with no entry of its own.
fn an_offer_outlasts_a_lease_that_ends_sooner() {
    let server = Some(cfg().server_ip.octets());
    for reserved in [false, true] {
        let c = DhcpConfig {
            lease_secs: 10,
            ..cfg()
        };
        let mut pool = LeasePool::new(&c);
        let (identity, mac) = (identity_for(1), mac_for(1));
        let ip = u32::from(Ipv4Addr::new(192, 168, 1, if reserved { 200 } else { 100 }));
        if reserved {
            pool.add_reservation(identity.clone(), ip, None)
                .unwrap()
                .write()
                .unwrap();
        }
        assert!(pool.commit(&identity, mac, ip, None));
        let offer = handle(&discover(mac), &mut pool, &c).unwrap();
        assert_eq!(u32::from(offer.yiaddr), ip);

        pool.cleanup_expired(uptime().as_secs() + 10);
        assert!(!pool.holds_lease(&identity, ip));
        let ack = handle(&request(mac, offer.yiaddr.octets(), server), &mut pool, &c).unwrap();
        assert_eq!(
            ack.msg_type(),
            Some(ACK),
            "예약 {reserved}: OFFER 가 임대와 함께 끝났습니다"
        );
    }

    let c = cfg();
    let mut pool = LeasePool::new(&c);
    let ip = u32::from(Ipv4Addr::new(192, 168, 1, 100));
    assert!(pool.commit(&identity_for(1), mac_for(1), ip, None));
    handle(&discover(mac_for(1)), &mut pool, &c).unwrap();
    assert_eq!(
        pool.dynamic_entries(),
        1,
        "OFFER 보다 오래 가는 임대에 OFFER 항목을 따로 만들었습니다"
    );
}

#[test]
/// The client found its static address in use, so it would only find it in use again.
fn a_declined_static_address_goes_to_no_one() {
    let c = cfg();
    for reserved in [
        Ipv4Addr::new(192, 168, 1, 101),
        Ipv4Addr::new(192, 168, 1, 20),
    ] {
        let mut pool = LeasePool::new(&c);
        let (identity, ip) = (identity_for(1), u32::from(reserved));
        pool.add_reservation(identity.clone(), ip, None)
            .unwrap()
            .write()
            .unwrap();
        assert_eq!(pool.allocate(&identity), Some(ip));
        assert!(pool.commit(&identity, mac_for(1), ip, None));
        pool.decline(&identity, ip);
        assert_eq!(
            pool.allocate(&identity),
            None,
            "{reserved}: DECLINE 한 정적 주소를 다시 내줍니다"
        );
        assert!(!pool.grantable(&identity, ip));
    }
}
