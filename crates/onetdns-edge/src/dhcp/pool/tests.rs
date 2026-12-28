use super::*;
use crate::dhcp::message::{
    ACK, DECLINE, NAK, OFFER, OPT_MSG_TYPE, OPT_REQUESTED_IP, OPT_SERVER_ID, RELEASE, REQUEST,
};
use crate::dhcp::reply::handle;
use crate::dhcp::store::RESERVATION_HEADER;
use crate::dhcp::testing::{cfg, discover, identity_for, mac_for, request};
use onetdns_core::test_scratch::ScratchDir;
use onetdns_core::unix_now;

mod grantable;
mod lease_file;
mod not_given;
mod static_save;

#[test]
fn infinite_lease_stays_infinite_in_the_pool() {
    let mut c = cfg();
    c.lease_secs = u32::MAX;
    let mut pool = LeasePool::new(&c);
    let mac = [1, 2, 3, 4, 5, 6];
    let identity = ClientIdentity::Hardware(mac);
    assert!(pool.commit(&identity, mac, u32::from(c.range_start), None));
    assert_eq!(pool.leases.get(&identity).unwrap().expiry, u64::MAX);
}

#[test]
fn the_holders_follow_an_address_changing_hands_when_the_batch_is_saved() {
    let c = cfg();
    let mut pool = LeasePool::new(&c);
    let holders = pool.holders();
    let (identity, mac, ip) = (identity_for(1), mac_for(1), u32::from(c.range_start));
    let held = || holders.load().holder(Ipv4Addr::from(ip).into());
    assert!(pool.commit(&identity, mac, ip, None));
    assert_eq!(held(), None, "묶음을 저장하기 전에는 바꾸지 않아야 합니다");
    pool.take_save();
    assert_eq!(held(), Some(onetdns_core::mac::MacText::new(mac)));

    let published = holders.load();
    assert!(pool.commit(&identity, mac, ip, None));
    pool.take_save();
    assert!(
        Arc::ptr_eq(published.as_arc(), holders.load().as_arc()),
        "갱신만 했으면 다시 만들지 않아야 합니다"
    );

    pool.release(&identity, ip);
    pool.take_save();
    assert_eq!(held(), None);
}

#[test]
fn an_expired_lease_stops_naming_its_device_at_the_next_save() {
    let c = cfg();
    let mut pool = LeasePool::new(&c);
    let holders = pool.holders();
    let (mac, ip) = (mac_for(1), u32::from(c.range_start));
    let lease = Lease {
        mac,
        ip,
        expiry: uptime().as_secs(),
        hostname: None,
    };
    pool.leases.insert(identity_for(1), lease);
    pool.leases.publish_holders();
    pool.rebuild_indexes();
    let held = || holders.load().holder(Ipv4Addr::from(ip).into());
    assert_eq!(held(), Some(onetdns_core::mac::MacText::new(mac)));

    pool.take_save();
    assert_eq!(
        held(),
        None,
        "DHCP 요청이 없어도 끝난 임대로는 기기를 찾지 않아야 합니다"
    );
}

#[test]
/// A device that makes up a new address comes back as a new client, and the name its old lease had
/// is the only hint that it is the same one.
fn a_made_up_address_is_remembered_by_name_once_its_lease_ends() {
    let c = cfg();
    let mut pool = LeasePool::new(&c);
    let start = u32::from(c.range_start);
    let [phone, printer, laptop] = [[0xda, 0, 0, 0, 0, 1], mac_for(2), [0x02, 0, 0, 0, 0, 3]];
    for (mac, ip, name) in [(phone, start, "phone"), (printer, start + 1, "printer")] {
        assert!(pool.commit(&ClientIdentity::Hardware(mac), mac, ip, Some(name.into())));
    }
    assert_eq!(
        pool.departed(phone),
        None,
        "임대를 가진 주소는 떠나지 않았습니다"
    );

    pool.release(&ClientIdentity::Hardware(phone), start);
    pool.release(&ClientIdentity::Hardware(printer), start + 1);
    let (name, left) = pool
        .departed(phone)
        .expect("임대가 끝난 무작위 주소는 이름과 함께 남아야 합니다");
    assert_eq!(name, "phone");
    assert!(left.abs_diff(unix_now()) <= 2, "{left}");
    assert_eq!(
        pool.departed(printer),
        None,
        "제조사가 준 주소는 바뀌지 않으므로 남기지 않습니다"
    );

    assert!(pool.commit(&ClientIdentity::Hardware(phone), phone, start, None));
    assert_eq!(
        pool.departed(phone),
        None,
        "다시 임대를 받은 주소는 떠난 것이 아닙니다"
    );

    let kept = ClientIdentity::Opaque(Arc::from(&b"\x01kept"[..]));
    assert!(pool.commit(&kept, laptop, start + 2, Some("laptop".into())));
    assert!(pool.commit(&kept, [0x06, 0, 0, 0, 0, 4], start + 2, None));
    assert_eq!(
        pool.departed(laptop).map(|(name, _)| name).as_deref(),
        Some("laptop"),
        "같은 클라이언트가 주소를 바꾸면 옛 주소가 떠난 것입니다"
    );
}

#[test]
fn an_expired_lease_leaves_its_address_as_of_its_expiry() {
    let c = cfg();
    let mut pool = LeasePool::new(&c);
    let mac = [0xda, 0, 0, 0, 0, 1];
    // The uptime clock starts at boot, so a machine up for less than a minute holds no expiry a
    // minute old.
    let now = uptime().as_secs();
    let ago = now.min(60);
    let expiry = now - ago;
    let lease = Lease {
        mac,
        ip: u32::from(c.range_start),
        expiry,
        hostname: Some("phone".into()),
    };
    pool.leases.insert(ClientIdentity::Hardware(mac), lease);
    pool.rebuild_indexes();
    pool.take_save();
    let (_, left) = pool
        .departed(mac)
        .expect("만료된 임대도 떠난 주소로 남아야 합니다");
    assert!(
        left.abs_diff(unix_now() - ago) <= 2,
        "임대가 끝난 시각은 정리한 시각이 아니라 만료 시각이어야 합니다: {left}"
    );
}

fn name_of(pool: &LeasePool, identity: &ClientIdentity) -> Option<String> {
    pool.leases
        .get(identity)
        .and_then(|lease| lease.hostname.clone())
}

#[test]
fn a_client_cannot_take_a_name_another_client_holds() {
    let c = cfg();
    let mut pool = LeasePool::new(&c);
    let (owner, other) = (identity_for(1), identity_for(2));
    assert!(pool.commit(
        &owner,
        mac_for(1),
        u32::from(c.range_end),
        Some("nas".into())
    ));
    // A lower address would win a lookup that goes by address order.
    assert!(pool.commit(
        &other,
        mac_for(2),
        u32::from(c.range_start),
        Some("NAS".into())
    ));
    assert_eq!(name_of(&pool, &owner).as_deref(), Some("nas"));
    assert_eq!(name_of(&pool, &other), None);

    pool.release(&owner, u32::from(c.range_end));
    assert!(pool.commit(
        &other,
        mac_for(2),
        u32::from(c.range_start),
        Some("nas".into())
    ));
    assert_eq!(name_of(&pool, &other).as_deref(), Some("nas"));
}

#[test]
fn a_client_cannot_take_a_reserved_name_or_a_proxy_discovery_name() {
    let c = cfg();
    let mut pool = LeasePool::new(&c);
    pool.add_reservation(
        identity_for(1),
        u32::from(Ipv4Addr::new(192, 168, 1, 50)),
        Some("printer".into()),
    )
    .unwrap()
    .write()
    .unwrap();
    for name in ["printer", "WPAD", "isatap"] {
        assert!(pool.commit(
            &identity_for(2),
            mac_for(2),
            u32::from(c.range_start),
            Some(name.into()),
        ));
        assert_eq!(name_of(&pool, &identity_for(2)), None, "{name}");
    }
}

#[test]
fn the_name_index_follows_expiry_shared_names_and_static_assignments() {
    let c = cfg();
    let mut pool = LeasePool::new(&c);
    let now = uptime().as_secs();
    let held = |ip: u32, expiry: u64| Lease {
        mac: [0; 6],
        ip,
        expiry,
        hostname: Some("tv".into()),
    };
    let (first, second) = (u32::from(c.range_start), u32::from(c.range_start) + 1);
    let expired = held(first, now - 1);
    pool.leases.insert(identity_for(1), expired);
    assert!(pool.commit(&identity_for(2), mac_for(2), second, Some("tv".into())));
    assert_eq!(
        name_of(&pool, &identity_for(2)).as_deref(),
        Some("tv"),
        "만료된 임대는 이름을 붙잡지 않습니다"
    );

    // HA sync and a loaded file can leave two live leases with one name.
    let shared = held(first, now + 600);
    pool.leases.insert(identity_for(1), shared);
    let mut key = [0u8; MAX_HOSTNAME];
    let key = hostname_key(b"TV", &mut key).unwrap();
    assert_eq!(
        pool.names().read().address(key, now).map(|(ip, _)| ip),
        Some(Ipv4Addr::from(first)),
        "같은 이름이면 낮은 주소가 답합니다"
    );
    assert!(pool.commit(&identity_for(2), mac_for(2), second, None));
    assert_eq!(
        name_of(&pool, &identity_for(2)),
        None,
        "다른 클라이언트도 붙잡은 이름은 갱신으로 지킬 수 없습니다"
    );

    pool.add_reservation(identity_for(3), second + 1, Some("printer".into()))
        .unwrap()
        .write()
        .unwrap();
    pool.add_reservation(identity_for(3), second + 1, Some("scanner".into()))
        .unwrap()
        .write()
        .unwrap();
    assert!(pool.client_may_use(&identity_for(4), "printer", now));
    assert!(!pool.client_may_use(&identity_for(4), "Scanner", now));
    assert!(pool.client_may_use(&identity_for(3), "scanner", now));
    pool.remove_reservation(&identity_for(3))
        .unwrap()
        .unwrap()
        .write()
        .unwrap();
    assert!(pool.client_may_use(&identity_for(4), "scanner", now));
}

#[test]
fn allocate_prunes_expired_leases() {
    let c = cfg();
    let mut pool = LeasePool::new(&c);
    let expired_mac = [1, 2, 3, 4, 5, 6];
    pool.leases.insert(
        ClientIdentity::Hardware(expired_mac),
        Lease {
            mac: expired_mac,
            ip: u32::from(Ipv4Addr::new(192, 168, 1, 100)),
            expiry: uptime().as_secs(),
            hostname: None,
        },
    );
    pool.rebuild_indexes();

    assert!(pool
        .allocate(&ClientIdentity::Hardware([6, 5, 4, 3, 2, 1]))
        .is_some());
    assert!(pool.leases.is_empty());
}

#[test]
fn allocation_never_uses_server_or_router_address() {
    let mut c = cfg();
    c.range_start = Ipv4Addr::new(192, 168, 1, 1);
    c.range_end = Ipv4Addr::new(192, 168, 1, 3);
    c.router = Ipv4Addr::new(192, 168, 1, 2);
    let mut pool = LeasePool::new(&c);

    assert_eq!(
        pool.allocate(&ClientIdentity::Hardware([1, 2, 3, 4, 5, 6])),
        Some(u32::from(Ipv4Addr::new(192, 168, 1, 3)))
    );
}

#[test]
fn address_index_releases_high_water_capacity_after_expiry() {
    let c = cfg();
    let mut pool = LeasePool::new(&c);
    let now = uptime().as_secs();
    for index in 0..20_000 {
        let mac = mac_for(index);
        pool.leases.insert(
            ClientIdentity::Hardware(mac),
            Lease {
                mac,
                ip: u32::try_from(index).unwrap(),
                expiry: now,
                hostname: None,
            },
        );
    }
    pool.rebuild_indexes();
    assert!(pool.address_use.capacity() >= 20_000);

    pool.cleanup_expired(now);
    assert!(pool.leases.is_empty());
    assert_eq!(
        pool.leases.capacity(),
        0,
        "만료된 공격 임대의 기록 버킷도 함께 반환해야 합니다"
    );
    assert_eq!(pool.address_use.len(), 0);
    assert_eq!(
        pool.address_use.capacity(),
        0,
        "만료된 공격 상태의 점유 인덱스 버킷을 프로세스 수명 동안 붙들면 안 됩니다"
    );
}

/// Small enough to fill in a test.
const CAP: usize = 32;

/// A pool whose dynamic state stops at `CAP`.
fn capped(c: &DhcpConfig) -> LeasePool {
    let mut pool = LeasePool::new(c);
    pool.cap = CAP;
    pool
}

#[test]
/// A pool full of the largest leases keeps DHCPv4's half of the DHCP share, and no more.
fn a_full_pool_keeps_dhcpv4s_half_of_the_share() {
    let half = Holder::DhcpLeases.bytes() / 2;
    let full = LeasePool::new(&cfg()).cap * ENTRY_BYTES;
    assert!(full <= half, "몫을 넘었습니다 {full} > {half}");
    assert!(
        full > half - ENTRY_BYTES,
        "몫을 다 쓰지 않습니다 {full} / {half}"
    );
}

#[test]
fn runtime_offer_state_has_a_hard_cardinality_limit() {
    let mut pool = capped(&cfg());
    for index in 0..CAP {
        pool.offers.insert(
            identity_for(index),
            (u32::try_from(index).unwrap(), 1, u64::MAX),
        );
    }
    pool.rebuild_indexes();

    assert!(!pool.hold_offer(&identity_for(CAP), 2, u32::try_from(CAP).unwrap()));
    assert_eq!(
        pool.offers.len(),
        CAP,
        "공격자가 고른 식별자 수만큼 DHCPv4 제안 상태가 계속 자라면 안 됩니다"
    );
    assert!(pool.hold_offer(&identity_for(0), 3, 7));
    assert_eq!(pool.offers.len(), CAP);
    assert_eq!(
        pool.offers.get(&identity_for(0)).map(|offer| offer.1),
        Some(3)
    );
}

/// Offers for clients that never come back, leaving `free` places in the shared budget.
fn fill_offers(pool: &mut LeasePool, free: usize) {
    let taken = pool.cap - free - pool.dynamic_entries();
    for index in 0..taken {
        pool.offers.insert(
            identity_for(index + 16),
            (u32::try_from(index).unwrap(), 1, u64::MAX),
        );
    }
    pool.rebuild_indexes();
}

#[test]
/// A departed device is only a hint, so live state takes its place in the budget, oldest first.
fn departed_devices_give_their_place_to_live_state() {
    let c = cfg();
    let mut pool = capped(&c);
    let start = u32::from(c.range_start);
    let [first, second] = [[0xda, 0, 0, 0, 0, 1], [0xda, 0, 0, 0, 0, 2]];
    for (mac, name) in [(first, "phone"), (second, "tablet")] {
        assert!(pool.commit(
            &ClientIdentity::Hardware(mac),
            mac,
            start,
            Some(name.into())
        ));
        pool.release(&ClientIdentity::Hardware(mac), start);
    }
    assert_eq!(pool.leases.departed.len(), 2);

    fill_offers(&mut pool, 2);
    assert!(pool.hold_offer(&identity_for(1), 2, start + 1));
    assert_eq!(pool.departed(first), None);
    assert!(pool.departed(second).is_some());
    assert_eq!(pool.dynamic_entries() + pool.leases.departed.len(), CAP);

    let mut pool = capped(&c);
    let kept = ClientIdentity::Opaque(Arc::from(&b"\xffduid"[..]));
    assert!(pool.commit(&kept, first, start, Some("laptop".into())));
    fill_offers(&mut pool, 0);
    assert!(pool.commit(&kept, second, start, None));
    assert_eq!(
        pool.leases.departed.len(),
        0,
        "주소만 바꾼 임대는 자리를 비우지 않으므로, 예산이 찼으면 남길 자리가 없습니다"
    );
    assert_eq!(pool.dynamic_entries(), CAP);
}

#[test]
fn runtime_dynamic_state_has_one_shared_cardinality_limit() {
    let c = cfg();
    let mut pool = capped(&c);
    let lease_count = CAP / 2;
    for index in 0..lease_count {
        let mac = mac_for(index);
        pool.leases.insert(
            ClientIdentity::Hardware(mac),
            Lease {
                mac,
                ip: if index == 0 {
                    u32::from(Ipv4Addr::new(192, 168, 1, 100))
                } else {
                    u32::try_from(index).unwrap()
                },
                expiry: u64::MAX,
                hostname: None,
            },
        );
    }
    for index in lease_count..CAP {
        pool.offers.insert(
            identity_for(index),
            (u32::try_from(index).unwrap(), 1, u64::MAX),
        );
    }
    pool.rebuild_indexes();

    let mut renewal = discover(mac_for(0));
    renewal.flags = 0;
    renewal.ciaddr = Ipv4Addr::new(192, 168, 1, 100);
    renewal.options = vec![(OPT_MSG_TYPE, vec![REQUEST])];
    let renewal_ack = handle(&renewal, &mut pool, &c).unwrap();
    assert_eq!(renewal_ack.msg_type(), Some(ACK));
    assert_eq!(pool.dynamic_entries(), CAP);

    let extra = mac_for(CAP);
    let nak = handle(&request(extra, [192, 168, 1, 101], None), &mut pool, &c).unwrap();
    assert_eq!(nak.msg_type(), Some(NAK));
    assert_eq!(pool.dynamic_entries(), CAP);
    assert!(!pool.insert(&ClientIdentity::Hardware(extra), extra, 1, u64::MAX, None,));

    assert!(pool.commit(&identity_for(0), mac_for(0), 7, Some("renewed".into())));
    assert!(pool.commit(
        &identity_for(lease_count),
        mac_for(lease_count),
        8,
        Some("offered".into()),
    ));
    assert_eq!(pool.dynamic_entries(), CAP);
    assert_eq!(
        pool.leases.get(&identity_for(0)).map(|lease| lease.ip),
        Some(7)
    );
}

#[test]
/// Renewing takes no new place, so a client that holds a lease is answered when the budget is full.
fn a_full_table_still_answers_a_client_renewing_its_lease() {
    let c = cfg();
    let mut pool = capped(&c);
    let mac = mac_for(0);
    let held = Ipv4Addr::new(192, 168, 1, 100);
    assert!(pool.commit(&identity_for(0), mac, u32::from(held), None));
    fill_offers(&mut pool, 0);

    let offer =
        handle(&discover(mac), &mut pool, &c).expect("임대를 가진 클라이언트에 답하지 않았다");
    assert_eq!((offer.msg_type(), offer.yiaddr), (Some(OFFER), held));
    let selecting = request(mac, held.octets(), Some(c.server_ip.octets()));
    let ack = handle(&selecting, &mut pool, &c).unwrap();
    assert_eq!((ack.msg_type(), ack.yiaddr), (Some(ACK), held));
    assert_eq!(pool.dynamic_entries(), CAP);
}

#[test]
/// Static assignments come from the operator, so clients that fill the dynamic state cannot keep
/// them out, and the cap on that state does not count them.
fn clients_filling_the_state_do_not_keep_static_assignments_out() {
    let mut pool = capped(&cfg());
    fill_offers(&mut pool, 0);
    for index in 0..=CAP {
        let ip = u32::from(Ipv4Addr::new(192, 168, 1, 10)) + u32::try_from(index).unwrap();
        let added = pool.add_reservation(identity_for(1_000 + index), ip, None);
        assert!(added.is_ok(), "{index}: {:?}", added.err());
    }
    assert_eq!(pool.reservations.len(), CAP + 1);
    assert_eq!(pool.dynamic_entries(), CAP);
}

#[test]
fn decline_transition_stays_inside_shared_cardinality_limit() {
    let c = cfg();
    let mut pool = capped(&c);
    for index in 0..CAP - 1 {
        pool.declined
            .insert(u32::try_from(index).unwrap(), u64::MAX);
    }
    let mac = mac_for(CAP);
    let identity = ClientIdentity::Hardware(mac);
    let ip = u32::from(Ipv4Addr::new(192, 168, 1, 100));
    pool.leases.insert(
        identity.clone(),
        Lease {
            mac,
            ip,
            expiry: u64::MAX,
            hostname: None,
        },
    );
    pool.rebuild_indexes();

    pool.decline(&identity, ip);
    assert_eq!(pool.declined.len(), CAP);
    assert_eq!(pool.dynamic_entries(), CAP);
    assert!(!pool.leases.contains_key(&identity));
    assert_eq!(pool.allocate(&identity_for(CAP + 1)), None);
}

#[test]
#[ignore = "마이크로벤치: cargo test -p onetdns-edge --release bench_dhcp4_new_client_allocation_scaling -- --ignored --nocapture"]
/// Measures whether picking an address for a new client scales with the state size.
fn bench_dhcp4_new_client_allocation_scaling() {
    const OPS: usize = 256;
    const ROUNDS: usize = 6;

    for preload in [1_000usize, 20_000] {
        for round in 0..ROUNDS {
            let mut c = cfg();
            c.server_ip = Ipv4Addr::new(10, 0, 0, 1);
            c.range_start = Ipv4Addr::new(10, 0, 0, 10);
            c.range_end = Ipv4Addr::new(10, 255, 255, 254);
            c.subnet_mask = Ipv4Addr::new(255, 0, 0, 0);
            c.router = c.server_ip;
            c.dns = vec![c.server_ip];
            let mut pool = LeasePool::new(&c);
            pool.leases.map.reserve(preload);
            let first = u32::from(c.range_start);
            for index in 0..preload {
                assert!(pool.commit(
                    &identity_for(index),
                    mac_for(index),
                    first + u32::try_from(index).unwrap(),
                    None,
                ));
            }
            let address_slots = pool.address_use.capacity();

            let started = std::time::Instant::now();
            for index in preload..preload + OPS {
                let mac = mac_for(index);
                let identity = ClientIdentity::Hardware(mac);
                let ip = std::hint::black_box(pool.allocate(&identity).unwrap());
                assert!(pool.hold_offer(&identity, u32::try_from(index).unwrap(), ip));
            }
            let ns_per_op = started.elapsed().as_nanos() / OPS as u128;
            println!(
                "dhcp4_allocate preload={preload} round={} ns_per_op={ns_per_op} address_slots={address_slots}",
                round + 1
            );
        }
    }
}

#[test]
fn contradictory_client_state_fields_are_silently_discarded() {
    let c = cfg();
    let mac = [1, 2, 3, 4, 5, 6];
    let ip = Ipv4Addr::new(192, 168, 1, 100);
    let mut cases = Vec::new();

    let mut discover_with_ciaddr = discover(mac);
    discover_with_ciaddr.ciaddr = ip;
    cases.push(discover_with_ciaddr);

    let mut request_with_both = request(mac, ip.octets(), None);
    request_with_both.ciaddr = ip;
    cases.push(request_with_both);

    let mut request_with_neither = discover(mac);
    request_with_neither.options = vec![(OPT_MSG_TYPE, vec![REQUEST])];
    cases.push(request_with_neither);

    let mut selecting_with_ciaddr = request(mac, ip.octets(), Some(c.server_ip.octets()));
    selecting_with_ciaddr.ciaddr = ip;
    cases.push(selecting_with_ciaddr);

    let mut reserved_flag = discover(mac);
    reserved_flag.flags |= 1;
    cases.push(reserved_flag);

    let mut nonzero_yiaddr = discover(mac);
    nonzero_yiaddr.yiaddr = ip;
    cases.push(nonzero_yiaddr);

    for req in cases {
        let mut pool = LeasePool::new(&c);
        assert!(handle(&req, &mut pool, &c).is_none());
        assert!(pool.leases.is_empty());
        assert!(pool.offers.is_empty());
        assert!(pool.declined.is_empty());
    }
}

#[test]
fn release_requires_our_server_and_the_owned_client_address() {
    let c = cfg();
    let mac = [1, 2, 3, 4, 5, 6];
    let ip = Ipv4Addr::new(192, 168, 1, 100);
    let mut pool = LeasePool::new(&c);
    let identity = ClientIdentity::Hardware(mac);

    let mut release = discover(mac);
    release.flags = 0;
    release.ciaddr = ip;
    release.options = vec![(OPT_MSG_TYPE, vec![RELEASE])];
    assert!(pool.commit(&identity, mac, u32::from(ip), None));
    assert!(handle(&release, &mut pool, &c).is_none());
    assert!(pool.leases.contains_key(&identity));

    release
        .options
        .push((OPT_SERVER_ID, c.server_ip.octets().to_vec()));
    release.ciaddr = Ipv4Addr::new(192, 168, 1, 101);
    assert!(handle(&release, &mut pool, &c).is_none());
    assert!(pool.leases.contains_key(&identity));

    release.ciaddr = ip;
    assert!(handle(&release, &mut pool, &c).is_none());
    assert!(!pool.leases.contains_key(&identity));
}

#[test]
fn decline_requires_our_server_and_the_owned_requested_address() {
    let c = cfg();
    let mac = [1, 2, 3, 4, 5, 6];
    let ip = u32::from(Ipv4Addr::new(192, 168, 1, 100));
    let mut pool = LeasePool::new(&c);
    let identity = ClientIdentity::Hardware(mac);
    assert!(pool.hold_offer(&identity, 7, ip));

    let mut decline = discover(mac);
    decline.flags = 0;
    decline.options = vec![
        (OPT_MSG_TYPE, vec![DECLINE]),
        (OPT_REQUESTED_IP, Ipv4Addr::from(ip).octets().to_vec()),
    ];
    assert!(handle(&decline, &mut pool, &c).is_none());
    assert!(pool.offers.contains_key(&identity));
    assert!(!pool.declined.contains_key(&ip));

    decline.options.push((
        OPT_SERVER_ID,
        Ipv4Addr::new(192, 168, 1, 2).octets().to_vec(),
    ));
    assert!(handle(&decline, &mut pool, &c).is_none());
    assert!(pool.offers.contains_key(&identity));

    decline.options.last_mut().unwrap().1 = c.server_ip.octets().to_vec();
    decline.options[1].1 = Ipv4Addr::from(ip + 1).octets().to_vec();
    assert!(handle(&decline, &mut pool, &c).is_none());
    assert!(pool.offers.contains_key(&identity));
    assert!(pool.declined.is_empty());

    decline.options[1].1 = Ipv4Addr::from(ip).octets().to_vec();
    let before = uptime().as_secs();
    assert!(handle(&decline, &mut pool, &c).is_none());
    let after = uptime().as_secs();
    assert!(!pool.offers.contains_key(&identity));
    let lease = u64::from(c.lease_secs);
    assert!(
        (before + lease..=after + lease).contains(&pool.declined[&ip]),
        "DECLINE 한 주소는 임대 하나의 수명만큼 보류합니다"
    );
}

#[test]
fn reservation_does_not_override_a_conflicting_request_target() {
    let c = cfg();
    let mac = [1, 2, 3, 4, 5, 6];
    let reserved = Ipv4Addr::new(192, 168, 1, 100);
    let requested = Ipv4Addr::new(192, 168, 1, 101);
    let mut pool = LeasePool::new(&c);
    let identity = ClientIdentity::Hardware(mac);
    pool.add_reservation(identity.clone(), u32::from(reserved), None)
        .unwrap()
        .write()
        .unwrap();

    let reply = handle(&request(mac, requested.octets(), None), &mut pool, &c).unwrap();
    assert_eq!(reply.msg_type(), Some(NAK));
    assert_eq!(reply.yiaddr, Ipv4Addr::UNSPECIFIED);
    assert!(!pool.leases.contains_key(&identity));
}

#[test]
#[ignore = "마이크로벤치: cargo test -p onetdns-edge --release bench_dhcp4_init_reboot_request_scaling -- --ignored --nocapture"]
/// Measures whether checking a REQUEST without an offer scales with the leases and assignments.
fn bench_dhcp4_init_reboot_request_scaling() {
    const OPS: usize = 256;
    const ROUNDS: usize = 6;

    for preload in [1_000usize, 20_000] {
        for round in 0..ROUNDS {
            let mut c = cfg();
            c.server_ip = Ipv4Addr::new(10, 0, 0, 1);
            c.range_start = Ipv4Addr::new(10, 0, 0, 10);
            c.range_end = Ipv4Addr::new(10, 127, 255, 254);
            c.subnet_mask = Ipv4Addr::new(255, 0, 0, 0);
            c.router = c.server_ip;
            c.dns = vec![c.server_ip];
            let mut pool = LeasePool::new(&c);
            let first = u32::from(c.range_start);
            let reserved_first = u32::from(Ipv4Addr::new(10, 200, 0, 1));
            let expiry = uptime().as_secs() + 3_600;
            for index in 0..preload {
                let lease_mac = mac_for(index);
                pool.leases.insert(
                    ClientIdentity::Hardware(lease_mac),
                    Lease {
                        mac: lease_mac,
                        ip: first + u32::try_from(index).unwrap(),
                        expiry,
                        hostname: None,
                    },
                );
                pool.reservations.insert(
                    identity_for(preload + index),
                    (reserved_first + u32::try_from(index).unwrap(), None),
                );
            }
            pool.rebuild_indexes();
            let target_first = first + u32::try_from(preload).unwrap();

            let started = std::time::Instant::now();
            for index in 0..OPS {
                let ip = Ipv4Addr::from(target_first + u32::try_from(index).unwrap());
                let reply = std::hint::black_box(handle(
                    &request(mac_for(preload * 2 + index), ip.octets(), None),
                    &mut pool,
                    &c,
                ))
                .unwrap();
                assert_eq!(reply.msg_type(), Some(ACK));
            }
            let ns_per_op = started.elapsed().as_nanos() / OPS as u128;
            println!(
                "dhcp4_request preload={preload} round={} ns_per_op={ns_per_op}",
                round + 1
            );
        }
    }
}

#[test]
fn static_reservation_rejects_out_of_subnet_and_special() {
    let c = cfg();
    let mut pool = LeasePool::new(&c);
    let mac = [9, 9, 9, 9, 9, 9];
    let identity = ClientIdentity::Hardware(mac);
    for bad in [
        [10, 0, 0, 5],
        [192, 168, 1, 0],
        [192, 168, 1, 255],
        [192, 168, 1, 1],
    ] {
        assert!(
            pool.add_reservation(identity.clone(), u32::from(Ipv4Addr::from(bad)), None)
                .is_err(),
            "{bad:?} 예약은 거부되어야 함"
        );
    }

    assert!(pool
        .add_reservation(identity, u32::from(Ipv4Addr::new(192, 168, 1, 50)), None,)
        .is_ok());
}

#[test]
fn mismatched_request_does_not_consume_offer() {
    let c = cfg();
    let mut pool = LeasePool::new(&c);
    let mac = [4, 3, 2, 1, 0, 9];
    let identity = ClientIdentity::Hardware(mac);
    let ip = u32::from(Ipv4Addr::new(192, 168, 1, 100));
    assert!(pool.hold_offer(&identity, 0x1234, ip));

    assert!(!pool.consume_offer(&identity, 0x9999, ip));
    assert!(pool.consume_offer(&identity, 0x1234, ip));
    assert!(!pool.consume_offer(&identity, 0x1234, ip));
}

#[test]
fn pool_distinct_ips_and_exhaustion() {
    let c = cfg();
    let mut pool = LeasePool::new(&c);
    let first_mac = [0, 0, 0, 0, 0, 1];
    let second_mac = [0, 0, 0, 0, 0, 2];
    let third_mac = [0, 0, 0, 0, 0, 3];
    let first = ClientIdentity::Hardware(first_mac);
    let second = ClientIdentity::Hardware(second_mac);
    let third = ClientIdentity::Hardware(third_mac);
    let a = pool.allocate(&first).unwrap();
    assert!(pool.commit(&first, first_mac, a, None));
    let b = pool.allocate(&second).unwrap();
    assert!(pool.commit(&second, second_mac, b, None));
    let cc = pool.allocate(&third).unwrap();
    assert!(pool.commit(&third, third_mac, cc, None));
    assert_ne!(a, b);
    assert_ne!(b, cc);

    assert!(pool
        .allocate(&ClientIdentity::Hardware([0, 0, 0, 0, 0, 4]))
        .is_none());

    assert_eq!(pool.allocate(&first), Some(a));
}

#[test]
/// The file holds a lease until a line says it ended, so its address cannot go to another client
/// before that line.
fn a_released_or_expired_lease_is_logged_gone_before_its_address_moves() {
    let dir = ScratchDir::new();
    let path = dir.join("lease-log.txt");
    let mut c = cfg();
    c.range_end = Ipv4Addr::new(192, 168, 1, 103);
    c.lease_file = Some(path.clone());
    let mut pool = LeasePool::new(&c);
    let start = u32::from(c.range_start);
    for (n, ip) in (0..4).zip(start..) {
        assert!(pool.commit(&identity_for(n), mac_for(n), ip, None));
    }
    pool.save();
    pool.release(&identity_for(0), start);
    // As if the second lease ran out.
    let now = uptime().as_secs();
    pool.leases.map.get_mut(&identity_for(1)).unwrap().expiry = now;
    pool.next_expiry = now;
    for (n, ip) in [(4, start), (5, start + 1)] {
        assert!(pool.commit(&identity_for(n), mac_for(n), ip, None));
    }
    pool.save();
    assert_eq!(
        std::fs::read_to_string(&path).unwrap().lines().count(),
        9,
        "바뀐 임대만 줄로 덧붙여야 합니다"
    );
    assert_eq!(
        LeasePool::new(&c).snapshot().len(),
        4,
        "끝난 임대의 주소를 받은 임대가 파일 전체를 버리게 하면 안 됩니다"
    );
}

#[test]
fn insert_takes_newer_only() {
    let mut pool = LeasePool::new(&cfg());
    let mac = [0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff];
    let identity = ClientIdentity::Hardware(mac);
    let ip = u32::from(Ipv4Addr::new(192, 168, 1, 100));
    let now = unix_now();

    assert!(pool.insert(&identity, mac, ip, now + 1000, Some("peer".into())));
    let held = pool.leases.get(&identity).unwrap().expiry;
    let since_boot = uptime().as_secs();
    assert!(
        (since_boot + 995..=since_boot + 1_005).contains(&held),
        "HA 로 받은 벽시계 만료는 부팅 이후 시간으로 바꿔 두어야 합니다: {held}"
    );
    let s = pool.snapshot();
    assert_eq!(s.len(), 1);
    assert_eq!(s[0].ip, Ipv4Addr::new(192, 168, 1, 100));
    assert!(
        (now + 995..=now + 1_005).contains(&s[0].expiry_unix),
        "보여 줄 때는 벽시계 시각으로 바꿔야 합니다"
    );

    assert!(
        !pool.insert(&identity, mac, ip, now + 10, None),
        "같은 주소의 더 이른 만료는 무시한다"
    );
    assert_eq!(pool.snapshot()[0].hostname.as_deref(), Some("peer"));

    assert!(pool.insert(&identity, mac, ip, now + 5000, Some("newer".into())));
    assert_eq!(pool.snapshot()[0].hostname.as_deref(), Some("newer"));

    let moved = u32::from(Ipv4Addr::new(192, 168, 1, 101));
    assert!(pool.insert(&identity, mac, moved, now + 20, None));
    assert_eq!(pool.snapshot()[0].ip, Ipv4Addr::new(192, 168, 1, 101));
}

#[test]
fn synced_lease_rejects_out_of_range_and_duplicate_ip() {
    let mut pool = LeasePool::new(&cfg());
    let now = unix_now();
    let first = [0xaa, 0, 0, 0, 0, 1];
    let second = [0xbb, 0, 0, 0, 0, 2];
    let first_identity = ClientIdentity::Hardware(first);
    let second_identity = ClientIdentity::Hardware(second);
    let in_range = u32::from(Ipv4Addr::new(192, 168, 1, 100));
    let out_of_range = u32::from(Ipv4Addr::new(192, 168, 1, 99));

    assert!(!pool.insert(&first_identity, first, out_of_range, now + 3_600, None));
    assert!(pool.insert(&first_identity, first, in_range, now + 3_600, None));
    assert!(!pool.insert(&second_identity, second, in_range, now + 3_600, None));
    let reserved = u32::from(Ipv4Addr::new(192, 168, 1, 101));
    pool.add_reservation(first_identity.clone(), reserved, None)
        .unwrap()
        .write()
        .unwrap();
    assert!(!pool.insert(&second_identity, second, reserved, now + 3_600, None));
    assert_eq!(pool.snapshot().len(), 1);
    assert_eq!(
        pool.leases.get(&first_identity).map(|lease| lease.ip),
        Some(in_range)
    );

    let free = u32::from(Ipv4Addr::new(192, 168, 1, 102));
    assert!(
        pool.validate_synced_batch([(second_identity.clone(), free, now - 10)])
            .is_err(),
        "벽시계로 이미 지난 임대는 받으면 안 됩니다"
    );
    assert!(!pool.insert(&second_identity, second, free, now - 10, None));
}

#[test]
fn synced_batch_preflights_the_whole_state_budget() {
    let mut c = cfg();
    c.server_ip = Ipv4Addr::new(10, 0, 0, 1);
    c.range_start = Ipv4Addr::new(10, 0, 0, 10);
    c.range_end = Ipv4Addr::new(10, 255, 255, 254);
    c.subnet_mask = Ipv4Addr::new(255, 0, 0, 0);
    c.router = c.server_ip;
    let mut pool = capped(&c);
    let clocks = Clocks::now();
    let first = u32::from(c.range_start);
    for index in 0..CAP {
        let mac = mac_for(index);
        pool.leases.insert(
            ClientIdentity::Hardware(mac),
            Lease {
                mac,
                ip: first + u32::try_from(index).unwrap(),
                expiry: clocks.uptime + 3_600,
                hostname: None,
            },
        );
    }
    pool.rebuild_indexes();

    assert!(pool
        .validate_synced_batch([
            (identity_for(0), first, clocks.wall + 7_200),
            (
                identity_for(CAP),
                first + u32::try_from(CAP).unwrap(),
                clocks.wall + 7_200,
            ),
        ])
        .is_err());
    assert_eq!(pool.dynamic_entries(), CAP);
    assert_eq!(
        pool.leases.get(&identity_for(0)).unwrap().expiry,
        clocks.uptime + 3_600
    );
}

#[test]
fn reserved_lease_outside_dynamic_range_survives_revalidation() {
    let mut pool = LeasePool::new(&cfg());
    let mac = [0xaa, 0, 0, 0, 0, 1];
    let identity = ClientIdentity::Hardware(mac);
    let reserved = u32::from(Ipv4Addr::new(192, 168, 1, 50));
    pool.add_reservation(identity.clone(), reserved, None)
        .unwrap()
        .write()
        .unwrap();
    assert!(pool.insert(&identity, mac, reserved, unix_now() + 3_600, None,));

    pool.revalidate_loaded_state();

    assert_eq!(pool.snapshot().len(), 1);
    assert_eq!(
        pool.leases.get(&identity).map(|lease| lease.ip),
        Some(reserved)
    );
}

#[test]
fn dynamic_client_skips_reserved_ip() {
    let c = cfg();
    let mut pool = LeasePool::new(&c);
    let reserved = u32::from(Ipv4Addr::new(192, 168, 1, 100));
    pool.add_reservation(
        ClientIdentity::Hardware([0xaa, 0, 0, 0, 0, 1]),
        reserved,
        None,
    )
    .unwrap()
    .write()
    .unwrap();

    let got = pool
        .allocate(&ClientIdentity::Hardware([0xbb, 0, 0, 0, 0, 2]))
        .unwrap();
    assert_ne!(got, reserved);
    assert!(got >= u32::from(Ipv4Addr::new(192, 168, 1, 100)));
}

#[test]
fn add_reservation_reclaims_conflicting_dynamic_lease() {
    let c = cfg();
    let mut pool = LeasePool::new(&c);
    let ip = u32::from(Ipv4Addr::new(192, 168, 1, 100));
    let dynamic_mac = [0xbb, 0, 0, 0, 0, 2];
    assert!(pool.commit(
        &ClientIdentity::Hardware(dynamic_mac),
        dynamic_mac,
        ip,
        None,
    ));
    assert_eq!(pool.active(), 1);

    let reserved = ClientIdentity::Hardware([0xaa, 0, 0, 0, 0, 1]);
    pool.add_reservation(reserved.clone(), ip, None)
        .unwrap()
        .write()
        .unwrap();
    assert_eq!(pool.active(), 1);
    assert_eq!(
        pool.allocate(&reserved),
        None,
        "다른 클라이언트가 쥔 주소를 제안합니다"
    );
    pool.reclaim_reserved_address(&reserved);
    assert_eq!(pool.active(), 0);
    assert_eq!(pool.allocate(&reserved), Some(ip));

    assert!(pool
        .add_reservation(ClientIdentity::Hardware([0xcc, 0, 0, 0, 0, 3]), ip, None)
        .is_err());
}

#[test]
/// Without a lease file, a fresh pool would hand the first device's address to the next one.
fn reconfigure_keeps_issued_leases_without_a_lease_file() {
    let c = cfg();
    let mut pool = LeasePool::new(&c);
    let first = [0xaa, 0, 0, 0, 0, 1];
    let ip = u32::from(Ipv4Addr::new(192, 168, 1, 100));
    assert!(pool.commit(&ClientIdentity::Hardware(first), first, ip, None));

    let mut changed = c.clone();
    changed.dns = vec![Ipv4Addr::new(192, 168, 1, 9)];
    changed.lease_secs = 600;
    pool.reconfigure(&changed).unwrap().write().unwrap();

    let second = ClientIdentity::Hardware([0xbb, 0, 0, 0, 0, 2]);
    assert_ne!(pool.allocate(&second), Some(ip));
    assert_eq!(pool.active(), 1);
}

#[test]
/// A reload that fails puts the settings before back. The leases another subnet left out come
/// back with them, or their addresses would look free while clients still use them.
fn going_back_to_the_old_subnet_brings_its_leases_back() {
    let c = cfg();
    let mut pool = LeasePool::new(&c);
    let mac = [0xaa, 0, 0, 0, 0, 1];
    let ip = u32::from(c.range_end);
    assert!(pool.commit(&ClientIdentity::Hardware(mac), mac, ip, None));
    pool.reconfigure(&moved(c.clone()))
        .unwrap()
        .write()
        .unwrap();
    assert_eq!(
        pool.active(),
        0,
        "대조군이 무효입니다: 옮긴 서브넷이 임대를 남겼습니다"
    );

    pool.reconfigure(&c).unwrap().write().unwrap();
    assert_eq!(pool.active(), 1, "되돌린 서브넷의 임대가 사라졌습니다");
    let other = ClientIdentity::Hardware([0xbb, 0, 0, 0, 0, 2]);
    assert_ne!(pool.allocate(&other), Some(ip));
}

#[test]
fn reconfigure_reads_the_new_reservation_file() {
    let dir = ScratchDir::new();
    let path = dir.join("static-switch.txt");
    let identity = ClientIdentity::Hardware([0xaa, 0, 0, 0, 0, 7]);
    std::fs::write(
        &path,
        format!(
            "{RESERVATION_HEADER}{} 192.168.1.50 hostname=printer\n",
            identity.to_text()
        ),
    )
    .unwrap();
    let mut pool = LeasePool::new(&cfg());
    let mut changed = cfg();
    changed.static_file = Some(path.clone());
    pool.reconfigure(&changed).unwrap().write().unwrap();
    assert_eq!(
        pool.reservation_ip(&identity),
        Some(u32::from(Ipv4Addr::new(192, 168, 1, 50)))
    );

    let broken = dir.join("static-broken.txt");
    std::fs::write(&broken, format!("{RESERVATION_HEADER}not-an-entry\n")).unwrap();
    let mut bad = cfg();
    bad.static_file = Some(broken.clone());
    assert!(pool.reconfigure(&bad).is_err());
    assert!(pool.reservation_ip(&identity).is_some());
}

/// The test settings moved to 10.0.0.0/24, where no 192.168.1.0/24 assignment fits.
fn moved(mut c: DhcpConfig) -> DhcpConfig {
    c.server_ip = Ipv4Addr::new(10, 0, 0, 1);
    c.router = Ipv4Addr::new(10, 0, 0, 1);
    c.range_start = Ipv4Addr::new(10, 0, 0, 100);
    c.range_end = Ipv4Addr::new(10, 0, 0, 102);
    c
}

fn static_file(dir: &std::path::Path, name: &str, text: &str) -> std::path::PathBuf {
    let path = dir.join(format!("static-{name}.txt"));
    std::fs::write(&path, text).unwrap();
    path
}

#[test]
/// The operator edits the file, so settings an assignment no longer fits leave it in the file, and
/// settings that fit again bring it back.
fn static_assignments_that_do_not_fit_stay_in_the_file() {
    let dir = ScratchDir::new();
    let printer = ClientIdentity::Hardware([0xaa, 0, 0, 0, 0, 1]);
    let camera = ClientIdentity::Hardware([0xaa, 0, 0, 0, 0, 2]);
    let listed = format!(
        "{RESERVATION_HEADER}{} 192.168.1.50 hostname=printer\n{} 192.168.1.60\n",
        printer.to_text(),
        camera.to_text()
    );
    let mut home = cfg();
    home.static_file = Some(static_file(&dir, "aside", &listed));
    let away = moved(home.clone());
    let file = || std::fs::read_to_string(home.static_file.as_ref().unwrap()).unwrap();

    let mut pool = LeasePool::new(&home);
    pool.reconfigure(&away).unwrap().write().unwrap();
    assert_eq!(
        pool.reservation_ip(&printer),
        None,
        "서브넷 밖 예약을 적용했습니다"
    );
    assert!(pool.reservations().is_empty());
    assert!(pool
        .allocate(&printer)
        .is_some_and(|ip| pool.in_dynamic_range(ip)));
    assert_eq!(file(), listed, "맞지 않는 예약도 파일에는 남아야 합니다");

    assert!(LeasePool::new(&away).reservations().is_empty());
    assert_eq!(
        file(),
        listed,
        "맞지 않는 예약으로 시작해도 파일에서 지우면 안 됩니다"
    );

    pool.reconfigure(&home).unwrap().write().unwrap();
    assert_eq!(
        pool.reservation_ip(&printer),
        Some(u32::from(Ipv4Addr::new(192, 168, 1, 50))),
        "설정을 되돌리면 예약을 다시 적용해야 합니다"
    );
    assert_eq!(pool.reservations().len(), 2);
}

#[test]
/// The file does not say which of two assignments to one address it meant, so neither is applied
/// and no third client gets the address; each can still be changed or removed.
fn two_static_assignments_to_one_address_are_both_set_aside() {
    let dir = ScratchDir::new();
    let first = ClientIdentity::Hardware([0xaa, 0, 0, 0, 0, 1]);
    let second = ClientIdentity::Hardware([0xaa, 0, 0, 0, 0, 2]);
    let other = ClientIdentity::Hardware([0xaa, 0, 0, 0, 0, 3]);
    let mut c = cfg();
    let path = static_file(
        &dir,
        "twice",
        &format!(
            "{RESERVATION_HEADER}{} 192.168.1.50\n{} 192.168.1.50\n{} 192.168.1.60\n",
            first.to_text(),
            second.to_text(),
            other.to_text()
        ),
    );
    c.static_file = Some(path.clone());
    let mut pool = LeasePool::new(&c);
    assert_eq!(
        (pool.reservation_ip(&first), pool.reservation_ip(&second)),
        (None, None),
        "같은 주소를 가진 두 예약 가운데 하나를 골라 적용했습니다"
    );
    assert!(pool.reservation_ip(&other).is_some());
    let shared = u32::from(Ipv4Addr::new(192, 168, 1, 50));
    assert!(
        pool.add_reservation(
            ClientIdentity::Hardware([0xaa, 0, 0, 0, 0, 4]),
            shared,
            None
        )
        .is_err(),
        "따로 둔 예약의 주소를 다른 기기에 예약하면 안 됩니다"
    );

    let removed = pool.remove_reservation(&first).unwrap().unwrap();
    removed.write().unwrap();
    let elsewhere = u32::from(Ipv4Addr::new(192, 168, 1, 70));
    pool.add_reservation(second.clone(), elsewhere, None)
        .unwrap()
        .write()
        .unwrap();
    assert_eq!(pool.reservation_ip(&second), Some(elsewhere));
    let saved = read_reservations(&path).unwrap();
    assert_eq!(
        (saved.len(), saved.get(&second).map(|(ip, _)| *ip)),
        (2, Some(elsewhere)),
        "따로 둔 예약을 지우거나 바꾼 결과가 파일에 그대로 남아야 합니다"
    );
}

#[test]
fn a_new_static_file_does_not_take_the_old_files_set_aside_assignments() {
    let dir = ScratchDir::new();
    let printer = ClientIdentity::Hardware([0xaa, 0, 0, 0, 0, 1]);
    let camera = ClientIdentity::Hardware([0xaa, 0, 0, 0, 0, 2]);
    let old_text = format!("{RESERVATION_HEADER}{} 192.168.1.50\n", printer.to_text());
    let new_text = format!("{RESERVATION_HEADER}{} 10.0.0.50\n", camera.to_text());
    let mut c = moved(cfg());
    c.static_file = Some(static_file(&dir, "old", &old_text));
    let mut pool = LeasePool::new(&c);
    let old = c
        .static_file
        .replace(static_file(&dir, "new", &new_text))
        .unwrap();
    pool.reconfigure(&c).unwrap().write().unwrap();

    let new = c.static_file.unwrap();
    assert_eq!(
        std::fs::read_to_string(&new).unwrap(),
        new_text,
        "이전 파일에서 따로 둔 예약을 새 파일에 적었습니다"
    );
    assert_eq!(std::fs::read_to_string(&old).unwrap(), old_text);
    assert_eq!(
        pool.reservation_ip(&camera),
        Some(u32::from(Ipv4Addr::new(10, 0, 0, 50)))
    );
}

fn assignment(identity: usize, last: u8) -> (ClientIdentity, u32, String) {
    let ip = Ipv4Addr::new(192, 168, 1, last);
    let line = format!("{} {ip}\n", identity_for(identity).to_text());
    (identity_for(identity), u32::from(ip), line)
}

#[test]
/// The operator edits the file while the server runs; changes through the API and settings
/// reloads go on top of the edit instead of writing the old assignments over it.
fn changes_go_on_top_of_edits_to_the_static_file() {
    let dir = ScratchDir::new();
    let (printer, phone, tablet, mut camera) = (
        assignment(1, 50),
        assignment(3, 70),
        assignment(4, 80),
        assignment(2, 100),
    );
    camera.2 = camera.2.replace('\n', " hostname=cam\n");
    // Outside the subnet, so set aside.
    let away = format!("{} 10.0.0.5\n", identity_for(5).to_text());
    let mut c = cfg();
    let path = static_file(
        &dir,
        "edited",
        &format!("{RESERVATION_HEADER}{away}{}", printer.2),
    );
    c.static_file = Some(path.clone());
    let mut pool = LeasePool::new(&c);
    assert!(pool.commit(&identity_for(9), mac_for(9), camera.1, None));

    // The edit drops the set-aside entry and gives the camera, by name, an address another device
    // holds dynamically.
    let edited = format!("{RESERVATION_HEADER}{}{}", printer.2, camera.2);
    std::fs::write(&path, &edited).unwrap();
    // The first save lands last, so the second change finds the edit still on disk.
    let late = pool.add_reservation(phone.0, phone.1, None).unwrap();
    pool.add_reservation(tablet.0.clone(), tablet.1, None)
        .unwrap()
        .write()
        .unwrap();
    late.write().unwrap();
    assert_eq!(
        std::fs::read_to_string(&path).unwrap(),
        format!(
            "{RESERVATION_HEADER}{}{}{}{}",
            printer.2, phone.2, tablet.2, camera.2
        ),
        "운영자가 고친 내용 위에 변경을 더해야 합니다"
    );
    assert_eq!(pool.reservation_ip(&camera.0), Some(camera.1));
    assert!(
        !pool.leases.contains_key(&identity_for(9))
            && pool.allocate(&identity_for(10)) != Some(camera.1),
        "고친 예약의 주소를 다른 기기가 쓰게 두면 안 됩니다"
    );
    assert!(
        !pool.client_may_use(&identity_for(10), "cam", uptime().as_secs()),
        "고친 예약의 이름을 다른 기기가 쓰게 두면 안 됩니다"
    );

    let reloaded = format!("{RESERVATION_HEADER}{}", tablet.2);
    std::fs::write(&path, &reloaded).unwrap();
    pool.reconfigure(&c).unwrap().write().unwrap();
    assert_eq!(
        (pool.reservations().len(), pool.reservation_ip(&tablet.0)),
        (1, Some(tablet.1)),
        "설정을 다시 적용할 때도 고친 파일을 읽어야 합니다"
    );
    assert_eq!(std::fs::read_to_string(&path).unwrap(), reloaded);
}

#[test]
/// An edit that does not read is the operator's to finish: changes wait instead of erasing it.
fn an_unreadable_edit_to_the_static_file_refuses_changes_and_stays() {
    let dir = ScratchDir::new();
    let (printer, phone) = (assignment(1, 50), assignment(3, 70));
    let mut c = cfg();
    let path = static_file(
        &dir,
        "unreadable",
        &format!("{RESERVATION_HEADER}{}", printer.2),
    );
    c.static_file = Some(path.clone());
    let mut pool = LeasePool::new(&c);

    let broken = format!("{RESERVATION_HEADER}{}half a line\n", printer.2);
    std::fs::write(&path, &broken).unwrap();
    let refused = pool.add_reservation(phone.0.clone(), phone.1, None).err();
    assert!(
        refused.is_some_and(|error| error.contains("Line 3")),
        "읽지 못하는 파일에 덮어쓰지 말고 이유와 함께 거절해야 합니다"
    );
    assert!(pool.remove_reservation(&printer.0).is_err());
    assert_eq!(
        std::fs::read_to_string(&path).unwrap(),
        broken,
        "운영자가 고치던 파일을 그대로 두어야 합니다"
    );
    assert_eq!(
        (
            pool.reservation_ip(&printer.0),
            pool.reservation_ip(&phone.0)
        ),
        (Some(printer.1), None),
        "거절한 변경은 풀에도 남지 않아야 합니다"
    );

    std::fs::write(&path, format!("{RESERVATION_HEADER}{}", printer.2)).unwrap();
    pool.add_reservation(phone.0, phone.1, None)
        .unwrap()
        .write()
        .unwrap();
    assert_eq!(pool.reservations().len(), 2);
}

#[test]
/// A save decided under the pool lock may reach the disk after the next change reads the file; the
/// older contents it finds are this server's own, not an edit to take in.
fn a_save_still_on_its_way_is_not_taken_for_an_edit() {
    let dir = ScratchDir::new();
    let mut c = cfg();
    let path = static_file(&dir, "in-flight", RESERVATION_HEADER);
    c.static_file = Some(path.clone());
    let mut pool = LeasePool::new(&c);
    let [first, second, third] = [1, 2, 3].map(|n| assignment(n, 50 + n as u8));

    let first_save = pool.add_reservation(first.0, first.1, None).unwrap();
    let second_save = pool.add_reservation(second.0, second.1, None).unwrap();
    first_save.write().unwrap();
    pool.add_reservation(third.0, third.1, None)
        .unwrap()
        .write()
        .unwrap();
    second_save.write().unwrap();
    assert_eq!(
        (
            pool.reservations().len(),
            read_reservations(&path).unwrap().len()
        ),
        (3, 3),
        "아직 쓰지 않은 저장을 운영자의 수정으로 보고 되돌렸습니다"
    );
}

#[test]
/// Deleting the file is no edit to take in: the next save writes back the assignments in use.
fn a_deleted_static_file_gets_the_assignments_in_use_back() {
    let dir = ScratchDir::new();
    let (printer, phone) = (assignment(1, 50), assignment(3, 70));
    let mut c = cfg();
    let path = static_file(
        &dir,
        "deleted",
        &format!("{RESERVATION_HEADER}{}", printer.2),
    );
    c.static_file = Some(path.clone());
    let mut pool = LeasePool::new(&c);

    std::fs::remove_file(&path).unwrap();
    pool.add_reservation(phone.0, phone.1, None)
        .unwrap()
        .write()
        .unwrap();
    assert_eq!(
        std::fs::read_to_string(&path).unwrap(),
        format!("{RESERVATION_HEADER}{}{}", printer.2, phone.2),
        "지운 파일을 빈 예약으로 읽어 쓰던 예약을 지웠습니다"
    );
}

#[test]
fn commit_keeps_hostname_and_prefers_the_reserved_one() {
    let c = cfg();
    let mut pool = LeasePool::new(&c);
    let mac = [0xaa, 0, 0, 0, 0, 1];
    let identity = ClientIdentity::Hardware(mac);
    let ip = u32::from(Ipv4Addr::new(192, 168, 1, 100));
    assert!(pool.commit(&identity, mac, ip, Some("alpha".into())));
    assert!(pool.commit(&identity, mac, ip, None));
    assert_eq!(pool.snapshot()[0].hostname.as_deref(), Some("alpha"));

    let reserved_mac = [0xcc, 0, 0, 0, 0, 3];
    let reserved = ClientIdentity::Hardware(reserved_mac);
    let reserved_ip = u32::from(Ipv4Addr::new(192, 168, 1, 50));
    pool.add_reservation(reserved.clone(), reserved_ip, Some("printer".into()))
        .unwrap()
        .write()
        .unwrap();
    assert!(pool.commit(&reserved, reserved_mac, reserved_ip, Some("npi1234".into())));
    let names: Vec<_> = pool
        .snapshot()
        .into_iter()
        .filter(|lease| lease.identity == reserved)
        .map(|lease| lease.hostname)
        .collect();
    assert_eq!(names, vec![Some("printer".to_string())]);
}
