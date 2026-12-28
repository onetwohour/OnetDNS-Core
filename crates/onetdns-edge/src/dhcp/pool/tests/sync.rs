//! Bindings exchanged with peer servers.

use super::*;
use crate::dhcp::ended::End;
use crate::dhcp::Binding;
use onetdns_core::unix_now_ms;

fn ip(last: u8) -> u32 {
    u32::from(Ipv4Addr::new(192, 168, 1, last))
}

/// Client `index`'s lease on `.last`, changed at `changed` and ending in an hour.
fn lease_of(index: usize, last: u8, changed: u64) -> Binding {
    let mut binding = peer_lease(
        identity_for(index),
        mac_for(index),
        ip(last),
        unix_now() + 3_600,
    );
    binding.changed = changed;
    binding
}

fn named(mut binding: Binding, name: &str) -> Binding {
    if let Some(held) = binding.held.as_mut() {
        held.hostname = Some(name.into());
    }
    binding
}

fn held_ip(pool: &LeasePool, index: usize) -> Option<u32> {
    pool.leases.get(&identity_for(index)).map(|lease| lease.ip)
}

#[test]
fn a_later_change_replaces_a_binding_and_the_same_one_sent_again_does_not() {
    let mut pool = LeasePool::new(&cfg());
    let now = unix_now();
    assert_eq!(pool.merge(vec![named(lease_of(0, 100, 10), "peer")]), Ok(1));
    let held = pool.leases.get(&identity_for(0)).unwrap().expiry;
    let since_boot = uptime().as_secs();
    assert!(
        (since_boot + 3_595..=since_boot + 3_605).contains(&held),
        "HA 로 받은 벽시계 만료는 부팅 이후 시간으로 바꿔 두어야 합니다: {held}"
    );
    assert!(
        (now + 3_595..=now + 3_605).contains(&pool.snapshot()[0].expiry_unix),
        "보여 줄 때는 벽시계 시각으로 바꿔야 합니다"
    );

    let mut again = named(lease_of(0, 100, 10), "peer");
    again.expiry += 1;
    assert_eq!(
        pool.merge(vec![again]),
        Ok(0),
        "시계를 다시 읽어 만료가 1초 달라진 같은 판은 새 판이 아닙니다"
    );
    assert_eq!(pool.merge(vec![lease_of(0, 100, 9)]), Ok(0));
    assert_eq!(pool.snapshot()[0].hostname.as_deref(), Some("peer"));
    assert_eq!(pool.merge(vec![lease_of(0, 101, 11)]), Ok(1));
    assert_eq!(held_ip(&pool, 0), Some(ip(101)));

    let unstamped = |last, expiry| peer_lease(identity_for(1), mac_for(1), ip(last), expiry);
    assert_eq!(pool.merge(vec![unstamped(100, now + 100)]), Ok(1));
    assert_eq!(pool.merge(vec![unstamped(100, now + 50)]), Ok(0));
    assert_eq!(
        pool.merge(vec![unstamped(102, now + 200)]),
        Ok(1),
        "바뀐 시각이 없는 임대는 더 늦게 끝나는 쪽이 새 판입니다"
    );
    assert_eq!(held_ip(&pool, 1), Some(ip(102)));
}

#[test]
fn a_new_name_on_an_endless_lease_reaches_peers() {
    let mut c = cfg();
    c.lease_secs = u32::MAX;
    let (mut here, mut peer) = (LeasePool::new(&c), LeasePool::new(&c));
    assert!(here.commit(&identity_for(0), mac_for(0), ip(100), Some("old".into())));
    assert_eq!(peer.merge(here.peer_snapshot()), Ok(1));
    assert!(here.commit(&identity_for(0), mac_for(0), ip(100), Some("new".into())));
    assert_eq!(peer.merge(here.peer_snapshot()), Ok(1));
    assert_eq!(
        peer.snapshot()[0].hostname.as_deref(),
        Some("new"),
        "끝나지 않는 임대의 새 이름이 다른 서버에 전해지지 않습니다"
    );
    assert_eq!(peer.merge(here.peer_snapshot()), Ok(0));
    assert_eq!(here.merge(peer.peer_snapshot()), Ok(0));
}

#[test]
fn a_lease_given_back_does_not_come_back_from_a_peer() {
    let c = cfg();
    let (mut here, mut peer) = (LeasePool::new(&c), LeasePool::new(&c));
    assert!(here.commit(&identity_for(1), mac_for(1), ip(102), None));
    here.release(&identity_for(1), ip(102));
    assert!(
        here.peer_snapshot().is_empty(),
        "임대를 나누지 않는 풀이 반납 기록을 남겼습니다"
    );

    here.share();
    assert!(here.commit(&identity_for(0), mac_for(0), ip(100), None));
    assert_eq!(peer.merge(here.peer_snapshot()), Ok(1));
    let copy = peer.peer_snapshot();
    here.release(&identity_for(0), ip(100));

    assert_eq!(
        here.merge(copy),
        Ok(0),
        "반납한 임대의 사본이 임대를 되살리면 안 됩니다"
    );
    assert_eq!(held_ip(&here, 0), None);
    assert_eq!(peer.merge(here.peer_snapshot()), Ok(1));
    assert_eq!(
        held_ip(&peer, 0),
        None,
        "반납이 다른 서버에 전해지지 않습니다"
    );
    assert_eq!(peer.address_use.references(ip(100)), 0);

    assert!(peer.commit(&identity_for(0), mac_for(0), ip(101), None));
    assert_eq!(
        here.merge(peer.peer_snapshot()),
        Ok(1),
        "반납 뒤에 받은 임대는 받아야 합니다"
    );
    assert_eq!(held_ip(&here, 0), Some(ip(101)));
    assert_eq!(
        here.peer_snapshot().len(),
        1,
        "임대와 반납 기록을 함께 보내면 피어가 묶음을 거부합니다"
    );
}

#[test]
fn a_decline_or_a_static_assignment_ends_the_lease_on_peers() {
    let c = cfg();
    let (mut here, mut peer) = (LeasePool::new(&c), LeasePool::new(&c));
    here.share();
    assert!(here.commit(&identity_for(0), mac_for(0), ip(100), None));
    assert!(here.commit(&identity_for(1), mac_for(1), ip(101), None));
    assert_eq!(peer.merge(here.peer_snapshot()), Ok(2));

    here.decline(&identity_for(0), ip(100));
    here.add_reservation(identity_for(2), ip(101), None)
        .unwrap()
        .write()
        .unwrap();
    here.reclaim_reserved_address(&identity_for(2));
    assert_eq!((held_ip(&here, 0), held_ip(&here, 1)), (None, None));
    assert_eq!(peer.merge(here.peer_snapshot()), Ok(2));
    assert_eq!(
        (held_ip(&peer, 0), held_ip(&peer, 1)),
        (None, None),
        "DECLINE 이나 정적 예약으로 끝난 임대가 다른 서버에 남았습니다"
    );
}

#[test]
fn a_record_outlasts_a_restart() {
    let dir = ScratchDir::new();
    let mut c = cfg();
    c.lease_file = Some(dir.join("leases"));
    let mut here = LeasePool::new(&c);
    here.share();
    assert!(here.commit(&identity_for(0), mac_for(0), ip(100), None));
    let copy = here.peer_snapshot();
    here.release(&identity_for(0), ip(100));
    here.save();

    let mut restarted = LeasePool::new(&c);
    assert_eq!(
        restarted.merge(copy),
        Ok(0),
        "재시작한 서버에서 반납한 임대의 사본이 임대를 되살렸습니다"
    );
    assert_eq!(held_ip(&restarted, 0), None);
}

#[test]
fn a_record_lasts_until_its_lease_would_have_ended() {
    let mut pool = LeasePool::new(&cfg());
    let now = uptime().as_secs();
    for (index, until) in [(0, now), (1, now + 3_600)] {
        let end = End { changed: 5, until };
        pool.leases.ended.note(identity_for(index), end);
    }
    pool.rebuild_indexes();
    assert_eq!(
        pool.merge(vec![lease_of(0, 100, 4), lease_of(1, 101, 4)]),
        Ok(1)
    );
    assert_eq!(
        (held_ip(&pool, 0), held_ip(&pool, 1)),
        (Some(ip(100)), None),
        "끝났을 시각이 지난 기록만 더 오래된 사본을 막지 않아야 합니다"
    );
}

#[test]
fn a_binding_that_ended_on_its_way_holds_back_nothing() {
    let mut pool = LeasePool::new(&cfg());
    let mut ended = lease_of(0, 100, 1);
    ended.expiry = unix_now() - 1;
    assert_eq!(pool.merge(vec![ended, lease_of(1, 101, 1)]), Ok(1));
    assert_eq!(
        (held_ip(&pool, 0), held_ip(&pool, 1)),
        (None, Some(ip(101)))
    );
}

#[test]
fn one_batch_moves_a_client_and_gives_its_old_address_to_another() {
    let mut pool = LeasePool::new(&cfg());
    assert_eq!(pool.merge(vec![lease_of(0, 100, 2)]), Ok(1));
    assert_eq!(
        pool.merge(vec![lease_of(1, 100, 1), lease_of(0, 101, 3)]),
        Ok(2),
        "옮긴 단말의 옛 주소를 같은 묶음에서 다른 단말이 받아야 합니다"
    );
    assert_eq!(
        (held_ip(&pool, 0), held_ip(&pool, 1)),
        (Some(ip(101)), Some(ip(100)))
    );

    assert_eq!(
        pool.merge(vec![lease_of(0, 100, 5), lease_of(1, 101, 5)]),
        Ok(2)
    );
    assert_eq!(
        (held_ip(&pool, 0), held_ip(&pool, 1)),
        (Some(ip(100)), Some(ip(101)))
    );
    let uses: Vec<u32> = [100, 101, 102]
        .map(|last| pool.address_use.references(ip(last)))
        .into();
    assert_eq!(uses, [1, 1, 0]);
}

#[test]
fn of_two_leases_on_one_address_the_newer_stays() {
    let mut pool = LeasePool::new(&cfg());
    assert_eq!(pool.merge(vec![lease_of(0, 100, 10)]), Ok(1));
    assert!(pool.hold_offer(&identity_for(3), 7, ip(101)));
    assert_eq!(
        pool.merge(vec![lease_of(1, 100, 20), lease_of(2, 101, 5)]),
        Ok(2)
    );
    assert_eq!(
        held_ip(&pool, 0),
        None,
        "새 임대에 주소를 내준 임대가 남아 있습니다"
    );
    assert_eq!(
        (held_ip(&pool, 1), held_ip(&pool, 2)),
        (Some(ip(100)), Some(ip(101)))
    );
    assert!(
        !pool.offers.contains_key(&identity_for(3)),
        "임대가 받은 주소의 OFFER 가 남아 있습니다"
    );

    assert_eq!(
        pool.merge(vec![lease_of(0, 100, 10)]),
        Ok(0),
        "끝난 임대의 사본이 되살아났습니다"
    );
    assert_eq!(pool.merge(vec![lease_of(4, 100, 15)]), Ok(1));
    assert_eq!(
        held_ip(&pool, 4),
        None,
        "주소를 가진 임대보다 오래된 임대가 주소를 얻었습니다"
    );
    assert_eq!(held_ip(&pool, 1), Some(ip(100)));
    assert_eq!(pool.address_use.references(ip(100)), 1);
}

#[test]
fn a_change_here_outranks_what_it_replaces() {
    let mut pool = LeasePool::new(&cfg());
    let ahead = unix_now_ms() + 3_600_000;
    assert_eq!(pool.merge(vec![lease_of(0, 100, ahead)]), Ok(1));
    assert!(pool.commit(&identity_for(0), mac_for(0), ip(100), None));
    let renewed = pool.leases.get(&identity_for(0)).unwrap().changed;
    assert!(
        renewed > ahead,
        "시계가 앞선 서버의 판 뒤에 바꾼 판이 더 오래된 판이 됩니다"
    );
    pool.release(&identity_for(0), ip(100));
    assert!(pool.leases.ended.get(&identity_for(0)).unwrap().changed > renewed);
}

#[test]
/// Records only hint at what peers may still hold, so live state takes their place first, and
/// the hints of departed devices give way before them.
fn records_take_only_the_room_live_state_leaves() {
    let c = cfg();
    let mut pool = capped(&c);
    pool.share();
    let start = u32::from(c.range_start);
    let random = [0xda, 0, 0, 0, 0, 1];
    assert!(pool.commit(
        &ClientIdentity::Hardware(random),
        random,
        start,
        Some("phone".into())
    ));
    pool.release(&ClientIdentity::Hardware(random), start);
    assert!(pool.commit(&identity_for(1), mac_for(1), start + 1, None));
    pool.release(&identity_for(1), start + 1);
    assert_eq!(
        (pool.leases.ended.len(), pool.leases.departed.len()),
        (2, 1)
    );

    fill_offers(&mut pool, 3);
    assert!(pool.hold_offer(&identity_for(2), 2, start));
    assert_eq!(
        (pool.leases.ended.len(), pool.leases.departed.len()),
        (2, 0)
    );
    assert!(pool.hold_offer(&identity_for(3), 3, start + 1));
    assert_eq!(
        (pool.leases.ended.len(), pool.leases.departed.len()),
        (1, 0)
    );
    assert_eq!(pool.dynamic_entries() + pool.leases.ended.len(), CAP);
}

#[test]
fn a_lease_this_server_would_not_give_fails_the_batch() {
    let mut pool = LeasePool::new(&cfg());
    pool.add_reservation(identity_for(0), ip(101), None)
        .unwrap()
        .write()
        .unwrap();
    for refused in [lease_of(1, 99, 1), lease_of(0, 100, 1), lease_of(1, 101, 1)] {
        assert!(pool.merge(vec![lease_of(2, 102, 1), refused]).is_err());
    }
    assert!(
        pool.snapshot().is_empty(),
        "거부한 묶음이 임대를 남겼습니다"
    );

    // A static assignment leaves another client's lease on its address until it is reclaimed.
    let mut pool = LeasePool::new(&cfg());
    assert_eq!(pool.merge(vec![lease_of(3, 102, 1)]), Ok(1));
    pool.add_reservation(identity_for(4), ip(102), None)
        .unwrap()
        .write()
        .unwrap();
    assert!(
        pool.merge(vec![lease_of(3, 100, 2), lease_of(1, 102, 3)])
            .is_err(),
        "임대가 떠나는 주소를 그 주소가 예약된 단말 말고 다른 단말이 받았습니다"
    );
}

#[test]
fn a_batch_beyond_the_budget_changes_nothing() {
    let mut c = cfg();
    c.server_ip = Ipv4Addr::new(10, 0, 0, 1);
    c.range_start = Ipv4Addr::new(10, 0, 0, 10);
    c.range_end = Ipv4Addr::new(10, 255, 255, 254);
    c.subnet_mask = Ipv4Addr::new(255, 0, 0, 0);
    c.router = c.server_ip;
    let mut pool = capped(&c);
    let clocks = Clocks::now();
    let at = |index: usize| u32::from(c.range_start) + u32::try_from(index).unwrap();
    for index in 0..CAP {
        let lease = Lease {
            mac: mac_for(index),
            ip: at(index),
            expiry: clocks.uptime + 3_600,
            hostname: None,
            changed: 1,
        };
        pool.leases.insert(identity_for(index), lease);
    }
    pool.rebuild_indexes();

    let mut batch = Vec::new();
    for index in [0, CAP] {
        let mut binding = peer_lease(
            identity_for(index),
            mac_for(index),
            at(index),
            clocks.wall + 7_200,
        );
        binding.changed = 2;
        batch.push(binding);
    }
    assert!(pool.merge(batch).is_err());
    assert_eq!(pool.dynamic_entries(), CAP);
    assert_eq!(
        pool.leases.get(&identity_for(0)).unwrap().expiry,
        clocks.uptime + 3_600,
        "거부한 묶음이 임대를 바꿨습니다"
    );
}
