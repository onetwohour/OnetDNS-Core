use super::*;
use crate::dhcp6::message::{ADVERTISE, OPT_CLIENT_ID, REPLY};
use crate::dhcp6::testing::{cfg, ia, ia_na_option, Message};
use onetdns_core::test_scratch::ScratchDir;
use onetdns_core::unix_now;

impl Lease6Pool {
    /// Addresses held, leased or only offered.
    pub(crate) fn held(&self) -> usize {
        self.bindings.len()
    }
}

fn duid_for(index: usize) -> Vec<u8> {
    (index as u64).to_be_bytes().to_vec()
}

/// As if the IA had been given the address.
fn bind(pool: &mut Lease6Pool, ia: &Ia, ip: u128, expiry: u64, leased: bool) {
    assert!(pool.free.take(ip));
    let binding = Binding { ip, expiry, leased };
    assert!(pool.bindings.insert(ia.key().into(), binding).is_none());
    pool.next_expiry = pool.next_expiry.min(expiry);
}

#[test]
fn the_ias_of_a_client_end_independently() {
    let mut c = cfg();
    c.range_end = "2001:db8::110".parse().unwrap();
    let mut pool = Lease6Pool::new(&c);
    let ia = |id: u8| ia(b"four-ia-client", [0, 0, 0, id]);
    let first = u128::from(c.range_start);
    let now = uptime().as_secs();
    for id in 1..=4 {
        let expiry = if id == 3 { now } else { now + 3_600 };
        bind(&mut pool, &ia(id), first + u128::from(id), expiry, true);
    }

    assert!(pool.release(&ia(2), |_| true));
    assert!(pool.release(&ia(1), |_| true));
    assert!(!pool.release(&ia(3), |_| true), "만료된 임대");
    assert_eq!(pool.active(), 1);
    assert_eq!(pool.snapshot()[0].iaid, [0, 0, 0, 4]);
    for id in 1..=3 {
        assert!(pool.free.take(first + id), "돌려받은 주소는 비어 있다");
    }
    assert!(!pool.free.take(first + 4));
}

#[test]
/// A pool full of the largest bindings keeps DHCPv6's half of the DHCP share, and no more.
fn a_full_pool_keeps_dhcpv6s_half_of_the_share() {
    let half = Holder::DhcpLeases.bytes() / 2;
    let full = Lease6Pool::new(&cfg()).cap * ENTRY_BYTES;
    assert!(full <= half, "몫을 넘었습니다 {full} > {half}");
    assert!(
        full > half - ENTRY_BYTES,
        "몫을 다 쓰지 않습니다 {full} / {half}"
    );
}

#[test]
/// Leases and offers share one cap, and expired offers free their addresses.
fn dhcp6_offers_share_the_state_cap_and_expire() {
    const CAP: usize = 32;
    let mut c = cfg();
    c.range_start = "2001:db8::10".parse().unwrap();
    c.range_end = "2001:db8::ffff:ffff".parse().unwrap();
    let mut pool = Lease6Pool::new(&c);
    pool.cap = CAP;
    let first = u128::from(c.range_start);
    for index in 0..CAP {
        bind(
            &mut pool,
            &ia(&duid_for(index), [0; 4]),
            first + u128::try_from(index).unwrap(),
            u64::MAX,
            index % 2 == 0,
        );
    }
    assert!(pool.offer(&ia(&duid_for(CAP), [0; 4])).is_none());
    assert!(pool.offer(&ia(&duid_for(0), [0; 4])).is_some());
    assert!(pool.decline(&ia(&duid_for(0), [0; 4]), |_| true));
    assert!(
        pool.offer(&ia(&duid_for(CAP), [0; 4])).is_none(),
        "보류한 주소도 같은 상한에 듭니다"
    );

    let mut small = cfg();
    small.range_end = small.range_start;
    let mut small_pool = Lease6Pool::new(&small);
    let ip = u128::from(small.range_start);
    bind(
        &mut small_pool,
        &ia(b"first", [0; 4]),
        ip,
        uptime().as_secs(),
        false,
    );
    assert_eq!(small_pool.offer(&ia(b"second", [0; 4])), Some(ip));
    assert_eq!(small_pool.bindings.len(), 1);
}

#[test]
fn pool_distinct_and_exhaustion() {
    let c = cfg();
    let mut pool = Lease6Pool::new(&c);
    let first = u128::from(c.range_start);
    for (duid, ip) in [b"aaa", b"bbb", b"ccc"].into_iter().zip(first..) {
        let ia = ia(duid, [0; 4]);
        assert_eq!(pool.offer(&ia), Some(ip));
        assert_eq!(pool.lease(&ia, |_| true), Some(ip));
    }
    assert_eq!(pool.offer(&ia(b"ddd", [0; 4])), None);
    assert_eq!(pool.offer(&ia(b"aaa", [0; 4])), Some(first));
}

#[test]
fn soliciting_again_extends_an_offer_but_not_a_lease() {
    let c = cfg();
    let mut pool = Lease6Pool::new(&c);
    let ia = ia(b"client", [0; 4]);
    let ip = pool.offer(&ia);
    let expiry = |pool: &Lease6Pool| pool.bindings[ia.key()].expiry;

    let soon = uptime().as_secs() + 1;
    pool.bindings.get_mut(ia.key()).unwrap().expiry = soon;
    assert_eq!(pool.offer(&ia), ip);
    assert!(expiry(&pool) > soon);

    pool.lease(&ia, |_| true);
    let leased_until = expiry(&pool);
    assert_eq!(pool.offer(&ia), ip);
    assert_eq!(expiry(&pool), leased_until);
}

#[test]
fn bindings_end_when_they_expire() {
    let mut c = cfg();
    c.lease_secs = 5;
    assert!(u64::from(c.lease_secs) < OFFER_SECS);
    let mut pool = Lease6Pool::new(&c);
    let ia = ia(b"client", [0; 4]);

    pool.offer(&ia);
    pool.cleanup_expired(uptime().as_secs() + OFFER_SECS);
    assert!(pool.bindings.is_empty());

    pool.offer(&ia);
    pool.lease(&ia, |_| true);
    // The lease counts from the next whole second.
    pool.cleanup_expired(uptime().as_secs() + u64::from(c.lease_secs) + 1);
    assert!(pool.bindings.is_empty());
}

#[test]
/// The uptime clock reads finer than seconds, so a lease given within a second lasts its whole
/// lifetime.
fn a_lease_given_within_a_second_lasts_its_whole_lifetime() {
    assert_eq!(lease_expiry(Duration::from_millis(100_980), 1), 102);
    assert_eq!(lease_expiry(Duration::from_secs(100), 1), 101);
}

#[test]
/// A Reply waits for the lease file write, and the client counts its lifetime from the Reply, so
/// the leases a Reply gives count from when it goes out. An Advertise leases nothing.
fn the_leases_a_reply_gives_count_from_when_it_goes_out() {
    let c = cfg();
    let mut pool = Lease6Pool::new(&c);
    let (duid, iaid) = (b"client".as_slice(), [0, 0, 0, 1]);
    let ia = ia(duid, iaid);
    let ip = pool.offer(&ia).unwrap();
    pool.lease(&ia, |_| true);
    let decided = uptime().as_secs() + 1;
    pool.bindings.get_mut(ia.key()).unwrap().expiry = decided;
    let message = |msg_type, address: u128| {
        Message {
            msg_type,
            txid: [1, 2, 3],
            options: vec![
                (OPT_CLIENT_ID, duid.to_vec()),
                ia_na_option(iaid, Ipv6Addr::from(address)),
            ],
        }
        .encode()
    };

    pool.count_from_now([
        message(ADVERTISE, ip).as_slice(),
        message(REPLY, ip + 1).as_slice(),
    ]);
    assert_eq!(pool.bindings[ia.key()].expiry, decided);
    pool.count_from_now([message(REPLY, ip).as_slice()]);
    assert!(
        pool.bindings[ia.key()].expiry >= uptime().as_secs() + u64::from(c.lease_secs),
        "응답이 나간 때부터 수명을 세지 않았습니다"
    );
}

#[test]
/// A renewal under a shorter lifetime reaches the client only if its Reply does, so the address
/// stays held until the lease the client already has would end.
fn a_shorter_lifetime_holds_the_address_until_the_one_given_before() {
    let mut c = cfg();
    let mut pool = Lease6Pool::new(&c);
    let ia = ia(b"client", [0; 4]);
    pool.offer(&ia);
    pool.lease(&ia, |_| true);
    let given = pool.bindings[ia.key()].expiry;

    c.lease_secs = 60;
    pool.reconfigure(&c).unwrap();
    pool.lease(&ia, |_| true);
    assert_eq!(
        pool.bindings[ia.key()].expiry,
        given,
        "줄인 수명이 기기에 닿기 전에 주소를 내줄 수 있습니다"
    );
}

#[test]
fn a_narrower_range_drops_the_leases_outside_it() {
    let mut c = cfg();
    let mut pool = Lease6Pool::new(&c);
    let first = u128::from(c.range_start);
    let expiry = uptime().as_secs() + 3_600;
    bind(&mut pool, &ia(b"inside", [0; 4]), first + 1, expiry, true);
    bind(&mut pool, &ia(b"outside", [0; 4]), first, expiry, true);
    bind(&mut pool, &ia(b"offer", [0; 4]), first + 2, expiry, false);

    c.range_start = Ipv6Addr::from(first + 1);
    pool.reconfigure(&c).unwrap();

    assert_eq!(pool.bindings.len(), 1);
    assert_eq!(pool.snapshot()[0].duid, b"inside");
    assert_eq!(pool.offer(&ia(b"new", [0; 4])), Some(first + 2));
    assert_eq!(pool.offer(&ia(b"full", [0; 4])), None);
}

#[test]
/// A reload that fails puts the settings before back. The leases a narrower range left out come
/// back with them, or their addresses would look free while clients still use them.
fn going_back_to_a_wider_range_brings_its_dhcp6_leases_back() {
    let mut c = cfg();
    let mut pool = Lease6Pool::new(&c);
    let first = u128::from(c.range_start);
    bind(
        &mut pool,
        &ia(b"outside", [0; 4]),
        first,
        uptime().as_secs() + 3_600,
        true,
    );
    let wide = c.clone();
    c.range_start = Ipv6Addr::from(first + 1);
    pool.reconfigure(&c).unwrap();
    assert!(
        pool.bindings.is_empty(),
        "대조군이 무효입니다: 좁힌 범위가 임대를 남겼습니다"
    );

    pool.reconfigure(&wide).unwrap();
    assert_eq!(
        pool.snapshot()[0].duid,
        b"outside",
        "되돌린 범위의 임대가 사라졌습니다"
    );
    assert_ne!(pool.offer(&ia(b"new", [0; 4])), Some(first));
}

#[test]
/// The reconfigure that brings the range back drops offers, so an offer the IA took in the
/// narrower range stands for no lease.
fn an_offer_in_the_narrower_range_does_not_replace_the_lease_set_aside() {
    let mut c = cfg();
    let mut pool = Lease6Pool::new(&c);
    let first = u128::from(c.range_start);
    let moving = ia(b"moving", [0; 4]);
    bind(&mut pool, &moving, first, uptime().as_secs() + 3_600, true);
    let wide = c.clone();
    c.range_start = Ipv6Addr::from(first + 1);
    pool.reconfigure(&c).unwrap();
    assert!(
        pool.offer(&moving).is_some(),
        "대조군이 무효입니다: 좁힌 범위에서 제안하지 않았습니다"
    );

    pool.reconfigure(&wide).unwrap();
    let held = pool.snapshot();
    assert_eq!(
        held.iter()
            .map(|lease| u128::from(lease.ip))
            .collect::<Vec<_>>(),
        [first],
        "확정하지 않은 제안 때문에 따로 둔 임대를 버렸습니다"
    );
}

#[test]
/// A pool that serves again after another process served from its lease file must not hand out
/// what that process leased.
fn a_dhcp6_pool_that_serves_again_takes_in_the_leases_saved_since() {
    let dir = ScratchDir::new();
    let mut c = cfg();
    c.lease_file = Some(dir.join("leases6"));
    let mut before = Lease6Pool::new(&c);
    let mut after = Lease6Pool::new(&c);
    let leased = ia(b"after", [0; 4]);
    let ip = after.offer(&leased).unwrap();
    assert_eq!(after.lease(&leased, |_| true), Some(ip));
    after.take_save().unwrap().write().unwrap();
    assert!(before.take_lease_file());
    assert!(
        before.snapshot().is_empty(),
        "빌려주지 않은 임대 파일을 다시 읽었습니다"
    );

    before.lend_lease_file();
    assert!(before.take_lease_file());
    assert_eq!(
        before.snapshot().len(),
        1,
        "다른 프로세스가 저장한 임대를 다시 읽지 않았습니다"
    );
    assert_ne!(
        before.offer(&ia(b"other", [0; 4])),
        Some(ip),
        "다른 프로세스가 빌려준 주소를 다른 단말에 제안합니다"
    );
}

#[test]
/// Answering from what it held would give out addresses the other process leased, and a save
/// would write over its leases.
fn a_dhcp6_lease_file_it_cannot_read_holds_the_pool_until_it_can() {
    let dir = ScratchDir::new();
    let mut c = cfg();
    let path = dir.join("leases6");
    c.lease_file = Some(path.clone());
    let mut before = Lease6Pool::new(&c);
    before.lend_lease_file();
    std::fs::remove_file(&path).unwrap();
    // Opening a directory as a file fails, and not as a missing file does.
    std::fs::create_dir(&path).unwrap();

    assert!(
        !before.take_lease_file(),
        "읽지 못한 임대 파일을 두고 다시 응답합니다"
    );
    let held = ia(b"before", [0; 4]);
    let ip = before.offer(&held).unwrap();
    assert_eq!(before.lease(&held, |_| true), Some(ip));
    assert!(before.take_save().is_none(), "읽지 못한 임대 파일에 씁니다");

    std::fs::remove_dir(&path).unwrap();
    let mut after = Lease6Pool::new(&c);
    let leased = ia(b"after", [0; 4]);
    let ip = after.offer(&leased).unwrap();
    assert_eq!(after.lease(&leased, |_| true), Some(ip));
    after.take_save().unwrap().write().unwrap();
    assert!(
        before.take_lease_file(),
        "다시 읽을 수 있는 임대 파일을 두고 응답하지 않습니다"
    );
    let held: Vec<_> = before
        .snapshot()
        .iter()
        .map(|lease| lease.duid.clone())
        .collect();
    assert_eq!(
        held,
        [b"after".to_vec()],
        "다른 프로세스가 저장한 임대를 다시 읽지 않았습니다"
    );
}

#[test]
/// The leases the other process saved may be in what is left of it, and a lease file that moves
/// before it is read would leave them behind.
fn a_corrupted_dhcp6_lease_file_holds_the_pool_where_it_is() {
    let dir = ScratchDir::new();
    let mut c = cfg();
    let path = dir.join("leases6");
    c.lease_file = Some(path.clone());
    let mut pool = Lease6Pool::new(&c);
    pool.lend_lease_file();
    std::fs::write(&path, "not a lease file\n").unwrap();
    assert!(
        !pool.take_lease_file(),
        "손상된 임대 파일을 두고 다시 응답합니다"
    );
    assert!(pool.take_save().is_none());
    let mut moved = c.clone();
    moved.lease_file = Some(dir.join("moved"));
    assert!(pool.reconfigure(&moved).is_err());
    assert!(!pool.take_lease_file());
    assert_eq!(
        std::fs::read_to_string(&path).unwrap(),
        "not a lease file\n"
    );
}

#[test]
/// A declined address goes to no IA for a lease time, then is free again.
fn a_declined_address_is_held_back_for_a_lease_time() {
    let mut c = cfg();
    c.range_end = c.range_start;
    let mut pool = Lease6Pool::new(&c);
    let ia = ia(b"client", [0; 4]);
    let ip = u128::from(c.range_start);
    // Leased while leases were infinite, so nothing else is due to expire.
    bind(&mut pool, &ia, ip, u64::MAX, true);
    assert!(!pool.decline(&ia, |_| false));

    let before = uptime().as_secs();
    assert!(pool.decline(&ia, |_| true));
    // A lease given now counts from the next whole second.
    let after = uptime().as_secs() + 1;
    let lease = u64::from(c.lease_secs);
    assert!(pool.bindings.is_empty());
    assert!((before + lease..=after + lease).contains(&pool.declined[&ip]));
    assert_eq!(pool.offer(&ia), None);

    pool.cleanup_expired(after + lease);
    assert!(pool.declined.is_empty());
    assert_eq!(pool.offer(&ia), Some(ip));
}

#[test]
fn a_new_range_keeps_the_declined_addresses_inside_it() {
    let mut c = cfg();
    let mut pool = Lease6Pool::new(&c);
    let first = u128::from(c.range_start);
    for duid in [b"first", b"other"] {
        let ia = ia(duid, [0; 4]);
        pool.offer(&ia);
        pool.lease(&ia, |_| true);
        assert!(pool.decline(&ia, |_| true));
    }

    c.range_start = Ipv6Addr::from(first + 1);
    pool.reconfigure(&c).unwrap();

    assert_eq!(pool.declined.len(), 1);
    assert_eq!(pool.offer(&ia(b"new", [0; 4])), Some(first + 2));
    assert_eq!(pool.offer(&ia(b"full", [0; 4])), None);
}

#[test]
/// Mass expiry returns the high-water buckets of the leases and the address index.
fn dhcp6_expiry_releases_high_water_capacity() {
    let mut c = cfg();
    c.range_start = "2001:db8::10".parse().unwrap();
    c.range_end = "2001:db8::ffff:ffff".parse().unwrap();
    let mut pool = Lease6Pool::new(&c);
    let first = u128::from(c.range_start);
    let now = uptime().as_secs();
    for index in 0..20_000 {
        bind(
            &mut pool,
            &ia(&duid_for(index), [0; 4]),
            first + u128::try_from(index).unwrap(),
            now,
            true,
        );
    }
    assert!(pool.bindings.capacity() >= 20_000);

    pool.cleanup_expired(now);

    assert!(pool.bindings.is_empty());
    assert_eq!(pool.bindings.capacity(), 0);
    assert_eq!(pool.offer(&ia(b"new", [0; 4])), Some(first));
}

#[test]
#[ignore = "마이크로벤치: cargo test -p onetdns-edge --release bench_dhcp6_new_client_allocation_scaling -- --ignored --nocapture"]
/// Whether new-client allocation cost grows with the lease count.
fn bench_dhcp6_new_client_allocation_scaling() {
    const OPS: usize = 256;
    const ROUNDS: usize = 6;

    for preload in [1_000usize, 20_000] {
        for round in 0..ROUNDS {
            let mut c = cfg();
            c.range_start = "2001:db8::10".parse().unwrap();
            c.range_end = "2001:db8::ffff:ffff".parse().unwrap();
            let mut pool = Lease6Pool::new(&c);
            let first = u128::from(c.range_start);
            let expiry = uptime().as_secs() + 3_600;
            for index in 0..preload {
                bind(
                    &mut pool,
                    &ia(&duid_for(index), [0; 4]),
                    first + u128::try_from(index).unwrap(),
                    expiry,
                    true,
                );
            }

            let started = std::time::Instant::now();
            for index in preload..preload + OPS {
                let ia = ia(&duid_for(index), [0; 4]);
                let ip = std::hint::black_box(pool.offer(&ia));
                assert_eq!(pool.lease(&ia, |_| true), ip);
            }
            let ns_per_op = started.elapsed().as_nanos() / OPS as u128;
            println!(
                "dhcp6_allocate preload={preload} round={} ns_per_op={ns_per_op}",
                round + 1
            );
        }
    }
}

#[test]
fn allocate_prunes_expired_leases() {
    let c = cfg();
    let mut pool = Lease6Pool::new(&c);
    bind(
        &mut pool,
        &ia(b"expired", [0; 4]),
        u128::from(c.range_start),
        uptime().as_secs(),
        true,
    );

    assert!(pool.offer(&ia(b"new-client", [0; 4])).is_some());
    assert_eq!(pool.bindings.len(), 1);
}

#[test]
fn persistence_roundtrip_and_snapshot() {
    let dir = ScratchDir::new();
    let path = dir.join("lease6-persist.txt");
    let mut c = cfg();
    c.lease_file = Some(path.clone());
    {
        let mut pool = Lease6Pool::new(&c);
        for iaid in [[1, 2, 3, 4], [5, 6, 7, 8]] {
            let ia = ia(b"duid-x", iaid);
            let ip = pool.offer(&ia);
            assert_eq!(pool.lease(&ia, |_| true), ip);
        }
        pool.take_save().unwrap().write().unwrap();
        let snap = pool.snapshot();
        assert_eq!(snap.len(), 2);
        assert_eq!(snap[0].duid, b"duid-x".to_vec());
        assert_eq!(snap[0].iaid, [1, 2, 3, 4]);
        assert_eq!(snap[0].ip, "2001:db8::100".parse::<Ipv6Addr>().unwrap());
        assert_eq!(snap[1].duid, b"duid-x".to_vec());
        assert_eq!(snap[1].iaid, [5, 6, 7, 8]);
        assert_eq!(snap[1].ip, "2001:db8::101".parse::<Ipv6Addr>().unwrap());
    }

    let mut pool2 = Lease6Pool::new(&c);
    let snap = pool2.snapshot();
    assert_eq!(snap.len(), 2);
    assert_eq!(snap[0].duid, b"duid-x".to_vec());
    assert_eq!(snap[0].iaid, [1, 2, 3, 4]);
    assert_eq!(snap[0].ip, "2001:db8::100".parse::<Ipv6Addr>().unwrap());
    assert_eq!(snap[1].duid, b"duid-x".to_vec());
    assert_eq!(snap[1].iaid, [5, 6, 7, 8]);
    assert_eq!(snap[1].ip, "2001:db8::101".parse::<Ipv6Addr>().unwrap());
    let ends = unix_now() + u64::from(c.lease_secs);
    assert!(
        (ends - 5..=ends + 5).contains(&snap[1].expiry_unix),
        "보여 줄 때는 벽시계 시각으로 바꿔야 합니다"
    );
    pool2.cleanup_expired(uptime().as_secs() + u64::from(c.lease_secs) + 1);
    assert!(
        pool2.bindings.is_empty(),
        "파일에서 읽은 만료는 부팅 이후 시간으로 바꿔 두어야 합니다"
    );

    std::fs::write(
        &path,
        format!("647569642d78 2001:db8::100 {}\n", unix_now() + 60),
    )
    .unwrap();
    assert!(Lease6Pool::new(&c).snapshot().is_empty());
}

#[test]
/// The file holds a lease until a line says it ended, so its address cannot go to another IA
/// before that line.
fn a_released_or_expired_lease_is_logged_gone_before_its_address_moves() {
    let dir = ScratchDir::new();
    let path = dir.join("lease6-log.txt");
    let mut c = cfg();
    c.range_end = "2001:db8::103".parse().unwrap();
    c.lease_file = Some(path.clone());
    let mut pool = Lease6Pool::new(&c);
    let clients: Vec<Ia> = (0..6).map(|n| ia(b"client", [0, 0, 0, n])).collect();
    for client in &clients[..4] {
        let ip = pool.offer(client);
        assert_eq!(pool.lease(client, |_| true), ip);
    }
    pool.take_save().unwrap().write().unwrap();
    assert!(pool.release(&clients[0], |_| true));
    // As if the second lease ran out.
    let now = uptime().as_secs();
    pool.bindings.get_mut(clients[1].key()).unwrap().expiry = now;
    pool.next_expiry = now;
    let start = u128::from(c.range_start);
    for (client, ip) in clients[4..].iter().zip(start..) {
        assert_eq!(pool.offer(client), Some(ip));
        assert_eq!(pool.lease(client, |_| true), Some(ip));
    }
    pool.take_save().unwrap().write().unwrap();
    assert_eq!(
        std::fs::read_to_string(&path).unwrap().lines().count(),
        9,
        "바뀐 임대만 줄로 덧붙여야 합니다"
    );
    assert_eq!(
        Lease6Pool::new(&c).snapshot().len(),
        4,
        "끝난 임대의 주소를 받은 임대가 파일 전체를 버리게 하면 안 됩니다"
    );
}

#[test]
/// As for DHCPv4: the leases in a file the pool could not read may be in use.
fn a_dhcp6_lease_file_it_cannot_read_at_start_holds_the_pool_until_it_can() {
    let dir = ScratchDir::new();
    let mut c = cfg();
    let path = dir.join("leases6");
    c.lease_file = Some(path.clone());
    let mut saved = Lease6Pool::new(&c);
    let leased = ia(b"saved", [0; 4]);
    let ip = saved.offer(&leased).unwrap();
    assert_eq!(saved.lease(&leased, |_| true), Some(ip));
    saved.take_save().unwrap().write().unwrap();
    let text = std::fs::read_to_string(&path).unwrap();
    let corrupted = format!("{text}not a lease\n");
    std::fs::write(&path, &corrupted).unwrap();

    let mut pool = Lease6Pool::new(&c);
    assert!(
        !pool.take_lease_file(),
        "읽지 못한 임대 파일을 두고 응답합니다"
    );
    assert!(pool.take_save().is_none(), "읽지 못한 임대 파일에 씁니다");
    assert_eq!(std::fs::read_to_string(&path).unwrap(), corrupted);

    std::fs::write(&path, &text).unwrap();
    assert!(pool.take_lease_file());
    assert_eq!(
        pool.snapshot().len(),
        1,
        "다시 읽은 파일의 임대를 받지 않았습니다"
    );
}

#[test]
/// Clients name the identifier their leases came under to renew them.
fn a_pool_keeps_the_identifier_its_leases_came_under() {
    let mut c = cfg();
    let mut pool = Lease6Pool::new(&c);
    assert_eq!(pool.server_duid(), c.server_duid);
    c.server_duid = vec![0, 3, 0, 1, 9, 9, 9, 9, 9, 9];
    pool.reconfigure(&c).unwrap();
    assert_eq!(pool.server_duid(), c.server_duid);
}
