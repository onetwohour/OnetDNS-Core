use super::*;
use crate::edge::dhcp6::testing::{cfg, ia};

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
    let now = unix_now();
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
/// Leases and offers share one cap, and expired offers free their addresses.
fn dhcp6_offers_share_the_state_cap_and_expire() {
    let mut c = cfg();
    c.range_start = "2001:db8::10".parse().unwrap();
    c.range_end = "2001:db8::ffff:ffff".parse().unwrap();
    let mut pool = Lease6Pool::new(&c);
    let first = u128::from(c.range_start);
    for index in 0..MAX_LEASES {
        bind(
            &mut pool,
            &ia(&duid_for(index), [0; 4]),
            first + u128::try_from(index).unwrap(),
            u64::MAX,
            index % 2 == 0,
        );
    }
    assert!(pool.offer(&ia(&duid_for(MAX_LEASES), [0; 4])).is_none());
    assert!(pool.offer(&ia(&duid_for(0), [0; 4])).is_some());

    let mut small = cfg();
    small.range_end = small.range_start;
    let mut small_pool = Lease6Pool::new(&small);
    let ip = u128::from(small.range_start);
    bind(
        &mut small_pool,
        &ia(b"first", [0; 4]),
        ip,
        unix_now(),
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

    let soon = unix_now() + 1;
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
    pool.cleanup_expired(unix_now() + OFFER_SECS);
    assert!(pool.bindings.is_empty());

    pool.offer(&ia);
    pool.lease(&ia, |_| true);
    pool.cleanup_expired(unix_now() + u64::from(c.lease_secs));
    assert!(pool.bindings.is_empty());
}

#[test]
fn a_narrower_range_drops_the_leases_outside_it() {
    let mut c = cfg();
    let mut pool = Lease6Pool::new(&c);
    let first = u128::from(c.range_start);
    let expiry = unix_now() + 3_600;
    bind(&mut pool, &ia(b"inside", [0; 4]), first + 1, expiry, true);
    bind(&mut pool, &ia(b"outside", [0; 4]), first, expiry, true);
    bind(&mut pool, &ia(b"offer", [0; 4]), first + 2, expiry, false);

    c.range_start = Ipv6Addr::from(first + 1);
    pool.reconfigure(&c);

    assert_eq!(pool.bindings.len(), 1);
    assert_eq!(pool.snapshot()[0].duid, b"inside");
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
    let now = unix_now();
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
#[ignore = "마이크로벤치: cargo test -p onetdns --release bench_dhcp6_new_client_allocation_scaling -- --ignored --nocapture"]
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
            let expiry = unix_now() + 3_600;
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
        unix_now(),
        true,
    );

    assert!(pool.offer(&ia(b"new-client", [0; 4])).is_some());
    assert_eq!(pool.bindings.len(), 1);
}

#[test]
fn persistence_roundtrip_and_snapshot() {
    let path =
        std::env::temp_dir().join(format!("onetdns-lease6-persist-{}.txt", std::process::id()));
    let _ = std::fs::remove_file(&path);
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
    pool2.cleanup_expired(snap[1].expiry_unix);
    assert!(pool2.bindings.is_empty());

    std::fs::write(
        &path,
        format!("647569642d78 2001:db8::100 {}\n", unix_now() + 60),
    )
    .unwrap();
    assert!(Lease6Pool::new(&c).snapshot().is_empty());
    let _ = std::fs::remove_file(&path);
}
