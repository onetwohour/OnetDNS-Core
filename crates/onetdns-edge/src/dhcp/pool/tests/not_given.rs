//! Leases on addresses the settings no longer give.

use super::*;

/// One dynamic address, leased; its client then gets a static address outside the range.
fn moved_to_a_static_address(dir: &ScratchDir) -> (DhcpConfig, u32, u32) {
    let mut c = cfg();
    c.range_end = c.range_start;
    c.lease_file = Some(dir.join("leases"));
    c.static_file = Some(dir.join("static"));
    let (leased, assigned) = (
        u32::from(c.range_start),
        u32::from(Ipv4Addr::new(192, 168, 1, 50)),
    );
    let mut pool = LeasePool::new(&c);
    assert!(pool.commit(&identity_for(1), mac_for(1), leased, None));
    pool.add_reservation(identity_for(1), assigned, None)
        .unwrap()
        .write()
        .unwrap();
    pool.save();
    (c, leased, assigned)
}

#[test]
/// Its client uses the address until the lease ends; given to another device, both would use it.
fn a_restart_keeps_a_lease_the_settings_no_longer_give_until_it_ends() {
    let dir = ScratchDir::new();
    let (c, leased, assigned) = moved_to_a_static_address(&dir);

    let mut pool = LeasePool::new(&c);
    assert!(
        pool.holds_lease(&identity_for(1), leased),
        "재시작이 아직 쓰는 주소의 임대를 버렸습니다"
    );
    assert_eq!(
        pool.allocate(&identity_for(2)),
        None,
        "아직 쓰는 주소를 다른 단말에 내줍니다"
    );
    assert_eq!(pool.allocate(&identity_for(1)), Some(assigned));
    assert!(pool.commit(&identity_for(1), mac_for(1), assigned, None));
    assert_eq!(
        pool.allocate(&identity_for(2)),
        Some(leased),
        "고정 주소로 옮긴 단말의 예전 주소가 풀리지 않습니다"
    );
}

#[test]
/// A peer with the same settings refuses a whole snapshot for one lease it would not give.
fn peers_get_only_the_leases_the_settings_give() {
    let dir = ScratchDir::new();
    let (c, _, _) = moved_to_a_static_address(&dir);
    let pool = LeasePool::new(&c);
    let every_lease = pool
        .snapshot()
        .into_iter()
        .map(|lease| {
            peer_lease(
                lease.identity,
                lease.mac,
                u32::from(lease.ip),
                lease.expiry_unix,
            )
        })
        .collect();
    assert!(
        LeasePool::new(&c).merge(every_lease).is_err(),
        "대조군이 무효입니다: 다른 서버가 전체 임대를 받습니다"
    );
    assert_eq!(pool.snapshot().len(), 1);
    assert!(pool.peer_snapshot().is_empty());
    assert_eq!(LeasePool::new(&c).merge(pool.peer_snapshot()), Ok(0));
}
