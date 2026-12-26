//! A pool that serves again after another process served from its lease file.

use super::*;
use crate::dhcp::store::read_leases;

fn with_lease_file(dir: &ScratchDir) -> DhcpConfig {
    let mut c = cfg();
    c.lease_file = Some(dir.join("leases"));
    c
}

#[test]
fn a_pool_that_serves_again_takes_in_the_leases_saved_since() {
    let dir = ScratchDir::new();
    let c = with_lease_file(&dir);
    let mut before = LeasePool::new(&c);
    let names = before.names();
    let mut after = LeasePool::new(&c);
    let (identity, mac, ip) = (identity_for(1), mac_for(1), u32::from(c.range_start));
    assert!(after.commit(&identity, mac, ip, Some("printer".to_string())));
    after.save();
    assert!(before.take_lease_file());
    assert!(
        !before.holds_lease(&identity, ip),
        "빌려주지 않은 임대 파일을 다시 읽었습니다"
    );

    before.lend_lease_file();
    assert!(before.take_lease_file());
    assert!(
        before.holds_lease(&identity, ip),
        "다른 프로세스가 저장한 임대를 다시 읽지 않았습니다"
    );
    assert_ne!(
        before.allocate(&identity_for(2)),
        Some(ip),
        "다른 프로세스가 빌려준 주소를 다른 단말에 내줍니다"
    );
    assert_eq!(
        names
            .read()
            .hostname(Ipv4Addr::from(ip))
            .map(|(name, _)| name),
        Some("printer"),
        "DNS 가 따르는 이름 색인이 다시 읽은 임대를 모릅니다"
    );
}

#[test]
fn a_lease_file_it_cannot_use_leaves_the_leases_it_had() {
    let dir = ScratchDir::new();
    let c = with_lease_file(&dir);
    let path = c.lease_file.clone().unwrap();
    let mut pool = LeasePool::new(&c);
    let (identity, mac, ip) = (identity_for(1), mac_for(1), u32::from(c.range_start));
    assert!(pool.commit(&identity, mac, ip, None));
    pool.save();
    std::fs::write(&path, "not a lease file").unwrap();

    pool.lend_lease_file();
    assert!(pool.take_lease_file());
    assert!(
        pool.holds_lease(&identity, ip),
        "쓸 수 없는 임대 파일 때문에 알던 임대를 버렸습니다"
    );
    pool.save();
    assert!(
        read_leases(&path)
            .unwrap()
            .is_some_and(|leases| leases.contains_key(&identity)),
        "다음 저장이 남이 쓴 파일 뒤에 덧붙였습니다"
    );
}

#[test]
/// Answering from what it held would give out addresses the other process leased, and a save
/// would write over its leases.
fn a_lease_file_it_cannot_read_holds_the_pool_until_it_can() {
    let dir = ScratchDir::new();
    let c = with_lease_file(&dir);
    let path = c.lease_file.clone().unwrap();
    let mut before = LeasePool::new(&c);
    let ip = u32::from(c.range_start);
    assert!(before.commit(&identity_for(1), mac_for(1), ip, None));
    before.save();
    before.lend_lease_file();
    std::fs::remove_file(&path).unwrap();
    // Opening a directory as a file fails, and not as a missing file does.
    std::fs::create_dir(&path).unwrap();

    assert!(
        !before.take_lease_file(),
        "읽지 못한 임대 파일을 두고 다시 응답합니다"
    );
    assert!(before.commit(&identity_for(2), mac_for(2), ip + 1, None));
    assert!(before.take_save().is_none(), "읽지 못한 임대 파일에 씁니다");

    std::fs::remove_dir(&path).unwrap();
    let mut after = LeasePool::new(&c);
    let moved = identity_for(3);
    assert!(after.commit(&moved, mac_for(3), ip + 2, None));
    after.save();
    assert!(
        before.take_lease_file(),
        "다시 읽을 수 있는 임대 파일을 두고 응답하지 않습니다"
    );
    assert!(
        before.holds_lease(&moved, ip + 2),
        "다른 프로세스가 저장한 임대를 다시 읽지 않았습니다"
    );
}
