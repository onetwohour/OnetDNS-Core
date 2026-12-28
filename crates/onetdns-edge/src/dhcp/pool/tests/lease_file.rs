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
fn a_pool_that_serves_again_takes_in_the_records_saved_since() {
    let dir = ScratchDir::new();
    let c = with_lease_file(&dir);
    let mut before = LeasePool::new(&c);
    let (identity, mac, ip) = (identity_for(1), mac_for(1), u32::from(c.range_start));
    assert!(before.commit(&identity, mac, ip, None));
    let copy = before.peer_snapshot();
    before.save();
    before.lend_lease_file();

    let mut after = LeasePool::new(&c);
    after.share();
    after.release(&identity, ip);
    after.save();

    assert!(before.take_lease_file());
    assert_eq!(
        before.merge(copy),
        Ok(0),
        "다른 프로세스가 남긴 반납 기록을 다시 읽지 않았습니다"
    );
    assert!(!before.holds_lease(&identity, ip));
}

#[test]
fn a_lease_file_that_is_gone_leaves_the_leases_it_had() {
    let dir = ScratchDir::new();
    let c = with_lease_file(&dir);
    let path = c.lease_file.clone().unwrap();
    let mut pool = LeasePool::new(&c);
    let (identity, mac, ip) = (identity_for(1), mac_for(1), u32::from(c.range_start));
    assert!(pool.commit(&identity, mac, ip, None));
    pool.save();
    std::fs::remove_file(&path).unwrap();

    pool.lend_lease_file();
    assert!(pool.take_lease_file());
    assert!(
        pool.holds_lease(&identity, ip),
        "사라진 임대 파일 때문에 알던 임대를 버렸습니다"
    );
    pool.save();
    assert!(
        read_leases(&path)
            .unwrap()
            .is_some_and(|leases| leases.contains_key(&identity)),
        "다음 저장이 알던 임대를 쓰지 않았습니다"
    );
}

#[test]
/// The leases the other process saved may be in what is left of it; only a person can recover
/// them.
fn a_corrupted_lease_file_holds_the_pool_and_stays_as_it_is() {
    let dir = ScratchDir::new();
    let c = with_lease_file(&dir);
    let path = c.lease_file.clone().unwrap();
    let mut pool = LeasePool::new(&c);
    assert!(pool.commit(&identity_for(1), mac_for(1), u32::from(c.range_start), None));
    pool.save();
    pool.lend_lease_file();
    let saved = std::fs::read_to_string(&path).unwrap();
    for corrupted in [
        "not a lease file\n".to_string(),
        format!("{saved}not a lease\n"),
    ] {
        std::fs::write(&path, &corrupted).unwrap();
        assert!(
            !pool.take_lease_file(),
            "손상된 임대 파일을 두고 다시 응답합니다"
        );
        assert!(pool.take_save().leases.is_none());
        assert_eq!(std::fs::read_to_string(&path).unwrap(), corrupted);
    }
}

#[test]
fn the_records_move_with_the_lease_file() {
    let dir = ScratchDir::new();
    let c = with_lease_file(&dir);
    let mut pool = LeasePool::new(&c);
    pool.share();
    let (identity, ip) = (identity_for(1), u32::from(c.range_start));
    assert!(pool.commit(&identity, mac_for(1), ip, None));
    let copy = pool.peer_snapshot();
    pool.release(&identity, ip);
    let mut moved = c.clone();
    moved.lease_file = Some(dir.join("moved"));
    pool.reconfigure(&moved).unwrap().write().unwrap();
    pool.save();
    assert_eq!(
        LeasePool::new(&moved).merge(copy),
        Ok(0),
        "옮긴 임대 파일 옆에 반납 기록이 없습니다"
    );
}

#[test]
/// A lease file that moves before the lent one is read would leave the leases saved there behind.
fn the_lease_file_cannot_move_before_the_lent_one_is_read() {
    let dir = ScratchDir::new();
    let c = with_lease_file(&dir);
    let path = c.lease_file.clone().unwrap();
    let mut pool = LeasePool::new(&c);
    pool.lend_lease_file();
    std::fs::write(&path, "not a lease file\n").unwrap();
    let mut moved = c.clone();
    moved.lease_file = Some(dir.join("moved"));
    assert!(pool.reconfigure(&moved).is_err());
    assert!(
        !pool.take_lease_file(),
        "옮기지 못한 임대 파일을 다 읽은 것으로 칩니다"
    );

    // The other process writes a new file.
    std::fs::remove_file(&path).unwrap();
    let mut after = LeasePool::new(&c);
    let (identity, ip) = (identity_for(1), u32::from(c.range_start));
    assert!(after.commit(&identity, mac_for(1), ip, None));
    after.save();
    pool.reconfigure(&moved).unwrap().write().unwrap();
    assert!(pool.holds_lease(&identity, ip));
    pool.save();
    assert!(read_leases(&dir.join("moved"))
        .unwrap()
        .is_some_and(|leases| leases.contains_key(&identity)));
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
    assert!(
        before.take_save().leases.is_none(),
        "읽지 못한 임대 파일에 씁니다"
    );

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

#[test]
/// The leases in a file the pool could not read may be in use: it writes nothing over them and
/// answers no client until it reads them.
fn a_lease_file_it_cannot_read_at_start_holds_the_pool_until_it_can() {
    let dir = ScratchDir::new();
    let c = with_lease_file(&dir);
    let path = c.lease_file.clone().unwrap();
    let mut saved = LeasePool::new(&c);
    let (identity, ip) = (identity_for(1), u32::from(c.range_start));
    assert!(saved.commit(&identity, mac_for(1), ip, None));
    saved.save();
    let corrupted = format!("{}not a lease\n", std::fs::read_to_string(&path).unwrap());
    std::fs::write(&path, &corrupted).unwrap();

    let mut pool = LeasePool::new(&c);
    assert!(
        !pool.take_lease_file(),
        "읽지 못한 임대 파일을 두고 응답합니다"
    );
    assert!(pool.commit(&identity_for(2), mac_for(2), ip, None));
    assert!(
        pool.take_save().leases.is_none(),
        "읽지 못한 임대 파일에 씁니다"
    );
    assert_eq!(std::fs::read_to_string(&path).unwrap(), corrupted);

    std::fs::write(&path, corrupted.trim_end_matches("not a lease\n")).unwrap();
    assert!(pool.take_lease_file());
    assert!(
        pool.holds_lease(&identity, ip),
        "다시 읽은 파일의 임대를 받지 않았습니다"
    );
}

#[test]
/// A write another thread took holds the leases decided before it: replies wait for its end.
fn a_save_reports_the_write_another_thread_took() {
    let dir = ScratchDir::new();
    let c = with_lease_file(&dir);
    let path = c.lease_file.clone().unwrap();
    let pool = std::sync::Mutex::new(LeasePool::new(&c));
    assert!(save_unlocked(&pool));
    let ip = u32::from(c.range_start);
    assert!(pool
        .lock()
        .unwrap()
        .commit(&identity_for(1), mac_for(1), ip, None));
    let taken = pool.lock().unwrap().take_save().leases.unwrap();
    std::fs::remove_file(&path).unwrap();
    // Opening a directory as a file fails.
    std::fs::create_dir(&path).unwrap();
    assert!(
        !save_unlocked(&pool),
        "다른 스레드가 가져간 쓰기가 실패했는데 저장했다고 합니다"
    );
    assert!(taken.write().is_err());
}
