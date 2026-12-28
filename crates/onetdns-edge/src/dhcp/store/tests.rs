use super::*;
use crate::dhcp::message::{DISCOVER, OFFER, OPT_MSG_TYPE};
use crate::dhcp::reply::handle;
use crate::dhcp::testing::{cfg, discover, identity_for, mac_for};
use crate::dhcp::LeasePool;
use onetdns_core::test_scratch::ScratchDir;
use onetdns_core::{unix_now, uptime};

#[test]
fn persistence_roundtrip_and_snapshot() {
    let dir = ScratchDir::new();
    let path = dir.join("lease-persist.txt");
    let mut c = cfg();
    c.lease_file = Some(path.clone());
    let mac = [0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff];
    let identity = ClientIdentity::Hardware(mac);
    {
        let mut pool = LeasePool::new(&c);
        let ip = pool.allocate(&identity).unwrap();
        assert!(pool.commit(&identity, mac, ip, Some("host1".to_string())));
        pool.save();
        let snap = pool.snapshot();
        assert_eq!(snap.len(), 1);
        assert_eq!(snap[0].identity, identity);
        assert_eq!(snap[0].mac, mac);
        assert_eq!(snap[0].ip, Ipv4Addr::new(192, 168, 1, 100));
        assert_eq!(snap[0].hostname.as_deref(), Some("host1"));
    }

    let pool2 = LeasePool::new(&c);
    let snap = pool2.snapshot();
    assert_eq!(snap.len(), 1);
    assert_eq!(snap[0].ip, Ipv4Addr::new(192, 168, 1, 100));
    assert_eq!(snap[0].hostname.as_deref(), Some("host1"));

    std::fs::write(
        &path,
        format!("aabbccddeeff 192.168.1.100 {} host1\n", unix_now() + 60),
    )
    .unwrap();
    assert!(LeasePool::new(&c).snapshot().is_empty());
}

#[test]
fn a_lease_write_that_lost_the_race_does_not_bring_back_older_leases() {
    let dir = ScratchDir::new();
    let path = dir.join("lease-order.txt");
    let mut c = cfg();
    c.lease_file = Some(path.clone());
    let mut pool = LeasePool::new(&c);
    assert!(
        pool.take_save().is_none(),
        "바뀐 것이 없으면 쓸 것도 없습니다"
    );

    let mut req = discover(mac_for(1));
    req.options = vec![(OPT_MSG_TYPE, vec![DISCOVER])];
    assert_eq!(handle(&req, &mut pool, &c).unwrap().msg_type(), Some(OFFER));
    assert!(
        pool.take_save().is_none(),
        "제안만으로는 임대 파일을 쓰지 않습니다"
    );

    assert!(pool.commit(&identity_for(1), mac_for(1), u32::from(c.range_start), None));
    let older = pool.take_save().unwrap();
    assert!(pool.commit(
        &identity_for(2),
        mac_for(2),
        u32::from(c.range_start) + 1,
        None
    ));
    let newer = pool.take_save().unwrap();
    newer.write().unwrap();
    older.write().unwrap();

    let restored = LeasePool::new(&c);
    assert_eq!(
        restored.snapshot().len(),
        2,
        "늦게 끝난 옛 쓰기가 새 내용을 덮으면 안 됩니다"
    );
}

#[test]
fn opaque_client_identity_persistence_roundtrip() {
    let dir = ScratchDir::new();
    let path = dir.join("client-id-persist.txt");
    let mut c = cfg();
    c.lease_file = Some(path.clone());
    let identity = ClientIdentity::from_text("id:0102030405").unwrap();
    let mac = [0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff];
    let ip = u32::from(c.range_start);
    let changed = {
        let mut pool = LeasePool::new(&c);
        assert!(pool.commit(&identity, mac, ip, Some("opaque".into())));
        pool.save();
        pool.peer_snapshot()[0].changed
    };

    let pool = LeasePool::new(&c);
    let snapshot = pool.snapshot();
    assert_eq!(snapshot.len(), 1);
    assert_eq!(snapshot[0].identity, identity);
    assert_eq!(snapshot[0].mac, mac);
    assert_eq!(snapshot[0].hostname.as_deref(), Some("opaque"));
    assert_ne!(changed, 0);
    assert_eq!(
        pool.peer_snapshot()[0].changed,
        changed,
        "다시 읽은 임대는 바뀐 시각을 그대로 가져야 합니다"
    );
}

#[test]
fn persisted_duplicate_ip_rejects_the_whole_lease_file() {
    let dir = ScratchDir::new();
    let path = dir.join("duplicate-lease.txt");
    let expiry = unix_now() + 3_600;
    let first = format!("{LEASE_HEADER}mac:aabbccddee01 aabbccddee01 192.168.1.100 {expiry}\n");
    std::fs::write(&path, &first).unwrap();
    assert_eq!(
        load_leases(path.clone()).0.len(),
        1,
        "첫 줄은 유효한 임대여야 한다"
    );

    let duplicate = format!("{first}mac:aabbccddee02 aabbccddee02 192.168.1.100 {expiry}\n");
    std::fs::write(&path, duplicate).unwrap();
    assert!(load_leases(path.clone()).0.is_empty());
}

#[test]
/// A line says what one client holds now, replacing what earlier lines said. An append cut short
/// leaves a last line without its newline, whose client was not answered; a hostname can be any
/// text, so the cut can fall inside a character.
fn the_lease_file_replays_its_lines_in_order() {
    let dir = ScratchDir::new();
    let path = dir.join("lease-replay.txt");
    let expiry = unix_now() + 3_600;
    let lease = |client: u8, host: u8| {
        format!("mac:aabbccddee0{client} aabbccddee0{client} 192.168.1.{host} {expiry}\n")
    };
    let text = [
        lease(1, 100),
        lease(1, 101),
        lease(2, 100),
        lease(3, 102),
        "mac:aabbccddee03\n".into(),
        lease(4, 102),
    ]
    .concat();
    let cut = format!("mac:aabbccddee05 aabbccddee05 192.168.1.103 {expiry} hostname=프린터");
    let mut file = format!("{LEASE_HEADER}{text}").into_bytes();
    file.extend_from_slice(&cut.as_bytes()[..cut.len() - 1]);
    std::fs::write(&path, file).unwrap();
    let mut held: Vec<(u8, u8)> = load_leases(path.clone())
        .0
        .into_iter()
        .map(|(identity, lease)| {
            let client = identity.hardware().unwrap()[5];
            (client, Ipv4Addr::from(lease.ip).octets()[3])
        })
        .collect();
    held.sort_unstable();
    assert_eq!(held, [(1, 101), (2, 100), (4, 102)]);
}

#[test]
/// The file keeps wall-clock time, which outlives a restart; the pool counts uptime, which setting
/// the wall clock does not move.
fn lease_times_are_wall_clock_on_disk_and_uptime_in_memory() {
    let dir = ScratchDir::new();
    let path = dir.join("lease-clock.txt");
    let mut c = cfg();
    c.lease_file = Some(path.clone());
    let near = |at: u64, of: u64| (of - 5..=of + 5).contains(&at);
    let mut pool = LeasePool::new(&c);
    assert!(pool.commit(&identity_for(1), mac_for(1), u32::from(c.range_start), None));
    pool.save();
    let text = std::fs::read_to_string(&path).unwrap();
    let written: u64 = text
        .lines()
        .nth(1)
        .unwrap()
        .split(' ')
        .nth(3)
        .unwrap()
        .parse()
        .unwrap();
    assert!(
        near(written, unix_now() + u64::from(c.lease_secs)),
        "파일에는 벽시계 시각으로 써야 합니다: {written}"
    );

    let wall = unix_now() + 600;
    std::fs::write(
        &path,
        format!("{LEASE_HEADER}mac:aabbccddee01 aabbccddee01 192.168.1.100 {wall}\n"),
    )
    .unwrap();
    let loaded = load_leases(path.clone()).0;
    let held = loaded[&ClientIdentity::Hardware([0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x01])].expiry;
    assert!(
        near(held, uptime().as_secs() + 600),
        "읽은 만료는 부팅 이후 시간으로 바꿔야 합니다: {held}"
    );
}

#[test]
/// Options a later release adds, and tokens no release writes.
fn lease_and_static_lines_skip_options_they_do_not_know() {
    let dir = ScratchDir::new();
    let path = dir.join("line-options.txt");
    let expiry = unix_now() + 3_600;
    let leases = |options: &str| {
        let line = format!("mac:aabbccddee01 aabbccddee01 192.168.1.100 {expiry}{options}");
        std::fs::write(&path, format!("{LEASE_HEADER}{line}\n")).unwrap();
        let leases = load_leases(path.clone()).0;
        leases
            .into_values()
            .map(|lease| lease.hostname)
            .collect::<Vec<_>>()
    };
    let assignments = |options: &str| {
        let line = format!("mac:aabbccddee01 192.168.1.50{options}");
        std::fs::write(&path, format!("{RESERVATION_HEADER}{line}\n")).unwrap();
        let read = read_reservations(&path);
        read.map(|read| {
            read.into_values()
                .map(|(_, hostname)| hostname)
                .collect::<Vec<_>>()
        })
    };
    let tv = Some("tv".to_string());
    assert_eq!(leases(" later=1 hostname=tv later=2"), [tv.clone()]);
    assert_eq!(leases(" later=1"), [None]);
    assert_eq!(assignments(" later=1 hostname=tv"), Ok(vec![tv]));
    assert_eq!(assignments(" later=1"), Ok(vec![None]));
    for malformed in [
        " tv",
        " hostname=tv hostname=tv",
        " hostname=",
        " hostname=a\u{1}",
    ] {
        assert!(leases(malformed).is_empty(), "{malformed}");
        assert!(assignments(malformed).is_err(), "{malformed}");
    }
}

#[test]
fn reservation_persistence_roundtrip() {
    let dir = ScratchDir::new();
    let path = dir.join("static.txt");
    let mut c = cfg();
    c.static_file = Some(path.clone());
    let identity = ClientIdentity::from_text("id:deadbeef0001").unwrap();
    let ip = u32::from(Ipv4Addr::new(192, 168, 1, 250));
    {
        let mut pool = LeasePool::new(&c);
        pool.add_reservation(identity.clone(), ip, Some("nas".into()))
            .unwrap()
            .write()
            .unwrap();
        assert_eq!(pool.reservations().len(), 1);
    }
    let pool2 = LeasePool::new(&c);
    let r = pool2.reservations();
    assert_eq!(r.len(), 1);
    assert_eq!(r[0].identity, identity);
    assert_eq!(r[0].ip, Ipv4Addr::new(192, 168, 1, 250));
    assert_eq!(r[0].hostname.as_deref(), Some("nas"));

    {
        let mut pool = LeasePool::new(&c);
        let removed = pool.remove_reservation(&identity).unwrap().unwrap();
        removed.write().unwrap();
        assert!(matches!(pool.remove_reservation(&identity), Ok(None)));
    }
    assert!(LeasePool::new(&c).reservations().is_empty());

    let operator_text = "deadbeef0001 192.168.1.250 nas\n";
    std::fs::write(&path, operator_text).unwrap();
    assert!(read_reservations(&path).is_err());
    assert!(LeasePool::new(&c).reservations().is_empty());
    assert_eq!(std::fs::read_to_string(&path).unwrap(), operator_text);
}

#[test]
fn the_static_file_lists_assignments_by_address() {
    let reservations: HashMap<ClientIdentity, (u32, Option<String>)> = (0..32)
        .map(|index: u8| {
            let ip = Ipv4Addr::new(192, 168, 1, 200 - index);
            (identity_for(usize::from(index)), (u32::from(ip), None))
        })
        .collect();
    let addresses: Vec<Ipv4Addr> = reservation_file_text(&reservations)
        .lines()
        .skip(1)
        .map(|line| line.split(' ').nth(1).unwrap().parse().unwrap())
        .collect();
    assert_eq!(addresses.len(), 32);
    assert!(
        addresses.windows(2).all(|pair| pair[0] < pair[1]),
        "저장할 때마다 파일의 줄 순서가 바뀌면 안 됩니다"
    );
}

#[test]
/// Saves are written after the pool lock is released, so an older one can reach the file last.
fn an_older_reservation_save_does_not_undo_a_newer_one() {
    let dir = ScratchDir::new();
    let path = dir.join("static-order.txt");
    let mut c = cfg();
    c.static_file = Some(path.clone());
    let identity = ClientIdentity::from_text("id:deadbeef0002").unwrap();
    let ip = u32::from(Ipv4Addr::new(192, 168, 1, 251));

    let mut pool = LeasePool::new(&c);
    let added = pool.add_reservation(identity.clone(), ip, None).unwrap();
    let removed = pool.remove_reservation(&identity).unwrap().unwrap();
    removed.write().unwrap();
    added.write().unwrap();
    assert!(
        LeasePool::new(&c).reservations().is_empty(),
        "늦게 도착한 이전 저장이 삭제를 되돌렸습니다"
    );
}

#[test]
/// A static assignment's name is one DNS label, which its lease answers to under the local domain.
/// A lease keeps the name its client sent.
fn a_static_assignment_takes_a_name_of_one_label() {
    let dir = ScratchDir::new();
    let path = dir.join("label.txt");
    let ip = u32::from(Ipv4Addr::new(192, 168, 1, 50));
    let longest = "a".repeat(63);
    let longer = "a".repeat(64);
    for (name, taken) in [
        ("printer", true),
        (longest.as_str(), true),
        ("printer.office", false),
        (longer.as_str(), false),
    ] {
        let line = format!("mac:aabbccddee01 192.168.1.50 hostname={name}");
        std::fs::write(&path, format!("{RESERVATION_HEADER}{line}\n")).unwrap();
        assert_eq!(read_reservations(&path).is_ok(), taken, "파일: {name}");
        let added = LeasePool::new(&cfg()).add_reservation(identity_for(1), ip, Some(name.into()));
        assert_eq!(added.is_ok(), taken, "API: {name}");
    }

    let line = format!(
        "mac:aabbccddee01 aabbccddee01 192.168.1.100 {} hostname=laptop.home",
        unix_now() + 3_600
    );
    std::fs::write(&path, format!("{LEASE_HEADER}{line}\n")).unwrap();
    let names: Vec<_> = load_leases(path.clone())
        .0
        .into_values()
        .map(|lease| lease.hostname)
        .collect();
    assert_eq!(names, [Some("laptop.home".to_string())]);
}
