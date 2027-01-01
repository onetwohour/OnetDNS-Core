use super::*;

use std::net::Ipv4Addr;

use onetdns_core::test_scratch::ScratchDir;
use onetdns_core::unix_now;

use crate::dhcp::store::LEASE_HEADER;
use crate::dhcp::testing::{cfg, identity_for, mac_for};
use crate::dhcp::LeasePool;

fn identity(last: u8) -> ClientIdentity {
    ClientIdentity::Hardware([0, 0, 0, 0, 0, last])
}

fn kept(ended: &Ended) -> Vec<u8> {
    let mut kept: Vec<u8> = ended
        .iter()
        .map(|(identity, _)| match identity {
            ClientIdentity::Hardware(mac) => mac[5],
            ClientIdentity::Opaque(_) => unreachable!(),
        })
        .collect();
    kept.sort_unstable();
    assert_eq!(kept.len(), ended.order.len());
    kept
}

#[test]
fn the_record_that_lapses_soonest_goes_first() {
    let mut ended = Ended::default();
    for (last, until) in [(1, 30), (2, 10), (3, u64::MAX)] {
        ended.note(identity(last), End { changed: 1, until });
    }
    ended.fit(2);
    assert_eq!(
        kept(&ended),
        [1, 3],
        "가장 먼저 끝날 기록부터 내줘야 합니다"
    );

    ended.note(
        identity(1),
        End {
            changed: 2,
            until: 40,
        },
    );
    assert_eq!(
        ended.get(&identity(1)),
        Some(End {
            changed: 2,
            until: 40
        })
    );
    ended.lapse(30);
    assert_eq!(
        kept(&ended),
        [1, 3],
        "다시 적은 기록은 새 끝 시각을 따라야 합니다"
    );
    assert_eq!(ended.next_lapse(), 40);
    ended.lapse(40);
    assert_eq!(kept(&ended), [3]);
    assert_eq!(ended.next_lapse(), u64::MAX);

    ended.forget(&identity(3));
    assert!(kept(&ended).is_empty());
}

#[test]
fn the_file_says_what_the_records_say() {
    let dir = onetdns_core::test_scratch::ScratchDir::new();
    let path = dir.join("ended");
    let mut ended = Ended::load(Some(path.clone()));
    let save = |ended: &mut Ended| ended.stage().unwrap().write().unwrap();
    save(&mut ended);
    let now = onetdns_core::uptime().as_secs();
    for last in 1..=6 {
        let until = now + 100 + u64::from(last);
        ended.note(identity(last), End { changed: 1, until });
    }
    save(&mut ended);
    ended.forget(&identity(6));
    ended.fit(4);
    save(&mut ended);
    let mut read: Vec<u8> = read_ended(&path)
        .unwrap()
        .unwrap()
        .into_keys()
        .map(|identity| identity.hardware().unwrap()[5])
        .collect();
    read.sort_unstable();
    assert_eq!(read, [2, 3, 4, 5], "덧붙인 줄이 메모리의 기록과 다릅니다");
    assert_eq!(kept(&ended), read);
}

#[test]
fn the_ended_lease_file_replays_its_lines_in_order() {
    let dir = ScratchDir::new();
    let path = dir.join("ended");
    let until = unix_now() + 3_600;
    let record = |client: u8, changed: u64, until: u64| {
        format!("mac:aabbccddee0{client} {changed} {until}\n")
    };
    let text = [
        record(1, 5, until),
        record(2, 6, until).replace('\n', " later=1\n"),
        "mac:aabbccddee01\n".into(),
        record(3, 7, unix_now() - 1),
        record(4, 8, until),
        record(4, 9, until),
        "mac:aabbccddee05 1".into(),
    ]
    .concat();
    std::fs::write(&path, format!("{ENDED_HEADER}{text}")).unwrap();
    let mut kept: Vec<(u8, u64)> = read_ended(&path)
        .unwrap()
        .unwrap()
        .into_iter()
        .map(|(identity, end)| (identity.hardware().unwrap()[5], end.changed))
        .collect();
    kept.sort_unstable();
    assert_eq!(
        kept,
        [(2, 6), (4, 9)],
        "지운 기록, 끝난 기록, 끊긴 줄은 읽지 않고 같은 단말은 마지막 줄을 따라야 합니다"
    );

    for malformed in [
        "mac:aabbccddee01 5\n".to_string(),
        format!("mac:aabbccddee01 5 {until} hostname\n"),
        format!("printer 5 {until}\n"),
    ] {
        std::fs::write(&path, format!("{ENDED_HEADER}{malformed}")).unwrap();
        assert!(
            read_ended(&path).is_err(),
            "어긋난 줄을 읽었습니다: {malformed}"
        );
    }
    assert!(read_ended(&dir.join("missing")).unwrap().is_none());
}

#[test]
fn of_a_lease_and_a_record_saved_apart_the_later_stays() {
    let dir = ScratchDir::new();
    let path = dir.join("leases");
    let mut c = cfg();
    c.lease_file = Some(path.clone());
    let expiry = unix_now() + 3_600;
    let lease = |client: u8, changed: &str| {
        format!(
            "mac:aabbccddee0{client} aabbccddee0{client} 192.168.1.10{client} {expiry}{changed}\n"
        )
    };
    let leases = [
        lease(0, " changed=5"),
        lease(1, " changed=20"),
        lease(2, ""),
    ]
    .concat();
    let records: String = (0..3)
        .map(|client| format!("mac:aabbccddee0{client} 10 {expiry}\n"))
        .collect();
    let save_apart = || {
        std::fs::write(&path, format!("{LEASE_HEADER}{leases}")).unwrap();
        std::fs::write(ended_file(&path), format!("{ENDED_HEADER}{records}")).unwrap();
    };

    save_apart();
    let mut pool = LeasePool::new(&c);
    later_stays(&mut pool, "기동");
    pool.lend_lease_file();
    save_apart();
    assert!(pool.take_lease_file());
    later_stays(&mut pool, "인계");
}

fn later_stays(pool: &mut LeasePool, when: &str) {
    let mut held = |client: u8| {
        let identity = ClientIdentity::Hardware([0xaa, 0xbb, 0xcc, 0xdd, 0xee, client]);
        pool.holds_lease(
            &identity,
            u32::from(Ipv4Addr::new(192, 168, 1, 100 + client)),
        )
    };
    assert!(!held(0), "{when}: 기록보다 먼저 바뀐 임대가 남았습니다");
    assert!(held(1), "{when}: 기록 뒤에 준 임대를 버렸습니다");
    assert!(
        held(2),
        "{when}: 변경 시각이 없는 임대는 기록보다 나중일 수 있으므로 남아야 합니다"
    );
    let records: Vec<u8> = pool
        .peer_snapshot()
        .into_iter()
        .filter(|binding| binding.held.is_none())
        .map(|binding| binding.identity.hardware().unwrap()[5])
        .collect();
    assert_eq!(records, [0], "{when}: 임대가 앞선 기록이 남았습니다");
}

#[test]
fn an_ended_lease_file_it_cannot_read_holds_back_no_client() {
    let dir = ScratchDir::new();
    let path = dir.join("leases");
    let mut c = cfg();
    c.lease_file = Some(path.clone());
    std::fs::write(ended_file(&path), "not records\n").unwrap();
    let mut pool = LeasePool::new(&c);
    assert!(pool.take_lease_file());
    assert!(pool.commit(&identity_for(1), mac_for(1), u32::from(c.range_start), None));
    assert_eq!(
        read_ended(&ended_file(&path))
            .unwrap()
            .map(|records| records.len()),
        Some(0),
        "읽지 못한 기록 파일을 첫 저장이 새로 써야 합니다"
    );
}
