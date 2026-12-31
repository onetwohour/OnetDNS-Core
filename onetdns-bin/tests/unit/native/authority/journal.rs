use super::*;
use std::net::Ipv4Addr;

use onetdns_core::memory::Budget;
use onetdns_proto::{walk, Name as ApName, RData, Record as ApRecord};

fn read(records: &[u8]) -> Vec<ApRecord> {
    let read = |record: walk::WireRecord| {
        let owner = ApName::from_uncompressed_wire(record.owner).unwrap();
        let rdata = RData::from_uncompressed_wire(record.rtype, record.rdata).unwrap();
        ApRecord::new(owner, record.ttl, rdata)
    };
    walk::records(records).map(read).collect()
}

fn next_version(zone: &Zone, serial: u32, added: &[ApRecord]) -> Zone {
    let records = zone.all_records().map(|mut record| {
        if let RData::Soa(soa) = &mut record.rdata {
            soa.serial = serial;
        }
        record
    });
    Zone::from_records(records.chain(added.iter().cloned()).collect()).unwrap()
}

fn zone(serial: u32, refresh: u32, exchange: &str, extra: &str) -> Zone {
    let hosts: String = (1..=8)
        .map(|host| format!("h{host} IN A 192.0.2.{host}\n"))
        .collect();
    let text = format!(
        "$ORIGIN soa.test.\n@ IN SOA ns admin {serial} {refresh} 60 86400 60\n@ IN NS ns\nns IN A 192.0.2.1\n@ IN MX 10 {exchange}\n{hosts}{extra}"
    );
    onetdns_authority::parse_zone(&text, "soa.test").unwrap()
}

#[test]
fn a_change_goes_out_between_the_soa_records_it_had() {
    let old = zone(1, 300, "Mail", "");
    let new = zone(2, 600, "mail", "added IN A 198.51.100.1\n");
    let mut journal = ZoneJournal::default();
    journal.record(&old, &new);
    let changes = journal.changes_since(1, &new).unwrap();
    let [change] = &changes[..] else {
        panic!("변경이 {}개입니다", changes.len());
    };
    let ixfr = read(change);
    assert_eq!(
        (&ixfr[0], &ixfr[1]),
        (&old.soa_record(), &new.soa_record()),
        "변경은 그 당시의 SOA 두 개 사이에 놓입니다"
    );
    assert_eq!(
        ixfr.len(),
        3,
        "대소문자만 바뀐 MX 이름은 변경이 아닙니다: {ixfr:?}"
    );
}

#[test]
fn a_change_that_keeps_the_serial_drops_the_journal() {
    let mut journal = ZoneJournal::default();
    journal.record(&zone(1, 300, "mail", ""), &zone(2, 300, "mail", ""));
    let served = zone(2, 300, "mail", "");
    assert!(
        journal.changes_since(1, &served).is_some(),
        "SOA 만 바뀐 변경도 IXFR 로 보낼 수 있습니다"
    );
    journal.record(
        &zone(2, 300, "mail", ""),
        &zone(2, 300, "mail", "late IN A 198.51.100.2\n"),
    );
    assert!(journal.changes_since(1, &served).is_none());
}

#[test]
fn a_change_to_an_older_serial_drops_the_journal() {
    let [first, second] = [1, 2].map(|serial| zone(serial, 300, "mail", ""));
    let mut journal = ZoneJournal::default();
    journal.record(&first, &second);
    journal.record(&second, &first);
    assert!(journal.deltas.is_empty());
}

#[test]
fn of_two_changes_from_one_serial_the_newer_answers() {
    let mut journal = ZoneJournal::default();
    let mut old = growing(100, 1).remove(0);
    for serial in [1 << 31, u32::MAX, 1, 2] {
        let new = next_version(&old, serial, &[]);
        journal.record(&old, &new);
        old = new;
    }
    assert_eq!(journal.deltas.len(), 4);
    let answer = journal.changes_since(1, &old).unwrap();
    assert_eq!(answer.len(), 1, "한 바퀴 전의 변경부터 보냈습니다");
}

#[test]
fn ixfr_journal_does_not_retain_deltas_larger_than_axfr() {
    let old = onetdns_authority::parse_zone(
        "$ORIGIN budget.test.\n@ IN SOA ns admin 1 300 60 86400 60\n@ IN NS ns\nns IN A 192.0.2.1\na IN A 192.0.2.10\nb IN A 192.0.2.11\nc IN A 192.0.2.12\nd IN A 192.0.2.13\n",
        "budget.test",
    )
    .unwrap();
    let new = onetdns_authority::parse_zone(
        "$ORIGIN budget.test.\n@ IN SOA ns admin 2 300 60 86400 60\n@ IN NS ns\nns IN A 192.0.2.1\nw IN A 198.51.100.10\nx IN A 198.51.100.11\ny IN A 198.51.100.12\nz IN A 198.51.100.13\n",
        "budget.test",
    )
    .unwrap();

    let mut journal = ZoneJournal::default();
    journal.record(&old, &new);
    assert!(
        journal.deltas.is_empty(),
        "AXFR보다 큰 증분은 메모리에 보존하지 않습니다"
    );
}

fn growing(hosts: usize, versions: u32) -> Vec<Zone> {
    let host = |name: String, address: [u8; 4]| {
        let owner = ApName::from_str(&format!("{name}.soa.test")).unwrap();
        ApRecord::new(owner, 60, RData::A(Ipv4Addr::from(address)))
    };
    let hosts: Vec<ApRecord> = (0..hosts)
        .map(|at| host(format!("old-{at}"), [203, 0, 113, 1]))
        .collect();
    let mut all = vec![next_version(&zone(1, 300, "mail", ""), 1, &hosts)];
    for serial in 2..=versions {
        let added = host(format!("new-{serial}"), [198, 51, 100, 1]);
        all.push(next_version(all.last().unwrap(), serial, &[added]));
    }
    all
}

#[test]
fn the_oldest_changes_go_once_together_they_are_no_smaller_than_the_zone() {
    let versions = growing(0, 65);
    let mut journal = ZoneJournal::default();
    for pair in versions.windows(2) {
        journal.record(&pair[0], &pair[1]);
        let newest = &pair[1];
        let full: usize = newest.axfr().map(|record| record.wire_bytes()).sum();
        let oldest = journal.deltas.front().unwrap().from;
        let changes = journal.changes_since(oldest, newest).unwrap();
        let changes: usize = changes.iter().map(|change| change.len()).sum();
        let answer = changes + 2 * newest.wire_soa().unwrap().wire_bytes();
        assert!(
            answer < full,
            "전체 전송({full})보다 작지 않은 답을 남겨 두었습니다: {answer}"
        );
    }
    let newest = versions.last().unwrap();
    assert!(
        journal.changes_since(1, newest).is_none(),
        "지운 변경에서 시작하는 답은 없습니다"
    );
}

#[test]
fn many_small_changes_to_a_large_zone_are_all_kept() {
    let versions = growing(1_000, 101);
    let mut journal = ZoneJournal::default();
    for pair in versions.windows(2) {
        journal.record(&pair[0], &pair[1]);
    }
    let answer = journal.changes_since(1, versions.last().unwrap()).unwrap();
    assert_eq!(
        answer
            .iter()
            .map(|change| read(change).len())
            .sum::<usize>(),
        100 * 3,
        "변경 100개가 저마다 SOA 두 개와 더한 레코드 하나로 나가야 합니다"
    );
}

#[test]
fn the_oldest_changes_make_room_for_new_ones_and_give_back_what_they_held() {
    let versions = growing(1_000, 7);
    let mut journal = ZoneJournal::default();
    journal.record(&versions[0], &versions[1]);
    let one = journal.share.held();
    journal.clear();
    assert_eq!(journal.share.held(), 0, "지운 변경이 몫을 계속 쥡니다");
    journal.share = Share::new(Arc::new(Budget::new(one * 7 / 2)));

    for pair in versions.windows(2) {
        journal.record(&pair[0], &pair[1]);
    }
    let kept: Vec<u32> = journal.deltas.iter().map(|delta| delta.from).collect();
    assert_eq!(kept, [4, 5, 6], "자리가 모자라면 오래된 변경부터 버립니다");
    assert_eq!(
        journal.wire_bytes,
        journal.deltas.iter().map(|delta| delta.records.len()).sum()
    );

    journal.share.resize(0, one / 2);
    journal.clear();
    journal.record(&versions[0], &versions[1]);
    assert_eq!(
        journal.deltas.len(),
        1,
        "비운 저널은 다시 변경을 담을 수 있어야 합니다"
    );
}

#[test]
fn a_change_that_does_not_start_where_the_last_ended_starts_the_journal_over() {
    let versions = growing(100, 5);
    let mut journal = ZoneJournal::default();
    journal.record(&versions[0], &versions[1]);
    journal.record(&versions[2], &versions[3]);
    assert!(journal.changes_since(1, &versions[3]).is_none());
    assert!(journal.changes_since(3, &versions[3]).is_some());
    assert!(
        journal.changes_since(3, &versions[4]).is_none(),
        "저널이 이르지 못한 serial 로는 답하지 않습니다"
    );
}
