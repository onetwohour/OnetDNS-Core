use super::*;
use std::net::Ipv4Addr;

use onetdns_core::memory::Budget;
use onetdns_proto::Name as ApName;

fn soa_with_serial(soa: &ApRecord, serial: u32) -> ApRecord {
    let mut r = soa.clone();
    if let ApRData::Soa(s) = &mut r.rdata {
        s.serial = serial;
    }
    r
}

/// The records of a zone with eight hosts besides `extra`, closing SOA left out.
fn zone(serial: u32, refresh: u32, exchange: &str, extra: &str) -> Vec<ApRecord> {
    let hosts: String = (1..=8)
        .map(|host| format!("h{host} IN A 192.0.2.{host}\n"))
        .collect();
    let text = format!(
        "$ORIGIN soa.test.\n@ IN SOA ns admin {serial} {refresh} 60 86400 60\n@ IN NS ns\nns IN A 192.0.2.1\n@ IN MX 10 {exchange}\n{hosts}{extra}"
    );
    let mut records = onetdns_authority::parse_zone(&text, "soa.test")
        .unwrap()
        .axfr_records();
    records.pop();
    records
}

#[test]
/// RFC 1995: each change goes out between the SOA it started from and the one it ended at, and
/// a name that only changed case is no change.
fn a_change_goes_out_between_the_soa_records_it_had() {
    let old = zone(1, 300, "Mail", "");
    let new = zone(2, 600, "mail", "added IN A 198.51.100.1\n");
    let mut journal = ZoneJournal::default();
    journal.record(&old, &new);
    let ixfr: Vec<ApRecord> = journal.ixfr_records(1, new[0].clone()).unwrap().collect();
    assert_eq!(
        (&ixfr[1], &ixfr[2]),
        (&old[0], &new[0]),
        "변경은 그 당시의 SOA 두 개 사이에 놓입니다"
    );
    assert_eq!(
        ixfr.len(),
        5,
        "대소문자만 바뀐 MX 이름은 변경이 아닙니다: {ixfr:?}"
    );
}

#[test]
/// A secondary at a serial that now names another version cannot be led anywhere from it.
fn a_change_that_keeps_the_serial_drops_the_journal() {
    let mut journal = ZoneJournal::default();
    journal.record(&zone(1, 300, "mail", ""), &zone(2, 300, "mail", ""));
    let soa = &zone(2, 300, "mail", "")[0];
    assert!(
        journal.ixfr_records(1, soa.clone()).is_some(),
        "SOA 만 바뀐 변경도 IXFR 로 보낼 수 있습니다"
    );
    journal.record(
        &zone(2, 300, "mail", ""),
        &zone(2, 300, "mail", "late IN A 198.51.100.2\n"),
    );
    assert!(journal.ixfr_records(1, soa.clone()).is_none());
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
        let mut new = old.clone();
        new[0] = soa_with_serial(&old[0], serial);
        journal.record(&old, &new);
        old = new;
    }
    assert_eq!(journal.deltas.len(), 4);
    let answer = journal.ixfr_records(1, old[0].clone()).unwrap();
    assert_eq!(answer.count(), 4, "한 바퀴 전의 변경부터 보냈습니다");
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
    let mut old_records = old.axfr_records();
    let mut new_records = new.axfr_records();
    old_records.pop();
    new_records.pop();

    let mut journal = ZoneJournal::default();
    journal.record(&old_records, &new_records);
    assert!(
        journal.deltas.is_empty(),
        "AXFR보다 큰 증분은 메모리에 보존하지 않습니다"
    );
}

fn growing(hosts: usize, versions: u32) -> Vec<Vec<ApRecord>> {
    let mut current = zone(1, 300, "mail", "");
    current.extend((0..hosts).map(|host| {
        ApRecord::new(
            ApName::from_str(&format!("old-{host}.soa.test")).unwrap(),
            60,
            ApRData::A(Ipv4Addr::new(203, 0, 113, 1)),
        )
    }));
    let mut all = vec![current.clone()];
    for serial in 2..=versions {
        current[0] = soa_with_serial(&current[0], serial);
        current.push(ApRecord::new(
            ApName::from_str(&format!("new-{serial}.soa.test")).unwrap(),
            60,
            ApRData::A(Ipv4Addr::new(198, 51, 100, 1)),
        ));
        all.push(current.clone());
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
        let full = wire_bytes(newest) + wire_bytes(&newest[..1]);
        let oldest = journal.deltas.front().unwrap().from;
        let answer: Vec<ApRecord> = journal
            .ixfr_records(oldest, newest[0].clone())
            .unwrap()
            .collect();
        assert!(
            wire_bytes(&answer) < full,
            "전체 전송({full})보다 작지 않은 답을 남겨 두었습니다: {}",
            wire_bytes(&answer)
        );
    }
    let newest = versions.last().unwrap();
    assert!(
        journal.ixfr_records(1, newest[0].clone()).is_none(),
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
    let newest = &versions.last().unwrap()[0];
    let answer = journal.ixfr_records(1, newest.clone()).unwrap();
    assert_eq!(
        answer.count(),
        2 + 100 * 3,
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
        journal.deltas.iter().map(|delta| delta.wire_bytes).sum()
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
    let newest = versions[3][0].clone();
    assert!(journal.ixfr_records(1, newest.clone()).is_none());
    assert!(journal.ixfr_records(3, newest).is_some());
    assert!(
        journal.ixfr_records(3, versions[4][0].clone()).is_none(),
        "저널이 이르지 못한 serial 로는 답하지 않습니다"
    );
}
