use super::*;
use std::net::Ipv4Addr;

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
    let ixfr = journal.ixfr_records(1, &new[0]).unwrap();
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
        journal.ixfr_records(1, soa).is_some(),
        "SOA 만 바뀐 변경도 IXFR 로 보낼 수 있습니다"
    );
    journal.record(
        &zone(2, 300, "mail", ""),
        &zone(2, 300, "mail", "late IN A 198.51.100.2\n"),
    );
    assert!(journal.ixfr_records(1, soa).is_none());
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

#[test]
fn ixfr_journal_retention_is_bounded_by_current_zone_size() {
    let zone = onetdns_authority::parse_zone(
        "$ORIGIN bounded.test.\n@ IN SOA ns admin 1 300 60 86400 60\n@ IN NS ns\nns IN A 192.0.2.1\nseed IN A 192.0.2.2\n",
        "bounded.test",
    )
    .unwrap();
    let mut current = zone.axfr_records();
    current.pop();
    let mut journal = ZoneJournal::default();
    for serial in 2..=65 {
        let old = current.clone();
        current[0] = soa_with_serial(&current[0], serial);
        current.push(ApRecord::new(
            ApName::from_str(&format!("added-{serial}.bounded.test")).unwrap(),
            60,
            ApRData::A(Ipv4Addr::new(198, 51, 100, serial as u8)),
        ));
        journal.record(&old, &current);
    }
    assert!(
        journal.deltas.len() < ZoneJournal::MAX,
        "작은 zone의 저널이 고정 개수 상한까지 비대해지지 않습니다"
    );
    let oldest = journal.deltas.front().unwrap().from;
    assert!(journal.path_from(oldest, 65).is_some());
}
