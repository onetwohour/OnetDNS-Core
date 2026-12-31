use super::*;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::time::Instant;

use crate::parse::parse_zone;
use crate::testing::{n, zone};

#[test]
#[cfg(target_pointer_width = "64")]
fn authoritative_storage_layout_stays_compact() {
    assert_eq!(std::mem::size_of::<StoredRecord>(), 8);
    assert_eq!(std::mem::size_of::<NameSlot>(), 12);
}

#[test]
fn stored_record_packs_tag_and_value_without_losing_either() {
    let owner = Name::from_str("h.bench.test.").unwrap();
    let records = [
        Record::new(owner.clone(), 3600, RData::A(Ipv4Addr::new(192, 0, 2, 7))),
        Record::new(owner.clone(), 1 << 30, RData::A(Ipv4Addr::LOCALHOST)),
        Record::new(owner.clone(), 300, RData::Ns(owner.clone())),
        Record::new(owner.clone(), 60, RData::Aaaa(Ipv6Addr::UNSPECIFIED)),
        Record::new(owner.clone(), 60, RData::Aaaa(Ipv6Addr::LOCALHOST)),
        Record::new(owner.clone(), 400, RData::Txt(vec![b"x".to_vec()])),
    ];
    let (stored, data) = stored(&records, data_bytes(&records).unwrap());
    assert_eq!(stored.len(), records.len());
    for (held, record) in stored.iter().zip(&records) {
        assert_eq!(held.rtype(), record.rtype);
        let ttl = match record.rtype {
            RecordType::A | RecordType::AAAA => record.ttl.min(STORED_TTL_MAX),
            _ => record.ttl,
        };
        let mut rdata = Vec::new();
        assert_eq!(held.read(&data), (ttl, record.on_wire(&mut rdata).rdata));
    }
    assert_eq!(data.len(), 2 * 16 + (6 + 14) + (6 + 2));
}

#[test]
fn data_fills_the_length_field_and_no_more() {
    let record = |last: usize| {
        let mut strings = vec![vec![0; 255]; 255];
        strings.push(vec![0; last]);
        [Record::new(n("txt.test"), 60, RData::Txt(strings))]
    };
    assert_eq!(data_bytes(&record(254)), Ok(6 + 65_535));
    assert!(data_bytes(&record(255)).is_err());
}

#[test]
fn owner_records_are_type_sorted_for_single_pass_rrset_writes() {
    let zone = parse_zone(
        concat!(
            "$ORIGIN order.test.\n",
            "$TTL 300\n",
            "@ IN SOA ns admin 1 300 60 3600 60\n",
            "@ IN NS ns\n",
            "ns IN A 192.0.2.53\n",
            "mixed IN TXT \"tail\"\n",
            "mixed IN AAAA 2001:db8::2\n",
            "mixed IN A 192.0.2.2\n",
            "mixed IN AAAA 2001:db8::1\n",
            "mixed IN A 192.0.2.1\n",
        ),
        "order.test",
    )
    .unwrap();
    assert_eq!(zone.names.deepest(), 1);
    let owner = n("mixed.order.test");
    let records = zone.owner(&owner).unwrap();
    let types: Vec<u16> = records.iter().map(|record| record.rtype().0).collect();
    assert!(types.windows(2).all(|pair| pair[0] <= pair[1]));
    assert_eq!(stored_rrset(records, RecordType::A).len(), 2);
    assert_eq!(stored_rrset(records, RecordType::AAAA).len(), 2);
    assert_eq!(stored_rrset(records, RecordType::TXT).len(), 1);
    assert!(stored_rrset(records, RecordType::MX).is_empty());
}

#[test]
#[ignore = "마이크로벤치: cargo test -p onetdns-authority --release bench_sorted_rrset_slice -- --ignored --nocapture"]
fn bench_sorted_rrset_slice() {
    use std::hint::black_box;

    let mut text = String::from(
        "$ORIGIN rrset.test.\n$TTL 300\n@ IN SOA ns admin 1 300 60 3600 60\n@ IN NS ns\nns IN A 192.0.2.53\n",
    );
    for index in 1..=254 {
        use std::fmt::Write as _;
        writeln!(text, "many IN A 192.0.2.{index}").unwrap();
    }
    let zone = parse_zone(&text, "rrset.test").unwrap();
    let owner = n("many.rrset.test");
    let records = zone.owner(&owner).unwrap();
    assert_eq!(records.len(), 254);

    const ITERATIONS: usize = 1_000_000;
    for round in 0..6 {
        let run_old = || {
            let started = Instant::now();
            for _ in 0..ITERATIONS {
                let records = black_box(records);
                let count = records
                    .iter()
                    .filter(|record| record.rtype() == RecordType::A)
                    .count();
                let checksum = records
                    .iter()
                    .filter(|record| record.rtype() == RecordType::A)
                    .fold(0u32, |sum, record| {
                        sum.wrapping_add(u32::from_ne_bytes(record.payload))
                    });
                black_box((count, checksum));
            }
            started.elapsed()
        };
        let run_new = || {
            let started = Instant::now();
            for _ in 0..ITERATIONS {
                let rrset = stored_rrset(black_box(records), RecordType::A);
                let checksum = rrset.iter().fold(0u32, |sum, record| {
                    sum.wrapping_add(u32::from_ne_bytes(record.payload))
                });
                black_box((rrset.len(), checksum));
            }
            started.elapsed()
        };
        let (old, new) = if round % 2 == 0 {
            (run_old(), run_new())
        } else {
            let new = run_new();
            (run_old(), new)
        };
        println!(
            "rrset-scan round={} old={:.2} ns/query new={:.2} ns/query ratio={:.2}x",
            round + 1,
            old.as_nanos() as f64 / ITERATIONS as f64,
            new.as_nanos() as f64 / ITERATIONS as f64,
            old.as_nanos() as f64 / new.as_nanos() as f64,
        );
    }
}

#[test]
fn cloned_owner_index_preserves_exact_and_missing_lookups() {
    let zone = parse_zone(
        "$ORIGIN clone.test.\n$TTL 300\n@ IN SOA ns hostmaster 1 300 60 3600 60\n@ IN NS ns\nns IN A 192.0.2.53\nhost IN A 192.0.2.1\n",
        "clone.test",
    )
    .unwrap()
    .clone();
    let exact = Name::from_str("HOST.CLONE.TEST").unwrap();
    let missing = Name::from_str("missing.clone.test").unwrap();
    assert_eq!(zone.query(&exact, RecordType::A).answers.len(), 1);
    assert_eq!(zone.query(&missing, RecordType::A).rcode, 3);
}

#[test]
fn binary_owner_names_do_not_collide() {
    let first = Name::from_labels(vec![vec![0xff], b"example".to_vec(), b"com".to_vec()]).unwrap();
    let second = Name::from_labels(vec![vec![0xfe], b"example".to_vec(), b"com".to_vec()]).unwrap();

    let mut records = zone().axfr_records();
    records.push(Record::new(
        first.clone(),
        60,
        RData::A(Ipv4Addr::new(192, 0, 2, 101)),
    ));
    records.push(Record::new(
        second.clone(),
        60,
        RData::A(Ipv4Addr::new(192, 0, 2, 102)),
    ));
    let zone = Zone::from_records(records).unwrap();

    let first_answer = zone.query(&first, RecordType::A);
    let second_answer = zone.query(&second, RecordType::A);
    assert_eq!(first_answer.answers.len(), 1);
    assert_eq!(second_answer.answers.len(), 1);
    assert!(matches!(
        first_answer.answers[0].rdata,
        RData::A(ip) if ip == Ipv4Addr::new(192, 0, 2, 101)
    ));
    assert!(matches!(
        second_answer.answers[0].rdata,
        RData::A(ip) if ip == Ipv4Addr::new(192, 0, 2, 102)
    ));
}
