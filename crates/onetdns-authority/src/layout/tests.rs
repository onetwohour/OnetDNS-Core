use super::*;
use std::time::Instant;

use crate::parse::parse_zone;
use crate::testing::{n, zone};

/// A larger layout costs memory and cache efficiency for every zone.
#[test]
#[cfg(target_pointer_width = "64")]
fn authoritative_storage_layout_stays_compact() {
    assert_eq!(std::mem::size_of::<StoredRecord>(), 8);
    assert_eq!(std::mem::size_of::<RecordRange>(), 8);
    assert_eq!(std::mem::size_of::<OwnerSlot>(), 12);
}

#[test]
/// Over-limit TTLs are clamped, and other types must report their type without reading the
/// arena.
fn stored_record_packs_tag_and_value_without_losing_either() {
    let mut aaaa = Vec::new();
    let mut other = Vec::new();
    let owner = Name::from_str("h.bench.test.").unwrap();

    let a = StoredRecord::from_record(
        Record::new(owner.clone(), 3600, RData::A(Ipv4Addr::new(192, 0, 2, 7))),
        &mut aaaa,
        &mut other,
    )
    .unwrap();
    assert_eq!(a.rtype(), RecordType::A);
    assert_eq!(a.ttl(), 3600);
    assert_eq!(
        a.materialize(&owner, &aaaa, &other).unwrap().rdata,
        RData::A(Ipv4Addr::new(192, 0, 2, 7))
    );

    let clamped = StoredRecord::from_record(
        Record::new(owner.clone(), u32::MAX, RData::A(Ipv4Addr::LOCALHOST)),
        &mut aaaa,
        &mut other,
    )
    .unwrap();
    assert_eq!(clamped.ttl(), STORED_TTL_MAX, "상한을 넘는 TTL은 깎는다");
    assert_eq!(clamped.rtype(), RecordType::A);

    let ns = StoredRecord::from_record(
        Record::new(owner.clone(), 300, RData::Ns(owner.clone())),
        &mut aaaa,
        &mut other,
    )
    .unwrap();
    assert_eq!(ns.rtype(), RecordType::NS, "아레나 없이 타입이 나와야 한다");
    assert_eq!(
        ns.full(&other).unwrap().ttl,
        300,
        "TTL은 아레나가 가지고 있다"
    );
    assert!(a.full(&other).is_none(), "압축 변형은 온전한 레코드가 없다");
}

#[test]
/// An RRset slice must not include neighboring types.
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
/// Measures two filtering passes against one pass over the type slice.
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
                    .fold(0u32, |sum, record| sum.wrapping_add(record.payload));
                black_box((count, checksum));
            }
            started.elapsed()
        };
        let run_new = || {
            let started = Instant::now();
            for _ in 0..ITERATIONS {
                let rrset = stored_rrset(black_box(records), RecordType::A);
                let checksum = rrset
                    .iter()
                    .fold(0u32, |sum, record| sum.wrapping_add(record.payload));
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

/// The hash seed must be cloned too.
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

/// A collision would serve another name's answer.
#[test]
fn binary_owner_names_do_not_collide_through_lossy_utf8() {
    let first = Name::from_labels(vec![vec![0xff], b"example".to_vec(), b"com".to_vec()]).unwrap();
    let second = Name::from_labels(vec![vec![0xfe], b"example".to_vec(), b"com".to_vec()]).unwrap();
    assert_eq!(first.to_ascii_lower(), second.to_ascii_lower());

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
