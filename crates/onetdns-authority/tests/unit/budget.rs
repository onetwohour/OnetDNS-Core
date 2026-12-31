use super::*;
use std::sync::Arc;

use onetdns_core::memory::Budget;
use onetdns_core::test_alloc::{kept, peak};
use onetdns_proto::{Name, RData, RecordType};

use crate::testing::n;
use crate::{parse_records, Zone, ZoneStore};

fn mixed(hosts: usize) -> Vec<Record> {
    let mut text = String::from(
        "$ORIGIN pay.test.\n@ 60 SOA ns h 1 60 60 60 60\n@ 60 NS ns\n*.wild 60 TXT \"any\"\n",
    );
    for host in 0..hosts {
        text.push_str(&format!(
            "h{host} 60 A 192.0.2.1\nh{host} 60 AAAA 2001:db8::{host:x}\ndeep.a{host} 60 TXT \"{}\"\nh{host} 60 NSEC h{} A\n",
            "t".repeat(host % 200),
            host + 1
        ));
    }
    parse_records(&text, "pay.test").unwrap().into_records()
}

fn paid(records: &[Record], budget: &Arc<Budget>) -> Result<Records, String> {
    let mut paid = Records::new(Share::new(budget.clone()));
    paid.extend(records.iter().cloned())?;
    Ok(paid)
}

#[test]
fn records_that_expand_in_memory_stop_at_the_budget() {
    let budget = Arc::new(Budget::new(1 << 20));
    let mut records = Records::new(Share::new(budget.clone()));
    let strings = Record::new(Name::root(), 60, RData::Txt(vec![Vec::new(); 1000]));
    let refused = std::iter::repeat_with(|| records.push(strings.clone()))
        .take(1 << 20)
        .find_map(Result::err)
        .expect("예산을 넘는 레코드를 모두 받았습니다");
    assert!(refused.contains("memory"), "{refused}");
    assert!(budget.used() <= budget.limit());
    assert!(
        (records.len() + 1) * strings.footprint() + records.len() * size_of::<Record>() > 1 << 20
    );
    records.shrink_to_fit();
    assert_eq!(budget.used(), records.len() * strings.footprint());
    drop(records);
    assert_eq!(budget.used(), 0);
}

#[test]
fn records_pay_again_for_what_a_change_makes_of_them() {
    let budget = Arc::new(Budget::new(1 << 20));
    let footprint = |records: &[Record]| records.iter().map(Record::footprint).sum::<usize>();
    let records = paid(&mixed(8), &budget).unwrap();
    let spare = 5;
    let fewer = records.map(|mut records| {
        records.truncate(3);
        records.shrink_to(records.len() + spare);
        records
    });
    let fewer = fewer.unwrap();
    let held = footprint(&fewer) + spare * size_of::<Record>();
    assert_eq!((fewer.len(), budget.used()), (3, held));
    let refused = fewer.map(|_| mixed(10_000)).unwrap_err();
    assert!(refused.contains("memory"), "{refused}");
    assert_eq!(budget.used(), 0);
}

#[test]
fn an_unpacked_zone_pays_for_its_records_without_growing_into_them() {
    let records = mixed(40);
    let zone = Zone::from_records(records.clone()).unwrap();
    let proofs = |rtype| rtype == RecordType::NSEC;
    let left = records.iter().filter(|record| !proofs(record.rtype));
    let left = left.count();
    assert!(left < records.len());
    for (left_out, count) in [(proofs as fn(_) -> _, left), (|_| false, records.len())] {
        let unpacked = zone.unpack(left_out).unwrap();
        assert_eq!(unpacked.len(), count);
        assert!(!unpacked.iter().any(|record| left_out(record.rtype)));
        let held = unpacked.iter().map(Record::footprint).sum::<usize>();
        let room = unpacked.records.capacity() - unpacked.len();
        assert_eq!((unpacked.share.held(), room), (held, 0));
    }
}

#[test]
fn a_zone_pays_for_what_it_holds_and_little_more() {
    let zones: Vec<Vec<Record>> = (0..64).map(mixed).collect();
    let build = || {
        let zones = zones.iter().enumerate().map(|(at, records)| {
            let origin = n(&format!("z{at}.test"));
            let renamed = records.iter().map(|record| {
                let name = record.name.replace_suffix(2, &origin).unwrap();
                Record::new(name, record.ttl, record.rdata.clone())
            });
            Zone::from_records(renamed.collect()).unwrap()
        });
        ZoneStore::from_iter(zones)
    };
    let held = kept(build);
    let paid: usize = build().zones().map(|zone| zone._share.held()).sum();
    assert!(
        held <= paid && paid <= held + held / 20,
        "실제로 쥔 것은 {held}바이트인데 {paid}바이트를 치렀습니다"
    );
}

#[test]
fn a_zone_that_does_not_fit_is_refused_before_it_is_built_and_leaves_nothing() {
    let records = mixed(300);
    let build = |budget: &Arc<Budget>| Zone::build(paid(&records, budget)?);
    let (mut refused, mut fits) = (0, usize::MAX / 4);
    while fits - refused > 1 {
        let limit = refused + (fits - refused) / 2;
        let budget = Arc::new(Budget::new(limit));
        match build(&budget) {
            Ok(zone) => {
                assert!(budget.used() <= limit);
                assert_eq!(budget.used(), zone._share.held());
                drop(zone);
                fits = limit;
            }
            Err(error) => {
                assert!(error.contains("memory"), "{error}");
                refused = limit;
            }
        }
        assert_eq!(budget.used(), 0, "버린 영역의 몫이 남았습니다");
    }
    let budget = Arc::new(Budget::new(fits));
    let used = peak(|| build(&budget).unwrap());
    assert!(
        used <= fits,
        "{fits}바이트 예산으로 짓는 동안 {used}바이트를 썼습니다"
    );
}
