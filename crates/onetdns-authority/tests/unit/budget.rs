use super::*;
use onetdns_core::test_alloc::{kept, peak};
use onetdns_proto::{Name, RData};

use crate::testing::{n, zone};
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
    let paid: usize = build().zones().map(|zone| zone.share.held()).sum();
    assert!(
        held <= paid && paid <= held + held / 4,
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
                assert_eq!(budget.used(), zone.share.held());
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

#[test]
fn transfer_messages_are_paid_for_by_the_zone_that_keeps_them() {
    let records = zone().axfr_records();
    let built = |limit: usize| {
        let budget = Arc::new(Budget::new(limit));
        let zone = Zone::from_transfer(paid(&records, &budget).unwrap()).unwrap();
        (zone, budget)
    };
    let (zone, budget) = built(1 << 20);
    let alone = budget.used();
    let clone = zone.clone();
    let messages = zone.axfr_wire_templates().unwrap();
    let bytes: usize = messages.iter().map(|m| m.len() + size_of_val(m)).sum();
    assert_eq!(budget.used(), alone + bytes);
    drop(zone);
    assert!(clone.axfr_wire_templates().is_some());
    assert_eq!(budget.used(), alone + bytes);
    drop(clone);
    assert_eq!(budget.used(), 0);

    let records = mixed(600);
    let limit = 1 << 24;
    let budget = Arc::new(Budget::new(limit));
    let zone = || Zone::from_transfer(paid(&records, &budget).unwrap()).unwrap();
    let whole = zone();
    let messages = whole.axfr_wire_templates().unwrap();
    assert!(messages.len() > 1);
    let bytes: usize = messages.iter().map(|m| m.len() + size_of_val(m)).sum();
    drop(whole);

    let zone = zone();
    let other = Share::new(budget.clone());
    assert!(zone.share.resize(0, limit / 2 - budget.used()));
    assert!(other.resize(0, budget.unused() - bytes + 1));
    let before = budget.used();
    assert!(
        zone.axfr_wire_templates().is_none(),
        "예산 밖에서 전송 메시지를 만들었습니다"
    );
    assert_eq!(budget.used(), before);
}
