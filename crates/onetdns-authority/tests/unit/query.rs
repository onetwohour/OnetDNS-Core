use super::*;
use std::net::Ipv4Addr;

use crate::parse::parse_zone;
use crate::testing::{n, zone};
use crate::ZoneStore;

#[test]
fn root_zone_refers_below_tld_delegation() {
    let root_text = "$TTL 3600\n. IN SOA ns.root. host.root. 1 3600 900 604800 3600\n. IN NS ns.root.\nns.root. IN A 127.0.1.1\ntest. IN NS ns.test.\nns.test. IN A 127.0.2.1\n";
    let zone = parse_zone(root_text, ".").unwrap();
    let store = ZoneStore::from_iter([zone]);
    let r = store.query(&n("a00.z0007.test"), RecordType::A).unwrap();
    assert_eq!(r.rcode, 0, "위임 아래 이름은 SERVFAIL이 아니라 리퍼럴");
    assert!(!r.authoritative, "리퍼럴 AA=0");
    assert!(
        r.authority
            .iter()
            .any(|a| matches!(&a.rdata, RData::Ns(t) if t.eq_ignore_case(&n("ns.test")))),
        "test. NS 리퍼럴"
    );
}

#[test]
fn tld_zone_refers_below_second_level_delegation() {
    let tld_text = "$TTL 3600\ntest. IN SOA ns.test. host.test. 1 3600 900 604800 3600\ntest. IN NS ns.test.\nns.test. IN A 127.0.2.1\nz0007.test. IN NS ns-leaf.test.\nns-leaf.test. IN A 127.0.3.1\n";
    let zone = parse_zone(tld_text, "test").unwrap();
    let store = ZoneStore::from_iter([zone]);
    let r = store.query(&n("a00.z0007.test"), RecordType::A).unwrap();
    assert_eq!(r.rcode, 0, "위임 아래 이름은 리퍼럴");
    assert!(!r.authoritative);
    assert!(
        r.additional
            .iter()
            .any(|a| matches!(a.rdata, RData::A(ip) if ip == Ipv4Addr::new(127, 0, 3, 1))),
        "ns-leaf 글루"
    );
}

#[test]
fn a_wildcard_answers_below_a_parent_of_any_octets() {
    let name = |labels: &[&[u8]]| {
        Name::from_labels(
            labels
                .iter()
                .map(|label| label.to_vec())
                .collect::<Vec<_>>(),
        )
        .unwrap()
    };
    let mut records = zone().axfr_records();
    let text = RData::Txt(vec![b"wild".to_vec()]);
    let wildcard = name(&[b"*", &[0xff, b'.'], b"example", b"com"]);
    records.push(Record::new(wildcard, 60, text.clone()));
    let zone = Zone::from_records(records).unwrap();
    let asked = name(&[b"x", &[0xff, b'.'], b"example", b"com"]);
    assert_eq!(
        zone.query(&asked, RecordType::TXT).answers,
        [Record::new(asked, 60, text)]
    );
    let beside = name(&[b"x", &[0xfe, b'.'], b"example", b"com"]);
    assert_eq!(zone.query(&beside, RecordType::TXT).rcode, 3);
}

#[test]
fn an_alias_to_a_wildcard_is_answered_under_the_name_it_leads_to() {
    let zone = parse_zone(
        "@ 60 IN SOA ns h 1 60 60 60 60\n@ 60 IN NS ns\n*.wild 60 IN TXT \"any\"\n*.wild 60 IN A 192.0.2.1\nalias 60 IN CNAME x.wild\n",
        "w.test",
    )
    .unwrap();
    for rtype in [RecordType::TXT, RecordType::A] {
        let answers = zone.query(&n("alias.w.test"), rtype).answers;
        assert_eq!((answers.len(), answers[1].rtype), (2, rtype));
        assert_eq!(answers[1].name, n("x.wild.w.test"));
    }
}

#[test]
fn a_wildcard_that_is_an_empty_nonterminal_leaves_no_data() {
    let zone = parse_zone(
        "@ 60 IN SOA ns h 1 60 60 60 60\n@ 60 IN NS ns\nb.*.ent 60 IN A 192.0.2.1\n",
        "w.test",
    )
    .unwrap();
    for name in ["*.ent.w.test", "x.ent.w.test", "y.x.ent.w.test"] {
        for rtype in [RecordType::A, RecordType::ANY] {
            let response = zone.query(&n(name), rtype);
            assert_eq!((response.rcode, response.answers.len()), (0, 0), "{name}");
        }
    }
    assert_eq!(zone.query(&n("x.w.test"), RecordType::A).rcode, 3);
}

fn found_plainly(records: &[Record], origin: &Name, name: &Name) -> Option<Vec<Record>> {
    let owned = |name: &Name| -> Option<Vec<Record>> {
        let exists = |record: &Record| record.name.ends_with_ignore_case(name);
        records.iter().any(exists).then(|| {
            let at = |record: &&Record| record.name.eq_ignore_case(name);
            records.iter().filter(at).cloned().collect()
        })
    };
    if let Some(records) = owned(name) {
        return Some(records);
    }
    let above = (origin.num_labels()..name.num_labels())
        .rev()
        .map(|labels| name.suffix(labels))
        .find(|above| owned(above).is_some())?;
    let dname = owned(&above)?
        .into_iter()
        .find(|record| record.rtype == RecordType::DNAME);
    if let Some(dname) = dname {
        return Some(vec![dname]);
    }
    let mut labels = vec![b"*".to_vec()];
    labels.extend(above.labels().map(<[u8]>::to_vec));
    owned(&Name::from_labels(labels).unwrap())
}

#[test]
fn a_random_zone_finds_what_its_records_say() {
    const LABELS: [&str; 3] = ["a", "b", "*"];
    let mut rng = onetdns_core::fuzz::Rng::new(0x5a4f_4e45_0000_0300);
    let name = |rng: &mut onetdns_core::fuzz::Rng, longest: usize| {
        let labels = (0..rng.below(longest + 1)).map(|_| LABELS[rng.below(3)]);
        let labels: Vec<&str> = labels.chain(["m", "test"]).collect();
        n(&labels.join("."))
    };
    let origin = n("m.test");
    let (mut built, mut wild, mut aliased) = (0, 0, 0);
    while built < 2000 {
        let mut records = vec![
            Record::new(origin.clone(), 60, zone().soa_record().rdata),
            Record::new(origin.clone(), 60, RData::Ns(n("ns.other.test"))),
        ];
        for index in 0..rng.below(7) {
            let rdata = match rng.below(4) {
                0 => RData::Dname(n("other.test")),
                1 => RData::A(Ipv4Addr::from(index as u32)),
                _ => RData::Txt(vec![vec![index as u8]]),
            };
            records.push(Record::new(name(&mut rng, 3), 60, rdata));
        }
        let Ok(zone) = Zone::from_records(records.clone()) else {
            continue;
        };
        built += 1;
        for _ in 0..40 {
            let asked = name(&mut rng, 5);
            let expected = found_plainly(&records, &origin, &asked);
            let found = match zone.find_name(&asked) {
                Found::Nothing => None,
                Found::Dname(record) => {
                    aliased += 1;
                    Some(vec![record.clone()])
                }
                Found::Records(found) => Some(
                    found
                        .iter()
                        .filter_map(|r| zone.at_name(r, &asked))
                        .collect(),
                ),
            };
            let plain = |records: Option<Vec<Record>>| {
                records.map(|records| {
                    let mut values: Vec<_> = records.iter().map(|r| r.rdata.canonical()).collect();
                    values.sort_unstable();
                    values.dedup();
                    values
                })
            };
            let covered = expected.as_ref().is_some_and(|records| {
                records
                    .iter()
                    .any(|record| record.name != asked && record.rtype != RecordType::DNAME)
            });
            wild += usize::from(covered);
            assert_eq!(
                plain(found),
                plain(expected),
                "{asked} 를 {records:?} 에서 찾았습니다"
            );
        }
    }
    assert!(
        wild > 1000 && aliased > 1000,
        "와일드카드 {wild}번, DNAME {aliased}번"
    );
}

#[test]
fn exact_a_answer_is_authoritative() {
    let r = zone().query(&n("www.example.com"), RecordType::A);
    assert_eq!(r.rcode, 0);
    assert!(r.authoritative);
    assert_eq!(r.answers.len(), 1);
    assert!(matches!(r.answers[0].rdata, RData::A(ip) if ip == Ipv4Addr::new(192, 0, 2, 2)));
}

#[test]
fn nodata_returns_soa_no_answer() {
    let r = zone().query(&n("www.example.com"), RecordType::MX);
    assert_eq!(r.rcode, 0);
    assert!(r.answers.is_empty());
    assert_eq!(r.authority.len(), 1);
    assert!(matches!(r.authority[0].rdata, RData::Soa(_)));
}

/// Its TTL sets the negative cache time.
#[test]
fn nxdomain_returns_soa() {
    let r = zone().query(&n("nope.example.com"), RecordType::A);
    assert_eq!(r.rcode, 3);
    assert!(r.authoritative);
    assert!(matches!(r.authority[0].rdata, RData::Soa(_)));
}

#[test]
fn cname_is_chased_in_zone() {
    let r = zone().query(&n("ftp.example.com"), RecordType::A);
    assert_eq!(r.rcode, 0);

    assert!(
        matches!(&r.answers[0].rdata, RData::Cname(t) if t.eq_ignore_case(&n("www.example.com")))
    );
    assert!(r
        .answers
        .iter()
        .any(|a| matches!(a.rdata, RData::A(ip) if ip == Ipv4Addr::new(192,0,2,2))));
}

#[test]
/// Merging the endings would send absence as NOERROR and drop the negative SOA, so nothing is
/// cached negatively and the same query repeats.
fn a_cname_chain_reports_where_it_stopped() {
    let zone = crate::parse::parse_zone(
        concat!(
            "$TTL 3600
",
            "@ IN SOA ns.chase.test. h.chase.test. 1 7200 3600 1209600 300
",
            "@ IN NS ns.chase.test.
",
            "ns IN A 127.0.0.1
",
            "*.wild IN A 192.0.2.9
",
            "deleg IN NS ns.deleg.chase.test.
",
            "ns.deleg IN A 192.0.2.60
",
            "hastxt IN TXT \"only text\"
",
            "gone IN CNAME nowhere.chase.test.
",
            "notype IN CNAME hastxt.chase.test.
",
            "away IN CNAME outside.example.net.
",
            "below IN CNAME under.deleg.chase.test.
",
            "star IN CNAME deep.wild.chase.test.
",
        ),
        "chase.test",
    )
    .expect("영역 로드");

    let soa_count = |r: &Response| {
        r.authority
            .iter()
            .filter(|record| record.rtype == RecordType::SOA)
            .count()
    };

    let gone = zone.query(&n("gone.chase.test"), RecordType::A);
    assert_eq!(gone.rcode, 3, "대상이 없으면 NXDOMAIN이다");
    assert_eq!(gone.answers.len(), 1, "이미 담은 CNAME은 그대로 둔다");
    assert_eq!(soa_count(&gone), 1, "부정 캐시하려면 SOA가 있어야 한다");

    let notype = zone.query(&n("notype.chase.test"), RecordType::A);
    assert_eq!(notype.rcode, 0, "이름이 있으면 NODATA다");
    assert_eq!(notype.answers.len(), 1);
    assert_eq!(soa_count(&notype), 1, "NODATA도 SOA가 있어야 한다");

    let away = zone.query(&n("away.chase.test"), RecordType::A);
    assert_eq!(away.rcode, 0);
    assert!(
        away.authority.is_empty(),
        "zone 밖은 이 서버가 부재를 증언할 수 없다"
    );

    let below = zone.query(&n("below.chase.test"), RecordType::A);
    assert_eq!(below.rcode, 0);
    assert_eq!(soa_count(&below), 0, "위임은 부정 응답이 아니다");
    assert!(
        below
            .authority
            .iter()
            .any(|record| record.rtype == RecordType::NS),
        "질의자가 이어 갈 위임을 담아야 한다"
    );

    let star = zone.query(&n("star.chase.test"), RecordType::A);
    assert_eq!(star.rcode, 0);
    assert_eq!(star.answers.len(), 2, "와일드카드가 덮으면 답이 나온다");
    assert!(
        star.answers[1]
            .name
            .eq_ignore_case(&n("deep.wild.chase.test")),
        "합성한 답의 소유자는 대상 이름이다"
    );
}

#[test]
fn wildcard_synthesizes_owner() {
    let r = zone().query(&n("anything.wild.example.com"), RecordType::A);
    assert_eq!(r.rcode, 0);
    assert_eq!(r.answers.len(), 1);
    assert!(
        r.answers[0]
            .name
            .eq_ignore_case(&n("anything.wild.example.com")),
        "owner는 qname으로 합성"
    );
    assert!(matches!(r.answers[0].rdata, RData::A(ip) if ip == Ipv4Addr::new(192,0,2,99)));
}

#[test]
fn empty_nonterminal_is_nodata_and_blocks_parent_wildcard() {
    let source = r#"
$ORIGIN example.
@ 60 IN SOA ns.example. hostmaster.example. 1 60 60 3600 60
@ 60 IN NS ns.example.
ns 60 IN A 192.0.2.1
* 60 IN A 192.0.2.99
leaf.empty 60 IN A 192.0.2.2
"#;
    let zone = parse_zone(source, "example").unwrap();
    let empty = zone.query(&n("empty.example"), RecordType::A);
    assert_eq!(empty.rcode, 0);
    assert!(empty.answers.is_empty());
    assert!(matches!(empty.authority[0].rdata, RData::Soa(_)));

    let wildcard = zone.query(&n("other.example"), RecordType::A);
    assert_eq!(wildcard.answers.len(), 1);
    assert!(
        matches!(wildcard.answers[0].rdata, RData::A(ip) if ip == Ipv4Addr::new(192, 0, 2, 99))
    );
}

#[test]
fn delegation_returns_referral_with_glue() {
    let r = zone().query(&n("host.sub.example.com"), RecordType::A);
    assert_eq!(r.rcode, 0);
    assert!(!r.authoritative, "위임 리퍼럴은 AA=0");
    assert!(r.answers.is_empty());
    assert!(r
        .authority
        .iter()
        .any(|a| matches!(&a.rdata, RData::Ns(t) if t.eq_ignore_case(&n("ns1.sub.example.com")))));
    assert!(r
        .authority
        .iter()
        .any(|record| record.rtype == RecordType::DS));
    assert!(
        r.additional
            .iter()
            .any(|a| matches!(a.rdata, RData::A(ip) if ip == Ipv4Addr::new(192,0,2,20))),
        "글루 A"
    );
}

#[test]
fn of_cuts_below_each_other_the_one_nearest_the_apex_refers() {
    let zone = parse_zone(
        "$ORIGIN cut.test.\n@ 60 SOA ns h 1 60 60 60 60\n@ 60 NS ns\nsub 60 NS ns.other.test.\ndeep.sub 60 NS ns.deep.test.\n",
        "cut.test",
    )
    .unwrap();
    for name in ["sub.cut.test", "deep.sub.cut.test", "a.deep.sub.cut.test"] {
        let referral = zone.query(&n(name), RecordType::A);
        assert!(!referral.authoritative);
        assert_eq!(referral.authority.len(), 1);
        assert!(
            referral.authority[0]
                .name
                .eq_ignore_case(&n("sub.cut.test")),
            "{name}: {referral:?}"
        );
    }
}

/// The DS at a cut belongs to the parent.
#[test]
fn delegation_cut_serves_parent_ds_authoritatively() {
    let r = zone().query(&n("sub.example.com"), RecordType::DS);
    assert_eq!(r.rcode, 0);
    assert!(r.authoritative);
    assert_eq!(r.answers.len(), 1);
    assert_eq!(r.answers[0].rtype, RecordType::DS);
}

/// Glue below a delegation is child zone data.
#[test]
fn cname_chase_never_promotes_glue_below_delegation_to_answer() {
    let response = zone().query(&n("aliascut.example.com"), RecordType::A);
    assert_eq!(response.rcode, 0);
    assert_eq!(response.answers.len(), 1);
    assert!(matches!(response.answers[0].rdata, RData::Cname(_)));
    assert!(!response
        .answers
        .iter()
        .any(|record| matches!(record.rdata, RData::A(_))));
}

#[test]
fn dname_rewrites_descendants_but_not_the_owner() {
    let z = zone();
    let response = z.query(&n("www.old.example.com"), RecordType::A);
    assert_eq!(response.rcode, 0);
    assert!(response.authoritative);
    assert!(response.answers.iter().any(|record| {
        record.name.eq_ignore_case(&n("old.example.com"))
            && matches!(&record.rdata, RData::Dname(target) if target.eq_ignore_case(&n("target.example.net")))
    }));
    assert!(response.answers.iter().any(|record| {
        record.name.eq_ignore_case(&n("www.old.example.com"))
            && matches!(&record.rdata, RData::Cname(target) if target.eq_ignore_case(&n("www.target.example.net")))
    }));

    let owner = z.query(&n("old.example.com"), RecordType::A);
    assert_eq!(owner.rcode, 0);
    assert!(owner.answers.is_empty());
    assert!(matches!(owner.authority[0].rdata, RData::Soa(_)));
}

#[test]
fn dname_chases_an_in_zone_terminal_rrset() {
    let source = "$ORIGIN example.\n\
            @ 60 IN SOA ns.example. hostmaster.example. 1 60 60 3600 60\n\
            @ 60 IN NS ns.example.\n\
            ns 60 IN A 192.0.2.1\n\
            old 60 IN DNAME target.example.\n\
            www.target 60 IN A 192.0.2.80\n";
    let zone = parse_zone(source, "example").unwrap();
    let response = zone.query(&n("www.old.example"), RecordType::A);

    assert_eq!(response.rcode, 0);
    assert_eq!(response.answers.len(), 3);
    assert_eq!(response.answers[0].rtype, RecordType::DNAME);
    assert_eq!(response.answers[1].rtype, RecordType::CNAME);
    assert!(matches!(
        response.answers[2].rdata,
        RData::A(ip) if ip == Ipv4Addr::new(192, 0, 2, 80)
    ));
}

#[test]
/// A CNAME into a name below a DNAME restarts there, so the DNAME rewrites it as it would the
/// query name.
fn a_cname_chase_goes_through_a_dname() {
    let source = "$ORIGIN example.\n\
            @ 60 IN SOA ns.example. hostmaster.example. 1 60 60 3600 60\n\
            @ 60 IN NS ns.example.\n\
            ns 60 IN A 192.0.2.1\n\
            alias 60 IN CNAME www.old.example.\n\
            old 60 IN DNAME target.example.\n\
            www.target 60 IN A 192.0.2.80\n";
    let zone = parse_zone(source, "example").unwrap();
    let response = zone.query(&n("alias.example"), RecordType::A);

    assert_eq!(
        response.rcode, 0,
        "DNAME 아래로 이어지는 CNAME 을 NXDOMAIN 으로 답했습니다"
    );
    let types: Vec<RecordType> = response.answers.iter().map(|record| record.rtype).collect();
    assert_eq!(
        types,
        [
            RecordType::CNAME,
            RecordType::DNAME,
            RecordType::CNAME,
            RecordType::A
        ]
    );
}

#[test]
fn cname_terminal_rrset_contributes_additional_records() {
    let source = "$ORIGIN example.\n\
            @ 60 IN SOA ns.example. hostmaster.example. 1 60 60 3600 60\n\
            @ 60 IN NS ns.example.\n\
            ns 60 IN A 192.0.2.1\n\
            alias 60 IN CNAME mail.example.\n\
            mail 60 IN MX 10 mx.example.\n\
            mx 60 IN A 192.0.2.25\n";
    let zone = parse_zone(source, "example").unwrap();
    let response = zone.query(&n("alias.example"), RecordType::MX);

    assert_eq!(response.answers.len(), 2);
    assert_eq!(response.answers[0].rtype, RecordType::CNAME);
    assert_eq!(response.answers[1].rtype, RecordType::MX);
    assert_eq!(response.additional.len(), 1);
    assert!(matches!(
        response.additional[0].rdata,
        RData::A(ip) if ip == Ipv4Addr::new(192, 0, 2, 25)
    ));
}

#[test]
fn apex_soa_and_ns() {
    let z = zone();
    let soa = z.query(&n("example.com"), RecordType::SOA);
    assert_eq!(soa.answers.len(), 1);
    assert!(matches!(soa.answers[0].rdata, RData::Soa(_)));
    let ns = z.query(&n("example.com"), RecordType::NS);
    assert_eq!(ns.answers.len(), 2);
}

#[test]
fn mx_includes_target_glue() {
    let r = zone().query(&n("mail.example.com"), RecordType::MX);
    assert_eq!(r.answers.len(), 1);
    assert!(
        r.additional
            .iter()
            .any(|a| matches!(a.rdata, RData::A(ip) if ip == Ipv4Addr::new(192,0,2,3))),
        "mailhost 글루"
    );
}

#[test]
/// Without them the client has to ask again.
fn service_binding_includes_in_zone_target_records_and_addresses() {
    let source = "$ORIGIN example.\n\
            @ 60 IN SOA ns.example. hostmaster.example. 1 60 60 3600 60\n\
            @ 60 IN NS ns.example.\n\
            ns 60 IN A 192.0.2.1\n\
            web 60 IN HTTPS 0 svc.example.\n\
            svc 60 IN HTTPS 1 . port=443\n\
            svc 60 IN A 192.0.2.80\n\
            svc 60 IN AAAA 2001:db8::80\n";
    let zone = parse_zone(source, "example").unwrap();

    let alias = zone.query(&n("web.example"), RecordType::HTTPS);
    assert_eq!(alias.answers.len(), 1);
    assert!(alias.additional.iter().any(|record| {
        record.name.eq_ignore_case(&n("svc.example")) && record.rtype == RecordType::HTTPS
    }));
    assert!(alias
        .additional
        .iter()
        .any(|record| record.rtype == RecordType::A));
    assert!(alias
        .additional
        .iter()
        .any(|record| record.rtype == RecordType::AAAA));

    let service = zone.query(&n("svc.example"), RecordType::HTTPS);
    assert_eq!(
        service
            .additional
            .iter()
            .filter(|record| record.rtype == RecordType::HTTPS)
            .count(),
        0,
        "TargetName '.'에서 answer RRset을 Additional에 중복하지 않음"
    );
    assert_eq!(service.additional.len(), 2, "A와 AAAA 주소 힌트 포함");
}

#[test]
fn repeated_service_binding_target_does_not_amplify_additional_rrsets() {
    let mut source = "$ORIGIN example.\n\
            @ 60 IN SOA ns.example. hostmaster.example. 1 60 60 3600 60\n\
            @ 60 IN NS ns.example.\n\
            ns 60 IN A 192.0.2.1\n\
            svc 60 IN HTTPS 1 . port=443\n\
            svc 60 IN A 192.0.2.80\n"
        .to_string();
    for priority in 1..=1024 {
        source.push_str(&format!(
            "web 60 IN HTTPS {priority} svc.example. port=443\n"
        ));
    }
    let zone = parse_zone(&source, "example").unwrap();
    let response = zone.query(&n("web.example"), RecordType::HTTPS);

    assert_eq!(response.answers.len(), 1024);
    assert_eq!(response.additional.len(), 2, "target RRset은 한 번만 포함");
    assert_eq!(
        response
            .additional
            .iter()
            .filter(|record| record.rtype == RecordType::A)
            .count(),
        1
    );
    assert_eq!(
        response
            .additional
            .iter()
            .filter(|record| record.rtype == RecordType::HTTPS)
            .count(),
        1
    );
}

#[test]
fn minimal_any_puts_one_hinfo_in_place_of_a_names_data_and_answers_the_rest_as_any() {
    let zone = parse_zone(
        concat!(
            "$ORIGIN m.test.\n$TTL 300\n",
            "@ IN SOA ns admin 1 300 60 3600 60\n",
            "@ IN NS ns\n",
            "ns IN A 192.0.2.53\n",
            "host IN A 192.0.2.9\n",
            "host IN TXT \"two rrsets\"\n",
            "alias IN CNAME host\n",
            "x.ent IN A 192.0.2.10\n",
            "*.wild IN A 192.0.2.11\n",
            "*.wild IN TXT \"wild\"\n",
            "sub IN NS ns.sub\n",
            "ns.sub IN A 192.0.2.12\n",
            "old IN DNAME host.m.test.\n",
        ),
        "m.test",
    )
    .unwrap();

    for name in ["host.m.test", "a.wild.m.test"] {
        let qname = n(name);
        let minimal = zone.query_minimal_any(&qname);
        assert_eq!(
            minimal.answers,
            [Record::rfc8482_hinfo(qname.clone())],
            "{name} 의 레코드 대신 HINFO 하나를 주지 않았습니다"
        );
        assert_eq!((minimal.rcode, minimal.authoritative), (0, true), "{name}");
        assert_eq!(
            zone.query(&qname, RecordType::ANY).answers.len(),
            2,
            "{name}"
        );
    }
    for name in [
        "alias.m.test",
        "ent.m.test",
        "nosuch.m.test",
        "a.sub.m.test",
        "a.old.m.test",
    ] {
        let qname = n(name);
        assert_eq!(
            zone.query_minimal_any(&qname),
            zone.query(&qname, RecordType::ANY),
            "{name} 는 ANY 와 같은 답을 받아야 합니다"
        );
    }
}

#[test]
/// A resolver follows `MAX_ALIASES` in one answer, so a longer chain stops where the resolver can
/// still walk it to the end, and a loop ends there too.
fn an_alias_chain_stops_where_a_resolver_would() {
    use onetdns_proto::alias::{answers_question, chain_end};
    use onetdns_proto::Message;

    let mut source = String::from(
        "$ORIGIN example.\n\
         @ 60 IN SOA ns.example. hostmaster.example. 1 60 60 3600 60\n\
         @ 60 IN NS ns.example.\n\
         ns 60 IN A 192.0.2.1\n\
         loop1 60 IN CNAME loop2.d.example.\n\
         d 60 IN DNAME example.\n\
         loop2 60 IN CNAME loop1.example.\n",
    );
    for index in 0..=MAX_ALIASES {
        source.push_str(&format!("n{index} 60 IN CNAME n{}.example.\n", index + 1));
    }
    source.push_str(&format!("n{} 60 IN A 192.0.2.80\n", MAX_ALIASES + 1));
    let zone = parse_zone(&source, "example").unwrap();
    let ask = |name: &str| {
        let request = Message::query(0, n(name), RecordType::A);
        (zone.query(&n(name), RecordType::A), request)
    };

    let (full, request) = ask("n1.example");
    assert_eq!(full.answers.len(), MAX_ALIASES + 1);
    assert!(
        answers_question(&request, &full.answers),
        "별칭 {MAX_ALIASES}개로 끝나는 답을 리졸버가 받아들이지 않습니다"
    );

    let (long, request) = ask("n0.example");
    assert_eq!((long.rcode, long.answers.len()), (0, MAX_ALIASES));
    assert_eq!(
        chain_end(&request, &long.answers),
        Some(n(&format!("n{MAX_ALIASES}.example"))),
        "리졸버가 이어 물을 이름에서 멈추지 않았습니다"
    );

    // A loop through a DNAME, which loading does not catch, ends there too.
    let looped = ask("loop1.example").0;
    let aliases = looped
        .answers
        .iter()
        .filter(|record| record.rdata.record_type() == RecordType::CNAME);
    assert_eq!(aliases.count(), MAX_ALIASES);
}
