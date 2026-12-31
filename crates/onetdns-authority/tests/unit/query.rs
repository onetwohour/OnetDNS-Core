use super::*;
use std::net::Ipv4Addr;

use onetdns_core::fuzz::Rng;
use onetdns_dnssec::sign::{sign_zone_with, DenialMode, Nsec3Params, ZoneSigner};

use crate::parse::parse_zone;
use crate::testing::{n, proven, random_name, random_zone, zone, Lacks};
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

/// How many labels of the name the zone has, what is there, and whose records answer.
fn found_plainly(
    records: &[Record],
    origin: &Name,
    name: &Name,
) -> (usize, &'static str, Option<Name>) {
    let owned = |name: &Name| -> Option<Vec<&Record>> {
        let exists = |record: &Record| record.name.ends_with_ignore_case(name);
        records.iter().any(exists).then(|| {
            let at = |record: &&Record| record.name.eq_ignore_case(name);
            records.iter().filter(at).collect()
        })
    };
    let above = |labels| (labels, name.suffix(labels));
    let cut = (origin.num_labels() + 1..=name.num_labels())
        .map(above)
        .find(|(_, above)| {
            let is_ns = |record: &&Record| record.rtype == RecordType::NS;
            owned(above).is_some_and(|records| records.iter().any(is_ns))
        });
    if let Some((labels, cut)) = cut {
        return (labels, "cut", Some(cut));
    }
    if owned(name).is_some() {
        return (name.num_labels(), "records", Some(name.clone()));
    }
    let (labels, encloser) = (origin.num_labels()..name.num_labels())
        .rev()
        .map(above)
        .find(|(_, above)| owned(above).is_some())
        .unwrap();
    let at_encloser = owned(&encloser).unwrap();
    if at_encloser.iter().any(|r| r.rtype == RecordType::DNAME) {
        return (labels, "dname", Some(encloser));
    }
    let wildcard = n(&format!("*.{}", encloser.to_ascii_lower()));
    match owned(&wildcard) {
        Some(_) => (labels, "records", Some(wildcard)),
        None => (labels, "nothing", None),
    }
}

#[test]
fn a_random_zone_finds_what_its_records_say() {
    let mut rng = Rng::new(0x5a4f_4e45_0000_0300);
    let origin = n("m.test");
    let mut seen = std::collections::BTreeMap::new();
    for _ in 0..2000 {
        let (records, zone) = random_zone(&mut rng);
        for _ in 0..40 {
            let asked = random_name(&mut rng, 6);
            let key = asked.canonical_key();
            let Found { at, what } = zone.find(&key).unwrap();
            let (what, node) = match what {
                What::Records(node) => ("records", Some(node)),
                What::Dname(node) => ("dname", Some(node)),
                What::Cut(node) => ("cut", Some(node)),
                What::Nothing => ("nothing", None),
            };
            let records_held = node.iter().flat_map(|node| node.records);
            let held = records_held.map(|record| zone.at_name(record, &asked).unwrap());
            let said = in_any_order(held.collect());
            let labels = Name::from_uncompressed_wire(&key[at..])
                .unwrap()
                .num_labels();
            let plainly = found_plainly(&records, &origin, &asked);
            assert_eq!(
                (labels, what),
                (plainly.0, plainly.1),
                "{asked} {records:?}"
            );
            let owner = plainly.2.as_ref();
            let held = |record: &&Record| owner.is_some_and(|o| record.name.eq_ignore_case(o));
            let mut held: Vec<Record> = records.iter().filter(held).cloned().collect();
            held.iter_mut()
                .for_each(|record| record.name = asked.clone());
            let mut expected = in_any_order(held);
            expected.dedup();
            assert_eq!(said, expected, "{asked} {records:?}");
            *seen.entry((what, at == 0)).or_insert(0) += 1;
        }
    }
    assert!(
        seen.len() == 6 && seen.values().all(|&count| count > 500),
        "{seen:?}"
    );
}

fn covered_type(record: &Record) -> Option<RecordType> {
    let is_signature = record.rtype == RecordType::RRSIG;
    let rdata = is_signature.then(|| record.rdata.canonical())?;
    Some(RecordType(u16::from_be_bytes([rdata[0], rdata[1]])))
}

/// The answer read straight from a list of records, and what it must prove.
struct Plain<'a> {
    records: &'a [Record],
    origin: Name,
    signed: bool,
    said: Response,
    lacks: Vec<(Name, Lacks)>,
}

impl Plain<'_> {
    fn rrset(&self, holder: &Name, rtype: RecordType, owner: &Name) -> Vec<Record> {
        let wanted = |record: &&Record| {
            record.name.eq_ignore_case(holder)
                && (record.rtype == rtype || self.signed && covered_type(record) == Some(rtype))
        };
        let mut found: Vec<Record> = self.records.iter().filter(wanted).cloned().collect();
        found.iter_mut().for_each(|r| r.name = owner.clone());
        let mut seen = Vec::new();
        found.retain(|record| {
            let is_new = !seen.contains(&(record.rtype, record.rdata.canonical()));
            seen.push((record.rtype, record.rdata.canonical()));
            is_new
        });
        found
    }

    fn addresses(&self, of: &[Record], holder: &Name, owner: &Name, glue: bool) -> Vec<Record> {
        let mut added = Vec::new();
        let mut seen = Vec::new();
        for record in of {
            let is_binding = record.rtype == RecordType::HTTPS;
            let target = match &record.rdata {
                RData::Ns(target) => target,
                RData::Mx { exchange, .. } => exchange,
                RData::Srv { target, .. } => target,
                RData::Https { target, .. } if target.is_root() => holder,
                RData::Https { target, .. } => target,
                _ => continue,
            };
            if seen.contains(target) || !target.ends_with_ignore_case(&self.origin) {
                continue;
            }
            seen.push(target.clone());
            let own = target == holder;
            let below_cut = found_plainly(self.records, &self.origin, target).1 == "cut";
            if below_cut && !glue && !own {
                continue;
            }
            let owner = if own { owner } else { target };
            let types = [RecordType::A, RecordType::AAAA, RecordType::HTTPS];
            for rtype in &types[..if is_binding && !own { 3 } else { 2 }] {
                added.extend(self.rrset(target, *rtype, owner));
            }
        }
        added
    }

    fn deny(&mut self, rcode: u8) {
        self.said.rcode = rcode;
        let mut soa = self.rrset(&self.origin, RecordType::SOA, &self.origin);
        let RData::Soa(fields) = &soa[0].rdata else {
            unreachable!()
        };
        let ttl = soa[0].ttl.min(fields.minimum);
        soa.iter_mut().for_each(|record| record.ttl = ttl);
        self.said.authority.append(&mut soa);
    }

    fn answer(&mut self, mut name: Name, qtype: RecordType) {
        self.said.authoritative = true;
        for aliases in 0..=MAX_ALIASES {
            if !name.ends_with_ignore_case(&self.origin) {
                return;
            }
            let (labels, what, holder) = found_plainly(self.records, &self.origin, &name);
            let above = name.suffix(labels);
            let Some(holder) = holder else {
                self.lacks.push((name, Lacks::Name));
                return self.deny(3);
            };
            let at_parent = [RecordType::DS, RecordType::RRSIG, RecordType::NSEC];
            if what == "cut" && !(labels == name.num_labels() && at_parent.contains(&qtype)) {
                let mut servers = self.rrset(&holder, RecordType::NS, &above);
                self.said.additional = self.addresses(&servers, &holder, &above, true);
                self.said.authority.append(&mut servers);
                if self.signed {
                    let mut ds = self.rrset(&holder, RecordType::DS, &above);
                    if ds.is_empty() {
                        self.lacks.push((above, Lacks::Type(RecordType::DS)));
                    }
                    self.said.authority.append(&mut ds);
                }
                self.said.authoritative = aliases > 0;
                return;
            }
            let rtype = if what == "dname" {
                RecordType::DNAME
            } else {
                qtype
            };
            let held = |record: &&Record| record.name.eq_ignore_case(&holder);
            let mut found = if rtype == RecordType::ANY {
                let mut all: Vec<Record> = self.records.iter().filter(held).cloned().collect();
                all.iter_mut().for_each(|record| record.name = name.clone());
                all.sort_by_key(|record| (record.rtype.0, record.rdata.canonical()));
                all.dedup();
                all
            } else {
                self.rrset(&holder, rtype, &above)
            };
            let expanded = what == "records" && labels < name.num_labels();
            if expanded {
                found
                    .iter_mut()
                    .for_each(|record| record.name = name.clone());
            }
            let alias = match (what, &found[..]) {
                ("dname", [dname, ..]) => Some(dname.clone()),
                ("records", []) => self
                    .rrset(&holder, RecordType::CNAME, &name)
                    .pop_if(|_| true),
                _ => None,
            };
            if alias.is_some() && aliases == MAX_ALIASES {
                return;
            }
            if expanded && (alias.is_some() || !found.is_empty()) {
                self.lacks.push((name.clone(), Lacks::Itself(labels)));
            }
            let Some(alias) = alias else {
                if found.is_empty() {
                    self.lacks.push((name, Lacks::Type(qtype)));
                    return self.deny(0);
                }
                if qtype != RecordType::ANY {
                    self.said.additional = self.addresses(&found, &holder, &name, false);
                }
                return self.said.answers.append(&mut found);
            };
            if what == "records" {
                found = self.rrset(&holder, RecordType::CNAME, &name);
            }
            self.said.answers.append(&mut found);
            let target = match &alias.rdata {
                RData::Dname(suffix) => {
                    let target = name.replace_suffix(labels, suffix).unwrap();
                    let made = RData::Cname(target.clone());
                    let made = Record::new(name.clone(), alias.ttl, made);
                    self.said.answers.push(made);
                    if matches!(qtype, RecordType::CNAME | RecordType::ANY) {
                        return;
                    }
                    target
                }
                _ => {
                    let cname = self.said.answers.iter().rev();
                    let mut cname = cname.filter(|record| record.rtype == RecordType::CNAME);
                    let Some(RData::Cname(target)) = cname.next().map(|r| &r.rdata) else {
                        unreachable!()
                    };
                    target.clone()
                }
            };
            name = target;
        }
    }
}

fn in_any_order(records: Vec<Record>) -> Vec<(Vec<u8>, u16, u32, Vec<u8>)> {
    let line = |r: Record| {
        (
            r.name.canonical_key(),
            r.rtype.0,
            r.ttl,
            r.rdata.canonical(),
        )
    };
    let mut lines: Vec<_> = records.into_iter().map(line).collect();
    lines.sort_unstable();
    lines
}

fn signed_in_turn(records: &[Record], round: usize) -> Vec<Record> {
    let signer = ZoneSigner::generate(n("m.test"), [7; 32]);
    let nsec3 = Nsec3Params {
        iterations: 0,
        salt: vec![round as u8; round % 5],
    };
    let mode = [DenialMode::Nsec, DenialMode::Nsec3(nsec3)][round % 2].clone();
    sign_zone_with(records, &signer, 1_700_000_000, &mode)
}

#[test]
fn a_random_zone_answers_as_its_records_say_and_proves_what_it_lacks() {
    const TYPES: [RecordType; 12] = [
        RecordType::A,
        RecordType::NS,
        RecordType::CNAME,
        RecordType::SOA,
        RecordType::MX,
        RecordType::SRV,
        RecordType::DNAME,
        RecordType::DS,
        RecordType::RRSIG,
        RecordType::NSEC,
        RecordType::HTTPS,
        RecordType::ANY,
    ];
    let mut rng = Rng::new(0x414e_5357_0000_0641);
    let origin = n("m.test");
    let mut proofs = 0;
    for round in 0..300 {
        let (mut records, mut zone) = random_zone(&mut rng);
        let signed = round % 3 != 0;
        if signed {
            records = signed_in_turn(&records, round);
            zone = Zone::from_records(records.clone()).unwrap();
        }
        let denial = zone.denial.rtype();
        let is_link = |r: &Record| r.rtype == denial || covered_type(r) == Some(denial);
        for _ in 0..40 {
            let name = random_name(&mut rng, 5);
            let qtype = TYPES[rng.below(TYPES.len())];
            let mut plain = Plain {
                records: &records,
                origin: origin.clone(),
                signed,
                said: Response::default(),
                lacks: Vec::new(),
            };
            plain.answer(name.clone(), qtype);
            let extras = Extras {
                signed,
                minimal: false,
            };
            let mut said = zone.respond(&name, qtype, extras);
            let sent = said
                .authority
                .extract_if(.., |r| is_link(r))
                .collect::<Vec<_>>();
            let context = || format!("{name} {qtype:?} {records:?}");
            let expected = plain.said;
            assert_eq!(
                (said.rcode, said.authoritative),
                (expected.rcode, expected.authoritative),
                "{}",
                context()
            );
            for (said, expected) in [
                (said.answers, expected.answers),
                (said.authority, expected.authority),
                (said.additional, expected.additional),
            ] {
                assert_eq!(in_any_order(said), in_any_order(expected), "{}", context());
            }
            let (signatures, links): (Vec<_>, Vec<_>) =
                sent.into_iter().partition(|r| r.rtype == RecordType::RRSIG);
            assert_eq!(signatures.len(), links.len(), "{}", context());
            if !signed {
                assert!(links.is_empty());
                continue;
            }
            // RFC 4592 leaves the meaning of a delegation at a wildcard undefined.
            let is_undefined = |record: &Record| {
                record.rtype == RecordType::NS && record.name.labels().next() == Some(b"*")
            };
            // RFC 4035: only the DS of a name is denied from above its cut.
            let is_across_the_cut = |(name, lacks): &(Name, Lacks)| match lacks {
                Lacks::Type(RecordType::DS) => *name == origin,
                Lacks::Type(_) => found_plainly(&records, &origin, name).1 == "cut",
                _ => false,
            };
            if records.iter().any(is_undefined) || plain.lacks.iter().any(is_across_the_cut) {
                continue;
            }
            let mut used = Vec::new();
            for (name, lacks) in &plain.lacks {
                let proof = proven(&links, name, lacks);
                used.extend(proof.unwrap_or_else(|| panic!("{name}: {}", context())));
                proofs += 1;
            }
            let owners = |records: &[Record]| {
                let mut owners: Vec<_> = records.iter().map(|r| r.name.canonical_key()).collect();
                owners.sort_unstable();
                owners.dedup();
                owners
            };
            assert_eq!(owners(&used), owners(&links), "{}", context());
        }
    }
    assert!(proofs > 1500, "{proofs}");
}

#[test]
fn a_name_a_dname_makes_too_long_is_refused_as_such() {
    let label = "a".repeat(63);
    let zone = parse_zone(
        &format!("$ORIGIN m.test.\n@ 60 SOA ns h 1 60 60 60 60\n@ 60 NS ns\nold 60 DNAME {label}.{label}.{label}.out.test.\n"),
        "m.test",
    )
    .unwrap();
    for (label, rcode, answers) in [("b".repeat(52), 0, 2), ("b".repeat(53), 6, 1)] {
        let answer = zone.query(&n(&format!("{label}.old.m.test")), RecordType::A);
        assert_eq!((answer.rcode, answer.answers.len()), (rcode, answers));
        assert!(answer.authoritative && answer.authority.is_empty());
    }
}

#[test]
fn a_name_outside_the_zone_is_not_looked_up() {
    let zone = zone();
    for name in ["example.net", "aexample.com", "com", "."] {
        assert!(zone.find(&n(name).canonical_key()).is_none(), "{name}");
    }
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
    let ds = |r: &Response| r.authority.iter().any(|r| r.rtype == RecordType::DS);
    assert!(!ds(&r));
    let signed = zone().query_signed(&n("host.sub.example.com"), RecordType::A);
    assert!(ds(&signed));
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

#[test]
fn delegation_cut_serves_parent_ds_authoritatively() {
    let r = zone().query(&n("sub.example.com"), RecordType::DS);
    assert_eq!(r.rcode, 0);
    assert!(r.authoritative);
    assert_eq!(r.answers.len(), 1);
    assert_eq!(r.answers[0].rtype, RecordType::DS);
}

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
fn a_target_named_twice_adds_its_addresses_once() {
    let zone = parse_zone(
        "$ORIGIN example.\n@ 60 SOA ns h 1 60 60 60 60\n@ 60 NS ns\nns 60 A 192.0.2.1\nhost 60 A 192.0.2.2\ntwo 60 MX 10 host\ntwo 60 MX 20 HOST\nthree 60 SRV 1 0 1 host\nthree 60 SRV 2 0 2 Host\nthree 60 SRV 3 0 3 ns\n",
        "example",
    )
    .unwrap();
    for (name, qtype, added) in [("two", RecordType::MX, 1), ("three", RecordType::SRV, 2)] {
        let answer = zone.query(&n(&format!("{name}.example")), qtype);
        assert_eq!(answer.additional.len(), added, "{answer:?}");
    }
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

    let looped = ask("loop1.example").0;
    let aliases = looped
        .answers
        .iter()
        .filter(|record| record.rdata.record_type() == RecordType::CNAME);
    assert_eq!(aliases.count(), MAX_ALIASES);
}
