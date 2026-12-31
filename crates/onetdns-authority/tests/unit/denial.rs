use super::*;
use onetdns_core::fuzz::Rng;
use onetdns_core::to_base32hex;
use onetdns_dnssec::sign::{push_type_bitmap, sign_zone_with, DenialMode, Nsec3Params, ZoneSigner};
use onetdns_dnssec::{nsec3_ds_absence_proof, nsec3_hash, nsec3_name_nonexistent_proof};
use onetdns_proto::Name;

use crate::layout::stored_rrset;
use crate::parse::parse_zone;
use crate::query::What;
use crate::testing::{n, proven, random_name, random_zone, Lacks};

fn links_at(zone: &Zone, proof: &Proof) -> Vec<Record> {
    let of_owner = |&place: &Place| {
        let owner = Name::from_uncompressed_wire(zone.names.key(place)).unwrap();
        let node = zone.node_at(place).unwrap();
        let links = stored_rrset(node.records, zone.denial.rtype()).iter();
        let link = |link| zone.at_name(link, &owner).unwrap();
        links.map(link).collect::<Vec<_>>()
    };
    proof.owners().iter().flat_map(of_owner).collect()
}

#[test]
fn a_validator_takes_every_proof_and_needs_every_record_of_it() {
    let mut rng = Rng::new(0x4e53_4543_0000_0641);
    let signer = ZoneSigner::generate(n("m.test"), [7; 32]);
    let absent = RecordType::NAPTR;
    let mut proofs = [0; 4];
    for round in 0..500 {
        let (records, _) = random_zone(&mut rng);
        let mode = match round % 2 {
            0 => DenialMode::Nsec,
            _ => DenialMode::Nsec3(Nsec3Params {
                iterations: 0,
                salt: vec![round as u8; round % 5],
            }),
        };
        let signed = sign_zone_with(&records, &signer, 1_700_000_000, &mode);
        let zone = Zone::from_records(signed).unwrap();
        for _ in 0..30 {
            let name = random_name(&mut rng, 5);
            let key = name.canonical_key();
            let found = zone.find(&key).unwrap();
            let (at, mut proof) = (found.at, Proof::default());
            let (name, lacks) = match found.what {
                What::Nothing => {
                    zone.prove_no_name(&key, at, &mut proof);
                    proofs[0] += 1;
                    (name, Lacks::Name)
                }
                // RFC 4592 leaves the meaning of a delegation at a wildcard undefined.
                What::Records(node) if at != 0 && node.has(RecordType::NS) => continue,
                What::Records(_) if at != 0 && rng.below(2) == 0 => {
                    zone.prove_expanded(&key, at, &mut proof);
                    proofs[1] += 1;
                    let above = Name::from_uncompressed_wire(&key[at..]).unwrap();
                    (name, Lacks::Itself(above.num_labels()))
                }
                What::Records(node) if !node.has(RecordType::CNAME) => {
                    zone.prove_no_type(&key, at, &node, &mut proof);
                    proofs[2] += 1;
                    (name, Lacks::Type(absent))
                }
                What::Cut(node) if !node.has(RecordType::DS) => {
                    zone.prove_no_type(&key[at..], 0, &node, &mut proof);
                    proofs[3] += 1;
                    let cut = Name::from_uncompressed_wire(&key[at..]).unwrap();
                    (cut, Lacks::Type(RecordType::DS))
                }
                _ => continue,
            };
            let sent = links_at(&zone, &proof);
            let used = proven(&sent, &name, &lacks);
            assert_eq!(
                used.map(|used| used.len()),
                Some(sent.len()),
                "{name}: {sent:?} {records:?}"
            );
        }
    }
    assert!(proofs.iter().all(|&count| count > 500), "{proofs:?}");
}

#[test]
fn a_name_is_denied_by_the_record_before_it_around_the_chain() {
    let zone = parse_zone(
        "$ORIGIN nsec.test.\n@ 60 SOA ns h 1 60 60 60 60\n@ 60 NS ns\nb 60 A 192.0.2.1\nb 60 AAAA 2001:db8::1\nb 60 NSEC d A AAAA NSEC\nd 60 A 192.0.2.2\nd 60 NSEC b A NSEC\n",
        "nsec.test",
    )
    .unwrap();
    for (name, before) in [("a", "d"), ("c", "b"), ("e", "d")] {
        let key = n(&format!("{name}.nsec.test")).canonical_key();
        let owner = zone.names.key(zone.covering(&[], &key).unwrap());
        assert_eq!(owner, n(&format!("{before}.nsec.test")).canonical_key());
    }
}

#[test]
fn an_unsigned_zone_proves_nothing() {
    let (key, mut proof) = (n("none.example.com").canonical_key(), Proof::default());
    crate::testing::zone().prove_no_name(&key, 5, &mut proof);
    assert!(proof.owners().is_empty());
}

#[test]
fn only_the_nsec3_chain_the_apex_names_is_used() {
    let signer = ZoneSigner::generate(n("m.test"), [7; 32]);
    let text = "$ORIGIN m.test.\n@ 60 SOA ns h 1 60 60 60 60\n@ 60 NS ns\nns 60 A 192.0.2.1\n";
    let records = parse_zone(text, "m.test").unwrap().axfr_records();
    let chain = |salt: &[u8]| {
        let mode = DenialMode::Nsec3(Nsec3Params {
            iterations: 0,
            salt: salt.to_vec(),
        });
        let mut signed = sign_zone_with(&records[1..], &signer, 1_700_000_000, &mode);
        signed.retain(|r| matches!(r.rtype, RecordType::NSEC3 | RecordType::NSEC3PARAM));
        signed
    };
    let nsec = sign_zone_with(&records[1..], &signer, 1_700_000_000, &DenialMode::Nsec);
    let is_link = |record: &Record| record.rtype == RecordType::NSEC3;
    let unfinished = chain(&[1]).into_iter().filter(is_link);
    let zone = Zone::from_records(nsec.iter().cloned().chain(unfinished).collect()).unwrap();
    assert_eq!(zone.denial.rtype(), RecordType::NSEC);
    assert_eq!(zone.denial.owners.len(), 2);

    let replaced = chain(&[2]).into_iter().filter(is_link);
    let refused = [[1, 1, 0, 0, 1, 0], [1, 0, 0, 1, 1, 0], [2, 0, 0, 0, 1, 0]]
        .map(|raw| Record::new(n("m.test"), 60, RData::Unknown(51, raw.to_vec())));
    let zone = Zone::from_records([&nsec[..], &refused].concat()).unwrap();
    assert_eq!(zone.denial.rtype(), RecordType::NSEC);
    let others = replaced.chain(refused).collect();
    let zone = Zone::from_records([nsec, chain(&[1]), others].concat()).unwrap();
    assert_eq!(zone.denial.nsec3_salt.as_deref(), Some(&[1][..]));
    assert_eq!(zone.denial.owners.len(), 2);
}

/// An unsigned zone with an NSEC3 for each of `linked`.
fn hashed_zone(text: &str, linked: &[&str], salt: &[u8]) -> Zone {
    let mut zone = parse_zone(text, "m.test").unwrap().axfr_records();
    zone.pop();
    let mut links: Vec<_> = linked.iter().map(|name| n(name)).collect();
    links.sort_by_cached_key(|name| nsec3_hash(name, salt, 0));
    let parameters = [&[1, 0, 0, 0, salt.len() as u8], salt].concat();
    let param = RData::Unknown(51, parameters.clone());
    zone.push(Record::new(n("m.test"), 60, param));
    for (at, name) in links.iter().enumerate() {
        let hash = |name| nsec3_hash(name, salt, 0);
        let next = hash(&links[(at + 1) % links.len()]);
        let mut raw = [&parameters[..], &[20], &next].concat();
        // Opt-out.
        raw[1] = 1;
        let owned = zone.iter().filter(|record| record.name == *name);
        let types: Vec<u16> = owned.map(|record| record.rtype.0).collect();
        push_type_bitmap(&types, &mut raw);
        let owner = n(&format!("{}.m.test", to_base32hex(&hash(name))));
        zone.push(Record::new(owner, 60, RData::Unknown(50, raw)));
    }
    Zone::from_records(zone).unwrap()
}

#[test]
fn a_delegation_left_out_of_the_chain_is_proven_from_above_it() {
    for salt in 0..32 {
        let left_out = to_base32hex(&nsec3_hash(&n("cut.above.m.test"), &[salt], 0));
        let text = format!("$ORIGIN m.test.\n@ 60 SOA ns h 1 60 60 60 60\n@ 60 NS ns\nns 60 A 192.0.2.1\ncut.above 60 NS ns.cut.above\n{left_out} 60 A 192.0.2.2\n");
        let zone = hashed_zone(&text, &["m.test", "ns.m.test"], &[salt]);
        let name = n("cut.above.m.test");
        let key = name.canonical_key();
        let found = zone.find(&key).unwrap();
        let What::Cut(node) = found.what else {
            panic!("위임이 아닙니다");
        };
        let mut proof = Proof::default();
        zone.prove_no_type(&key, found.at, &node, &mut proof);
        let sent = links_at(&zone, &proof);
        let used = nsec3_ds_absence_proof(&sent, &name).unwrap();
        assert_eq!(used.len(), sent.len(), "{sent:?}");

        let missing = n("x.y.above.m.test");
        let key = missing.canonical_key();
        let found = zone.find(&key).unwrap();
        assert!(matches!(found.what, What::Nothing));
        let mut proof = Proof::default();
        zone.prove_no_name(&key, found.at, &mut proof);
        let sent = links_at(&zone, &proof);
        assert!(
            nsec3_name_nonexistent_proof(&sent, &missing).is_some(),
            "{salt}: {sent:?}"
        );
    }
}

#[test]
fn the_longest_answer_holds_every_proof_it_needs() {
    let mut text = String::from("$ORIGIN m.test.\n@ 60 SOA ns h 1 60 60 60 60\n@ 60 NS ns\n");
    let mut names = vec!["m.test".to_string()];
    for at in 0..MAX_ALIASES {
        text.push_str(&format!("*.w{at} 60 CNAME x.w{}\n", at + 1));
        names.extend([format!("w{at}.m.test"), format!("*.w{at}.m.test")]);
    }
    for at in 0..200 {
        text.push_str(&format!("h{at} 60 A 192.0.2.1\n"));
        names.push(format!("h{at}.m.test"));
    }
    let names: Vec<&str> = names.iter().map(String::as_str).collect();
    let proofs = (0..40).map(|salt| {
        let zone = hashed_zone(&text, &names, &[salt]);
        let answer = zone.query_signed(&n("x.w0.m.test"), RecordType::A);
        assert_eq!((answer.rcode, answer.answers.len()), (3, MAX_ALIASES));
        let is_link = |record: &&Record| record.rtype == RecordType::NSEC3;
        answer.authority.iter().filter(is_link).count()
    });
    assert_eq!(proofs.max(), Some(MAX_PROOF));
}

#[test]
fn a_name_that_only_holds_an_nsec3_answers_as_if_it_did_not_exist() {
    let origin = n("hashed.test");
    let signer = ZoneSigner::generate(origin.clone(), [7; 32]);
    let mode = DenialMode::Nsec3(Nsec3Params {
        iterations: 0,
        salt: Vec::new(),
    });
    for (redirect, rcode, answers) in [("", 3, 0), ("@ 60 DNAME out.test.\n", 0, 2)] {
        let text = format!("$ORIGIN hashed.test.\n@ 60 SOA ns.out.test. h 1 60 60 60 60\n@ 60 NS ns.out.test.\n{redirect}");
        let records: Vec<Record> = parse_zone(&text, "hashed.test")
            .unwrap()
            .all_records()
            .collect();
        let signed = sign_zone_with(&records, &signer, 1_700_000_000, &mode);
        let chain = signed
            .iter()
            .find(|record| record.rtype == RecordType::NSEC3)
            .unwrap();
        let hashed = chain.name.clone();
        let zone = Zone::from_records(signed).unwrap();
        for qtype in [RecordType::A, RecordType::NSEC3] {
            let answer = zone.query(&hashed, qtype);
            assert_eq!(
                (answer.rcode, answer.answers.len()),
                (rcode, answers),
                "{answer:?}"
            );
        }
    }
    let zone = |below: &str| {
        let hash = "0".repeat(32);
        let text = format!("$ORIGIN hashed.test.\n@ 60 SOA ns h 1 60 60 60 60\n@ 60 NS ns\n{hash} 60 NSEC3 1 0 0 - {hash}\n{below}");
        parse_zone(&text, "hashed.test")
            .unwrap()
            .query(&n(&format!("{hash}.hashed.test")), RecordType::A)
            .rcode
    };
    assert_eq!(zone(""), 3);
    assert_eq!(zone(&format!("{} 60 A 192.0.2.1\n", "0".repeat(32))), 0);
    assert_eq!(
        zone(&format!("below.{} 60 A 192.0.2.1\n", "0".repeat(32))),
        0
    );
}
