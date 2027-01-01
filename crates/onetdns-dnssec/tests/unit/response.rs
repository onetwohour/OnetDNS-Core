use std::net::Ipv4Addr;

use onetdns_proto::{RData, Soa};

use super::*;
use crate::sign::{
    pick_denial_nsecs, sign_zone, sign_zone_with, DenialMode, Nsec3Params, ZoneSigner,
};
use crate::testing::{p256_key, sign};
use crate::{hash_covers, nsec3_hash, Nsec3};

const NOW: u64 = 1_700_000_000;

fn name(text: &str) -> Name {
    Name::from_str(text).unwrap()
}

fn with_signatures(signed: &[Record], records: &[Record]) -> Vec<Record> {
    let mut out = records.to_vec();
    for record in records {
        out.extend(
            signed
                .iter()
                .filter(|candidate| {
                    candidate.rtype == RecordType::RRSIG
                        && candidate.name.eq_ignore_case(&record.name)
                        && Rrsig::from_record(candidate)
                            .is_some_and(|rrsig| rrsig.type_covered == record.rtype.0)
                })
                .cloned(),
        );
    }
    out
}

fn of_type(records: &[Record], rtype: RecordType) -> Vec<Record> {
    records
        .iter()
        .filter(|record| record.rtype == rtype)
        .cloned()
        .collect()
}

#[test]
fn an_nsec3_wildcard_answer_needs_only_the_cover_of_the_name_asked_for() {
    let apex = name("example.test");
    let qname = name("a.host.wild.example.test");
    let signer = ZoneSigner::generate(apex.clone(), [44u8; 32]);
    let owners = [
        "example.test",
        "*.wild.example.test",
        "b.example.test",
        "c.example.test",
    ];
    let records =
        owners.map(|owner| Record::new(name(owner), 300, RData::A(Ipv4Addr::new(192, 0, 2, 44))));
    let mode = DenialMode::Nsec3(Nsec3Params {
        iterations: 0,
        salt: vec![7],
    });
    let signed = sign_zone_with(&records, &signer, NOW, &mode);
    let chain = of_type(&signed, RecordType::NSEC3);
    let next_closer = nsec3_hash(&name("host.wild.example.test"), &[7], 0);
    let (cover, others): (Vec<Record>, Vec<Record>) = chain.into_iter().partition(|record| {
        let owner = onetdns_core::from_base32hex(record.name.labels().first().unwrap()).unwrap();
        hash_covers(
            &owner,
            &Nsec3::from_record(record).unwrap().next_hashed,
            &next_closer,
        )
    });
    assert_eq!((cover.len(), others.len()), (1, 4));
    let keys = [signer.dnskey()];
    let zone = ZoneKeys {
        apex: &apex,
        keys: &keys,
        now: NOW as u32,
        nsec3_max_iterations: 0,
    };
    let proven = |records: &[Record]| {
        let authorities = with_signatures(&signed, records);
        let budget = &mut VerificationBudget::new();
        wildcard_expansion_proof(&authorities, &qname, 3, &zone, budget).is_some()
    };
    assert!(proven(&cover));
    assert!(!proven(&others));
}

#[test]
fn wildcard_expansion_requires_authenticated_denial_proof() {
    let apex = name("example.test");
    let qname = name("host.wild.example.test");
    let signer = ZoneSigner::generate(apex.clone(), [44u8; 32]);
    let signed = sign_zone(
        &[Record::new(
            name("*.wild.example.test"),
            300,
            RData::A(Ipv4Addr::new(192, 0, 2, 44)),
        )],
        &signer,
        NOW,
    );
    let proof = pick_denial_nsecs(&of_type(&signed, RecordType::NSEC), &qname, true);
    let mut authorities = with_signatures(&signed, &proof);
    let keys = [signer.dnskey()];
    let zone = ZoneKeys {
        apex: &apex,
        keys: &keys,
        now: NOW as u32,
        nsec3_max_iterations: 0,
    };
    let mut budget = VerificationBudget::new();
    assert!(wildcard_expansion_proof(&authorities, &qname, 3, &zone, &mut budget).is_some());

    let expanded: Vec<Record> = with_signatures(&signed, &of_type(&signed, RecordType::A))
        .into_iter()
        .map(|record| Record {
            name: qname.clone(),
            ..record
        })
        .collect();
    let valid = validate_answer(
        &qname,
        RecordType::A,
        &expanded,
        &authorities,
        &zone,
        &mut VerificationBudget::new(),
    )
    .expect("증명이 붙은 와일드카드 응답을 거부했습니다");
    assert_eq!(valid.records.len(), 2, "RRset 과 그 서명이 남아야 합니다");
    assert_eq!(of_type(&valid.wildcard_proof, RecordType::NSEC).len(), 1);
    assert_eq!(
        of_type(&valid.wildcard_proof, RecordType::RRSIG).len(),
        1,
        "증명에 쓴 NSEC 의 서명이 남아야 합니다"
    );
    assert!(
        validate_answer(
            &qname,
            RecordType::A,
            &expanded,
            &[],
            &zone,
            &mut VerificationBudget::new(),
        )
        .is_none(),
        "증명 없는 와일드카드 응답을 받아들였습니다"
    );

    let (signing_key, dnskey) = p256_key(44);
    authorities.retain(|record| record.rtype != RecordType::RRSIG);
    for nsec in &proof {
        let rrsig = sign(
            &signing_key,
            &dnskey,
            ".",
            RecordType::NSEC.0,
            std::slice::from_ref(nsec),
        );
        authorities.push(Record::new(
            nsec.name.clone(),
            3600,
            RData::Unknown(RecordType::RRSIG.0, rrsig.rdata_bytes()),
        ));
    }
    let other_keys = [dnskey];
    let other_zone = ZoneKeys {
        keys: &other_keys,
        ..zone
    };
    let mut budget = VerificationBudget::new();
    assert!(
        wildcard_expansion_proof(&authorities, &qname, 3, &other_zone, &mut budget).is_none(),
        "유효한 키로 서명했어도 NSEC 서명자가 영역 꼭대기와 다르면 거부해야 합니다"
    );

    let mut budget = VerificationBudget::new();
    assert!(wildcard_expansion_proof(
        &[],
        &qname,
        3,
        &ZoneKeys {
            keys: &keys,
            ..other_zone
        },
        &mut budget
    )
    .is_none());
}

#[test]
fn a_ds_belongs_to_the_zone_above_its_owner() {
    let child = name("child.example.test");
    assert!(zone_holds(&name("example.test"), &child, RecordType::DS));
    assert!(
        !zone_holds(&child, &child, RecordType::DS),
        "자식 영역이 자기 DS 를 가진다고 판정했습니다"
    );
    assert!(zone_holds(&child, &child, RecordType::DNSKEY));
    assert!(!zone_holds(&name("other.test"), &child, RecordType::A));
    assert!(
        zone_holds(&Name::root(), &Name::root(), RecordType::DS),
        "루트는 위가 없으니 자기 DS 의 부재를 스스로 증명합니다"
    );
}

struct Denied {
    signer: ZoneSigner,
    authorities: Vec<Record>,
}

impl Denied {
    fn new() -> Self {
        let apex = name("example.test");
        let signer = ZoneSigner::generate(apex.clone(), [45u8; 32]);
        let soa = RData::soa(Soa {
            mname: name("ns.example.test"),
            rname: name("admin.example.test"),
            serial: 1,
            refresh: 3600,
            retry: 600,
            expire: 86400,
            minimum: 300,
        });
        let host = |owner| Record::new(name(owner), 300, RData::A(Ipv4Addr::new(192, 0, 2, 1)));
        let mut records = vec![Record::new(apex, 300, soa)];
        records.extend(["a.example.test", "m.example.test", "z.example.test"].map(host));
        let signed = sign_zone(&records, &signer, NOW);
        let proof = [RecordType::SOA, RecordType::NSEC].map(|rtype| of_type(&signed, rtype));
        let authorities = with_signatures(&signed, &proof.concat());
        Self {
            signer,
            authorities,
        }
    }

    fn validate(
        &self,
        qname: &str,
        qtype: RecordType,
        nxdomain: bool,
        budget: &mut VerificationBudget,
    ) -> Denial {
        let keys = [self.signer.dnskey()];
        let zone = ZoneKeys {
            apex: &name("example.test"),
            keys: &keys,
            now: NOW as u32,
            nsec3_max_iterations: 0,
        };
        validate_denial(
            &name(qname),
            qtype,
            nxdomain,
            &self.authorities,
            &zone,
            budget,
        )
    }
}

#[test]
fn a_denial_keeps_only_the_records_it_validated() {
    let budget = &mut VerificationBudget::new();
    let denial = Denied::new().validate("b.example.test", RecordType::A, true, budget);
    let Denial::Proven { records, opt_out } = denial else {
        panic!("서명된 부재 증명을 받아들이지 않았습니다");
    };
    assert!(!opt_out);
    let nsecs = of_type(&records, RecordType::NSEC);
    let owners: Vec<String> = nsecs
        .iter()
        .map(|nsec| nsec.name.to_ascii_lower())
        .collect();
    assert_eq!(owners, ["a.example.test", "example.test"]);
    assert_eq!(of_type(&records, RecordType::SOA).len(), 1);
    assert_eq!(of_type(&records, RecordType::RRSIG).len(), 1 + nsecs.len());
}

#[test]
fn a_name_with_records_is_denied_only_the_types_it_lacks() {
    let zone = Denied::new();
    let budget = &mut VerificationBudget::new();
    assert_eq!(
        zone.validate("m.example.test", RecordType::A, true, budget),
        Denial::Unproven {
            excessive_nsec3: false
        }
    );
    let lacking = zone.validate("m.example.test", RecordType::AAAA, false, budget);
    assert!(matches!(lacking, Denial::Proven { .. }), "{lacking:?}");
}

#[test]
fn a_denial_needs_a_signed_soa() {
    let mut zone = Denied::new();
    zone.authorities.retain(|record| {
        let signature = Rrsig::from_record(record);
        signature.is_none_or(|signature| signature.type_covered != RecordType::SOA.0)
    });
    let budget = &mut VerificationBudget::new();
    let denial = zone.validate("b.example.test", RecordType::A, true, budget);
    assert!(matches!(denial, Denial::Unproven { .. }), "{denial:?}");
}

#[test]
fn a_denial_needs_every_record_of_its_proof_signed() {
    for unsigned in ["a.example.test", "example.test"] {
        let mut zone = Denied::new();
        zone.authorities.retain(|record| {
            record.name != name(unsigned)
                || Rrsig::from_record(record)
                    .is_none_or(|signature| signature.type_covered != RecordType::NSEC.0)
        });
        let budget = &mut VerificationBudget::new();
        let denial = zone.validate("b.example.test", RecordType::A, true, budget);
        assert!(matches!(denial, Denial::Unproven { .. }), "{unsigned}");
    }
    let zone = ZoneKeys {
        apex: &name("example.test"),
        keys: &[],
        now: NOW as u32,
        nsec3_max_iterations: 0,
    };
    assert!(
        !proof_validates(&[], &[], &zone, &mut VerificationBudget::new()),
        "레코드가 없는 증명을 받아들였습니다"
    );
}

#[test]
fn a_signature_that_verifies_costs_a_denial_nothing() {
    let zone = Denied::new();
    let budget = &mut VerificationBudget::new();
    for _ in 0..64 {
        let denial = zone.validate("b.example.test", RecordType::A, true, budget);
        assert!(matches!(denial, Denial::Proven { .. }), "{denial:?}");
    }
}

fn signed_rrsets(signer: &ZoneSigner, owner: &Name, types: &[u16]) -> Vec<Record> {
    let records: Vec<Record> = types
        .iter()
        .map(|&rtype| Record::new(owner.clone(), 300, RData::Unknown(rtype, vec![rtype as u8])))
        .collect();
    with_signatures(&sign_zone(&records, signer, NOW), &records)
}

fn rrset_types(records: &[Record]) -> Vec<u16> {
    records
        .iter()
        .filter(|record| record.rtype != RecordType::RRSIG)
        .map(|record| record.rtype.0)
        .collect()
}

#[test]
fn the_validations_of_one_response_share_its_failures() {
    let apex = name("example.test");
    let signer = ZoneSigner::generate(apex.clone(), [47u8; 32]);
    let keys = [signer.dnskey()];
    let zone = ZoneKeys {
        apex: &apex,
        keys: &keys,
        now: NOW as u32,
        nsec3_max_iterations: 0,
    };
    let rtype = RecordType(65280);
    let host = |index: usize| name(&format!("h{index}.example.test"));
    let answer = |owner: &Name, broken: usize| {
        let rrset = signed_rrsets(&signer, owner, &[rtype.0]);
        let real = of_type(&rrset, RecordType::RRSIG).remove(0);
        let mut forged = Rrsig::from_record(&real).unwrap();
        forged.signature[0] ^= 1;
        let forged = Record::new(
            owner.clone(),
            300,
            RData::Unknown(RecordType::RRSIG.0, forged.rdata_bytes()),
        );
        let mut records = of_type(&rrset, rtype);
        records.extend(std::iter::repeat_n(forged, broken));
        records.push(real);
        records
    };
    let check = |index: usize, broken: usize, budget: &mut VerificationBudget| {
        let owner = host(index);
        validate_answer(&owner, rtype, &answer(&owner, broken), &[], &zone, budget).is_some()
    };

    let mut budget = VerificationBudget::new();
    for index in 0..64 {
        assert!(
            check(index, 0, &mut budget),
            "검증이 모두 성공한 응답을 검증 횟수가 많다는 이유로 거부했습니다"
        );
    }

    assert!(
        check(0, 1, &mut VerificationBudget::new()),
        "틀린 서명 하나 뒤의 진짜 서명을 거부했습니다"
    );
    assert!(!check(0, 2, &mut VerificationBudget::new()));
    let mut budget = VerificationBudget::new();
    assert!(check(0, 0, &mut budget));
    assert!(
        check(1, 2, &mut budget),
        "앞서 검증된 서명만큼 실패를 더 받아들여야 합니다"
    );
    assert!(
        !check(2, 2, &mut budget),
        "실패한 검사가 검증된 검사보다 둘 넘게 많아졌습니다"
    );
}

#[test]
fn an_any_answer_keeps_its_first_rrset() {
    let apex = name("example.test");
    let host = name("host.example.test");
    let signer = ZoneSigner::generate(apex.clone(), [46u8; 32]);
    let types = [65280, 65281, 65282];
    let answers = signed_rrsets(&signer, &host, &types);
    let keys = [signer.dnskey()];
    let zone = ZoneKeys {
        apex: &apex,
        keys: &keys,
        now: NOW as u32,
        nsec3_max_iterations: 0,
    };

    let mut budget = VerificationBudget::new();
    let valid = validate_answer(&host, RecordType::ANY, &answers, &[], &zone, &mut budget)
        .expect("서명된 ANY 응답을 거부했습니다");
    assert_eq!(
        rrset_types(&valid.records),
        [types[0]],
        "ANY 답에는 첫 RRset 만 남아야 합니다"
    );
    assert_eq!(
        of_type(&valid.records, RecordType::RRSIG).len(),
        1,
        "남긴 RRset 의 서명이 함께 남아야 합니다"
    );
    assert!(valid.wildcard_proof.is_empty());

    let real = &of_type(&answers, RecordType::RRSIG)[0];
    let mut broken = Rrsig::from_record(real).unwrap();
    broken.signature[0] ^= 1;
    let broken = Record::new(
        host.clone(),
        300,
        RData::Unknown(RecordType::RRSIG.0, broken.rdata_bytes()),
    );
    let after_broken = |count: usize| {
        let mut records = vec![answers[0].clone()];
        records.extend(std::iter::repeat_n(broken.clone(), count));
        records.extend(answers[1..].iter().cloned());
        validate_answer(
            &host,
            RecordType::ANY,
            &records,
            &[],
            &zone,
            &mut VerificationBudget::new(),
        )
    };
    assert!(after_broken(1).is_some());
    assert!(
        after_broken(2).is_none(),
        "첫 RRset 이 예산 안에서 검증되지 않은 ANY 응답을 받아들였습니다"
    );
}

#[test]
fn an_any_answer_is_judged_by_its_first_rrset() {
    let apex = name("example.test");
    let host = name("host.example.test");
    let signer = ZoneSigner::generate(apex.clone(), [47u8; 32]);
    let answers = signed_rrsets(&signer, &host, &[65280, 65281, 65282]);
    let keys = [signer.dnskey()];
    let zone = ZoneKeys {
        apex: &apex,
        keys: &keys,
        now: NOW as u32,
        nsec3_max_iterations: 0,
    };
    let check = |answers: &[Record]| {
        validate_answer(
            &host,
            RecordType::ANY,
            answers,
            &[],
            &zone,
            &mut VerificationBudget::new(),
        )
        .map(|valid| rrset_types(&valid.records))
    };
    assert_eq!(check(&answers), Some(vec![65280]));

    let mut forged = answers.clone();
    forged[1].rdata = RData::Unknown(65281, vec![0xff]);
    assert_eq!(
        check(&forged),
        Some(vec![65280]),
        "검증하지 않은 RRset 을 답에 남겼습니다"
    );
    forged[0].rdata = RData::Unknown(65280, vec![0xff]);
    assert_eq!(
        check(&forged),
        None,
        "서명이 맞지 않는 첫 RRset 을 받아들였습니다"
    );

    let mut unsigned = answers.clone();
    unsigned.insert(
        0,
        Record::new(host.clone(), 300, RData::A(Ipv4Addr::new(192, 0, 2, 9))),
    );
    assert_eq!(
        check(&unsigned),
        None,
        "서명 없는 첫 RRset 을 받아들였습니다"
    );

    assert_eq!(
        check(&of_type(&answers, RecordType::RRSIG)),
        None,
        "서명만 있는 응답을 받아들였습니다"
    );
}

#[test]
fn an_any_answer_leaves_out_what_its_zone_does_not_hold() {
    let apex = name("example.test");
    let signer = ZoneSigner::generate(apex.clone(), [48u8; 32]);
    let mut answers = signed_rrsets(&signer, &apex, &[65280]);
    // At the apex the DS belongs to the zone above, whose keys are not these.
    answers.insert(
        0,
        Record::new(
            apex.clone(),
            300,
            RData::Unknown(RecordType::DS.0, vec![0; 36]),
        ),
    );
    let keys = [signer.dnskey()];
    let zone = ZoneKeys {
        apex: &apex,
        keys: &keys,
        now: NOW as u32,
        nsec3_max_iterations: 0,
    };

    let valid = validate_answer(
        &apex,
        RecordType::ANY,
        &answers,
        &[],
        &zone,
        &mut VerificationBudget::new(),
    )
    .expect("영역 꼭대기의 ANY 응답을 거부했습니다");
    assert_eq!(
        rrset_types(&valid.records),
        [65280],
        "위 영역의 DS 는 이 영역의 키로 검증하지 않고 빼야 합니다"
    );
    assert!(
        validate_answer(
            &name("other.test"),
            RecordType::ANY,
            &answers,
            &[],
            &zone,
            &mut VerificationBudget::new(),
        )
        .is_none(),
        "영역 밖 이름의 ANY 응답을 받아들였습니다"
    );
}

#[test]
fn an_any_answer_expanded_from_a_wildcard_carries_its_proof() {
    let apex = name("example.test");
    let wildcard = name("*.wild.example.test");
    let qname = name("host.wild.example.test");
    let signer = ZoneSigner::generate(apex.clone(), [49u8; 32]);
    let types = [65280, 65281];
    let signed_wildcard = signed_rrsets(&signer, &wildcard, &types);
    let expanded: Vec<Record> = signed_wildcard
        .into_iter()
        .map(|record| Record {
            name: qname.clone(),
            ..record
        })
        .collect();
    let zone_records: Vec<Record> = types
        .iter()
        .map(|&rtype| {
            Record::new(
                wildcard.clone(),
                300,
                RData::Unknown(rtype, vec![rtype as u8]),
            )
        })
        .collect();
    let signed = sign_zone(&zone_records, &signer, NOW);
    let proof = pick_denial_nsecs(&of_type(&signed, RecordType::NSEC), &qname, true);
    let authorities = with_signatures(&signed, &proof);
    let keys = [signer.dnskey()];
    let zone = ZoneKeys {
        apex: &apex,
        keys: &keys,
        now: NOW as u32,
        nsec3_max_iterations: 0,
    };

    let valid = validate_answer(
        &qname,
        RecordType::ANY,
        &expanded,
        &authorities,
        &zone,
        &mut VerificationBudget::new(),
    )
    .expect("와일드카드에서 펼친 ANY 응답을 거부했습니다");
    assert_eq!(
        rrset_types(&valid.records),
        [types[0]],
        "ANY 답에는 첫 RRset 만 남아야 합니다"
    );
    assert_eq!(
        of_type(&valid.wildcard_proof, RecordType::NSEC).len(),
        1,
        "펼친 RRset 의 증명이 실려야 합니다"
    );
}
