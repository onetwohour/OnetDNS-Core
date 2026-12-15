use std::net::Ipv4Addr;

use onetdns_proto::{RData, Soa};

use super::*;
use crate::chain::MAX_SIGNATURE_VERIFICATIONS;
use crate::sign::{pick_denial_nsecs, sign_zone, ZoneSigner};
use crate::testing::{p256_key, sign};

const NOW: u64 = 1_700_000_000;

fn name(text: &str) -> Name {
    Name::from_str(text).unwrap()
}

/// The signatures in `signed` over each of `records`.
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

    // The expanded answer carries the wildcard's own signature under the queried name.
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

#[test]
#[expect(clippy::too_many_lines)]
fn a_denial_keeps_only_the_records_it_validated() {
    let apex = name("example.test");
    let signer = ZoneSigner::generate(apex.clone(), [45u8; 32]);
    let soa = Record::new(
        apex.clone(),
        300,
        RData::soa(Soa {
            mname: name("ns.example.test"),
            rname: name("admin.example.test"),
            serial: 1,
            refresh: 3600,
            retry: 600,
            expire: 86400,
            minimum: 300,
        }),
    );
    let host = |owner: &str| Record::new(name(owner), 300, RData::A(Ipv4Addr::new(192, 0, 2, 1)));
    let signed = sign_zone(
        &[
            soa,
            host("a.example.test"),
            host("m.example.test"),
            host("z.example.test"),
        ],
        &signer,
        NOW,
    );
    // Every NSEC in the zone, so the proof has to be picked out of them.
    let authorities = with_signatures(
        &signed,
        &[
            of_type(&signed, RecordType::SOA),
            of_type(&signed, RecordType::NSEC),
        ]
        .concat(),
    );
    let keys = [signer.dnskey()];
    let zone = ZoneKeys {
        apex: &apex,
        keys: &keys,
        now: NOW as u32,
        nsec3_max_iterations: 0,
    };

    let missing = name("b.example.test");
    let Denial::Proven { records, opt_out } = validate_denial(
        &missing,
        RecordType::A,
        true,
        &authorities,
        &zone,
        &mut VerificationBudget::new(),
    ) else {
        panic!("서명된 부재 증명을 받아들이지 않았습니다");
    };
    assert!(!opt_out);
    let nsec_owners: Vec<String> = records
        .iter()
        .filter(|record| record.rtype == RecordType::NSEC)
        .map(|record| record.name.to_ascii_lower())
        .collect();
    assert_eq!(nsec_owners, ["a.example.test", "example.test"]);
    assert_eq!(of_type(&records, RecordType::SOA).len(), 1);
    assert_eq!(
        of_type(&records, RecordType::RRSIG).len(),
        3,
        "SOA 와 증명에 쓴 NSEC 의 서명만 남아야 합니다"
    );

    assert_eq!(
        validate_denial(
            &name("m.example.test"),
            RecordType::A,
            true,
            &authorities,
            &zone,
            &mut VerificationBudget::new(),
        ),
        Denial::Unproven {
            excessive_nsec3: false
        },
        "있는 이름의 NXDOMAIN 을 증명했습니다"
    );
    assert!(
        matches!(
            validate_denial(
                &name("m.example.test"),
                RecordType::AAAA,
                false,
                &authorities,
                &zone,
                &mut VerificationBudget::new(),
            ),
            Denial::Proven { .. }
        ),
        "있는 이름에 없는 형식의 NODATA 를 증명하지 못했습니다"
    );

    let unsigned_soa: Vec<Record> = authorities
        .iter()
        .filter(|record| {
            !(record.rtype == RecordType::RRSIG
                && Rrsig::from_record(record)
                    .is_some_and(|rrsig| rrsig.type_covered == RecordType::SOA.0))
        })
        .cloned()
        .collect();
    assert!(
        matches!(
            validate_denial(
                &missing,
                RecordType::A,
                true,
                &unsigned_soa,
                &zone,
                &mut VerificationBudget::new(),
            ),
            Denial::Unproven { .. }
        ),
        "서명 없는 SOA 로 부재를 증명했습니다"
    );

    // Each denial is a validation of its own; only failures carry over within the response.
    let budget = &mut VerificationBudget::new();
    for _ in 0..MAX_SIGNATURE_VERIFICATIONS {
        assert!(
            matches!(
                validate_denial(&missing, RecordType::A, true, &authorities, &zone, budget),
                Denial::Proven { .. }
            ),
            "앞선 검증에서 서명이 맞은 연산까지 세어 부재 증명을 거부했습니다"
        );
    }
}

/// Each of `types` as a one-record RRset at `owner` in `example.test`, with its signature.
fn signed_rrsets(signer: &ZoneSigner, owner: &Name, types: &[u16]) -> Vec<Record> {
    let records: Vec<Record> = types
        .iter()
        .map(|&rtype| Record::new(owner.clone(), 300, RData::Unknown(rtype, vec![rtype as u8])))
        .collect();
    with_signatures(&sign_zone(&records, signer, NOW), &records)
}

/// The types of the RRsets in `records`, in order.
fn rrset_types(records: &[Record]) -> Vec<u16> {
    records
        .iter()
        .filter(|record| record.rtype != RecordType::RRSIG)
        .map(|record| record.rtype.0)
        .collect()
}

/// One response may take several validations, as a forward answer does for each alias it follows.
/// A signature that verifies counts only against its own validation, so a long chain validates, but
/// the failures add up across the response.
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
    // The owner's RRset with `broken` failing copies of its signature ahead of the real one.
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
    for index in 0..2 * MAX_SIGNATURE_VERIFICATIONS {
        assert!(
            check(index, 0, &mut budget),
            "검증이 모두 성공한 응답을 검증 횟수가 많다는 이유로 거부했습니다"
        );
    }

    let mut budget = VerificationBudget::new();
    assert!(check(0, MAX_SIGNATURE_VERIFICATIONS - 2, &mut budget));
    assert!(
        check(1, 1, &mut budget),
        "응답에 남은 예산으로 할 수 있는 검증을 거부했습니다"
    );
    assert!(
        !check(2, 1, &mut budget),
        "응답 하나에서 실패한 검증이 예산을 넘었습니다"
    );
    assert!(check(2, 1, &mut VerificationBudget::new()));
}

#[test]
fn an_any_answer_keeps_the_rrsets_one_budget_covers() {
    let apex = name("example.test");
    let host = name("host.example.test");
    let signer = ZoneSigner::generate(apex.clone(), [46u8; 32]);
    let types: Vec<u16> = (0..MAX_SIGNATURE_VERIFICATIONS as u16 + 2)
        .map(|offset| 65280 + offset)
        .collect();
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
        types[..MAX_SIGNATURE_VERIFICATIONS],
        "응답 하나의 예산이 닿는 RRset 까지만 응답 순서대로 남아야 합니다"
    );
    assert_eq!(
        of_type(&valid.records, RecordType::RRSIG).len(),
        MAX_SIGNATURE_VERIFICATIONS,
        "남긴 RRset 마다 그 서명이 남아야 합니다"
    );
    assert!(valid.wildcard_proof.is_empty());

    // Signatures that do not verify, ahead of the real one, spend the budget before any RRset
    // validates.
    let real = &of_type(&answers, RecordType::RRSIG)[0];
    let mut broken = Rrsig::from_record(real).unwrap();
    broken.signature[0] ^= 1;
    let broken = Record::new(
        host.clone(),
        300,
        RData::Unknown(RecordType::RRSIG.0, broken.rdata_bytes()),
    );
    let mut spent = vec![answers[0].clone()];
    spent.extend(std::iter::repeat_n(broken, MAX_SIGNATURE_VERIFICATIONS));
    spent.extend(answers[1..].iter().cloned());
    assert!(
        validate_answer(
            &host,
            RecordType::ANY,
            &spent,
            &[],
            &zone,
            &mut VerificationBudget::new()
        )
        .is_none(),
        "검증한 RRset 이 하나도 없는 ANY 응답을 받아들였습니다"
    );
}

#[test]
fn an_any_answer_with_one_rrset_that_fails_is_bogus() {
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
    };
    assert!(check(&answers).is_some());

    let mut forged = answers.clone();
    forged[1].rdata = RData::Unknown(65281, vec![0xff]);
    assert!(
        check(&forged).is_none(),
        "서명이 맞지 않는 RRset 을 빼고 나머지를 받아들였습니다"
    );

    let mut unsigned = answers.clone();
    unsigned.push(Record::new(
        host.clone(),
        300,
        RData::A(Ipv4Addr::new(192, 0, 2, 9)),
    ));
    assert!(
        check(&unsigned).is_none(),
        "서명 없는 RRset 이 섞인 응답을 받아들였습니다"
    );

    assert!(
        check(&of_type(&answers, RecordType::RRSIG)).is_none(),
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
fn rrsets_expanded_from_one_wildcard_share_its_proof() {
    let apex = name("example.test");
    let wildcard = name("*.wild.example.test");
    let qname = name("host.wild.example.test");
    let signer = ZoneSigner::generate(apex.clone(), [49u8; 32]);
    // Checking the proof for each RRset would need twice the budget these take with one check.
    let types: Vec<u16> = (0..MAX_SIGNATURE_VERIFICATIONS as u16 - 2)
        .map(|offset| 65280 + offset)
        .collect();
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
        types,
        "같은 와일드카드에서 펼친 RRset 마다 증명을 다시 확인했습니다"
    );
    assert_eq!(
        of_type(&valid.wildcard_proof, RecordType::NSEC).len(),
        1,
        "증명은 한 번만 실려야 합니다"
    );
}
