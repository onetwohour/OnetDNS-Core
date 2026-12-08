use std::net::Ipv4Addr;

use onetdns_proto::{RData, Soa};

use super::*;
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
}
