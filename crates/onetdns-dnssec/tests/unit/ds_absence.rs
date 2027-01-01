use super::*;

use onetdns_proto::RData;

use crate::sign::{sign_zone_with, DenialMode, Nsec3Params, ZoneSigner};
use crate::testing::{a_record, nsec_record, p256_key, rrsig_rec, sign};

struct SignedParent {
    apex: Name,
    signer: ZoneSigner,
    nsec: Vec<Record>,
    nsec3: Vec<Record>,
    rrsigs: Vec<Record>,
}

impl SignedParent {
    const NOW: u32 = 1_700_000_000;

    fn new(mode: &DenialMode) -> Self {
        let name = |text: &str| Name::from_str(text).unwrap();
        let apex = name("example");
        let signer = ZoneSigner::generate(apex.clone(), [41; 32]);
        let soa = RData::soa(onetdns_proto::Soa {
            mname: name("ns.example"),
            rname: name("admin.example"),
            serial: 1,
            refresh: 3600,
            retry: 600,
            expire: 86400,
            minimum: 300,
        });
        let zone = [
            Record::new(apex.clone(), 3600, soa),
            Record::new(apex.clone(), 3600, RData::Ns(name("ns.example"))),
            a_record("ns.example", 3600, [192, 0, 2, 1]),
            a_record("a.b.example", 3600, [192, 0, 2, 2]),
            Record::new(
                name("insecure.example"),
                3600,
                RData::Ns(name("ns.elsewhere")),
            ),
            Record::new(name("moved.example"), 3600, RData::Dname(name("elsewhere"))),
        ];
        let signed = sign_zone_with(&zone, &signer, u64::from(Self::NOW), mode);
        let records = |rtype: RecordType| {
            let held = signed.iter().filter(|record| record.rtype == rtype);
            held.cloned().collect::<Vec<Record>>()
        };
        Self {
            nsec: records(RecordType::NSEC),
            nsec3: records(RecordType::NSEC3),
            rrsigs: records(RecordType::RRSIG),
            apex,
            signer,
        }
    }

    fn classify(&self, child: &str, rrsigs: &[Record]) -> DsAbsence {
        let evidence = DenialEvidence {
            nsec: &self.nsec,
            nsec3: &self.nsec3,
            rrsigs,
        };
        let child = Name::from_str(child).unwrap();
        classify_ds_absence(
            &self.apex,
            &self.signer.dnskeys(),
            &evidence,
            &child,
            Self::NOW,
        )
    }
}

#[test]
fn a_missing_ds_is_judged_by_what_the_parent_signed() {
    let (sk_root, k_root) = p256_key(21);
    let (root, child) = (Name::root(), Name::from_str("test").unwrap());
    let classify = |records: &[Record], rrsigs: &[Record], name: &Name| {
        let denial = DenialEvidence {
            nsec: records,
            nsec3: &[],
            rrsigs,
        };
        classify_ds_absence(&root, std::slice::from_ref(&k_root), &denial, name, 1000)
    };
    let signed_by = |signer: &str, nsec: &[Record]| {
        let signature = sign(&sk_root, &k_root, signer, RecordType::NSEC.0, nsec);
        [rrsig_rec("test", &signature)]
    };

    let delegation = [nsec_record("test", "zzz", &[2, 46, 47])];
    let signature = signed_by(".", &delegation);
    for asked in ["test", "TEST"] {
        assert_eq!(
            classify(&delegation, &signature, &Name::from_str(asked).unwrap()),
            DsAbsence::InsecureDelegation
        );
    }
    assert_eq!(
        classify(&delegation, &signed_by("test", &delegation), &child),
        DsAbsence::Unproven,
        "부모 영역이 아닌 서명자의 증명은 받지 않는다"
    );

    let leaf = [nsec_record("test", "zzz", &[1, 46, 47])];
    let signature = signed_by(".", &leaf);
    assert_eq!(
        classify(&leaf, &signature, &child),
        DsAbsence::NotACut,
        "NS 없는 이름의 DS 부재는 서명되지 않은 위임의 증명이 아니다"
    );
    assert_eq!(
        classify(&leaf, &signature, &Name::from_str("tp").unwrap()),
        DsAbsence::Nonexistent,
        "구간에 덮인 이름은 RRset이 없으므로 위임일 수 없다"
    );
    assert_eq!(classify(&leaf, &[], &child), DsAbsence::Unproven);

    let before_a_deeper_name = [nsec_record("test", "x.zzz", &[1, 46, 47])];
    assert_eq!(
        classify(
            &before_a_deeper_name,
            &signed_by(".", &before_a_deeper_name),
            &Name::from_str("tp").unwrap()
        ),
        DsAbsence::Nonexistent,
        "다음 이름이 물은 이름 아래에 있을 때만 물은 이름이 있는 것이다"
    );

    for (held, why) in [
        (
            6,
            "SOA가 있는 NSEC은 자식 쪽 apex의 것이라 위임 증명이 아니다",
        ),
        (43, "DS가 있다고 적은 NSEC은 DS의 부재를 증명하지 않는다"),
    ] {
        let nsec = [nsec_record("test", "zzz", &[2, held, 46, 47])];
        let judged = classify(&nsec, &signed_by(".", &nsec), &child);
        assert_eq!(judged, DsAbsence::Unproven, "{why}");
    }
}

#[test]
fn names_at_any_depth_are_placed_by_the_parent_chain() {
    for mode in [DenialMode::Nsec, DenialMode::Nsec3(Nsec3Params::default())] {
        let parent = SignedParent::new(&mode);
        for (child, absence, why) in [
            (
                "b.example",
                DsAbsence::NotACut,
                "빈 중간 노드 아래에는 이름이 있습니다",
            ),
            ("c.example", DsAbsence::Nonexistent, "없는 이름입니다"),
            ("x.c.example", DsAbsence::Nonexistent, "없는 이름입니다"),
            (
                "a.b.example",
                DsAbsence::NotACut,
                "두 라벨 아래의 이름도 부모 영역 안에 있습니다",
            ),
            (
                "insecure.example",
                DsAbsence::InsecureDelegation,
                "서명되지 않은 위임입니다",
            ),
            (
                "x.y.insecure.example",
                DsAbsence::Unproven,
                "위임 아래는 부모의 체인이 말해 주지 않습니다",
            ),
            (
                "x.moved.example",
                DsAbsence::Unproven,
                "DNAME 아래는 부모의 체인이 말해 주지 않습니다",
            ),
        ] {
            let judged = parent.classify(child, &parent.rrsigs);
            assert_eq!(judged, absence, "{mode:?}: {child}: {why}");
        }
    }
}

#[test]
fn a_ds_absence_needs_every_record_of_its_proof_signed() {
    let nsec3 = DenialMode::Nsec3(Nsec3Params::default());
    for (mode, child, proof) in [
        (&DenialMode::Nsec, "b.example", 1),
        (&DenialMode::Nsec, "insecure.example", 1),
        (&DenialMode::Nsec, "c.example", 1),
        (&nsec3, "b.example", 1),
        (&nsec3, "insecure.example", 1),
        (&nsec3, "c.example", 2),
    ] {
        let parent = SignedParent::new(mode);
        let whole = parent.classify(child, &parent.rrsigs);
        assert_ne!(whole, DsAbsence::Unproven);
        let needed = parent.nsec.iter().chain(&parent.nsec3).filter(|record| {
            let mut rrsigs = parent.rrsigs.clone();
            rrsigs.retain(|rrsig| rrsig.name != record.name);
            let judged = parent.classify(child, &rrsigs);
            assert!([whole, DsAbsence::Unproven].contains(&judged));
            judged != whole
        });
        assert_eq!(needed.count(), proof, "{mode:?}: {child}");
    }
}
