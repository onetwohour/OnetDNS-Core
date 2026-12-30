use super::*;
use std::time::Duration;

use onetdns_proto::RData;

use crate::resolver::layers::testing::nsec_record;

impl NsecZoneEntry {
    pub(crate) fn stored(&self) -> impl Iterator<Item = &Record> {
        self.soa
            .as_deref()
            .into_iter()
            .chain(self.nsec.iter())
            .chain(self.nsec3.iter())
            .flat_map(|proof| proof.records.iter().chain(&proof.signatures))
            .map(|(record, _)| record)
    }
}

#[test]
/// When the immediate predecessor does not cover the name, it does not fall back to an older,
/// wider proof.
fn aggressive_denial_covering_never_skips_a_closer_owner() {
    let expiry = Uptime::now() + Duration::from_secs(60);

    let now = Uptime::now();
    let mut nsec_zone = NsecZoneEntry::default();
    for record in [
        nsec_record("a.example", "z.example", &[47]),
        nsec_record("l.example", "l1.example", &[47]),
    ] {
        nsec_zone.put(
            Arc::new(Proof::new(vec![(record, expiry)], vec![]).unwrap()),
            now,
        );
    }
    assert!(
        nsec_zone
            .nsec_covering(&Name::from_str("m.example").unwrap())
            .is_none(),
        "정렬상 더 가까운 l.example을 건너뛰고 a.example의 겹친 구간을 쓰면 안 된다"
    );

    let nsec3_record = |owner: [u8; 20], next: [u8; 20]| {
        let mut rdata = vec![1, 0, 0, 0, 0, 20];
        rdata.extend_from_slice(&next);
        Record::new(
            Name::from_str(&format!("{}.example", onetdns_core::to_base32hex(&owner))).unwrap(),
            60,
            RData::Unknown(RecordType::NSEC3.0, rdata),
        )
    };
    let mut nsec3_zone = NsecZoneEntry::default();
    for record in [
        nsec3_record([0x10; 20], [0xf0; 20]),
        nsec3_record([0x70; 20], [0x75; 20]),
    ] {
        nsec3_zone.put(
            Arc::new(Proof::new(vec![(record, expiry)], vec![]).unwrap()),
            now,
        );
    }
    assert!(
        nsec3_zone.nsec3_covering(&[0x80; 20]).is_none(),
        "정렬상 더 가까운 0x70 owner를 건너뛰고 0x10의 겹친 구간을 쓰면 안 된다"
    );
}

#[test]
/// NSEC3 candidate lookup shares the total SHA budget across depth and iterations.
fn aggressive_nsec3_candidate_lookup_has_a_total_hash_budget() {
    let qname = Name::from_labels((0..127).map(|_| vec![b'a']).collect()).unwrap();
    let root = Name::from_labels(Vec::new()).unwrap();
    let expiry = Uptime::now() + Duration::from_secs(60);
    let build_zone = |iterations: u16| {
        let nsec3_record = |owner: [u8; 20], next: [u8; 20]| {
            let mut rdata = vec![1, 0];
            rdata.extend_from_slice(&iterations.to_be_bytes());
            rdata.extend_from_slice(&[0, 20]);
            rdata.extend_from_slice(&next);
            Record::new(
                Name::from_str(&format!("{}.", onetdns_core::to_base32hex(&owner))).unwrap(),
                60,
                RData::Unknown(RecordType::NSEC3.0, rdata),
            )
        };
        let root_hash: [u8; 20] = onetdns_dnssec::nsec3_hash(&root, &[], iterations)
            .try_into()
            .unwrap();
        let mut zone = NsecZoneEntry::default();
        for record in [
            nsec3_record(root_hash, [0xff; 20]),
            nsec3_record([0; 20], [0xff; 20]),
        ] {
            zone.put(
                Arc::new(Proof::new(vec![(record, expiry)], vec![]).unwrap()),
                Uptime::now(),
            );
        }
        zone
    };

    let within_budget = build_zone(62);
    assert!(
        !within_budget.denial_candidates(&qname).1.is_empty(),
        "130×63=8,190 SHA 라운드는 후보를 반환해야 한다"
    );

    let over_budget = build_zone(63);
    assert!(
        over_budget.denial_candidates(&qname).1.is_empty(),
        "후보 탐색도 8,192 SHA 라운드 뒤 다음 이름 해시 전에 닫혀야 한다"
    );
}
