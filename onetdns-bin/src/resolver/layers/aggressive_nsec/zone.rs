//! One zone's proofs: those that may deny a name, and the answer synthesized from them.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use onetdns_core::Uptime;
use onetdns_proto::{Name, Record, RecordType, ResponseCode};

use super::proof::{aged, Proof};
use super::tree::ProofTree;

/// Denial proofs collected from one zone. Cloning it copies two root pointers, and a write then
/// copies one path of a tree, not the zone.
#[derive(Clone, Default)]
pub(super) struct NsecZoneEntry {
    /// Source of the negative TTL.
    soa: Option<Arc<Proof>>,
    /// By owner name in canonical order.
    nsec: ProofTree,
    /// By owner hash.
    nsec3: ProofTree,
    /// Hash algorithm, iterations, and salt that every stored NSEC3 shares. Mixing parameters would
    /// deny names that exist, or the reverse.
    nsec3_parameters: Option<(u8, u16, Vec<u8>)>,
}

impl NsecZoneEntry {
    pub(super) fn records(&self) -> usize {
        self.soa.as_ref().map_or(0, |soa| soa.len()) + self.nsec.records() + self.nsec3.records()
    }

    /// Replaces the stored RRset of the same owner and type. An NSEC3 with other parameters
    /// replaces every stored NSEC3.
    pub(super) fn put(&mut self, proof: Arc<Proof>, now: Uptime) {
        let target = proof.clone();
        match proof.rtype {
            RecordType::SOA => self.soa = Some(proof),
            RecordType::NSEC => {
                self.nsec
                    .put(proof, |kept| kept.owner.canonical_cmp(&target.owner), now)
            }
            RecordType::NSEC3 => {
                let Some(nsec3) = proof
                    .records
                    .first()
                    .and_then(|(record, _)| onetdns_dnssec::Nsec3::from_record(record))
                else {
                    return;
                };
                let parameters = (nsec3.hash_alg, nsec3.iterations, nsec3.salt);
                if self.nsec3_parameters.as_ref() != Some(&parameters) {
                    self.nsec3 = ProofTree::default();
                    self.nsec3_parameters = Some(parameters);
                }
                self.nsec3
                    .put(proof, |kept| kept.hash.as_ref().cmp(&target.hash), now);
            }
            _ => {}
        }
    }

    /// Drops expired proofs.
    pub(super) fn purge(&mut self, now: Uptime) {
        self.nsec.drop_expiring(now);
        self.nsec3.drop_expiring(now);
    }

    /// Drops the NSEC and NSEC3 proofs that expire first until the zone holds at most `room`
    /// records.
    pub(super) fn trim_to(&mut self, room: usize) {
        while self.records() > room {
            let tree = match (self.nsec.next_expiry(), self.nsec3.next_expiry()) {
                (Some(nsec), Some(nsec3)) if nsec3 < nsec => &mut self.nsec3,
                (Some(_), _) => &mut self.nsec,
                (None, Some(_)) => &mut self.nsec3,
                (None, None) => return,
            };
            tree.drop_next_expiring();
        }
    }

    #[cfg(test)]
    pub(super) fn stored(&self) -> impl Iterator<Item = &Record> {
        self.soa
            .as_deref()
            .into_iter()
            .chain(self.nsec.iter())
            .chain(self.nsec3.iter())
            .flat_map(|proof| proof.records.iter().chain(&proof.signatures))
            .map(|(record, _)| record)
    }

    fn nsec_exact(&self, name: &Name) -> Option<&Proof> {
        self.nsec.exact(|kept| kept.owner.canonical_cmp(name))
    }

    fn nsec_covering(&self, name: &Name) -> Option<&Proof> {
        let proof = self.nsec.before(|kept| kept.owner.canonical_cmp(name))?;
        let (record, _) = proof.records.first()?;
        let nsec = onetdns_dnssec::Nsec::from_record(record)?;
        onetdns_dnssec::nsec_covers(&record.name, &nsec.next, name).then_some(proof)
    }

    fn nsec3_exact(&self, hash: &[u8]) -> Option<&Proof> {
        self.nsec3.exact(|kept| kept.hash.as_ref().cmp(hash))
    }

    fn nsec3_covering(&self, hash: &[u8]) -> Option<&Proof> {
        let proof = self.nsec3.before(|kept| kept.hash.as_ref().cmp(hash))?;
        let (record, _) = proof.records.first()?;
        let nsec3 = onetdns_dnssec::Nsec3::from_record(record)?;
        onetdns_dnssec::hash_covers(&proof.hash, &nsec3.next_hashed, hash).then_some(proof)
    }

    /// The NSEC and NSEC3 RRsets that may prove `qname` absent.
    fn denial_candidates(&self, qname: &Name) -> (Vec<&Proof>, Vec<&Proof>) {
        let mut nsecs = Vec::with_capacity(5);
        Self::push(&mut nsecs, self.nsec_exact(qname));
        if let Some((closest, proof)) = (0..qname.num_labels()).rev().find_map(|labels| {
            let candidate = qname.suffix(labels);
            self.nsec_exact(&candidate).map(|proof| (candidate, proof))
        }) {
            Self::push(&mut nsecs, Some(proof));
            let next_closer = qname.suffix(closest.num_labels() + 1);
            Self::push(&mut nsecs, self.nsec_covering(&next_closer));
            if let Some(wildcard) = wildcard_name(&closest) {
                Self::push(&mut nsecs, self.nsec_exact(&wildcard));
                Self::push(&mut nsecs, self.nsec_covering(&wildcard));
            }
        }

        let mut nsec3s = Vec::with_capacity(5);
        let Some((_, iterations, salt)) = self
            .nsec3_parameters
            .as_ref()
            .filter(|(_, iterations, _)| *iterations <= onetdns_dnssec::MAX_NSEC3_ITERATIONS)
            .filter(|_| !self.nsec3.is_empty())
        else {
            return (nsecs, nsec3s);
        };
        let (salt, iterations) = (salt.as_slice(), *iterations);
        let mut hash_budget = onetdns_dnssec::Nsec3HashBudget::default();
        let Some(qhash) = hash_budget.hash(qname, salt, iterations) else {
            return (nsecs, Vec::new());
        };
        Self::push(&mut nsec3s, self.nsec3_exact(&qhash));
        let mut closest_match = None;
        for labels in (0..qname.num_labels()).rev() {
            let candidate = qname.suffix(labels);
            let Some(hash) = hash_budget.hash(&candidate, salt, iterations) else {
                return (nsecs, Vec::new());
            };
            if let Some(proof) = self.nsec3_exact(&hash) {
                closest_match = Some((candidate, proof));
                break;
            }
        }
        if let Some((closest, proof)) = closest_match {
            Self::push(&mut nsec3s, Some(proof));
            let next_closer = qname.suffix(closest.num_labels() + 1);
            let Some(next_hash) = hash_budget.hash(&next_closer, salt, iterations) else {
                return (nsecs, Vec::new());
            };
            Self::push(&mut nsec3s, self.nsec3_covering(&next_hash));
            if let Some(wildcard) = wildcard_name(&closest) {
                let Some(wildcard_hash) = hash_budget.hash(&wildcard, salt, iterations) else {
                    return (nsecs, Vec::new());
                };
                Self::push(&mut nsec3s, self.nsec3_exact(&wildcard_hash));
                Self::push(&mut nsec3s, self.nsec3_covering(&wildcard_hash));
            }
        }
        (nsecs, nsec3s)
    }

    /// Skips duplicates.
    fn push<'a>(proofs: &mut Vec<&'a Proof>, proof: Option<&'a Proof>) {
        if let Some(proof) = proof {
            if !proofs.iter().any(|kept| std::ptr::eq(*kept, proof)) {
                proofs.push(proof);
            }
        }
    }
}

/// `*.encloser`.
fn wildcard_name(encloser: &Name) -> Option<Name> {
    let mut labels = Vec::with_capacity(encloser.labels().len() + 1);
    labels.push(b"*".to_vec());
    labels.extend(encloser.labels().map(<[u8]>::to_vec));
    Name::from_labels(labels).ok()
}

/// A stored zone. Never changed in place: a write builds a new one, so queries read it without a
/// lock.
pub(super) struct NsecZone {
    pub(super) entry: NsecZoneEntry,
    /// Set by queries that use the zone, so eviction gives it a second chance.
    pub(super) used: AtomicBool,
}

impl NsecZone {
    /// The rcode, the SOA with the denial proofs, and their signatures.
    pub(super) fn synthesize(
        &self,
        qname: &Name,
        qtype: RecordType,
        now: Uptime,
    ) -> Option<(u16, Vec<Record>, Vec<Record>)> {
        if !self.used.load(Ordering::Relaxed) {
            self.used.store(true, Ordering::Relaxed);
        }
        let zone = &self.entry;
        let (nsec_proofs, nsec3_proofs) = zone.denial_candidates(qname);
        let nsecs: Vec<Record> = nsec_proofs
            .iter()
            .flat_map(|proof| aged(&proof.records, now))
            .collect();
        let nsec3s: Vec<Record> = nsec3_proofs
            .iter()
            .flat_map(|proof| aged(&proof.records, now))
            .collect();
        let soa_proof = zone.soa.as_deref()?;
        let soa = aged(&soa_proof.records, now).next()?;
        let (rcode, denial) = onetdns_dnssec::nsec_name_nonexistent_proof(&nsecs, qname)
            .map(|proof| (ResponseCode::NXDomain.0, proof))
            .or_else(|| {
                onetdns_dnssec::nsec_nodata_proof(&nsecs, qname, qtype.0)
                    .map(|proof| (ResponseCode::NoError.0, proof))
            })
            .or_else(|| {
                onetdns_dnssec::nsec3_nodata_proof(&nsec3s, qname, qtype.0)
                    .map(|proof| (ResponseCode::NoError.0, proof))
            })
            .or_else(|| {
                let (proof, relies_on_opt_out) =
                    onetdns_dnssec::nsec3_name_nonexistent_proof_status(&nsec3s, qname)?;
                (!relies_on_opt_out).then_some((ResponseCode::NXDomain.0, proof))
            })?;
        let mut proof = Vec::with_capacity(1 + denial.len());
        proof.push(soa);
        proof.extend(denial);
        let mut signatures = Vec::with_capacity(proof.len());
        for covered in &proof {
            let rrset = std::iter::once(soa_proof)
                .chain(nsec_proofs.iter().copied())
                .chain(nsec3_proofs.iter().copied())
                .find(|rrset| {
                    rrset.rtype == covered.rtype && rrset.owner.eq_ignore_case(&covered.name)
                })?;
            let before = signatures.len();
            signatures.extend(aged(&rrset.signatures, now));
            if signatures.len() == before {
                return None;
            }
        }
        Some((rcode, proof, signatures))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    use onetdns_proto::RData;

    use crate::resolver::layers::test_support::nsec_record;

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
                Name::from_str(&format!(
                    "{}.example",
                    onetdns_dnssec::base32hex_encode(&owner)
                ))
                .unwrap(),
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
                    Name::from_str(&format!("{}.", onetdns_dnssec::base32hex_encode(&owner)))
                        .unwrap(),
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
}
