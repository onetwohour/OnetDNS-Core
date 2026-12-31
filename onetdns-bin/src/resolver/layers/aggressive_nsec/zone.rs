use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use onetdns_core::Uptime;
use onetdns_proto::{Name, Record, RecordType, ResponseCode};

use super::proof::{aged, Proof};
use super::tree::ProofTree;

#[derive(Clone, Default)]
pub(super) struct NsecZoneEntry {
    soa: Option<Arc<Proof>>,
    nsec: ProofTree,
    nsec3: ProofTree,
    /// Mixing NSEC3 parameters would deny names that exist.
    nsec3_parameters: Option<(u8, u16, Vec<u8>)>,
}

impl NsecZoneEntry {
    pub(super) fn records(&self) -> usize {
        self.soa.as_ref().map_or(0, |soa| soa.len()) + self.nsec.records() + self.nsec3.records()
    }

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

    pub(super) fn purge(&mut self, now: Uptime) {
        self.nsec.drop_expiring(now);
        self.nsec3.drop_expiring(now);
    }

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

    fn push<'a>(proofs: &mut Vec<&'a Proof>, proof: Option<&'a Proof>) {
        if let Some(proof) = proof {
            if !proofs.iter().any(|kept| std::ptr::eq(*kept, proof)) {
                proofs.push(proof);
            }
        }
    }
}

fn wildcard_name(encloser: &Name) -> Option<Name> {
    let mut labels = Vec::with_capacity(encloser.labels().len() + 1);
    labels.push(b"*".to_vec());
    labels.extend(encloser.labels().map(<[u8]>::to_vec));
    Name::from_labels(labels).ok()
}

/// Never changed in place, so queries read it without a lock.
pub(super) struct NsecZone {
    pub(super) entry: NsecZoneEntry,
    pub(super) used: AtomicBool,
}

impl NsecZone {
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
#[path = "../../../../tests/unit/resolver/layers/aggressive_nsec/zone.rs"]
mod tests;
