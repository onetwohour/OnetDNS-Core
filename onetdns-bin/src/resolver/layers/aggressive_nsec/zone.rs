use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use onetdns_core::Uptime;
use onetdns_proto::{heap_block, Name, Record, RecordType, ResponseCode};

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
    pub(super) fn held(&self) -> usize {
        let soa = self.soa.as_ref().map_or(0, |soa| soa.held);
        let parameters = self.nsec3_parameters.as_ref();
        let salt = parameters.map_or(0, |(_, _, salt)| heap_block(salt.capacity()));
        soa + salt + self.nsec.held() + self.nsec3.held()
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
        while self.held() > room {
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

    fn nsec_candidates(&self, qname: &Name, apex: usize) -> Vec<&Proof> {
        let mut proofs = Vec::with_capacity(5);
        Self::push(&mut proofs, self.nsec_exact(qname));
        if let Some((closest, proof)) = (apex..qname.num_labels()).rev().find_map(|labels| {
            let candidate = qname.suffix(labels);
            self.nsec_exact(&candidate).map(|proof| (candidate, proof))
        }) {
            Self::push(&mut proofs, Some(proof));
            let next_closer = qname.suffix(closest.num_labels() + 1);
            Self::push(&mut proofs, self.nsec_covering(&next_closer));
            if let Some(wildcard) = wildcard_name(&closest) {
                Self::push(&mut proofs, self.nsec_exact(&wildcard));
                Self::push(&mut proofs, self.nsec_covering(&wildcard));
            }
        }
        proofs
    }

    fn nsec3_candidates<'a>(
        &'a self,
        qname: &'a Name,
        apex: usize,
    ) -> Option<(Vec<&'a Proof>, onetdns_dnssec::Nsec3Hashes<'a>)> {
        let (_, iterations, salt) = self.nsec3_parameters.as_ref()?;
        if self.nsec3.is_empty() {
            return None;
        }
        let mut hashes = onetdns_dnssec::Nsec3Hashes::new(qname, salt, *iterations);
        let labels = qname.num_labels();
        if let Some(exact) = self.nsec3_exact(&hashes.ancestor(labels)?) {
            return Some((vec![exact], hashes));
        }
        for encloser in (apex..labels).rev() {
            let Some(proof) = self.nsec3_exact(&hashes.ancestor(encloser)?) else {
                continue;
            };
            let next_closer = hashes.ancestor(encloser + 1)?;
            let wildcard = hashes.wildcard(encloser)?;
            let mut proofs = Vec::with_capacity(4);
            Self::push(&mut proofs, Some(proof));
            Self::push(&mut proofs, self.nsec3_covering(&next_closer));
            Self::push(&mut proofs, self.nsec3_exact(&wildcard));
            Self::push(&mut proofs, self.nsec3_covering(&wildcard));
            return Some((proofs, hashes));
        }
        None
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
        let soa_proof = zone.soa.as_deref()?;
        let soa = aged(&soa_proof.records, now).next()?;
        let apex = soa_proof.owner.num_labels();
        let records = |proofs: &[&Proof]| -> Vec<Record> {
            let records = proofs.iter().flat_map(|proof| aged(&proof.records, now));
            records.collect()
        };
        let mut proofs = zone.nsec_candidates(qname, apex);
        let nsecs = records(&proofs);
        let nsec_denial = onetdns_dnssec::nsec_name_nonexistent_proof(&nsecs, qname)
            .map(|proof| (ResponseCode::NXDomain, proof))
            .or_else(|| {
                onetdns_dnssec::nsec_nodata_proof(&nsecs, qname, qtype.0)
                    .map(|proof| (ResponseCode::NoError, proof))
            });
        let (rcode, denial) = match nsec_denial {
            Some(denial) => denial,
            None => {
                let (nsec3_proofs, mut hashes) = zone.nsec3_candidates(qname, apex)?;
                proofs = nsec3_proofs;
                onetdns_dnssec::nsec3_denial(&records(&proofs), qtype.0, &mut hashes)?
            }
        };
        let mut proof = Vec::with_capacity(1 + denial.len());
        proof.push(soa);
        proof.extend(denial);
        let mut signatures = Vec::with_capacity(proof.len());
        for covered in &proof {
            let rrset = std::iter::once(soa_proof)
                .chain(proofs.iter().copied())
                .find(|rrset| {
                    rrset.rtype == covered.rtype && rrset.owner.eq_ignore_case(&covered.name)
                })?;
            let before = signatures.len();
            signatures.extend(aged(&rrset.signatures, now));
            if signatures.len() == before {
                return None;
            }
        }
        Some((rcode.0, proof, signatures))
    }
}

#[cfg(test)]
#[path = "../../../../tests/unit/resolver/layers/aggressive_nsec/zone.rs"]
mod tests;
