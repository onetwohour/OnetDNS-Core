//! Answers this server's authoritative zones ahead of recursion, with DNSSEC signatures and denial
//! proofs.

use std::sync::Arc;

use onetdns_proto::{Edns, Message, Name, Record, RecordType, ResponseCode};

use super::outcome_to_option;
use crate::native::{ResolveFailure, ResolveOutcome, Resolver};

pub struct AuthorityLayer {
    inner: Arc<dyn Resolver>,
    /// Swapped as a whole on reload.
    store: Arc<onetdns_core::SnapshotCell<onetdns_authority::ZoneStore>>,
}

impl AuthorityLayer {
    pub fn new(
        inner: Arc<dyn Resolver>,
        store: Arc<onetdns_core::SnapshotCell<onetdns_authority::ZoneStore>>,
    ) -> Self {
        AuthorityLayer { inner, store }
    }
}

impl Resolver for AuthorityLayer {
    fn resolve(&self, req: &Message) -> Option<Message> {
        outcome_to_option(self.resolve_outcome(req))
    }

    fn resolve_outcome(&self, req: &Message) -> ResolveOutcome {
        let Some(q) = req.questions.first() else {
            return ResolveOutcome::Failure(ResolveFailure::Permanent(None));
        };
        let store = self.store.load();
        match store.query(&q.name, q.qtype) {
            Some(resp) => {
                let mut m = authority_message(req, resp);

                let dnssec_ok = req
                    .opt()
                    .and_then(Edns::from_record)
                    .map(|e| e.dnssec_ok)
                    .unwrap_or(false);
                if dnssec_ok {
                    if let Some(zone) = store.zone_answering(&q.name, q.qtype) {
                        attach_dnssec(&mut m, zone);
                    }
                }
                ResolveOutcome::Response(m)
            }
            None => self.inner.resolve_outcome(req),
        }
    }
}

/// Adds signatures, and denial proofs for negative answers, when the client set DO.
fn attach_dnssec(m: &mut Message, zone: &onetdns_authority::Zone) {
    let rrsig_t = RecordType(46);
    let nsec_t = RecordType(47);
    // Decided before signing: added RRSIGs share owners with aliases and would look like other
    // types there, breaking the terminal-name walk.
    let terminal = onetdns_proto::alias::chain_end(m, &m.answers);
    let has_requested_answer = onetdns_proto::alias::answers_question(m, &m.answers);

    let sigs_for = |owner: &Name, covered: u16| -> Vec<Record> {
        zone.query(owner, rrsig_t)
            .answers
            .into_iter()
            .filter(|r| {
                r.name.eq_ignore_case(owner)
                    && onetdns_dnssec::Rrsig::from_record(r)
                        .is_some_and(|s| s.type_covered == covered)
            })
            .collect()
    };

    let pairs = unique_rrsets(&m.answers, &[rrsig_t]);

    // RFC 4035: an RRset a wildcard made proves that its own name does not exist, and behind an
    // alias that name is not the question's.
    let mut expanded: Vec<Name> = Vec::new();
    for (owner, t) in pairs {
        let sigs = sigs_for(&owner, t);
        let from_wildcard = sigs.iter().any(|s| {
            onetdns_dnssec::Rrsig::from_record(s)
                .is_some_and(|sig| usize::from(sig.labels) < owner.num_labels())
        });
        if from_wildcard && !expanded.iter().any(|name| name.eq_ignore_case(&owner)) {
            expanded.push(owner);
        }
        m.answers.extend(sigs);
    }
    for owner in &expanded {
        push_denial_proof(m, zone, owner, true, &sigs_for);
    }

    // The proofs came with their signatures.
    let auth_pairs = unique_rrsets(&m.authorities, &[rrsig_t, nsec_t, RecordType::NSEC3]);
    for (owner, t) in auth_pairs {
        m.authorities.extend(sigs_for(&owner, t));
    }

    let additional_pairs = unique_rrsets(&m.additionals, &[rrsig_t, RecordType::OPT]);
    for (owner, rtype) in additional_pairs {
        m.additionals.extend(sigs_for(&owner, rtype));
    }

    let nxdomain = m.header.authoritative
        && m.header.rcode == ResponseCode::NXDomain.0
        && !has_requested_answer;
    let nodata = m.header.authoritative
        && m.header.rcode == ResponseCode::NoError.0
        && !has_requested_answer;
    let insecure_delegation = (!m.header.authoritative
        && m.header.rcode == ResponseCode::NoError.0
        && m.answers.is_empty())
    .then(|| {
        m.authorities
            .iter()
            .filter(|record| record.rtype == RecordType::NS)
            .max_by_key(|record| record.name.num_labels())
            .map(|record| record.name.clone())
    })
    .flatten()
    .filter(|delegation| {
        !m.authorities
            .iter()
            .any(|record| record.rtype == RecordType::DS && record.name.eq_ignore_case(delegation))
    });
    let denial_target = if nxdomain {
        terminal.as_ref().map(|target| (target, true))
    } else if nodata {
        terminal.as_ref().map(|target| (target, false))
    } else {
        insecure_delegation.as_ref().map(|name| (name, false))
    };
    if let Some((target, target_is_nxdomain)) = denial_target {
        push_denial_proof(m, zone, target, target_is_nxdomain, &sigs_for);
    }
}

/// The NSEC3 proof for `target` when the zone denies with NSEC3, else the NSEC one, each record
/// with its signatures. A wildcard answer that leads to a denial needs two proofs, which can share
/// records, so a record already in the section is not added again.
fn push_denial_proof(
    m: &mut Message,
    zone: &onetdns_authority::Zone,
    target: &Name,
    nxdomain: bool,
    sigs_for: &impl Fn(&Name, u16) -> Vec<Record>,
) {
    let (rtype, proof) = if zone.has_denial_records(RecordType::NSEC3) {
        (
            RecordType::NSEC3,
            indexed_nsec3_proof(zone, target, nxdomain),
        )
    } else {
        (RecordType::NSEC, indexed_nsec_proof(zone, target, nxdomain))
    };
    for record in proof {
        if m.authorities.contains(&record) {
            continue;
        }
        let sigs = sigs_for(&record.name, rtype.0);
        m.authorities.push(record);
        m.authorities.extend(sigs);
    }
}

fn push_unique_proof(out: &mut Vec<Record>, record: &Record) {
    if !out.iter().any(|existing| {
        existing.rtype == record.rtype && existing.name.eq_ignore_case(&record.name)
    }) {
        out.push(record.clone());
    }
}

fn indexed_nsec_proof(zone: &onetdns_authority::Zone, qname: &Name, nxdomain: bool) -> Vec<Record> {
    let rtype = RecordType::NSEC;
    if !nxdomain {
        if let Some(record) = zone.exact_denial_record(rtype, qname) {
            return vec![record.clone()];
        }
    }

    let closest_encloser = (0..qname.num_labels()).rev().find_map(|labels| {
        let candidate = qname.suffix(labels);
        zone.exact_denial_record(rtype, &candidate)
            .map(|_| candidate)
    });
    let mut proof = Vec::new();
    if let Some(closest_encloser) = closest_encloser {
        if let Some(record) = zone.exact_denial_record(rtype, &closest_encloser) {
            push_unique_proof(&mut proof, record);
        }
        let next_closer = qname.suffix(closest_encloser.num_labels() + 1);
        if let Some(record) = zone.preceding_denial_record(rtype, &next_closer) {
            if onetdns_dnssec::Nsec::from_record(record).is_some_and(|nsec| {
                onetdns_dnssec::nsec_covers(&record.name, &nsec.next, &next_closer)
            }) {
                push_unique_proof(&mut proof, record);
            }
        }
        let mut labels = vec![b"*".to_vec()];
        labels.extend(closest_encloser.labels().map(<[u8]>::to_vec));
        if let Ok(wildcard) = Name::from_labels(labels) {
            let record = if nxdomain {
                zone.preceding_denial_record(rtype, &wildcard)
                    .filter(|record| {
                        onetdns_dnssec::Nsec::from_record(record).is_some_and(|nsec| {
                            onetdns_dnssec::nsec_covers(&record.name, &nsec.next, &wildcard)
                        })
                    })
            } else {
                zone.exact_denial_record(rtype, &wildcard)
            };
            if let Some(record) = record {
                push_unique_proof(&mut proof, record);
            }
        }
    }
    proof
}

fn indexed_nsec3_proof(
    zone: &onetdns_authority::Zone,
    qname: &Name,
    nxdomain: bool,
) -> Vec<Record> {
    let rtype = RecordType::NSEC3;
    let Some(first_record) = zone.first_denial_record(rtype) else {
        return Vec::new();
    };
    let Some(first_nsec3) = onetdns_dnssec::Nsec3::from_record(first_record) else {
        return Vec::new();
    };
    if first_record.name.is_root()
        || first_nsec3.hash_alg != 1
        || first_nsec3.iterations != 0
        || first_nsec3.flags & !1 != 0
    {
        return Vec::new();
    }
    let apex = first_record.name.suffix(first_record.name.num_labels() - 1);
    let salt = first_nsec3.salt;
    let iterations = first_nsec3.iterations;
    let hashed_owner = |name: &Name| -> Option<(Name, Vec<u8>)> {
        let hash = onetdns_dnssec::nsec3_hash(name, &salt, iterations);
        let mut labels = vec![onetdns_core::to_base32hex(&hash).into_bytes()];
        labels.extend(apex.labels().map(<[u8]>::to_vec));
        Some((Name::from_labels(labels).ok()?, hash))
    };
    let exact = |name: &Name| -> Option<&Record> {
        let (owner, _) = hashed_owner(name)?;
        zone.exact_denial_record(rtype, &owner)
    };
    let covering = |name: &Name| -> Option<&Record> {
        let (owner, hash) = hashed_owner(name)?;
        let record = zone.preceding_denial_record(rtype, &owner)?;
        let owner_hash = record
            .name
            .labels()
            .first()
            .and_then(onetdns_core::from_base32hex)?;
        let nsec3 = onetdns_dnssec::Nsec3::from_record(record)?;
        onetdns_dnssec::hash_covers(&owner_hash, &nsec3.next_hashed, &hash).then_some(record)
    };

    if !nxdomain {
        if let Some(record) = exact(qname) {
            return vec![record.clone()];
        }
    }

    let mut closest_encloser = None;
    for labels in (0..=qname.num_labels()).rev() {
        let candidate = qname.suffix(labels);
        if exact(&candidate).is_some() {
            closest_encloser = Some(candidate);
            break;
        }
    }

    let mut proof = Vec::new();
    if let Some(closest_encloser) = closest_encloser {
        if let Some(record) = exact(&closest_encloser) {
            push_unique_proof(&mut proof, record);
        }
        if qname.num_labels() > closest_encloser.num_labels() {
            let next_closer = qname.suffix(closest_encloser.num_labels() + 1);
            if let Some(record) = covering(&next_closer) {
                push_unique_proof(&mut proof, record);
            }
        }
        let mut labels = vec![b"*".to_vec()];
        labels.extend(closest_encloser.labels().map(<[u8]>::to_vec));
        if let Ok(wildcard) = Name::from_labels(labels) {
            let record = if nxdomain {
                covering(&wildcard)
            } else {
                exact(&wildcard)
            };
            if let Some(record) = record {
                push_unique_proof(&mut proof, record);
            }
        }
    }
    proof
}

fn unique_rrsets(records: &[Record], excluded: &[RecordType]) -> Vec<(Name, u16)> {
    let mut seen = std::collections::HashSet::with_capacity(records.len());
    let mut pairs = Vec::new();
    for record in records {
        if excluded.contains(&record.rtype) {
            continue;
        }
        let key = (record.name.canonical_key(), record.rtype.0);
        if seen.insert(key) {
            pairs.push((record.name.clone(), record.rtype.0));
        }
    }
    pairs
}

pub(crate) fn authority_message(req: &Message, resp: onetdns_authority::Response) -> Message {
    let mut m = Message::default();
    m.header.id = req.header.id;
    m.header.response = true;
    m.header.opcode = req.header.opcode;
    m.header.recursion_desired = req.header.recursion_desired;
    m.header.authoritative = resp.authoritative;
    m.header.rcode = resp.rcode as u16;
    m.questions = req.questions.clone();
    m.answers = resp.answers;
    m.authorities = resp.authority;
    m.additionals = resp.additional;
    m
}

#[cfg(test)]
#[path = "../../../tests/unit/resolver/layers/authority.rs"]
mod tests;
