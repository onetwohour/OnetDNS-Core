//! RFC 8020: answers names below an NXDOMAIN name with a synthesized NXDOMAIN.

use std::sync::Arc;
use std::time::Duration;

use onetdns_core::Uptime;
use onetdns_proto::{DnsClass, Edns, Message, Name, RData, Record, RecordType, ResponseCode};

use super::{
    answer_message, is_zone_ancestor, name_class_key, nsec3_has_optout, outcome_to_option,
    retarget_message, suffix_starts, with_dnssec_records,
};
use crate::cache::BoundedReadMostly;
use crate::native::{ResolveFailure, ResolveOutcome, Resolver};

#[derive(Clone)]
struct BelowNxEntry {
    expiry: Uptime,
    /// Copied as is into synthesized answers.
    proof: Arc<[Record]>,
}

impl BelowNxEntry {
    /// Bytes the entry holds in memory, itself and the proof.
    fn footprint(&self) -> usize {
        std::mem::size_of::<Self>() + self.proof.iter().map(Record::footprint).sum::<usize>()
    }
}

/// When a name does not exist, no name below it can, so one confirmed NXDOMAIN answers every query
/// below it without asking upstream.
pub struct BelowNxdomainLayer {
    inner: Arc<dyn Resolver>,
    /// Keyed by `name_class_key`. Read for every ancestor of every query, so reads take no lock;
    /// an expired entry is skipped there and replaced or evicted by a later write.
    nx: BoundedReadMostly<BelowNxEntry>,
    neg_min_ttl: u32,
    neg_max_ttl: u32,
}

impl BelowNxdomainLayer {
    pub fn new(inner: Arc<dyn Resolver>, cap: usize, neg_min_ttl: u32, neg_max_ttl: u32) -> Self {
        BelowNxdomainLayer {
            inner,
            nx: BoundedReadMostly::new(cap),
            neg_min_ttl,
            neg_max_ttl,
        }
    }

    /// The nearest ancestor below the root with an NXDOMAIN on record.
    fn ancestor_nx(&self, qname: &Name, qclass: DnsClass) -> Option<BelowNxEntry> {
        let mut key = [0u8; 257];
        let key = name_class_key(qname, qclass, &mut key)?;
        let now = Uptime::now();
        for start in suffix_starts(key).skip(1) {
            let ancestor = &key[start..];
            if ancestor[0] == 0 {
                break;
            }
            let found = self.nx.with(ancestor, |entry| {
                (entry.expiry > now).then(|| entry.clone())
            });
            if let Some(entry) = found.flatten() {
                return Some(entry);
            }
        }
        None
    }

    /// A validating client accepts the synthesized answer only when the proof also covers the
    /// queried name; any other proof makes it reject the answer. The proof keeps the SOA and the
    /// records that deny the name, each with the signatures over it.
    fn authenticated_proof(
        response: &Message,
        denied_name: &Name,
        qclass: DnsClass,
    ) -> Option<Vec<Record>> {
        let mut relevant_soa = response.authorities.iter().filter(|record| {
            record.class == qclass
                && record.rtype == RecordType::SOA
                && is_zone_ancestor(&record.name, denied_name)
        });
        let soa = relevant_soa.next()?;
        if relevant_soa.next().is_some() {
            return None;
        }
        let in_zone = |rtype: RecordType| -> Vec<Record> {
            response
                .authorities
                .iter()
                .filter(|record| {
                    record.class == qclass
                        && record.rtype == rtype
                        && is_zone_ancestor(&soa.name, &record.name)
                })
                .cloned()
                .collect()
        };
        let denial = match onetdns_dnssec::nsec_name_nonexistent_proof(
            &in_zone(RecordType::NSEC),
            denied_name,
        ) {
            Some(denial) => denial,
            None => {
                let nsec3 = in_zone(RecordType::NSEC3);
                if nsec3_has_optout(&nsec3) {
                    return None;
                }
                onetdns_dnssec::nsec3_name_nonexistent_proof(&nsec3, denied_name)?
            }
        };
        let mut proof = vec![soa.clone()];
        proof.extend(denial);
        let signs = |signature: &Record, type_covered: u16, covered: &Record| {
            covered.name.eq_ignore_case(&signature.name) && covered.rtype.0 == type_covered
        };
        let now = onetdns_core::unix_now() as u32;
        let signatures: Vec<(&Record, u16)> = response
            .authorities
            .iter()
            .filter(|record| record.class == qclass && record.rtype == RecordType::RRSIG)
            .filter_map(|record| {
                let signature = onetdns_dnssec::Rrsig::from_record(record)?;
                (onetdns_dnssec::rrsig_time_valid(&signature, now)
                    && proof
                        .iter()
                        .any(|covered| signs(record, signature.type_covered, covered)))
                .then_some((record, signature.type_covered))
            })
            .collect();
        let unsigned = proof.iter().any(|covered| {
            !signatures
                .iter()
                .any(|&(signature, type_covered)| signs(signature, type_covered, covered))
        });
        if unsigned {
            return None;
        }
        proof.extend(
            signatures
                .into_iter()
                .map(|(signature, _)| signature.clone()),
        );
        Some(proof)
    }
}

impl Resolver for BelowNxdomainLayer {
    fn resolve(&self, req: &Message) -> Option<Message> {
        outcome_to_option(self.resolve_outcome(req))
    }

    fn resolve_outcome(&self, req: &Message) -> ResolveOutcome {
        let Some(q) = req.questions.first() else {
            return ResolveOutcome::Failure(ResolveFailure::Permanent(None));
        };
        if let Some(entry) = self.ancestor_nx(&q.name, q.qclass) {
            let mut m = answer_message(req.header.id, q.name.clone(), q.qtype, vec![]);
            m.header.rcode = ResponseCode::NXDomain.0;
            m.header.authentic_data = true;
            let ttl = entry
                .expiry
                .saturating_duration_since(Uptime::now())
                .as_secs() as u32;
            let dnssec_ok = req
                .opt()
                .and_then(Edns::from_record)
                .is_some_and(|edns| edns.dnssec_ok);
            m.authorities = entry
                .proof
                .iter()
                .filter(|record| dnssec_ok || record.rtype == RecordType::SOA)
                .cloned()
                .map(|mut record| {
                    record.ttl = record.ttl.min(ttl);
                    record
                })
                .collect();
            return ResolveOutcome::Response(retarget_message(m, req));
        }
        let outcome = self.inner.resolve_outcome(&with_dnssec_records(req));
        // An NXDOMAIN that came with a name server rule would answer the names below it without
        // the rule.
        if let ResolveOutcome::Response(resp) = &outcome {
            self.remember(req, q.qclass, resp);
        }
        outcome.map_answer(|resp| crate::native::strip_dnssec_unless_requested(req, resp))
    }
}

impl BelowNxdomainLayer {
    /// Only AD-validated NXDOMAIN answers are remembered.
    fn remember(&self, req: &Message, qclass: DnsClass, resp: &Message) {
        if resp.header.rcode == ResponseCode::NXDomain.0 && resp.header.authentic_data {
            let signature_ttl =
                crate::cache::dnssec_ttl_cap(&resp.answers, &resp.authorities, &resp.additionals);
            let denied_name = onetdns_proto::alias::chain_end(req, &resp.answers);
            if let (Some(signature_ttl), Some(denied_name)) = (signature_ttl, denied_name) {
                let Some(mut proof) = Self::authenticated_proof(resp, &denied_name, qclass) else {
                    return;
                };
                let Some((soa_ttl, soa_minimum)) = proof.iter().find_map(|record| {
                    let RData::Soa(soa) = &record.rdata else {
                        return None;
                    };
                    Some((record.ttl, soa.minimum))
                }) else {
                    return;
                };
                let ttl = soa_ttl
                    .min(soa_minimum)
                    .clamp(self.neg_min_ttl, self.neg_max_ttl)
                    .min(signature_ttl);
                if ttl == 0 {
                    return;
                }
                for record in &mut proof {
                    record.ttl = ttl;
                }
                let mut key = [0u8; 257];
                let Some(key) = name_class_key(&denied_name, qclass, &mut key) else {
                    return;
                };
                let entry = BelowNxEntry {
                    expiry: Uptime::now() + Duration::from_secs(u64::from(ttl)),
                    proof: proof.into(),
                };
                let bytes = entry.footprint();
                self.nx.insert(key, entry, bytes);
            }
        }
    }
}

#[cfg(test)]
#[path = "../../../tests/unit/resolver/layers/below_nxdomain.rs"]
mod tests;
