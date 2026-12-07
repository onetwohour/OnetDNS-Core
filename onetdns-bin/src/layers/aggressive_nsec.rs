//! RFC 8198: synthesizes negative answers from cached NSEC and NSEC3 proofs.

mod chunks;
mod proof;
mod zone;

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Instant;

use onetdns_core::{BoundedMap, MutexExt};
use onetdns_proto::{Edns, Message, RData, Record, RecordType, ResponseCode};

use super::{
    answer_message, is_zone_ancestor, name_class_key, nsec3_has_optout, outcome_to_option,
    retarget_message, suffix_starts, with_dnssec_records,
};
use crate::cache::ReadMostly;
use crate::native::{ResolveFailure, ResolveOutcome, Resolver};
use proof::signed_proofs;
use zone::{NsecZone, NsecZoneEntry};

/// Written only with the store lock held.
struct NsecStore {
    /// Record count of each zone; a whole zone is evicted at a time.
    order: BoundedMap<Box<[u8]>, usize>,
    records: usize,
}

/// One proof covers a whole span of names, so other names in it are answered without asking.
///
/// Only validated proofs are stored: synthesizing from unvalidated ones would spread a "does not
/// exist" someone planted.
pub struct AggressiveNsecLayer {
    inner: Arc<dyn Resolver>,
    /// Keyed by `name_class_key` of the zone apex.
    zones: ReadMostly<NsecZone>,
    store: Mutex<NsecStore>,

    /// Total records.
    cap: usize,
    /// Records one zone may hold.
    per_zone: usize,
    neg_min_ttl: u32,
    neg_max_ttl: u32,
}

impl AggressiveNsecLayer {
    pub fn new(inner: Arc<dyn Resolver>, cap: usize, neg_min_ttl: u32, neg_max_ttl: u32) -> Self {
        let cap = cap.max(1);
        Self {
            inner,
            zones: ReadMostly::new(cap),
            store: Mutex::new(NsecStore {
                order: BoundedMap::new(cap),
                records: 0,
            }),
            cap,
            per_zone: cap.min(4096),
            neg_min_ttl,
            neg_max_ttl,
        }
    }

    /// Stores validated denial proofs, skipping records with TTL 0, which would synthesize from an
    /// already expired proof.
    fn maybe_cache(&self, response: &Message) {
        if !response.header.authentic_data {
            return;
        }
        let rcode = response.header.rcode;
        let negative = rcode == ResponseCode::NXDomain.0
            || (rcode == ResponseCode::NoError.0
                && !crate::cache::has_requested_answer(response, &response.answers));
        if !negative {
            return;
        }
        let Some(signature_ttl) = crate::cache::dnssec_ttl_cap(
            &response.answers,
            &response.authorities,
            &response.additionals,
        ) else {
            return;
        };
        if signature_ttl == 0 {
            return;
        }
        let Some(qclass) = response.questions.first().map(|question| question.qclass) else {
            return;
        };
        let mut soa_records = response
            .authorities
            .iter()
            .filter(|record| record.class == qclass && record.rtype == RecordType::SOA);
        let Some(soa_record) = soa_records.next() else {
            return;
        };
        if soa_records.next().is_some() {
            return;
        }
        let RData::Soa(soa) = &soa_record.rdata else {
            return;
        };
        let negative_ttl = soa_record
            .ttl
            .min(soa.minimum)
            .clamp(self.neg_min_ttl, self.neg_max_ttl)
            .min(signature_ttl);
        if negative_ttl == 0 {
            return;
        }
        let eligible: Vec<Record> = response
            .authorities
            .iter()
            .filter(|record| {
                record.class == qclass
                    && is_zone_ancestor(&soa_record.name, &record.name)
                    && match record.rtype {
                        RecordType::SOA => record.name.eq_ignore_case(&soa_record.name),
                        RecordType::NSEC | RecordType::NSEC3 => true,
                        RecordType::RRSIG => onetdns_dnssec::Rrsig::from_record(record)
                            .is_some_and(|signature| {
                                matches!(
                                    RecordType(signature.type_covered),
                                    RecordType::SOA | RecordType::NSEC | RecordType::NSEC3
                                )
                            }),
                        _ => false,
                    }
            })
            .cloned()
            .map(|mut record| {
                record.ttl = record
                    .ttl
                    .clamp(self.neg_min_ttl, self.neg_max_ttl)
                    .min(negative_ttl);
                record
            })
            .collect();
        if eligible.is_empty()
            || eligible.len() > self.per_zone
            || eligible.iter().any(|record| record.ttl == 0)
        {
            return;
        }
        let Some(denied_name) = crate::cache::terminal_answer_name(response, &response.answers)
        else {
            return;
        };
        let nsec: Vec<Record> = eligible
            .iter()
            .filter(|record| record.rtype == RecordType::NSEC)
            .cloned()
            .collect();
        let nsec3: Vec<Record> = eligible
            .iter()
            .filter(|record| record.rtype == RecordType::NSEC3)
            .cloned()
            .collect();
        let denial_is_replayable = if rcode == ResponseCode::NXDomain.0 {
            onetdns_dnssec::prove_name_nonexistent(&nsec, &denied_name)
                || !nsec3_has_optout(&nsec3)
                    && onetdns_dnssec::prove_name_nonexistent_nsec3(&nsec3, &denied_name)
        } else {
            onetdns_dnssec::prove_nodata(&nsec, &denied_name, response.questions[0].qtype.0)
                || onetdns_dnssec::prove_nodata_nsec3(
                    &nsec3,
                    &denied_name,
                    response.questions[0].qtype.0,
                )
        };
        if !denial_is_replayable {
            return;
        }
        let mut zone_name = [0u8; 257];
        let Some(zone_name) = name_class_key(&soa_record.name, qclass, &mut zone_name) else {
            return;
        };
        let now = Instant::now();
        let Some(proofs) = signed_proofs(eligible, now) else {
            return;
        };
        let build = |stored: Option<&NsecZone>| {
            let mut zone =
                stored.map_or_else(NsecZoneEntry::default, |stored| stored.entry.clone());
            for proof in &proofs {
                zone.put(proof.clone(), now);
            }
            if zone.records() > self.per_zone {
                zone.purge(now);
            }
            zone
        };
        // Built outside the lock; rebuilt under it only when another write replaced the zone.
        let stored = self.zones.get(zone_name);
        let mut zone = build(stored.as_deref());
        let mut store = self.store.lock_recover();
        let latest = self.zones.get(zone_name);
        if latest.as_ref().map(Arc::as_ptr) != stored.as_ref().map(Arc::as_ptr) {
            zone = build(latest.as_deref());
        }
        let held = store.order.peek(zone_name).copied().unwrap_or(0);
        store.records = store.records.saturating_sub(held);
        if store.records.saturating_add(zone.records()) > self.cap {
            zone.purge(now);
        }
        if zone.records() > self.per_zone {
            store.order.pop(zone_name);
            self.zones.remove(zone_name);
            return;
        }
        while store.records.saturating_add(zone.records()) > self.cap {
            let zones = &self.zones;
            let Some((evicted, size)) = store.order.evict_with(|key, _| {
                zones
                    .with(key, |zone| zone.used.swap(false, Ordering::Relaxed))
                    .unwrap_or(false)
            }) else {
                self.zones.remove(zone_name);
                return;
            };
            if *evicted != *zone_name {
                store.records = store.records.saturating_sub(size);
            }
            self.zones.remove(&evicted);
        }
        store.records += zone.records();
        store.order.put(zone_name.into(), zone.records());
        self.zones.insert(
            zone_name,
            Arc::new(NsecZone {
                entry: zone,
                used: AtomicBool::new(false),
            }),
        );
    }

    /// None without a covering proof.
    fn try_synthesize(&self, request: &Message) -> Option<Message> {
        let question = request.questions.first()?;
        let qname = &question.name;
        let qtype = question.qtype;
        let now = Instant::now();
        let mut key = [0u8; 257];
        let key = name_class_key(qname, question.qclass, &mut key)?;
        // The longest stored zone answers or nothing does; a shorter one is not tried.
        let (rcode, mut proof, signatures) = suffix_starts(key).find_map(|start| {
            self.zones
                .with(&key[start..], |zone| zone.synthesize(qname, qtype, now))
        })??;
        let dnssec_ok = request
            .opt()
            .and_then(Edns::from_record)
            .is_some_and(|edns| edns.dnssec_ok);
        if dnssec_ok {
            proof.extend(signatures);
        } else {
            proof.truncate(1);
        }
        let mut message = answer_message(request.header.id, qname.clone(), qtype, vec![]);
        message.header.rcode = rcode;
        message.header.authentic_data = true;
        message.authorities = proof;
        Some(retarget_message(message, request))
    }
}

impl Resolver for AggressiveNsecLayer {
    fn resolve(&self, req: &Message) -> Option<Message> {
        outcome_to_option(self.resolve_outcome(req))
    }

    /// Synthesizes when it can; otherwise asks and stores the proofs.
    fn resolve_outcome(&self, req: &Message) -> ResolveOutcome {
        if req.questions.is_empty() {
            return ResolveOutcome::Failure(ResolveFailure::Permanent(None));
        }
        if let Some(synth) = self.try_synthesize(req) {
            return ResolveOutcome::Response(synth);
        }
        let mut resp = match self.inner.resolve_outcome(&with_dnssec_records(req)) {
            ResolveOutcome::Response(resp) => resp,

            failure => return failure,
        };
        self.maybe_cache(&resp);
        crate::native::strip_dnssec_unless_requested(req, &mut resp);
        ResolveOutcome::Response(resp)
    }
}

#[cfg(test)]
mod tests;
