mod proof;
mod tree;
mod zone;

use std::collections::hash_map::RandomState;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use onetdns_core::bounded_map::MAX_CAPACITY;
use onetdns_core::memory::Claim;
use onetdns_core::order::UNIT;
use onetdns_core::{BoundedMap, MutexExt, Uptime};
use onetdns_proto::{Message, Record, RecordType, ResponseCode};

use super::{
    answer_message, is_zone_ancestor, name_class_key, nsec3_has_optout, retarget_message,
    suffix_starts,
};
use crate::cache::{Capacity, ReadMostly};
use proof::{signed_proofs, Proof};
use zone::{NsecZone, NsecZoneEntry};

/// Written only with the store lock held.
struct NsecStore {
    order: BoundedMap<Arc<[u8]>, usize>,
    held: usize,
}

impl NsecStore {
    fn within(bytes: usize) -> Self {
        let most_zones = (bytes / zone_bytes(&[], 0)).min(MAX_CAPACITY);
        Self {
            order: BoundedMap::weighted(most_zones, bytes, RandomState::new()),
            held: 0,
        }
    }
}

/// RFC 8198. Validated proofs only, or a planted denial would spread.
pub struct AggressiveNsecLayer {
    zones: ReadMostly<NsecZone>,
    store: Mutex<NsecStore>,
    claim: Arc<Claim>,
    bytes: usize,
    neg_min_ttl: u32,
    neg_max_ttl: u32,
}

fn empty_zone_bytes(name: &[u8]) -> usize {
    BoundedMap::<Arc<[u8]>, usize>::ENTRY_BYTES + ReadMostly::<NsecZone>::entry_bytes(name)
}

fn zone_bytes(name: &[u8], proofs: usize) -> usize {
    (empty_zone_bytes(name) + proofs).next_multiple_of(UNIT)
}

impl AggressiveNsecLayer {
    pub fn new(capacity: impl Into<Capacity>, neg_min_ttl: u32, neg_max_ttl: u32) -> Self {
        let capacity = capacity.into();
        let zones = ReadMostly::new(capacity.entries());
        let bytes = capacity.bytes().saturating_sub(zones.capacity_bytes());
        Self {
            zones,
            store: Mutex::new(NsecStore::within(bytes)),
            claim: capacity.leftover().claim(bytes),
            bytes,
            neg_min_ttl,
            neg_max_ttl,
        }
    }

    pub(crate) fn learn(&self, response: &Message) {
        let Some((soa, negative_ttl)) = self.validated_denial(response) else {
            return;
        };
        let Some(records) = self.denial_records(response, soa, negative_ttl) else {
            return;
        };
        let mut zone_name = [0u8; 257];
        let Some(zone_name) = name_class_key(&soa.name, soa.class, &mut zone_name) else {
            return;
        };
        let now = Uptime::now();
        if let Some(proofs) = signed_proofs(records, now) {
            self.add_proofs(zone_name, &proofs, now);
        }
    }

    fn validated_denial<'a>(&self, response: &'a Message) -> Option<(&'a Record, u32)> {
        if !response.header.authentic_data {
            return None;
        }
        let rcode = response.header.rcode;
        let negative = rcode == ResponseCode::NXDomain.0
            || (rcode == ResponseCode::NoError.0
                && !onetdns_proto::alias::answers_question(response, &response.answers));
        if !negative {
            return None;
        }
        let signature_ttl = crate::cache::dnssec_ttl_cap(
            &response.answers,
            &response.authorities,
            &response.additionals,
        )?;
        let qclass = response.questions.first()?.qclass;
        let mut soa_records = response
            .authorities
            .iter()
            .filter(|record| record.class == qclass && record.rtype == RecordType::SOA);
        let soa_record = soa_records.next()?;
        if soa_records.next().is_some() {
            return None;
        }
        let negative_ttl = soa_record
            .negative_ttl()?
            .clamp(self.neg_min_ttl, self.neg_max_ttl)
            .min(signature_ttl);
        (negative_ttl != 0).then_some((soa_record, negative_ttl))
    }

    /// None with a TTL of 0, which would answer from an expired proof.
    fn denial_records(
        &self,
        response: &Message,
        soa: &Record,
        negative_ttl: u32,
    ) -> Option<Vec<Record>> {
        let eligible: Vec<Record> = response
            .authorities
            .iter()
            .filter(|record| {
                record.class == soa.class
                    && is_zone_ancestor(&soa.name, &record.name)
                    && match record.rtype {
                        RecordType::SOA => record.name.eq_ignore_case(&soa.name),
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
        if eligible.is_empty() || eligible.iter().any(|record| record.ttl == 0) {
            return None;
        }
        let denied_name = onetdns_proto::alias::chain_end(response, &response.answers)?;
        let qtype = response.questions.first()?.qtype;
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
        let replayable = if response.header.rcode == ResponseCode::NXDomain.0 {
            onetdns_dnssec::prove_name_nonexistent(&nsec, &denied_name)
                || !nsec3_has_optout(&nsec3)
                    && onetdns_dnssec::prove_name_nonexistent_nsec3(&nsec3, &denied_name)
        } else {
            onetdns_dnssec::prove_nodata(&nsec, &denied_name, qtype.0)
                || onetdns_dnssec::prove_nodata_nsec3(&nsec3, &denied_name, qtype.0)
        };
        replayable.then_some(eligible)
    }

    /// Evicts other zones whole, then this one's proofs that expire first.
    fn add_proofs(&self, zone_name: &[u8], proofs: &[Arc<Proof>], now: Uptime) {
        let added = zone_bytes(zone_name, proofs.iter().map(|proof| proof.held).sum());
        let held = self.store.lock_recover().held;
        let limit = self.claim.room(self.bytes, held, added);
        let room = (limit / UNIT * UNIT).saturating_sub(empty_zone_bytes(zone_name));
        let build = |stored: Option<&NsecZone>| {
            let mut zone =
                stored.map_or_else(NsecZoneEntry::default, |stored| stored.entry.clone());
            for proof in proofs {
                zone.put(proof.clone(), now);
            }
            zone.trim_to(room);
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
        store.held -= store.order.peek(zone_name).copied().unwrap_or(0);
        if store.held + zone_bytes(zone_name, zone.held()) > limit {
            zone.purge(now);
        }
        let held = zone_bytes(zone_name, zone.held());
        if held > limit {
            store.order.pop(zone_name);
            self.zones.remove(zone_name);
            return;
        }
        while store.held + held > limit {
            let zones = &self.zones;
            let Some((evicted, size)) = store.order.evict_with(|key, _| {
                zones
                    .with(key, |zone| zone.used.swap(false, Ordering::Relaxed))
                    .unwrap_or(false)
            }) else {
                break;
            };
            if *evicted != *zone_name {
                store.held -= size;
            }
            self.zones.remove(&evicted);
        }
        store.held += held;
        let zone_name: Arc<[u8]> = zone_name.into();
        let weight = held.min(store.order.heaviest());
        store.order.put_weighted(zone_name.clone(), held, weight);
        self.zones.insert(
            zone_name,
            Arc::new(NsecZone {
                entry: zone,
                used: AtomicBool::new(false),
            }),
        );
    }

    pub(crate) fn answer(&self, request: &Message) -> Option<Message> {
        let question = request.questions.first()?;
        let qname = &question.name;
        let qtype = question.qtype;
        let now = Uptime::now();
        let mut key = [0u8; 257];
        let key = name_class_key(qname, question.qclass, &mut key)?;
        // The longest stored zone answers or nothing does.
        let (rcode, mut proof, signatures) = suffix_starts(key).find_map(|start| {
            self.zones
                .with(&key[start..], |zone| zone.synthesize(qname, qtype, now))
        })??;
        if request.dnssec_ok() {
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

#[cfg(test)]
#[path = "../../tests/unit/layers/aggressive_nsec.rs"]
mod tests;
