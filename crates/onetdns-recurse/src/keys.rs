use std::collections::HashSet;
use std::sync::Arc;

use onetdns_proto::{DnsClass, Message, Name, Record, RecordType};

use crate::ttl::{cache_now_millis, min_optional_ttl, now_secs, TtlLifetime};
use crate::Recursor;

pub(crate) type KeySet = (Vec<Record>, Vec<onetdns_dnssec::Rrsig>);
pub(crate) type KeysWithTtl = (Arc<KeySet>, u32);

pub(crate) struct FetchedKeys {
    pub(crate) zone: Name,
    pub(crate) keys: Option<KeysWithTtl>,
}

#[derive(Clone, Default)]
pub(crate) struct DsEvidence {
    pub(crate) records: Vec<Record>,
    pub(crate) rrsigs: Vec<onetdns_dnssec::Rrsig>,
    pub(crate) nsec: Vec<Record>,
    pub(crate) nsec3: Vec<Record>,
    pub(crate) denial_rrsigs: Vec<Record>,
    pub(crate) is_supported: bool,
}

impl DsEvidence {
    pub(crate) fn of(records: &[Record], child_zone: &Name) -> Self {
        let mut found = Self::default();
        let mut nsec_owners = HashSet::new();
        let mut nsec3_owners = HashSet::new();
        for r in records {
            if r.class != DnsClass::IN {
                continue;
            }
            if r.rtype == RecordType::DS && r.name.eq_ignore_case(child_zone) {
                found.records.push(r.clone());
                found.is_supported |= onetdns_dnssec::Ds::from_record(r)
                    .is_some_and(|ds| onetdns_dnssec::ds_is_supported(&ds));
            } else if r.rtype == RecordType::NSEC {
                nsec_owners.insert(r.name.canonical_key());
                found.nsec.push(r.clone());
            } else if r.rtype == RecordType::NSEC3 {
                nsec3_owners.insert(r.name.canonical_key());
                found.nsec3.push(r.clone());
            }
        }
        let mut ds_rrsig_ttl = None;
        for record in records {
            if record.class != DnsClass::IN || record.rtype != RecordType::RRSIG {
                continue;
            }
            let Some(signature) = onetdns_dnssec::Rrsig::from_record(record) else {
                continue;
            };
            let owners = match RecordType(signature.type_covered) {
                RecordType::DS if record.name.eq_ignore_case(child_zone) => {
                    ds_rrsig_ttl = min_optional_ttl(ds_rrsig_ttl, Some(record.ttl));
                    found.rrsigs.push(signature);
                    continue;
                }
                RecordType::NSEC => &nsec_owners,
                RecordType::NSEC3 => &nsec3_owners,
                _ => continue,
            };
            if owners.contains(&record.name.canonical_key()) {
                found.denial_rrsigs.push(record.clone());
            }
        }
        if let Some(ttl) = ds_rrsig_ttl {
            for record in &mut found.records {
                record.ttl = record.ttl.min(ttl);
            }
        }
        found
    }

    pub fn lasts(&self, now: u32) -> u32 {
        let records = [&self.records, &self.nsec, &self.nsec3];
        let records = records.into_iter().flatten().map(|record| record.ttl);
        let signatures = self.rrsigs.iter().map(|signature| signature.lifetime(now));
        let denial = onetdns_dnssec::cache_lifetime(&self.denial_rrsigs, now, |_, _| true);
        let all = records.chain(signatures).chain(denial);
        all.min().unwrap_or(u32::MAX)
    }

    pub(crate) fn footprint(&self) -> usize {
        let signatures = self.rrsigs.iter().map(onetdns_dnssec::Rrsig::footprint);
        let records = [&self.records, &self.nsec, &self.nsec3, &self.denial_rrsigs];
        let records = records
            .into_iter()
            .map(|list| Record::footprint_with_spare(list, None));
        records.chain(signatures).sum()
    }
}

impl FetchedKeys {
    pub(crate) fn footprint(&self) -> usize {
        let keys = self.keys.iter();
        std::mem::size_of::<Self>() + keys.map(|(keys, _)| key_set_bytes(keys)).sum::<usize>()
    }
}

fn key_set_bytes((records, signatures): &KeySet) -> usize {
    let signatures = signatures.iter().map(onetdns_dnssec::Rrsig::footprint);
    Record::footprint_with_spare(records, None) + signatures.sum::<usize>()
}

pub(crate) struct DnskeyEntry {
    keys: Arc<KeySet>,
    pub(crate) lifetime: TtlLifetime,
}

impl DnskeyEntry {
    fn footprint(&self) -> usize {
        std::mem::size_of::<Self>() + key_set_bytes(&self.keys)
    }
}

#[derive(Clone)]
pub(crate) struct ValidatedKeyEntry {
    pub(crate) trust: ZoneTrust,
    pub(crate) anchors: Arc<Vec<onetdns_dnssec::Ds>>,
    pub(crate) lifetime: TtlLifetime,
}

impl ValidatedKeyEntry {
    fn footprint(&self) -> usize {
        let keys = match &self.trust {
            ZoneTrust::Secure(keys) => keys.iter().map(onetdns_dnssec::Dnskey::footprint).sum(),
            ZoneTrust::Insecure => 0,
        };
        std::mem::size_of::<Self>() + keys
    }

    pub(crate) fn is_insecure(&self) -> bool {
        matches!(self.trust, ZoneTrust::Insecure)
    }
}

#[derive(Clone)]
/// Unsigned is recorded too, or every query for such a zone would walk from the root.
pub(crate) enum ZoneTrust {
    Secure(Arc<[onetdns_dnssec::Dnskey]>),
    Insecure,
}

impl Recursor {
    pub(crate) fn absorb_dnskey_response(&self, zone: &Name, resp: &Message) -> KeysWithTtl {
        let keys = resp.answers.iter().filter(|r| {
            r.class == DnsClass::IN && r.rtype == RecordType::DNSKEY && r.name.eq_ignore_case(zone)
        });
        let keys: Vec<Record> = keys.cloned().collect();
        let sigs = onetdns_dnssec::rrsigs_over(&resp.answers, zone, RecordType::DNSKEY);
        let signed = !keys.is_empty() && !sigs.is_empty();
        let keys = Arc::new((keys, sigs));
        let ttl = onetdns_dnssec::cache_lifetime(&resp.answers, now_secs(), |owner, rtype| {
            rtype == RecordType::DNSKEY && owner.eq_ignore_case(zone)
        });
        let ttl = ttl.filter(|_| signed).unwrap_or(0);
        self.dnskey_store(zone.canonical_key(), keys.clone(), ttl);
        (keys, ttl)
    }

    pub(crate) fn dnskey_cached(&self, key: &[u8]) -> Option<KeysWithTtl> {
        let hash = self.dnskey_cache.hash(key);
        let mut cache = self.dnskey_cache.lock_hashed(hash);
        let entry = cache.get_hashed(hash, key)?;
        let left = entry.lifetime.remaining_secs(cache_now_millis());
        if let Some(left) = left {
            return Some((entry.keys.clone(), left));
        }
        cache.pop(key);
        None
    }

    pub(crate) fn dnskey_store(&self, key: Vec<u8>, keys: Arc<KeySet>, ttl_secs: u32) {
        let ttl = ttl_secs.min(self.recursive_cache_ttl_max);
        if ttl == 0 {
            return;
        }
        let entry = DnskeyEntry {
            keys,
            lifetime: TtlLifetime::new(ttl),
        };
        let bytes = key.len() + entry.footprint();
        self.dnskey_cache.lock(&key).put_weighted(key, entry, bytes);
    }

    /// Only for the anchors now in use.
    pub(crate) fn zone_trust(
        &self,
        zone_key: &[u8],
        anchors: &Arc<Vec<onetdns_dnssec::Ds>>,
    ) -> Option<ValidatedKeyEntry> {
        let hash = self.validated_keys.hash(zone_key);
        let mut cache = self.validated_keys.lock_hashed(hash);
        let entry = cache.get_hashed(hash, zone_key)?;
        if entry.lifetime.is_live(cache_now_millis()) && Arc::ptr_eq(&entry.anchors, anchors) {
            return Some(entry.clone());
        }
        cache.pop(zone_key);
        None
    }

    pub(crate) fn learn(&self, zone: &Name, entry: ValidatedKeyEntry) -> ValidatedKeyEntry {
        if entry.lifetime.is_live(cache_now_millis()) {
            let key = zone.canonical_key();
            let bytes = key.len() + entry.footprint();
            let mut cache = self.validated_keys.lock(&key);
            cache.put_weighted(key, entry.clone(), bytes);
        }
        entry
    }
}

#[cfg(test)]
#[path = "../tests/unit/keys.rs"]
mod tests;
