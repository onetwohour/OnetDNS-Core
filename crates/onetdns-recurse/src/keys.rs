use std::collections::HashSet;
use std::rc::Rc;

use onetdns_proto::{ede_code, DnsClass, Message, Name, Record, RecordType};

use crate::ttl::{cache_now_millis, min_optional_ttl, TtlLifetime};
use crate::validate::now_secs;
use crate::walk::ZoneStep;
use crate::Recursor;

pub(crate) type KeySet = (Vec<Record>, Vec<onetdns_dnssec::Rrsig>);

pub(crate) struct FetchedKeys {
    pub(crate) zone: Name,
    pub(crate) keys: Option<KeySet>,
}

#[derive(Clone, Default)]
pub(crate) struct DsEvidence {
    pub(crate) records: Vec<Record>,
    pub(crate) rrsigs: Vec<onetdns_dnssec::Rrsig>,
    pub(crate) nsec: Vec<Record>,
    pub(crate) nsec3: Vec<Record>,
    pub(crate) denial_rrsigs: Vec<Record>,
    pub(crate) parsed: Vec<onetdns_dnssec::Ds>,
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
                found.parsed.extend(onetdns_dnssec::Ds::from_record(r));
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

    pub(crate) fn is_supported(&self) -> bool {
        self.parsed.iter().any(onetdns_dnssec::ds_is_supported)
    }

    pub(crate) fn footprint(&self) -> usize {
        let signatures = self.rrsigs.iter().map(onetdns_dnssec::Rrsig::footprint);
        let parsed = self.parsed.iter().map(onetdns_dnssec::Ds::footprint);
        let records = [&self.records, &self.nsec, &self.nsec3, &self.denial_rrsigs];
        let records = records.into_iter().map(records_bytes);
        records.chain(signatures).chain(parsed).sum()
    }
}

pub(crate) fn records_bytes(records: &Vec<Record>) -> usize {
    let spare = records.capacity() - records.len();
    let used = records.iter().map(Record::footprint);
    spare * std::mem::size_of::<Record>() + used.sum::<usize>()
}

impl FetchedKeys {
    pub(crate) fn footprint(&self) -> usize {
        let keys = self.keys.iter();
        std::mem::size_of::<Self>() + keys.map(key_set_bytes).sum::<usize>()
    }
}

fn key_set_bytes((records, signatures): &KeySet) -> usize {
    let signatures = signatures.iter().map(onetdns_dnssec::Rrsig::footprint);
    records_bytes(records) + signatures.sum::<usize>()
}

pub(crate) struct DnskeyEntry {
    keys: KeySet,
    pub(crate) lifetime: TtlLifetime,
}

impl DnskeyEntry {
    fn footprint(&self) -> usize {
        std::mem::size_of::<Self>() + key_set_bytes(&self.keys)
    }
}

#[derive(Clone)]
pub(crate) struct ValidatedKeyEntry {
    trust: ZoneTrust,
    anchors: std::sync::Arc<Vec<onetdns_dnssec::Ds>>,
    lifetime: TtlLifetime,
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

pub(crate) enum NoTrust<'a> {
    Bogus(u16),
    Missing(&'a ZoneStep),
}

#[derive(Clone)]
/// Unsigned is recorded too, or every query for such a zone would walk from the root.
pub(crate) enum ZoneTrust {
    Secure(std::sync::Arc<[onetdns_dnssec::Dnskey]>),
    Insecure,
}

/// Past a signature's expiry a revoked key would still be trusted.
fn chain_validity_ttl(links: &[onetdns_dnssec::ChainLink], now: u32) -> u32 {
    let mut ttl = u32::MAX;
    for link in links {
        for record in link
            .dnskeys
            .iter()
            .chain(&link.ds_records)
            .chain(&link.ds_nsec_records)
            .chain(&link.ds_nsec3_records)
        {
            ttl = ttl.min(record.ttl);
        }
        let denial = onetdns_dnssec::cache_lifetime(&link.ds_denial_rrsigs, now, |_, _| true);
        for lifetime in link
            .dnskey_rrsigs
            .iter()
            .chain(&link.ds_rrsigs)
            .map(|signature| signature.lifetime(now))
            .chain(denial)
        {
            ttl = ttl.min(lifetime);
        }
    }
    if ttl == u32::MAX {
        0
    } else {
        ttl
    }
}

pub(crate) fn keyed_steps(chain: &[ZoneStep]) -> impl Iterator<Item = &ZoneStep> {
    chain
        .iter()
        .enumerate()
        .take_while(|(i, step)| *i == 0 || step.ds.is_supported())
        .map(|(_, step)| step)
}

impl Recursor {
    pub(crate) fn absorb_dnskey_response(&self, zone: &Name, resp: &Message) -> KeySet {
        let key = zone.canonical_key();
        let keys: Vec<Record> = resp
            .answers
            .iter()
            .filter(|r| {
                r.class == DnsClass::IN
                    && r.rtype == RecordType::DNSKEY
                    && r.name.eq_ignore_case(zone)
            })
            .cloned()
            .collect();
        let sigs = onetdns_dnssec::rrsigs_over(&resp.answers, zone, RecordType::DNSKEY);
        if !keys.is_empty() && !sigs.is_empty() {
            let ttl = onetdns_dnssec::cache_lifetime(&resp.answers, now_secs(), |owner, rtype| {
                rtype == RecordType::DNSKEY && owner.eq_ignore_case(zone)
            });
            self.dnskey_store(key, (keys.clone(), sigs.clone()), ttl.unwrap_or(0));
        }
        (keys, sigs)
    }

    /// Lowered to what is left, or clients would cache longer than they may.
    pub(crate) fn dnskey_cached(&self, key: &[u8]) -> Option<KeySet> {
        let hash = self.dnskey_cache.hash(key);
        let mut cache = self.dnskey_cache.lock_hashed(hash);
        let now = cache_now_millis();
        match cache.get_hashed(hash, key) {
            Some(entry) if entry.lifetime.is_live(now) => {
                let remaining = entry
                    .lifetime
                    .remaining_secs(now)
                    .expect("A live TTL must have time remaining");
                let mut keys = entry.keys.clone();
                for record in &mut keys.0 {
                    record.ttl = record.ttl.min(remaining);
                }
                Some(keys)
            }
            Some(_) => {
                cache.pop(key);
                None
            }
            None => None,
        }
    }

    pub(crate) fn dnskey_store(&self, key: Vec<u8>, keys: KeySet, ttl_secs: u32) {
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

    pub(crate) fn validated_keys_cached(
        &self,
        zone_key: &[u8],
        anchors: &std::sync::Arc<Vec<onetdns_dnssec::Ds>>,
    ) -> Option<ZoneTrust> {
        self.validated_key_entry(zone_key, anchors)
            .map(|entry| entry.trust)
    }

    /// Only for the anchors now in use.
    pub(crate) fn validated_key_entry(
        &self,
        zone_key: &[u8],
        anchors: &std::sync::Arc<Vec<onetdns_dnssec::Ds>>,
    ) -> Option<ValidatedKeyEntry> {
        let hash = self.validated_keys.hash(zone_key);
        let mut cache = self.validated_keys.lock_hashed(hash);
        let now = cache_now_millis();
        match cache.get_hashed(hash, zone_key) {
            Some(entry)
                if entry.lifetime.is_live(now)
                    && std::sync::Arc::ptr_eq(&entry.anchors, anchors) =>
            {
                Some(entry.clone())
            }
            Some(_) => {
                cache.pop(zone_key);
                None
            }
            None => None,
        }
    }

    pub(crate) fn validated_keys_store(
        &self,
        zone_key: Vec<u8>,
        trust: ZoneTrust,
        anchors: std::sync::Arc<Vec<onetdns_dnssec::Ds>>,
        ttl_secs: u32,
    ) {
        let ttl = ttl_secs.min(self.recursive_cache_ttl_max);
        if ttl == 0 {
            return;
        }
        let entry = ValidatedKeyEntry {
            trust,
            anchors,
            lifetime: TtlLifetime::new(ttl),
        };
        let bytes = zone_key.len() + entry.footprint();
        self.validated_keys
            .lock(&zone_key)
            .put_weighted(zone_key, entry, bytes);
    }

    pub(crate) fn cached_chain_trust(&self, chain: &[ZoneStep]) -> Option<ZoneTrust> {
        let leaf = chain.last()?;
        let anchors = self.trust_anchors.load();
        let mut key = [0u8; 255];
        self.validated_keys_cached(leaf.zone.canonical_key_into(&mut key)?, anchors.as_arc())
    }

    pub(crate) fn lacks_keys(&self, step: &ZoneStep) -> bool {
        let known = |key: &[u8]| {
            let cache = self.dnskey_cache.lock(key);
            let entry = cache.peek(key);
            entry.is_some_and(|entry| entry.lifetime.is_live(cache_now_millis()))
        };
        let mut key = [0u8; 255];
        step.start_trust.is_none() && !step.zone.canonical_key_into(&mut key).is_some_and(known)
    }

    pub(crate) fn step_keys<'a>(
        &self,
        step: &'a ZoneStep,
        fetched: &[Rc<FetchedKeys>],
    ) -> Result<KeySet, NoTrust<'a>> {
        let mut fetched = fetched.iter();
        if let Some(fetched) = fetched.find(|keys| keys.zone.eq_ignore_case(&step.zone)) {
            return fetched.keys.clone().ok_or_else(|| {
                onetdns_core::debug!(event = "dnssec.chain_build_failed", zone = %step.zone.to_ascii_lower(), "Could not fetch the keys for the chain of trust; answering SERVFAIL");
                // No signature is known to be broken, so operators are not sent to the wrong zone.
                NoTrust::Bogus(ede_code::NO_REACHABLE_AUTHORITY)
            });
        }
        let mut key = [0u8; 255];
        let key = step.zone.canonical_key_into(&mut key);
        key.and_then(|key| self.dnskey_cached(key))
            .ok_or(NoTrust::Missing(step))
    }

    pub(crate) fn chain_trust<'a>(
        &self,
        chain: &'a [ZoneStep],
        fetched: &[Rc<FetchedKeys>],
    ) -> Result<ZoneTrust, NoTrust<'a>> {
        if let Some(trust) = self.cached_chain_trust(chain) {
            return Ok(trust);
        }
        let (start, leaf) = match chain {
            [first, ..] if first.zone.is_root() || first.start_trust.is_some() => {
                (first.start_trust.as_ref(), &chain[chain.len() - 1])
            }
            _ => return Err(NoTrust::Bogus(ede_code::DNSSEC_BOGUS)),
        };
        let anchors = start.map_or_else(
            || self.trust_anchors.load_full(),
            |start| start.anchors.clone(),
        );
        // What the leaf learns cannot outlive the start it was validated from.
        let start_ttl = start.map_or(u32::MAX, |start| {
            let left = start.lifetime.remaining_secs(cache_now_millis());
            left.unwrap_or(0)
        });
        let established = |trust: ZoneTrust, ttl: u32| {
            let zone = leaf.zone.canonical_key();
            self.validated_keys_store(zone, trust.clone(), anchors.clone(), ttl.min(start_ttl));
            Ok(trust)
        };
        let start_keys = match start.map(|start| &start.trust) {
            Some(ZoneTrust::Insecure) => return established(ZoneTrust::Insecure, u32::MAX),
            Some(ZoneTrust::Secure(keys)) => Some(keys),
            None => None,
        };
        let links = self.build_chain_links(chain, fetched)?;
        if self.chain_has_excessive_nsec3(&links) {
            onetdns_core::debug!(event = "dnssec.chain_nsec3_excessive", zone = %leaf.zone.to_ascii_lower(), "NSEC3 iterations exceed the budget; treating as bogus");
            // RFC 9276: the computation was refused; the signature is not broken.
            return Err(NoTrust::Bogus(ede_code::UNSUPPORTED_NSEC3_ITERATIONS));
        }
        let now = now_secs();
        let status = match start_keys {
            None => onetdns_dnssec::validate_chain_status_with_options(
                &anchors,
                &links,
                now,
                self.strict,
            ),
            Some(keys) => {
                onetdns_dnssec::validate_chain_status_from_keys(keys, &links, now, self.strict)
            }
        };
        let ttl = chain_validity_ttl(&links, now);
        match status {
            onetdns_dnssec::ChainStatus::Secure(keys) => {
                established(ZoneTrust::Secure(keys.into()), ttl)
            }
            onetdns_dnssec::ChainStatus::Insecure => established(ZoneTrust::Insecure, ttl),
            onetdns_dnssec::ChainStatus::Bogus => Err(NoTrust::Bogus(ede_code::DNSSEC_BOGUS)),
        }
    }
}

#[cfg(test)]
#[path = "../tests/unit/keys.rs"]
mod tests;
