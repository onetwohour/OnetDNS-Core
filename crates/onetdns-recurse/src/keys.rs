//! DNSKEY and DS along the chain of trust, and caches of fetched and validated keys.

use std::collections::HashSet;
use std::rc::Rc;

use onetdns_proto::{ede_code, DnsClass, Message, Name, Record, RecordType};

use crate::ttl::{cache_now_millis, min_optional_ttl, TtlLifetime};
use crate::validate::now_secs;
use crate::walk::ZoneStep;
use crate::Recursor;

/// A DNSKEY RRset and the signatures over it, not validated.
pub(crate) type KeySet = (Vec<Record>, Vec<onetdns_dnssec::Rrsig>);

/// Handed to the replies that wait for the keys, as the cache may not keep them.
pub(crate) struct FetchedKeys {
    pub(crate) zone: Name,
    /// None when no server of the zone gave any answer.
    pub(crate) keys: Option<KeySet>,
}

/// Not yet validated.
pub(crate) struct DnskeyEntry {
    records: Vec<Record>,
    signatures: Vec<onetdns_dnssec::Rrsig>,
    pub(crate) lifetime: TtlLifetime,
}

impl DnskeyEntry {
    /// Bytes the entry holds in memory, itself and its allocations.
    fn footprint(&self) -> usize {
        let records = self.records.iter().map(Record::footprint);
        let signatures = self.signatures.iter().map(onetdns_dnssec::Rrsig::footprint);
        std::mem::size_of::<Self>() + records.sum::<usize>() + signatures.sum::<usize>()
    }
}

#[derive(Clone)]
/// Holds the anchors used; once they change the entry is stale.
pub(crate) struct ValidatedKeyEntry {
    trust: ZoneTrust,
    anchors: std::sync::Arc<Vec<onetdns_dnssec::Ds>>,
    lifetime: TtlLifetime,
}

impl ValidatedKeyEntry {
    /// Bytes the entry holds in memory. Every entry shares the anchors, so they are not counted.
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

/// Why a chain leaves its last zone without trust to validate with.
pub(crate) enum NoTrust<'a> {
    /// With the EDE code for the client.
    Bogus(u16),
    /// The keys of this step have to be fetched first.
    Missing(&'a ZoneStep),
}

#[derive(Clone)]
/// Also records that a zone is unsigned; otherwise such zones could not start from a cached
/// delegation and every query would walk from the root.
pub(crate) enum ZoneTrust {
    Secure(std::sync::Arc<[onetdns_dnssec::Dnskey]>),
    /// The parent proved the DS absent with signatures, so signatures here are not validated.
    Insecure,
}

/// The shortest lifetime the chain's records and signatures allow: using a result past signature
/// expiry would keep trusting a revoked key.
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

/// The steps whose DNSKEY validation reads: down to the first delegation without a supported DS,
/// where the chain is Insecure and no key below is checked.
pub(crate) fn keyed_steps(chain: &[ZoneStep]) -> impl Iterator<Item = &ZoneStep> {
    chain
        .iter()
        .enumerate()
        .take_while(|(i, step)| *i == 0 || step.has_supported_ds())
        .map(|(_, step)| step)
}

impl Recursor {
    /// Cached no longer than the records and their signatures allow; keeping expired signatures
    /// would keep trusting a revoked key.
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
            self.dnskey_store(key, keys.clone(), sigs.clone(), ttl.unwrap_or(0));
        }
        (keys, sigs)
    }

    /// Lowers the TTLs to the remaining time, or clients would cache longer than they may.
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
                let mut records = entry.records.clone();
                for record in &mut records {
                    record.ttl = record.ttl.min(remaining);
                }
                Some((records, entry.signatures.clone()))
            }
            Some(_) => {
                cache.pop(key);
                None
            }
            None => None,
        }
    }

    /// Not stored once the TTL reaches 0.
    pub(crate) fn dnskey_store(
        &self,
        key: Vec<u8>,
        records: Vec<Record>,
        signatures: Vec<onetdns_dnssec::Rrsig>,
        ttl_secs: u32,
    ) {
        let ttl = ttl_secs.min(self.recursive_cache_ttl_max);
        if ttl == 0 {
            return;
        }
        let entry = DnskeyEntry {
            records,
            signatures,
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

    /// Used only when the stored anchors are the same object as the current ones; after an anchor
    /// change, an old result would validate with keys no longer trusted.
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

    /// Whether validation has to fetch this step's DNSKEY.
    pub(crate) fn lacks_keys(&self, step: &ZoneStep) -> bool {
        let known = |key: &[u8]| {
            let cache = self.dnskey_cache.lock(key);
            let entry = cache.peek(key);
            entry.is_some_and(|entry| entry.lifetime.is_live(cache_now_millis()))
        };
        let mut key = [0u8; 255];
        step.start_trust.is_none() && !step.zone.canonical_key_into(&mut key).is_some_and(known)
    }

    /// What was fetched goes first, as the cache may not have kept it.
    pub(crate) fn step_keys<'a>(
        &self,
        step: &'a ZoneStep,
        fetched: &[Rc<FetchedKeys>],
    ) -> Result<KeySet, NoTrust<'a>> {
        let mut fetched = fetched.iter();
        if let Some(fetched) = fetched.find(|keys| keys.zone.eq_ignore_case(&step.zone)) {
            return fetched.keys.clone().ok_or_else(|| {
                onetdns_core::debug!(event = "dnssec.chain_build_failed", zone = %step.zone.to_ascii_lower(), "Could not fetch the keys for the chain of trust; answering SERVFAIL");
                // Whether a signature is broken is unknown, and claiming so would send operators
                // looking at the wrong zone.
                NoTrust::Bogus(ede_code::NO_REACHABLE_AUTHORITY)
            });
        }
        let mut key = [0u8; 255];
        let key = step.zone.canonical_key_into(&mut key);
        key.and_then(|key| self.dnskey_cached(key))
            .ok_or(NoTrust::Missing(step))
    }

    /// What the last zone of `chain` is validated with: from the cache when it can, otherwise by
    /// validating the chain from the anchor, or from the keys a chain starting below the root was
    /// given. Any other chain is Bogus: the delegations above it were never checked.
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
            // RFC 9276: this server refused the computation, the signature is not broken. A
            // distinct code tells operators to fix the zone parameters.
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

/// `records` is a referral's authority section or the answer to a separate DS query to the
/// parent.
pub(crate) fn extract_ds(
    records: &[Record],
    child_zone: &Name,
) -> (
    Vec<Record>,
    Vec<onetdns_dnssec::Rrsig>,
    Vec<Record>,
    Vec<Record>,
    Vec<Record>,
    Vec<onetdns_dnssec::Ds>,
) {
    let mut recs = Vec::new();
    let mut ds = Vec::new();
    let mut nsec = Vec::new();
    let mut nsec3 = Vec::new();
    let mut denial_sigs = Vec::new();
    let mut ds_rrsig_ttl = None;
    let mut nsec_owners = HashSet::new();
    let mut nsec3_owners = HashSet::new();
    for r in records {
        if r.class != DnsClass::IN {
            continue;
        }
        if r.rtype == RecordType::DS && r.name.eq_ignore_case(child_zone) {
            recs.push(r.clone());
            if let Some(d) = onetdns_dnssec::Ds::from_record(r) {
                ds.push(d);
            }
        } else if r.rtype == RecordType::NSEC {
            nsec_owners.insert(r.name.canonical_key());
            nsec.push(r.clone());
        } else if r.rtype == RecordType::NSEC3 {
            nsec3_owners.insert(r.name.canonical_key());
            nsec3.push(r.clone());
        }
    }

    let mut sigs = Vec::new();
    for record in records {
        if record.class != DnsClass::IN || record.rtype != RecordType::RRSIG {
            continue;
        }
        let Some(signature) = onetdns_dnssec::Rrsig::from_record(record) else {
            continue;
        };
        match RecordType(signature.type_covered) {
            RecordType::DS if record.name.eq_ignore_case(child_zone) => {
                ds_rrsig_ttl = min_optional_ttl(ds_rrsig_ttl, Some(record.ttl));
                sigs.push(signature);
            }
            RecordType::NSEC if nsec_owners.contains(&record.name.canonical_key()) => {
                denial_sigs.push(record.clone());
            }
            RecordType::NSEC3 if nsec3_owners.contains(&record.name.canonical_key()) => {
                denial_sigs.push(record.clone());
            }
            _ => {}
        }
    }

    if let Some(ttl) = ds_rrsig_ttl {
        for record in &mut recs {
            record.ttl = record.ttl.min(ttl);
        }
    }
    (recs, sigs, nsec, nsec3, denial_sigs, ds)
}

#[cfg(test)]
#[path = "../tests/unit/keys.rs"]
mod tests;
