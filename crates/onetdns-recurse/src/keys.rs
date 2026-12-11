//! DNSKEY and DS along the chain of trust, and caches of fetched and validated keys.

use std::collections::HashSet;
use std::net::SocketAddr;
use std::time::Instant;

use onetdns_proto::{ede_code, DnsClass, Message, Name, Record, RecordType};

use crate::exchange::make_query;
use crate::resolve::{Budget, MAX_TOTAL_QUERIES};
use crate::ttl::{cache_now_millis, min_optional_ttl, TtlLifetime};
use crate::validate::{now_secs, SecurityStatus};
use crate::walk::ZoneStep;
use crate::{RecurseError, Recursor};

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

pub(crate) const DNSKEY_CACHE_MAX: usize = 4_096;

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
}

#[derive(Clone)]
/// Also records that a zone is unsigned; otherwise such zones could not start from a cached
/// delegation and every query would walk from the root.
pub(crate) enum ZoneTrust {
    Secure(std::sync::Arc<[onetdns_dnssec::Dnskey]>),
    /// The parent proved the DS absent with signatures, so signatures here are not validated.
    Insecure,
}

pub(crate) const VALIDATED_KEY_CACHE_MAX: usize = 4_096;

/// The shortest of the chain's record TTLs and its signatures' remaining lifetimes: using a result
/// past signature expiry would keep trusting a revoked key. Expiry uses serial arithmetic; an
/// expired signature gives 0.
fn chain_validity_ttl(links: &[onetdns_dnssec::ChainLink], now: u32) -> u32 {
    let remaining = |expiration: u32| {
        let left = expiration.wrapping_sub(now);
        if left < 0x8000_0000 {
            left
        } else {
            0
        }
    };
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
        for signature in link
            .dnskey_rrsigs
            .iter()
            .chain(&link.ds_rrsigs)
            .chain(&link.ds_nsec_rrsigs)
            .chain(&link.ds_nsec3_rrsigs)
        {
            ttl = ttl.min(remaining(signature.expiration));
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
        .take_while(|(i, step)| {
            *i == 0
                || !step.ds_records.is_empty()
                    && step.ds.iter().any(onetdns_dnssec::ds_is_supported)
        })
        .map(|(_, step)| step)
}

/// Fetches the DNSKEY of each zone a validating walk enters while the walk goes on, instead of
/// zone by zone after the answer. One thread fetches them in order, so a walk adds at most one
/// query's exchanges.
pub(crate) struct KeyPrefetch<'scope, 'env> {
    pub(crate) scope: &'scope std::thread::Scope<'scope, 'env>,
    pub(crate) recursor: &'env Recursor,
    pub(crate) queue: Option<std::sync::mpsc::Sender<(Name, Vec<SocketAddr>)>>,
    /// Chain steps already looked at; the chain only grows.
    pub(crate) seen: usize,
}

impl KeyPrefetch<'_, '_> {
    pub(crate) fn ask(&mut self, chain: &[ZoneStep], deadline: Instant) {
        for step in keyed_steps(chain).skip(self.seen) {
            if !self.recursor.lacks_keys(step) {
                continue;
            }
            if self.queue.is_none() {
                let (queue, zones) = std::sync::mpsc::channel::<(Name, Vec<SocketAddr>)>();
                let recursor = self.recursor;
                let started = std::thread::Builder::new()
                    .name("recurse-dnskey".into())
                    .spawn_scoped(self.scope, move || {
                        for (zone, servers) in zones {
                            let _ = recursor.fetch_dnskey(&zone, &servers, deadline);
                        }
                    });
                // Validation fetches the keys itself.
                if started.is_err() {
                    break;
                }
                self.queue = Some(queue);
            }
            if let Some(queue) = &self.queue {
                let _ = queue.send((step.zone.clone(), step.servers.clone()));
            }
        }
        self.seen = chain.len();
    }
}

impl Recursor {
    /// For anchor updates.
    pub fn fetch_zone_dnskey(&self, zone: &Name) -> Result<Vec<Record>, RecurseError> {
        let mut budget = Budget {
            ns_resolves: self.max_ns_resolves,
            queries: MAX_TOTAL_QUERIES,
            deadline: self.query_deadline(),
        };
        let (resp, _) = self.iterate(zone, RecordType::DNSKEY, &mut budget, self.validating())?;
        Ok(resp.answers)
    }

    /// Asks the zone's servers directly; walking from the root again would add a full resolution to
    /// every chain validation.
    pub(crate) fn fetch_dnskey(
        &self,
        zone: &Name,
        servers: &[SocketAddr],
        deadline: Instant,
    ) -> Result<(Vec<Record>, Vec<onetdns_dnssec::Rrsig>), RecurseError> {
        let mut key = [0u8; 255];
        if let Some(cached) = zone
            .canonical_key_into(&mut key)
            .and_then(|key| self.dnskey_cached(key))
        {
            return Ok(cached);
        }
        let resp = self.query_any(
            servers,
            &make_query(zone, RecordType::DNSKEY, true),
            zone,
            deadline,
        )?;
        Ok(self.absorb_dnskey_response(zone, &resp))
    }

    /// Cached for the shorter of the record TTL and the signatures' remaining lifetime; keeping
    /// expired signatures would keep trusting a revoked key.
    pub(crate) fn absorb_dnskey_response(
        &self,
        zone: &Name,
        resp: &Message,
    ) -> (Vec<Record>, Vec<onetdns_dnssec::Rrsig>) {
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
        let ttl = resp
            .answers
            .iter()
            .filter(|record| {
                record.class == DnsClass::IN
                    && record.name.eq_ignore_case(zone)
                    && (record.rtype == RecordType::DNSKEY
                        || record.rtype == RecordType::RRSIG
                            && onetdns_dnssec::Rrsig::from_record(record).is_some_and(
                                |signature| signature.type_covered == RecordType::DNSKEY.0,
                            ))
            })
            .map(|record| record.ttl)
            .min();
        if !keys.is_empty() && !sigs.is_empty() {
            if let Some(ttl) = ttl {
                let now = now_secs();
                let signature_ttl = sigs
                    .iter()
                    .map(|signature| {
                        let remaining = signature.expiration.wrapping_sub(now);
                        if remaining < 0x8000_0000 {
                            remaining
                        } else {
                            0
                        }
                    })
                    .min()
                    .unwrap_or(0);
                self.dnskey_store(key, keys.clone(), sigs.clone(), ttl.min(signature_ttl));
            }
        }
        (keys, sigs)
    }

    /// Lowers the TTLs to the remaining time, or clients would cache longer than they may.
    pub(crate) fn dnskey_cached(
        &self,
        key: &[u8],
    ) -> Option<(Vec<Record>, Vec<onetdns_dnssec::Rrsig>)> {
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

    #[cfg(unix)]
    /// Decides which zone's DNSKEY to fetch first.
    pub(crate) fn first_chain_zone_missing_dnskey(
        &self,
        chain: &[ZoneStep],
        skip: &[Vec<u8>],
    ) -> Option<(Name, Vec<SocketAddr>)> {
        let mut key = [0u8; 255];
        keyed_steps(chain)
            .find(|step| {
                let skipped = step
                    .zone
                    .canonical_key_into(&mut key)
                    .is_some_and(|key| skip.iter().any(|skipped| skipped == key));
                !skipped && self.lacks_keys(step)
            })
            .map(|step| (step.zone.clone(), step.servers.clone()))
    }

    /// Whether validation has to fetch this step's DNSKEY.
    pub(crate) fn lacks_keys(&self, step: &ZoneStep) -> bool {
        let mut key = [0u8; 255];
        step.start_trust.is_none()
            && step
                .zone
                .canonical_key_into(&mut key)
                .is_none_or(|key| self.dnskey_cached(key).is_none())
    }

    /// Uses the cache when it can, otherwise fetches every step's DNSKEY and validates from the
    /// anchor, or from the keys a chain starting below the root was given. Any other chain is
    /// Bogus: the delegations above it were never checked.
    pub(crate) fn validated_chain_keys(
        &self,
        chain: &[ZoneStep],
        deadline: Instant,
    ) -> Result<std::sync::Arc<[onetdns_dnssec::Dnskey]>, SecurityStatus> {
        match self.cached_chain_trust(chain) {
            Some(ZoneTrust::Secure(keys)) => return Ok(keys),
            Some(ZoneTrust::Insecure) => return Err(SecurityStatus::Insecure),
            None => {}
        }
        let Some(leaf) = chain.last() else {
            return Err(SecurityStatus::Bogus(ede_code::DNSSEC_BOGUS));
        };
        let zone_key = leaf.zone.canonical_key();
        let start = match chain.first() {
            Some(first) if first.zone.is_root() => None,
            Some(ZoneStep {
                start_trust: Some(start),
                ..
            }) => Some(start),
            _ => return Err(SecurityStatus::Bogus(ede_code::DNSSEC_BOGUS)),
        };
        // What the leaf learns cannot outlive the start it was validated from.
        let start_ttl = start.map(|start| {
            start
                .lifetime
                .remaining_secs(cache_now_millis())
                .unwrap_or(0)
        });
        let anchors = start.map_or_else(
            || self.trust_anchors.load_full(),
            |start| start.anchors.clone(),
        );
        let start_keys = match start.map(|start| &start.trust) {
            None => None,
            Some(ZoneTrust::Secure(keys)) => Some(keys.clone()),
            Some(ZoneTrust::Insecure) => {
                self.validated_keys_store(
                    zone_key,
                    ZoneTrust::Insecure,
                    anchors,
                    start_ttl.unwrap_or(0),
                );
                return Err(SecurityStatus::Insecure);
            }
        };

        let links = match self.build_chain_links(chain, deadline) {
            Ok(l) => l,

            Err(error) => {
                onetdns_core::debug!(event = "dnssec.chain_build_failed", zone = %leaf.zone.to_ascii_lower(), error = ?error, "Could not fetch the keys for the chain of trust; answering SERVFAIL");
                // The chain fails to build only when a DNSKEY could not be fetched. Whether a
                // signature is broken is unknown, and claiming so would send operators looking at
                // the wrong zone.
                return Err(SecurityStatus::Bogus(match error {
                    RecurseError::NoResponse | RecurseError::NoReachableNs => {
                        ede_code::NO_REACHABLE_AUTHORITY
                    }
                    _ => ede_code::DNSSEC_BOGUS,
                }));
            }
        };
        if self.chain_has_excessive_nsec3(&links) {
            onetdns_core::debug!(event = "dnssec.chain_nsec3_excessive", zone = %leaf.zone.to_ascii_lower(), "NSEC3 iterations exceed the budget; treating as bogus");
            // RFC 9276: this server refused the computation, the signature is not broken. A
            // distinct code tells operators to fix the zone parameters.
            return Err(SecurityStatus::Bogus(
                ede_code::UNSUPPORTED_NSEC3_ITERATIONS,
            ));
        }
        let now = now_secs();
        let status = match &start_keys {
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
        let ttl = chain_validity_ttl(&links, now).min(start_ttl.unwrap_or(u32::MAX));
        let keys = match status {
            onetdns_dnssec::ChainStatus::Secure(keys) => keys,
            onetdns_dnssec::ChainStatus::Insecure => {
                self.validated_keys_store(zone_key, ZoneTrust::Insecure, anchors, ttl);
                return Err(SecurityStatus::Insecure);
            }
            onetdns_dnssec::ChainStatus::Bogus => {
                return Err(SecurityStatus::Bogus(ede_code::DNSSEC_BOGUS))
            }
        };
        let keys: std::sync::Arc<[onetdns_dnssec::Dnskey]> = keys.into();
        self.validated_keys_store(zone_key, ZoneTrust::Secure(keys.clone()), anchors, ttl);
        Ok(keys)
    }

    /// The same server may serve the child zone, but DS is parent data, so it answers from the
    /// parent side. The chain validates the evidence by signature, as for a referral's authority
    /// section. Returns the answer and authority records as the step's DS evidence.
    pub(crate) fn fetch_ds_evidence(
        &self,
        zone: &Name,
        parent: &Name,
        servers: &[SocketAddr],
        budget: &mut Budget,
    ) -> Result<Vec<Record>, RecurseError> {
        if budget.queries == 0 {
            return Err(RecurseError::TooManyQueries);
        }
        budget.queries -= 1;
        let resp = self.query_any(
            servers,
            &make_query(zone, RecordType::DS, true),
            parent,
            budget.deadline,
        )?;
        Ok(resp.answers.into_iter().chain(resp.authorities).collect())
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
    Vec<onetdns_dnssec::Rrsig>,
    Vec<Record>,
    Vec<onetdns_dnssec::Rrsig>,
    Vec<onetdns_dnssec::Ds>,
) {
    let mut recs = Vec::new();
    let mut ds = Vec::new();
    let mut nsec = Vec::new();
    let mut nsec_sigs = Vec::new();
    let mut nsec3 = Vec::new();
    let mut nsec3_sigs = Vec::new();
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
                nsec_sigs.push(signature);
            }
            RecordType::NSEC3 if nsec3_owners.contains(&record.name.canonical_key()) => {
                nsec3_sigs.push(signature);
            }
            _ => {}
        }
    }

    if let Some(ttl) = ds_rrsig_ttl {
        for record in &mut recs {
            record.ttl = record.ttl.min(ttl);
        }
    }
    (recs, sigs, nsec, nsec_sigs, nsec3, nsec3_sigs, ds)
}

#[cfg(test)]
mod tests;
