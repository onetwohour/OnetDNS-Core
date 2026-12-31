use std::collections::HashSet;
use std::rc::Rc;
use std::sync::Arc;

use onetdns_proto::{ede_code, DnsClass, Message, Name, Record, RecordType};

use crate::ttl::{cache_now_millis, min_optional_ttl, TtlLifetime};
use crate::validate::now_secs;
use crate::walk::ZoneStep;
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

    fn lasts(&self, now: u32) -> u32 {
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

pub(crate) enum NoTrust<'a> {
    Bogus(u16),
    Missing(&'a ZoneStep),
}

#[derive(Clone)]
/// Unsigned is recorded too, or every query for such a zone would walk from the root.
pub(crate) enum ZoneTrust {
    Secure(Arc<[onetdns_dnssec::Dnskey]>),
    Insecure,
}

pub(crate) fn keyed_steps(chain: &[ZoneStep]) -> impl Iterator<Item = &ZoneStep> {
    chain
        .iter()
        .enumerate()
        .take_while(|(i, step)| *i == 0 || step.ds.is_supported)
        .map(|(_, step)| step)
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

    pub(crate) fn lacks_keys(&self, step: &ZoneStep) -> bool {
        let mut key = [0u8; 255];
        let Some(key) = step.zone.canonical_key_into(&mut key) else {
            return true;
        };
        let fetched = || {
            let cache = self.dnskey_cache.lock(key);
            let entry = cache.peek(key);
            entry.is_some_and(|entry| entry.lifetime.is_live(cache_now_millis()))
        };
        let trusted = || self.zone_trust(key, self.trust_anchors.load().as_arc());
        step.start_trust.is_none() && !fetched() && trusted().is_none()
    }

    fn step_keys<'a>(
        &self,
        step: &'a ZoneStep,
        fetched: &[Rc<FetchedKeys>],
    ) -> Result<KeysWithTtl, NoTrust<'a>> {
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
        let anchors = self.trust_anchors.load();
        let signed = keyed_steps(chain).count();
        let mut key = [0u8; 255];
        let known = chain.iter().enumerate().rev().find_map(|(at, step)| {
            let key = step.zone.canonical_key_into(&mut key)?;
            let known = self.zone_trust(key, anchors.as_arc())?;
            let goes_on = at < signed || at + 1 == chain.len() || known.is_insecure();
            goes_on.then_some((at, known))
        });
        let start = || Some((0, chain.first()?.start_trust.clone()?));
        let mut known = known.or_else(start);
        let below = known.as_ref().map_or(0, |(at, _)| at + 1);
        let keys = keyed_steps(chain).skip(below);
        let keys = keys.map(|step| self.step_keys(step, fetched));
        let mut keys = keys.collect::<Result<Vec<_>, _>>()?.into_iter();
        for (at, step) in chain.iter().enumerate().skip(below) {
            let trust = match &known {
                Some((_, above)) => self.child_trust(above, &chain[at - 1].zone, step, &mut keys),
                None => self.root_trust(step, anchors.as_arc(), &mut keys),
            };
            known = Some((at, trust?));
        }
        let known = known.ok_or(NoTrust::Bogus(ede_code::DNSSEC_BOGUS))?;
        Ok(known.1.trust)
    }

    fn root_trust(
        &self,
        root: &ZoneStep,
        anchors: &Arc<Vec<onetdns_dnssec::Ds>>,
        keys: &mut impl Iterator<Item = KeysWithTtl>,
    ) -> Result<ValidatedKeyEntry, NoTrust<'static>> {
        let (trust, ttl) = self.signed_trust(&root.zone, anchors, keys)?;
        let entry = ValidatedKeyEntry {
            trust,
            anchors: anchors.clone(),
            lifetime: TtlLifetime::new(ttl.min(self.recursive_cache_ttl_max)),
        };
        Ok(self.learn(&root.zone, entry))
    }

    fn child_trust(
        &self,
        above: &ValidatedKeyEntry,
        parent: &Name,
        child: &ZoneStep,
        keys: &mut impl Iterator<Item = KeysWithTtl>,
    ) -> Result<ValidatedKeyEntry, NoTrust<'static>> {
        let (trust, ttl) = match &above.trust {
            ZoneTrust::Insecure => (ZoneTrust::Insecure, u32::MAX),
            ZoneTrust::Secure(parent_keys) => {
                self.delegated_trust(parent_keys, parent, child, keys)?
            }
        };
        let lifetime = TtlLifetime::new(ttl.min(self.recursive_cache_ttl_max));
        let entry = ValidatedKeyEntry {
            trust,
            anchors: above.anchors.clone(),
            lifetime: lifetime.min(above.lifetime),
        };
        Ok(self.learn(&child.zone, entry))
    }

    fn delegated_trust(
        &self,
        parent_keys: &[onetdns_dnssec::Dnskey],
        parent: &Name,
        child: &ZoneStep,
        keys: &mut impl Iterator<Item = KeysWithTtl>,
    ) -> Result<(ZoneTrust, u32), NoTrust<'static>> {
        const BOGUS: NoTrust<'_> = NoTrust::Bogus(ede_code::DNSSEC_BOGUS);
        let DsEvidence {
            records,
            rrsigs,
            nsec,
            nsec3,
            denial_rrsigs,
            ..
        } = &child.ds;
        let now = now_secs();
        if onetdns_dnssec::nsec3_max_iterations(nsec3) > self.nsec3_max_iterations {
            onetdns_core::debug!(event = "dnssec.chain_nsec3_excessive", zone = %child.zone.to_ascii_lower(), "NSEC3 iterations exceed the budget; treating as bogus");
            // RFC 9276: the computation was refused; the signature is not broken.
            return Err(NoTrust::Bogus(ede_code::UNSUPPORTED_NSEC3_ITERATIONS));
        }
        let lasts = child.ds.lasts(now);
        if records.is_empty() {
            let denial = onetdns_dnssec::DenialEvidence {
                nsec,
                nsec3,
                rrsigs: denial_rrsigs,
            };
            let proven = || {
                onetdns_dnssec::classify_ds_absence(parent, parent_keys, &denial, &child.zone, now)
                    == onetdns_dnssec::DsAbsence::InsecureDelegation
            };
            if self.strict && !proven() {
                return Err(BOGUS);
            }
            return Ok((ZoneTrust::Insecure, lasts));
        }
        let ds = onetdns_dnssec::validate_ds_set(records, rrsigs, parent_keys, parent, now)
            .map_err(|_| BOGUS)?;
        if ds.is_empty() {
            return Ok((ZoneTrust::Insecure, lasts));
        }
        let (trust, ttl) = self.signed_trust(&child.zone, &ds, keys)?;
        Ok((trust, ttl.min(lasts)))
    }

    fn signed_trust(
        &self,
        zone: &Name,
        ds: &[onetdns_dnssec::Ds],
        keys: &mut impl Iterator<Item = KeysWithTtl>,
    ) -> Result<(ZoneTrust, u32), NoTrust<'static>> {
        const BOGUS: NoTrust<'_> = NoTrust::Bogus(ede_code::DNSSEC_BOGUS);
        let (keys, lasts) = keys.next().ok_or(BOGUS)?;
        let now = now_secs();
        let (records, signatures) = &*keys;
        let valid = onetdns_dnssec::validate_dnskey_set(records, signatures, ds, zone, now);
        let valid = valid.map_err(|_| {
            let key = zone.canonical_key();
            self.dnskey_cache.lock(&key).pop(&key);
            BOGUS
        })?;
        Ok((ZoneTrust::Secure(valid.into()), lasts))
    }
}

#[cfg(test)]
#[path = "../tests/unit/keys.rs"]
mod tests;
