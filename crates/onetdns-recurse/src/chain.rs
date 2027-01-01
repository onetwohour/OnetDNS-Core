use std::net::SocketAddr;
use std::rc::Rc;
use std::sync::Arc;

use onetdns_proto::{ede_code, Name};

use crate::keys::{DsEvidence, FetchedKeys, KeysWithTtl, ValidatedKeyEntry, ZoneTrust};
use crate::ttl::{cache_now_millis, now_secs, TtlLifetime};
use crate::Recursor;

pub(crate) fn names_bytes(names: &Vec<Name>) -> usize {
    let text = names.iter().map(Name::heap_bytes);
    names.capacity() * std::mem::size_of::<Name>() + text.sum::<usize>()
}

#[derive(Clone)]
pub(crate) struct ZoneStep {
    pub(crate) zone: Name,
    pub(crate) servers: Vec<SocketAddr>,

    pub(crate) ns_names: Vec<Name>,
    pub(crate) ds: DsEvidence,
    pub(crate) start_trust: Option<ValidatedKeyEntry>,
}

impl ZoneStep {
    pub(crate) fn footprint(&self) -> usize {
        std::mem::size_of::<Self>()
            + self.zone.heap_bytes()
            + self.servers.capacity() * std::mem::size_of::<SocketAddr>()
            + names_bytes(&self.ns_names)
            + self.ds.footprint()
    }
}

pub(crate) enum NoTrust<'a> {
    Bogus(u16),
    Missing(&'a ZoneStep),
}

pub(crate) fn keyed_steps(chain: &[ZoneStep]) -> impl Iterator<Item = &ZoneStep> {
    chain
        .iter()
        .enumerate()
        .take_while(|(i, step)| *i == 0 || step.ds.is_supported)
        .map(|(_, step)| step)
}

impl Recursor {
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
#[path = "../tests/unit/chain.rs"]
mod tests;
