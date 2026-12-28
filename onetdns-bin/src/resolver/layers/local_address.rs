//! Synthesizes local A and AAAA answers in split mode, and the table behind them.

use std::collections::HashMap;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::sync::Arc;

use onetdns_proto::{Message, Name, RData, Record, RecordType};

use super::{answer_message, configured_name_key, outcome_to_option};
use crate::native::{ResolveFailure, ResolveOutcome, Resolver};

/// The TTL is an atomic so a reload applies from the next query.
pub struct LocalAddressTable {
    addresses: HashMap<Vec<u8>, LocalAddresses>,
    local_ttl: Arc<std::sync::atomic::AtomicU32>,
}

#[derive(Default)]
struct LocalAddresses {
    a: Option<Ipv4Addr>,
    aaaa: Option<Ipv6Addr>,
}

impl LocalAddressTable {
    /// Fails on an invalid or duplicate name.
    pub fn new(
        local_a: &[(String, Ipv4Addr)],
        local_aaaa: &[(String, Ipv6Addr)],
        local_ttl: Arc<std::sync::atomic::AtomicU32>,
    ) -> Result<Self, String> {
        let mut addresses = HashMap::<Vec<u8>, LocalAddresses>::with_capacity(
            local_a.len().saturating_add(local_aaaa.len()),
        );
        for (name, ip) in local_a {
            let key = configured_name_key(name)
                .ok_or_else(|| format!("Invalid local A record name: {name}"))?;
            if addresses.entry(key).or_default().a.replace(*ip).is_some() {
                return Err(format!("Duplicate local A record name: {name}"));
            }
        }
        for (name, ip) in local_aaaa {
            let key = configured_name_key(name)
                .ok_or_else(|| format!("Invalid local AAAA record name: {name}"))?;
            if addresses
                .entry(key)
                .or_default()
                .aaaa
                .replace(*ip)
                .is_some()
            {
                return Err(format!("Duplicate local AAAA record name: {name}"));
            }
        }
        Ok(Self {
            addresses,
            local_ttl,
        })
    }

    fn local_answer(&self, name: &Name, qtype: RecordType) -> Option<(Vec<Record>, u32)> {
        let mut key = [0u8; 255];
        let key = name.canonical_key_into(&mut key)?;
        let addresses = self.addresses.get(key)?;
        let ttl = self.local_ttl.load(std::sync::atomic::Ordering::Acquire);
        let asked = |rtype| qtype == rtype || qtype == RecordType::ANY;
        let a = addresses.a.filter(|_| asked(RecordType::A)).map(RData::A);
        let aaaa = addresses
            .aaaa
            .filter(|_| asked(RecordType::AAAA))
            .map(RData::Aaaa);
        let answers = a
            .into_iter()
            .chain(aaaa)
            .map(|data| Record::new(name.clone(), ttl, data))
            .collect();
        Some((answers, ttl))
    }
}

/// Marks its answers in the cache; otherwise an outer layer's answer could later be taken for this
/// layer's and promoted to a fixed-TTL entry.
pub struct LocalAddressLayer {
    inner: Arc<dyn Resolver>,
    addresses: Arc<LocalAddressTable>,
    wire_cache: Option<crate::cache::CacheHandle>,
}

impl LocalAddressLayer {
    pub fn new(
        inner: Arc<dyn Resolver>,
        addresses: Arc<LocalAddressTable>,
        wire_cache: Option<crate::cache::CacheHandle>,
    ) -> Self {
        Self {
            inner,
            addresses,
            wire_cache,
        }
    }
}

impl Resolver for LocalAddressLayer {
    fn resolve(&self, req: &Message) -> Option<Message> {
        outcome_to_option(self.resolve_outcome(req))
    }

    fn resolve_outcome(&self, req: &Message) -> ResolveOutcome {
        let Some(q) = req.questions.first() else {
            return ResolveOutcome::Failure(ResolveFailure::Permanent(None));
        };
        if let Some((answers, ttl)) = self.addresses.local_answer(&q.name, q.qtype) {
            if let Some(cache) = &self.wire_cache {
                cache.ensure_local_wire_candidate(req);
            }
            let mut response = answer_message(req.header.id, q.name.clone(), q.qtype, answers);
            if response.answers.is_empty() {
                response.authorities.push(Record::new(
                    q.name.clone(),
                    ttl,
                    RData::Soa(Box::new(onetdns_proto::Soa {
                        mname: Name::root(),
                        rname: Name::root(),
                        serial: 1,
                        refresh: 3_600,
                        retry: 600,
                        expire: 86_400,
                        minimum: ttl,
                    })),
                ));
            }
            return ResolveOutcome::Response(response);
        }
        self.inner.resolve_outcome(req)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::resolver::layers::test_support::{query, Mock};

    #[test]
    /// ANY takes every address the name holds; only a type it lacks is denied.
    fn any_answers_every_fixed_address() {
        let table = LocalAddressTable::new(
            &[("router.lan".into(), Ipv4Addr::new(192, 168, 0, 1))],
            &[("router.lan".into(), "fd00::1".parse().unwrap())],
            Arc::new(std::sync::atomic::AtomicU32::new(60)),
        )
        .unwrap();
        let layer = LocalAddressLayer::new(Mock::new(7, 0), Arc::new(table), None);
        let answer = |qtype| layer.resolve(&query("router.lan", qtype)).unwrap();
        let any = answer(RecordType::ANY);
        assert_eq!(
            any.answers.len(),
            2,
            "ANY 가 고정 주소를 모두 답하지 않았습니다"
        );
        assert!(
            any.authorities.is_empty(),
            "주소가 있는데 부정 SOA 가 붙었습니다"
        );
        assert_eq!(answer(RecordType::TXT).authorities.len(), 1);
    }
}
