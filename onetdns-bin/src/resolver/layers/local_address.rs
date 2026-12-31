use std::collections::HashMap;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::sync::Arc;

use onetdns_proto::{Message, Name, RData, Record, RecordType};

use super::{answer_message, configured_name_key};
use crate::native::negative_soa;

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

/// Marks its answers, or promotion would take another layer's for fixed ones.
pub struct LocalAddressLayer {
    addresses: Arc<LocalAddressTable>,
    wire_cache: Option<crate::cache::CacheHandle>,
}

impl LocalAddressLayer {
    pub fn new(
        addresses: Arc<LocalAddressTable>,
        wire_cache: Option<crate::cache::CacheHandle>,
    ) -> Self {
        Self {
            addresses,
            wire_cache,
        }
    }

    pub(crate) fn answer(&self, req: &Message) -> Option<Message> {
        let q = req.questions.first()?;
        let (answers, ttl) = self.addresses.local_answer(&q.name, q.qtype)?;
        if let Some(cache) = &self.wire_cache {
            cache.ensure_local_wire_candidate(req);
        }
        let mut response = answer_message(req.header.id, q.name.clone(), q.qtype, answers);
        if response.answers.is_empty() {
            response.authorities.push(negative_soa(
                q.name.clone(),
                Name::root(),
                Name::root(),
                ttl,
            ));
        }
        Some(response)
    }
}

#[cfg(test)]
#[path = "../../../tests/unit/resolver/layers/local_address.rs"]
mod tests;
