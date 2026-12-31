use std::net::{IpAddr, SocketAddr};

use onetdns_proto::{DnsClass, Message, Name, RData, RecordType};

use crate::response::is_within;
use crate::ttl::{cache_now_millis, min_optional_ttl, TtlLifetime};
use crate::{Recursor, MAX_TOTAL_QUERIES};

/// Not a server's two addresses in a row, as a dead one would be waited for twice.
#[derive(Clone, Default)]
pub(crate) struct NsLookups {
    names: Vec<Name>,
    done: usize,
}

impl NsLookups {
    pub(crate) fn of(names: Vec<Name>) -> Self {
        Self { names, done: 0 }
    }

    pub(crate) fn footprint(&self) -> usize {
        self.names.capacity() * std::mem::size_of::<Name>()
    }

    pub(crate) fn next(&mut self, r: &Recursor) -> Option<(Name, RecordType)> {
        let round = self.done.checked_div(self.names.len())?;
        let rtype = r.ns_address_types().nth(round)?;
        let name = self.names[self.done % self.names.len()].clone();
        self.done += 1;
        Some((name, rtype))
    }

    pub(crate) fn left(&self, r: &Recursor) -> usize {
        let all = self.names.len() * r.ns_address_types().count();
        all.saturating_sub(self.done)
    }
}

pub(crate) struct NsAddrEntry {
    addrs: Box<[IpAddr]>,
    pub(crate) lifetime: TtlLifetime,
}

impl NsAddrEntry {
    fn footprint(&self) -> usize {
        let addrs = self.addrs.len() * std::mem::size_of::<IpAddr>();
        std::mem::size_of::<Self>() + onetdns_proto::heap_block(addrs)
    }
}

pub(crate) struct DelegationEntry {
    servers: Box<[SocketAddr]>,
    pub(crate) lifetime: TtlLifetime,
}

impl DelegationEntry {
    fn footprint(&self) -> usize {
        let servers = self.servers.len() * std::mem::size_of::<SocketAddr>();
        std::mem::size_of::<Self>() + onetdns_proto::heap_block(servers)
    }
}

impl Recursor {
    /// Glue out of bailiwick would let one delegation plant any address for any name.
    pub(crate) fn glue_addrs(
        &self,
        resp: &Message,
        ns_names: &[Name],
        zone: &Name,
    ) -> (Vec<SocketAddr>, Vec<Name>, Option<u32>) {
        fn order(a: &Name, b: &Name) -> std::cmp::Ordering {
            let (a, b) = (a.as_uncompressed_wire(), b.as_uncompressed_wire());
            let folded = |name| <[u8]>::iter(name).map(u8::to_ascii_lowercase);
            a.len().cmp(&b.len()).then_with(|| folded(a).cmp(folded(b)))
        }
        let servers = ns_names.iter().enumerate();
        let mut servers: Vec<_> = servers.map(|(at, name)| (name, at, false)).collect();
        servers.sort_by(|(a, ..), (b, ..)| order(a, b));
        servers.dedup_by(|(a, ..), (b, ..)| a.eq_ignore_case(b));
        let mut out = Vec::new();
        let mut min_ttl = None;
        for r in resp.additionals.iter().filter(|r| r.class == DnsClass::IN) {
            let ip = match &r.rdata {
                RData::A(ip) => IpAddr::V4(*ip),
                RData::Aaaa(ip) => IpAddr::V6(*ip),
                _ => continue,
            };
            if !is_within(&r.name, zone) || !self.server_eligible(ip) {
                continue;
            }
            if let Ok(found) = servers.binary_search_by(|(name, ..)| order(name, &r.name)) {
                servers[found].2 = true;
                out.push(SocketAddr::new(ip, self.port));
                min_ttl = min_optional_ttl(min_ttl, Some(r.ttl));
            }
        }
        out.sort_unstable();
        out.dedup();
        servers.retain(|&(.., covered)| !covered);
        servers.sort_unstable_by_key(|&(_, at, _)| at);
        let missing = servers.into_iter().map(|(name, ..)| name.clone());
        (out, missing.collect(), min_ttl)
    }

    fn ns_address_types(&self) -> impl Iterator<Item = RecordType> {
        let aaaa = self.do_ip6 && self.ipv6_route();
        let mut types = [(self.do_ip4, RecordType::A), (aaaa, RecordType::AAAA)];
        if self.prefer_ip6 {
            types.reverse();
        }
        types
            .into_iter()
            .filter_map(|(asked, rtype)| asked.then_some(rtype))
    }

    fn ipv6_route(&self) -> bool {
        #[cfg(test)]
        if let Some(route) = self.ipv6_route {
            return route;
        }
        ipv6_route_available()
    }

    pub(crate) fn ns_addr_cached(
        &self,
        name: &Name,
        rtype: RecordType,
    ) -> Option<(Vec<IpAddr>, u32)> {
        let mut key = [0u8; 257];
        let len = name.canonical_key_into(&mut key)?.len() + 2;
        key.get_mut(len - 2..len)?
            .copy_from_slice(&rtype.0.to_be_bytes());
        let key = &key[..len];
        let hash = self.ns_addr_cache.hash(key);
        let mut cache = self.ns_addr_cache.lock_hashed(hash);
        let now = cache_now_millis();
        match cache.get_hashed(hash, key) {
            Some(entry) if entry.lifetime.is_live(now) => {
                let remaining = entry
                    .lifetime
                    .remaining_secs(now)
                    .expect("A live TTL must have time remaining");
                Some((entry.addrs.to_vec(), remaining))
            }
            Some(_) => {
                cache.pop(key);
                None
            }
            None => None,
        }
    }

    /// Another name's address would let one name server send queries anywhere.
    pub(crate) fn own_addrs(
        &self,
        reply: &Message,
        owner: &Name,
        rtype: RecordType,
    ) -> (Vec<IpAddr>, u32) {
        let mut ttl = u32::MAX;
        let mut addrs = Vec::new();
        for record in &reply.answers {
            let ip = match (rtype, &record.rdata) {
                (RecordType::A, RData::A(ip)) => IpAddr::V4(*ip),
                (RecordType::AAAA, RData::Aaaa(ip)) => IpAddr::V6(*ip),
                _ => continue,
            };
            let own = record.class == DnsClass::IN && record.name.eq_ignore_case(owner);
            if own && self.server_eligible(ip) {
                addrs.push(ip);
                ttl = ttl.min(record.ttl);
            }
        }
        addrs.sort_unstable();
        addrs.dedup();
        addrs.truncate(MAX_TOTAL_QUERIES);
        (addrs, ttl)
    }

    pub(crate) fn ns_addr_store(
        &self,
        name: &Name,
        rtype: RecordType,
        addrs: &[IpAddr],
        ttl_secs: u32,
    ) {
        let ttl = ttl_secs.min(self.recursive_cache_ttl_max);
        if ttl == 0 {
            return;
        }
        let mut key = name.canonical_key();
        key.extend_from_slice(&rtype.0.to_be_bytes());
        let entry = NsAddrEntry {
            addrs: addrs.into(),
            lifetime: TtlLifetime::new(ttl),
        };
        let bytes = key.len() + entry.footprint();
        self.ns_addr_cache
            .lock(&key)
            .put_weighted(key, entry, bytes);
    }

    /// The DS at a cut is the parent's, so for DS a cut at `qname` itself is skipped.
    pub(crate) fn deepest_cached_delegation(
        &self,
        qname: &Name,
        qtype: RecordType,
    ) -> Option<(Name, Vec<SocketAddr>)> {
        let total = qname.num_labels();
        let deepest = if qtype == RecordType::DS {
            total.saturating_sub(1)
        } else {
            total
        };
        let now = cache_now_millis();
        let mut key = [0u8; 255];
        for k in (1..=deepest).rev() {
            let key = qname.canonical_suffix_key_into(k, &mut key)?;
            let hash = self.deleg_cache.hash(key);
            let mut cache = self.deleg_cache.lock_hashed(hash);
            match cache.get_hashed(hash, key) {
                Some(entry) if entry.lifetime.is_live(now) => {
                    return Some((qname.suffix(k), entry.servers.to_vec()));
                }
                Some(_) => {
                    cache.pop(key);
                }
                None => {}
            }
        }
        None
    }

    pub(crate) fn deleg_store(&self, zone: &Name, servers: &[SocketAddr], ttl_secs: u32) {
        if servers.is_empty() {
            return;
        }
        let mut servers = servers.to_vec();
        servers.sort_unstable();
        servers.dedup();
        servers.truncate(MAX_TOTAL_QUERIES);
        let ttl = ttl_secs.min(self.recursive_cache_ttl_max);
        if ttl == 0 {
            return;
        }
        let key = zone.canonical_key();
        let entry = DelegationEntry {
            servers: servers.into_boxed_slice(),
            lifetime: TtlLifetime::new(ttl),
        };
        let bytes = key.len() + entry.footprint();
        self.deleg_cache.lock(&key).put_weighted(key, entry, bytes);
    }

    /// Or each later query would start with the servers that failed.
    pub(crate) fn deleg_extend(&self, zone: &Name, servers: &[SocketAddr], ttl_secs: u32) {
        let key = zone.canonical_key();
        let cached = self.deleg_cache.lock(&key).peek(&key).and_then(|entry| {
            let remaining = entry.lifetime.remaining_secs(cache_now_millis())?;
            Some((entry.servers.to_vec(), remaining))
        });
        if let Some((known, remaining)) = cached {
            let mut servers = servers.to_vec();
            servers.extend(known);
            servers.truncate(MAX_TOTAL_QUERIES);
            self.deleg_store(zone, &servers, remaining.min(ttl_secs));
        }
    }

    /// Which step is stale is unknown.
    pub(crate) fn deleg_evict_path(&self, qname: &Name) {
        let total = qname.num_labels();
        let mut key = [0u8; 255];
        for k in 1..=total {
            if let Some(key) = qname.canonical_suffix_key_into(k, &mut key) {
                self.deleg_cache.lock(key).pop(key);
            }
        }
    }
}

/// Connecting a UDP socket picks a route and sends nothing. This is a.root-servers.net.
fn ipv6_route_available() -> bool {
    use std::sync::atomic::{AtomicU64, Ordering};
    const RECHECK_SECS: u64 = 30;
    /// Uptime seconds of the last check, and its result in the lowest bit; 0 is unchecked.
    static LAST: AtomicU64 = AtomicU64::new(0);
    let now = onetdns_core::uptime().as_secs();
    let last = LAST.load(Ordering::Relaxed);
    if last != 0 && now.saturating_sub(last >> 1) < RECHECK_SECS {
        return last & 1 == 1;
    }
    let probe = SocketAddr::new(
        IpAddr::V6(std::net::Ipv6Addr::new(
            0x2001, 0x503, 0xba3e, 0, 0, 0, 2, 0x30,
        )),
        53,
    );
    let available = onetdns_core::udp::bind((std::net::Ipv6Addr::UNSPECIFIED, 0))
        .and_then(|sock| sock.connect(probe))
        .is_ok();
    LAST.store((now << 1) | u64::from(available), Ordering::Relaxed);
    available
}

#[cfg(test)]
#[path = "../tests/unit/nameservers.rs"]
mod tests;
