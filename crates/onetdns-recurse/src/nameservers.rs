//! Nameserver addresses from glue or side queries, and the address and delegation caches.

use std::net::{IpAddr, SocketAddr};

use onetdns_proto::{DnsClass, Message, Name, RData, RecordType};

use crate::resolve::Budget;
use crate::response::is_within;
use crate::trace::rtrace;
use crate::ttl::{cache_now_millis, min_optional_ttl, TtlLifetime};
use crate::walk::IterationState;
use crate::{RecurseError, Recursor};

pub(crate) struct NsAddrEntry {
    addrs: Box<[IpAddr]>,
    pub(crate) lifetime: TtlLifetime,
}

impl NsAddrEntry {
    /// Bytes the entry holds in memory, itself and its allocation.
    fn footprint(&self) -> usize {
        let addrs = self.addrs.len() * std::mem::size_of::<IpAddr>();
        std::mem::size_of::<Self>() + onetdns_proto::heap_block(addrs)
    }
}

/// An answer packed with addresses keeps this many in the cache, rather than being refused for
/// what it would hold.
pub(crate) const MAX_CACHED_NS_ADDRS: usize = 64;

pub(crate) struct DelegationEntry {
    servers: Box<[SocketAddr]>,
    pub(crate) lifetime: TtlLifetime,
}

impl DelegationEntry {
    /// Bytes the entry holds in memory, itself and its allocation.
    fn footprint(&self) -> usize {
        let servers = self.servers.len() * std::mem::size_of::<SocketAddr>();
        std::mem::size_of::<Self>() + onetdns_proto::heap_block(servers)
    }
}

impl Recursor {
    /// Glue comes from the parent and deserves less trust than child data, so only glue for names
    /// inside the current zone is accepted; out-of-bailiwick glue would let one delegation plant
    /// any address for any name. Returns the addresses, the names without one, and the minimum TTL.
    pub(crate) fn glue_addrs(
        &self,
        resp: &Message,
        ns_names: &[Name],
        zone: &Name,
    ) -> (Vec<SocketAddr>, Vec<Name>, Option<u32>) {
        let mut out = Vec::new();
        let mut covered = Vec::<Name>::new();
        let mut min_ttl = None;
        for r in &resp.additionals {
            if r.class != DnsClass::IN {
                continue;
            }
            let Some(ns_name) = ns_names.iter().find(|n| n.eq_ignore_case(&r.name)) else {
                continue;
            };
            if !is_within(&r.name, zone) {
                continue;
            }
            let addr = match &r.rdata {
                RData::A(ip) => Some(SocketAddr::new(IpAddr::V4(*ip), self.port)),
                RData::Aaaa(ip) => Some(SocketAddr::new(IpAddr::V6(*ip), self.port)),
                _ => None,
            };
            if let Some(addr) =
                addr.filter(|addr| self.family_allowed(addr.ip()) && self.is_queryable(addr.ip()))
            {
                out.push(addr);
                min_ttl = min_optional_ttl(min_ttl, Some(r.ttl));
                if !covered.iter().any(|name| name.eq_ignore_case(ns_name)) {
                    covered.push(ns_name.clone());
                }
            }
        }
        out.sort_unstable();
        out.dedup();
        let missing = ns_names
            .iter()
            .filter(|name| !covered.iter().any(|covered| covered.eq_ignore_case(name)))
            .cloned()
            .collect();
        (out, missing, min_ttl)
    }

    /// Resolves in order and stops once an address is usable; the rest is returned and resolved
    /// only when those addresses all fail to answer. Resolving every name would let one slow server
    /// take the remaining time. The side resolution shares the budget and deadline, or one
    /// delegation chain would multiply queries. It is not validated: the address only picks a
    /// destination, and a forged one leads to a server whose answers validation rejects. Returns
    /// the addresses, their minimum TTL, and the names left; a shortage that kept an address from
    /// being looked up fails, unless another was found.
    pub(crate) fn resolve_ns_addrs(
        &self,
        ns_names: &[Name],
        budget: &mut Budget,
    ) -> Result<(Vec<SocketAddr>, Option<u32>, Vec<Name>), RecurseError> {
        let mut all: Vec<SocketAddr> = Vec::new();
        let mut all_ttl = None;
        let mut shortage = None;
        let mut rest = ns_names.iter();
        for ns in rest.by_ref() {
            let key = ns.canonical_key();

            if let Some((addrs, ttl)) = self.ns_addr_cached_with_ttl(&key) {
                all.extend(addrs.into_iter().map(|ip| SocketAddr::new(ip, self.port)));
                all_ttl = min_optional_ttl(all_ttl, Some(ttl));
            } else {
                let Some(nested) = budget.ns_depth.checked_sub(1) else {
                    break;
                };
                let depth = std::mem::replace(&mut budget.ns_depth, nested);
                let mut resolved: Vec<IpAddr> = Vec::new();
                let mut min_ttl = u32::MAX;
                for rtype in self.ns_address_types() {
                    let m = match self.resolve_inner(ns, rtype, budget, false) {
                        Ok((m, ..)) => m,
                        Err(error) => {
                            shortage = shortage.or(Some(error).filter(RecurseError::is_shortage));
                            continue;
                        }
                    };
                    for r in m.answers.iter().filter(|r| r.class == DnsClass::IN) {
                        let ip = match &r.rdata {
                            RData::A(ip) => IpAddr::V4(*ip),
                            RData::Aaaa(ip) => IpAddr::V6(*ip),
                            _ => continue,
                        };
                        resolved.push(ip);
                        min_ttl = min_ttl.min(r.ttl);
                    }
                }
                budget.ns_depth = depth;
                if !resolved.is_empty() {
                    resolved.sort_unstable();
                    resolved.dedup();
                    resolved.truncate(MAX_CACHED_NS_ADDRS);
                    self.ns_addr_store(key, resolved.clone(), min_ttl);
                    all_ttl = min_optional_ttl(all_ttl, Some(min_ttl));
                }
                all.extend(
                    resolved
                        .into_iter()
                        .map(|ip| SocketAddr::new(ip, self.port)),
                );
            }
            if shortage.is_some() || all.iter().any(|s| self.usable_server(s.ip())) {
                break;
            }
        }
        all.retain(|s| self.server_eligible(s.ip()));
        all.sort_unstable();
        all.dedup();
        match shortage {
            Some(error) if all.is_empty() => Err(error),
            _ => Ok((all, all_ttl, rest.cloned().collect())),
        }
    }

    /// The address types asked for a name server without glue, in the order asked.
    pub(crate) fn ns_address_types(&self) -> impl Iterator<Item = RecordType> {
        let aaaa = self.do_ip6 && self.ipv6_route();
        [(self.do_ip4, RecordType::A), (aaaa, RecordType::AAAA)]
            .into_iter()
            .filter_map(|(asked, rtype)| asked.then_some(rtype))
    }

    /// An IPv6 address on a host without an IPv6 route is unusable; stopping NS resolution with
    /// only such addresses would leave nowhere to send.
    pub(crate) fn usable_server(&self, ip: IpAddr) -> bool {
        self.server_eligible(ip) && (ip.is_ipv4() || self.ipv6_route())
    }

    fn ipv6_route(&self) -> bool {
        #[cfg(test)]
        if let Some(route) = self.ipv6_route {
            return route;
        }
        ipv6_route_available()
    }

    /// True when a new address changed the server list. The cached delegation gets it too, or each
    /// later query would start with the servers that failed and then walk from the root.
    pub(crate) fn resolve_more_ns_addrs(
        &self,
        state: &mut IterationState,
        budget: &mut Budget,
    ) -> Result<bool, RecurseError> {
        while !state.unresolved_ns.is_empty() {
            let names = std::mem::take(&mut state.unresolved_ns);
            let (addrs, ttl, rest) = self.resolve_ns_addrs(&names, budget)?;
            state.unresolved_ns = rest;
            let fresh: Vec<SocketAddr> = addrs
                .into_iter()
                .filter(|addr| !state.servers.contains(addr))
                .collect();
            if fresh.is_empty() {
                continue;
            }
            rtrace!(
                "Nameservers of {} did not answer; resolved {} more addresses ({} names left)",
                state.zone.to_ascii_lower(),
                fresh.len(),
                state.unresolved_ns.len()
            );
            if let Some(step) = state.chain.last_mut() {
                step.servers.extend(fresh.iter().copied());
            }
            self.deleg_extend(&state.zone, &fresh, ttl.unwrap_or(0));
            state.servers = fresh;
            return Ok(true);
        }
        Ok(false)
    }

    /// Drops an expired entry on the way out.
    fn ns_addr_cached_with_ttl(&self, key: &[u8]) -> Option<(Vec<IpAddr>, u32)> {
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

    pub(crate) fn ns_addr_store(&self, key: Vec<u8>, addrs: Vec<IpAddr>, ttl_secs: u32) {
        let mut addrs = addrs;
        addrs.sort_unstable();
        addrs.dedup();
        addrs.truncate(MAX_CACHED_NS_ADDRS);
        let ttl = ttl_secs.min(self.recursive_cache_ttl_max);
        if ttl == 0 {
            return;
        }
        let entry = NsAddrEntry {
            addrs: addrs.into_boxed_slice(),
            lifetime: TtlLifetime::new(ttl),
        };
        let bytes = key.len() + entry.footprint();
        self.ns_addr_cache
            .lock(&key)
            .put_weighted(key, entry, bytes);
    }

    /// Deeper means fewer steps left. DS is parent data, so for DS a cut at `qname` itself is
    /// skipped: its servers would answer from the child zone that DS does not exist.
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
        servers.truncate(MAX_CACHED_NS_ADDRS);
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

    fn deleg_extend(&self, zone: &Name, servers: &[SocketAddr], ttl_secs: u32) {
        let key = zone.canonical_key();
        let cached = self.deleg_cache.lock(&key).peek(&key).and_then(|entry| {
            let remaining = entry.lifetime.remaining_secs(cache_now_millis())?;
            Some((entry.servers.to_vec(), remaining))
        });
        if let Some((known, remaining)) = cached {
            let mut servers = servers.to_vec();
            servers.extend(known);
            servers.truncate(MAX_CACHED_NS_ADDRS);
            self.deleg_store(zone, &servers, remaining.min(ttl_secs));
        }
    }

    /// Called when an attempt from a cached delegation fails. Which step is stale is unknown, so
    /// the whole path goes and the walk restarts at the root.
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

/// Connecting a UDP socket picks a route without sending, so it fails at once when there is
/// none; resolving AAAA on such a host only spends time on unusable addresses. The target is
/// a.root-servers.net's IPv6 address. The network can change, so the result is reused for 30
/// seconds only.
fn ipv6_route_available() -> bool {
    use std::sync::atomic::{AtomicU64, Ordering};
    const RECHECK_SECS: u64 = 30;
    /// The last check time (seconds of uptime, which the wall clock cannot move) in the upper bits,
    /// the result in the lowest bit; 0 means not checked yet.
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
