use std::net::IpAddr;
use std::str::FromStr;

use onetdns_core::ipnet::{IpNet, ParseIpNetError};
use onetdns_proto::Name;

use super::anonymize::AnonymizePrefixes;
use super::Action;
use crate::querylog::record::RecordView;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ClientNet(IpNet);

impl ClientNet {
    fn of(client: IpAddr, masked: Option<AnonymizePrefixes>) -> Self {
        Self(match masked {
            Some(prefixes) => prefixes.network(client),
            None => IpNet::host(client),
        })
    }

    fn mask(self, prefixes: AnonymizePrefixes) -> Self {
        let masked = prefixes.network(self.0.network());
        if masked.prefix_len() < self.0.prefix_len() {
            Self(masked)
        } else {
            self
        }
    }
}

impl std::fmt::Display for ClientNet {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        if self.0.is_host() {
            self.0.network().fmt(f)
        } else {
            self.0.fmt(f)
        }
    }
}

impl FromStr for ClientNet {
    type Err = ParseIpNetError;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        text.parse().map(Self)
    }
}

type CounterHeap<K> = std::collections::BinaryHeap<std::cmp::Reverse<(u64, K)>>;

#[derive(Default)]
pub struct TopCounters {
    pub domains: std::collections::HashMap<Name, u64>,
    pub blocked: std::collections::HashMap<Name, u64>,
    pub clients: std::collections::HashMap<ClientNet, u64>,
    domains_heap: CounterHeap<Name>,
    blocked_heap: CounterHeap<Name>,
    clients_heap: CounterHeap<ClientNet>,
    domains_misses: u64,
    blocked_misses: u64,
    clients_misses: u64,
}

impl TopCounters {
    pub(crate) fn add_counts(
        &mut self,
        domains: std::collections::HashMap<Name, u64>,
        blocked: std::collections::HashMap<Name, u64>,
        clients: std::collections::HashMap<ClientNet, u64>,
        masked: Option<AnonymizePrefixes>,
    ) {
        add_capped(&mut self.domains, domains);
        add_capped(&mut self.blocked, blocked);
        add_capped(
            &mut self.clients,
            match masked {
                Some(prefixes) => mask_counts(clients, prefixes),
                None => clients,
            },
        );
        self.domains_heap.clear();
        self.blocked_heap.clear();
        self.clients_heap.clear();
    }

    pub(super) fn mask_clients(&mut self, prefixes: AnonymizePrefixes) {
        self.clients = mask_counts(std::mem::take(&mut self.clients), prefixes);
        self.clients_heap.clear();
    }

    pub(super) fn lists(&self, n: usize) -> TopLists {
        TopLists {
            domains: top_n(&self.domains, n),
            blocked: top_n(&self.blocked, n),
            clients: top_n(&self.clients, n),
        }
    }
}

fn mask_counts(
    clients: std::collections::HashMap<ClientNet, u64>,
    prefixes: AnonymizePrefixes,
) -> std::collections::HashMap<ClientNet, u64> {
    let mut masked = std::collections::HashMap::with_capacity(clients.len());
    for (client, count) in clients {
        let total: &mut u64 = masked.entry(client.mask(prefixes)).or_insert(0);
        *total = total.saturating_add(count);
    }
    masked
}

fn add_capped<K: Eq + std::hash::Hash + Ord>(
    map: &mut std::collections::HashMap<K, u64>,
    other: std::collections::HashMap<K, u64>,
) {
    for (key, count) in other {
        let total = map.entry(key).or_default();
        *total = total.saturating_add(count);
    }
    if map.len() <= TOP_CAP {
        return;
    }
    let mut pairs: Vec<(K, u64)> = std::mem::take(map).into_iter().collect();
    // Ties break by key so the kept entries do not vary between runs.
    pairs.sort_by(|left, right| right.1.cmp(&left.1).then(left.0.cmp(&right.0)));
    pairs.truncate(TOP_CAP);
    map.extend(pairs);
}

/// Not sized to memory: the stats file rewrites every list each flush.
pub(crate) const TOP_CAP: usize = 10_000;

fn rebuild_heap<K: Eq + std::hash::Hash + Ord + Clone>(
    map: &std::collections::HashMap<K, u64>,
    heap: &mut CounterHeap<K>,
) {
    *heap = map
        .iter()
        .map(|(key, count)| std::cmp::Reverse((*count, key.clone())))
        .collect();
}

/// Else each new name past the cap would evict one. A power of two, used as a mask.
const ADMIT_EVERY_MISSES: u64 = 16;

trait TopKey: std::borrow::Borrow<Self::Lookup> + Eq + std::hash::Hash + Ord + Clone {
    type Lookup: Eq + std::hash::Hash + ?Sized;

    fn owned(lookup: &Self::Lookup) -> Option<Self>;
}

impl TopKey for Name {
    type Lookup = [u8];

    fn owned(wire: &[u8]) -> Option<Self> {
        Name::from_uncompressed_wire(wire)
    }
}

impl TopKey for ClientNet {
    type Lookup = ClientNet;

    fn owned(client: &ClientNet) -> Option<Self> {
        Some(*client)
    }
}

fn bump<K: TopKey>(
    map: &mut std::collections::HashMap<K, u64>,
    heap: &mut CounterHeap<K>,
    misses: &mut u64,
    key: &K::Lookup,
) {
    if let Some(v) = map.get_mut(key) {
        // Counts in the heap go stale; eviction skips those that differ from the map.
        *v = v.saturating_add(1);
        return;
    }
    if map.len() < TOP_CAP {
        if let Some(key) = K::owned(key) {
            map.insert(key, 1);
        }
        return;
    }

    *misses = misses.wrapping_add(1);
    if *misses % ADMIT_EVERY_MISSES != 0 {
        return;
    }
    let Some(key) = K::owned(key) else {
        return;
    };

    if heap.is_empty() {
        rebuild_heap(map, heap);
    }
    // A heap rebuilt after the first round matches the map, so the second one succeeds.
    for attempt in 0..2 {
        while let Some(std::cmp::Reverse((count, candidate))) = heap.pop() {
            match map.get::<K>(&candidate) {
                Some(&current) if current == count => {}
                Some(&current) => {
                    heap.push(std::cmp::Reverse((current, candidate)));
                    continue;
                }
                None => continue,
            }
            map.remove::<K>(&candidate);
            let next = count.saturating_add(1);
            map.insert(key.clone(), next);
            heap.push(std::cmp::Reverse((next, key)));
            return;
        }
        if attempt == 0 {
            rebuild_heap(map, heap);
        }
    }
}

fn top_n<K: std::fmt::Display>(
    map: &std::collections::HashMap<K, u64>,
    n: usize,
) -> Vec<(String, u64)> {
    let mut v: Vec<(String, u64)> = map.iter().map(|(k, c)| (k.to_string(), *c)).collect();
    v.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(&b.0)));
    v.truncate(n);
    v
}

#[derive(Debug, Clone)]
pub struct TopLists {
    pub domains: Vec<(String, u64)>,
    pub blocked: Vec<(String, u64)>,
    pub clients: Vec<(String, u64)>,
}

pub(super) fn count_record(
    record: &RecordView<'_>,
    masked: Option<AnonymizePrefixes>,
    top: &mut TopCounters,
) {
    let mut lower = [0u8; 255];
    process_stat_values_locked(
        &ClientNet::of(record.client(), masked),
        record.lower_name_wire(&mut lower),
        matches!(record.action(), Action::Blocked),
        top,
    );
}

fn process_stat_values_locked(
    client: &ClientNet,
    name: Option<&[u8]>,
    blocked_action: bool,
    t: &mut TopCounters,
) {
    let TopCounters {
        domains,
        blocked,
        clients,
        domains_heap,
        blocked_heap,
        clients_heap,
        domains_misses,
        blocked_misses,
        clients_misses,
    } = t;
    if let Some(name) = name {
        bump(domains, domains_heap, domains_misses, name);
        if blocked_action {
            bump(blocked, blocked_heap, blocked_misses, name);
        }
    }
    bump(clients, clients_heap, clients_misses, client);
}

#[cfg(test)]
#[path = "../../tests/unit/metrics/top.rs"]
mod tests;
