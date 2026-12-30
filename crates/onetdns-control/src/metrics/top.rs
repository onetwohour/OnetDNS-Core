//! Top domains, blocked domains and clients, each bounded at `TOP_CAP` entries.

use std::net::IpAddr;
use std::str::FromStr;

use onetdns_core::ipnet::{IpNet, ParseIpNetError};
use onetdns_proto::Name;

use super::anonymize::AnonymizePrefixes;
use super::Action;
use crate::querylog::record::RecordView;

/// Whose queries a count is of: one address, or the network that anonymizing left of several.
/// Prints as the address, or with the prefix length.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ClientNet(IpNet);

impl ClientNet {
    fn of(client: IpAddr, masked: Option<AnonymizePrefixes>) -> Self {
        Self(match masked {
            Some(prefixes) => prefixes.network(client),
            None => IpNet::host(client),
        })
    }

    /// A network that an earlier setting left wider stays as it is.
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

/// Min-heap for finding the smallest top-list entry quickly.
type CounterHeap<K> = std::collections::BinaryHeap<std::cmp::Reverse<(u64, K)>>;

#[derive(Default)]
pub struct TopCounters {
    pub domains: std::collections::HashMap<Name, u64>,
    pub blocked: std::collections::HashMap<Name, u64>,
    pub clients: std::collections::HashMap<ClientNet, u64>,
    domains_heap: CounterHeap<Name>,
    blocked_heap: CounterHeap<Name>,
    clients_heap: CounterHeap<ClientNet>,
    /// Misses of new names after the map reached `TOP_CAP`.
    domains_misses: u64,
    blocked_misses: u64,
    clients_misses: u64,
}

impl TopCounters {
    /// Adds counts made elsewhere, their clients masked by `masked` first. Lists over the cap keep
    /// the largest counts.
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
        // Rebuilt from the maps on the next eviction.
        self.domains_heap.clear();
        self.blocked_heap.clear();
        self.clients_heap.clear();
    }

    pub(super) fn mask_clients(&mut self, prefixes: AnonymizePrefixes) {
        self.clients = mask_counts(std::mem::take(&mut self.clients), prefixes);
        // Rebuilt from the map on the next eviction.
        self.clients_heap.clear();
    }

    /// The `n` largest of each list.
    pub(super) fn lists(&self, n: usize) -> TopLists {
        TopLists {
            domains: top_n(&self.domains, n),
            blocked: top_n(&self.blocked, n),
            clients: top_n(&self.clients, n),
        }
    }
}

/// Merges the counts of clients that mask to the same network.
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

/// Keys each list counts. Not sized to memory: the stats file rewrites every list each flush.
pub(crate) const TOP_CAP: usize = 10_000;

/// Rebuilt when lazily deleted entries pile up.
fn rebuild_heap<K: Eq + std::hash::Hash + Ord + Clone>(
    map: &std::collections::HashMap<K, u64>,
    heap: &mut CounterHeap<K>,
) {
    *heap = map
        .iter()
        .map(|(key, count)| std::cmp::Reverse((*count, key.clone())))
        .collect();
}

/// Once at the cap, admit a new name only every this many misses. With more distinct names than the
/// cap, every miss would remove from the map, insert, and clean the heap, and a resolver nearly
/// always sees more names than the cap. The top lists keep their meaning: a frequent name misses
/// repeatedly and soon gets in; only churn goes down.
///
/// Must be a power of two, so the modulo becomes a bit mask.
const ADMIT_EVERY_MISSES: u64 = 16;

/// A top-list key, looked up in its borrowed form so that counting a listed key does not allocate.
trait TopKey: std::borrow::Borrow<Self::Lookup> + Eq + std::hash::Hash + Ord + Clone {
    type Lookup: Eq + std::hash::Hash + ?Sized;

    /// Runs only when the key goes into the list.
    fn owned(lookup: &Self::Lookup) -> Option<Self>;
}

impl TopKey for Name {
    /// The wire form in lower case.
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

/// Increments a key, evicting the smallest when over the cap. `misses` counts misses after the cap
/// was reached and narrows this map's admission. Memory must stay within the cap even under extreme
/// cardinality.
fn bump<K: TopKey>(
    map: &mut std::collections::HashMap<K, u64>,
    heap: &mut CounterHeap<K>,
    misses: &mut u64,
    key: &K::Lookup,
) {
    // The heap is used only when an eviction is actually admitted. At the cap with no new key, or
    // before the admission gate opens, cloning 10,000 keys and the heap memory are unnecessary.
    if let Some(v) = map.get_mut(key) {
        // The heap is read only on eviction, so increments need not clone and push keys. Eviction
        // filters stale entries by comparing counts, and the heap is rebuilt when all are filtered.
        *v = v.saturating_add(1);
        return;
    }
    if map.len() < TOP_CAP {
        if let Some(key) = K::owned(key) {
            map.insert(key, 1);
        }
        return;
    }

    // From here on is the replacement path: map delete and insert plus heap cleanup all happen
    // here, so with more distinct names than the cap, this cost would land on every query.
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
    // Two rounds at most. If the first round yields only stale entries and empties the heap, it is
    // rebuilt; that heap matches the map's counts exactly, so the second round's first pop is
    // valid. Without this fallback, a stale heap would silently drop the new name.
    for attempt in 0..2 {
        while let Some(std::cmp::Reverse((count, candidate))) = heap.pop() {
            match map.get::<K>(&candidate) {
                Some(&current) if current == count => {}
                // Counted since it went in; at its count now, it may still be the smallest.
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

/// `masked` is how the record's client was masked.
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

/// For a batch that already holds the top-list lock. `name` is the wire form in lower case.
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
