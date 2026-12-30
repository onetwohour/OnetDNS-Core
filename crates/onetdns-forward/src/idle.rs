//! Connections kept between queries, and the servers whose connections are not.

use std::collections::hash_map::RandomState;
use std::collections::BTreeMap;
use std::hash::Hash;
use std::sync::atomic::{AtomicUsize, Ordering};

use onetdns_core::admission::CONNECTION_BYTES;
use onetdns_core::memory::Holder;
use onetdns_core::{upstream, BoundedMap, Hashed, HashedMap, Sharded};

/// The bytes each table about authoritative servers may hold. Delegations let an attacker pick the
/// servers, so four tables split the share: which answer over encryption, tickets to resume with
/// them, connections kept to them, and the servers whose connections are not kept.
pub(crate) fn server_table_bytes() -> usize {
    Holder::AuthorityServers.bytes() / 4
}

/// What a kept connection takes: a part here and as much in the kernel.
const IDLE_BYTES: usize = 2 * CONNECTION_BYTES;

/// A connection a [`SharedIdle`] keeps under a `K`.
pub(crate) trait Idle<K> {
    /// Whether it still takes a query. Never blocks.
    fn still_open(&mut self, key: &K) -> bool;
}

/// Connections between queries. Shared by the process, so a thread can use a connection another one
/// opened, and split by key, so threads asking different servers rarely take the same lock.
/// Connections close outside it, as that takes system calls.
pub(crate) struct SharedIdle<K, C> {
    shards: Sharded<IdlePool<K, C>>,
    /// How many are kept, so that `close_one` takes no lock when none is.
    kept: AtomicUsize,
}

impl<K: Hash + Eq + Clone, C: Idle<K>> SharedIdle<K, C> {
    pub(crate) fn new() -> Self {
        let table = server_table_bytes();
        Self::holding(table / IDLE_BYTES, table / BoundedMap::<K, ()>::ENTRY_BYTES)
    }

    fn holding(conns: usize, no_reuse: usize) -> Self {
        let conns = conns.max(1);
        Self {
            shards: Sharded::with_hasher(conns, |part, hasher| {
                IdlePool::new(part, part * no_reuse / conns, hasher)
            }),
            kept: AtomicUsize::new(0),
        }
    }

    /// The connection kept last. One the server closes after the check here fails its query at
    /// once, and the caller asks again on a new one.
    pub(crate) fn take(&self, key: &K) -> Option<C> {
        let key = self.shards.hashed(key.clone());
        loop {
            let mut conn = self.shards.lock_for(&key).take(&key)?;
            self.kept.fetch_sub(1, Ordering::Relaxed);
            if conn.still_open(key.key()) {
                return Some(conn);
            }
        }
    }

    pub(crate) fn put(&self, key: K, conn: C) {
        let key = self.shards.hashed(key);
        let crowded = self.kept.fetch_add(1, Ordering::Relaxed) >= upstream::left();
        let closing = self.shards.lock_for(&key).put(key, conn, crowded);
        self.closed(closing);
    }

    /// For a server that left a query on a kept connection unanswered.
    pub(crate) fn stop_reusing(&self, key: &K) {
        let key = self.shards.hashed(key.clone());
        let closing = self.shards.lock_for(&key).stop_reusing(&key);
        self.closed(closing);
    }

    /// Closes the connection unused longest in one of the shards. False when none is kept.
    pub(crate) fn close_one(&self) -> bool {
        if self.kept.load(Ordering::Relaxed) == 0 {
            return false;
        }
        let oldest = self.shards.each().find_map(|mut shard| shard.oldest());
        let found = oldest.is_some();
        self.closed(Vec::from_iter(oldest));
        found
    }

    fn closed(&self, conns: Vec<C>) {
        self.kept.fetch_sub(conns.len(), Ordering::Relaxed);
    }
}

/// One shard of a [`SharedIdle`], found by the key hash that picked the shard. Hands back the
/// connections it lets go, for the caller to close after unlocking.
struct IdlePool<K, C> {
    /// By the number of the put that brought them, so the one unused longest is first.
    conns: BTreeMap<u64, (Hashed<K>, C)>,
    /// The numbers of each server's, the last put at the end.
    servers: HashedMap<K, Vec<u64>>,
    puts: u64,
    /// The number of the connection `sweep` checked last.
    checked: u64,
    cap: usize,
    /// Servers whose connections are not kept: some acknowledge a second query on a connection and
    /// never answer it, which would make each query wait out the silence limit. Built with the
    /// shards' hasher.
    no_reuse: BoundedMap<K, ()>,
}

impl<K: Hash + Eq + Clone, C: Idle<K>> IdlePool<K, C> {
    fn new(cap: usize, no_reuse: usize, hasher: &RandomState) -> Self {
        Self {
            conns: BTreeMap::new(),
            servers: HashedMap::default(),
            puts: 0,
            checked: 0,
            cap,
            no_reuse: BoundedMap::with_hasher(no_reuse, hasher.clone()),
        }
    }

    /// Returns the server's kept connections.
    fn stop_reusing(&mut self, key: &Hashed<K>) -> Vec<C> {
        self.no_reuse.put(key.key().clone(), ());
        let numbers = self.servers.remove(key).unwrap_or_default();
        let conns = numbers
            .iter()
            .filter_map(|number| self.conns.remove(number));
        conns.map(|(_, conn)| conn).collect()
    }

    /// The server's connection put last, unchecked.
    fn take(&mut self, key: &Hashed<K>) -> Option<C> {
        let &last = self.servers.get(key)?.last()?;
        self.remove(last)
    }

    fn oldest(&mut self) -> Option<C> {
        let (&first, _) = self.conns.first_key_value()?;
        self.remove(first)
    }

    fn remove(&mut self, number: u64) -> Option<C> {
        let (key, conn) = self.conns.remove(&number)?;
        if let Some(numbers) = self.servers.get_mut(&key) {
            numbers.retain(|&kept| kept != number);
            if numbers.is_empty() {
                self.servers.remove(&key);
            }
        }
        Some(conn)
    }

    /// With no room left, which `crowded` says of the process, `conn` takes the place of the one
    /// unused longest, unless its server has another here: a server asked many queries at once must
    /// not push out the only connection to each of the others.
    fn put(&mut self, key: Hashed<K>, conn: C, crowded: bool) -> Vec<C> {
        let hash = key.hash_value();
        if self.no_reuse.get_hashed(hash, key.key()).is_some() {
            return vec![conn];
        }
        let mut closing = self.sweep();
        if closing.is_empty() && (crowded || self.conns.len() >= self.cap) {
            let oldest = match self.servers.contains_key(&key) {
                true => None,
                false => self.oldest(),
            };
            let Some(oldest) = oldest else {
                return vec![conn];
            };
            closing.push(oldest);
        }
        self.puts += 1;
        let numbers = self.servers.entry(key.clone()).or_default();
        numbers.push(self.puts);
        self.conns.insert(self.puts, (key, conn));
        closing
    }

    /// Takes out connections their servers closed, or they would hold sockets until their servers
    /// are asked again. Each call checks on from where the last ended and stops at the first still
    /// open, so all get their turn and a call makes at most one check that finds nothing.
    fn sweep(&mut self) -> Vec<C> {
        let mut closed = Vec::new();
        while let Some((&number, (key, conn))) = self.conns.range_mut(self.checked + 1..).next() {
            self.checked = number;
            if conn.still_open(key.key()) {
                return closed;
            }
            closed.extend(self.remove(number));
        }
        self.checked = 0;
        closed
    }
}

#[cfg(test)]
#[path = "../tests/unit/idle.rs"]
mod tests;
