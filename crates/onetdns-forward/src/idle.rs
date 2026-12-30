//! Idle connections kept per server for reuse under a total cap, and servers whose kept connections
//! went unanswered.

use std::collections::hash_map::RandomState;
use std::net::TcpStream;
use std::sync::OnceLock;
use std::time::Duration;

use onetdns_core::{BoundedMap, Hashed, HashedMap, Sharded, Uptime};

use crate::authority::server_table_bytes;

struct Idle<C> {
    conn: C,
    /// When the connection was put back, to tell which one went unused longest.
    last_used: Uptime,
}

/// Connections between queries to authoritative servers. Shared by the process, so a resolver
/// thread can use a connection another one opened, and split by key, so threads asking different
/// servers rarely take the same lock. Both checking a connection on a take and closing one can be
/// system calls, so neither holds the lock.
pub(crate) struct SharedIdle<K, C> {
    shards: Sharded<IdlePool<K, C>>,
    /// False once the server has closed the connection.
    open: fn(&C) -> bool,
}

impl<K: std::hash::Hash + Eq + Clone, C> SharedIdle<K, C> {
    fn new(open: fn(&C) -> bool) -> Self {
        let no_reuse = server_table_bytes() / BoundedMap::<K, ()>::ENTRY_BYTES;
        Self {
            shards: Sharded::with_hasher(IDLE_TOTAL, |cap, hasher| {
                IdlePool::new(cap, cap * no_reuse / IDLE_TOTAL, hasher)
            }),
            open,
        }
    }

    /// Skips connections the server closed. One closed after this check makes its first exchange
    /// fail at once, and the caller retries on a new connection.
    pub(crate) fn take(&self, key: &K) -> Option<C> {
        let key = self.shards.hashed(key.clone());
        loop {
            let idle = self.shards.lock_for(&key).pop(&key)?;
            if (self.open)(&idle.conn) {
                return Some(idle.conn);
            }
        }
    }

    pub(crate) fn put(&self, key: K, conn: C) {
        let key = self.shards.hashed(key);
        let closing = self.shards.lock_for(&key).put(key, conn);
        drop(closing);
    }

    /// Called when a kept connection stayed open but left the query unanswered.
    pub(crate) fn stop_reusing(&self, key: &K) {
        let key = self.shards.hashed(key.clone());
        let closing = self.shards.lock_for(&key).stop_reusing(&key);
        drop(closing);
    }

    /// Checks under each shard's lock in turn, at most its share of `IDLE_TOTAL`.
    fn sweep(&self) {
        for mut shard in self.shards.each() {
            let closing = shard.sweep(self.open);
            drop(shard);
            drop(closing);
        }
    }
}

/// One shard of a [`SharedIdle`], found by the key hash that picked the shard. Hands back the
/// connections it lets go, for the caller to close after unlocking.
struct IdlePool<K, C> {
    idle: HashedMap<K, Vec<Idle<C>>>,
    total: usize,
    cap: usize,
    /// Servers whose connections are not kept: some acknowledge a second query on a connection and
    /// never answer it, which would make each query wait out the silence limit. Built with the
    /// shards' hasher.
    no_reuse: BoundedMap<K, ()>,
}

/// As many as concurrent queries to one server need.
pub(crate) const IDLE_PER_SERVER: usize = 2;

/// Recursion goes through hundreds of servers; without a cap idle connections would use up file
/// descriptors.
const IDLE_TOTAL: usize = 256;

/// How often kept connections that servers closed are closed. Without it they would hold
/// descriptors until their server is asked again.
const IDLE_SWEEP_EVERY: Duration = Duration::from_secs(10);

impl<K: std::hash::Hash + Eq + Clone, C> IdlePool<K, C> {
    fn new(cap: usize, no_reuse: usize, hasher: &RandomState) -> Self {
        Self {
            idle: HashedMap::default(),
            total: 0,
            cap,
            no_reuse: BoundedMap::with_hasher(no_reuse, hasher.clone()),
        }
    }

    /// Returns the server's kept connections.
    fn stop_reusing(&mut self, key: &Hashed<K>) -> Vec<Idle<C>> {
        let dropped = self.idle.remove(key).unwrap_or_default();
        self.total -= dropped.len();
        self.no_reuse.put(key.key().clone(), ());
        dropped
    }

    /// Returns the connections the server closed.
    fn sweep(&mut self, open: fn(&C) -> bool) -> Vec<Idle<C>> {
        let mut closing = Vec::new();
        self.idle.retain(|_, conns| {
            let mut index = 0;
            while index < conns.len() {
                if open(&conns[index].conn) {
                    index += 1;
                } else {
                    closing.push(conns.remove(index));
                }
            }
            !conns.is_empty()
        });
        self.total -= closing.len();
        closing
    }

    /// The connection kept last, unchecked.
    fn pop(&mut self, key: &Hashed<K>) -> Option<Idle<C>> {
        let conns = self.idle.get_mut(key)?;
        let idle = conns.pop()?;
        if conns.is_empty() {
            self.idle.remove(key);
        }
        self.total -= 1;
        Some(idle)
    }

    /// Past the per-server cap, or for a server whose connections are not kept, returns the
    /// connection. At the shard's cap the connection unused longest makes room and is returned
    /// instead, so connections to servers no longer asked cannot fill the pool.
    fn put(&mut self, key: Hashed<K>, conn: C) -> Option<C> {
        if self
            .idle
            .get(&key)
            .is_some_and(|conns| conns.len() >= IDLE_PER_SERVER)
            || self
                .no_reuse
                .get_hashed(key.hash_value(), key.key())
                .is_some()
        {
            return Some(conn);
        }
        let mut evicted = None;
        if self.total >= self.cap {
            let oldest = self
                .idle
                .iter()
                .min_by_key(|(_, conns)| conns[0].last_used)
                .map(|(key, _)| key.clone());
            if let Some(oldest) = oldest {
                let conns = self.idle.get_mut(&oldest).expect("the key was just found");
                evicted = Some(conns.remove(0).conn);
                if conns.is_empty() {
                    self.idle.remove(&oldest);
                }
                self.total -= 1;
            }
        }
        self.idle.entry(key).or_default().push(Idle {
            conn,
            last_used: Uptime::now(),
        });
        self.total += 1;
        evicted
    }
}

/// Creates a process-wide pool and the thread that sweeps it every `IDLE_SWEEP_EVERY`.
pub(crate) fn shared_idle_pool<K, C>(
    pool: &'static OnceLock<SharedIdle<K, C>>,
    open: fn(&C) -> bool,
) -> &'static SharedIdle<K, C>
where
    K: std::hash::Hash + Eq + Clone + Send + 'static,
    C: Send + 'static,
{
    let mut created = false;
    let shared = pool.get_or_init(|| {
        created = true;
        SharedIdle::new(open)
    });
    if created {
        let spawned = std::thread::Builder::new()
            .name("idle-conn-sweep".into())
            .spawn(move || loop {
                std::thread::sleep(IDLE_SWEEP_EVERY);
                shared.sweep();
            });
        if let Err(error) = spawned {
            onetdns_core::warn!(event = "forward.idle_sweep_thread_failed", %error,
                "Could not start the thread that closes idle connections; they are closed when reused instead");
        }
    }
    shared
}

/// Whether an idle connection is still usable: nothing to read and not ended. Bytes waiting on an
/// idle connection are a TLS close notice ahead of the end or a stray message, so they count as
/// closed.
pub(crate) fn peer_open(stream: &TcpStream) -> bool {
    if stream.set_nonblocking(true).is_err() {
        return false;
    }
    let open = nonblocking_peer_open(stream);
    stream.set_nonblocking(false).is_ok() && open
}

/// `peer_open` for a stream that is already non-blocking.
pub(crate) fn nonblocking_peer_open(stream: &TcpStream) -> bool {
    matches!(
        stream.peek(&mut [0u8; 1]),
        Err(error) if error.kind() == std::io::ErrorKind::WouldBlock
    )
}

#[cfg(test)]
#[path = "../tests/unit/idle.rs"]
mod tests;
