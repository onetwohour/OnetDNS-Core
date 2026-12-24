//! Idle connections kept per server for reuse under a total cap, and servers whose kept connections
//! went unanswered.

use std::collections::hash_map::RandomState;
use std::net::TcpStream;
use std::sync::OnceLock;
use std::time::Duration;

use onetdns_core::{BoundedMap, Hashed, HashedMap, Sharded, Uptime};

use crate::authority::server_table_bytes;
use crate::deadline::tcp_idle_reuse_max;

struct Idle<C> {
    conn: C,
    /// Servers drop idle connections in real time, so this counts time spent suspended.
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
        let no_reuse = server_table_bytes() / BoundedMap::<K, Uptime>::ENTRY_BYTES;
        Self {
            shards: Sharded::with_hasher(IDLE_TOTAL, |cap, hasher| {
                IdlePool::new(cap, cap * no_reuse / IDLE_TOTAL, hasher)
            }),
            open,
        }
    }

    /// Skips connections idle too long or closed by the server. One closed after this check makes
    /// its first exchange fail at once, and the caller retries on a new connection.
    pub(crate) fn take(&self, key: &K) -> Option<C> {
        let key = self.shards.hashed(key.clone());
        loop {
            let idle = self.shards.lock_for(&key).pop(&key)?;
            if usable(&idle, self.open) {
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

fn usable<C>(idle: &Idle<C>, open: fn(&C) -> bool) -> bool {
    idle.last_used.elapsed() < tcp_idle_reuse_max() && open(&idle.conn)
}

/// One shard of a [`SharedIdle`], found by the key hash that picked the shard. Hands back the
/// connections it lets go, for the caller to close after unlocking.
struct IdlePool<K, C> {
    idle: HashedMap<K, Vec<Idle<C>>>,
    total: usize,
    cap: usize,
    /// Servers whose connections are not kept, and until when. Built with the shards' hasher.
    no_reuse: BoundedMap<K, Uptime>,
}

/// As many as concurrent queries to one server need.
pub(crate) const IDLE_PER_SERVER: usize = 2;

/// Some servers acknowledge a second query on a connection and never answer it. Each query
/// would then wait out the first-try deadline before asking on a new connection.
const NO_REUSE_FOR: Duration = Duration::from_secs(24 * 60 * 60);

/// Recursion goes through hundreds of servers; without a cap idle connections would use up file
/// descriptors.
const IDLE_TOTAL: usize = 256;

/// How often kept connections that servers closed or that sat past the reuse limit are closed.
/// Without it they would hold descriptors until their server is asked again.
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
        self.no_reuse
            .put(key.key().clone(), Uptime::now() + NO_REUSE_FOR);
        dropped
    }

    /// Returns the connections no longer usable.
    fn sweep(&mut self, open: fn(&C) -> bool) -> Vec<Idle<C>> {
        let now = Uptime::now();
        self.no_reuse.retain(|_, until| now < *until);
        let mut closing = Vec::new();
        self.idle.retain(|_, conns| {
            let mut index = 0;
            while index < conns.len() {
                if usable(&conns[index], open) {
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
                .is_some_and(|until| Uptime::now() < *until)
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
mod tests {
    use super::*;
    use std::io::Write;
    use std::net::TcpListener;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::Instant;

    /// A pool of one shard, so every key hashed by it lands in that shard.
    fn one_shard(no_reuse: usize) -> Sharded<IdlePool<usize, usize>> {
        Sharded::with_hasher(1, |_, hasher| IdlePool::new(IDLE_TOTAL, no_reuse, hasher))
    }

    #[test]
    fn idle_pool_keeps_no_connection_for_a_server_that_left_one_unanswered() {
        let no_reuse = 64;
        let shards = one_shard(no_reuse);
        let key = |key: usize| shards.hashed(key);
        let mut pool = shards.lock_hashed(0);
        pool.put(key(1), 10);
        pool.put(key(2), 20);
        assert_eq!(pool.stop_reusing(&key(1)).len(), 1);
        assert_eq!(pool.total, 1);
        assert_eq!(pool.put(key(1), 11), Some(11));
        assert!(pool.pop(&key(1)).is_none());
        assert_eq!(pool.pop(&key(2)).map(|idle| idle.conn), Some(20));

        let until = pool.no_reuse.peek_mut(&1).unwrap();
        *until = *until - NO_REUSE_FOR;
        pool.sweep(|_| true);
        assert_eq!(pool.put(key(1), 12), None);
        assert_eq!(
            pool.pop(&key(1)).map(|idle| idle.conn),
            Some(12),
            "기한이 지나면 다시 보관합니다"
        );

        for server in 0..no_reuse + 10 {
            pool.stop_reusing(&key(server));
        }
        assert_eq!(pool.no_reuse.len(), no_reuse);
    }

    #[test]
    fn servers_not_reused_take_their_part_of_the_share() {
        let shared: SharedIdle<usize, usize> = SharedIdle::new(|_| true);
        let entry = BoundedMap::<usize, Uptime>::ENTRY_BYTES;
        let shards = shared.shards.each().count();
        let held = entry
            * shared
                .shards
                .each()
                .map(|shard| shard.no_reuse.cap())
                .sum::<usize>();
        let part = server_table_bytes();
        assert!(
            held <= part && held + (shards + 1) * entry > part,
            "재사용하지 않을 서버가 제 몫을 쓰지 않습니다: {held} / {part}"
        );
    }

    #[test]
    fn idle_pool_skips_connections_the_server_closed() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let open = TcpStream::connect(addr).unwrap();
        let _server_side = listener.accept().unwrap();
        let closed = TcpStream::connect(addr).unwrap();
        drop(listener.accept().unwrap());
        // A TLS server sends its close notice before ending the connection.
        let notified = TcpStream::connect(addr).unwrap();
        let (mut notifier, _) = listener.accept().unwrap();
        notifier.write_all(&[21, 3, 3, 0, 2, 1, 0]).unwrap();
        let deadline = Instant::now() + Duration::from_secs(2);
        while (peer_open(&closed) || peer_open(&notified)) && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(10));
        }
        assert!(peer_open(&open));
        assert!(!peer_open(&closed));
        assert!(!peer_open(&notified));

        let pool = SharedIdle::new(peer_open);
        pool.put(1, open);
        pool.put(1, closed);
        let kept = pool.take(&1).expect("the connection still open");
        assert!(peer_open(&kept));
        assert!(pool.take(&1).is_none());

        pool.put(2, kept);
        pool.put(3, notified);
        pool.sweep();
        let left: usize = pool.shards.each().map(|shard| shard.total).sum();
        assert_eq!(left, 1, "닫힌 연결을 주기적으로 닫아야 합니다");
        assert!(pool.take(&2).is_some());
    }

    #[test]
    fn idle_pool_at_its_cap_drops_the_connection_unused_longest() {
        let shards = one_shard(1);
        let key = |key: usize| shards.hashed(key);
        let mut pool = shards.lock_hashed(0);
        for server in 0..IDLE_TOTAL {
            assert_eq!(pool.put(key(server), server), None);
        }
        let idle = &mut pool.idle.get_mut(&key(7)).unwrap()[0];
        idle.last_used = idle.last_used - Duration::from_secs(1);
        assert_eq!(pool.put(key(IDLE_TOTAL), IDLE_TOTAL), Some(7));
        assert_eq!(pool.total, IDLE_TOTAL);
        assert!(pool.pop(&key(7)).is_none());
        assert_eq!(
            pool.pop(&key(IDLE_TOTAL)).map(|idle| idle.conn),
            Some(IDLE_TOTAL)
        );
        assert_eq!(pool.pop(&key(0)).map(|idle| idle.conn), Some(0));

        let shared: SharedIdle<usize, usize> = SharedIdle::new(|_| true);
        for key in 0..IDLE_TOTAL * 4 {
            shared.put(key, key);
        }
        let kept: usize = shared.shards.each().map(|shard| shard.total).sum();
        assert!(
            kept <= IDLE_TOTAL,
            "샤드로 나눠도 보관하는 연결은 IDLE_TOTAL 을 넘지 않아야 합니다: {kept}"
        );
    }

    #[test]
    fn shared_idle_closes_connections_outside_the_shard_lock() {
        struct Conn {
            key: usize,
            open: bool,
        }
        static POOL: OnceLock<SharedIdle<usize, Conn>> = OnceLock::new();
        static CLOSED: AtomicUsize = AtomicUsize::new(0);
        static UNDER_LOCK: AtomicUsize = AtomicUsize::new(0);
        impl Drop for Conn {
            fn drop(&mut self) {
                CLOSED.fetch_add(1, Ordering::Relaxed);
                let shards = &POOL.get().expect("the pool exists").shards;
                if shards.try_lock_hashed(shards.hash(&self.key)).is_none() {
                    UNDER_LOCK.fetch_add(1, Ordering::Relaxed);
                }
            }
        }
        let pool = POOL.get_or_init(|| SharedIdle::new(|conn: &Conn| conn.open));
        let conn = |key, open| Conn { key, open };

        pool.put(0, conn(0, false));
        assert!(pool.take(&0).is_none(), "닫힌 연결은 꺼내지 않습니다");
        for _ in 0..=IDLE_PER_SERVER {
            pool.put(1, conn(1, true));
        }
        pool.stop_reusing(&1);
        for key in 2..IDLE_TOTAL * 4 {
            pool.put(key, conn(key, key % 2 == 0));
        }
        let before_sweep = CLOSED.load(Ordering::Relaxed);
        pool.sweep();
        assert!(CLOSED.load(Ordering::Relaxed) > before_sweep);
        assert_eq!(
            UNDER_LOCK.load(Ordering::Relaxed),
            0,
            "샤드 락을 쥔 채 연결을 닫았습니다"
        );
    }
}
