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
    pool.sweep(|_| true);
    assert_eq!(
        pool.put(key(1), 12),
        Some(12),
        "답하지 않던 서버의 연결을 시간이 지났다고 다시 보관했습니다"
    );

    for server in 0..no_reuse + 10 {
        pool.stop_reusing(&key(server));
    }
    assert_eq!(pool.no_reuse.len(), no_reuse);
}

#[test]
fn servers_not_reused_take_their_part_of_the_share() {
    let shared: SharedIdle<usize, usize> = SharedIdle::new(|_| true);
    let entry = BoundedMap::<usize, ()>::ENTRY_BYTES;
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
