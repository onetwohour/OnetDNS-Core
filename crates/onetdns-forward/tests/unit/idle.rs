use super::*;
use std::sync::OnceLock;

struct Conn {
    id: usize,
    open: bool,
}

impl Idle<usize> for Conn {
    fn still_open(&mut self, _: &usize, _: Instant) -> bool {
        self.open
    }
}

fn open(id: usize) -> Conn {
    Conn { id, open: true }
}

fn closed(id: usize) -> Conn {
    Conn { id, open: false }
}

fn ids(conns: impl IntoIterator<Item = Conn>) -> Vec<usize> {
    conns.into_iter().map(|conn| conn.id).collect()
}

fn one_shard(cap: usize, no_reuse: usize) -> Sharded<IdlePool<usize, Conn>> {
    Sharded::with_hasher(1, |_, hasher| IdlePool::new(cap, no_reuse, hasher))
}

#[test]
fn a_server_has_its_newest_connection_taken_first() {
    let now = Instant::now();
    let shards = one_shard(8, 1);
    let key = |key| shards.hashed(key);
    let mut pool = shards.lock_hashed(0);
    for (server, id) in [(1, 10), (2, 20), (1, 11)] {
        assert!(pool.put(key(server), open(id), false, now).is_empty());
    }
    assert_eq!(ids(pool.take(&key(1))), [11]);
    assert_eq!(ids(pool.take(&key(1))), [10]);
    assert_eq!(ids(pool.take(&key(1))), []);
    assert_eq!(ids(pool.take(&key(2))), [20]);
    assert!(pool.servers.is_empty() && pool.conns.is_empty());
}

#[test]
fn a_server_that_left_a_connection_unanswered_has_none_kept() {
    let now = Instant::now();
    let no_reuse = 64;
    let shards = one_shard(8, no_reuse);
    let key = |key| shards.hashed(key);
    let mut pool = shards.lock_hashed(0);
    for (server, id) in [(1, 10), (2, 20), (1, 11)] {
        pool.put(key(server), open(id), false, now);
    }
    assert_eq!(ids(pool.stop_reusing(&key(1))), [10, 11]);
    assert_eq!(ids(pool.put(key(1), open(12), false, now)), [12]);
    assert_eq!(ids(pool.take(&key(1))), []);
    assert_eq!(ids(pool.take(&key(2))), [20]);

    for server in 0..no_reuse + 10 {
        pool.stop_reusing(&key(server));
    }
    assert_eq!(pool.no_reuse.len(), no_reuse);
}

#[test]
fn a_full_pool_lets_go_of_the_connection_unused_longest() {
    let now = Instant::now();
    let cap = 4;
    for crowded in [false, true] {
        let room = if crowded { cap * 2 } else { cap };
        let shards = one_shard(room, 1);
        let key = |key| shards.hashed(key);
        let mut pool = shards.lock_hashed(0);
        for server in 0..cap {
            assert!(pool.put(key(server), open(server), false, now).is_empty());
        }
        assert_eq!(ids(pool.put(key(3), open(30), crowded, now)), [30]);
        assert_eq!(ids(pool.put(key(9), open(90), crowded, now)), [0]);
        assert_eq!(ids(pool.put(key(0), open(40), crowded, now)), [1]);
        assert_eq!(pool.conns.len(), cap);
        assert_eq!(ids(pool.oldest()), [2]);
    }
}

#[test]
fn an_empty_pool_with_no_place_left_keeps_nothing() {
    let now = Instant::now();
    let shards = one_shard(4, 1);
    let mut pool = shards.lock_hashed(0);
    assert_eq!(ids(pool.put(shards.hashed(1), open(10), true, now)), [10]);
    assert!(pool.servers.is_empty());
}

#[test]
fn connections_their_servers_closed_go_as_others_come() {
    let now = Instant::now();
    let shards = one_shard(64, 1);
    let key = |key| shards.hashed(key);
    let mut pool = shards.lock_hashed(0);
    let mut put = |server, conn| ids(pool.put(key(server), conn, false, now));
    assert_eq!(put(0, open(0)), []);
    assert_eq!(put(1, closed(1)), []);
    assert_eq!(put(2, closed(2)), [1]);
    assert_eq!(put(3, open(3)), []);
    assert_eq!(put(4, closed(4)), [2]);
    assert_eq!(put(5, open(5)), [4]);
    pool.conns.get_mut(&1).unwrap().1.open = false;
    let swept: Vec<_> = (0..4).flat_map(|_| ids(pool.sweep(now))).collect();
    assert_eq!(swept, [0]);
    assert_eq!(pool.conns.len(), 2);
}

#[test]
fn closed_connections_make_room_before_an_open_one_goes() {
    let now = Instant::now();
    let shards = one_shard(2, 1);
    let key = |key| shards.hashed(key);
    let mut pool = shards.lock_hashed(0);
    pool.put(key(1), open(1), false, now);
    pool.put(key(2), open(2), false, now);
    pool.checked = 0;
    pool.conns.get_mut(&1).unwrap().1.open = false;
    assert_eq!(ids(pool.put(key(3), open(3), false, now)), [1]);
    assert_eq!(ids(pool.take(&key(2))), [2]);
}

#[test]
fn connections_and_servers_not_reused_take_their_parts() {
    let shared: SharedIdle<usize, Conn> = SharedIdle::new();
    let part = server_table_bytes();
    assert!(4 * part <= Holder::AuthorityServers.bytes());
    let shards = shared.shards.each().count();
    let conns: usize = shared.shards.each().map(|shard| shard.cap).sum();
    assert!(
        conns * IDLE_BYTES <= part && (conns + shards) * IDLE_BYTES > part,
        "연결이 제 몫을 쓰지 않습니다: {conns} / {part}"
    );
    let entry = BoundedMap::<usize, ()>::ENTRY_BYTES;
    let servers: usize = shared.shards.each().map(|shard| shard.no_reuse.cap()).sum();
    assert!(
        servers * entry <= part && (servers + shards + 1) * entry > part,
        "재사용하지 않을 서버가 제 몫을 쓰지 않습니다: {servers} / {part}"
    );
}

#[test]
fn the_count_follows_the_connections_kept() {
    let now = Instant::now();
    let shared: SharedIdle<usize, Conn> = SharedIdle::holding(256, 256);
    let kept = || -> usize { shared.shards.each().map(|shard| shard.conns.len()).sum() };
    let counted = || shared.kept.load(Ordering::Relaxed);
    assert!(!shared.close_one());
    for key in 0..2000 {
        shared.put(
            key % 700,
            Conn {
                id: key,
                open: key % 3 > 0,
            },
            now,
        );
        if key % 5 == 0 {
            shared.take(&(key % 11), now);
        }
        if key % 97 == 0 {
            shared.stop_reusing(&(key % 700));
        }
    }
    let left = kept();
    assert!(left > 0 && left <= 256, "연결 {left}개를 두었습니다");
    assert_eq!(counted(), left);
    for _ in 0..left {
        assert!(shared.close_one());
    }
    assert!(!shared.close_one() && kept() == 0 && counted() == 0);
}

#[test]
fn a_connection_its_server_closed_is_passed_over() {
    let now = Instant::now();
    let shared: SharedIdle<usize, Conn> = SharedIdle::holding(256, 256);
    let key = shared.shards.hashed(1);
    for conn in [open(1), closed(2)] {
        shared.shards.lock_for(&key).put(key, conn, false, now);
        shared.kept.fetch_add(1, Ordering::Relaxed);
    }
    assert_eq!(ids(shared.take(&1, now)), [1]);
    assert_eq!(ids(shared.take(&1, now)), []);
    assert_eq!(shared.kept.load(Ordering::Relaxed), 0);
}

#[test]
fn connections_close_outside_the_shard_lock() {
    let now = Instant::now();
    struct Conn {
        key: usize,
        open: bool,
    }
    impl Idle<usize> for Conn {
        fn still_open(&mut self, _: &usize, _: Instant) -> bool {
            self.open
        }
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
    let pool = POOL.get_or_init(|| SharedIdle::holding(256, 256));
    let conn = |key, open| Conn { key, open };

    pool.put(0, conn(0, false), now);
    assert!(pool.take(&0, now).is_none(), "닫힌 연결은 꺼내지 않습니다");
    for _ in 0..3 {
        pool.put(1, conn(1, true), now);
    }
    pool.stop_reusing(&1);
    for key in 2..1000 {
        pool.put(key, conn(key, key % 2 == 0), now);
    }
    while pool.close_one() {}
    assert_eq!(CLOSED.load(Ordering::Relaxed), 1 + 3 + 998);
    assert_eq!(
        UNDER_LOCK.load(Ordering::Relaxed),
        0,
        "샤드 락을 쥔 채 연결을 닫았습니다"
    );
}
