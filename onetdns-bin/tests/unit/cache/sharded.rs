use super::*;

impl<V> Node<V> {
    fn len(&self) -> usize {
        match self {
            Node::Branch(children) => children.iter().flatten().map(Node::len).sum(),
            Node::Leaf(entries) => entries.len(),
        }
    }

    fn largest_leaf(&self) -> usize {
        match self {
            Node::Branch(children) => children
                .iter()
                .flatten()
                .map(Node::largest_leaf)
                .max()
                .unwrap_or(0),
            Node::Leaf(entries) => entries.len(),
        }
    }
}

impl<V> ReadMostly<V> {
    pub(crate) fn len(&self) -> usize {
        self.shards
            .iter()
            .map(|shard| shard.load().as_ref().map_or(0, Node::len))
            .sum()
    }
}

impl<V> BoundedReadMostly<V> {
    pub(crate) fn len(&self) -> usize {
        self.map.len()
    }
}

/// Equal under `counter_hash` whatever its key: each flips the top bit of an even number of
/// eight-byte words.
fn keys_colliding_under_every_seed() -> Vec<[u8; 64]> {
    (0..64u32)
        .map(|bits| {
            let mut key = [b'a'; 64];
            for word in 0..6 {
                if bits >> word & 1 == 1 {
                    key[word * 8 + 7] ^= 0x80;
                }
            }
            if bits.count_ones() % 2 == 1 {
                key[63] ^= 0x80;
            }
            key
        })
        .collect()
}

#[test]
fn keys_chosen_to_collide_spread_over_trie_leaves() {
    let keys = keys_colliding_under_every_seed();
    let counts = KeyCounts::new(1 << 20);
    counts.add(&keys[0]);
    assert!(
        keys.iter().all(|key| counts.may_hold(key)),
        "이 키들은 어떤 시드에서도 카운터 하나를 함께 써야 아래 검사가 의미가 있습니다"
    );

    let map = ReadMostly::new(keys.len());
    for key in &keys {
        map.insert(key, Arc::new(()));
    }
    let largest = map
        .shards
        .iter()
        .map(|shard| shard.load().as_ref().map_or(0, Node::largest_leaf))
        .max()
        .unwrap_or(0);
    assert!(
        largest <= 16,
        "고른 키들이 trie 잎 하나에 {largest}개 쌓였습니다"
    );
}

#[test]
fn read_mostly_counts_keys_so_misses_skip_the_maps() {
    let map = ReadMostly::new(1_000);
    map.insert(b"a", Arc::new(1));
    map.insert(b"a", Arc::new(2));
    map.insert(b"b", Arc::new(3));
    assert_eq!(map.with(b"a", |value| *value), Some(2));
    assert_eq!(map.get(b"c"), None);
    assert_eq!(
        map.present.total(),
        2,
        "같은 키를 다시 넣어도 한 번만 세야 합니다"
    );
    map.remove(b"a");
    map.remove(b"a");
    assert_eq!(map.present.total(), 1);
    assert_eq!(map.len(), 1);
}

#[test]
fn read_mostly_write_copies_one_path_and_shares_the_rest() {
    let map = ReadMostly::new(10_000_000);
    assert!(
        map.depth >= 3,
        "큰 용량에서는 trie가 깊어야 쓰기 하나가 한 경로만 복사합니다"
    );
    let keys: Vec<[u8; 4]> = (0..4_000u32).map(u32::to_be_bytes).collect();
    for (value, key) in keys.iter().enumerate() {
        map.insert(key, Arc::new(value));
    }
    let shard = &map.shards[0];
    let extra = (4_000u32..)
        .map(u32::to_be_bytes)
        .find(|key| std::ptr::eq(map.place(key).1, shard))
        .unwrap();
    let before = shard.load();
    map.insert(&extra, Arc::new(0));
    let after = shard.load();
    let (Some(Node::Branch(before)), Some(Node::Branch(after))) = (&*before, &*after) else {
        panic!("큰 용량의 trie 뿌리는 가지여야 합니다");
    };
    let shared = before
        .iter()
        .zip(after.iter())
        .filter(|pair| match pair {
            (Some(Node::Branch(old)), Some(Node::Branch(new))) => Arc::ptr_eq(old, new),
            (None, None) => true,
            _ => false,
        })
        .count();
    assert_eq!(
        shared,
        BRANCH - 1,
        "쓰기 하나는 키로 가는 가지 하나만 새로 만들어야 합니다"
    );

    for (value, key) in keys.iter().enumerate() {
        assert_eq!(map.with(key, |stored| *stored), Some(value));
    }
    assert_eq!(map.len(), keys.len() + 1);
    for key in keys.iter().chain([&extra]) {
        map.remove(key);
    }
    assert!(
        map.shards.iter().all(|shard| shard.load().is_none()),
        "빈 가지는 잘려 나가야 합니다"
    );
    assert_eq!(map.present.total(), 0);
}

#[test]
fn a_bounded_map_keeps_what_reads_use() {
    let map = BoundedReadMostly::new(64);
    let hot = u32::MAX.to_be_bytes();
    map.insert(&hot, u32::MAX, 0);
    for key in 0..4_096u32 {
        assert_eq!(map.with(&hot, |value| *value), Some(u32::MAX));
        map.insert(&key.to_be_bytes(), key, 0);
        assert!(map.len() <= 64, "상한을 넘었습니다: {}", map.len());
    }
    assert_eq!(
        map.with(&hot, |value| *value),
        Some(u32::MAX),
        "계속 읽히는 항목이 새로 쓰인 항목들에 밀려났습니다"
    );
    assert_eq!(map.with(&0u32.to_be_bytes(), |value| *value), None);
}

#[test]
/// Values from a hostile zone can be far larger than an answer, so each is charged what it holds
/// and the map holds no more than its count of answers would.
fn a_bounded_map_charges_what_values_hold() {
    let map = BoundedReadMostly::new(64);
    let heavy = 6 * ENTRY_ALLOWANCE;
    for key in 0..4_096u32 {
        map.insert(&key.to_be_bytes(), key, heavy);
    }
    assert!(
        map.len() <= 64 * ENTRY_ALLOWANCE / heavy,
        "무거운 값이 예산을 넘게 남았습니다: {}",
        map.len()
    );

    let refused = u32::MAX.to_be_bytes();
    map.insert(&refused, 0, 64 * ENTRY_ALLOWANCE);
    assert_eq!(
        map.with(&refused, |value| *value),
        None,
        "저장하지 않은 값이 읽기 쪽에 남았습니다"
    );
    map.insert(&refused, 1, 0);
    map.insert(&refused, 2, 64 * ENTRY_ALLOWANCE);
    assert_eq!(
        map.with(&refused, |value| *value),
        None,
        "너무 무거운 값으로 덮어쓴 키에 옛 값이 남았습니다"
    );
}

#[test]
/// A key can be as long as a name, so it is charged along with its value.
fn a_bounded_map_charges_the_key_too() {
    let map = BoundedReadMostly::new(64);
    let value = ENTRY_ALLOWANCE - 100;
    let mut key = [b'k'; 250];
    for index in 0..4_096u32 {
        key[..4].copy_from_slice(&index.to_be_bytes());
        map.insert(&key, index, value);
    }
    assert!(
        map.len() * (key.len() + value) <= 64 * ENTRY_ALLOWANCE,
        "긴 키를 매기지 않았습니다: {}",
        map.len()
    );
}
