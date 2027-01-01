use super::*;

#[test]
fn bytes_hash_alike_owned_and_borrowed_and_apart_otherwise() {
    let hasher = RandomState::new();
    let hash = |key: &[u8]| Hashed::by_bytes(&hasher, key).hash_value();
    let owned = Hashed::by_bytes(&hasher, b"key".to_vec());
    assert_eq!(owned.hash_value(), hash(b"key"));
    assert_eq!(owned.borrowed::<[u8]>().hash_value(), hash(b"key"));
    for other in [&b""[..], b"ke", b"key\0", b"kez"] {
        assert_ne!(hash(other), hash(b"key"), "{other:?}");
    }
}

#[test]
fn a_hashed_key_finds_its_shard_and_slot_with_its_one_hash() {
    let table: Sharded<HashedMap<String, u32>> = Sharded::new(1024, |_| HashedMap::default());
    let key = table.hashed("a".to_string());
    table.lock_for(&key).insert(key.clone(), 1);
    assert_eq!(
        table.lock(&"a".to_string()).get(&key),
        Some(&1),
        "lock 과 lock_for 가 다른 shard 를 골랐습니다"
    );

    let twin = Hashed {
        hash: key.hash,
        key: "b".to_string(),
    };
    assert!(
        table.lock_for(&twin).get(&twin).is_none(),
        "해시가 같아도 키가 다르면 다른 항목이어야 합니다"
    );
}

#[test]
fn what_a_map_is_given_through_its_shards_is_found_by_its_own_hash() {
    let maps: Sharded<BoundedMap<String, u32>> = Sharded::weighted_maps(1 << 14, 64);
    for value in 0..512 {
        maps.put(value.to_string(), value, 1);
    }
    for value in 0..512 {
        let key = value.to_string();
        assert_eq!(maps.lock(&key).get(&key), Some(&value));
        assert_eq!(maps.pop(&key), Some(value));
        assert_eq!(maps.pop(&key), None);
    }
    let heaviest = maps.lock("a").heaviest();
    maps.put("a".to_string(), 1, heaviest + 1);
    assert_eq!(maps.pop("a"), None);
}

#[test]
fn shards_split_the_capacity_and_small_maps_stay_whole() {
    let small = Sharded::new(MIN_PER_SHARD * 2 - 1, |part| part);
    assert_eq!(
        small.shards.len(),
        1,
        "작은 용량은 한 샤드에 모아야 축출이 키의 배치에 좌우되지 않습니다"
    );
    assert_eq!(*small.lock(b"any".as_slice()), MIN_PER_SHARD * 2 - 1);

    let large = Sharded::new(1_000_003, |part| part);
    assert!(large.shards.len().is_power_of_two() && large.shards.len() <= MAX_SHARDS);
    assert_eq!(large.each().map(|part| *part).sum::<usize>(), 1_000_003);
}

#[test]
fn placement_differs_per_process_and_resists_chosen_keys() {
    let first = Sharded::new(1 << 16, |_| ());
    let second = Sharded::new(1 << 16, |_| ());
    let moved = (0..1024u32)
        .filter(|key| first.index(first.hash(key)) != second.index(second.hash(key)))
        .count();
    assert!(
        moved > 512,
        "샤드 배치가 프로세스마다 달라야 합니다: {moved}"
    );

    // Each flips the top bit of an even number of words, equal under a multiply-xor mix.
    let used: std::collections::HashSet<usize> = (0..64u32)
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
            first.index(first.hash(key.as_slice()))
        })
        .collect();
    assert!(used.len() > 1, "고른 키들이 한 샤드에 몰리면 안 됩니다");
}
