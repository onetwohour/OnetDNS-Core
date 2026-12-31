use std::alloc::System;
use std::hint::black_box;
use std::time::Instant;

use onetdns_core::test_alloc::{held, Counting};
use onetdns_core::BoundedMap;

const CAPACITY: usize = 10_000;
const KEY_LEN: usize = 30;
const GET_ITERATIONS: usize = 10_000_000;
const PUT_ITERATIONS: usize = 1_000_000;

#[global_allocator]
static ALLOCATOR: Counting<System> = Counting(System);

fn key(index: usize) -> Box<[u8]> {
    let mut key = vec![0u8; KEY_LEN];
    key[..8].copy_from_slice(&(index as u64).to_le_bytes());
    key.into_boxed_slice()
}

fn main() {
    let keys: Vec<_> = (0..CAPACITY).map(key).collect();
    let before = held();
    let mut map = BoundedMap::new(CAPACITY);
    for (index, key) in keys.iter().enumerate() {
        map.put(key.clone(), index);
    }
    let filled = held() - before;

    let mut state = 0x9e37_79b9_7f4a_7c15u64;
    let started = Instant::now();
    for _ in 0..GET_ITERATIONS {
        state = state
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1_442_695_040_888_963_407);
        black_box(map.get(&keys[state as usize % CAPACITY]));
    }
    let get = started.elapsed();

    let started = Instant::now();
    for index in CAPACITY..CAPACITY + PUT_ITERATIONS {
        map.put(key(index), index);
    }
    let put = started.elapsed();

    println!(
        "{CAPACITY} entries, {KEY_LEN}-byte keys: {:.1} bytes/entry, get {:.1} ns, put {:.1} ns",
        filled as f64 / CAPACITY as f64,
        get.as_nanos() as f64 / GET_ITERATIONS as f64,
        put.as_nanos() as f64 / PUT_ITERATIONS as f64,
    );
}
