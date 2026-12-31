use std::collections::BTreeMap;

use onetdns_core::fuzz::Rng;

use super::*;

type Entries<const NOTE: usize> = Vec<(u8, [u8; NOTE])>;

fn merged<const NOTE: usize>(sort: KeySort<u8, NOTE>) -> Vec<(Vec<u8>, Entries<NOTE>)> {
    let mut merge = sort.merge();
    let mut keys = Vec::new();
    loop {
        let mut entries = Vec::new();
        let key = merge.next(|mark, note| entries.push((mark, note)));
        let Some(key) = key.map(<[u8]>::to_vec) else {
            assert_eq!(merge.unread(), 0);
            return keys;
        };
        entries.dedup();
        keys.push((key, entries));
    }
}

#[test]
fn keys_come_in_order_and_each_keeps_the_order_of_its_entries() {
    let mut rng = Rng::new(41);
    let mut known: BTreeMap<Vec<u8>, Entries<2>> = BTreeMap::new();
    let mut parts = [KeySort::default(), KeySort::default()];
    for part in &mut parts {
        for _ in 0..60 {
            let mark = rng.byte() % 3;
            for _ in 0..rng.below(300) {
                let mut key = vec![b'k'; rng.below(12)];
                key.extend((0..rng.below(3)).map(|_| rng.byte() % 4));
                let note = [rng.byte() % 3, 0xff];
                part.push(mark, key.iter().copied(), note);
                let entries = known.entry(key).or_default();
                entries.push((mark, note));
                entries.dedup();
            }
        }
    }
    let [mut sort, later] = parts;
    sort.append(later);
    assert!(sort.runs.len() > 40);
    assert_eq!(merged(sort), known.into_iter().collect::<Vec<_>>());
}

#[test]
fn a_full_batch_becomes_a_run() {
    const COUNT: u32 = (BATCH_BYTES / size_of::<Entry>()) as u32;
    let key = |n: u32| (n.wrapping_mul(7919) % COUNT).to_be_bytes();
    let mut sort = KeySort::<u8, 0>::default();
    (0..COUNT).for_each(|n| sort.push(1, key(n).into_iter(), []));
    assert_eq!(sort.runs.len(), 1);
    assert!(sort.batch.held() <= 2 * BATCH_BYTES);
    let runs = sort.into_runs();
    assert_eq!(runs.len(), 2);
    let keys = merged(KeySort::<u8, 0>::of_runs(runs, 4));
    let sorted = (0..COUNT).map(|n| (n.to_be_bytes().to_vec(), vec![(4, [])]));
    assert!(keys.into_iter().eq(sorted));
}
