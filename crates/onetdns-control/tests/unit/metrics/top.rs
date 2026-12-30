use super::*;
use std::net::Ipv4Addr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use onetdns_core::{MutexExt, Transport};
use onetdns_proto::RecordType;

use crate::metrics::{channel, PersistOpts, RecorderOpts};

fn process_stat_values(
    client: &ClientNet,
    name: Option<&Name>,
    blocked_action: bool,
    top: &Arc<Mutex<TopCounters>>,
) {
    let name = name.map(Name::to_ascii_lower_name);
    let mut t = top.lock_recover();
    process_stat_values_locked(
        client,
        name.as_deref().map(Name::as_uncompressed_wire),
        blocked_action,
        &mut t,
    );
}

#[test]
#[ignore = "마이크로벤치: cargo test -p onetdns-control --release bench_stat_top_batch_lock -- --ignored --nocapture"]
/// Top-list lock per event versus per slot batch.
fn bench_stat_top_batch_lock() {
    const BATCHES: usize = 128;
    const PER_BATCH: usize = 4096;
    let client = ClientNet::of(Ipv4Addr::LOCALHOST.into(), None);
    let name = Name::from_str("stat.example.").unwrap();

    let per_event = || {
        let top = Arc::new(Mutex::new(TopCounters::default()));
        let started = Instant::now();
        for _ in 0..BATCHES {
            for _ in 0..PER_BATCH {
                process_stat_values(&client, Some(&name), false, &top);
            }
        }
        std::hint::black_box(top);
        started.elapsed()
    };
    let batched = || {
        let top = Mutex::new(TopCounters::default());
        let started = Instant::now();
        for _ in 0..BATCHES {
            let mut top = top.lock_recover();
            for _ in 0..PER_BATCH {
                process_stat_values_locked(
                    &client,
                    Some(name.as_uncompressed_wire()),
                    false,
                    &mut top,
                );
            }
        }
        std::hint::black_box(top);
        started.elapsed()
    };

    let mut old = [Duration::ZERO; 6];
    let mut new = [Duration::ZERO; 6];
    for index in 0..6 {
        if index % 2 == 0 {
            old[index] = per_event();
            new[index] = batched();
        } else {
            new[index] = batched();
            old[index] = per_event();
        }
    }
    old.sort_unstable();
    new.sort_unstable();
    let events = (BATCHES * PER_BATCH) as f64;
    let old_ns = old[old.len() / 2].as_nanos() as f64 / events;
    let new_ns = new[new.len() / 2].as_nanos() as f64 / events;
    eprintln!(
        "stat top lock: per_event={old_ns:.2}ns/event batched={new_ns:.2}ns/event speedup={:.2}x",
        old_ns / new_ns
    );
}

#[test]
/// Counts of one address and of a whole network must not read alike.
fn a_masked_client_is_counted_as_its_network() {
    let client = |text: &str, masked| ClientNet::of(text.parse().unwrap(), masked);
    let prefixes = |v4, v6| AnonymizePrefixes { v4, v6 };
    for (client, text) in [
        (client("10.1.2.3", None), "10.1.2.3"),
        (client("2001:db8::1", None), "2001:db8::1"),
        (client("10.1.2.3", Some(prefixes(24, 48))), "10.1.2.0/24"),
        (
            client("2001:db8:1:2::3", Some(prefixes(24, 48))),
            "2001:db8:1::/48",
        ),
        // Masking that leaves every bit leaves one address.
        (client("10.1.2.3", Some(prefixes(32, 128))), "10.1.2.3"),
    ] {
        assert_eq!(client.to_string(), text);
        assert_eq!(text.parse::<ClientNet>().unwrap(), client);
    }

    let mut top = TopCounters::default();
    for (client, count) in [("10.1.2.3", 1), ("10.1.2.0/24", 2), ("10.1.0.0/16", 4)] {
        top.clients.insert(client.parse().unwrap(), count);
    }
    top.mask_clients(prefixes(24, 48));
    assert_eq!(
        top.lists(8).clients,
        [
            ("10.1.0.0/16".to_string(), 4),
            ("10.1.2.0/24".to_string(), 3)
        ],
        "더 넓게 가린 합계를 좁은 대역의 것으로 표시하면 안 됩니다"
    );
}

#[test]
/// Added clients are masked before the list is cut to the cap, so what fits once merged stays.
fn added_clients_are_masked_before_the_cap() {
    let mut top = TopCounters::default();
    for i in 0..TOP_CAP - 1 {
        let network = format!("{}.{}.0.0/16", 1 + i / 256, i % 256);
        top.clients.insert(network.parse().unwrap(), 2);
    }
    let added = ["200.1.0.1", "200.1.0.2"]
        .into_iter()
        .map(|client| (client.parse().unwrap(), 1))
        .collect();
    let empty = std::collections::HashMap::new;
    top.add_counts(
        empty(),
        empty(),
        added,
        Some(AnonymizePrefixes { v4: 16, v6: 48 }),
    );
    assert_eq!(
        top.clients.get(&"200.1.0.0/16".parse().unwrap()),
        Some(&2),
        "묶으면 상한 안에 드는 건수를 먼저 잘랐습니다"
    );
}

impl TopKey for String {
    type Lookup = str;

    fn owned(key: &str) -> Option<Self> {
        Some(key.to_owned())
    }
}

#[test]
/// Once at the cap, a new name is admitted only every few misses. A frequent name misses
/// repeatedly and soon gets in; a one-off name does not churn the map.
fn bump_evicts_least_count_when_full() {
    let mut map = std::collections::HashMap::new();
    for i in 0..TOP_CAP {
        map.insert(format!("k{i}"), 5);
    }

    map.insert("k0".to_string(), 1);
    assert_eq!(map.len(), TOP_CAP);

    let mut heap = CounterHeap::new();
    let mut misses = 0u64;
    let newcomer = "newcomer".to_string();
    for _ in 0..ADMIT_EVERY_MISSES {
        bump(&mut map, &mut heap, &mut misses, &newcomer);
    }
    assert_eq!(map.len(), TOP_CAP, "상한을 넘어 자라면 안 됩니다");
    assert!(map.contains_key("newcomer"));
    assert_eq!(map.get("newcomer"), Some(&2));
    assert!(!map.contains_key("k0"));
}

#[test]
/// A resolver nearly always sees more distinct names than the cap. Churning the map and heap on
/// every miss would cost that on every query, and the top lists would only push each other out.
fn one_off_names_do_not_churn_the_map() {
    let mut map = std::collections::HashMap::new();
    for i in 0..TOP_CAP {
        map.insert(format!("k{i}"), 5);
    }
    let mut heap = CounterHeap::new();
    let mut misses = 0u64;

    let rounds = ADMIT_EVERY_MISSES as usize * 8;
    for i in 0..rounds {
        bump(&mut map, &mut heap, &mut misses, &format!("once-{i}"));
    }

    let admitted = (0..rounds)
        .filter(|i| map.contains_key(&format!("once-{i}")))
        .count();
    assert_eq!(map.len(), TOP_CAP);
    assert_eq!(
        admitted, 8,
        "한 번만 온 이름이 {admitted}개나 들어왔습니다. 문이 좁혀지지 않았습니다"
    );
}

#[test]
/// Without eviction, maintaining it is waste.
fn bump_leaves_heap_untouched_below_capacity() {
    let mut map: std::collections::HashMap<String, u64> = std::collections::HashMap::new();
    let mut heap = CounterHeap::new();
    let mut misses = 0u64;
    for i in 0..64 {
        for _ in 0..3 {
            bump(&mut map, &mut heap, &mut misses, &format!("name-{i}"));
        }
    }
    assert_eq!(map.len(), 64);
    assert_eq!(map.get("name-0"), Some(&3), "횟수는 그대로 세어야 합니다");
    assert!(heap.is_empty(), "상한 아래에서는 힙을 만들지 않아야 합니다");
}

#[test]
fn bump_builds_heap_only_when_eviction_is_admitted() {
    let mut map: std::collections::HashMap<String, u64> = std::collections::HashMap::new();
    let mut heap = CounterHeap::new();
    let mut misses = 0u64;
    for i in 0..TOP_CAP {
        bump(&mut map, &mut heap, &mut misses, &format!("k{i}"));
    }
    assert_eq!(map.len(), TOP_CAP);
    assert!(
        heap.is_empty(),
        "축출할 새 이름이 없는데 힙을 미리 만들면 안 됩니다"
    );
    assert_eq!(heap.capacity(), 0, "빈 힙 버퍼도 미리 잡지 않아야 합니다");

    bump(&mut map, &mut heap, &mut misses, "k0");
    assert!(heap.is_empty(), "기존 이름 hit도 힙이 필요하지 않습니다");

    for _ in 1..ADMIT_EVERY_MISSES {
        bump(&mut map, &mut heap, &mut misses, "newcomer");
    }
    assert!(
        heap.is_empty(),
        "아직 허용되지 않은 miss가 힙을 만들면 안 됩니다"
    );
    assert_eq!(
        heap.capacity(),
        0,
        "거부된 miss도 힙 버퍼를 잡지 않아야 합니다"
    );
    bump(&mut map, &mut heap, &mut misses, "newcomer");
    assert_eq!(map.len(), TOP_CAP, "상한을 넘기지 않아야 합니다");
    assert!(map.contains_key("newcomer"), "새 이름이 들어가야 합니다");
    assert_eq!(heap.len(), TOP_CAP, "첫 축출 때 힙이 완성되어야 합니다");
}

#[test]
/// Increments do not update the heap, so after reaching the cap, bumping counts makes every
/// heap entry stale. If eviction did not rebuild the heap then, the new name would vanish
/// silently.
fn bump_admits_newcomer_even_when_heap_is_entirely_stale() {
    let mut map: std::collections::HashMap<String, u64> = std::collections::HashMap::new();
    let mut heap = CounterHeap::new();
    let mut misses = 0u64;
    for i in 0..TOP_CAP {
        bump(&mut map, &mut heap, &mut misses, &format!("k{i}"));
    }
    let first = "first-newcomer".to_string();
    for _ in 0..ADMIT_EVERY_MISSES {
        bump(&mut map, &mut heap, &mut misses, &first);
    }
    assert_eq!(heap.len(), TOP_CAP, "첫 축출이 힙을 만들어야 합니다");

    assert_eq!(map.len(), TOP_CAP);
    // Bump every key left after the first eviction once, so all heap counts go stale.
    let keys: Vec<_> = map.keys().cloned().collect();
    for key in keys {
        bump(&mut map, &mut heap, &mut misses, &key);
    }

    let newcomer = "second-newcomer".to_string();
    for _ in 0..ADMIT_EVERY_MISSES {
        bump(&mut map, &mut heap, &mut misses, &newcomer);
    }
    assert!(
        map.contains_key(&newcomer),
        "낡은 힙에서도 새 이름이 들어가야 합니다"
    );
    assert_eq!(map.len(), TOP_CAP, "상한을 넘기지 않아야 합니다");
}

#[test]
/// A name counted since its heap entry went in can still be the smallest, and is the one to go.
fn the_entry_replaced_has_the_smallest_count() {
    let mut map: std::collections::HashMap<String, u64> = (0..TOP_CAP)
        .map(|i| (format!("k{i}"), if i == 0 { 1 } else { 5 }))
        .collect();
    let mut heap = CounterHeap::new();
    let mut misses = 0u64;
    for name in ["once", "once", "late"] {
        if map.contains_key(name) {
            bump(&mut map, &mut heap, &mut misses, name);
            continue;
        }
        for _ in 0..ADMIT_EVERY_MISSES {
            bump(&mut map, &mut heap, &mut misses, name);
        }
    }
    assert_eq!(
        map.get("once"),
        None,
        "가장 적은 항목을 두고 다른 항목을 지웠습니다"
    );
    assert_eq!(map.get("late"), Some(&4));
}

#[test]
fn bump_heap_remains_bounded_under_high_cardinality() {
    let mut map: std::collections::HashMap<String, u64> = std::collections::HashMap::new();
    let mut heap = CounterHeap::new();
    let mut misses = 0u64;
    for i in 0..TOP_CAP * 5 {
        bump(&mut map, &mut heap, &mut misses, &format!("unique-{i}"));
    }
    for _ in 0..TOP_CAP * 3 {
        bump(&mut map, &mut heap, &mut misses, "hot");
    }
    assert_eq!(map.len(), TOP_CAP);
    assert!(heap.len() <= TOP_CAP * 2);
    assert!(map.contains_key("hot"));
}

#[test]
fn top_domains_fold_case_variants_into_one_entry() {
    let (recorder, stats) = channel(64, 100, 0, RecorderOpts::default(), PersistOpts::default());
    for label in ["example.test", "EXAMPLE.test", "Example.Test"] {
        let name = Name::from_str(label).unwrap();
        recorder.record(
            Transport::Do53Udp,
            Action::Resolved,
            "127.0.0.1".parse().unwrap(),
            Some(&name),
            Some(RecordType::A),
            false,
            true,
        );
    }
    let deadline = Instant::now() + Duration::from_secs(5);
    let mut top = stats.top(8);
    while top.domains.iter().map(|(_, count)| count).sum::<u64>() < 3 && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(5));
        top = stats.top(8);
    }
    assert_eq!(
        top.domains,
        vec![("example.test.".to_string(), 3)],
        "대소문자만 다른 이름은 한 항목으로 모여야 합니다"
    );
}

#[test]
fn blocked_action_reaches_the_blocked_top_list() {
    let (recorder, stats) = channel(64, 100, 0, RecorderOpts::default(), PersistOpts::default());
    let blocked = Name::from_str("ads.example").unwrap();
    let allowed = Name::from_str("ok.example").unwrap();
    for (name, action) in [(&blocked, Action::Blocked), (&allowed, Action::Resolved)] {
        recorder.record(
            Transport::Do53Udp,
            action,
            "127.0.0.1".parse().unwrap(),
            Some(name),
            Some(RecordType::A),
            false,
            true,
        );
    }
    let deadline = Instant::now() + Duration::from_secs(5);
    let mut top = stats.top(8);
    while top.domains.len() < 2 && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(5));
        top = stats.top(8);
    }
    assert_eq!(
        top.blocked,
        vec![("ads.example.".to_string(), 1)],
        "차단된 이름만 차단 목록에 들어가야 합니다"
    );
    assert_eq!(top.domains.len(), 2, "전체 목록에는 둘 다 들어가야 합니다");
}
