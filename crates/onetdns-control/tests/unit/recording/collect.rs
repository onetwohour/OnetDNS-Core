use super::*;

use std::net::{IpAddr, Ipv4Addr};
use std::sync::atomic::AtomicBool;
use std::sync::mpsc;

use onetdns_core::test_scratch::ScratchDir;
use onetdns_core::Transport;
use onetdns_proto::Name;

use crate::querylog::record::{encode, Entry, EventDiag};
use crate::querylog::store::search;
use crate::querylog::{CopiedRecords, LogQuery};
use crate::recording::options::{PersistOpts, RecorderOpts};
use crate::recording::testing::{log, logged_names, stored, with_store};

fn open(persist: PersistOpts, log_cap: usize) -> Stats {
    let unattended = mpsc::sync_channel(1).0;
    Stats::open(persist, log_cap, 0, &RecorderOpts::default(), unattended)
}

fn batch(times: &[u64]) -> Batch {
    batch_of(times, true)
}

fn batch_of(times: &[u64], stat: bool) -> Batch {
    let mut batch = Batch::default();
    for ts_us in times {
        let name = Name::from_str(&format!("at{ts_us}.example")).unwrap();
        let entry = Entry {
            ts_us: *ts_us,
            latency_us: 1,
            transport: Transport::Do53Udp,
            action: Action::Resolved,
            client: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)),
            qname: Some(name.as_uncompressed_wire()),
            qtype: None,
            stat,
            diag: &EventDiag::default(),
        };
        encode(&mut batch.log, &entry);
        batch.logged += 1;
    }
    batch
}

fn take(stats: &Stats, batches: &[Batch]) {
    let mut recent = stats.recent.lock_recover();
    let mut top = stats.top.lock_recover();
    stats.take_log(batches, None, &mut recent, &mut top);
}

fn at(times: impl IntoIterator<Item = u64>) -> Vec<(u64, String)> {
    let names = times.into_iter().map(|at| format!("at{at}.example."));
    (1..).zip(names).collect()
}

#[test]
fn the_log_holds_the_queries_of_every_shard_in_time_order() {
    let dir = ScratchDir::new();
    let stats = open(with_store(&dir), 4);
    take(
        &stats,
        &[batch(&[3, 4, 9]), batch(&[1, 6]), batch(&[2, 5, 7, 8])],
    );
    stats.disk.lock_recover().as_ref().unwrap().sync().unwrap();
    assert_eq!(stored(&stats), at(1..=9));
    assert_eq!(
        logged_names(&stats),
        at(1..=9)[5..],
        "메모리에 가장 최근의 질의가 남지 않았습니다"
    );
    assert!(!stats.recent.lock_recover().holds_from(5));
    assert_eq!(stats.top.lock_recover().lists(20).domains.len(), 9);

    take(&stats, &[batch(&[10])]);
    assert_eq!(logged_names(&stats), at(1..=10)[6..]);
}

#[test]
fn a_query_left_out_of_the_statistics_is_only_logged() {
    let stats = open(PersistOpts::default(), 4);
    take(&stats, &[batch_of(&[1], false), batch(&[2])]);
    assert_eq!(logged_names(&stats), at(1..=2));
    let domains = stats.top.lock_recover().lists(4).domains;
    assert_eq!(domains, [("at2.example.".to_string(), 1)]);
}

#[test]
fn a_subscriber_learns_that_queries_came_faster_than_the_log_holds() {
    let stats = open(PersistOpts::default(), 2);
    let mut subscription = stats.subscribe_after(None);
    take(&stats, &[batch(&[1, 2, 3])]);
    assert!(subscription.read(&mut CopiedRecords::default()).is_none());
}

#[test]
fn queries_asked_before_anonymizing_lose_their_addresses() {
    let dir = ScratchDir::new();
    let stats = open(with_store(&dir), 4);
    log(&stats, "asked.example", 1);
    let prefixes = AnonymizePrefixes { v4: 16, v6: 48 };
    stats.anonymize.swap(Some(prefixes));
    stats.collect();
    let masked = IpAddr::V4(Ipv4Addr::new(192, 0, 0, 0));
    assert_eq!(stats.recent(1)[0].client, masked);

    let disk = stats.disk.lock_recover().clone().unwrap();
    disk.sync().unwrap();
    let mut clients = Vec::new();
    search(&disk.catalog(), &LogQuery::default(), None, |_, record| {
        clients.push(record.client());
        true
    });
    assert_eq!(clients, [masked]);
    assert_eq!(
        std::fs::read_to_string(dir.join("querylog/masked")).unwrap(),
        "16 48\n",
        "저장소가 이미 가린 주소를 다시 가리게 됩니다"
    );
}

#[test]
fn an_older_query_logged_later_keeps_its_place_in_the_shard() {
    let batches = [batch(&[5, 2, 6]), batch(&[4])];
    let order: Vec<u64> = in_time_order(&batches)
        .map(|record| record.ts_us())
        .collect();
    assert_eq!(order, [4, 5, 2, 6]);
}

#[test]
fn a_log_about_to_move_to_a_store_keeps_every_query() {
    let dir = ScratchDir::new();
    let stats = open(PersistOpts::default(), 2);
    stats.hold_for_store();
    take(&stats, &[batch(&[1, 3, 5]), batch(&[2, 4])]);
    assert_eq!(logged_names(&stats).len(), 2);
    stats.reconfigure_persist(with_store(&dir)).unwrap();
    stats.disk.lock_recover().as_ref().unwrap().sync().unwrap();
    assert_eq!(stored(&stats), at(1..=5));
}

#[test]
fn a_store_given_up_holds_what_the_shards_held() {
    let dir = ScratchDir::new();
    let stats = open(with_store(&dir), 8);
    log(&stats, "at1.example", 1);
    stats.reconfigure_persist(PersistOpts::default()).unwrap();
    let reopened = open(with_store(&dir), 8);
    assert_eq!(stored(&reopened), at([1]));
}

#[test]
fn the_totals_and_the_lists_count_the_same_queries_while_others_collect() {
    let stats = open(PersistOpts::default(), 8);
    let asking = AtomicBool::new(true);
    let threads = 4;
    std::thread::scope(|scope| {
        let askers: Vec<_> = (0..threads)
            .map(|_| {
                scope.spawn(|| {
                    for at in 0..2_000 {
                        log(&stats, "asked.example", at);
                    }
                })
            })
            .collect();
        scope.spawn(|| {
            while asking.load(Ordering::Relaxed) {
                stats.collect();
            }
        });
        let mut uneven = None;
        while uneven.is_none() && !askers.iter().all(|asker| asker.is_finished()) {
            let (counted, top) = stats.counted();
            let listed: u64 = top.domains.values().sum();
            uneven = (counted.total != listed).then_some((counted.total, listed));
        }
        asking.store(false, Ordering::Relaxed);
        assert_eq!(uneven, None);
    });
    let (counted, top) = stats.counted();
    assert_eq!(counted.total, threads * 2_000);
    assert_eq!(top.domains.values().sum::<u64>(), threads * 2_000);
}
