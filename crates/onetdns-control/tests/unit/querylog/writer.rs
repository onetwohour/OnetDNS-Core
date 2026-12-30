use super::*;
use crate::querylog::store::{search, Hits};
use crate::querylog::testing::batch;
use crate::querylog::LogQuery;
use onetdns_core::test_scratch::ScratchDir;

#[test]
/// A mask that fails is tried again each sync period until it is done.
fn a_mask_that_failed_is_tried_again() {
    let scratch = ScratchDir::new();
    let dir = scratch.join("qlog-mask");
    let limits = Limits {
        max_bytes: 1 << 30,
        retention_us: 0,
    };
    let (mut store, _) = Store::open(&dir, limits).unwrap();
    store
        .append(1, &batch(1, 10), 10, None, unix_now_us())
        .unwrap();
    // The rewrite cannot replace its leftover while a directory has that name.
    let blocker = dir.join("0000000000000001.qlog.tmp");
    std::fs::create_dir(&blocker).unwrap();
    let disk = DiskLog::start(
        store,
        1,
        Arc::new(Metrics::default()),
        Arc::new(Budget::new(1 << 16)),
    )
    .unwrap();
    let found = || {
        let query = LogQuery {
            client: Some("192.0.2.1/32".parse().unwrap()),
            ..LogQuery::default()
        };
        let mut hits = Hits::default();
        search(&disk.catalog(), &query, usize::MAX, u64::MAX, &mut hits);
        hits.len()
    };
    disk.mask(AnonymizePrefixes { v4: 16, v6: 48 });
    disk.sync().unwrap();
    assert_eq!(found(), 10, "막아 둔 마스킹이 됐다");
    std::fs::remove_dir(&blocker).unwrap();
    let deadline = Instant::now() + Duration::from_secs(10);
    while found() > 0 {
        assert!(
            Instant::now() < deadline,
            "실패한 마스킹을 다시 시도하지 않았다"
        );
        std::thread::sleep(Duration::from_millis(10));
    }
    disk.close().unwrap();
}

#[test]
/// Records the queue's share cannot pay for are dropped and counted. Those written give their
/// memory back, so a disk that fell behind leaves nothing held once it catches up.
fn the_queue_keeps_what_its_share_pays_for() {
    let scratch = ScratchDir::new();
    let dir = scratch.join("qlog-behind");
    let limits = Limits {
        max_bytes: 1 << 30,
        retention_us: 0,
    };
    let (store, _) = Store::open(&dir, limits).unwrap();
    let metrics = Arc::new(Metrics::default());
    let budget = Arc::new(Budget::new(1 << 16));
    let disk = DiskLog::start(store, 3_600, metrics.clone(), budget.clone()).unwrap();
    // Past the budget even with the queue empty, so dropped whatever the writer does.
    disk.push(1, &vec![0; budget.limit() + 1], 3, None);
    assert_eq!(
        metrics.snapshot().dropped_store_events,
        3,
        "디스크가 받지 못한 레코드를 세지 않았다"
    );
    disk.push(4, &batch(4, 100), 100, None);
    disk.sync().unwrap();
    let deadline = Instant::now() + Duration::from_secs(5);
    while budget.used() > 0 {
        assert!(
            Instant::now() < deadline,
            "디스크에 쓴 레코드가 메모리를 돌려주지 않았다"
        );
        std::thread::sleep(Duration::from_millis(1));
    }
    assert_eq!(metrics.snapshot().dropped_store_events, 3);
    // The store refuses ids that go back; what it does not take is counted too.
    disk.push(50, &batch(50, 2), 2, None);
    disk.sync().unwrap();
    assert_eq!(
        metrics.snapshot().dropped_store_events,
        5,
        "저장소가 받지 않은 레코드를 세지 않았다"
    );
    disk.close().unwrap();
}

#[test]
/// A shorter period set while nothing is queued counts from the last sync, not after the old one.
fn a_shorter_period_ends_an_idle_wait() {
    let budget = Arc::new(Budget::new(1));
    let shared = Arc::new(Shared {
        queue: Mutex::new(Queue {
            bytes: Buffer::new(Share::new(budget.clone())),
            items: Vec::new(),
            closing: false,
            sealed: false,
        }),
        wake: Condvar::new(),
        budget,
        limits: Mutex::new(Limits {
            max_bytes: 0,
            retention_us: 0,
        }),
        flush_secs: AtomicU64::new(3_600),
        metrics: Arc::new(Metrics::default()),
    });
    let (done, waited) = mpsc::channel();
    std::thread::spawn({
        let shared = shared.clone();
        move || {
            drop(shared.wait(Instant::now()));
            let _ = done.send(());
        }
    });
    // Time for the writer to wait on the old period.
    std::thread::sleep(Duration::from_millis(100));
    let disk = DiskLog {
        shared,
        thread: Mutex::new(None),
        catalog: Catalog::cell(),
    };
    disk.set_flush_secs(1);
    assert!(
        waited.recv_timeout(Duration::from_secs(10)).is_ok(),
        "짧아진 저장 주기가 지나도 기록기가 옛 주기를 기다린다"
    );
}
