use super::*;
use crate::querylog::record::frames;
use crate::querylog::store::search;
use crate::querylog::testing::batch;
use crate::querylog::LogQuery;
use onetdns_core::test_scratch::ScratchDir;
use onetdns_core::test_time::{wait_until, WAIT};
use std::time::Duration;

fn append<'a>(disk: &DiskLog, first_id: u64, records: impl IntoIterator<Item = &'a [u8]>) {
    let mut appending = disk.append(first_id, 0, None).unwrap();
    for record in records {
        appending.push(record);
    }
}

#[test]
fn a_mask_that_failed_is_tried_again() {
    let scratch = ScratchDir::new();
    let dir = scratch.join("qlog-mask");
    let limits = Limits {
        max_bytes: 1 << 30,
        retention_us: 0,
    };
    let (mut store, _) = Store::open(&dir, limits).unwrap();
    store.append(1, &batch(1, 10), None, unix_now_us()).unwrap();
    let blocker = dir.join("0000000000000001.qlog.tmp");
    std::fs::create_dir(&blocker).unwrap();
    let disk = DiskLog::start(
        store,
        Arc::new(Metrics::default()),
        Arc::new(Budget::new(1 << 16)),
    )
    .unwrap();
    let found = || {
        let query = LogQuery {
            client: Some("192.0.2.1/32".parse().unwrap()),
            ..LogQuery::default()
        };
        let mut found = 0;
        search(&disk.catalog(), &query, None, |_, _| {
            found += 1;
            true
        });
        found
    };
    disk.mask(AnonymizePrefixes { v4: 16, v6: 48 });
    disk.sync().unwrap();
    assert_eq!(found(), 10, "막아 둔 마스킹이 됐다");
    std::fs::remove_dir(&blocker).unwrap();
    disk.flush();
    disk.close().unwrap();
    assert_eq!(found(), 0, "실패한 마스킹을 다시 시도하지 않았다");
}

fn unattended(dir: &std::path::Path) -> (DiskLog, Store) {
    let limits = Limits {
        max_bytes: 1 << 30,
        retention_us: 0,
    };
    let (store, _) = Store::open(dir, limits).unwrap();
    let budget = Arc::new(Budget::new(1 << 16));
    let shared = Shared::new(limits, Arc::new(Metrics::default()), budget);
    let disk = DiskLog {
        shared: Arc::new(shared),
        thread: Mutex::default(),
        catalog: store.catalog().clone(),
    };
    (disk, store)
}

fn saved(catalog: &Catalog) -> Vec<u64> {
    let mut found = Vec::new();
    search(catalog, &LogQuery::default(), None, |id, _| {
        found.push(id);
        true
    });
    found.reverse();
    found
}

fn write_all(disk: &DiskLog, store: Store) {
    disk.shared.queue.lock_recover().closing = true;
    run(&disk.shared, store);
}

#[test]
fn appends_that_wait_together_keep_their_ids_and_their_masks() {
    let scratch = ScratchDir::new();
    let masked = Some(AnonymizePrefixes { v4: 16, v6: 48 });
    let (disk, store) = unattended(&scratch);
    let append = |first_id: u64, count: u64, masked: Option<AnonymizePrefixes>| {
        let records = batch(first_id, count);
        let mut appending = disk.append(first_id, records.len(), masked).unwrap();
        for record in frames(&records) {
            appending.push(record.bytes());
        }
        drop(appending);
        disk.shared.queue.lock_recover().items.len()
    };
    let waiting = [
        append(1, 2, masked),
        append(3, 1, masked),
        append(4, 2, masked),
        append(9, 1, masked),
        append(10, 1, None),
    ];
    assert_eq!(waiting, [1, 1, 1, 2, 3]);
    write_all(&disk, store);
    assert_eq!(saved(&disk.catalog()), [1, 2, 3, 4, 5, 9, 10]);
    assert!(
        !scratch.join("masked").try_exists().unwrap(),
        "가리지 않은 주소가 있는 저장소를 가렸다고 적었습니다"
    );
}

#[test]
fn a_search_waits_for_the_records_handed_over_before_it() {
    let scratch = ScratchDir::new();
    let (disk, store) = unattended(&scratch);
    append(&disk, 1, frames(&batch(1, 3)).map(|record| record.bytes()));
    std::thread::scope(|scope| {
        let searching = scope.spawn(|| disk.catalog_by(Instant::now() + WAIT));
        wait_until("검색이 저장을 기다리지 않습니다", || {
            disk.shared.queue.lock_recover().items.len() == 2
        });
        write_all(&disk, store);
        assert_eq!(saved(&searching.join().unwrap()), [1, 2, 3]);
    });
}

#[test]
fn a_record_is_written_as_soon_as_it_is_handed_over() {
    let scratch = ScratchDir::new();
    let (_, store) = unattended(&scratch);
    let budget = Arc::new(Budget::new(1 << 16));
    let disk = DiskLog::start(store, Arc::new(Metrics::default()), budget).unwrap();
    for id in 1..=5 {
        append(
            &disk,
            id,
            frames(&batch(id, 1)).map(|record| record.bytes()),
        );
        wait_until("쓰기 스레드가 깨어나지 않았습니다", || {
            saved(&disk.catalog()).last() == Some(&id)
        });
    }
    disk.close().unwrap();
    assert!(disk.append(6, 0, None).is_none());
}

#[test]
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
    let disk = DiskLog::start(store, metrics.clone(), budget.clone()).unwrap();
    let too_long = vec![0; budget.limit() + 1];
    append(&disk, 1, [&too_long[..], &[0], &[0]]);
    assert_eq!(
        metrics.snapshot().dropped_store_events,
        3,
        "디스크가 받지 못한 레코드와 그 뒤의 레코드를 세지 않았다"
    );
    append(
        &disk,
        4,
        frames(&batch(4, 100)).map(|record| record.bytes()),
    );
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
    append(
        &disk,
        50,
        frames(&batch(50, 2)).map(|record| record.bytes()),
    );
    disk.sync().unwrap();
    assert_eq!(
        metrics.snapshot().dropped_store_events,
        5,
        "저장소가 받지 않은 레코드를 세지 않았다"
    );
    disk.close().unwrap();
}
