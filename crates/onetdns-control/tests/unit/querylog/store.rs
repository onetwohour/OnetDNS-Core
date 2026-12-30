use super::*;
use crate::metrics::Action;
use crate::querylog::record::{encode, Entry, EventDiag, Rcode};
use crate::querylog::testing::give_later_action;
use crate::querylog::LogQuery;
use onetdns_core::ipnet::IpNet;
use onetdns_core::test_scratch::ScratchDir;
use onetdns_core::Transport;
use onetdns_proto::{Name, RecordType};
use std::str::FromStr;

const T0: u64 = 1_700_000_000_000_000;
const DAY_US: u64 = 86_400_000_000;

struct Dir(ScratchDir);

impl Dir {
    fn new() -> Self {
        Self(ScratchDir::new())
    }

    fn files(&self, suffix: &str) -> Vec<PathBuf> {
        let mut out: Vec<PathBuf> = fs::read_dir(&*self.0)
            .unwrap()
            .map(|entry| entry.unwrap().path())
            .filter(|path| path.to_string_lossy().ends_with(suffix))
            .collect();
        out.sort();
        out
    }
}

fn unlimited() -> Limits {
    Limits {
        max_bytes: 1 << 30,
        retention_us: 0,
    }
}

fn client(id: u64) -> IpAddr {
    IpAddr::from([10, (id >> 16) as u8, (id >> 8) as u8, id as u8])
}

/// Record `id` asks for `host{id % 50}.example`; every tenth is blocked.
fn batch(from: u64, count: u64, ts_us: u64) -> Vec<u8> {
    let diag = EventDiag {
        rcode: Rcode::Code(0),
        upstream: "192.0.2.53:53",
        ..Default::default()
    };
    let mut out = Vec::new();
    for id in from..from + count {
        let name = Name::from_str(&format!("Host{}.Example", id % 50)).unwrap();
        encode(
            &mut out,
            &Entry {
                ts_us: ts_us + (id - from),
                latency_us: 10,
                transport: Transport::Do53Udp,
                action: if id % 10 == 0 {
                    Action::Blocked
                } else {
                    Action::Resolved
                },
                client: client(id),
                qname: Some(name.as_uncompressed_wire()),
                qtype: Some(RecordType::A),
                stat: true,
                diag: &diag,
            },
        );
    }
    out
}

fn append_at(store: &mut Store, count: u64, now_us: u64) {
    let from = store.next_id();
    let records = batch(from, count, now_us);
    store
        .append(from, &records, count as u32, None, now_us)
        .expect("쓰기가 실패했다");
}

fn append(store: &mut Store, count: u64) {
    append_at(store, count, T0);
}

fn find(store: &Store, query: &LogQuery) -> Vec<u64> {
    let mut hits = Hits::default();
    let scan = search(
        &store.catalog.load(),
        query,
        usize::MAX,
        u64::MAX,
        &mut hits,
    );
    assert_eq!(scan.unreadable, 0, "읽지 못한 블록이 있다");
    hits.iter().map(|(id, _)| id).collect()
}

fn newest_first(range: std::ops::Range<u64>) -> Vec<u64> {
    range.rev().collect()
}

fn open(dir: &Dir, limits: Limits) -> Store {
    let (store, problems) = Store::open(&dir.0, limits).expect("저장소를 열지 못했다");
    assert!(problems.is_empty(), "{problems:?}");
    store
}

#[test]
fn records_read_back_newest_first_after_reopening() {
    let dir = Dir::new();
    let mut store = open(&dir, unlimited());
    append(&mut store, 3000);
    assert!(
        store.catalog.load().segments[0].sealed.len() >= 2,
        "블록이 둘 이상 봉인되어야 한다"
    );
    assert_eq!(find(&store, &LogQuery::default()), newest_first(0..3000));
    drop(store);

    let mut store = open(&dir, unlimited());
    assert_eq!(store.next_id(), 3000);
    assert_eq!(find(&store, &LogQuery::default()), newest_first(0..3000));
    append(&mut store, 10);
    assert_eq!(find(&store, &LogQuery::default()), newest_first(0..3010));
}

#[test]
fn a_torn_tail_is_cut_off_and_writing_goes_on() {
    let dir = Dir::new();
    let mut store = open(&dir, unlimited());
    append(&mut store, 100);
    drop(store);
    let data = dir.files(".qlog").remove(0);
    let good_len = fs::metadata(&data).unwrap().len();
    let mut file = OpenOptions::new().append(true).open(&data).unwrap();
    // A chunk header that promises more than was written.
    file.write_all(&[0xFF, 0x00, 0x00, 0x00, 1, 0, 0, 0, 100, 0])
        .unwrap();
    drop(file);

    let mut store = open(&dir, unlimited());
    assert_eq!(
        fs::metadata(&data).unwrap().len(),
        good_len,
        "꼬리를 잘라내지 않았다"
    );
    assert_eq!(find(&store, &LogQuery::default()), newest_first(0..100));
    append(&mut store, 5);
    drop(store);
    let store = open(&dir, unlimited());
    assert_eq!(find(&store, &LogQuery::default()), newest_first(0..105));
}

#[test]
fn a_damaged_chunk_ends_the_segment_there() {
    let dir = Dir::new();
    let mut store = open(&dir, unlimited());
    append(&mut store, 100);
    append(&mut store, 100);
    drop(store);
    let data = dir.files(".qlog").remove(0);
    let mut bytes = fs::read(&data).unwrap();
    let last = bytes.len() - 1;
    bytes[last] ^= 0x01;
    fs::write(&data, &bytes).unwrap();

    let store = open(&dir, unlimited());
    assert_eq!(
        find(&store, &LogQuery::default()),
        newest_first(0..100),
        "체크섬이 틀린 청크를 읽었다"
    );
}

/// Every record the catalog counts, shown or not.
fn kept(store: &Store) -> u32 {
    let catalog = store.catalog.load();
    let blocks = catalog
        .segments
        .iter()
        .flat_map(|segment| segment.sealed.iter().chain(&segment.open));
    blocks.map(|block| block.summary.count).sum()
}

#[test]
fn records_holding_values_only_a_later_version_knows_are_kept_and_masked_not_shown() {
    let dir = Dir::new();
    let mut store = open(&dir, unlimited());
    let mut records = batch(0, 4, T0);
    let mut at = 0;
    for id in 0..4 {
        let len = u16::from_le_bytes([records[at], records[at + 1]]) as usize;
        if id % 2 == 1 {
            give_later_action(&mut records[at..at + len]);
        }
        at += len;
    }
    store
        .append(0, &records, 4, None, T0)
        .expect("쓰기가 실패했다");
    assert_eq!(find(&store, &LogQuery::default()), [2, 0]);
    drop(store);

    let mut store = open(&dir, unlimited());
    assert_eq!(
        (store.next_id(), kept(&store)),
        (4, 4),
        "다시 열면서 모르는 레코드를 잘랐다"
    );
    append(&mut store, 1);
    store
        .mask_clients(AnonymizePrefixes { v4: 16, v6: 48 })
        .unwrap();
    assert_eq!(kept(&store), 5, "마스킹하면서 모르는 레코드를 버렸다");
    for path in dir.files(".qlog") {
        let bytes = fs::read(path).unwrap();
        for unmasked in [[10, 0, 0, 1], [10, 0, 0, 3]] {
            assert!(
                !bytes.windows(4).any(|window| window == unmasked),
                "모르는 레코드의 주소를 가리지 않았다"
            );
        }
    }
    drop(store);

    let store = open(&dir, unlimited());
    assert_eq!((store.next_id(), kept(&store)), (5, 5));
    assert_eq!(find(&store, &LogQuery::default()), [4, 2, 0]);
}

#[test]
fn an_index_that_does_not_fit_is_rebuilt_from_the_data() {
    let dir = Dir::new();
    let mut store = open(&dir, unlimited());
    append(&mut store, 3000);
    drop(store);
    let index = dir.files(".qidx").remove(0);
    let whole = fs::read(&index).unwrap();
    let by_client = LogQuery {
        client: Some(IpNet::from_str("10.0.4.0/32").unwrap()),
        ..Default::default()
    };

    // Cut inside the last entry.
    fs::write(&index, &whole[..whole.len() - 10]).unwrap();
    let store = open(&dir, unlimited());
    assert_eq!(find(&store, &LogQuery::default()), newest_first(0..3000));
    assert_eq!(find(&store, &by_client), vec![1024]);
    drop(store);

    // The header of another file.
    let mut foreign = whole.clone();
    foreign[48] ^= 0xFF;
    fs::write(&index, &foreign).unwrap();
    let store = open(&dir, unlimited());
    assert_eq!(find(&store, &LogQuery::default()), newest_first(0..3000));
    assert_eq!(find(&store, &by_client), vec![1024]);
    drop(store);

    fs::remove_file(&index).unwrap();
    let store = open(&dir, unlimited());
    assert_eq!(find(&store, &by_client), vec![1024]);
    assert_eq!(
        fs::read(&index).unwrap().len(),
        whole.len(),
        "색인을 다시 만들지 않았다"
    );
}

#[test]
fn blocks_stay_within_the_target_however_records_arrive() {
    let dir = Dir::new();
    let mut store = open(&dir, unlimited());
    append(&mut store, 5000);
    for _ in 0..300 {
        append(&mut store, 7);
    }
    let catalog = store.catalog.load();
    let sealed = &catalog.segments[0].sealed;
    for block in sealed.iter() {
        assert!(
            block.len <= BLOCK_TARGET + CHUNK_HEADER as u64,
            "블록이 목표 크기를 넘었다: {}",
            block.len
        );
    }
    assert!(
        sealed.len() >= 6,
        "블록이 봉인되지 않았다: {}",
        sealed.len()
    );
}

#[test]
fn filters_match_and_unmatched_blocks_are_not_read() {
    // Many blocks, so the few a filter lets through by chance stay far from half the data.
    const RECORDS: u64 = 20_000;
    let dir = Dir::new();
    let mut store = open(&dir, unlimited());
    append(&mut store, RECORDS);
    let total = store.catalog.load().segments[0].data_len;

    let query = LogQuery {
        client: Some(IpNet::from_str("10.0.0.5/32").unwrap()),
        ..Default::default()
    };
    let mut hits = Hits::default();
    let scan = search(&store.catalog.load(), &query, 100, u64::MAX, &mut hits);
    assert_eq!(hits.iter().map(|(id, _)| id).collect::<Vec<_>>(), vec![5]);
    assert!(
        scan.bytes_read < total / 2,
        "bloom 이 블록을 건너뛰지 못했다: {} / {total}",
        scan.bytes_read
    );

    let domain = |name: &str| LogQuery {
        domain: Some(
            Name::from_str(name)
                .unwrap()
                .as_uncompressed_wire()
                .to_ascii_lowercase(),
        ),
        ..Default::default()
    };
    let host7: Vec<u64> = (0..RECORDS).rev().filter(|id| id % 50 == 7).collect();
    assert_eq!(find(&store, &domain("HOST7.example")), host7);
    assert_eq!(find(&store, &domain("example")).len() as u64, RECORDS);
    assert_eq!(find(&store, &domain(".")).len() as u64, RECORDS);
    assert!(
        find(&store, &domain("xample")).is_empty(),
        "레이블 경계를 무시했다"
    );

    let blocked = LogQuery {
        actions: 1 << Action::Blocked.index(),
        ..Default::default()
    };
    let tenth: Vec<u64> = (0..RECORDS).rev().filter(|id| id % 10 == 0).collect();
    assert_eq!(find(&store, &blocked), tenth);

    let contains = LogQuery {
        contains: Some("st49.ex".into()),
        ..Default::default()
    };
    assert_eq!(find(&store, &contains).len() as u64, RECORDS / 50);

    let upstream = LogQuery {
        upstream: Some("192.0.2.53".into()),
        ..Default::default()
    };
    assert_eq!(find(&store, &upstream).len() as u64, RECORDS);
    let wrong_qtype = LogQuery {
        qtype: Some(RecordType::AAAA),
        ..Default::default()
    };
    assert!(find(&store, &wrong_qtype).is_empty());
}

#[test]
fn pages_follow_the_cursor_without_gaps_or_repeats() {
    let dir = Dir::new();
    let mut store = open(&dir, unlimited());
    append(&mut store, 4000);
    let catalog = store.catalog.load();
    for (limit, budget) in [(37, u64::MAX), (1000, 1), (usize::MAX, 70_000)] {
        let mut query = LogQuery::default();
        let mut seen = Vec::new();
        let mut calls = 0;
        loop {
            let mut hits = Hits::default();
            let scan = search(&catalog, &query, limit, budget, &mut hits);
            seen.extend(hits.iter().map(|(id, _)| id));
            calls += 1;
            match scan.next_before {
                Some(before) => query.before = Some(before),
                None => break,
            }
            assert!(calls < 1000, "커서가 앞으로 가지 않는다");
        }
        assert_eq!(
            seen,
            newest_first(0..4000),
            "limit {limit}, budget {budget}"
        );
        assert!(
            calls > 1,
            "한 번에 다 읽었다: limit {limit}, budget {budget}"
        );
    }
}

#[test]
fn segments_rotate_and_the_oldest_go_past_the_size_limit() {
    let dir = Dir::new();
    let limits = Limits {
        max_bytes: 4 << 20,
        retention_us: 0,
    };
    let mut store = open(&dir, limits);
    for _ in 0..40 {
        append(&mut store, 1000);
    }
    let segments = dir.files(".qlog").len();
    assert!(segments >= 3, "세그먼트가 {segments}개다");
    store.tick(T0).unwrap();
    assert_eq!(find(&store, &LogQuery::default()).len(), 40_000);

    let limits = Limits {
        max_bytes: 2 << 20,
        retention_us: 0,
    };
    store.set_limits(limits);
    store.tick(T0).unwrap();
    let catalog = store.catalog.load();
    assert!(
        catalog.bytes() <= limits.max_bytes,
        "{} 바이트가 남았다",
        catalog.bytes()
    );
    assert_eq!(dir.files(".qlog").len(), catalog.segments.len());
    assert_eq!(dir.files(".qidx").len(), catalog.segments.len());
    let left = find(&store, &LogQuery::default());
    assert_eq!(left.first(), Some(&39_999), "새 기록이 지워졌다");
    assert_eq!(
        left,
        newest_first(40_000 - left.len() as u64..40_000),
        "중간이 비었다"
    );
}

#[test]
fn a_small_limit_keeps_most_of_what_it_allows() {
    let dir = Dir::new();
    let limits = Limits {
        max_bytes: 512 << 10,
        retention_us: 0,
    };
    let mut store = open(&dir, limits);
    while store.catalog.load().bytes() <= limits.max_bytes / 4 * 5 {
        append(&mut store, 100);
    }
    store.tick(T0).unwrap();
    let kept = store.catalog.load().bytes();
    assert!(
        (limits.max_bytes / 2..=limits.max_bytes).contains(&kept),
        "한도 {} 바이트에 {kept} 바이트를 남겼다",
        limits.max_bytes
    );
}

#[test]
/// A limit lowered below the open segment closes it, so that it goes like the closed ones.
fn a_lowered_limit_takes_the_open_segment_too() {
    let dir = Dir::new();
    let mut store = open(&dir, unlimited());
    for _ in 0..20 {
        append(&mut store, 1000);
    }
    assert_eq!(
        dir.files(".qlog").len(),
        1,
        "기록이 세그먼트 하나에 있어야 한다"
    );
    let limits = Limits {
        max_bytes: 1 << 20,
        retention_us: 0,
    };
    store.set_limits(limits);
    store.tick(T0).unwrap();
    let catalog = store.catalog.load();
    assert!(
        catalog.bytes() <= limits.max_bytes,
        "{} 바이트가 남았다",
        catalog.bytes()
    );
    append(&mut store, 1);
    assert_eq!(find(&store, &LogQuery::default()), vec![20_000]);
}

#[test]
fn records_past_retention_are_deleted() {
    let dir = Dir::new();
    let limits = Limits {
        max_bytes: 1 << 30,
        retention_us: DAY_US,
    };
    let mut store = open(&dir, limits);
    append_at(&mut store, 100, T0);
    append_at(&mut store, 100, T0 + 2 * DAY_US);
    assert_eq!(
        dir.files(".qlog").len(),
        2,
        "하루가 지나도 세그먼트를 닫지 않았다"
    );
    store.tick(T0 + 2 * DAY_US).unwrap();
    assert_eq!(find(&store, &LogQuery::default()), newest_first(100..200));
    assert_eq!(dir.files(".qlog").len(), 1);

    store.tick(T0 + 4 * DAY_US).unwrap();
    assert!(
        find(&store, &LogQuery::default()).is_empty(),
        "기간이 지난 기록이 남았다"
    );
    assert!(dir.files(".qlog").is_empty());
    append_at(&mut store, 1, T0 + 4 * DAY_US);
    assert_eq!(find(&store, &LogQuery::default()), vec![200]);
}

#[test]
/// Ids go on after a restart too, from the store's next or a later one the clear names.
fn clearing_deletes_every_segment_and_ids_go_on() {
    let dir = Dir::new();
    let mut store = open(&dir, unlimited());
    append(&mut store, 100);
    append_at(&mut store, 100, T0 + 2 * DAY_US);
    store.clear(0, T0).unwrap();
    assert!(find(&store, &LogQuery::default()).is_empty());
    assert_eq!(
        dir.files(".qlog"),
        [dir.0.join("00000000000000c8.qlog")],
        "다음 번호를 남길 빈 세그먼트만 있어야 한다"
    );
    drop(store);

    let mut store = open(&dir, unlimited());
    assert_eq!(
        store.next_id(),
        200,
        "지운 뒤 다시 열자 번호가 처음으로 돌아갔다"
    );
    append(&mut store, 1);
    assert_eq!(find(&store, &LogQuery::default()), vec![200]);
    store.clear(250, T0).unwrap();
    drop(store);
    assert_eq!(open(&dir, unlimited()).next_id(), 250);
}

#[test]
fn masking_rewrites_every_client_on_disk() {
    let dir = Dir::new();
    let mut store = open(&dir, unlimited());
    append(&mut store, 300);
    append_at(&mut store, 300, T0 + 2 * DAY_US);
    store
        .mask_clients(AnonymizePrefixes { v4: 16, v6: 48 })
        .unwrap();
    let net = |text: &str| LogQuery {
        client: Some(IpNet::from_str(text).unwrap()),
        ..Default::default()
    };
    assert_eq!(find(&store, &net("10.0.0.0/32")), newest_first(0..600));
    assert!(find(&store, &net("10.0.1.5/32")).is_empty());
    assert!(dir.files(".tmp").is_empty(), "임시 파일이 남았다");
    for path in dir.files(".qlog") {
        let bytes = fs::read(path).unwrap();
        assert!(
            !bytes.windows(4).any(|window| window == [10, 0, 1, 5]),
            "마스킹되지 않은 주소가 디스크에 남았다"
        );
    }
    drop(store);
    let store = open(&dir, unlimited());
    assert_eq!(find(&store, &net("10.0.0.0/32")), newest_first(0..600));
}

const WIDE: AnonymizePrefixes = AnonymizePrefixes { v4: 16, v6: 48 };
const NARROW: AnonymizePrefixes = AnonymizePrefixes { v4: 24, v6: 56 };

/// Appends records said to be masked to `masked`; they are not, so that a rewrite shows.
fn append_masked(store: &mut Store, count: u64, masked: Option<AnonymizePrefixes>, now_us: u64) {
    let from = store.next_id();
    let records = batch(from, count, now_us);
    store
        .append(from, &records, count as u32, masked, now_us)
        .expect("쓰기가 실패했다");
}

fn host(id: u64) -> LogQuery {
    LogQuery {
        client: Some(IpNet::host(client(id))),
        ..Default::default()
    }
}

#[test]
/// The marker skips redundant rewrites and follows what appended records are masked to.
fn the_mask_marker_tracks_appended_records() {
    let dir = Dir::new();
    let (wide, narrow, host) = (WIDE, NARROW, host(5));
    let mut store = open(&dir, unlimited());
    append_masked(&mut store, 10, Some(wide), T0);
    assert_eq!(
        store.masked,
        Some(wide),
        "빈 저장소에 첫 레코드의 마스킹 마커를 쓰지 않았다"
    );
    store.mask_clients(narrow).unwrap();
    assert_eq!(
        find(&store, &host),
        vec![5],
        "이미 마스킹된 저장소를 다시 썼다"
    );
    assert_eq!(store.masked, Some(wide));

    append_masked(&mut store, 1, Some(narrow), T0);
    assert_eq!(
        store.masked,
        Some(narrow),
        "덜 마스킹된 레코드를 쓴 뒤에도 마커가 그대로다"
    );
    append_masked(&mut store, 1, None, T0);
    assert_eq!(store.masked, None);
    assert!(!dir.0.join(MASKED_FILE).exists());
    store.mask_clients(wide).unwrap();
    assert!(
        find(&store, &host).is_empty(),
        "마스킹되지 않은 주소가 남았다"
    );
    drop(store);
    let store = open(&dir, unlimited());
    assert_eq!(store.masked, Some(wide), "다시 열 때 마커를 읽지 않았다");
}

#[test]
/// One that cannot be read is left as it is until a limit, a mask or a clear removes it. Ids go on
/// after the newest, so the store does not open while that one cannot be read: where its ids end
/// is not known.
fn a_segment_that_cannot_be_read_is_left_as_it_is() {
    let dir = Dir::new();
    let mut store = open(&dir, unlimited());
    store
        .append(100, &batch(100, 3, T0), 3, None, T0)
        .expect("쓰기가 실패했다");
    drop(store);
    let older = dir.0.join("0000000000000000.qlog");
    fs::write(&older, [0x5Au8; 200]).unwrap();
    let newest = dir.0.join("00000000000000ff.qlog");
    fs::write(&newest, [0x5Au8; 200]).unwrap();
    assert!(
        Store::open(&dir.0, unlimited()).is_err(),
        "끝 번호를 모르는 최신 세그먼트를 두고 저장소를 열었다"
    );
    fs::remove_file(&newest).unwrap();

    let (mut store, problems) = Store::open(&dir.0, unlimited()).unwrap();
    assert_eq!(problems.len(), 1, "{problems:?}");
    assert_eq!(store.next_id(), 103);
    assert_eq!(
        fs::read(&older).unwrap(),
        [0x5Au8; 200],
        "읽지 못한 파일을 건드렸다"
    );
    store.clear(0, T0).unwrap();
    assert!(!older.exists(), "읽지 못한 세그먼트를 지우지 않았다");
    drop(store);
    let store = open(&dir, unlimited());
    assert_eq!(store.next_id(), 103);
    assert!(find(&store, &LogQuery::default()).is_empty());
}

#[test]
/// A newest segment deleted for holding no record still names where the ids go on, past one that
/// cannot be read.
fn ids_go_on_past_a_segment_that_cannot_be_read() {
    let dir = Dir::new();
    let mut store = open(&dir, unlimited());
    store
        .append(100, &batch(100, 3, T0), 3, None, T0)
        .expect("쓰기가 실패했다");
    drop(store);
    fs::write(dir.0.join("0000000000000200.qlog"), [0x5Au8; 200]).unwrap();
    let newest = dir.0.join("0000000000000300.qlog");
    fs::write(&newest, [0x5Au8; 3]).unwrap();
    let (store, problems) = Store::open(&dir.0, unlimited()).unwrap();
    assert_eq!(problems.len(), 1, "{problems:?}");
    assert!(!newest.exists(), "기록이 없는 최신 세그먼트가 남았다");
    assert_eq!(
        store.next_id(),
        0x300,
        "읽지 못한 세그먼트의 번호를 다시 매길 수 있다"
    );
}

/// A store holding records 100 to 102 from `ts_us`, opened under the marker `masked`, after a
/// segment of 200 bytes that cannot be read, whose file last changed at T0.
fn beside_unreadable(
    dir: &Dir,
    limits: Limits,
    ts_us: u64,
    masked: Option<AnonymizePrefixes>,
) -> (Store, PathBuf) {
    let mut store = open(dir, limits);
    store
        .append(100, &batch(100, 3, ts_us), 3, None, ts_us)
        .expect("쓰기가 실패했다");
    store.set_masked(masked).unwrap();
    drop(store);
    let older = dir.0.join("0000000000000000.qlog");
    fs::write(&older, [0x5Au8; 200]).unwrap();
    let changed = std::time::UNIX_EPOCH + std::time::Duration::from_micros(T0);
    let file = File::options().write(true).open(&older).unwrap();
    file.set_modified(changed).unwrap();
    drop(file);
    let (store, problems) = Store::open(&dir.0, limits).unwrap();
    assert_eq!(problems.len(), 1, "{problems:?}");
    (store, older)
}

#[test]
/// One that cannot be read counts against the size limit, oldest first, and goes past retention
/// by its file's age. A mask it is not under deletes it: it cannot be rewritten, and the marker
/// speaks for every record on disk.
fn a_segment_that_cannot_be_read_goes_by_the_limits_and_the_mask() {
    let dir = Dir::new();
    let (mut store, older) = beside_unreadable(&dir, unlimited(), T0, None);
    store.set_limits(Limits {
        max_bytes: store.catalog.load().bytes(),
        retention_us: 0,
    });
    store.tick(T0).unwrap();
    assert!(
        !older.exists(),
        "크기 한도를 넘겼는데 읽지 못한 세그먼트가 남았다"
    );
    assert_eq!(find(&store, &LogQuery::default()), newest_first(100..103));
    drop(store);

    let dir = Dir::new();
    let later = T0 + 2 * DAY_US;
    let limits = Limits {
        max_bytes: 1 << 30,
        retention_us: DAY_US,
    };
    let (mut store, older) = beside_unreadable(&dir, limits, later, None);
    store.tick(T0 + DAY_US / 2).unwrap();
    assert!(older.exists(), "보존 기간 안의 세그먼트를 지웠다");
    store.tick(later).unwrap();
    assert!(!older.exists(), "보존 기간이 지난 세그먼트가 남았다");
    assert_eq!(find(&store, &LogQuery::default()), newest_first(100..103));
    drop(store);

    let dir = Dir::new();
    let (mut store, older) = beside_unreadable(&dir, unlimited(), T0, Some(WIDE));
    store.mask_clients(NARROW).unwrap();
    assert!(older.exists(), "이미 마스킹된 세그먼트를 지웠다");
    let wider = AnonymizePrefixes { v4: 8, v6: 32 };
    store.mask_clients(wider).unwrap();
    assert!(
        !older.exists(),
        "다시 쓸 수 없는 세그먼트를 마스킹하지 않은 채 두었다"
    );
    assert_eq!(store.masked, Some(wider));
}

#[test]
/// Over the size limit the oldest segment goes first, whether it can be read or not.
fn the_oldest_goes_first_whether_it_can_be_read_or_not() {
    let dir = Dir::new();
    let mut store = open(&dir, unlimited());
    store
        .append(1, &batch(1, 3, T0), 3, None, T0)
        .expect("쓰기가 실패했다");
    store.rotate().unwrap();
    store
        .append(100, &batch(100, 3, T0), 3, None, T0)
        .expect("쓰기가 실패했다");
    drop(store);
    let unreadable = dir.0.join("0000000000000010.qlog");
    fs::write(&unreadable, [0x5Au8; 200]).unwrap();
    let (mut store, problems) = Store::open(&dir.0, unlimited()).unwrap();
    assert_eq!(problems.len(), 1, "{problems:?}");
    store.set_limits(Limits {
        max_bytes: store.catalog.load().bytes() + 199,
        retention_us: 0,
    });
    store.tick(T0).unwrap();
    assert!(unreadable.exists(), "더 오래된 세그먼트보다 먼저 지웠다");
    assert_eq!(find(&store, &LogQuery::default()), newest_first(100..103));
}

#[test]
/// A mask reaches a segment that cannot be read even when the store holds nothing else.
fn a_mask_reaches_a_segment_that_cannot_be_read_alone() {
    let dir = Dir::new();
    let mut store = open(&dir, unlimited());
    store
        .append(100, &batch(100, 3, T0), 3, None, T0)
        .expect("쓰기가 실패했다");
    store.clear(0, T0).unwrap();
    drop(store);
    let older = dir.0.join("0000000000000000.qlog");
    fs::write(&older, [0x5Au8; 200]).unwrap();
    let (mut store, problems) = Store::open(&dir.0, unlimited()).unwrap();
    assert_eq!(problems.len(), 1, "{problems:?}");
    store.mask_clients(WIDE).unwrap();
    assert!(
        !older.exists(),
        "읽지 못한 세그먼트만 남은 저장소가 마스킹하지 않고 마커만 올렸다"
    );
}

#[test]
fn one_store_holds_the_directory_until_it_closes() {
    let dir = Dir::new();
    let store = open(&dir, unlimited());
    let second = Store::open(&dir.0, unlimited()).map(drop);
    assert_eq!(
        second.map_err(|error| error.kind()),
        Err(io::ErrorKind::ResourceBusy),
        "열려 있는 디렉터리를 또 열었다"
    );
    drop(store);
    open(&dir, unlimited());
}

#[test]
fn leftovers_of_interrupted_work_are_removed() {
    let dir = Dir::new();
    let mut store = open(&dir, unlimited());
    append(&mut store, 10);
    drop(store);
    let tmp = dir.0.join("0000000000000000.qlog.tmp");
    let orphan = dir.0.join("00000000000000ff.qidx");
    let empty = dir.0.join("0000000000000100.qlog");
    let unrelated = dir.0.join("notes.tmp");
    for path in [&tmp, &orphan, &unrelated] {
        fs::write(path, b"x").unwrap();
    }
    fs::write(&empty, b"").unwrap();
    // A header that never reached the disk reads as zeros; it holds no record either.
    let zeroed = dir.0.join("0000000000000200.qlog");
    fs::write(&zeroed, [0u8; FILE_HEADER as usize]).unwrap();
    let store = open(&dir, unlimited());
    assert!(!tmp.exists() && !orphan.exists() && !empty.exists());
    assert!(
        !zeroed.exists(),
        "기록이 없는 최신 세그먼트 때문에 열지 못했다"
    );
    assert!(unrelated.exists(), "모르는 파일을 지웠다");
    assert_eq!(find(&store, &LogQuery::default()), newest_first(0..10));
}

#[test]
fn a_segment_that_cannot_be_created_leaves_no_file_behind() {
    let dir = Dir::new();
    let mut store = open(&dir, unlimited());
    let (data, index) = segment_paths(&dir.0, 0, "");
    fs::write(&index, b"x").unwrap();
    assert!(store.append(0, &batch(0, 1, T0), 1, None, T0).is_err());
    assert!(!data.exists(), "만들다 만 데이터 파일이 남았다");
    assert_eq!(fs::read(&index).unwrap(), b"x", "있던 파일을 건드렸다");
    append(&mut store, 3);
    assert_eq!(find(&store, &LogQuery::default()), newest_first(1..4));
}

#[test]
fn ids_that_go_back_are_refused() {
    let dir = Dir::new();
    let mut store = open(&dir, unlimited());
    append(&mut store, 10);
    let records = batch(5, 1, T0);
    assert!(store.append(5, &records, 1, None, T0).is_err());
    assert!(
        store.append(10, &records, 2, None, T0).is_err(),
        "개수가 틀린 묶음을 받았다"
    );
    assert_eq!(find(&store, &LogQuery::default()), newest_first(0..10));
}

/// Makes the files of the open segment refuse writes, the data file or the index.
fn refuse_writes(store: &mut Store, data: bool) {
    let files = store.current.as_mut().expect("열린 세그먼트가 없다");
    if data {
        files.data = File::open(&files.data_path).unwrap();
    } else {
        files.index = File::open(&files.index_path).unwrap();
    }
}

#[test]
/// A first write that fails leaves an empty segment, which neither stops ones expired after it from
/// going nor stays at a restart. The records it did not take are told.
fn an_empty_segment_does_not_keep_expired_ones() {
    let dir = Dir::new();
    let limits = Limits {
        max_bytes: 1 << 30,
        retention_us: DAY_US,
    };
    let mut store = open(&dir, limits);
    let (data, index) = segment_paths(&dir.0, 0, "");
    store.current = Some(SegmentFiles::create(data, index, 0, T0, None).unwrap());
    refuse_writes(&mut store, true);
    let unsaved = store
        .append(0, &batch(0, 10, T0), 10, None, T0)
        .unwrap_err();
    assert_eq!(unsaved.records, 10, "쓰지 못한 레코드 수가 틀렸다");
    append_at(&mut store, 100, T0 + DAY_US);
    append_at(&mut store, 100, T0 + 3 * DAY_US);
    store.tick(T0 + 3 * DAY_US).unwrap();
    assert_eq!(
        find(&store, &LogQuery::default()),
        newest_first(110..210),
        "빈 세그먼트 뒤의 기간이 지난 기록이 남았다"
    );
    assert_eq!(dir.files(".qlog").len(), 1);

    // One an earlier run left goes at the restart.
    let (data, index) = segment_paths(&dir.0, 5, "");
    drop(SegmentFiles::create(data.clone(), index, 5, T0, None).unwrap());
    drop(store);
    let store = open(&dir, limits);
    assert!(!data.exists(), "다시 열 때 빈 세그먼트를 남겼다");
    assert_eq!(find(&store, &LogQuery::default()), newest_first(110..210));
}

#[test]
/// A chunk in the data file whose index entry could not be written is read again from the data, so
/// it is not told as lost.
fn a_chunk_whose_index_failed_is_kept() {
    let dir = Dir::new();
    let mut store = open(&dir, unlimited());
    append(&mut store, 10);
    refuse_writes(&mut store, false);
    let unsaved = store
        .append(10, &batch(10, 3000, T0), 3000, None, T0)
        .unwrap_err();
    let kept = find(&store, &LogQuery::default()).len() as u64 - 10;
    assert!(kept > 0, "데이터에 쓴 청크까지 잃었다고 했다");
    assert_eq!(unsaved.records, 3000 - kept);
    drop(store);
    let store = open(&dir, unlimited());
    assert_eq!(find(&store, &LogQuery::default()).len() as u64, 10 + kept);
}

#[test]
/// A segment that could not be closed is synced by every sync, which fails until it is.
fn a_segment_that_failed_to_close_is_synced_again() {
    let dir = Dir::new();
    let mut store = open(&dir, unlimited());
    append(&mut store, 10);
    refuse_writes(&mut store, false);
    assert!(store.rotate().is_err());
    let data = dir.files(".qlog").remove(0);
    let aside = data.with_extension("aside");
    fs::rename(&data, &aside).unwrap();
    assert!(
        store.sync().is_err(),
        "닫지 못한 세그먼트를 동기화하지 않고 성공했다"
    );
    fs::rename(&aside, &data).unwrap();
    store.sync().unwrap();
    assert!(store.unsynced.is_empty());
}

#[test]
/// A mask that failed goes on from where it stopped, and leaves what was logged after it.
fn a_mask_that_failed_is_finished_later() {
    let dir = Dir::new();
    let mut store = open(&dir, unlimited());
    append_at(&mut store, 10, T0);
    append_at(&mut store, 10, T0 + 2 * DAY_US);
    let blocker = |id: u64| segment_paths(&dir.0, id, ".tmp").0;
    fs::create_dir(blocker(10)).unwrap();
    assert!(store.mask_clients(WIDE).is_err());
    assert!(
        find(&store, &host(5)).is_empty(),
        "되는 세그먼트까지 가리지 않았다"
    );
    assert_eq!(find(&store, &host(15)), vec![15]);
    assert_eq!(store.masked, None);

    // Unmasked again: what is logged now is not the mask's.
    append_at(&mut store, 1, T0 + 2 * DAY_US);
    store.rotate().unwrap();
    fs::remove_dir(blocker(10)).unwrap();
    // A rewrite of the segment already masked would fail now.
    fs::create_dir(blocker(0)).unwrap();
    store.finish_mask().unwrap();
    assert!(
        find(&store, &host(15)).is_empty(),
        "실패한 세그먼트를 다시 가리지 않았다"
    );
    assert_eq!(
        find(&store, &host(20)),
        vec![20],
        "마스킹 뒤에 쓴 기록을 가렸다"
    );
    let masked: Vec<_> = store.closed.iter().map(|segment| segment.masked).collect();
    assert_eq!(
        masked,
        [Some(WIDE), Some(WIDE), None],
        "세그먼트마다 가린 정도를 기억하지 않았다"
    );
    assert_eq!(store.masked, None);
    fs::remove_dir(blocker(0)).unwrap();
}
