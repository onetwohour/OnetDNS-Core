use super::*;
use std::time::{Duration, Instant};

use onetdns_core::{unix_now_ms, MutexExt, Transport};
use onetdns_proto::{Name, RecordType};

use crate::metrics::testing::{push_event, replayed, wait_collected};
use crate::metrics::{channel, Action, PersistOpts, Recorder, RecorderOpts};

impl QuerySubscription {
    pub(crate) fn next_id(&self) -> u64 {
        self.next_id
    }
}

#[test]
fn subscribe_receives_broadcast_events() {
    let (rec, stats) = channel(16, 100, 0, RecorderOpts::default(), PersistOpts::default());
    let mut subscription = stats.subscribe_after(None);

    rec.record(
        Transport::Do53Udp,
        Action::Blocked,
        "203.0.113.5".parse().unwrap(),
        Some(&Name::from_str("ads.example.com").unwrap()),
        Some(RecordType::A),
        true,
        true,
    );
    let (mut seen, by) = (0, Instant::now() + Duration::from_secs(2));
    stats.arrived.wait(&mut seen, by);
    let mut copied = CopiedRecords::default();
    let ev = subscription
        .read(&mut copied)
        .expect("구독이 닫혔다")
        .next()
        .expect("이벤트 수신");
    assert!(ev
        .name
        .as_ref()
        .map(Name::to_string)
        .is_some_and(|n| n.starts_with("ads.example.com")));
    assert_eq!(ev.action, "blocked");
    assert_eq!(ev.client.to_string(), "203.0.113.5");
}

#[test]
fn subscribe_after_replays_only_missing_events() {
    let (rec, stats) = channel(32, 100, 0, RecorderOpts::default(), PersistOpts::default());
    for name in ["one.example", "two.example", "three.example"] {
        rec.record(
            Transport::Do53Udp,
            Action::Resolved,
            "192.0.2.10".parse().unwrap(),
            Some(&Name::from_str(name).unwrap()),
            Some(RecordType::A),
            true,
            true,
        );
    }
    for _ in 0..100 {
        if stats.recent(10).len() == 3 {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(5));
    }
    let mut ordered = stats.recent(usize::MAX);
    ordered.reverse();
    assert_eq!(ordered.len(), 3);
    let mut subscription = stats.subscribe_after(Some(read(&ordered[0])));
    assert!(!subscription.replay_gap);
    let replay = replayed(&mut subscription);
    assert_eq!(replay.len(), 2);
    assert_eq!(replay[0].id, ordered[1].id);
    assert_eq!(replay[1].id, ordered[2].id);

    // Another record under the ID read, as a run that never stored it gives out again.
    let other = LastRead {
        ts_ms: ordered[0].ts_ms + 1,
        ..read(&ordered[0])
    };
    let mut subscription = stats.subscribe_after(Some(other));
    assert!(
        subscription.replay_gap,
        "같은 번호의 다른 기록을 읽은 기록으로 알았습니다"
    );
    assert_eq!(replayed(&mut subscription).len(), 3);
}

/// Where a client that read `event` last goes on from.
fn read(event: &QueryEvent) -> LastRead {
    LastRead {
        id: event.id,
        ts_ms: event.ts_ms,
    }
}

#[test]
fn subscribe_after_reports_retention_gap() {
    let (rec, stats) = channel(32, 2, 0, RecorderOpts::default(), PersistOpts::default());
    for _ in 0..4 {
        rec.record(
            Transport::Do53Udp,
            Action::Resolved,
            "192.0.2.11".parse().unwrap(),
            None,
            None,
            true,
            true,
        );
    }
    // The background thread processes records. Two recent records also happens when only the
    // first two or three were processed, and then the record after #1 is still there with no
    // gap, so wait for the last one.
    for _ in 0..100 {
        if stats.recent(1).first().is_some_and(|event| event.id == 4) {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(5));
    }
    let retained: Vec<u64> = stats.recent(10).iter().map(|event| event.id).collect();
    assert_eq!(retained, vec![4, 3], "기록 네 개가 다 처리되지 않았습니다");
    let mut subscription = stats.subscribe_after(None);

    assert!(!subscription.replay_gap);
    assert_eq!(replayed(&mut subscription).len(), 2);
    let mut subscription = stats.subscribe_after(Some(LastRead { id: 1, ts_ms: 0 }));
    assert!(subscription.replay_gap);
    let replay: Vec<u64> = replayed(&mut subscription)
        .iter()
        .map(|event| event.id)
        .collect();
    assert_eq!(replay, [3, 4], "남은 기록을 재생하지 않았다");
}

#[test]
fn subscribe_after_reports_internal_id_gap() {
    let (_rec, stats) = channel(8, 8, 0, RecorderOpts::default(), PersistOpts::default());
    let at = unix_now_ms();
    {
        let mut recent = stats.recent.lock_recover();
        push_event(
            &mut recent,
            QueryEvent {
                id: 10,
                ts_ms: at,
                client: "192.0.2.1".parse().expect("테스트용 주소"),
                name: Some(Name::from_str("one.example.").expect("테스트용 이름")),
                qtype: "A".into(),
                transport: "do53-udp",
                action: "resolved",
                rcode: "NOERROR".into(),
                reason: String::new(),
                stage: String::new(),
                detail: String::new(),
                answers: String::new(),
                upstream: String::new(),
                rule: String::new(),
                list: String::new(),
                latency_us: 0,
                flags: 0,
                client_id: String::new(),
                profile: None,
                response_size: 0,
                log: true,
                stat: true,
            },
        );
        push_event(
            &mut recent,
            QueryEvent {
                id: 12,
                ts_ms: unix_now_ms(),
                client: "192.0.2.1".parse().expect("테스트용 주소"),
                name: Some(Name::from_str("three.example.").expect("테스트용 이름")),
                qtype: "A".into(),
                transport: "do53-udp",
                action: "resolved",
                rcode: "NOERROR".into(),
                reason: String::new(),
                stage: String::new(),
                detail: String::new(),
                answers: String::new(),
                upstream: String::new(),
                rule: String::new(),
                list: String::new(),
                latency_us: 0,
                flags: 0,
                client_id: String::new(),
                profile: None,
                response_size: 0,
                log: true,
                stat: true,
            },
        );
    }
    let mut subscription = stats.subscribe_after(Some(LastRead { id: 10, ts_ms: at }));
    assert!(subscription.replay_gap);
    let replay = replayed(&mut subscription);
    assert_eq!(replay.len(), 1);
    assert_eq!(replay[0].id, 12);
}

#[test]
fn subscribe_after_reports_restart_gap_when_recent_is_empty() {
    let (_rec, stats) = channel(8, 8, 0, RecorderOpts::default(), PersistOpts::default());
    let mut subscription = stats.subscribe_after(Some(LastRead { id: 42, ts_ms: 0 }));
    assert!(subscription.replay_gap);
    assert!(replayed(&mut subscription).is_empty());
}

#[test]
/// IDs start over when the server restarts without a store.
fn an_id_from_another_run_replays_everything() {
    let (rec, stats) = channel(64, 100, 0, RecorderOpts::default(), PersistOpts::default());
    record_resolved(&rec, 3);
    wait_collected(&stats, 3);
    let mut subscription = stats.subscribe_after(Some(LastRead { id: 42, ts_ms: 0 }));
    assert!(subscription.replay_gap);
    assert_eq!(replayed(&mut subscription).len(), 3);
}

#[test]
/// Records it had not read left the ring, so the client must reconnect to learn of the gap.
fn a_subscriber_that_falls_behind_is_closed() {
    let (rec, stats) = channel(1024, 64, 0, RecorderOpts::default(), PersistOpts::default());
    let mut subscription = stats.subscribe_after(None);
    record_resolved(&rec, 300);
    wait_collected(&stats, 300);
    let mut copied = CopiedRecords::default();
    assert!(
        subscription.read(&mut copied).is_none(),
        "뒤처진 구독이 열려 있다"
    );
    assert!(subscription.read(&mut copied).is_none());
    assert_eq!(
        stats.metrics.dropped_stream_events.load(Ordering::Relaxed),
        1,
        "닫힌 구독을 한 번만 세야 한다"
    );
}

#[test]
/// Records dropped before subscribing leave a gap; the ones before it are still replayed. Records
/// dropped after subscribing close the subscription, as trimmed ones do.
fn only_records_dropped_while_subscribed_close_it() {
    let (rec, stats) = channel(64, 100, 0, RecorderOpts::default(), PersistOpts::default());
    record_resolved(&rec, 2);
    wait_collected(&stats, 2);
    stats.recent.lock_recover().skip_dropped(10);
    record_resolved(&rec, 2);
    wait_collected(&stats, 11);
    let mut subscription = stats.subscribe_after(None);
    let mut late = stats.subscribe_after(None);
    let replay: Vec<u64> = replayed(&mut subscription)
        .iter()
        .map(|event| event.id)
        .collect();
    assert_eq!(
        replay,
        [1, 2, 10, 11],
        "빈 구간 앞에 남은 기록을 건너뛰었다"
    );

    stats.recent.lock_recover().skip_dropped(20);
    assert!(
        late.read(&mut CopiedRecords::default()).is_none(),
        "구독 중에 버린 기록을 알리지 않았다"
    );
}

#[test]
/// What arrives after subscribing is not replayed, and replaying stops before it.
fn replay_ends_where_live_records_begin() {
    let (rec, stats) = channel(64, 100, 0, RecorderOpts::default(), PersistOpts::default());
    record_resolved(&rec, 3);
    wait_collected(&stats, 3);
    let mut subscription = stats.subscribe_after(None);
    record_resolved(&rec, 2);
    wait_collected(&stats, 5);
    let replay: Vec<u64> = replayed(&mut subscription)
        .iter()
        .map(|event| event.id)
        .collect();
    assert_eq!(replay, [1, 2, 3], "구독 뒤에 온 기록을 재생했다");
    let live: Vec<u64> = subscription
        .read(&mut CopiedRecords::default())
        .expect("구독이 닫혔다")
        .map(|event| event.id)
        .collect();
    assert_eq!(live, [4, 5]);
}

#[test]
/// One read never copies the whole ring.
fn a_long_replay_is_read_in_pieces() {
    let (rec, stats) = channel(64, 4096, 0, RecorderOpts::default(), PersistOpts::default());
    record_resolved(&rec, 2_000);
    wait_collected(&stats, 2_000);
    let mut subscription = stats.subscribe_after(None);
    let first = subscription
        .read(&mut CopiedRecords::default())
        .expect("구독이 닫혔다")
        .count();
    assert!(first > 0 && first < 2_000, "한 번에 {first}건을 읽었다");
    let rest = replayed(&mut subscription);
    assert!(
        rest.iter()
            .map(|event| event.id)
            .eq(first as u64 + 1..=2_000),
        "재생이 빠지거나 겹쳤다"
    );
}

fn record_resolved(recorder: &Recorder, count: usize) {
    let name = Name::from_str("a-fairly-long-name-for-record-size.example.com").unwrap();
    for _ in 0..count {
        recorder.record(
            Transport::Do53Udp,
            Action::Resolved,
            "198.51.100.4".parse().unwrap(),
            Some(&name),
            Some(RecordType::A),
            true,
            true,
        );
    }
}
