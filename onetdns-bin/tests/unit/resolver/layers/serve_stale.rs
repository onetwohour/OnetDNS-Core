use super::*;
use crate::resolver::layers::testing::*;
use std::net::Ipv4Addr;
use std::sync::atomic::{AtomicU32, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

use onetdns_core::poll::Poller;
use onetdns_core::{FilterVerdict, MutexExt};
use onetdns_proto::{ede_code, Edns, Message, Name, RData, Record, RecordType, ResponseCode};

use onetdns_runtime::LaneDisposition;

use crate::native::testing::{server_over, TestLane};
use crate::native::MAX_LARGE_QUERY_BYTES;
use crate::resolver::layers::answer_message;

impl ServeStaleLayer {
    fn store_answer(&self, request: &Message, key: StaleKey, answer: &Message) {
        let epoch = self.cache.epoch();
        Self::store_answer_shared(&self.store, self.keep, epoch, request, key, answer);
    }
}

fn key(request: &Message) -> FlightKey {
    FlightKey::from_request(request).unwrap()
}

fn stored(layer: &ServeStaleLayer) -> usize {
    layer.store.each().map(|store| store.len()).sum()
}

fn cache() -> CacheHandle {
    over(
        Mock::new(0, ResponseCode::ServFail.0),
        crate::cache::CacheLayer::new(1, 1, 0, 1, 0, 1),
    )
    .handle()
    .clone()
}

#[test]
fn a_cleared_cache_takes_the_stale_copies_with_it() {
    let below = over(
        Arc::new(FailAfterFirst {
            n: AtomicU32::new(0),
        }),
        crate::cache::CacheLayer::new(1024, 1, 0, 86_400, 0, 86_400),
    );
    let cache = below.handle().clone();
    let layer = stale_over(below, |ask| {
        ServeStaleLayer::new(
            ask,
            cache.clone(),
            Duration::from_secs(3600),
            1024,
            0,
            86_400,
            30,
            false,
            None,
            false,
        )
    });
    let request = query("cleared.test", RecordType::A);
    assert!(layer
        .resolve(&request)
        .is_some_and(|answer| !answer.answers.is_empty()));
    cache.clear();
    let after = layer.resolve(&request);
    assert!(
        after
            .as_ref()
            .is_none_or(|answer| answer.answers.is_empty()),
        "비운 캐시의 답을 serve-stale 이 냈습니다: {after:?}"
    );
}
use crate::native::backend::Resolver;

struct FailAfterFirst {
    n: AtomicU32,
}
impl Resolver for FailAfterFirst {
    fn resolve(&self, req: &Message) -> Option<Message> {
        let c = self.n.fetch_add(1, Ordering::SeqCst);
        if c == 0 {
            let q = req.questions.first().unwrap();
            let mut m = answer_message(req.header.id, q.name.clone(), q.qtype, vec![]);
            m.answers.push(Record::new(
                q.name.clone(),
                1,
                RData::A(Ipv4Addr::new(5, 6, 7, 8)),
            ));
            Some(m)
        } else {
            None
        }
    }
}

#[test]
fn serve_stale_on_failure() {
    let inner = Arc::new(FailAfterFirst {
        n: AtomicU32::new(0),
    });
    let layer = stale_over(inner, |ask| {
        ServeStaleLayer::new(
            ask,
            cache(),
            Duration::from_secs(3600),
            1024,
            0,
            86_400,
            30,
            false,
            None,
            false,
        )
    });

    let r1 = layer.resolve(&query("x.test", RecordType::A)).unwrap();
    assert_eq!(r1.answers.len(), 1);

    std::thread::sleep(Duration::from_millis(1100));

    let r2 = layer.resolve(&query("x.test", RecordType::A)).unwrap();
    assert_eq!(r2.answers.len(), 1);
    match &r2.answers[0].rdata {
        RData::A(ip) => assert_eq!(*ip, Ipv4Addr::new(5, 6, 7, 8)),
        _ => panic!("stale A 기대"),
    }
    assert_eq!(r2.answers[0].ttl, 30, "stale은 짧은 TTL");

    let opt = r2.opt().expect("stale 응답에 OPT");
    let (code, _) = Edns::from_record(opt).unwrap().ede().expect("EDE");
    assert_eq!(code, ede_code::STALE_ANSWER);
}

#[test]
fn a_stale_window_too_long_to_count_keeps_every_record() {
    let layer = stale_over(Mock::new(0, ResponseCode::ServFail.0), |ask| {
        ServeStaleLayer::new(
            ask,
            cache(),
            Duration::from_secs(u64::MAX),
            1,
            0,
            86_400,
            30,
            false,
            None,
            false,
        )
    });
    let request = query("x.test", RecordType::A);
    let name = request.questions[0].name.clone();
    let records = [(1, 1), (5, 2)].map(|(ttl, last)| {
        Record::new(name.clone(), ttl, RData::A(Ipv4Addr::new(192, 0, 2, last)))
    });
    let answer = answer_message(1, name, RecordType::A, records.to_vec());
    let entry =
        ServeStaleLayer::stale_entry(layer.keep, layer.cache.epoch(), &request, &answer).unwrap();
    let stale = layer.build_stale(&request, &entry, entry.fresh_until + Duration::from_secs(1));
    assert_eq!(
        stale.answers.len(),
        2,
        "TTL 이 긴 레코드가 오래된 답에서 빠졌습니다"
    );
}

#[test]
fn serve_stale_reply_ttl_is_never_zero() {
    let layer = stale_over(Mock::new(1, ResponseCode::ServFail.0), |ask| {
        ServeStaleLayer::new(
            ask,
            cache(),
            Duration::from_secs(60),
            16,
            0,
            86_400,
            0,
            false,
            None,
            false,
        )
    });
    let request = query("stale.example", RecordType::A);
    let entry = StaleEntry {
        response: Arc::new(answer_message(
            1,
            Name::from_str("stale.example").unwrap(),
            RecordType::A,
            vec![Record::new(
                Name::from_str("stale.example").unwrap(),
                300,
                RData::A(Ipv4Addr::new(192, 0, 2, 1)),
            )],
        )),
        inserted: Uptime::now(),
        fresh_until: Uptime::now(),
        stale_until: Uptime::now() + Duration::from_secs(60),
        original_ttl: Duration::from_secs(300),
        epoch: layer.cache.epoch(),
    };

    let response = layer.build_stale(&request, &entry, Uptime::now());
    assert_eq!(
        response.answers[0].ttl, 1,
        "0으로 설정해도 1 아래로는 내려가지 않습니다"
    );
}

#[test]
fn serve_stale_refresh_serves_stale_then_refreshes() {
    struct SlowAfterFirst {
        calls: AtomicU32,
    }
    impl Resolver for SlowAfterFirst {
        fn resolve(&self, req: &Message) -> Option<Message> {
            let c = self.calls.fetch_add(1, Ordering::SeqCst);
            if c > 0 {
                std::thread::sleep(Duration::from_millis(80));
            }
            let q = req.questions.first().unwrap();
            let mut m = answer_message(req.header.id, q.name.clone(), q.qtype, vec![]);
            m.answers.push(Record::new(
                q.name.clone(),
                1,
                RData::A(Ipv4Addr::new(7, 7, 7, 7)),
            ));
            Some(m)
        }
    }
    let inner = Arc::new(SlowAfterFirst {
        calls: AtomicU32::new(0),
    });
    let layer = stale_over(inner.clone(), |ask| {
        ServeStaleLayer::new(
            ask,
            cache(),
            Duration::from_secs(3600),
            1024,
            0,
            86_400,
            11,
            false,
            Some(Duration::from_millis(5)),
            false,
        )
    });

    let r1 = layer.resolve(&query("x.test", RecordType::A)).unwrap();
    assert!(r1.opt().is_none(), "첫 응답은 stale 아님");
    let c1 = inner.calls.load(Ordering::SeqCst);

    std::thread::sleep(Duration::from_millis(1100));

    let r2 = layer.resolve(&query("x.test", RecordType::A)).unwrap();
    assert_eq!(r2.answers[0].ttl, 11, "serve-stale reply TTL");
    let opt = r2.opt().expect("stale 응답 OPT");
    let (code, _) = Edns::from_record(opt).unwrap().ede().expect("EDE");
    assert_eq!(
        code,
        ede_code::STALE_ANSWER,
        "client_timeout 초과 시 즉시 stale 제공"
    );
    std::thread::sleep(Duration::from_millis(150));
    assert!(
        inner.calls.load(Ordering::SeqCst) > c1,
        "백그라운드 갱신이 inner 재호출"
    );
}

#[test]
fn stale_first_answers_without_waiting_for_upstream() {
    struct SlowAfterFirst {
        calls: AtomicU32,
    }
    impl Resolver for SlowAfterFirst {
        fn resolve(&self, req: &Message) -> Option<Message> {
            if self.calls.fetch_add(1, Ordering::SeqCst) > 0 {
                std::thread::sleep(Duration::from_millis(500));
            }
            let q = req.questions.first().unwrap();
            let mut m = answer_message(req.header.id, q.name.clone(), q.qtype, vec![]);
            m.answers.push(Record::new(
                q.name.clone(),
                1,
                RData::A(Ipv4Addr::new(7, 7, 7, 7)),
            ));
            Some(m)
        }
    }
    let inner = Arc::new(SlowAfterFirst {
        calls: AtomicU32::new(0),
    });
    let layer = stale_over(inner.clone(), |ask| {
        ServeStaleLayer::new(
            ask,
            cache(),
            Duration::from_secs(3600),
            1024,
            0,
            86_400,
            5,
            false,
            None,
            true,
        )
    });
    layer.resolve(&query("y.test", RecordType::A)).unwrap();
    std::thread::sleep(Duration::from_millis(1100));

    let started = Instant::now();
    let stale = layer.resolve(&query("y.test", RecordType::A)).unwrap();
    assert!(started.elapsed() < Duration::from_millis(300));
    assert_eq!(stale.answers[0].ttl, 5);
    std::thread::sleep(Duration::from_millis(700));
    assert_eq!(inner.calls.load(Ordering::SeqCst), 2);
}

#[test]
fn dropping_serve_stale_waits_for_active_refresh() {
    struct BlockingRefresh {
        entered: Mutex<Option<std::sync::mpsc::Sender<()>>>,
        release: Arc<(Mutex<bool>, Condvar)>,
    }
    impl Resolver for BlockingRefresh {
        fn resolve(&self, _req: &Message) -> Option<Message> {
            if let Some(entered) = self.entered.lock_recover().take() {
                let _ = entered.send(());
            }
            let (released, wake) = &*self.release;
            let mut released = released.lock_recover();
            while !*released {
                released = wake
                    .wait(released)
                    .unwrap_or_else(|error| error.into_inner());
            }
            None
        }
    }

    let (entered_tx, entered_rx) = std::sync::mpsc::channel();
    let release = Arc::new((Mutex::new(false), Condvar::new()));
    let layer = stale_over(
        Arc::new(BlockingRefresh {
            entered: Mutex::new(Some(entered_tx)),
            release: release.clone(),
        }),
        |ask| {
            ServeStaleLayer::new(
                ask,
                cache(),
                Duration::from_secs(60),
                8,
                0,
                86_400,
                30,
                false,
                None,
                false,
            )
        },
    );
    let request = query("drop-stale.test", RecordType::A);
    let key = key(&request);
    assert!(layer.spawn_refresh(&request, &key).is_some());
    entered_rx.recv_timeout(Duration::from_secs(1)).unwrap();

    let (dropped_tx, dropped_rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        drop(layer);
        let _ = dropped_tx.send(());
    });
    assert!(dropped_rx.recv_timeout(Duration::from_millis(50)).is_err());
    let (released, wake) = &*release;
    *released.lock_recover() = true;
    wake.notify_all();
    dropped_rx.recv_timeout(Duration::from_secs(1)).unwrap();
}

#[cfg(unix)]
#[test]
fn refreshes_run_at_once_up_to_the_thread_budget() {
    crate::testing::run_alone(
        "resolver::layers::serve_stale::tests::refreshes_fill_the_thread_budget",
    );
}

#[cfg(unix)]
#[test]
fn refreshes_fill_the_thread_budget() {
    struct Held {
        entered: AtomicU32,
        release: Arc<(Mutex<bool>, Condvar)>,
    }
    impl Resolver for Held {
        fn resolve(&self, _req: &Message) -> Option<Message> {
            self.entered.fetch_add(1, Ordering::SeqCst);
            let (released, wake) = &*self.release;
            let mut released = released.lock_recover();
            while !*released {
                released = wake
                    .wait(released)
                    .unwrap_or_else(|error| error.into_inner());
            }
            None
        }
    }
    /// So that a failed assertion does not leave the layer's drop waiting forever.
    struct Release(Arc<(Mutex<bool>, Condvar)>);
    impl Drop for Release {
        fn drop(&mut self) {
            let (released, wake) = &*self.0;
            *released.lock_recover() = true;
            wake.notify_all();
        }
    }
    if !crate::testing::in_child() {
        return;
    }
    crate::testing::lower_descriptor_limit();
    let budget = onetdns_core::workers::limit();
    assert!(budget > 0, "스레드 예산이 없습니다");
    let release = Arc::new((Mutex::new(false), Condvar::new()));
    let inner = Arc::new(Held {
        entered: AtomicU32::new(0),
        release: release.clone(),
    });
    let layer = stale_over(inner.clone(), |ask| {
        ServeStaleLayer::new(
            ask,
            cache(),
            Duration::from_secs(60),
            8,
            0,
            86_400,
            30,
            false,
            None,
            false,
        )
    });
    let _release = Release(release);
    for index in 0..=budget {
        let request = query(&format!("held-{index}.test"), RecordType::A);
        let key = key(&request);
        layer.spawn_refresh(&request, &key);
    }
    crate::testing::wait_until("예산만큼의 갱신이 함께 돌지 않았다", || {
        inner.entered.load(Ordering::SeqCst) as usize == budget
    });
    assert_eq!(
        layer.refreshing.in_flight(),
        budget,
        "스레드가 없어 시작하지 못한 갱신이 진행 중으로 남았다"
    );
}

#[test]
fn serve_stale_store_honors_capacity_and_keeps_used_entries() {
    let layer = stale_over(Mock::new(1, ResponseCode::NoError.0), |ask| {
        ServeStaleLayer::new(
            ask,
            cache(),
            Duration::from_secs(3600),
            2,
            0,
            86_400,
            30,
            false,
            None,
            false,
        )
    });
    let a = query("a.test", RecordType::A);
    let b = query("b.test", RecordType::A);
    let c = query("c.test", RecordType::A);
    let a_key = key(&a);
    let b_key = key(&b);
    let c_key = key(&c);

    layer.resolve(&a).unwrap();
    layer.resolve(&b).unwrap();
    layer.resolve(&a).unwrap();
    layer.resolve(&c).unwrap();

    assert!(layer.cached(a_key.as_slice()).is_some());
    assert!(
        layer.cached(b_key.as_slice()).is_none(),
        "다시 쓰이지 않은 b가 밀려나야 합니다"
    );
    assert!(layer.cached(c_key.as_slice()).is_some());
    assert_eq!(stored(&layer), 2);
}

#[test]
fn serve_stale_store_charges_what_answers_hold() {
    const RECORDS: u32 = 40;
    let cap = 64;
    let layer = stale_over(Mock::new(1, ResponseCode::NoError.0), |ask| {
        ServeStaleLayer::new(
            ask,
            cache(),
            Duration::from_secs(3600),
            cap,
            0,
            86_400,
            30,
            false,
            None,
            false,
        )
    });
    for index in 0..1_024u32 {
        let request = query(&format!("n{index}.test"), RecordType::A);
        let name = request.questions[0].name.clone();
        let records = (0..RECORDS)
            .map(|host| Record::new(name.clone(), 300, RData::A(Ipv4Addr::from(host))))
            .collect();
        let answer = answer_message(request.header.id, name, RecordType::A, records);
        layer.store_answer(&request, key(&request), &answer);
    }
    let least = RECORDS as usize * std::mem::size_of::<Record>();
    let held = stored(&layer);
    assert!(held > 0, "예산 안에 드는 응답도 저장하지 않았습니다");
    assert!(
        held * least <= cap * crate::cache::ENTRY_ALLOWANCE,
        "무거운 응답이 예산을 넘게 남았습니다: {held}"
    );
}

#[test]
fn serve_stale_fresh_cache_honors_configured_ttl_bounds() {
    let layer = stale_over(Mock::new(1, ResponseCode::NoError.0), |ask| {
        ServeStaleLayer::new(
            ask,
            cache(),
            Duration::from_secs(3600),
            2,
            5,
            5,
            30,
            false,
            None,
            false,
        )
    });
    let request = query("bounded.example", RecordType::A);
    let key = key(&request);
    let answer = answer_message(
        1,
        Name::from_str("bounded.example").unwrap(),
        RecordType::A,
        vec![Record::new(
            Name::from_str("bounded.example").unwrap(),
            300,
            RData::A(Ipv4Addr::new(192, 0, 2, 1)),
        )],
    );

    layer.store_answer(&request, key.clone(), &answer);

    let mut store = layer.store.lock(key.as_slice());
    let entry = store.get(&key).expect("serve-stale 캐시 저장");
    assert_eq!(entry.original_ttl, Duration::from_secs(5));
    assert_eq!(entry.response.answers[0].ttl, 5);
    assert!(entry.fresh_until <= Uptime::now() + Duration::from_secs(5));
}

#[test]
fn serve_stale_fresh_window_is_capped_by_rrsig_expiration() {
    let layer = stale_over(Mock::new(1, ResponseCode::NoError.0), |ask| {
        ServeStaleLayer::new(
            ask,
            cache(),
            Duration::from_secs(3600),
            2,
            0,
            86_400,
            30,
            false,
            None,
            false,
        )
    });
    let request = query("signed.example", RecordType::A);
    let key = key(&request);
    let answer = Record::new(
        Name::from_str("signed.example").unwrap(),
        3600,
        RData::A(Ipv4Addr::new(192, 0, 2, 10)),
    );
    let mut response = answer_message(1, answer.name.clone(), RecordType::A, vec![answer]);
    response.header.authentic_data = true;

    layer.store_answer(&request, key.clone(), &response);
    assert!(
        stored(&layer) == 0,
        "RRSIG 없는 AD 응답은 stale/fresh 캐시에 넣지 않음"
    );

    let signature = rrsig_record_with_lifetime(&response.answers[0], 5);
    response.answers.push(signature);
    layer.store_answer(&request, key.clone(), &response);
    let entry = layer.cached(key.as_slice()).expect("서명 응답 저장");
    assert!(entry.original_ttl <= Duration::from_secs(5));
    assert!(
        entry.response.answers.iter().all(|record| record.ttl <= 5),
        "캐시 레코드 TTL도 서명 수명 이하여야 함"
    );

    response.header.authentic_data = false;
    layer.store.lock(key.as_slice()).clear();
    layer.store_answer(&request, key.clone(), &response);
    let entry = layer.cached(key.as_slice()).expect("AD=0 서명 응답 저장");
    assert!(entry.original_ttl <= Duration::from_secs(5));
    assert!(
        entry.response.answers.iter().all(|record| record.ttl <= 5),
        "AD=0이어도 stale 캐시가 RRSIG 수명을 연장하면 안 됨"
    );
}

#[test]
fn serve_stale_rejects_unrelated_lame_answer() {
    struct UnrelatedAnswer {
        calls: AtomicU32,
    }
    impl Resolver for UnrelatedAnswer {
        fn resolve(&self, req: &Message) -> Option<Message> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            let q = req.questions.first()?;
            let mut response = answer_message(req.header.id, q.name.clone(), q.qtype, vec![]);
            response.answers.push(Record::new(
                Name::from_str("attacker.example").unwrap(),
                300,
                RData::A(Ipv4Addr::new(192, 0, 2, 1)),
            ));
            Some(response)
        }
    }

    let inner = Arc::new(UnrelatedAnswer {
        calls: AtomicU32::new(0),
    });
    let layer = stale_over(inner.clone(), |ask| {
        ServeStaleLayer::new(
            ask,
            cache(),
            Duration::from_secs(3600),
            16,
            0,
            86_400,
            30,
            false,
            None,
            false,
        )
    });
    let request = query("victim.example", RecordType::A);

    layer.resolve(&request).unwrap();
    layer.resolve(&request).unwrap();
    assert_eq!(inner.calls.load(Ordering::SeqCst), 2);
    assert_eq!(stored(&layer), 0);
}

#[test]
fn serve_stale_fresh_hit_ages_and_expires_each_additional_rr() {
    struct ShortAdditional;
    impl Resolver for ShortAdditional {
        fn resolve(&self, req: &Message) -> Option<Message> {
            let q = req.questions.first()?;
            let mut response = answer_message(req.header.id, q.name.clone(), q.qtype, vec![]);
            response.answers.push(Record::new(
                q.name.clone(),
                100,
                RData::A(Ipv4Addr::new(192, 0, 2, 10)),
            ));
            response.additionals.push(Record::new(
                Name::from_str("ns.victim.example").unwrap(),
                5,
                RData::A(Ipv4Addr::new(192, 0, 2, 53)),
            ));
            Some(response)
        }
    }

    let layer = stale_over(Arc::new(ShortAdditional), |ask| {
        ServeStaleLayer::new(
            ask,
            cache(),
            Duration::from_secs(3600),
            16,
            0,
            86_400,
            30,
            false,
            None,
            false,
        )
    });
    let request = query("victim.example", RecordType::A);
    let key = key(&request);
    layer.resolve(&request).unwrap();

    layer
        .store
        .lock(key.as_slice())
        .get_mut(&key)
        .unwrap()
        .inserted = Uptime::now() - Duration::from_secs(2);
    let aged = layer.resolve(&request).unwrap();
    assert_eq!(aged.additionals[0].ttl, 3);
    assert!(aged.answers[0].ttl <= 98);

    layer
        .store
        .lock(key.as_slice())
        .get_mut(&key)
        .unwrap()
        .inserted = Uptime::now() - Duration::from_secs(6);
    let expired = layer.resolve(&request).unwrap();
    assert!(expired.additionals.is_empty());
    assert!(expired.answers[0].ttl <= 94);
}

#[test]
fn a_fresh_hit_at_the_end_of_its_ttl_keeps_its_answer() {
    let layer = stale_over(Mock::new(1, ResponseCode::NoError.0), |ask| {
        ServeStaleLayer::new(
            ask,
            cache(),
            Duration::from_secs(3600),
            16,
            0,
            86_400,
            30,
            false,
            None,
            false,
        )
    });
    let request = query("ending.example", RecordType::A);
    layer.resolve(&request).unwrap();
    let mut entry = layer.cached(key(&request).as_slice()).unwrap();
    entry.inserted = Uptime::now() - Duration::from_secs(1);
    entry.fresh_until = entry.inserted + entry.original_ttl;

    let found = entry.fresh_until - Duration::from_millis(1);
    let response = layer.build_fresh(&request, &entry, found);
    assert!(
        matches!(&response.answers[..], [a] if a.ttl == 1),
        "아직 유효하다고 본 답을 빈 NOERROR 로 내보냈습니다: {response:?}"
    );
}

#[test]
fn serve_stale_does_not_resurrect_expired_additional_records() {
    let layer = stale_over(Mock::new(1, ResponseCode::ServFail.0), |ask| {
        ServeStaleLayer::new(
            ask,
            cache(),
            Duration::from_secs(60),
            16,
            0,
            86_400,
            30,
            false,
            None,
            false,
        )
    });
    let request = query("victim.example", RecordType::A);
    let mut response = answer_message(
        request.header.id,
        request.questions[0].name.clone(),
        RecordType::A,
        vec![Record::new(
            request.questions[0].name.clone(),
            100,
            RData::A(Ipv4Addr::new(192, 0, 2, 10)),
        )],
    );
    response.additionals.push(Record::new(
        Name::from_str("ns.victim.example").unwrap(),
        1,
        RData::A(Ipv4Addr::new(192, 0, 2, 53)),
    ));
    let entry = StaleEntry {
        response: Arc::new(response),
        inserted: Uptime::now(),
        fresh_until: Uptime::now(),
        stale_until: Uptime::now() + Duration::from_secs(60),
        original_ttl: Duration::from_secs(100),
        epoch: layer.cache.epoch(),
    };

    let stale = layer.build_stale(&request, &entry, Uptime::now());
    assert_eq!(stale.answers[0].ttl, 30);
    assert!(
        !stale.additionals.iter().any(|record| {
            record.rtype == RecordType::A
                && record
                    .name
                    .eq_ignore_case(&Name::from_str("ns.victim.example").unwrap())
        }),
        "개별 TTL 1초와 stale 구간 60초를 모두 지난 glue는 되살리면 안 됩니다"
    );
}

#[test]
fn serve_stale_ttl_reset_preserves_per_record_ttl_offsets() {
    let layer = stale_over(Mock::new(1, ResponseCode::ServFail.0), |ask| {
        ServeStaleLayer::new(
            ask,
            cache(),
            Duration::from_secs(60),
            16,
            0,
            86_400,
            30,
            true,
            None,
            false,
        )
    });
    let request = query("reset.example", RecordType::A);
    let mut response = answer_message(
        request.header.id,
        request.questions[0].name.clone(),
        RecordType::A,
        vec![Record::new(
            request.questions[0].name.clone(),
            100,
            RData::A(Ipv4Addr::new(192, 0, 2, 10)),
        )],
    );
    response.additionals.push(Record::new(
        Name::from_str("ns.reset.example").unwrap(),
        1,
        RData::A(Ipv4Addr::new(192, 0, 2, 53)),
    ));
    let entry = StaleEntry {
        response: Arc::new(response),
        inserted: Uptime::now(),
        fresh_until: Uptime::now(),
        stale_until: Uptime::now() + Duration::from_secs(60),
        original_ttl: Duration::from_secs(100),
        epoch: layer.cache.epoch(),
    };

    let stale = layer.build_stale(&request, &entry, Uptime::now());
    assert_eq!(stale.answers.len(), 1, "재설정한 주 답의 stale 구간은 유지");
    assert!(
        !stale
            .additionals
            .iter()
            .any(|record| record.rtype == RecordType::A),
        "주 답보다 99초 짧은 glue까지 전역 창으로 되살리면 안 됩니다"
    );
}

#[test]
fn serve_stale_accepts_cname_chain_with_terminal_rrset() {
    struct AliasAnswer {
        calls: AtomicU32,
    }
    impl Resolver for AliasAnswer {
        fn resolve(&self, req: &Message) -> Option<Message> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            let q = req.questions.first()?;
            let target = Name::from_str("target.example").unwrap();
            let mut response = answer_message(req.header.id, q.name.clone(), q.qtype, vec![]);
            response.answers.push(Record::new(
                q.name.clone(),
                100,
                RData::Cname(target.clone()),
            ));
            response.answers.push(Record::new(
                target,
                100,
                RData::A(Ipv4Addr::new(192, 0, 2, 20)),
            ));
            Some(response)
        }
    }

    let inner = Arc::new(AliasAnswer {
        calls: AtomicU32::new(0),
    });
    let layer = stale_over(inner.clone(), |ask| {
        ServeStaleLayer::new(
            ask,
            cache(),
            Duration::from_secs(3600),
            16,
            0,
            86_400,
            30,
            false,
            None,
            false,
        )
    });
    let request = query("alias.example", RecordType::A);

    assert_eq!(layer.resolve(&request).unwrap().answers.len(), 2);
    assert_eq!(layer.resolve(&request).unwrap().answers.len(), 2);
    assert_eq!(inner.calls.load(Ordering::SeqCst), 1);
}

#[test]
fn oversized_semantic_key_bypasses_stale_state_without_dropping_query() {
    let inner = Mock::new(60, ResponseCode::NoError.0);
    let layer = stale_over(inner.clone(), |ask| {
        ServeStaleLayer::new(
            ask,
            cache(),
            Duration::from_secs(3600),
            16,
            0,
            86_400,
            30,
            false,
            None,
            false,
        )
    });
    let mut request = query("large.example", RecordType::A);
    let mut option = 65_001u16.to_be_bytes().to_vec();
    option.extend_from_slice(&(MAX_LARGE_QUERY_BYTES as u16).to_be_bytes());
    option.resize(4 + MAX_LARGE_QUERY_BYTES, 0);
    request.additionals.push(Record::new(
        Name::root(),
        0,
        RData::Unknown(RecordType::OPT.0, option),
    ));

    assert!(NormalizedRequestKey::from_request(&request).is_none());
    assert!(layer.resolve(&request).is_some());
    assert!(layer.resolve(&request).is_some());
    assert_eq!(inner.calls.load(Ordering::SeqCst), 2);
    assert_eq!(stored(&layer), 0);
}

#[test]
fn non_query_envelope_bypasses_semantic_state() {
    let inner = Mock::new(60, ResponseCode::NoError.0);
    let layer = stale_over(inner.clone(), |ask| {
        ServeStaleLayer::new(
            ask,
            cache(),
            Duration::from_secs(3600),
            16,
            0,
            86_400,
            30,
            false,
            None,
            false,
        )
    });
    let mut request = query("envelope.example", RecordType::A);
    request.authorities.push(soa_record("example"));

    assert!(NormalizedRequestKey::from_request(&request).is_none());
    assert!(layer.resolve(&request).is_some());
    assert!(layer.resolve(&request).is_some());
    assert_eq!(inner.calls.load(Ordering::SeqCst), 2);
    assert_eq!(stored(&layer), 0);
}

fn put_stale(layer: &ServeStaleLayer, request: &Message) {
    put_stale_for(layer, request, Duration::from_secs(60));
}

fn put_stale_for(layer: &ServeStaleLayer, request: &Message, window: Duration) {
    let name = request.questions[0].name.clone();
    let now = Uptime::now();
    let entry = StaleEntry {
        response: Arc::new(answer_message(
            1,
            name.clone(),
            RecordType::A,
            vec![Record::new(
                name,
                300,
                RData::A(Ipv4Addr::new(192, 0, 2, 1)),
            )],
        )),
        inserted: now,
        fresh_until: now,
        stale_until: now + window,
        original_ttl: Duration::from_secs(300),
        epoch: layer.cache.epoch(),
    };
    let bytes = key(request).as_slice().len() + entry.footprint();
    layer
        .store
        .lock(key(request).as_slice())
        .put_weighted(key(request), entry, bytes);
}

struct RemembersFailure;

impl Resolver for RemembersFailure {
    fn resolve(&self, req: &Message) -> Option<Message> {
        let q = req.questions.first().unwrap();
        let mut response = answer_message(req.header.id, q.name.clone(), q.qtype, vec![]);
        response.header.rcode = ResponseCode::ServFail.0;
        Some(response)
    }
}

#[test]
fn a_remembered_failure_gets_the_stale_answer_with_or_without_a_deadline() {
    for client_timeout in [None, Some(Duration::from_secs(5))] {
        let layer = stale_over(Arc::new(RemembersFailure), |ask| {
            ServeStaleLayer::new(
                ask,
                cache(),
                Duration::from_secs(3600),
                16,
                0,
                86_400,
                30,
                false,
                client_timeout,
                false,
            )
        });
        let request = query("failed.example", RecordType::A);
        put_stale(&layer, &request);

        let response = layer.resolve(&request).unwrap();
        assert!(
            matches!(&response.answers[..],
                [a] if a.rdata == RData::A(Ipv4Addr::new(192, 0, 2, 1))),
            "client_timeout={client_timeout:?}: 기억한 실패의 SERVFAIL 대신 오래된 답을 내야 합니다: \
             {response:?}"
        );
    }
}

struct Ruled;

impl Resolver for Ruled {
    fn resolve(&self, _req: &Message) -> Option<Message> {
        None
    }

    fn resolve_outcome(&self, req: &Message) -> ResolveOutcome {
        let q = req.questions.first().unwrap();
        let answer = Record::new(q.name.clone(), 300, RData::A(Ipv4Addr::new(192, 0, 2, 80)));
        let response = answer_message(req.header.id, q.name.clone(), q.qtype, vec![answer]);
        ResolveOutcome::NsRule(response, FilterVerdict::Drop)
    }
}

#[test]
fn an_answer_with_a_nameserver_rule_removes_the_stale_answer_and_is_not_kept() {
    for (client_timeout, stale_first) in [
        (None, false),
        (Some(Duration::from_secs(5)), false),
        (None, true),
    ] {
        let layer = stale_over(Arc::new(Ruled), |ask| {
            ServeStaleLayer::new(
                ask,
                cache(),
                Duration::from_secs(3600),
                16,
                0,
                86_400,
                30,
                false,
                client_timeout,
                stale_first,
            )
        });
        let request = query("ruled.example", RecordType::A);
        put_stale(&layer, &request);

        let outcome = layer.resolve_outcome(&request);
        let case = format!("client_timeout={client_timeout:?}, stale_first={stale_first}");
        if stale_first {
            assert!(matches!(outcome, ResolveOutcome::Response(_)), "{case}");
            let deadline = Instant::now() + Duration::from_secs(3);
            while stored(&layer) != 0 && Instant::now() < deadline {
                std::thread::sleep(Duration::from_millis(5));
            }
        } else {
            assert!(
                matches!(outcome, ResolveOutcome::NsRule(..)),
                "{case}: 규칙이 붙은 답은 오래된 답 대신 그대로 올라가야 합니다"
            );
        }
        assert_eq!(
            stored(&layer),
            0,
            "{case}: 규칙을 만난 이름의 오래된 답은 지우고 새 답도 두지 않아야 합니다"
        );
    }
}

struct Denies(u16);

impl Resolver for Denies {
    fn resolve(&self, req: &Message) -> Option<Message> {
        let q = req.questions.first().unwrap();
        let mut response = answer_message(req.header.id, q.name.clone(), q.qtype, vec![]);
        response.header.rcode = self.0;
        Some(response)
    }
}

#[test]
/// RFC 8767 counts a denial as an answer.
fn a_denial_removes_the_stale_answer_on_every_path() {
    for rcode in [ResponseCode::NXDomain.0, ResponseCode::NoError.0] {
        for (client_timeout, stale_first) in [
            (None, false),
            (Some(Duration::from_secs(5)), false),
            (None, true),
        ] {
            let layer = stale_over(Arc::new(Denies(rcode)), |ask| {
                ServeStaleLayer::new(
                    ask,
                    cache(),
                    Duration::from_secs(3600),
                    16,
                    0,
                    86_400,
                    30,
                    false,
                    client_timeout,
                    stale_first,
                )
            });
            let request = query("gone.example", RecordType::A);
            put_stale(&layer, &request);

            layer.resolve_outcome(&request);
            let deadline = Instant::now() + Duration::from_secs(3);
            while stored(&layer) != 0 && Instant::now() < deadline {
                std::thread::sleep(Duration::from_millis(5));
            }
            assert_eq!(
                stored(&layer),
                0,
                "rcode={rcode}, client_timeout={client_timeout:?}, stale_first={stale_first}: \
                 부정 응답을 받고도 오래된 답을 남겼습니다"
            );
        }
    }
}

struct AnswersAfter {
    delay: Duration,
    address: Option<Ipv4Addr>,
}

impl Resolver for AnswersAfter {
    fn resolve(&self, req: &Message) -> Option<Message> {
        std::thread::sleep(self.delay);
        let address = self.address?;
        let q = req.questions.first().unwrap();
        let record = Record::new(q.name.clone(), 300, RData::A(address));
        Some(answer_message(
            req.header.id,
            q.name.clone(),
            q.qtype,
            vec![record],
        ))
    }
}

#[test]
fn each_stale_answer_served_restarts_its_window() {
    for (client_timeout, stale_first) in [
        (None, false),
        (Some(Duration::from_secs(5)), false),
        (None, true),
    ] {
        let layer = stale_over(
            Arc::new(AnswersAfter {
                delay: Duration::ZERO,
                address: None,
            }),
            |ask| {
                ServeStaleLayer::new(
                    ask,
                    cache(),
                    Duration::from_secs(3600),
                    16,
                    0,
                    86_400,
                    30,
                    true,
                    client_timeout,
                    stale_first,
                )
            },
        );
        let request = query("asked.example", RecordType::A);
        put_stale_for(&layer, &request, Duration::from_millis(300));

        assert!(layer.resolve(&request).is_some());
        std::thread::sleep(Duration::from_millis(400));
        assert!(
            layer.resolve(&request).is_some(),
            "client_timeout={client_timeout:?}, stale_first={stale_first}: \
             만료된 답을 내주고도 허용 기간을 다시 시작하지 않았습니다"
        );
    }
}

#[test]
fn a_restarted_window_does_not_cut_a_newer_answer_short() {
    let layer = stale_over(Mock::new(200, ResponseCode::NoError.0), |ask| {
        ServeStaleLayer::new(
            ask,
            cache(),
            Duration::from_secs(60),
            16,
            0,
            86_400,
            30,
            true,
            None,
            false,
        )
    });
    let request = query("renewed.example", RecordType::A);
    let key = key(&request);
    layer.resolve(&request).unwrap();

    layer.extend_stale_if_configured(key.as_slice(), Uptime::now());
    let entry = layer
        .cached(key.as_slice())
        .expect("새 답이 담겨 있어야 합니다");
    assert!(
        entry.stale_until > entry.fresh_until,
        "새로 받은 답이 TTL 안에 지워집니다"
    );
}

#[test]
fn a_stale_answer_whose_window_closes_during_the_wait_is_not_served() {
    let fresh = Ipv4Addr::new(198, 51, 100, 7);
    for (delay, address) in [
        (Duration::from_millis(900), Some(fresh)),
        (Duration::from_millis(400), None),
    ] {
        let layer = stale_over(Arc::new(AnswersAfter { delay, address }), |ask| {
            ServeStaleLayer::new(
                ask,
                cache(),
                Duration::from_secs(3600),
                16,
                0,
                86_400,
                30,
                false,
                Some(Duration::from_millis(600)),
                false,
            )
        });
        let request = query("closing.example", RecordType::A);
        put_stale_for(&layer, &request, Duration::from_millis(300));

        let response = layer.resolve(&request);
        let answers = response
            .as_ref()
            .map(|response| response.answers.iter().map(|record| record.rdata.clone()));
        assert_eq!(
            answers.map(Iterator::collect::<Vec<_>>),
            address.map(|address| vec![RData::A(address)]),
            "상위가 {delay:?} 뒤에 답할 때: 기다리는 동안 창이 닫힌 오래된 답을 내보냈습니다: \
             {response:?}"
        );
    }
}

struct Counted<R>(R, Arc<AtomicUsize>);

impl<R: Resolver> Resolver for Counted<R> {
    fn resolve(&self, request: &Message) -> Option<Message> {
        self.1.fetch_add(1, Ordering::Relaxed);
        self.0.resolve(request)
    }
}

fn waiting(
    inner: impl Resolver + 'static,
    timeout: Duration,
    request: &Message,
) -> Over<ServeStaleLayer> {
    let layer = stale_over(Arc::new(inner), |ask| {
        ServeStaleLayer::new(
            ask,
            cache(),
            Duration::from_secs(3600),
            16,
            0,
            86_400,
            30,
            false,
            Some(timeout),
            false,
        )
    });
    put_stale(&layer, request);
    layer
}

#[test]
fn a_lane_gives_the_stale_answer_once_the_client_has_waited_long_enough() {
    let request = query("slow.example", RecordType::A);
    let patience = Duration::from_millis(200);
    let delay = Duration::from_millis(1500);
    let address = None;
    let server = server_over(
        "",
        waiting(AnswersAfter { delay, address }, patience, &request),
    );
    let poller = Poller::new().unwrap();
    let mut lane = TestLane::new(&server, &poller);
    let asked = Instant::now();
    assert_eq!(lane.submit(&request), LaneDisposition::Submitted);
    lane.finish();
    let took = asked.elapsed();
    assert_eq!(first_a(&lane.out.sent[0]), Ipv4Addr::new(192, 0, 2, 1));
    assert!((patience..delay).contains(&took), "{took:?}");
}

#[test]
fn queries_during_a_refresh_wait_for_its_answer() {
    let fresh = Ipv4Addr::new(198, 51, 100, 7);
    let mut request = query("popular.example", RecordType::A);
    let answers = AnswersAfter {
        delay: Duration::from_millis(300),
        address: Some(fresh),
    };
    let asks = Arc::default();
    let counted = Counted(answers, Arc::clone(&asks));
    let layer = waiting(counted, Duration::from_secs(5), &request);

    let answers: Vec<Message> = std::thread::scope(|scope| {
        let asked: Vec<_> = (1..=3)
            .map(|id| {
                request.header.id = id;
                let request = request.clone();
                let layer = &layer;
                let asked = scope.spawn(move || layer.resolve(&request).unwrap());
                std::thread::sleep(Duration::from_millis(50));
                asked
            })
            .collect();
        assert_eq!(
            layer.refreshing.in_flight(),
            1,
            "같은 이름을 두 번 갱신합니다"
        );
        asked
            .into_iter()
            .map(|asked| asked.join().unwrap())
            .collect()
    });
    for (id, answer) in (1..).zip(&answers) {
        assert_eq!(answer.header.id, id);
        assert_eq!(
            first_a(answer),
            fresh,
            "{id}번째 질의가 진행 중인 갱신을 기다리지 않고 만료된 답을 받았습니다"
        );
    }
    assert_eq!(
        asks.load(Ordering::Relaxed),
        1,
        "갱신한 답을 다시 물었습니다"
    );
}

#[test]
fn queries_after_a_refresh_proved_slow_do_not_wait_for_it_again() {
    let request = query("slow.example", RecordType::A);
    let layer = waiting(
        AnswersAfter {
            delay: Duration::from_millis(1500),
            address: None,
        },
        Duration::from_millis(400),
        &request,
    );

    let ask = || {
        let asked = Instant::now();
        let stale = first_a(&layer.resolve(&request).unwrap());
        assert_eq!(stale, Ipv4Addr::new(192, 0, 2, 1));
        asked.elapsed()
    };
    let first = ask();
    let second = ask();
    assert!(
        first >= Duration::from_millis(400),
        "대조군이 무효입니다: 첫 질의가 설정한 시간만큼 기다리지 않았습니다: {first:?}"
    );
    assert!(
        second < Duration::from_millis(200),
        "이미 늦은 갱신을 처음부터 다시 기다렸습니다: {second:?}"
    );
}

#[test]
fn an_answer_refreshed_ahead_replaces_the_stored_one() {
    let fresh = Ipv4Addr::new(198, 51, 100, 7);
    let renewed: Arc<dyn Resolver> = Arc::new(AnswersAfter {
        delay: Duration::ZERO,
        address: Some(fresh),
    });
    let gone: Arc<dyn Resolver> = Arc::new(Denies(ResponseCode::NXDomain.0));
    for (inner, kept) in [(renewed, Some(fresh)), (gone, None)] {
        let layer = stale_over(inner, |ask| {
            ServeStaleLayer::new(
                ask,
                cache(),
                Duration::from_secs(3600),
                16,
                0,
                86_400,
                30,
                false,
                None,
                true,
            )
        });
        let request = query("refreshed.example", RecordType::A);
        put_stale(&layer, &request);
        layer.refresh(&request);
        assert_eq!(
            layer
                .cached(key(&request).as_slice())
                .map(|entry| first_a(&entry.response)),
            kept,
            "미리 가져온 답이 만료된 이전 답을 바꾸지 않았습니다"
        );
    }
}
