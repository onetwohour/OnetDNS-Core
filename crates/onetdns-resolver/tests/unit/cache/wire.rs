use super::*;

use onetdns_core::Uptime;
use onetdns_proto::{Edns, Message, Name, Writer, EDNS_CLIENT_SUBNET, EDNS_COOKIE};

use crate::cache::testing::{address, query, OLD};
use crate::cache::{CacheHandle, CacheLayer};
use crate::outcome::ResolveOutcome;

fn query_wire(name: &str, qtype: RecordType, edns: bool) -> Vec<u8> {
    let mut message = Message::query(0x1234, Name::from_str(name).unwrap(), qtype);
    if edns {
        message.edns = Some(Edns {
            udp_payload: 1232,
            ..Default::default()
        });
    }
    message.try_encode().unwrap()
}

#[test]
fn scan_accepts_plain_and_edns_queries() {
    let plain = query_wire("host.example", RecordType::A, false);
    let [mut bare, mut optioned] = [(); 2].map(|()| KeyBuffer::default());
    let scanned = scan_query(&plain, &mut bare).expect("일반 질의 스캔");
    assert_eq!(scanned.qtype, RecordType::A);
    assert_eq!(scanned.id, [0x12, 0x34]);

    let edns = query_wire("host.example", RecordType::A, true);
    let scanned_edns = scan_query(&edns, &mut optioned).expect("EDNS 질의 스캔");
    assert_eq!(
        scanned.key, scanned_edns.key,
        "OPT는 내보낼 때 붙이므로 EDNS 유무는 키를 나누지 않습니다"
    );
}

#[test]
fn scan_normalizes_case_but_preserves_original_span() {
    let lower = query_wire("host.example", RecordType::A, false);
    let upper = query_wire("HOST.EXAMPLE", RecordType::A, false);
    let [mut of_lower, mut of_upper] = [(); 2].map(|()| KeyBuffer::default());
    let a = scan_query(&lower, &mut of_lower).unwrap();
    let b = scan_query(&upper, &mut of_upper).unwrap();
    assert_eq!(a.key, b.key, "케이스는 키에서 정규화");
    assert_ne!(a.name.wire, b.name.wire, "원본 케이스는 패치용으로 유지");

    // The type is `A` in ASCII.
    let https = query_wire("host.example", RecordType::HTTPS, false);
    let request = Message::parse(&https).unwrap();
    let key = crate::cache::RequestKey::from_request(&request).unwrap();
    let scanned = scan_query(&https, &mut of_lower).unwrap();
    assert_eq!(scanned.key, key.as_slice());
}

#[test]
fn scan_inline_key_boundary_falls_back_without_rejecting_dns() {
    for edns in [false, true] {
        let edge = query_wire(&"a".repeat(57), RecordType::A, edns);
        let mut key = KeyBuffer::default();
        let scanned = scan_query(&edge, &mut key).expect("64바이트 키");
        assert_eq!(
            scanned.key.len(),
            INLINE_REQUEST_KEY_CAPACITY,
            "EDNS {edns}"
        );

        let long = query_wire(&"a".repeat(58), RecordType::A, edns);
        assert!(Message::parse(&long).is_ok(), "정상 DNS 질의, EDNS {edns}");
        assert!(
            scan_query(&long, &mut key).is_none(),
            "인라인 상한을 넘으면 구조화 경로, EDNS {edns}"
        );
    }
}

fn with_options(options: &[(u16, &[u8])]) -> Vec<u8> {
    let mut message = Message::query(1, Name::from_str("x.test").unwrap(), RecordType::A);
    let held = &mut message.edns.get_or_insert_default().options;
    for (code, data) in options {
        assert!(held.push(*code, data));
    }
    message.try_encode().unwrap()
}

#[test]
fn an_option_kept_in_the_key_takes_room_in_it_and_the_others_take_none() {
    let subnet = [0, 1, 24, 0, 192, 0, 2];
    let cookie = [7; 40];
    let bare = with_options(&[]);
    let [mut of_bare, mut of_asked] = [(); 2].map(|()| KeyBuffer::default());
    let bare = scan_query(&bare, &mut of_bare).unwrap();
    let asked = with_options(&[
        (EDNS_COOKIE, &cookie),
        (EDNS_CLIENT_SUBNET, &subnet),
        (EDNS_COOKIE, &cookie),
    ]);
    let scanned = scan_query(&asked, &mut of_asked).unwrap();
    let encoded_subnet = [&[0, 8, 0, 7][..], &subnet].concat();
    assert_eq!(scanned.key, [bare.key, &encoded_subnet].concat());
    assert_eq!(scanned.canonical_name(), bare.canonical_name());

    let room = INLINE_REQUEST_KEY_CAPACITY - bare.key.len() - 4;
    let zeros = [0; INLINE_REQUEST_KEY_CAPACITY];
    let fullest = with_options(&[(EDNS_CLIENT_SUBNET, &zeros[..room])]);
    let fullest = scan_query(&fullest, &mut of_asked).unwrap();
    assert_eq!(fullest.key.len(), INLINE_REQUEST_KEY_CAPACITY);
    let over = with_options(&[(EDNS_CLIENT_SUBNET, &zeros[..room + 1])]);
    assert!(Message::parse(&over).is_ok());
    assert!(scan_query(&over, &mut of_asked).is_none());
}

#[test]
fn scan_rejects_multi_question_and_any() {
    let mut multi = query_wire("x.test", RecordType::A, false);
    multi.extend_from_within(HEADER_LEN..);
    multi[4..6].copy_from_slice(&2u16.to_be_bytes());
    let mut key = KeyBuffer::default();
    assert!(
        scan_query(&multi, &mut key).is_none(),
        "다중 질의는 슬로우패스"
    );

    let any = query_wire("x.test", RecordType(255), false);
    assert!(scan_query(&any, &mut key).is_none(), "ANY는 슬로우패스");
}

fn cached(request: &Message, vouched: bool) -> CacheHandle {
    let layer = CacheLayer::new(1024, 8, 0, 3600, 0, 3600);
    let cache = layer.handle().clone();
    let answer = ResolveOutcome::Response(address(request, 300, OLD));
    let kept = cache.keep(cache.epoch(), request, answer);
    if vouched {
        cache.vouch(&kept, 1);
    }
    cache
}

#[test]
#[ignore = "마이크로벤치: cargo test -p onetdns --release -- --ignored --nocapture"]
fn bench_wire_fast_path_hit() {
    use std::hint::black_box;
    use std::time::Instant;

    let request = query("www.example.com");
    let request_wire = request.try_encode().unwrap();
    let cache = cached(&request, true);
    let now = Uptime::now();
    let mut out = Writer::with_limit(1232);
    let hit = |out: &mut Writer| {
        let mut key = KeyBuffer::default();
        let scanned = scan_query(black_box(&request_wire), &mut key).unwrap();
        let hit = cache.wire_get(cache.hashed(scanned.key), 1, now).unwrap();
        hit.write(&scanned, true, out);
        black_box(&out.buf);
    };
    let iters = 3_000_000u32;
    let per_run = |run: &mut dyn FnMut()| {
        let started = Instant::now();
        for _ in 0..iters {
            run();
        }
        started.elapsed().as_nanos() as f64 / f64::from(iters)
    };
    per_run(&mut || hit(&mut out));
    let full = per_run(&mut || hit(&mut out));
    let scan = per_run(&mut || {
        let mut key = KeyBuffer::default();
        black_box(scan_query(black_box(&request_wire), &mut key).unwrap().key);
    });
    let scan_get = per_run(&mut || {
        let mut key = KeyBuffer::default();
        let scanned = scan_query(black_box(&request_wire), &mut key).unwrap();
        let hit = cache.wire_get(cache.hashed(scanned.key), 1, now).unwrap();
        black_box(hit.ede().len());
    });
    let clock = per_run(&mut || {
        black_box(onetdns_runtime::Now::read());
    });
    println!(
        "wire hit: full={full:.1}ns scan={scan:.1}ns get={:.1}ns emit={:.1}ns clock={clock:.1}ns ({:.1} Mops/s)",
        scan_get - scan,
        full - scan_get,
        1000.0 / full,
    );
}

#[test]
#[ignore = "마이크로벤치: cargo test -p onetdns --release -- --ignored --nocapture"]
fn bench_hits_on_one_name_from_many_threads() {
    use std::hint::black_box;
    use std::sync::Barrier;
    use std::time::Instant;

    fn run<H: FnMut(&mut Writer)>(label: &str, client: impl Fn() -> H + Sync) {
        const ITERS: u32 = 1_000_000;
        for threads in [1, 2, 4, 8, 16] {
            let barrier = Barrier::new(threads + 1);
            let started = std::thread::scope(|scope| {
                for _ in 0..threads {
                    scope.spawn(|| {
                        let mut hit = client();
                        let mut out = Writer::with_limit(1232);
                        barrier.wait();
                        for _ in 0..ITERS {
                            hit(&mut out);
                        }
                    });
                }
                barrier.wait();
                Instant::now()
            });
            let per_thread = started.elapsed().as_nanos() as f64 / f64::from(ITERS);
            println!(
                "{label}, {threads:>2} threads: {per_thread:.1}ns per hit in each thread, {:.1} Mhits/s",
                threads as f64 * 1000.0 / per_thread
            );
        }
    }

    let request = query("www.example.com");
    let request_wire = request.try_encode().unwrap();
    let (wire, structured) = (cached(&request, true), cached(&request, false));
    let now = Uptime::now();
    run("wire hit", || {
        |out: &mut Writer| {
            let mut key = KeyBuffer::default();
            let scanned = scan_query(black_box(&request_wire), &mut key).unwrap();
            let hit = wire.wire_get(wire.hashed(scanned.key), 1, now).unwrap();
            hit.write(&scanned, true, out);
            black_box(&out.buf);
        }
    });
    run("structured hit", || {
        let (request, structured) = (Message::parse(&request_wire).unwrap(), &structured);
        move |_: &mut Writer| {
            black_box(structured.stored_outcome(black_box(&request)).unwrap());
        }
    });
}

#[test]
fn scan_never_panics_on_malformed_bytes() {
    use onetdns_core::fuzz::{havoc, Rng};

    let query_seed = with_options(&[(EDNS_COOKIE, &[1; 8]), (EDNS_CLIENT_SUBNET, &[0, 1, 0, 0])]);
    let request = query("host.example");
    let response_seed = address(&request, 300, OLD).try_encode().unwrap();
    let mut rng = Rng::new(0x0BAD_F00D_1234_5678);
    for i in 0..20_000u32 {
        let packet = match i % 3 {
            0 => rng.rand_bytes(64),
            1 => havoc(&mut rng, &query_seed),
            _ => havoc(&mut rng, &response_seed),
        };
        let _ = scan_query(&packet, &mut KeyBuffer::default());
    }
}
