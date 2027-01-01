use super::*;

use onetdns_core::Uptime;
use onetdns_proto::{Edns, Message, Name, Writer};

use crate::cache::testing::{address, query, OLD};
use crate::cache::{CacheHandle, CacheLayer};
use crate::outcome::ResolveOutcome;

fn query_wire(name: &str, qtype: RecordType, edns: bool) -> Vec<u8> {
    let mut message = Message::query(0x1234, Name::from_str(name).unwrap(), qtype);
    if edns {
        message.additionals.push(
            Edns {
                udp_payload: 1232,
                ..Default::default()
            }
            .try_to_record()
            .unwrap(),
        );
    }
    message.try_encode().unwrap()
}

#[test]
fn scan_accepts_plain_and_edns_queries() {
    let plain = query_wire("host.example", RecordType::A, false);
    let scanned = scan_query(&plain).expect("일반 질의 스캔");
    assert_eq!(scanned.qtype, RecordType::A.0);
    assert_eq!(scanned.id, [0x12, 0x34]);

    let edns = query_wire("host.example", RecordType::A, true);
    let scanned_edns = scan_query(&edns).expect("EDNS 질의 스캔");
    assert_eq!(
        scanned.key(),
        scanned_edns.key(),
        "OPT는 내보낼 때 붙이므로 EDNS 유무는 키를 나누지 않습니다"
    );
}

#[test]
fn an_opt_is_written_as_the_encoder_writes_it() {
    let request = query("opt.example");
    let reasons: [&[(u16, Vec<u8>)]; 2] = [&[], &[(15, vec![0, 3, b'x']), (15, vec![0, 7])]];
    for (glues, options) in reasons.into_iter().enumerate() {
        for dnssec_ok in [false, true] {
            let edns = Edns {
                udp_payload: 1232,
                dnssec_ok,
                options: options.to_vec(),
                ..Default::default()
            };
            let mut answer = address(&request, 300, OLD);
            let glue = answer.answers[0].clone();
            answer.additionals.extend(vec![glue; glues]);
            let mut wire = answer.try_encode().unwrap();
            answer.additionals.push(edns.try_to_record().unwrap());
            let encoded: Vec<u8> = options
                .iter()
                .flat_map(|(code, data)| {
                    let len = (data.len() as u16).to_be_bytes();
                    [&code.to_be_bytes()[..], &len, data].concat()
                })
                .collect();
            push_opt(&mut wire, 1232, dnssec_ok, &encoded);
            assert_eq!(wire, answer.try_encode().unwrap());
        }
    }
}

#[test]
fn scan_normalizes_case_but_preserves_original_span() {
    let lower = query_wire("host.example", RecordType::A, false);
    let upper = query_wire("HOST.EXAMPLE", RecordType::A, false);
    let a = scan_query(&lower).unwrap();
    let b = scan_query(&upper).unwrap();
    assert_eq!(a.key(), b.key(), "케이스는 키에서 정규화");
    assert_ne!(a.qname(), b.qname(), "원본 케이스는 패치용으로 유지");

    // The type is `A` in ASCII.
    let https = query_wire("host.example", RecordType::HTTPS, false);
    let request = Message::parse(&https).unwrap();
    let key = crate::cache::NormalizedRequestKey::from_request(&request).unwrap();
    assert_eq!(scan_query(&https).unwrap().key(), key.as_slice());
}

#[test]
fn scan_inline_key_boundary_falls_back_without_rejecting_dns() {
    for edns in [false, true] {
        let edge = query_wire(&"a".repeat(57), RecordType::A, edns);
        let scanned = scan_query(&edge).expect("64바이트 키");
        assert_eq!(
            scanned.key().len(),
            INLINE_REQUEST_KEY_CAPACITY,
            "EDNS {edns}"
        );

        let long = query_wire(&"a".repeat(58), RecordType::A, edns);
        assert!(Message::parse(&long).is_ok(), "정상 DNS 질의, EDNS {edns}");
        assert!(
            scan_query(&long).is_none(),
            "인라인 상한을 넘으면 구조화 경로, EDNS {edns}"
        );
    }
}

#[test]
fn scan_rejects_semantic_edns_and_multi_question() {
    let mut message = Message::query(1, Name::from_str("x.test").unwrap(), RecordType::A);
    let mut edns = Edns::default();
    edns.options.push((10, vec![1, 2, 3, 4, 5, 6, 7, 8]));
    message.additionals.push(edns.try_to_record().unwrap());
    assert!(
        scan_query(&message.try_encode().unwrap()).is_none(),
        "쿠키 옵션은 슬로우패스"
    );

    let mut multi = Message::query(2, Name::from_str("x.test").unwrap(), RecordType::A);
    multi.questions.push(multi.questions[0].clone());
    assert!(
        scan_query(&multi.try_encode().unwrap()).is_none(),
        "다중 질의는 슬로우패스"
    );

    let any = query_wire("x.test", RecordType(255), false);
    assert!(scan_query(&any).is_none(), "ANY는 슬로우패스");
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
        let scanned = scan_query(black_box(&request_wire)).unwrap();
        let hit = cache.wire_get(cache.hashed(scanned.key()), 1, now).unwrap();
        hit.write(&scanned, true, 1232, out);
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
        black_box(scan_query(black_box(&request_wire)).unwrap().key().len());
    });
    let scan_get = per_run(&mut || {
        let scanned = scan_query(black_box(&request_wire)).unwrap();
        let hit = cache.wire_get(cache.hashed(scanned.key()), 1, now).unwrap();
        black_box(hit.wire_len(None));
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
            let scanned = scan_query(black_box(&request_wire)).unwrap();
            let hit = wire.wire_get(wire.hashed(scanned.key()), 1, now).unwrap();
            hit.write(&scanned, true, 1232, out);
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

    let query_seed = query_wire("host.example", RecordType::A, true);
    let request = query("host.example");
    let response_seed = address(&request, 300, OLD).try_encode().unwrap();
    let mut rng = Rng::new(0x0BAD_F00D_1234_5678);
    for i in 0..20_000u32 {
        let packet = match i % 3 {
            0 => rng.rand_bytes(64),
            1 => havoc(&mut rng, &query_seed),
            _ => havoc(&mut rng, &response_seed),
        };
        if let Some(scanned) = scan_query(&packet) {
            let _ = scanned.key();
        }
    }
}
