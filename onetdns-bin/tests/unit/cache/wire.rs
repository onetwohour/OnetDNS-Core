use super::*;
use crate::native::ResolveOutcome;
use onetdns_proto::{Edns, Message, Name, RData, Record, RecordType};
use std::sync::Arc;
use std::time::Duration;

#[test]
/// A larger fixed cost means fewer entries fit in the same memory.
fn wire_entry_fixed_overhead_stays_small() {
    assert_eq!(
        std::mem::size_of::<WireEntry>(),
        std::mem::size_of::<usize>(),
        "WireEntry owner는 캐시 맵의 값을 넓히지 않는 thin pointer여야 합니다"
    );
    #[cfg(target_pointer_width = "64")]
    assert_eq!(
        std::mem::size_of::<WireAllocation>(),
        32,
        "wire 단일 할당 header가 커졌습니다"
    );
    assert_eq!(
        wire_allocation_layout(62).unwrap().size(),
        std::mem::size_of::<WireAllocation>() + 62
    );
}

#[test]
/// An age keeps the TTL boundaries, never runs backwards, and past the clock's end counts as
/// expired.
fn entry_age_keeps_ttl_boundaries_and_fails_closed() {
    let request = Message::query(7, Name::from_str("age.example").unwrap(), RecordType::A);
    let inserted = Uptime::now();
    let entry = WireEntryFactory::new(0, 86_400)
        .prepare(&response_wire(&request, 300), 1, &[], inserted, u32::MAX)
        .unwrap();
    assert_eq!(
        entry.elapsed_secs(inserted + Duration::from_nanos(4_999_999_999)),
        4,
        "TTL 경계 직전에는 아직 다음 초로 넘어가면 안 됩니다"
    );
    assert_eq!(
        entry.elapsed_secs(inserted + Duration::from_secs(5)),
        5,
        "정확한 TTL 경계에서는 만료 초에 도달해야 합니다"
    );
    assert_eq!(
        entry.elapsed_secs(inserted - Duration::from_nanos(1)),
        0,
        "저장한 때보다 이른 시각을 넘겨도 수명을 늘리지 않습니다"
    );
    assert!(
        entry.is_expired_at(entry.elapsed_secs(inserted + Duration::MAX)),
        "시계 범위를 넘긴 시각에서는 캐시를 만료해야 합니다"
    );
}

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

fn response_wire(request: &Message, ttl: u32) -> Vec<u8> {
    let mut response = request.clone();
    response.header.response = true;
    response.header.recursion_available = true;
    response.answers.push(Record::new(
        request.questions[0].name.clone(),
        ttl,
        RData::A(std::net::Ipv4Addr::new(192, 0, 2, 7)),
    ));
    response.try_encode().unwrap()
}

#[test]
fn scan_accepts_plain_and_edns_queries() {
    let plain = query_wire("host.example", RecordType::A, false);
    let scanned = scan_query(&plain).expect("일반 질의 스캔");
    assert_eq!(scanned.qtype, RecordType::A.0);
    assert_eq!(scanned.id, [0x12, 0x34]);

    let edns = query_wire("host.example", RecordType::A, true);
    let scanned_edns = scan_query(&edns).expect("EDNS 질의 스캔");
    assert_ne!(
        scanned.key(),
        scanned_edns.key(),
        "EDNS 유무는 키를 구분한다"
    );
}

#[test]
fn scan_normalizes_case_but_preserves_original_span() {
    let lower = query_wire("host.example", RecordType::A, false);
    let upper = query_wire("HOST.EXAMPLE", RecordType::A, false);
    let a = scan_query(&lower).unwrap();
    let b = scan_query(&upper).unwrap();
    assert_eq!(a.key(), b.key(), "케이스는 키에서 정규화");
    assert_ne!(a.qname, b.qname, "원본 케이스는 패치용으로 유지");
}

#[test]
fn scan_inline_key_boundary_falls_back_without_rejecting_dns() {
    let plain_edge = "a".repeat(54);
    let plain_edge_wire = query_wire(&plain_edge, RecordType::A, false);
    let plain = scan_query(&plain_edge_wire).expect("64바이트 일반 키");
    assert_eq!(plain.key().len(), INLINE_KEY_CAPACITY);

    let plain_long_wire = query_wire(&"a".repeat(55), RecordType::A, false);
    assert!(Message::parse(&plain_long_wire).is_ok(), "정상 DNS 질의");
    assert!(
        scan_query(&plain_long_wire).is_none(),
        "인라인 상한을 넘으면 구조화 경로"
    );

    let edns_edge_wire = query_wire(&"a".repeat(48), RecordType::A, true);
    let edns = scan_query(&edns_edge_wire).expect("64바이트 EDNS 키");
    assert_eq!(edns.key().len(), INLINE_KEY_CAPACITY);

    let edns_long_wire = query_wire(&"a".repeat(49), RecordType::A, true);
    assert!(Message::parse(&edns_long_wire).is_ok(), "정상 EDNS 질의");
    assert!(
        scan_query(&edns_long_wire).is_none(),
        "EDNS 뒷부분까지 포함해 구조화 경로"
    );
}

#[test]
/// Accepting them would give one query another's answer.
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

#[test]
/// Accepting them would let this path serve a stored answer to a query the normal path resolves
/// without the cache.
fn scan_rejects_ra_and_extended_rcode() {
    let mut message = Message::query(1, Name::from_str("x.test").unwrap(), RecordType::A);
    message
        .additionals
        .push(Edns::default().try_to_record().unwrap());
    let packet = message.try_encode().unwrap();
    assert!(
        scan_query(&packet).is_some(),
        "대조군이 무효입니다: 평범한 EDNS 질의"
    );

    let mut with_ra = packet.clone();
    with_ra[3] |= 0x80;
    assert!(scan_query(&with_ra).is_none(), "RA 를 켠 질의를 받았습니다");

    // OPT is the query's last record. Its TTL follows the root name (1), type (2), and UDP size
    // (2), and the TTL's first byte is the upper 8 bits of RCODE.
    let ttl = packet.len() - (4 + 2);
    assert_eq!(
        &packet[ttl - 4..ttl - 2],
        &[0, 41],
        "대조군이 무효입니다: OPT 위치"
    );
    let mut with_extended_rcode = packet;
    with_extended_rcode[ttl] = 1;
    assert!(
        scan_query(&with_extended_rcode).is_none(),
        "확장 RCODE 가 0 이 아닌 질의를 받았습니다"
    );
}

#[test]
fn store_and_emit_patch_id_case_and_ttl() {
    let request = Message::query(7, Name::from_str("host.example").unwrap(), RecordType::A);
    let request_wire = request.try_encode().unwrap();
    let scanned = scan_query(&request_wire).unwrap();
    let wire = response_wire(&request, 300);

    let t0 = Uptime::now();
    let entry = WireEntryFactory::new(0, 86_400)
        .prepare(&wire, 1, b"answers", t0, u32::MAX)
        .expect("저장 가능한 wire 응답");
    assert_eq!(entry.log_answers(), b"answers");

    let request2 = Message::query(9, Name::from_str("HOST.EXAMPLE").unwrap(), RecordType::A);
    let request2_wire = request2.try_encode().unwrap();
    let scanned2 = scan_query(&request2_wire).unwrap();
    assert_eq!(scanned.key(), scanned2.key());

    let mut out = Writer::with_limit(1232);
    entry.emit_at_age(
        &scanned2,
        entry.elapsed_secs(t0 + Duration::from_secs(10)),
        &mut out,
    );
    let parsed = Message::parse(&out.buf).expect("패치된 응답 파싱");
    assert_eq!(parsed.header.id, 9);
    assert_eq!(parsed.answers.len(), 1);
    assert_eq!(parsed.answers[0].ttl, 290, "TTL은 경과 시간만큼 감소");
    assert_eq!(
        parsed.questions[0].name.to_ascii_lower(),
        "host.example",
        "응답 질의 이름은 요청 케이스 구간을 그대로 반영"
    );

    assert_eq!(&out.buf[12..12 + scanned2.qname.len()], scanned2.qname);
}

#[test]
/// One allocation is freed exactly once however threads share it.
fn wire_entry_clone_drop_keeps_single_allocation_alive_across_threads() {
    let request = Message::query(7, Name::from_str("clone.example").unwrap(), RecordType::A);
    let wire = response_wire(&request, 300);
    let entry = WireEntryFactory::new(0, 86_400)
        .prepare(&wire, 7, b"answers", Uptime::now(), u32::MAX)
        .unwrap();
    let survivor = entry.clone();
    assert!(WireEntry::ptr_eq(&entry, &survivor));
    drop(entry);
    assert_eq!(survivor.log_answers(), b"answers");

    std::thread::scope(|scope| {
        for _ in 0..8 {
            let owner = survivor.clone();
            scope.spawn(move || {
                for _ in 0..10_000 {
                    let clone = owner.clone();
                    assert!(WireEntry::ptr_eq(&owner, &clone));
                    assert!(clone.matches_filter(7));
                }
            });
        }
    });
    assert_eq!(survivor.log_answers(), b"answers");
}

#[test]
fn zero_max_ttl_disables_wire_storage() {
    let request = Message::query(7, Name::from_str("host.example").unwrap(), RecordType::A);
    let wire = response_wire(&request, 300);
    let now = Uptime::now();

    assert!(
        WireEntryFactory::new(0, 0)
            .prepare(&wire, 0, &[], now, u32::MAX)
            .is_none(),
        "max_ttl=0이면 wire 캐시를 사용하지 않아야 함"
    );
}

#[test]
fn wire_entry_caps_ttl_visible_to_clients() {
    let request = Message::query(7, Name::from_str("host.example").unwrap(), RecordType::A);
    let request_wire = request.try_encode().unwrap();
    let scanned = scan_query(&request_wire).unwrap();
    let wire = response_wire(&request, 300);
    let now = Uptime::now();
    let entry = WireEntryFactory::new(0, 5)
        .prepare(&wire, 0, &[], now, u32::MAX)
        .expect("wire 항목 생성");
    let mut output = Writer::with_limit(1232);

    entry.emit_at_age(&scanned, entry.elapsed_secs(now), &mut output);

    let response = Message::parse(&output.buf).unwrap();
    assert_eq!(response.answers[0].ttl, 5);
}

#[test]
/// Otherwise the two paths would give different answers.
fn structured_cache_lifetime_caps_shared_wire_entry() {
    let request = Message::query(7, Name::from_str("signed.example").unwrap(), RecordType::A);
    let request_wire = request.try_encode().unwrap();
    let scanned = scan_query(&request_wire).unwrap();
    let wire = response_wire(&request, 300);
    let now = Uptime::now();
    let entry = WireEntryFactory::new(0, 86_400)
        .prepare(&wire, 0, &[], now, 5)
        .expect("구조화 캐시 수명으로 제한된 wire 항목");

    let mut out = Writer::with_limit(1232);
    entry.emit_at_age(&scanned, entry.elapsed_secs(now), &mut out);
    assert_eq!(Message::parse(&out.buf).unwrap().answers[0].ttl, 5);
    entry.emit_at_age(
        &scanned,
        entry.elapsed_secs(now + Duration::from_secs(4)),
        &mut out,
    );
    assert_eq!(Message::parse(&out.buf).unwrap().answers[0].ttl, 1);

    assert!(
        entry.is_expired_at(entry.elapsed_secs(now + Duration::from_secs(5))),
        "wire TTL이 길어도 DNSSEC 등을 반영한 구조화 캐시 수명을 넘으면 안 됩니다"
    );
}

#[test]
fn expiry_and_filter_generation_invalidate() {
    let request = Message::query(3, Name::from_str("ttl.example").unwrap(), RecordType::A);
    let wire = response_wire(&request, 5);

    let t0 = Uptime::now();
    let entry = WireEntryFactory::new(0, 86_400)
        .prepare(&wire, 1, &[], t0, u32::MAX)
        .unwrap();
    assert!(entry.matches_filter(1));
    assert!(
        entry.is_expired_at(entry.elapsed_secs(t0 + Duration::from_secs(5))),
        "최소 TTL 경과 후 만료"
    );
}

#[test]
fn truncated_or_negative_responses_are_not_stored() {
    let request = Message::query(4, Name::from_str("neg.example").unwrap(), RecordType::A);

    let mut negative = request.clone();
    negative.header.response = true;
    negative.header.rcode = 3;
    let factory = WireEntryFactory::new(0, 86_400);
    let t0 = Uptime::now();
    assert!(
        factory
            .prepare(&negative.try_encode().unwrap(), 1, &[], t0, u32::MAX,)
            .is_none(),
        "NXDOMAIN은 저장 안 함"
    );

    let mut truncated = response_wire(&request, 300);
    truncated[2] |= 0x02;
    assert!(
        factory.prepare(&truncated, 1, &[], t0, u32::MAX).is_none(),
        "TC 응답은 저장 안 함"
    );

    let zero_ttl = response_wire(&request, 0);
    assert!(
        factory.prepare(&zero_ttl, 1, &[], t0, u32::MAX).is_none(),
        "TTL 0은 저장 안 함"
    );
}

#[test]
#[ignore = "마이크로벤치: cargo test -p onetdns --release -- --ignored --nocapture"]
fn bench_wire_fast_path_hit() {
    use std::time::Instant;

    let request = Message::query(
        0x1234,
        Name::from_str("www.example.com").unwrap(),
        RecordType::A,
    );
    let request_wire = request.try_encode().unwrap();
    let scanned = scan_query(&request_wire).unwrap();
    let response = response_wire(&request, 300);
    let now = Uptime::now();
    struct Noop;
    impl crate::native::Resolver for Noop {
        fn resolve(&self, _request: &Message) -> Option<Message> {
            None
        }
    }
    let cache_layer = crate::cache::CacheLayer::new(Arc::new(Noop), 1024, 8, 0, 3600, 0, 3600);
    let cache = cache_layer.handle();
    let mut stored = ResolveOutcome::Response(Message::parse(&response).unwrap());
    cache.lane_store(Some(cache.epoch()), &request, &mut stored);
    let candidate = cache.wire_candidate(scanned.key(), now).unwrap();
    let entry = WireEntryFactory::new(0, 3600)
        .prepare(&response, 1, b"answers", now, candidate.lifetime_secs())
        .unwrap();
    assert!(cache.promote_wire(cache.epoch(), scanned.key(), &candidate, entry));

    use std::hint::black_box;
    let mut out = Writer::with_limit(1232);
    let warmup = 100_000u128;
    for _ in 0..warmup {
        let s = scan_query(&request_wire).unwrap();
        if let Some(hit) = cache.wire_get(s.key(), 1, now) {
            hit.entry().emit_at_age(&s, hit.elapsed_secs(), &mut out);
        }
    }

    let iters = 3_000_000u128;
    let mut sink = 0u64;

    let t = Instant::now();
    for _ in 0..iters {
        let s = scan_query(black_box(&request_wire)).unwrap();
        if let Some(hit) = cache.wire_get(s.key(), 1, now) {
            hit.entry().emit_at_age(&s, hit.elapsed_secs(), &mut out);
            sink = sink.wrapping_add(out.buf.len() as u64);
        }
    }
    let full = t.elapsed().as_nanos() as f64 / iters as f64;

    let t = Instant::now();
    for _ in 0..iters {
        let s = scan_query(black_box(&request_wire)).unwrap();
        sink = sink.wrapping_add(black_box(s.key().len()) as u64);
    }
    let scan = t.elapsed().as_nanos() as f64 / iters as f64;

    let t = Instant::now();
    for _ in 0..iters {
        let s = scan_query(black_box(&request_wire)).unwrap();
        let hit = cache.wire_get(s.key(), 1, now).unwrap();
        sink = sink.wrapping_add(black_box(hit.entry().log_answers().len()) as u64);
    }
    let scan_get = t.elapsed().as_nanos() as f64 / iters as f64;

    // What a round of requests pays to read both clocks.
    let t = Instant::now();
    for _ in 0..iters {
        let read = black_box(onetdns_runtime::Now::read());
        sink = sink.wrapping_add(read.uptime.saturating_duration_since(now).as_nanos() as u64);
    }
    let clock = t.elapsed().as_nanos() as f64 / iters as f64;

    println!(
        "wire hit: full={full:.1}ns scan={scan:.1}ns get={:.1}ns emit={:.1}ns clock={clock:.1}ns ({:.1} Mops/s) sink={sink}",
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

    const ITERS: u32 = 1_000_000;
    let request = Message::query(
        0x1234,
        Name::from_str("www.example.com").unwrap(),
        RecordType::A,
    );
    let request_wire = request.try_encode().unwrap();
    let scanned = scan_query(&request_wire).unwrap();
    let response = response_wire(&request, 300);
    let stored = ResolveOutcome::Response(Message::parse(&response).unwrap());
    let now = Uptime::now();
    struct Noop;
    impl crate::native::Resolver for Noop {
        fn resolve(&self, _request: &Message) -> Option<Message> {
            None
        }
    }
    let layer = || crate::cache::CacheLayer::new(Arc::new(Noop), 1024, 8, 0, 3600, 0, 3600);
    let (wire_layer, structured_layer) = (layer(), layer());
    let (wire, structured) = (wire_layer.handle(), structured_layer.handle());
    for cache in [&wire, &structured] {
        cache.lane_store(Some(cache.epoch()), &request, &mut stored.clone());
    }
    let candidate = wire.wire_candidate(scanned.key(), now).unwrap();
    let entry = WireEntryFactory::new(0, 3600)
        .prepare(&response, 1, b"answers", now, candidate.lifetime_secs())
        .unwrap();
    assert!(wire.promote_wire(wire.epoch(), scanned.key(), &candidate, entry));

    let run = |label: &str, hit: &(dyn Fn(&mut Writer) + Sync)| {
        for threads in [1, 2, 4, 8, 16] {
            let barrier = Barrier::new(threads + 1);
            let started = std::thread::scope(|scope| {
                for _ in 0..threads {
                    let barrier = &barrier;
                    scope.spawn(move || {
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
    };
    run("wire hit", &|out| {
        let s = scan_query(black_box(&request_wire)).unwrap();
        let hit = wire.wire_get(s.key(), 1, now).unwrap();
        hit.entry().emit_at_age(&s, hit.elapsed_secs(), out);
        black_box(&out.buf);
    });
    run("structured hit", &|_| {
        black_box(structured.lane_answer(black_box(&request)).unwrap());
    });
}

#[test]
fn scan_and_store_never_panic_on_malformed_bytes() {
    use onetdns_core::fuzz::{havoc, Rng};

    let query_seed = query_wire("host.example", RecordType::A, true);
    let response_seed = {
        let req = Message::query(1, Name::from_str("host.example").unwrap(), RecordType::A);
        response_wire(&req, 300)
    };
    let factory = WireEntryFactory::new(0, 3600);
    let now = Uptime::now();
    let mut rng = Rng::new(0x0BAD_F00D_1234_5678);
    for i in 0..20_000u32 {
        let b = match i % 3 {
            0 => rng.rand_bytes(64),
            1 => havoc(&mut rng, &query_seed),
            _ => havoc(&mut rng, &response_seed),
        };
        if let Some(q) = scan_query(&b) {
            let _ = q.key();
        }
        let _ = factory.prepare(&b, 1, &[], now, u32::MAX);
    }
}
