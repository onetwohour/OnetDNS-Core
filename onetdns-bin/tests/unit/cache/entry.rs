use super::*;
use std::time::Duration;

use crate::cache::answer::age_records;
use crate::cache::testing::{address, query, rec, OLD};
use crate::cache::wire::WireEntryFactory;

#[cfg(target_pointer_width = "64")]
#[test]
fn cache_entry_fixed_overhead_stays_small() {
    use crate::cache::key::FlightKey;

    assert_eq!(
        std::mem::size_of::<Entry>(),
        16,
        "Entry가 커졌습니다. 새 필드를 넣기 전에 기존 필드를 좁힐 수 있는지 확인하십시오"
    );
    assert_eq!(
        std::mem::size_of::<FlightKey>(),
        16,
        "불변 캐시 키가 Vec 크기로 넓어졌습니다"
    );
    assert_eq!(
        std::mem::size_of::<StructuredEntry>(),
        64,
        "구조화 캐시 payload가 불변 answers의 16B owner보다 넓어졌습니다"
    );
}

#[test]
fn a_wire_entry_keeps_the_ttls_it_came_with() {
    let answer = address(&query("kept.example"), 300, OLD).try_encode();
    let wire =
        WireEntryFactory::new(0, 86_400).prepare(&answer.unwrap(), 0, &[], Uptime::now(), 300);
    let [answers, ..] = Entry::Wire(wire.unwrap()).stored_sections().unwrap();
    assert_eq!(answers[0].ttl, 300);
}

#[test]
#[ignore = "microbenchmark: run with --release -- --ignored --nocapture"]
fn bench_structured_entry_hit() {
    struct LegacyStructuredEntry {
        answers: Vec<Record>,
        authorities: Box<[Record]>,
        additionals: Box<[Record]>,
        inserted: Uptime,
        lifetime_secs: u32,
    }

    fn legacy_hit(entry: &Arc<LegacyStructuredEntry>, now: Uptime) -> usize {
        let entry = Arc::clone(std::hint::black_box(entry));
        let elapsed = now.saturating_duration_since(entry.inserted).as_secs();
        if elapsed >= u64::from(entry.lifetime_secs) {
            return 0;
        }
        let mut answers = entry.answers.clone();
        let mut authorities = entry.authorities.to_vec();
        let mut additionals = entry.additionals.to_vec();
        age_records(&mut answers, elapsed);
        age_records(&mut authorities, elapsed);
        age_records(&mut additionals, elapsed);
        std::hint::black_box(
            answers.len() + authorities.len() + additionals.len() + answers[0].ttl as usize,
        )
    }

    fn packed_hit(entry: &Arc<StructuredEntry>, now: Uptime) -> usize {
        let entry = Arc::clone(std::hint::black_box(entry));
        let elapsed = entry.elapsed_secs(now);
        if elapsed >= entry.lifetime_secs {
            return 0;
        }
        let mut answers = entry.answers.to_vec();
        let mut authorities = entry.authorities.to_vec();
        let mut additionals = entry.additionals.to_vec();
        age_records(&mut answers, u64::from(elapsed));
        age_records(&mut authorities, u64::from(elapsed));
        age_records(&mut additionals, u64::from(elapsed));
        std::hint::black_box(
            answers.len() + authorities.len() + additionals.len() + answers[0].ttl as usize,
        )
    }

    fn measure(mut hit: impl FnMut() -> usize, iterations: usize) -> (f64, usize) {
        let started = std::time::Instant::now();
        let mut sink = 0usize;
        for _ in 0..iterations {
            sink = sink.wrapping_add(hit());
        }
        (
            started.elapsed().as_nanos() as f64 / iterations as f64,
            sink,
        )
    }

    let answer = rec("structured-bench.example", 300);
    let inserted = Uptime::now();
    let now = inserted + Duration::from_secs(10);
    let legacy = Arc::new(LegacyStructuredEntry {
        answers: vec![answer.clone()],
        authorities: Box::new([]),
        additionals: Box::new([]),
        inserted,
        lifetime_secs: 300,
    });
    let packed = Arc::new(StructuredEntry {
        answers: Box::new([answer]),
        authorities: Box::new([]),
        additionals: Box::new([]),
        inserted,
        lifetime_secs: 300,
        rcode: 0,
        authentic: false,
    });

    for _ in 0..10_000 {
        std::hint::black_box(legacy_hit(&legacy, now));
        std::hint::black_box(packed_hit(&packed, now));
    }
    const ITERATIONS: usize = 500_000;
    let (old_1, sink_1) = measure(|| legacy_hit(&legacy, now), ITERATIONS);
    let (new_1, sink_2) = measure(|| packed_hit(&packed, now), ITERATIONS);
    let (new_2, sink_3) = measure(|| packed_hit(&packed, now), ITERATIONS);
    let (old_2, sink_4) = measure(|| legacy_hit(&legacy, now), ITERATIONS);
    println!(
        "structured hit: old={old_1:.1}/{old_2:.1}ns packed={new_1:.1}/{new_2:.1}ns sink={}",
        sink_1 ^ sink_2 ^ sink_3 ^ sink_4
    );
}
