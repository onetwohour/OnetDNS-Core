//! What a cache slot holds: a parsed answer, or the answer already encoded.

use std::sync::Arc;

use onetdns_core::{FilterVerdict, Uptime};
use onetdns_proto::Record;

/// Sections are sized exactly; spare capacity would cost memory in every entry.
pub(super) struct StructuredEntry {
    pub(super) answers: Box<[Record]>,
    pub(super) authorities: Box<[Record]>,
    pub(super) additionals: Box<[Record]>,
    pub(super) inserted: Uptime,

    pub(super) lifetime_secs: u32,
    pub(super) rcode: u16,
    pub(super) authentic: bool,
}

/// An answer whose resolution met a name server an RPZ rule names, kept with the rule so the
/// response policy applies it to each client it applies to. The fast paths skip the response
/// policy, so they never take it.
pub(super) struct NsRuleEntry {
    pub(super) answer: StructuredEntry,
    pub(super) rule: FilterVerdict,
}

/// Marks a slot answered by a configured fixed address. Without it, promotion could not tell
/// another layer's answer apart and would turn it into a fixed-TTL entry.
pub(super) struct LocalWireMarker;

impl StructuredEntry {
    fn elapsed_secs(&self, now: Uptime) -> u32 {
        u32::try_from(now.saturating_duration_since(self.inserted).as_secs()).unwrap_or(u32::MAX)
    }

    fn is_expired_at(&self, elapsed_secs: u32) -> bool {
        elapsed_secs >= self.lifetime_secs
    }

    fn remaining_lifetime(&self, now: Uptime) -> Option<u32> {
        let elapsed = self.elapsed_secs(now);
        let remaining = self.lifetime_secs.saturating_sub(elapsed);
        (remaining > 0).then_some(remaining)
    }

    fn footprint(&self) -> usize {
        let records = [&self.answers, &self.authorities, &self.additionals]
            .into_iter()
            .flat_map(|section| section.iter());
        std::mem::size_of::<Self>() + records.map(Record::footprint).sum::<usize>()
    }
}

#[derive(Clone)]
pub(super) enum Entry {
    Structured(Arc<StructuredEntry>),

    NsRule(Arc<NsRuleEntry>),

    Wire(super::wire::WireEntry),

    /// Bytes whose TTLs never age.
    LocalWire(super::wire::WireEntry),

    /// A fixed address answered; not promoted yet.
    LocalWireMarker(Arc<LocalWireMarker>),
}

impl Entry {
    pub(super) fn elapsed_secs(&self, now: Uptime) -> u32 {
        match self {
            Self::Structured(entry) => entry.elapsed_secs(now),
            Self::NsRule(entry) => entry.answer.elapsed_secs(now),
            Self::Wire(entry) => entry.elapsed_secs(now),
            Self::LocalWire(_) => 0,
            Self::LocalWireMarker(_) => 0,
        }
    }

    pub(super) fn is_expired_at(&self, elapsed_secs: u32) -> bool {
        match self {
            Self::Structured(entry) => entry.is_expired_at(elapsed_secs),
            Self::NsRule(entry) => entry.answer.is_expired_at(elapsed_secs),
            Self::Wire(entry) => entry.is_expired_at(elapsed_secs),
            Self::LocalWire(_) => false,
            Self::LocalWireMarker(_) => false,
        }
    }

    pub(super) fn remaining_lifetime(&self, now: Uptime) -> Option<u32> {
        match self {
            Self::Structured(entry) => entry.remaining_lifetime(now),
            Self::NsRule(entry) => entry.answer.remaining_lifetime(now),
            Self::Wire(entry) => entry.remaining_lifetime(now),
            Self::LocalWire(_) => Some(u32::MAX),
            Self::LocalWireMarker(_) => Some(u32::MAX),
        }
    }

    /// Bytes the slot holds besides its key.
    pub(super) fn footprint(&self) -> usize {
        match self {
            Self::Structured(entry) => entry.footprint(),
            Self::NsRule(entry) => {
                std::mem::size_of::<FilterVerdict>()
                    + entry.rule.heap_bytes()
                    + entry.answer.footprint()
            }
            Self::Wire(wire) | Self::LocalWire(wire) => wire.footprint(),
            Self::LocalWireMarker(_) => std::mem::size_of::<LocalWireMarker>(),
        }
    }

    /// Checked right before promotion, so an entry replaced meanwhile is not overwritten.
    pub(super) fn same_allocation(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::Structured(left), Self::Structured(right)) => Arc::ptr_eq(left, right),
            (Self::NsRule(left), Self::NsRule(right)) => Arc::ptr_eq(left, right),
            (Self::Wire(left), Self::Wire(right)) => super::wire::WireEntry::ptr_eq(left, right),
            (Self::LocalWire(left), Self::LocalWire(right)) => {
                super::wire::WireEntry::ptr_eq(left, right)
            }
            (Self::LocalWireMarker(left), Self::LocalWireMarker(right)) => Arc::ptr_eq(left, right),
            _ => false,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    use crate::cache::answer::age_records;
    use crate::cache::testing::rec;

    #[cfg(target_pointer_width = "64")]
    #[test]
    /// A larger fixed cost means fewer entries fit in the same memory.
    fn cache_entry_fixed_overhead_stays_small() {
        use crate::cache::FlightKey;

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
    #[ignore = "microbenchmark: run with --release -- --ignored --nocapture"]
    fn bench_structured_entry_hit() {
        /// Layout with spare `Vec` capacity, for comparison.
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
            if entry.is_expired_at(elapsed) {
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
}
