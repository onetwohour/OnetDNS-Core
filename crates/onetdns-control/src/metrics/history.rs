//! Graph history: what was counted per second and per minute, sampled from the totals.

use std::collections::VecDeque;

use super::totals::{mean_ms, percent, Totals};

/// A range the dashboard graphs, in bins of one width. The width divides the range, and is whole
/// minutes when the bins come from the per-minute intervals.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GraphRange {
    pub secs: u64,
    pub bin_secs: u64,
}

const FIVE_MINUTES: GraphRange = GraphRange {
    secs: 5 * 60,
    bin_secs: 5,
};
const WEEK: GraphRange = GraphRange {
    secs: 7 * 24 * 60 * 60,
    bin_secs: 3 * 60 * 60,
};
const GRAPH_RANGES: [GraphRange; 5] = [
    GraphRange {
        secs: 60,
        bin_secs: 1,
    },
    FIVE_MINUTES,
    GraphRange {
        secs: 60 * 60,
        bin_secs: 60,
    },
    GraphRange {
        secs: 24 * 60 * 60,
        bin_secs: 30 * 60,
    },
    WEEK,
];

impl GraphRange {
    /// `None` for a range the dashboard does not offer.
    pub fn of(secs: u64) -> Option<Self> {
        GRAPH_RANGES.into_iter().find(|range| range.secs == secs)
    }

    /// The newest bin, as many before it as the range holds, and one more for the curve to slide
    /// in from.
    const fn bins(self) -> u64 {
        self.secs / self.bin_secs + 2
    }

    /// How far back those bins start at most.
    const fn reach_secs(self) -> u64 {
        self.bins() * self.bin_secs
    }
}

/// The most intervals each resolution keeps: what its longest graph draws, both ends included.
pub(crate) const MAX_SECONDS: usize = FIVE_MINUTES.reach_secs() as usize + 1;
pub(crate) const MAX_MINUTES: usize = (WEEK.reach_secs() / 60) as usize + 1;

/// What was counted in one second, or one minute.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct MetricBucket {
    /// The interval ends where this second begins.
    pub(crate) end_sec: u64,
    pub(crate) queries: u64,
    pub(crate) blocked: u64,
    pub(crate) latency_sum_us: u64,
    pub(crate) latency_count: u64,
    pub(crate) cache_hits: u64,
    pub(crate) cache_lookups: u64,
}

impl MetricBucket {
    fn new(end_sec: u64, counted: &Totals) -> Self {
        Self {
            end_sec,
            queries: counted.total,
            blocked: counted.blocked,
            latency_sum_us: counted.latency_sum_us,
            latency_count: counted.latency_count,
            cache_hits: counted.cache_hits,
            cache_lookups: counted.cache_lookups,
        }
    }

    /// Saturates instead of overflowing.
    fn add(&mut self, other: MetricBucket) {
        self.queries = self.queries.saturating_add(other.queries);
        self.blocked = self.blocked.saturating_add(other.blocked);
        self.latency_sum_us = self.latency_sum_us.saturating_add(other.latency_sum_us);
        self.latency_count = self.latency_count.saturating_add(other.latency_count);
        self.cache_hits = self.cache_hits.saturating_add(other.cache_hits);
        self.cache_lookups = self.cache_lookups.saturating_add(other.cache_lookups);
    }

    /// Takes back what `add` added, stopping at zero.
    fn sub(&mut self, other: MetricBucket) {
        self.queries = self.queries.saturating_sub(other.queries);
        self.blocked = self.blocked.saturating_sub(other.blocked);
        self.latency_sum_us = self.latency_sum_us.saturating_sub(other.latency_sum_us);
        self.latency_count = self.latency_count.saturating_sub(other.latency_count);
        self.cache_hits = self.cache_hits.saturating_sub(other.cache_hits);
        self.cache_lookups = self.cache_lookups.saturating_sub(other.cache_lookups);
    }
}

#[derive(Default)]
/// Second and minute resolutions are kept apart; storing a long range at one-second resolution
/// would grow memory with the range.
pub(super) struct MetricHistory {
    seconds: VecDeque<MetricBucket>,
    minutes: VecDeque<MetricBucket>,
    /// The totals of the last sample, and the second it was taken in. No interval ends later than
    /// the second after it, so an interval beyond means the clock went back.
    previous: Totals,
    previous_sec: u64,
    /// The longest range the graphs show; 0 is the longest they offer.
    pub(super) retention_secs: u64,
}

impl MetricHistory {
    /// Adds what the totals grew by since the last sample.
    pub(super) fn sample(&mut self, totals: Totals, now_sec: u64) {
        let counted = totals.since(self.previous);
        // The first sample of a second closes the one before it.
        let end_sec = if now_sec > self.previous_sec {
            now_sec
        } else {
            now_sec + 1
        };
        self.previous = totals;
        self.previous_sec = now_sec;
        let second = MetricBucket::new(end_sec, &counted);
        let minute = MetricBucket::new(end_sec.div_ceil(60) * 60, &counted);
        // The seconds a clock set back drops leave the minute that stays, so both resolutions
        // keep counting the same samples.
        let mut dropped = MetricBucket::default();
        append(&mut self.seconds, second, |gone| {
            if gone.end_sec <= minute.end_sec {
                dropped.add(gone);
            }
        });
        append(&mut self.minutes, minute, |_| {});
        if let Some(last) = self.minutes.back_mut() {
            last.sub(dropped);
        }
        self.trim(now_sec);
    }

    /// Adds another process's intervals to the ones here that end at the same time.
    pub(super) fn merge(
        &mut self,
        seconds: Vec<MetricBucket>,
        minutes: Vec<MetricBucket>,
        now_sec: u64,
    ) {
        merge_buckets(&mut self.seconds, seconds);
        merge_buckets(&mut self.minutes, minutes);
        // A process that sampled twice in its last second hands over an interval ending a second
        // ahead; the next sample here adds to it instead of taking it for a clock set back.
        if let Some(last) = self.seconds.back() {
            self.previous_sec = self.previous_sec.max(last.end_sec.saturating_sub(1));
        }
        self.trim(now_sec);
    }

    /// Per second, then per minute.
    pub(super) fn intervals(&self) -> (&VecDeque<MetricBucket>, &VecDeque<MetricBucket>) {
        (&self.seconds, &self.minutes)
    }

    /// Drops the intervals no graph draws. A graph as long as the retention is drawn whole, and an
    /// interval goes only when all of it is too old.
    fn trim(&mut self, now_sec: u64) {
        let retention_secs = match self.retention_secs {
            0 => WEEK.secs,
            secs => secs.clamp(GRAPH_RANGES[0].secs, WEEK.secs),
        };
        let kept = GRAPH_RANGES
            .iter()
            .filter(|range| range.secs <= retention_secs)
            .map(|range| range.reach_secs())
            .fold(retention_secs, u64::max);
        for (intervals, kept) in [
            (&mut self.seconds, kept.min(FIVE_MINUTES.reach_secs())),
            (&mut self.minutes, kept),
        ] {
            let oldest = now_sec.saturating_sub(kept);
            while intervals
                .front()
                .is_some_and(|interval| interval.end_sec <= oldest)
            {
                intervals.pop_front();
            }
        }
    }

    /// The bins of a graph that ends at `now_sec`, oldest first. The last one is the bin of the
    /// second before it, with all it has counted so far, seconds after `now_sec` included.
    pub(super) fn points(&self, range: GraphRange, now_sec: u64) -> Vec<MetricPoint> {
        let width = range.bin_secs;
        let intervals = if width < 60 {
            &self.seconds
        } else {
            &self.minutes
        };
        // Bins start on multiples of the width, so a later call changes only the last one.
        let last = now_sec.saturating_sub(1) / width;
        let first = last.saturating_sub(range.bins() - 1);
        let mut bins = vec![MetricBucket::default(); range.bins() as usize];
        let drawn = intervals.partition_point(|interval| interval.end_sec <= first * width);
        for interval in intervals.range(drawn..) {
            let bin = (interval.end_sec - 1) / width - first;
            if let Some(bin) = bins.get_mut(bin as usize) {
                bin.add(*interval);
            }
        }
        (first..)
            .zip(bins)
            .map(|(bin, sum)| MetricPoint {
                ts_ms: bin * width * 1_000,
                queries: sum.queries,
                blocked: sum.blocked,
                avg_latency_ms: mean_ms(sum.latency_sum_us, sum.latency_count),
                cache_hit_pct: percent(sum.cache_hits, sum.cache_lookups),
            })
            .collect()
    }
}

/// Adds to the interval that ends when `counted` does. A clock that moved back leaves intervals of
/// a time still to come; they go to `dropped`, as the intervals stay in order.
fn append(
    intervals: &mut VecDeque<MetricBucket>,
    counted: MetricBucket,
    mut dropped: impl FnMut(MetricBucket),
) {
    while let Some(last) = intervals
        .back()
        .copied()
        .filter(|last| last.end_sec > counted.end_sec)
    {
        intervals.pop_back();
        dropped(last);
    }
    match intervals.back_mut() {
        Some(last) if last.end_sec == counted.end_sec => last.add(counted),
        _ => intervals.push_back(counted),
    }
}

/// Both sides are ordered by end time; so is the result.
fn merge_buckets(into: &mut VecDeque<MetricBucket>, from: Vec<MetricBucket>) {
    let mut merged = VecDeque::with_capacity(into.len() + from.len());
    let mut ours = std::mem::take(into).into_iter().peekable();
    let mut theirs = from.into_iter().peekable();
    loop {
        let next = match (ours.peek(), theirs.peek()) {
            (Some(a), Some(b)) if a.end_sec == b.end_sec => {
                let mut bucket = ours.next().unwrap_or_default();
                bucket.add(theirs.next().unwrap_or_default());
                bucket
            }
            (Some(a), Some(b)) if a.end_sec < b.end_sec => ours.next().unwrap_or_default(),
            (Some(_), Some(_)) | (None, Some(_)) => theirs.next().unwrap_or_default(),
            (Some(_), None) => ours.next().unwrap_or_default(),
            (None, None) => break,
        };
        merged.push_back(next);
    }
    *into = merged;
}

/// A bin of a graph.
#[derive(Debug, Clone)]
pub struct MetricPoint {
    /// Where the bin starts.
    pub ts_ms: u64,
    /// A total for the bin, not a rate.
    pub queries: u64,
    pub blocked: u64,
    /// `None` when no query was timed.
    pub avg_latency_ms: Option<f64>,
    /// `None` when the cache was not asked.
    pub cache_hit_pct: Option<f64>,
}

#[cfg(test)]
#[path = "../../tests/unit/metrics/history.rs"]
mod tests;
