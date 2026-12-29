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
mod tests {
    use super::*;

    const HOUR: GraphRange = GRAPH_RANGES[2];
    const DAY: GraphRange = GRAPH_RANGES[3];

    fn asked(total: u64) -> Totals {
        Totals {
            total,
            ..Totals::default()
        }
    }

    fn queries(history: &MetricHistory, range: GraphRange, now_sec: u64) -> Vec<u64> {
        let points = history.points(range, now_sec);
        points.iter().map(|point| point.queries).collect()
    }

    #[test]
    /// The sampler wakes as a second begins; the dashboard asks in the middle of one.
    fn what_a_second_counted_stays_in_that_second() {
        let mut history = MetricHistory::default();
        history.sample(asked(0), 1_000);
        history.sample(asked(3), 1_000);
        history.sample(asked(5), 1_001);
        history.sample(asked(6), 1_001);
        history.sample(asked(9), 1_002);
        let (seconds, minutes) = history.intervals();
        let counted = |intervals: &VecDeque<MetricBucket>| -> Vec<(u64, u64)> {
            intervals
                .iter()
                .map(|interval| (interval.end_sec, interval.queries))
                .collect()
        };
        assert_eq!(counted(seconds), [(1_000, 0), (1_001, 5), (1_002, 4)]);
        assert_eq!(counted(minutes), [(1_020, 9)]);
        let graph = queries(&history, GRAPH_RANGES[0], 1_002);
        assert_eq!(graph[graph.len() - 2..], [5, 4]);
    }

    #[test]
    /// The bins of every range meet the moment it starts, with one more before them, and no two
    /// carry the same time.
    fn a_graph_covers_its_range() {
        let mut history = MetricHistory::default();
        // Not on a minute, so that the last bin of the longer ranges is still filling.
        let start = 1_700_000_017;
        let now = start + WEEK.reach_secs() + 3_600;
        for now_sec in start..=now {
            history.sample(asked(now_sec - start), now_sec);
        }
        for range in GRAPH_RANGES {
            let points = history.points(range, now);
            let width_ms = range.bin_secs * 1_000;
            assert_eq!(points.len() as u64, range.secs / range.bin_secs + 2);
            assert!(points
                .windows(2)
                .all(|pair| pair[1].ts_ms == pair[0].ts_ms + width_ms));
            let oldest = points[1].ts_ms / 1_000;
            assert!(
                (now - range.secs - range.bin_secs..=now - range.secs).contains(&oldest),
                "{range:?}: {oldest} 은 범위의 시작 {} 을 담지 않습니다",
                now - range.secs
            );
            let (filling, whole) = points.split_last().unwrap();
            assert!(
                whole.iter().all(|point| point.queries == range.bin_secs),
                "{range:?}: 지난 구간은 모두 다 찬 구간이어야 합니다"
            );
            assert_eq!(
                filling.queries,
                now - filling.ts_ms / 1_000,
                "{range:?}: 마지막 구간은 그 시작부터 지금까지를 담아야 합니다"
            );
        }
    }

    #[test]
    fn history_points_keep_requested_long_range() {
        let mut history = MetricHistory::default();
        history.sample(Totals::default(), 10_000);
        history.sample(
            Totals {
                total: 120,
                blocked: 30,
                latency_sum_us: 600_000,
                latency_count: 20,
                ..Totals::default()
            },
            10_060,
        );
        let points = history.points(HOUR, 10_060);
        assert_eq!(
            points.iter().map(|point| point.queries).sum::<u64>(),
            120,
            "구간을 나눠도 질의 수의 합은 보존되어야 합니다"
        );
        let timed: Vec<f64> = points.iter().filter_map(|p| p.avg_latency_ms).collect();
        assert_eq!(timed, [30.0]);
    }

    #[test]
    /// A minute whose newest second is recent enough stays, and a graph as long as the retention
    /// is whole.
    fn retention_drops_only_what_is_wholly_too_old() {
        let recorded = |retention_secs, seconds: u64| {
            let mut history = MetricHistory {
                retention_secs,
                ..MetricHistory::default()
            };
            let start = 1_000_000_019;
            for now_sec in start..=start + seconds {
                history.sample(asked(now_sec - start), now_sec);
            }
            (history, start + seconds)
        };

        let (history, now) = recorded(60, 600);
        let (seconds, minutes) = history.intervals();
        assert!(seconds.front().unwrap().end_sec <= now - 60);
        assert!(seconds.front().unwrap().end_sec > now - 60 - 2);
        assert!(minutes.front().unwrap().end_sec > now - 60 - 2);
        assert!(minutes.front().unwrap().end_sec - 60 <= now - 60);

        let (history, now) = recorded(HOUR.secs, 3 * HOUR.secs);
        let graph = queries(&history, HOUR, now);
        assert!(
            graph[..graph.len() - 1].iter().all(|count| *count == 60),
            "보관 기간과 같은 길이의 그래프에 빈 구간이 있습니다: {graph:?}"
        );
        assert!(
            queries(&history, DAY, now).iter().sum::<u64>() < 2 * HOUR.secs,
            "보관 기간보다 오래된 기록이 남았습니다"
        );
    }

    #[test]
    /// The next process reads the history in one line, with the statistics line's limit, and keeps
    /// every interval of it.
    fn the_fullest_history_reads_back() {
        let mut history = MetricHistory {
            retention_secs: 30 * 24 * 60 * 60,
            ..MetricHistory::default()
        };
        let start = 1_000_000_000;
        // Ends past a minute, so that both ends of the per-minute range are partial. The second
        // sample of the last second starts the next one.
        let end = start + WEEK.reach_secs() + 100;
        for now in (start..=end).chain([end]) {
            history.sample(Totals::default(), now);
        }
        assert_eq!(history.seconds.len(), MAX_SECONDS);
        assert_eq!(history.minutes.len(), MAX_MINUTES);
        for intervals in [&mut history.seconds, &mut history.minutes] {
            let count = intervals.len() as u64;
            for (index, bucket) in (0..).zip(intervals.iter_mut()) {
                *bucket = MetricBucket {
                    end_sec: u64::MAX - count + index,
                    queries: u64::MAX,
                    blocked: u64::MAX,
                    latency_sum_us: u64::MAX,
                    latency_count: u64::MAX,
                    cache_hits: u64::MAX,
                    cache_lookups: u64::MAX,
                };
            }
        }
        let metrics = crate::metrics::Metrics::default();
        let stats = crate::persist::stats_json(metrics.snapshot(), &Default::default(), None);
        let state = crate::persist::encode_carried(
            &stats,
            None,
            None,
            1,
            &history.seconds,
            &history.minutes,
            usize::MAX,
        );
        let carried = crate::persist::decode_carried(&state)
            .expect("넘겨줄 기록을 다음 프로세스가 읽어야 합니다");
        assert_eq!(carried.seconds.len(), history.seconds.len());
        assert_eq!(carried.minutes.len(), history.minutes.len());
    }

    #[test]
    fn a_clock_moved_back_keeps_history_in_order() {
        let mut history = MetricHistory::default();
        let start = 1_000_000_000;
        for now in start..=start + 120 {
            history.sample(Totals::default(), now);
        }
        let back = start - 24 * 60 * 60;
        let end = back + 2 * 3_600;
        for now in back..=end {
            history.sample(Totals::default(), now);
        }
        let (seconds, minutes) = history.intervals();
        for intervals in [seconds, minutes] {
            assert!(
                intervals
                    .iter()
                    .zip(intervals.iter().skip(1))
                    .all(|(earlier, later)| earlier.end_sec < later.end_sec),
                "기록이 시간순이어야 합니다"
            );
            assert!(
                intervals.back().unwrap().end_sec <= end + 60,
                "되돌린 시계보다 뒤의 기록이 남았습니다"
            );
        }
    }

    #[test]
    /// What the dropped seconds counted leaves their minute too, whether the clock stays in the
    /// minute or goes back into it from the next.
    fn a_clock_moved_back_counts_alike_in_seconds_and_minutes() {
        for went_to in [40, 75] {
            let mut history = MetricHistory::default();
            let minute = 1_000_020;
            let mut total = 0;
            let mut count = |history: &mut MetricHistory, seconds: std::ops::Range<u64>, each| {
                for now_sec in seconds {
                    total += each;
                    history.sample(asked(total), minute + now_sec);
                }
            };
            count(&mut history, 0..went_to, 2);
            count(&mut history, 20..61, 1);
            let now = minute + 61;
            let in_minute = |range| -> u64 {
                let points = history.points(range, now);
                let minute_ms = minute * 1_000..(minute + 60) * 1_000;
                points
                    .iter()
                    .filter(|point| minute_ms.contains(&point.ts_ms))
                    .map(|point| point.queries)
                    .sum()
            };
            assert_eq!(
                in_minute(GRAPH_RANGES[0]),
                in_minute(HOUR),
                "{went_to}초까지 간 시계: 초별 합과 분별 질의 수가 달라졌습니다"
            );
        }
    }

    #[test]
    /// A predecessor that sampled twice in its last second hands over an interval ending a second
    /// ahead, which a sample here in that same second must keep.
    fn a_merged_interval_of_this_second_is_kept() {
        let mut theirs = MetricHistory::default();
        theirs.sample(asked(3), 1_000);
        theirs.sample(asked(5), 1_000);
        let (seconds, minutes) = theirs.intervals();
        let carried = (
            seconds.iter().copied().collect(),
            minutes.iter().copied().collect(),
        );
        let mut ours = MetricHistory::default();
        ours.sample(asked(1), 999);
        ours.merge(carried.0, carried.1, 1_000);
        ours.sample(asked(2), 1_000);
        for range in [GRAPH_RANGES[0], HOUR] {
            assert_eq!(
                queries(&ours, range, 1_001).iter().sum::<u64>(),
                7,
                "병합한 구간을 시계가 되돌아간 것으로 보고 버렸습니다"
            );
        }
    }

    #[test]
    fn history_bins_stay_on_the_clock_between_refreshes() {
        let mut history = MetricHistory::default();
        let mut total = 0;
        for sec in 100_000..=103_980 {
            total += sec % 7;
            history.sample(asked(total), sec);
        }
        let first = queries(&history, HOUR, 103_900);
        assert_eq!(
            first[..first.len() - 1],
            queries(&history, HOUR, 103_910)[..first.len() - 1],
            "다시 계산해도 지난 구간은 같은 값이어야 합니다"
        );
        assert_eq!(
            queries(&history, HOUR, 103_960)[..first.len() - 2],
            first[1..first.len() - 1],
            "다음 구간으로 넘어가면 한 칸씩 밀려야 합니다"
        );
    }
}
