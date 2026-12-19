//! Graph history: totals per second and per minute, sampled from the cumulative totals.

use std::collections::VecDeque;

/// The longest range a graph shows. Nothing reads older intervals, so none are kept: they would
/// only grow memory and the state handed to the next process.
pub(crate) const LONGEST_RANGE_SECS: u64 = 7 * 24 * 60 * 60;

/// The longest range per-second intervals serve; longer ranges read the per-minute ones.
const SECOND_RANGE_SECS: u64 = 60 * 60;

/// The most intervals each resolution keeps: one per second, or per minute, of its range, both
/// ends included.
pub(crate) const MAX_SECONDS: usize = SECOND_RANGE_SECS as usize + 1;
pub(crate) const MAX_MINUTES: usize = (LONGEST_RANGE_SECS / 60) as usize + 1;

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
/// Totals for one interval, the unit of history.
pub(crate) struct MetricBucket {
    /// End of the interval.
    pub(crate) ts_sec: u64,
    /// Seconds covered; per-second values divide by it.
    pub(crate) span_secs: u64,
    pub(crate) queries: u64,
    pub(crate) blocked: u64,
    pub(crate) latency_sum_us: u64,
    pub(crate) latency_count: u64,
    pub(crate) cache_hits: u64,
    pub(crate) cache_lookups: u64,
}

impl MetricBucket {
    /// Saturates instead of overflowing.
    fn add(&mut self, other: MetricBucket) {
        self.span_secs = self.span_secs.saturating_add(other.span_secs);
        self.queries = self.queries.saturating_add(other.queries);
        self.blocked = self.blocked.saturating_add(other.blocked);
        self.latency_sum_us = self.latency_sum_us.saturating_add(other.latency_sum_us);
        self.latency_count = self.latency_count.saturating_add(other.latency_count);
        self.cache_hits = self.cache_hits.saturating_add(other.cache_hits);
        self.cache_lookups = self.cache_lookups.saturating_add(other.cache_lookups);
    }
}

#[derive(Default)]
/// Second and minute resolutions are kept apart; storing a long range at one-second resolution
/// would grow memory with the range.
pub(super) struct MetricHistory {
    /// Recent intervals, one per second.
    seconds: VecDeque<MetricBucket>,
    /// Older intervals, one per minute.
    minutes: VecDeque<MetricBucket>,
    /// Totals at the previous sample; deltas are taken from it.
    previous: MetricBucket,
    previous_sample_sec: u64,
    pub(super) retention_secs: u64,
}

impl MetricHistory {
    /// Call right after loading saved stats; otherwise the first sample after a restart reads the
    /// whole total as that moment's increase.
    pub(super) fn reset_baseline(&mut self, counters: MetricBucket, now_sec: u64) {
        self.previous = counters;
        self.previous_sample_sec = now_sec;
        self.seconds.clear();
        self.minutes.clear();
    }

    /// The delta from the previous totals is this interval's value.
    pub(super) fn sample(&mut self, counters: MetricBucket, now_sec: u64) {
        let span_secs = now_sec.saturating_sub(self.previous_sample_sec).max(1);
        let delta = MetricBucket {
            ts_sec: now_sec,
            span_secs,
            queries: counters.queries.saturating_sub(self.previous.queries),
            blocked: counters.blocked.saturating_sub(self.previous.blocked),
            latency_sum_us: counters
                .latency_sum_us
                .saturating_sub(self.previous.latency_sum_us),
            latency_count: counters
                .latency_count
                .saturating_sub(self.previous.latency_count),
            cache_hits: counters.cache_hits.saturating_sub(self.previous.cache_hits),
            cache_lookups: counters
                .cache_lookups
                .saturating_sub(self.previous.cache_lookups),
        };
        self.previous = counters;
        self.previous_sample_sec = now_sec;
        // Before appending, so this interval never lands behind a later one.
        self.trim(now_sec);

        if let Some(last) = self
            .seconds
            .back_mut()
            .filter(|last| last.ts_sec == now_sec)
        {
            last.add(delta);
        } else {
            self.seconds.push_back(delta);
        }
        let minute_sec = now_sec / 60 * 60;
        let minute_delta = MetricBucket {
            ts_sec: minute_sec,
            ..delta
        };
        if let Some(last) = self
            .minutes
            .back_mut()
            .filter(|last| last.ts_sec == minute_sec)
        {
            last.add(minute_delta);
        } else {
            self.minutes.push_back(minute_delta);
        }
    }

    /// Adds another process's totals and intervals. The totals move the baseline, so they do not
    /// read as this moment's increase; the intervals join the ones here by end time.
    pub(super) fn merge(
        &mut self,
        totals: MetricBucket,
        seconds: Vec<MetricBucket>,
        minutes: Vec<MetricBucket>,
        now_sec: u64,
    ) {
        self.previous.add(totals);
        merge_buckets(&mut self.seconds, seconds);
        merge_buckets(&mut self.minutes, minutes);
        self.trim(now_sec);
    }

    /// Per second, then per minute.
    pub(super) fn intervals(&self) -> (&VecDeque<MetricBucket>, &VecDeque<MetricBucket>) {
        (&self.seconds, &self.minutes)
    }

    /// Drops intervals older than the retention, and intervals after now, which a clock that moved
    /// back leaves. The intervals must stay in order: the oldest are found at the front.
    fn trim(&mut self, now_sec: u64) {
        for intervals in [&mut self.seconds, &mut self.minutes] {
            while intervals.back().is_some_and(|last| last.ts_sec > now_sec) {
                intervals.pop_back();
            }
        }
        let retention_secs = if self.retention_secs == 0 {
            LONGEST_RANGE_SECS
        } else {
            self.retention_secs.clamp(60, LONGEST_RANGE_SECS)
        };
        let second_cutoff = now_sec.saturating_sub(retention_secs.min(SECOND_RANGE_SECS));
        while self
            .seconds
            .front()
            .map(|bucket| bucket.ts_sec < second_cutoff)
            .unwrap_or(false)
        {
            self.seconds.pop_front();
        }
        let minute_cutoff = now_sec.saturating_sub(retention_secs);
        while self
            .minutes
            .front()
            .map(|bucket| bucket.ts_sec < minute_cutoff)
            .unwrap_or(false)
        {
            self.minutes.pop_front();
        }
    }

    #[cfg(test)]
    fn aggregate_recent(&self, now_sec: u64, seconds: u64) -> MetricBucket {
        let cutoff = now_sec.saturating_sub(seconds);
        let mut out = MetricBucket::default();
        for bucket in self.seconds.iter().filter(|bucket| bucket.ts_sec >= cutoff) {
            out.add(*bucket);
        }
        out
    }

    /// Splits the requested range into `point_count` bins for dashboard graphs and returns the
    /// bin width in seconds with the points, oldest first.
    pub(super) fn points(
        &self,
        now_sec: u64,
        range_secs: u64,
        point_count: usize,
    ) -> (u64, Vec<MetricPoint>) {
        let point_count = point_count.clamp(2, 240);
        let range_secs = range_secs.clamp(60, LONGEST_RANGE_SECS);
        // Rounding down keeps the oldest bin inside the retained records, and whole minutes keep
        // a minute record from straddling two bins.
        let width = (range_secs / point_count as u64).max(1);
        let width = if width >= 60 { width / 60 * 60 } else { width };
        // Bins start on multiples of the width, so a later call changes only the current bin.
        let current = now_sec / width;
        let first = current.saturating_sub(point_count as u64 - 1);
        let source = if range_secs <= SECOND_RANGE_SECS {
            &self.seconds
        } else {
            &self.minutes
        };
        let mut sums = vec![MetricBucket::default(); point_count];
        for bucket in source {
            let bin = bucket.ts_sec / width;
            if (first..=current).contains(&bin) {
                sums[(bin - first) as usize].add(*bucket);
            }
        }
        let mut out = Vec::with_capacity(point_count);
        for (index, sum) in sums.iter().enumerate() {
            let bin_end = (first + index as u64 + 1).saturating_mul(width);
            let avg_latency_ms = if sum.latency_count == 0 {
                0.0
            } else {
                sum.latency_sum_us as f64 / sum.latency_count as f64 / 1_000.0
            };
            let cache_hit_pct = if sum.cache_lookups == 0 {
                0.0
            } else {
                sum.cache_hits as f64 * 100.0 / sum.cache_lookups as f64
            };
            out.push(MetricPoint {
                ts_ms: bin_end.min(now_sec).saturating_mul(1_000),
                queries: sum.queries,
                blocked: sum.blocked,
                avg_latency_ms,
                cache_hit_pct,
            });
        }
        (width, out)
    }
}

/// Both sides are ordered by end time; so is the result.
fn merge_buckets(into: &mut VecDeque<MetricBucket>, from: Vec<MetricBucket>) {
    let mut merged = VecDeque::with_capacity(into.len() + from.len());
    let mut ours = std::mem::take(into).into_iter().peekable();
    let mut theirs = from.into_iter().peekable();
    loop {
        let next = match (ours.peek(), theirs.peek()) {
            (Some(a), Some(b)) if a.ts_sec == b.ts_sec => {
                let mut bucket = ours.next().unwrap_or_default();
                bucket.add(theirs.next().unwrap_or_default());
                bucket
            }
            (Some(a), Some(b)) if a.ts_sec < b.ts_sec => ours.next().unwrap_or_default(),
            (Some(_), Some(_)) | (None, Some(_)) => theirs.next().unwrap_or_default(),
            (Some(_), None) => ours.next().unwrap_or_default(),
            (None, None) => break,
        };
        merged.push_back(next);
    }
    *into = merged;
}

#[derive(Debug, Clone)]
pub struct MetricPoint {
    pub ts_ms: u64,
    /// A total for the interval, not a rate.
    pub queries: u64,
    pub blocked: u64,
    pub avg_latency_ms: f64,
    pub cache_hit_pct: f64,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    /// Using the total would spike right after a restart.
    fn rolling_latency_uses_window_delta_not_persisted_total() {
        let mut history = MetricHistory::default();
        history.reset_baseline(
            MetricBucket {
                latency_sum_us: 9_000_000,
                latency_count: 100,
                cache_hits: 80,
                cache_lookups: 100,
                ..MetricBucket::default()
            },
            1_000,
        );
        history.sample(
            MetricBucket {
                latency_sum_us: 9_120_000,
                latency_count: 104,
                cache_hits: 83,
                cache_lookups: 104,
                ..MetricBucket::default()
            },
            1_001,
        );
        let recent = history.aggregate_recent(1_001, 60);
        assert_eq!(recent.latency_sum_us, 120_000);
        assert_eq!(recent.latency_count, 4);
        assert_eq!(recent.cache_hits, 3);
        assert_eq!(recent.cache_lookups, 4);
        let average_ms = recent.latency_sum_us as f64 / recent.latency_count as f64 / 1_000.0;
        assert_eq!(average_ms, 30.0);
    }

    #[test]
    fn history_points_keep_requested_long_range() {
        let mut history = MetricHistory::default();
        history.reset_baseline(MetricBucket::default(), 10_000);
        history.sample(
            MetricBucket {
                queries: 120,
                blocked: 30,
                latency_sum_us: 600_000,
                latency_count: 20,
                ..MetricBucket::default()
            },
            10_060,
        );
        let (_, points) = history.points(10_060, 3_600, 59);
        assert_eq!(points.len(), 59);
        assert_eq!(
            points.iter().map(|point| point.queries).sum::<u64>(),
            120,
            "구간을 나눠도 질의 수의 합은 보존되어야 합니다"
        );
        assert!(points.iter().any(|point| point.avg_latency_ms == 30.0));
    }

    #[test]
    fn history_keeps_no_more_than_the_longest_range() {
        let mut history = MetricHistory::default();
        history.retention_secs = 30 * 24 * 60 * 60;
        let start = 1_000_000_000;
        let end = start + 2 * LONGEST_RANGE_SECS;
        history.reset_baseline(MetricBucket::default(), start);
        let mut now = start;
        while now < end {
            now += 600;
            history.sample(
                MetricBucket {
                    queries: now - start,
                    ..MetricBucket::default()
                },
                now,
            );
        }
        let (_, minutes) = history.intervals();
        assert!(
            minutes.front().unwrap().ts_sec >= end - LONGEST_RANGE_SECS,
            "그래프가 보여 주지 않는 기록이 남았습니다"
        );
    }

    #[test]
    /// The next process reads the history in one line, with the statistics line's limit, and keeps
    /// every interval of it.
    fn the_fullest_history_reads_back() {
        let mut history = MetricHistory::default();
        // On a minute, so the per-minute range holds one interval more.
        let start = 999_999_960;
        history.reset_baseline(MetricBucket::default(), start);
        for now in start + 1..=start + LONGEST_RANGE_SECS + SECOND_RANGE_SECS {
            history.sample(MetricBucket::default(), now);
        }
        assert_eq!(history.seconds.len(), MAX_SECONDS);
        assert_eq!(history.minutes.len(), MAX_MINUTES);
        for intervals in [&mut history.seconds, &mut history.minutes] {
            let count = intervals.len() as u64;
            for (index, bucket) in (0..).zip(intervals.iter_mut()) {
                *bucket = MetricBucket {
                    ts_sec: u64::MAX - count + index,
                    span_secs: u64::MAX,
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
        let stats = crate::persist::stats_json(&metrics, &Default::default());
        let state = crate::persist::encode_carried(
            &stats,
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
        history.reset_baseline(MetricBucket::default(), start);
        for now in start + 1..=start + 120 {
            history.sample(MetricBucket::default(), now);
        }
        let back = start - 24 * 60 * 60;
        let end = back + 2 * 3_600;
        for now in back..=end {
            history.sample(MetricBucket::default(), now);
        }
        let (seconds, minutes) = history.intervals();
        for intervals in [seconds, minutes] {
            assert!(
                intervals
                    .iter()
                    .zip(intervals.iter().skip(1))
                    .all(|(earlier, later)| earlier.ts_sec < later.ts_sec),
                "기록이 시간순이어야 합니다"
            );
        }
        assert!(
            seconds.front().unwrap().ts_sec >= end - 3_600,
            "한 시간보다 오래된 초 단위 기록이 남았습니다"
        );
    }

    #[test]
    fn history_bins_stay_on_the_clock_between_refreshes() {
        let mut history = MetricHistory::default();
        history.reset_baseline(MetricBucket::default(), 100_000);
        let mut total = 0;
        for sec in 100_001..=103_620 {
            total += sec % 7;
            history.sample(
                MetricBucket {
                    queries: total,
                    ..MetricBucket::default()
                },
                sec,
            );
        }
        let queries = |now| {
            let (width, points) = history.points(now, 3_600, 59);
            assert_eq!(width, 60);
            points.iter().map(|point| point.queries).collect::<Vec<_>>()
        };
        let first = queries(103_620);
        assert_eq!(
            first,
            queries(103_625),
            "다시 계산해도 같은 구간은 같은 값이어야 합니다"
        );
        assert_eq!(
            queries(103_680)[..58],
            first[1..],
            "다음 구간으로 넘어가면 한 칸씩 밀려야 합니다"
        );
        assert!(
            first[0] > 0,
            "가장 오래된 구간도 보관 범위 안에 있어야 합니다"
        );
    }

    #[test]
    fn history_bins_hold_whole_minutes() {
        let mut history = MetricHistory::default();
        let start = 1_000_020;
        history.reset_baseline(MetricBucket::default(), start);
        for minute in 1..=2 * 24 * 60 {
            history.sample(
                MetricBucket {
                    queries: minute * 10,
                    ..MetricBucket::default()
                },
                start + minute * 60,
            );
        }
        let now = start + 2 * 24 * 60 * 60;
        let (width, points) = history.points(now, 86_400, 59);
        assert_eq!(width, 1_440);
        assert!(
            points[..58].iter().all(|point| point.queries == 240),
            "구간마다 분 기록이 같은 수만큼 들어가야 합니다"
        );
        assert_eq!(points[0].ts_ms % 1_440_000, 0);
        assert_eq!(points[58].ts_ms, now * 1_000);
    }
}
