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
