use super::*;

impl Tally {
    /// An untimed query that asked no cache.
    pub(crate) fn bare(transport: Transport, action: Action) -> Self {
        Self {
            transport,
            action,
            latency_us: None,
            cache: (0, 0),
        }
    }
}

impl Metrics {
    pub(in crate::metrics) fn shard(&self) -> &Shard {
        self.shards.current()
    }
}

#[test]
/// A file or a predecessor holds days of queries; they were not counted in this minute.
fn carried_totals_show_in_no_graph() {
    let metrics = Metrics::default();
    let ask = || {
        let resolved = Tally::bare(Transport::Do53Udp, Action::Resolved);
        let counted = metrics.push(&[], &resolved, false, true);
        assert!(counted.is_ok());
    };
    let before = metrics.sample_now();
    ask();
    metrics.carry(Totals {
        total: 1_000_000,
        servfail: 1_000,
        ..Totals::default()
    });
    ask();
    let counted = metrics.sample_now().since(before);

    assert_eq!((counted.total, counted.servfail), (2, 0));
    assert_eq!(metrics.snapshot().total, 1_000_002);
    let graph = metrics.history(GraphRange::of(86_400).unwrap(), unix_now() + 1);
    assert_eq!(graph.iter().map(|point| point.queries).sum::<u64>(), 2);
}

#[test]
fn an_average_needs_a_sample() {
    let mut totals = Totals::default();
    assert_eq!(totals.avg_latency_ms(), None);
    assert_eq!(totals.cache_hit_pct(), None);
    totals.latency_sum_us = 3_000;
    totals.latency_count = 2;
    totals.cache_lookups = 4;
    assert_eq!(totals.avg_latency_ms(), Some(1.5));
    assert_eq!(totals.cache_hit_pct(), Some(0.0));
    totals.cache_hits = 1;
    assert_eq!(totals.cache_hit_pct(), Some(25.0));
}
