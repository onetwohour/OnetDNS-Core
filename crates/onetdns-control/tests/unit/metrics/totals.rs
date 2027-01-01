use super::*;

impl Tally {
    pub(crate) fn bare(transport: Transport, action: Action) -> Self {
        Self {
            transport,
            action,
            latency_us: 0,
            cache: (0, 0),
        }
    }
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
