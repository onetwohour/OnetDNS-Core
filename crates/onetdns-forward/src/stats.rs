//! Counters and latency per upstream. They rank upstreams for the statistics strategy, and the
//! control plane shows and saves them.

use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

use crate::classify::RespClass;

/// Every finished exchange writes it and every ranked query reads it, so it is atomics; a lock
/// would serialize all workers on each upstream.
#[derive(Default)]
pub(crate) struct UpstreamStat {
    /// Bits of an f64, weighted toward recent samples, so a slowed upstream drops in rank at once.
    ewma_ms: AtomicU64,
    /// Lowered by each success, raised by each failure.
    pub(crate) failures: AtomicU32,
    pub(crate) samples: AtomicU64,
    ok: AtomicU64,
    fail: AtomicU64,
    /// Answers that were not final, by class, so the log of them can thin out.
    incomplete: AtomicU64,
    retryable: AtomicU64,
}

pub(crate) fn saturating_add(counter: &AtomicU64, n: u64) {
    let _ = counter.fetch_update(Ordering::Relaxed, Ordering::Relaxed, |value| {
        Some(value.saturating_add(n))
    });
}

impl UpstreamStat {
    fn ewma_ms(&self) -> f64 {
        f64::from_bits(self.ewma_ms.load(Ordering::Relaxed))
    }

    fn set_ewma_ms(&self, ms: f64) {
        self.ewma_ms.store(ms.to_bits(), Ordering::Relaxed);
    }

    pub(crate) fn unmeasured(&self) -> bool {
        self.samples.load(Ordering::Relaxed) == 0
    }

    pub(crate) fn record(&self, elapsed: Duration, success: bool) {
        let ms = elapsed.as_secs_f64() * 1_000.0;
        let first = self.samples.fetch_add(1, Ordering::Relaxed) == 0;
        let _ = self
            .ewma_ms
            .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |bits| {
                let average = if first {
                    ms
                } else {
                    f64::from_bits(bits) * 0.8 + ms * 0.2
                };
                Some(average.to_bits())
            });
        let _ = self
            .failures
            .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |failures| {
                Some(if success {
                    failures.saturating_sub(1)
                } else {
                    failures.saturating_add(1)
                })
            });
        if success {
            self.ok.fetch_add(1, Ordering::Relaxed);
        } else {
            self.fail.fetch_add(1, Ordering::Relaxed);
        }
    }

    /// How many answers of this class the upstream has now sent that were not final.
    pub(crate) fn note_non_final(&self, class: RespClass) -> u64 {
        let counter = match class {
            RespClass::Incomplete => &self.incomplete,
            RespClass::Retryable | RespClass::Final => &self.retryable,
        };
        counter.fetch_add(1, Ordering::Relaxed).saturating_add(1)
    }

    /// Lower ranks first. An upstream with no samples yet goes before every measured one, in
    /// rotating order, so each gets measured.
    pub(crate) fn rank(&self, index: usize, upstreams: usize, probe_start: usize) -> f64 {
        if self.unmeasured() {
            ((index + upstreams - probe_start % upstreams) % upstreams) as f64
        } else {
            let failures = self.failures.load(Ordering::Relaxed).min(100);
            10_000.0 + self.ewma_ms() + f64::from(failures) * 250.0
        }
    }
}

/// For the dashboard and persistence.
#[derive(Debug, Clone)]
pub struct UpstreamStatReport {
    pub label: String,
    pub queries: u64,
    pub ok: u64,
    pub fail: u64,
    pub ewma_ms: f64,
}

/// Shared between the forwarder and the control plane.
#[derive(Clone)]
pub struct ForwardStats {
    pub(crate) labels: Vec<String>,
    pub(crate) stats: Arc<Vec<UpstreamStat>>,
}

impl ForwardStats {
    /// Restores saved stats, so a restart does not lose what was learned. Fills only upstreams with
    /// no samples yet; existing observations are newer.
    pub fn seed(&self, reports: &[UpstreamStatReport]) {
        for (label, stat) in self.labels.iter().zip(self.stats.iter()) {
            let Some(r) = reports.iter().find(|r| &r.label == label) else {
                continue;
            };
            if stat
                .samples
                .compare_exchange(0, r.queries, Ordering::Relaxed, Ordering::Relaxed)
                .is_ok()
            {
                stat.set_ewma_ms(r.ewma_ms);
                stat.ok.store(r.ok, Ordering::Relaxed);
                stat.fail.store(r.fail, Ordering::Relaxed);
            }
        }
    }

    /// Adds counts another process observed. The latency average stays this process's when it has
    /// samples of its own, as they are newer.
    pub fn add(&self, reports: &[UpstreamStatReport]) {
        for (label, stat) in self.labels.iter().zip(self.stats.iter()) {
            let Some(r) = reports.iter().find(|r| &r.label == label) else {
                continue;
            };
            if stat.unmeasured() {
                stat.set_ewma_ms(r.ewma_ms);
            }
            saturating_add(&stat.samples, r.queries);
            saturating_add(&stat.ok, r.ok);
            saturating_add(&stat.fail, r.fail);
        }
    }

    pub fn snapshot(&self) -> Vec<UpstreamStatReport> {
        self.labels
            .iter()
            .zip(self.stats.iter())
            .map(|(label, stat)| {
                let ok = stat.ok.load(Ordering::Relaxed);
                let fail = stat.fail.load(Ordering::Relaxed);
                UpstreamStatReport {
                    label: label.clone(),
                    // The sum, not `samples` read apart, so the counts always add up.
                    queries: ok.saturating_add(fail),
                    ok,
                    fail,
                    ewma_ms: stat.ewma_ms(),
                }
            })
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, SocketAddr};

    use crate::forwarder::{Forwarder, Strategy};
    use crate::testing::{mock_udp, query};

    #[test]
    fn stats_recorded_for_all_strategies() {
        let good = mock_udp(Ipv4Addr::new(9, 9, 9, 9));
        for strategy in [
            Strategy::Sequential,
            Strategy::RoundRobin,
            Strategy::Parallel,
            Strategy::QueryStatistics,
        ] {
            let fwd = Forwarder::new(vec![good], Duration::from_secs(3)).with_strategy(strategy);
            let stats = fwd.stats_handle();
            fwd.resolve(&query("stat.test")).unwrap();
            fwd.resolve(&query("stat2.test")).unwrap();
            let snap = stats.snapshot();
            assert_eq!(snap.len(), 1);
            assert_eq!(snap[0].queries, 2, "{strategy:?} 질의 수 기록");
            assert_eq!(snap[0].ok, 2, "{strategy:?} 성공 기록");
            assert_eq!(snap[0].fail, 0);
            assert!(snap[0].ewma_ms >= 0.0);
            assert_eq!(snap[0].label, good.to_string());
        }
    }

    #[test]
    fn stats_seed_carries_over_by_label_without_clobbering_live() {
        let good: SocketAddr = "127.0.0.1:53001".parse().unwrap();
        let old = Forwarder::new(vec![good], Duration::from_secs(3));
        old.record_upstream_result(0, Duration::from_millis(10), true);
        let prev = old.stats_handle().snapshot();
        assert_eq!(prev[0].queries, 1);

        let fresh = Forwarder::new(vec![good], Duration::from_secs(3));
        fresh.stats_handle().seed(&prev);
        let snap = fresh.stats_handle().snapshot();
        assert_eq!(snap[0].queries, 1, "이전 통계 승계");
        assert_eq!(snap[0].ok, 1);

        let other: SocketAddr = "127.0.0.1:53002".parse().unwrap();
        let unrelated = Forwarder::new(vec![other], Duration::from_secs(3));
        unrelated.stats_handle().seed(&prev);
        assert_eq!(unrelated.stats_handle().snapshot()[0].queries, 0);

        let live = Forwarder::new(vec![good], Duration::from_secs(3));
        live.record_upstream_result(0, Duration::from_millis(20), true);
        live.record_upstream_result(0, Duration::from_millis(30), true);
        live.stats_handle().seed(&prev);
        assert_eq!(live.stats_handle().snapshot()[0].queries, 2, "라이브 우선");
    }

    #[test]
    fn added_counts_sum_and_the_latency_average_stays_with_own_samples() {
        let good: SocketAddr = "127.0.0.1:53001".parse().unwrap();
        let elsewhere = Forwarder::new(vec![good], Duration::from_secs(3));
        elsewhere.record_upstream_result(0, Duration::from_millis(100), true);
        elsewhere.record_upstream_result(0, Duration::from_millis(100), false);
        let observed = elsewhere.stats_handle().snapshot();

        let idle = Forwarder::new(vec![good], Duration::from_secs(3));
        idle.stats_handle().add(&observed);
        let snap = idle.stats_handle().snapshot();
        assert_eq!((snap[0].queries, snap[0].ok, snap[0].fail), (2, 1, 1));
        assert_eq!(snap[0].ewma_ms, observed[0].ewma_ms);

        let live = Forwarder::new(vec![good], Duration::from_secs(3));
        live.record_upstream_result(0, Duration::from_millis(10), true);
        let own = live.stats_handle().snapshot()[0].ewma_ms;
        live.stats_handle().add(&observed);
        let snap = live.stats_handle().snapshot();
        assert_eq!((snap[0].queries, snap[0].ok, snap[0].fail), (3, 2, 1));
        assert_eq!(snap[0].ewma_ms, own);
    }

    #[test]
    /// Counts read one after another can take in an answer between them.
    fn a_snapshot_never_counts_more_answers_than_queries() {
        let good: SocketAddr = "127.0.0.1:53001".parse().unwrap();
        let forwarder = Forwarder::new(vec![good], Duration::from_secs(3));
        let stats = forwarder.stats_handle();
        stats.seed(&[UpstreamStatReport {
            label: good.to_string(),
            queries: 10,
            ok: 11,
            fail: 0,
            ewma_ms: 5.0,
        }]);
        let snap = stats.snapshot();
        assert_eq!(
            (snap[0].queries, snap[0].ok, snap[0].fail),
            (11, 11, 0),
            "질의 수가 성공과 실패의 합과 다릅니다"
        );
    }

    #[test]
    fn stats_record_failures_on_unreachable_upstream() {
        let blackhole = onetdns_core::udp::bind(([127, 0, 0, 1], 0)).unwrap();
        let addr = blackhole.local_addr().unwrap();
        let fwd = Forwarder::new(vec![addr], Duration::from_millis(80));
        let stats = fwd.stats_handle();
        assert!(fwd.resolve(&query("dead.test")).is_err());
        let snap = stats.snapshot();
        assert_eq!(snap[0].queries, 1);
        assert_eq!(snap[0].fail, 1);
        assert_eq!(snap[0].ok, 0);
    }
}
