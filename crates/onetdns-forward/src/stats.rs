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
    /// A [`Latency`] word.
    latency: AtomicU64,
    /// Lowered by each success, raised by each failure.
    pub(crate) failures: AtomicU32,
    ok: AtomicU64,
    fail: AtomicU64,
    /// Answers that were not final, by class, so the log of them can thin out.
    incomplete: AtomicU64,
    retryable: AtomicU64,
}

/// A latency average, weighted toward recent samples so a slowed upstream drops in rank at once,
/// and where it came from. One word holds both, so each write decides by what the word holds: two
/// first samples cannot both start the average.
#[derive(Clone, Copy)]
struct Latency {
    ms: f32,
    origin: Origin,
}

#[derive(Clone, Copy, PartialEq)]
enum Origin {
    Unmeasured,
    /// Saved, or handed over by another generation or process.
    Inherited,
    /// Timed by this process, so newer than anything carried.
    Timed,
}

impl Latency {
    fn from_word(word: u64) -> Self {
        let origin = match word & 0xFFFF_FFFF {
            1 => Origin::Inherited,
            2 => Origin::Timed,
            _ => Origin::Unmeasured,
        };
        Latency {
            ms: f32::from_bits((word >> 32) as u32),
            origin,
        }
    }

    fn word(self) -> u64 {
        (u64::from(self.ms.to_bits()) << 32) | self.origin as u64
    }
}

pub(crate) fn saturating_add(counter: &AtomicU64, n: u64) {
    let _ = counter.fetch_update(Ordering::Relaxed, Ordering::Relaxed, |value| {
        Some(value.saturating_add(n))
    });
}

impl UpstreamStat {
    fn latency(&self) -> Latency {
        Latency::from_word(self.latency.load(Ordering::Relaxed))
    }

    pub(crate) fn unmeasured(&self) -> bool {
        self.latency().origin == Origin::Unmeasured
    }

    /// Takes a carried average in place of one whose origin `replaces` accepts.
    fn carry(&self, ms: f64, replaces: impl Fn(Origin) -> bool) -> bool {
        let carried = Latency {
            ms: ms as f32,
            origin: Origin::Inherited,
        };
        self.latency
            .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |word| {
                replaces(Latency::from_word(word).origin).then_some(carried.word())
            })
            .is_ok()
    }

    pub(crate) fn record(&self, elapsed: Duration, success: bool) {
        let sample = elapsed.as_secs_f32() * 1_000.0;
        let _ = self
            .latency
            .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |word| {
                let ms = match Latency::from_word(word) {
                    Latency {
                        origin: Origin::Unmeasured,
                        ..
                    } => sample,
                    average => average.ms * 0.8 + sample * 0.2,
                };
                Some(
                    Latency {
                        ms,
                        origin: Origin::Timed,
                    }
                    .word(),
                )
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

    /// Lower ranks first. An upstream with no samples yet ranks below zero, before every measured
    /// one, in rotating order, so each gets measured.
    pub(crate) fn rank(&self, index: usize, upstreams: usize, probe_start: usize) -> f64 {
        if self.unmeasured() {
            let turn = (index + upstreams - probe_start % upstreams) % upstreams;
            turn as f64 - upstreams as f64
        } else {
            let failures = self.failures.load(Ordering::Relaxed).min(100);
            f64::from(self.latency().ms) + f64::from(failures) * 250.0
        }
    }
}

/// For the dashboard and persistence.
#[derive(Debug, Clone)]
pub struct UpstreamStatReport {
    pub label: String,
    /// The upstream's [`Upstream::key`](crate::Upstream::key), which stats are carried over by.
    pub key: String,
    pub queries: u64,
    pub ok: u64,
    pub fail: u64,
    pub ewma_ms: f64,
}

/// Shared between the forwarder and the control plane.
#[derive(Clone)]
pub struct ForwardStats {
    pub(crate) labels: Vec<String>,
    pub(crate) keys: Vec<String>,
    pub(crate) stats: Arc<[Arc<UpstreamStat>]>,
}

impl ForwardStats {
    /// Each upstream's stat with the report about it.
    fn reported<'a>(
        &'a self,
        reports: &'a [UpstreamStatReport],
    ) -> impl Iterator<Item = (&'a UpstreamStat, &'a UpstreamStatReport)> {
        self.keys
            .iter()
            .zip(self.stats.iter())
            .filter_map(|(key, stat)| Some((&**stat, reports.iter().find(|r| &r.key == key)?)))
    }

    /// Restores saved stats, so a restart does not lose what was learned. Fills only upstreams with
    /// nothing measured yet; existing observations are newer.
    pub fn seed(&self, reports: &[UpstreamStatReport]) {
        for (stat, r) in self.reported(reports) {
            if r.queries > 0 && stat.carry(r.ewma_ms, |held| held == Origin::Unmeasured) {
                saturating_add(&stat.ok, r.ok);
                saturating_add(&stat.fail, r.fail);
            }
        }
    }

    /// Adds counts another process observed, and its latency average unless this process has
    /// timed the upstream itself: its own samples are newer than any saved one.
    pub fn add(&self, reports: &[UpstreamStatReport]) {
        for (stat, r) in self.reported(reports) {
            if r.queries > 0 {
                stat.carry(r.ewma_ms, |held| held != Origin::Timed);
            }
            saturating_add(&stat.ok, r.ok);
            saturating_add(&stat.fail, r.fail);
        }
    }

    pub fn snapshot(&self) -> Vec<UpstreamStatReport> {
        self.labels
            .iter()
            .zip(&self.keys)
            .zip(self.stats.iter())
            .map(|((label, key), stat)| {
                let ok = stat.ok.load(Ordering::Relaxed);
                let fail = stat.fail.load(Ordering::Relaxed);
                UpstreamStatReport {
                    label: label.clone(),
                    key: key.clone(),
                    // The sum, so the counts always add up.
                    queries: ok.saturating_add(fail),
                    ok,
                    fail,
                    ewma_ms: f64::from(stat.latency().ms),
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
    /// A label names a TLS server, which several addresses can serve.
    fn upstreams_sharing_a_label_keep_their_own_stats() {
        let upstreams = || {
            ["127.0.0.1:853", "127.0.0.2:853"]
                .map(|address| crate::Upstream::dot(address.parse().unwrap(), "dns.example"))
                .to_vec()
        };
        let old = Forwarder::with_upstreams(upstreams(), Duration::from_secs(3));
        old.record_upstream_result(0, Duration::from_millis(10), true);
        let saved = old.stats_handle().snapshot();
        assert_eq!(saved[0].label, saved[1].label);

        let fresh = Forwarder::with_upstreams(upstreams(), Duration::from_secs(3));
        fresh.stats_handle().seed(&saved);
        fresh.stats_handle().add(&saved);
        let snap = fresh.stats_handle().snapshot();
        let queries: Vec<u64> = snap.iter().map(|r| r.queries).collect();
        assert_eq!(queries, [2, 0], "다른 주소의 통계가 섞였습니다");
    }

    #[test]
    /// The file is older than what the process taken over from timed since saving it.
    fn a_handed_over_latency_replaces_a_saved_one() {
        let good: SocketAddr = "127.0.0.1:53001".parse().unwrap();
        let report = |ewma_ms| UpstreamStatReport {
            label: good.to_string(),
            key: good.to_string(),
            queries: 1,
            ok: 1,
            fail: 0,
            ewma_ms,
        };
        let forwarder = Forwarder::new(vec![good], Duration::from_secs(3));
        forwarder.stats_handle().seed(&[report(500.0)]);
        forwarder.stats_handle().add(&[report(20.0)]);
        let snap = forwarder.stats_handle().snapshot();
        assert_eq!(
            snap[0].ewma_ms, 20.0,
            "파일의 지연이 인계받은 지연을 가렸습니다"
        );
    }

    #[test]
    fn stats_seed_carries_over_by_key_without_clobbering_live() {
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
            key: good.to_string(),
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

    #[test]
    fn an_unmeasured_upstream_ranks_first_however_many_there_are() {
        let upstreams = 1 << 20;
        let measured = UpstreamStat::default();
        measured.record(Duration::ZERO, true);
        let unmeasured = UpstreamStat::default();
        assert!(
            unmeasured.rank(upstreams - 1, upstreams, 0) < measured.rank(0, upstreams, 0),
            "측정하지 않은 상위 서버가 측정한 서버 뒤로 밀렸습니다"
        );
    }
}
