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
#[path = "../tests/unit/stats.rs"]
mod tests;
