use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

use crate::classify::RespClass;
use crate::deadline::{INITIAL_RTO, MIN_PATIENCE};

/// Written by every exchange and read by every ranked query, so no lock.
#[derive(Default)]
pub(crate) struct UpstreamStat {
    latency: AtomicU64,
    resent_us: AtomicU32,
    pub(crate) failures: AtomicU32,
    ok: AtomicU64,
    fail: AtomicU64,
    incomplete: AtomicU64,
    retryable: AtomicU64,
    keeps_answering: AtomicBool,
    answers_once: AtomicBool,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Waited {
    Alone,
    Resent,
    Behind,
}

/// One word for all, so two first samples cannot both start the average.
#[derive(Clone, Copy)]
struct Latency {
    ms: f32,
    slowest_us: u32,
    origin: Origin,
}

const ORIGIN_BITS: u32 = 2;
const SLOWEST_MAX: u32 = INITIAL_RTO.as_micros() as u32 / 2;
const _: () = assert!(SLOWEST_MAX <= u32::MAX >> ORIGIN_BITS);
const SLOWEST_DECAY: u32 = 64;

#[derive(Clone, Copy, PartialEq)]
enum Origin {
    Unmeasured,
    Inherited,
    Timed,
}

impl Latency {
    fn from_word(word: u64) -> Self {
        let low = word as u32;
        let origin = match low & !(u32::MAX << ORIGIN_BITS) {
            1 => Origin::Inherited,
            2 => Origin::Timed,
            _ => Origin::Unmeasured,
        };
        Latency {
            ms: f32::from_bits((word >> 32) as u32),
            slowest_us: low >> ORIGIN_BITS,
            origin,
        }
    }

    fn word(self) -> u64 {
        let low = (self.slowest_us << ORIGIN_BITS) | self.origin as u32;
        (u64::from(self.ms.to_bits()) << 32) | u64::from(low)
    }

    fn with(self, elapsed: Duration, waited: Waited) -> Self {
        let sample = elapsed.as_secs_f32() * 1_000.0;
        Latency {
            ms: match self.origin {
                Origin::Unmeasured => sample,
                _ => self.ms * 0.8 + sample * 0.2,
            },
            slowest_us: if waited == Waited::Alone {
                let faded = self.slowest_us - self.slowest_us / SLOWEST_DECAY;
                micros(elapsed).max(faded)
            } else {
                self.slowest_us
            },
            origin: Origin::Timed,
        }
    }
}

fn micros(elapsed: Duration) -> u32 {
    elapsed.as_micros().clamp(1, SLOWEST_MAX.into()) as u32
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

    fn carry(&self, ms: f64, replaces: impl Fn(Origin) -> bool) -> bool {
        self.latency
            .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |word| {
                let held = Latency::from_word(word);
                let carried = Latency {
                    ms: ms as f32,
                    origin: Origin::Inherited,
                    ..held
                };
                replaces(held.origin).then_some(carried.word())
            })
            .is_ok()
    }

    pub(crate) fn record(&self, elapsed: Duration, waited: Waited, success: bool) {
        let _ = self
            .latency
            .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |word| {
                Some(Latency::from_word(word).with(elapsed, waited).word())
            });
        match waited {
            Waited::Resent => self.resent_us.store(micros(elapsed), Ordering::Relaxed),
            Waited::Alone if self.resent_us.load(Ordering::Relaxed) != 0 => {
                self.resent_us.store(0, Ordering::Relaxed);
            }
            _ => {}
        }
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

    /// RFC 6298: a query sent again only lengthens the wait for the next answer.
    pub(crate) fn patience(&self) -> Duration {
        match self.latency().slowest_us {
            0 => INITIAL_RTO,
            slowest => {
                let longest = slowest.max(self.resent_us.load(Ordering::Relaxed));
                MIN_PATIENCE.max(2 * Duration::from_micros(longest.into()))
            }
        }
    }

    pub(crate) fn keeps_answering(&self) -> bool {
        self.keeps_answering.load(Ordering::Relaxed)
    }

    pub(crate) fn answers_once(&self) -> bool {
        self.answers_once.load(Ordering::Relaxed)
    }

    pub(crate) fn note_second_answer(&self) {
        if !self.keeps_answering() {
            self.keeps_answering.store(true, Ordering::Relaxed);
        }
    }

    /// The connection may also have died while idle, so the server may show it again.
    pub(crate) fn note_no_second_answer(&self) {
        let showed = self.keeps_answering.swap(false, Ordering::Relaxed);
        self.answers_once.store(!showed, Ordering::Relaxed);
    }

    pub(crate) fn note_non_final(&self, class: RespClass) -> u64 {
        let counter = match class {
            RespClass::Incomplete => &self.incomplete,
            RespClass::Retryable | RespClass::Final => &self.retryable,
        };
        counter.fetch_add(1, Ordering::Relaxed).saturating_add(1)
    }

    /// One without samples ranks first, in rotating order, so each gets measured.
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

#[derive(Debug, Clone)]
pub struct UpstreamStatReport {
    pub label: String,
    pub key: String,
    pub queries: u64,
    pub ok: u64,
    pub fail: u64,
    pub ewma_ms: f64,
}

#[derive(Clone)]
pub struct ForwardStats {
    pub(crate) labels: Vec<String>,
    pub(crate) keys: Vec<String>,
    pub(crate) stats: Arc<[Arc<UpstreamStat>]>,
}

impl ForwardStats {
    fn reported<'a>(
        &'a self,
        reports: &'a [UpstreamStatReport],
    ) -> impl Iterator<Item = (&'a UpstreamStat, &'a UpstreamStatReport)> {
        self.keys
            .iter()
            .zip(self.stats.iter())
            .filter_map(|(key, stat)| Some((&**stat, reports.iter().find(|r| &r.key == key)?)))
    }

    pub fn seed(&self, reports: &[UpstreamStatReport]) {
        for (stat, r) in self.reported(reports) {
            if r.queries > 0 && stat.carry(r.ewma_ms, |held| held == Origin::Unmeasured) {
                saturating_add(&stat.ok, r.ok);
                saturating_add(&stat.fail, r.fail);
            }
        }
    }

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
