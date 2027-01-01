use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::Instant;

use crate::infra::{backoff, BACKOFF_MAX};

/// What the network this host is on does to the queries of each address family.
pub struct Network {
    ip4: Family,
    ip6: Family,
}

impl Default for Network {
    fn default() -> Self {
        Self {
            ip4: Family::new("IPv4"),
            ip6: Family::new("IPv6"),
        }
    }
}

impl Network {
    pub fn family(&self, ip6: bool) -> &Family {
        if ip6 {
            &self.ip6
        } else {
            &self.ip4
        }
    }
}

pub struct Family {
    name: &'static str,
    since: Instant,
    tcp_only: AtomicBool,
    intercepted: AtomicBool,
    unanswered: AtomicU64,
}

impl std::fmt::Display for Family {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.name)
    }
}

fn tally(exchanges: u8, last: u64) -> u64 {
    last << 8 | u64::from(exchanges)
}

impl Family {
    fn new(name: &'static str) -> Self {
        Self {
            name,
            since: Instant::now(),
            tcp_only: AtomicBool::new(false),
            intercepted: AtomicBool::new(false),
            unanswered: AtomicU64::new(0),
        }
    }

    pub fn use_tcp(&self) {
        self.tcp_only.store(true, Ordering::Relaxed);
    }

    pub fn avoid(&self) {
        self.intercepted.store(true, Ordering::Relaxed);
    }

    pub(crate) fn is_tcp_only(&self) -> bool {
        self.tcp_only.load(Ordering::Relaxed)
    }

    /// False while it is down, and for all but one query once its back-off ends.
    pub(crate) fn claim(&self, now: Instant) -> bool {
        if self.intercepted.load(Ordering::Relaxed) {
            return false;
        }
        let seen = self.unanswered.load(Ordering::Relaxed);
        let (exchanges, last) = (seen as u8, seen >> 8);
        let Some(period) = backoff(exchanges) else {
            return true;
        };
        let now = self.millis(now);
        if u128::from(now.saturating_sub(last)) < period.as_millis() {
            return false;
        }
        let unless_answered = exchanges.saturating_add(1);
        let claimed = self
            .unanswered
            .compare_exchange(
                seen,
                tally(unless_answered, now),
                Ordering::Relaxed,
                Ordering::Relaxed,
            )
            .is_ok();
        let next = backoff(unless_answered);
        if claimed && period < BACKOFF_MAX && next == Some(BACKOFF_MAX) {
            onetdns_core::info!(event = "recurse.family_unanswered", family = %self, "Authoritative servers do not answer over this address family; asking those of the other one first");
        }
        claimed
    }

    pub(crate) fn is_down(&self) -> bool {
        let unanswered = self.unanswered.load(Ordering::Relaxed);
        self.intercepted.load(Ordering::Relaxed) || backoff(unanswered as u8).is_some()
    }

    /// One that failed while the family is down was sent before, or was counted when claimed.
    pub(crate) fn unanswered(&self, now: Instant) {
        let now = self.millis(now);
        let _ = self
            .unanswered
            .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |seen| {
                let exchanges = seen as u8;
                backoff(exchanges)
                    .is_none()
                    .then(|| tally(exchanges + 1, now))
            });
    }

    pub(crate) fn answered(&self) {
        if self.unanswered.load(Ordering::Relaxed) == 0 {
            return;
        }
        let seen = self.unanswered.swap(0, Ordering::Relaxed);
        if backoff(seen as u8) == Some(BACKOFF_MAX) {
            onetdns_core::info!(event = "recurse.family_recovered", family = %self, "Authoritative servers answer over this address family again");
        }
    }

    fn millis(&self, now: Instant) -> u64 {
        now.saturating_duration_since(self.since).as_millis() as u64
    }
}

#[cfg(test)]
#[path = "../tests/unit/network.rs"]
mod tests;
