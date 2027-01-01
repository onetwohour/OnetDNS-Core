use std::net::IpAddr;
use std::time::{Duration, Instant};

use onetdns_proto::Name;

use crate::Recursor;

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(crate) struct InfraKey(Box<[u8]>);

/// A family tag, an IPv6 address and the longest zone key.
pub(crate) const INFRA_KEY_MAX: usize = 1 + 16 + 255;

impl InfraKey {
    fn write<'a>(ip: IpAddr, zone: &Name, buf: &'a mut [u8; INFRA_KEY_MAX]) -> &'a [u8] {
        let len = match ip {
            IpAddr::V4(ip) => {
                buf[0] = 4;
                buf[1..5].copy_from_slice(&ip.octets());
                5
            }
            IpAddr::V6(ip) => {
                buf[0] = 6;
                buf[1..17].copy_from_slice(&ip.octets());
                17
            }
        };
        let zone_len = zone
            .canonical_key_into(&mut buf[len..])
            .map_or(0, <[u8]>::len);
        &buf[..len + zone_len]
    }
}

impl std::borrow::Borrow<[u8]> for InfraKey {
    fn borrow(&self) -> &[u8] {
        &self.0
    }
}

#[derive(Default)]
pub(crate) struct InfraStat {
    last_fail: Option<Instant>,

    /// Failures while the server is down do not count: they were sent before it went down.
    consecutive_failures: u8,

    last_protocol_error: Option<Instant>,

    probing_until: Option<Instant>,
}

impl InfraStat {
    fn health(&self, now: Instant) -> Health {
        if is_recent(self.last_fail, INFRA_FAIL_COOLDOWN, now) {
            Health::Silent
        } else if is_recent(self.last_protocol_error, INFRA_FAIL_COOLDOWN, now) {
            Health::Lame
        } else {
            Health::Good
        }
    }

    fn down(&self, now: Instant) -> bool {
        backoff(self.consecutive_failures)
            .is_some_and(|period| is_recent(self.last_fail, period, now))
    }

    fn claim(&mut self, now: Instant, window: Duration) -> bool {
        if self.down(now) {
            return false;
        }
        if backoff(self.consecutive_failures).is_none() {
            return true;
        }
        if self.probing_until.is_some_and(|until| now < until) {
            return false;
        }
        self.probing_until = now.checked_add(window);
        true
    }
}

fn is_recent(at: Option<Instant>, period: Duration, now: Instant) -> bool {
    at.is_some_and(|at| now.saturating_duration_since(at) < period)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum Health {
    Good,
    Lame,
    Silent,
}

/// Low enough that a new server is asked.
pub(crate) const DEFAULT_RTT_MS: u32 = 50;

const INFRA_FAIL_COOLDOWN: Duration = Duration::from_secs(30);

/// One failure may be a lost packet; several mean this path does not reach the server.
const FAILURES_BEFORE_BACKOFF: u8 = 3;

/// RFC 9520.
const BACKOFF_BASE: Duration = Duration::from_secs(1);

/// RFC 9520.
pub(crate) const BACKOFF_MAX: Duration = Duration::from_secs(300);

pub(crate) fn backoff(failures: u8) -> Option<Duration> {
    let doublings = failures.checked_sub(FAILURES_BEFORE_BACKOFF)?;
    let times = 2u32.saturating_pow(doublings.into());
    Some(BACKOFF_BASE.saturating_mul(times).min(BACKOFF_MAX))
}

impl Recursor {
    pub(crate) fn health(&self, ip: IpAddr, zone: &Name, now: Instant) -> Option<Health> {
        let mut key = [0; INFRA_KEY_MAX];
        let key = InfraKey::write(ip, zone, &mut key);
        let hash = self.infra.hash(key);
        let mut infra = self.infra.lock_hashed(hash);
        let Some(state) = infra.get_mut_hashed(hash, key) else {
            return Some(Health::Good);
        };
        state.claim(now, self.timeout).then(|| state.health(now))
    }

    pub(crate) fn srtt(&self, ip: IpAddr) -> Option<u32> {
        let hash = self.rtt.hash(&ip);
        self.rtt.lock_hashed(hash).get_hashed(hash, &ip).copied()
    }

    /// One slow answer does not flip the order.
    pub(crate) fn record_rtt(&self, ip: IpAddr, sample: Duration) {
        let ms = sample.as_millis().min(u128::from(u32::MAX)) as u32;
        let hash = self.rtt.hash(&ip);
        let mut rtt = self.rtt.lock_hashed(hash);
        match rtt.get_mut_hashed(hash, &ip) {
            Some(old) => *old = ((u64::from(*old) * 7 + u64::from(ms)) / 8) as u32,
            None => rtt.put_hashed(hash, ip, ms, 0),
        }
    }

    /// Or the server would stay unmeasured and be asked first again.
    pub(crate) fn record_rtt_at_least(&self, ip: IpAddr, waited: Duration) {
        let taken_for = self.srtt(ip).unwrap_or(DEFAULT_RTT_MS);
        if u128::from(taken_for) < waited.as_millis() {
            self.record_rtt(ip, waited);
        }
    }

    pub(crate) fn infra_success(&self, ip: IpAddr, zone: &Name, rtt: Duration) {
        self.record_rtt(ip, rtt);
        self.infra_answered(ip, zone);
    }

    pub(crate) fn infra_answered(&self, ip: IpAddr, zone: &Name) {
        let mut key = [0; INFRA_KEY_MAX];
        let key = InfraKey::write(ip, zone, &mut key);
        let hash = self.infra.hash(key);
        self.infra.lock_hashed(hash).pop_hashed(hash, key);
    }

    pub(crate) fn infra_protocol_error(&self, ip: IpAddr, zone: &Name, now: Instant) {
        self.edit_infra(ip, zone, |state| {
            state.last_protocol_error = Some(now);
            state.consecutive_failures = 0;
        });
    }

    pub(crate) fn infra_fail(&self, ip: IpAddr, zone: &Name, now: Instant) {
        self.edit_infra(ip, zone, |state| {
            if !state.down(now) {
                state.consecutive_failures = state.consecutive_failures.saturating_add(1);
            }
            state.last_fail = Some(now);
            state.probing_until = None;
        });
        self.network.family(ip.is_ipv6()).unanswered(now);
    }

    /// One given less than its patience is not at fault, or slow servers could be used on it.
    pub(crate) fn infra_timeout(
        &self,
        ip: IpAddr,
        zone: &Name,
        waited: Duration,
        per_server: Duration,
        now: Instant,
    ) {
        if waited < self.server_patience(ip).min(per_server) {
            self.record_rtt_at_least(ip, waited);
        } else {
            self.infra_fail(ip, zone, now);
        }
    }

    fn edit_infra(&self, ip: IpAddr, zone: &Name, edit: impl FnOnce(&mut InfraStat)) {
        let mut key = [0; INFRA_KEY_MAX];
        let key = InfraKey::write(ip, zone, &mut key);
        let hash = self.infra.hash(key);
        let mut infra = self.infra.lock_hashed(hash);
        if let Some(state) = infra.get_mut_hashed(hash, key) {
            edit(state);
            return;
        }
        let mut state = InfraStat::default();
        edit(&mut state);
        infra.put_hashed(hash, InfraKey(key.into()), state, 0);
    }
}

#[cfg(test)]
#[path = "../tests/unit/infra.rs"]
mod tests;
