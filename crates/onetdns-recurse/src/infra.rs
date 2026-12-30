//! Round-trip times and failures per server, which decide the order servers are asked in.

use std::net::{IpAddr, SocketAddr};
use std::time::{Duration, Instant};

use onetdns_proto::Name;

use crate::Recursor;

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
/// One address answers differently per zone, so both form the key. They share one buffer, so a
/// lookup builds the key on the stack.
pub(crate) struct InfraKey(Box<[u8]>);

/// A family tag, an IPv6 address, and the longest zone key.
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
    /// For backing off briefly.
    last_fail: Option<Instant>,

    /// Transport failures since the last answer; a usable answer clears the whole record. Failures
    /// arriving while the server is down are not counted, so queries sent just before it went down
    /// do not push the back-off straight to the maximum.
    consecutive_failures: u8,

    /// An answer came but could not be used.
    last_protocol_error: Option<Instant>,

    /// Until then one query probes the server after its back-off, and others still skip it.
    probing_until: Option<Instant>,
}

impl InfraStat {
    fn cooling(&self, now: Instant) -> bool {
        self.failed_within(INFRA_FAIL_COOLDOWN, now)
    }

    /// After `SERVER_DOWN_AFTER_FAILURES` failures in a row the server is skipped for
    /// `SERVER_DOWN_BASE`. A failed retry afterwards doubles the period, up to `SERVER_DOWN_MAX`.
    fn down(&self, now: Instant) -> bool {
        let Some(extra) = self
            .consecutive_failures
            .checked_sub(SERVER_DOWN_AFTER_FAILURES)
        else {
            return false;
        };
        let period = 1u32
            .checked_shl(u32::from(extra))
            .and_then(|multiplier| SERVER_DOWN_BASE.checked_mul(multiplier))
            .map_or(SERVER_DOWN_MAX, |period| period.min(SERVER_DOWN_MAX));
        self.failed_within(period, now)
    }

    /// False while the server is down or another query probes it. The first caller after the
    /// back-off claims the probe for `window`; the probe's result ends the claim sooner.
    fn claim(&mut self, now: Instant, window: Duration) -> bool {
        if self.down(now) {
            return false;
        }
        if self.consecutive_failures < SERVER_DOWN_AFTER_FAILURES {
            return true;
        }
        if self.probing_until.is_some_and(|until| now < until) {
            return false;
        }
        self.probing_until = now.checked_add(window);
        true
    }

    fn failed_within(&self, period: Duration, now: Instant) -> bool {
        self.last_fail
            .is_some_and(|failed_at| now.saturating_duration_since(failed_at) < period)
    }
}

/// So a new server is not pushed to the back.
const DEFAULT_RTT_MS: u32 = 50;

/// Afterwards the server returns to its normal rank.
const INFRA_FAIL_COOLDOWN: Duration = Duration::from_secs(30);

/// One failure may be a lost packet and only lowers the rank. Several in a row mean the server is
/// unreachable on this path, like one refusing TCP; asking it would spend the full timeout on each
/// query and keep the bin from reaching `fallback_upstreams`.
const SERVER_DOWN_AFTER_FAILURES: u8 = 3;

/// The least time RFC 9520 lets a resolver remember a failure, as the bin does for a failed answer.
const SERVER_DOWN_BASE: Duration = Duration::from_secs(1);

/// RFC 9520 has resolution failures remembered with exponential back-off, but no longer than five
/// minutes; longer would notice a recovered server late.
const SERVER_DOWN_MAX: Duration = Duration::from_secs(300);

/// Lowers the rank a lot without excluding the server.
const INFRA_FAIL_PENALTY_MS: u64 = 100_000;
/// Lighter than a timeout.
const INFRA_PROTOCOL_PENALTY_MS: u64 = 10_000;

impl Recursor {
    /// Sorts by preferred family and score. Recently failed servers get a penalty but stay listed,
    /// since the query must still try them if the first ones do not answer. Only servers down after
    /// repeated failures are dropped, so the list is empty when all are down. A server whose
    /// back-off ended is listed for the one query that claims its probe.
    pub(crate) fn order_by_infra(&self, servers: &[SocketAddr], zone: &Name) -> Vec<SocketAddr> {
        let now = Instant::now();
        let mut key = [0; INFRA_KEY_MAX];

        let mut ranked: Vec<(u8, u64, SocketAddr)> = servers
            .iter()
            .copied()
            .filter(|server| self.family_allowed(server.ip()))
            .filter_map(|server| {
                let srtt = self.srtt(server.ip());
                let key = InfraKey::write(server.ip(), zone, &mut key);
                let hash = self.infra.hash(key);
                let mut infra = self.infra.lock_hashed(hash);
                let mut state = infra.get_mut_hashed(hash, key);
                if state
                    .as_mut()
                    .is_some_and(|state| !state.claim(now, self.timeout))
                {
                    return None;
                }
                Some((
                    self.family_rank(server.ip()),
                    infra_score(state.as_deref(), srtt, now),
                    server,
                ))
            })
            .collect();
        ranked.sort_by(|a, b| a.0.cmp(&b.0).then(a.1.cmp(&b.1)));
        ranked.into_iter().map(|(_, _, server)| server).collect()
    }

    /// `None` for an address not measured yet.
    pub(crate) fn srtt(&self, ip: IpAddr) -> Option<u32> {
        let hash = self.rtt.hash(&ip);
        self.rtt.lock_hashed(hash).get_hashed(hash, &ip).copied()
    }

    /// Exponential smoothing: a new sample counts one eighth, so one slow answer does not flip the
    /// order.
    pub(crate) fn record_rtt(&self, ip: IpAddr, sample: Duration) {
        let ms = sample.as_millis().min(u128::from(u32::MAX)) as u32;
        let hash = self.rtt.hash(&ip);
        let mut rtt = self.rtt.lock_hashed(hash);
        match rtt.get_mut_hashed(hash, &ip) {
            Some(old) => *old = ((u64::from(*old) * 7 + u64::from(ms)) / 8) as u32,
            None => rtt.put(ip, ms),
        }
    }

    /// Its RTT is at least the time waited; without this the server stays unmeasured and is asked
    /// first again next time.
    pub(crate) fn record_rtt_at_least(&self, ip: IpAddr, waited: Duration) {
        if self
            .srtt(ip)
            .is_none_or(|known| u128::from(known) < waited.as_millis())
        {
            self.record_rtt(ip, waited);
        }
    }

    /// Updates the RTT and clears the zone's failure record.
    pub(crate) fn infra_success(&self, ip: IpAddr, zone: &Name, rtt: Duration) {
        self.record_rtt(ip, rtt);
        self.infra_answered(ip, zone);
    }

    pub(crate) fn infra_answered(&self, ip: IpAddr, zone: &Name) {
        let mut key = [0; INFRA_KEY_MAX];
        let key = InfraKey::write(ip, zone, &mut key);
        self.infra.lock(key).pop(key);
    }

    /// An answer came, so it counts differently from a transport failure.
    pub(crate) fn infra_protocol_error(&self, ip: IpAddr, zone: &Name) {
        let now = Instant::now();
        self.edit_infra(ip, zone, |state| {
            state.last_protocol_error = Some(now);
            state.consecutive_failures = 0;
        });
    }

    /// Lowers the rank; repeated failures stop queries to it for a while.
    pub(crate) fn infra_fail(&self, ip: IpAddr, zone: &Name) {
        let now = Instant::now();
        self.edit_infra(ip, zone, |state| {
            if !state.down(now) {
                state.consecutive_failures = state.consecutive_failures.saturating_add(1);
            }
            state.last_fail = Some(now);
            state.probing_until = None;
        });
    }

    /// No answer came in `waited`. A server given less than its patience, since the query ran out
    /// of time, is not held at fault: whoever spent that time on slow servers first could take any
    /// server down.
    pub(crate) fn infra_timeout(
        &self,
        ip: IpAddr,
        zone: &Name,
        waited: Duration,
        per_server: Duration,
    ) {
        if waited < self.server_patience(ip).min(per_server) {
            self.record_rtt_at_least(ip, waited);
        } else {
            self.infra_fail(ip, zone);
        }
    }

    /// Creates the record first when there is none.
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
        infra.put(InfraKey(key.into()), state);
    }
}

/// Lower is tried first: RTT plus a failure penalty. The penalty is large enough to push failed
/// servers back without excluding them, so they return after `INFRA_FAIL_COOLDOWN`.
fn infra_score(state: Option<&InfraStat>, srtt_ms: Option<u32>, now: Instant) -> u64 {
    let base = u64::from(srtt_ms.unwrap_or(DEFAULT_RTT_MS));
    let Some(state) = state else {
        return base;
    };
    let recent = |at: Option<Instant>| {
        at.is_some_and(|at| now.saturating_duration_since(at) < INFRA_FAIL_COOLDOWN)
    };
    let transport_penalty = if state.cooling(now) {
        INFRA_FAIL_PENALTY_MS
    } else {
        0
    };
    let protocol_penalty = if recent(state.last_protocol_error) {
        INFRA_PROTOCOL_PENALTY_MS
    } else {
        0
    };
    base + transport_penalty + protocol_penalty
}

#[cfg(test)]
#[path = "../tests/unit/infra.rs"]
mod tests;
