use std::net::IpAddr;

use onetdns_core::{ClientInfo, IpNet, NetIndex, RateDecision, RateLimiter};

use crate::bucket::TokenBucket;

/// Per-address limits are useless against IPv6: a single /64 gives an attacker practically
/// unlimited sources. Keying by prefix makes them share one budget.
pub struct SubnetRateLimiter {
    inner: TokenBucket<IpAddr>,
    v4_prefix: u8,
    v6_prefix: u8,
    allow: NetIndex,
}

impl SubnetRateLimiter {
    /// `v4_prefix` is clamped to the family's maximum. IPv6 usually uses /56 or /64.
    pub fn new(per_second: u32, burst: u32, v4_prefix: u8, v6_prefix: u8) -> Option<Self> {
        Some(Self {
            inner: TokenBucket::new(per_second, burst)?,
            v4_prefix: v4_prefix.min(32),
            v6_prefix: v6_prefix.min(128),
            allow: NetIndex::default(),
        })
    }

    pub fn with_allow(mut self, allow: Vec<IpNet>) -> Self {
        self.allow = NetIndex::new(&allow);
        self
    }

    fn key(&self, ip: IpAddr) -> IpAddr {
        let prefix = if ip.is_ipv4() {
            self.v4_prefix
        } else {
            self.v6_prefix
        };
        onetdns_core::ipnet::mask_addr(ip, prefix)
    }
}

impl RateLimiter for SubnetRateLimiter {
    /// Exemptions are checked against the original address: after truncation an exempt range and
    /// its neighbours share a key, and the exemption would spread to them.
    fn check(&self, client: &ClientInfo) -> RateDecision {
        if self.allow.contains(&client.source_ip) {
            return RateDecision::Permit;
        }
        if self.inner.check(&self.key(client.source_ip)) {
            RateDecision::Permit
        } else {
            RateDecision::Throttle
        }
    }

    fn refund(&self, client: &ClientInfo) {
        if !self.allow.contains(&client.source_ip) {
            self.inner.refund(&self.key(client.source_ip));
        }
    }
}

#[cfg(test)]
#[path = "../tests/unit/subnet.rs"]
mod tests;
