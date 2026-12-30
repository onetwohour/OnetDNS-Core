use std::net::IpAddr;

use onetdns_core::{ClientInfo, IpNet, NetIndex, RateDecision, RateLimiter};

use crate::bucket::TokenBucket;

/// One budget per source address. Unsuitable for many clients behind NAT; use the subnet limiter
/// there.
pub struct KeyedRateLimiter {
    inner: TokenBucket<IpAddr>,

    allow: NetIndex,
}

impl KeyedRateLimiter {
    /// Rate 0 returns `None`, meaning no limit.
    pub fn new(per_second: u32, burst: u32) -> Option<Self> {
        Some(Self {
            inner: TokenBucket::new(per_second, burst)?,
            allow: NetIndex::default(),
        })
    }

    /// For trusted sources such as internal monitoring.
    pub fn with_allow(mut self, allow: Vec<IpNet>) -> Self {
        self.allow = NetIndex::new(&allow);
        self
    }
}

impl RateLimiter for KeyedRateLimiter {
    fn check(&self, client: &ClientInfo) -> RateDecision {
        if self.allow.contains(&client.source_ip) {
            return RateDecision::Permit;
        }
        if self.inner.check(&client.source_ip) {
            RateDecision::Permit
        } else {
            RateDecision::Throttle
        }
    }

    fn refund(&self, client: &ClientInfo) {
        if !self.allow.contains(&client.source_ip) {
            self.inner.refund(&client.source_ip);
        }
    }
}

#[cfg(test)]
#[path = "../tests/unit/rate.rs"]
mod tests;
