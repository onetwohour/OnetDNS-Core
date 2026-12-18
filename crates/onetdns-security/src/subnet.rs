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
mod tests {
    use super::*;
    use onetdns_core::Transport;

    fn client(ip: &str) -> ClientInfo {
        ClientInfo {
            source_ip: ip.parse().unwrap(),
            client_id: None,
            transport: Transport::Do53Udp,
            authenticated: false,
        }
    }

    #[test]
    fn same_subnet_shares_budget() {
        let rl = SubnetRateLimiter::new(1, 2, 24, 56).unwrap();

        assert_eq!(rl.check(&client("203.0.113.1")), RateDecision::Permit);
        assert_eq!(rl.check(&client("203.0.113.99")), RateDecision::Permit);
        assert_eq!(rl.check(&client("203.0.113.250")), RateDecision::Throttle);

        assert_eq!(rl.check(&client("198.51.100.1")), RateDecision::Permit);
    }

    #[test]
    fn keys_keep_only_the_prefix_of_each_family() {
        let key = |v4, v6, ip: &str| {
            SubnetRateLimiter::new(1, 1, v4, v6)
                .unwrap()
                .key(ip.parse().unwrap())
                .to_string()
        };
        assert_eq!(key(24, 56, "203.0.113.77"), "203.0.113.0");
        assert_eq!(key(24, 56, "2001:db8:1:2ff::1"), "2001:db8:1:200::");
        assert_eq!(key(0, 0, "203.0.113.77"), "0.0.0.0");
        assert_eq!(key(0, 0, "2001:db8::1"), "::");
        assert_eq!(key(32, 128, "203.0.113.77"), "203.0.113.77");
        assert_eq!(key(32, 128, "2001:db8::1"), "2001:db8::1");
    }

    #[test]
    fn an_exempt_address_gives_its_subnet_nothing_back() {
        let rl = SubnetRateLimiter::new(1, 1, 24, 56)
            .unwrap()
            .with_allow(vec!["203.0.113.5/32".parse().unwrap()]);
        let neighbor = client("203.0.113.6");
        let exempt = client("203.0.113.5");
        assert_eq!(rl.check(&neighbor), RateDecision::Permit);
        assert_eq!(rl.check(&exempt), RateDecision::Permit);
        rl.refund(&exempt);
        assert_eq!(
            rl.check(&neighbor),
            RateDecision::Throttle,
            "예외 주소는 쓴 토큰이 없으니 /24 에 돌려줄 토큰도 없어야 합니다"
        );
    }
}
