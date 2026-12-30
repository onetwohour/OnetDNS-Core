use super::*;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::time::Duration;

use onetdns_proto::{Name, RecordType};

use crate::testing::{name_key, ns_addr_key};
use crate::Recursor;

impl TtlLifetime {
    pub(crate) fn remaining(self, now_millis: u64) -> Option<std::time::Duration> {
        let millis = self.expires_at_millis.checked_sub(now_millis)?;
        (millis > 0).then(|| std::time::Duration::from_millis(millis))
    }

    /// For tests of the expiry path.
    pub(crate) fn expired() -> Self {
        Self {
            expires_at_millis: 0,
        }
    }
}

#[test]
fn cache_time_is_uptime_in_milliseconds() {
    let before = onetdns_core::uptime().as_millis();
    let now = u128::from(cache_now_millis());
    let after = onetdns_core::uptime().as_millis();
    assert!(
        (before..=after).contains(&now),
        "재귀 캐시의 시각이 부팅 이후 밀리초가 아닙니다: {now}, 앞뒤 {before}..{after}"
    );
}

#[test]
fn configured_max_ttl_bounds_every_recursive_cache() {
    assert_eq!(
        Recursor::new(vec![], Duration::from_secs(1))
            .with_recursive_cache_ttl_max(0)
            .recursive_cache_ttl_max,
        0
    );
    assert_eq!(
        Recursor::new(vec![], Duration::from_secs(1))
            .with_recursive_cache_ttl_max(u32::MAX)
            .recursive_cache_ttl_max,
        u32::MAX
    );

    let rec = Recursor::new(vec![], Duration::from_secs(1)).with_recursive_cache_ttl_max(5);
    let zone = Name::from_str("example").unwrap();
    let address = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1));
    let ns = Name::from_str("ns.configured.example").unwrap();
    let key = name_key("ns.configured.example");
    let addr_key = ns_addr_key("ns.configured.example");

    rec.ns_addr_store(&ns, RecordType::A, &[address], 300);
    rec.deleg_store(&zone, &[SocketAddr::new(address, 53)], 300);
    rec.dnskey_store(key.clone(), vec![], vec![], 300);

    let now = cache_now_millis();
    let configured_max = Duration::from_secs(5);
    assert!(
        rec.ns_addr_cache
            .lock(&addr_key)
            .peek(&addr_key)
            .unwrap()
            .lifetime
            .remaining(now)
            .unwrap()
            <= configured_max
    );
    assert!(
        rec.deleg_cache
            .lock(&zone.canonical_key())
            .peek(&zone.canonical_key())
            .unwrap()
            .lifetime
            .remaining(now)
            .unwrap()
            <= configured_max
    );
    assert!(
        rec.dnskey_cache
            .lock(&key)
            .peek(&key)
            .unwrap()
            .lifetime
            .remaining(now)
            .unwrap()
            <= configured_max
    );
}
