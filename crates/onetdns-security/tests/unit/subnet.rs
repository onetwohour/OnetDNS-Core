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
