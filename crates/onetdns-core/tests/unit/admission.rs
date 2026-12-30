use super::*;

fn ip(s: &str) -> IpAddr {
    s.parse().unwrap()
}

#[test]
fn a_full_limiter_refuses_until_a_connection_closes() {
    let limiter = ConnectionLimiter::new(2);
    let first = limiter.try_acquire().unwrap();
    let second = limiter.try_acquire().unwrap();
    assert!(limiter.try_acquire().is_none(), "한도를 넘겨 받았습니다");

    drop(first);
    assert!(
        limiter.try_acquire().is_some(),
        "닫힌 연결의 자리를 돌려받지 못했습니다"
    );
    drop(second);
}

#[test]
fn connections_take_half_the_descriptor_limit() {
    assert_eq!(
        ConnectionLimiter::default().max,
        crate::udp::descriptor_limit() / 2
    );
}

#[test]
fn client_network_is_the_ipv4_address_or_the_ipv6_64() {
    assert_eq!(
        client_network(ip("2001:db8:1:2:aaaa::1")),
        client_network(ip("2001:db8:1:2:bbbb::2"))
    );
    assert_eq!(
        client_network(ip("2001:db8:1:2:aaaa::1")),
        ip("2001:db8:1:2::")
    );
    assert_ne!(
        client_network(ip("2001:db8:1:2::1")),
        client_network(ip("2001:db8:1:3::1"))
    );
    assert_eq!(client_network(ip("::ffff:192.0.2.1")), ip("192.0.2.1"));
    assert_ne!(
        client_network(ip("192.0.2.1")),
        client_network(ip("192.0.2.2"))
    );
}
