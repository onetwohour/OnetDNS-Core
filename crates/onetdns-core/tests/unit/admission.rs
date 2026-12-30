use super::*;

fn ip(s: &str) -> IpAddr {
    s.parse().unwrap()
}

#[test]
fn a_full_limiter_refuses_until_a_connection_closes() {
    let limiter = Arc::new(ConnectionLimiter::new(2, || usize::MAX));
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
fn connections_give_back_the_memory_that_others_come_to_need() {
    static MEMORY: AtomicUsize = AtomicUsize::new(3 * CONNECTION_BYTES);
    let memory = || MEMORY.load(Ordering::Relaxed);
    let limiter = Arc::new(ConnectionLimiter::new(usize::MAX, memory));
    let [first, second, _third] = [(); 3].map(|()| limiter.try_acquire().unwrap());
    assert!(limiter.try_acquire().is_none() && !limiter.is_over());

    MEMORY.store(2 * CONNECTION_BYTES - 1, Ordering::Relaxed);
    assert!(limiter.is_over());
    drop(first);
    assert!(limiter.is_over());
    drop(second);
    assert!(!limiter.is_over() && limiter.try_acquire().is_none());
}

#[test]
fn connections_borrow_what_other_holders_leave() {
    use Holder::*;
    for holder in [
        QuicConnections,
        Connections,
        ControlRequests,
        DohRequests,
        UpstreamResponses,
        HandshakeMessages,
        QueryLogWrites,
    ] {
        let lender = Share::new(holder.budget().clone());
        let before = memory();
        assert!(lender.resize(0, CONNECTION_BYTES));
        assert_eq!(memory(), before - CONNECTION_BYTES, "{holder:?}");
    }
    let lent = memory() - OpenConnections.bytes();
    assert_eq!(lent, 7 * OpenConnections.bytes());

    let contents = ConnectionLimiter::default().share();
    assert!(contents.resize(0, CONNECTION_BYTES));
    assert_eq!(memory() - OpenConnections.bytes(), lent - CONNECTION_BYTES);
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
