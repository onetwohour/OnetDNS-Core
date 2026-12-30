use super::*;

fn ip(s: &str) -> IpAddr {
    s.parse().unwrap()
}

/// What a limiter that lets in one more connection with this socket still lacks.
fn lack(limiter: &Arc<ConnectionLimiter>, socket: Socket) -> Option<Lack> {
    limiter.try_acquire(socket).err()
}

#[test]
fn connections_with_sockets_of_their_own_are_as_many_as_the_descriptors() {
    let limiter = Arc::new(ConnectionLimiter::new(|| 2, || usize::MAX));
    let [first, _second] = [Socket::Own; 2].map(|own| limiter.try_acquire(own).unwrap());
    assert_eq!(lack(&limiter, Socket::Own), Some(Lack::Descriptors));
    assert_eq!(lack(&limiter, Socket::Shared), None);

    drop(first);
    assert_eq!(
        lack(&limiter, Socket::Own),
        None,
        "닫힌 연결의 디스크립터를 돌려받지 못했습니다"
    );
}

#[test]
fn a_connection_refused_for_memory_keeps_no_descriptor() {
    let limiter = Arc::new(ConnectionLimiter::new(|| 2, || 3 * CONNECTION_BYTES));
    let first = limiter.try_acquire(Socket::Own).unwrap();
    for _ in 0..2 {
        assert_eq!(lack(&limiter, Socket::Own), Some(Lack::Memory));
        assert_eq!(lack(&limiter, Socket::Shared), None);
    }
    drop(first);
    assert_eq!(lack(&limiter, Socket::Own), None);
}

#[test]
fn a_place_passed_on_takes_or_returns_a_descriptor() {
    let limiter = Arc::new(ConnectionLimiter::new(|| 1, || 3 * CONNECTION_BYTES));
    let own = limiter.try_acquire(Socket::Own).unwrap();
    let shared = limiter.try_acquire(Socket::Shared).unwrap();
    assert!(
        shared.pass_on(Socket::Own).is_none(),
        "남지 않은 디스크립터를 주었습니다"
    );
    let shared = limiter
        .try_acquire(Socket::Shared)
        .expect("넘기지 못한 자리를 잃었습니다");

    let left = || {
        let sockets = limiter.sockets.load(Ordering::Relaxed);
        [limiter.places.held() / CONNECTION_BYTES, sockets]
    };
    let own = own.pass_on(Socket::Own).unwrap();
    assert_eq!(left(), [3, 1]);
    let was_own = own.pass_on(Socket::Shared).unwrap();
    assert_eq!(left(), [2, 0]);
    let was_shared = shared.pass_on(Socket::Own).unwrap();
    assert_eq!(left(), [3, 1]);
    assert_eq!(lack(&limiter, Socket::Shared), Some(Lack::Memory));
    drop(was_own);
    assert_eq!(left(), [2, 1]);
    drop(was_shared);
    assert_eq!(left(), [0, 0]);
}

#[test]
fn a_place_passed_on_to_one_that_takes_more_shows_as_over() {
    let limiter = Arc::new(ConnectionLimiter::new(|| 1, || 2 * CONNECTION_BYTES));
    let [first, second] = [Socket::Shared; 2].map(|kind| limiter.try_acquire(kind).unwrap());
    let _first = first.pass_on(Socket::Own).unwrap();
    assert!(limiter.is_over());
    drop(second);
    assert!(!limiter.is_over());
}

#[test]
fn connections_give_back_the_memory_that_others_come_to_need() {
    static MEMORY: AtomicUsize = AtomicUsize::new(5 * CONNECTION_BYTES);
    let memory = || MEMORY.load(Ordering::Relaxed);
    let limiter = Arc::new(ConnectionLimiter::new(|| usize::MAX, memory));
    let three = [Socket::Own, Socket::Shared, Socket::Own];
    let [first, second, _third] = three.map(|socket| limiter.try_acquire(socket).unwrap());
    assert_eq!(lack(&limiter, Socket::Own), Some(Lack::Memory));
    assert!(!limiter.is_over());

    MEMORY.store(3 * CONNECTION_BYTES - 1, Ordering::Relaxed);
    assert!(limiter.is_over());
    drop(first);
    assert!(limiter.is_over());
    drop(second);
    assert!(!limiter.is_over());
    assert_eq!(lack(&limiter, Socket::Own), Some(Lack::Memory));
}

#[test]
fn connections_borrow_what_other_holders_leave() {
    use Holder::*;
    for holder in [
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

    let contents = ConnectionLimiter::of_process().share();
    assert!(contents.resize(0, CONNECTION_BYTES));
    assert_eq!(memory() - OpenConnections.bytes(), lent - CONNECTION_BYTES);

    let managers = ConnectionLimiter::of_management();
    let before = memory();
    let _place = managers.try_acquire(Socket::Own).unwrap();
    assert_eq!(memory(), before - 2 * CONNECTION_BYTES);
    assert!(Arc::ptr_eq(&managers.contents, ControlRequests.budget()));
}

#[test]
fn management_connections_are_paid_with_the_requests_they_bring() {
    let budget = Arc::new(Budget::new(6 * CONNECTION_BYTES));
    let limiter = ConnectionLimiter::paid_by(|| usize::MAX, budget.clone(), budget.clone());
    let limiter = Arc::new(limiter);
    let first = limiter.try_acquire(Socket::Own).unwrap();
    let request = limiter.share();
    assert!(request.resize(0, 3 * CONNECTION_BYTES));
    assert_eq!(budget.unused(), CONNECTION_BYTES);
    assert_eq!(lack(&limiter, Socket::Own), Some(Lack::Memory));
    assert!(!limiter.is_over());

    let second = first.pass_on(Socket::Own).unwrap();
    assert_eq!(budget.unused(), CONNECTION_BYTES);
    drop(request);
    assert_eq!(lack(&limiter, Socket::Own), None);
    drop(second);
    assert_eq!(budget.used(), 0);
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
