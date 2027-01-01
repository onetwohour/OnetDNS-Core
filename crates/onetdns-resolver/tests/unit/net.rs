use super::*;

use std::net::SocketAddr;
use std::task::{Context, Poll, Waker};

use onetdns_core::places::Pool as Rooms;
use onetdns_forward::{Forwarder, Strategy};

use crate::alone::Alone;

static NONE_LEFT: Rooms = Rooms::new(|| 0);

#[test]
fn an_answer_to_an_earlier_ticket_does_not_count() {
    let (poller, blocking) = (Poller::new().unwrap(), Pool::new("test", Closures, 0));
    let net = LaneNet::new(&poller, &blocking);
    net.start(0, Now::read(), 0);
    let mut state = net.state.borrow_mut();
    let earlier = state.waits.ticket(0);
    let ticket = state.waits.ticket(0);
    state.waits.woken.push((ticket, Some(Arrival::Mail)));
    state.waits.woken.push((earlier, Some(Arrival::Lost)));
    assert_eq!(state.next_woken(), Some(0));
    assert!(matches!(state.waits.arrived, Some(Arrival::Mail)));
    assert_eq!(state.next_woken(), None);
    let ticket = state.waits.ticket(0);
    assert!(
        state.waits.arrived.is_none(),
        "앞서 기다린 것의 소식이 남았습니다"
    );
    state.waits.woken.push((ticket, Some(Arrival::Mail)));
    state.waits.list.clear();
    assert_eq!(state.next_woken(), None);
}

#[test]
fn a_panic_in_a_reactor_wakes_whoever_waits() {
    let (poller, blocking) = (Poller::new().unwrap(), Pool::new("test", Closures, 0));
    let net = LaneNet::new(&poller, &blocking);
    net.start(1, Now::read(), 0);
    let mut state = net.state.borrow_mut();
    assert_eq!(state.waits.outlive(|| 7), Some(7));
    assert_eq!(state.next_woken(), None);
    let panicked = state.waits.outlive(|| panic!("crafted answer"));
    assert_eq!(panicked, None::<()>);
    for slot in [1, 0] {
        assert_eq!(state.next_woken(), Some(slot));
        assert!(matches!(state.waits.arrived, Some(Arrival::Lost)));
    }
}

#[test]
fn a_query_that_waited_or_holds_room_or_is_alone_is_not_refused() {
    let (poller, blocking) = (Poller::new().unwrap(), Pool::new("test", Closures, 0));
    let net = LaneNet::new(&poller, &blocking);
    let admitted = |exchanges| {
        let upstreams = vec![SocketAddr::from(([127, 0, 0, 1], 5399)); exchanges];
        let forwarder = Forwarder::new(upstreams, Duration::from_secs(1));
        let base = forwarder.with_strategy(Strategy::Parallel).into();
        net.admit(Some(&base))
    };
    net.start(0, Now::read(), 0);
    assert!(admitted(1));
    net.limit_to(&NONE_LEFT);
    assert!(admitted(2), "자리를 쥔 질의를 물렸습니다");
    assert_eq!(net.held(), 2);

    net.start(1, Now::read(), 0);
    assert!(!admitted(1) && net.refused() && !net.has_room());
    net.end(0);
    assert!(net.has_room(), "혼자 남은 질의도 받지 않습니다");
    net.start(0, Now::read(), 0);
    assert!(admitted(9), "하나뿐인 질의를 물렸습니다");

    net.start(1, Now::read(), 0);
    net.lose_reactors();
    assert_eq!(net.next_woken(), Some(1));
    assert!(admitted(1), "기다렸던 질의를 물렸습니다");
}

#[test]
fn a_renewal_leaves_the_query_that_waits_for_room_as_it_is() {
    let (poller, blocking) = (Poller::new().unwrap(), Pool::new("test", Closures, 0));
    let net = LaneNet::new(&poller, &blocking);
    let base = Base::from(Forwarder::new(
        vec![([127, 0, 0, 1], 5399).into()],
        Duration::from_secs(1),
    ));
    net.start(0, Now::read(), 0);
    assert!(net.admit(Some(&base)));
    net.limit_to(&NONE_LEFT);
    let admitted = || net.admit(Some(&base));
    assert!(!net.renewing(1, Now::read(), 0, admitted));
    assert!(!net.refused(), "거절된 갱신의 자리를 기다립니다");
    net.end(1);

    net.start(1, Now::read(), 0);
    assert!(!admitted());
    for run in [&admitted as &dyn Fn() -> bool, &|| true] {
        net.renewing(2, Now::read(), 0, run);
        assert!(net.refused() && !net.has_room());
        net.end(2);
    }
    net.end(0);
    assert!(net.has_room());
}

#[test]
fn a_query_without_room_is_not_asked() {
    let (poller, blocking) = (Poller::new().unwrap(), Pool::new("test", Closures, 0));
    let net = Rc::new(LaneNet::new(&poller, &blocking));
    let forwarder = Forwarder::new(vec![([127, 0, 0, 1], 5399).into()], Duration::from_secs(1));
    let base = Base::from(forwarder);
    net.start(0, Now::read(), 0);
    assert!(net.admit(Some(&base)));
    net.limit_to(&NONE_LEFT);
    net.start(1, Now::read(), 0);
    let trace = &Trace::default();
    let cx = Cx { net: &net, trace };
    let request = crate::cache::testing::query("waits.example");
    let asked = std::pin::pin!(cx.resolve(&base, &request));
    let refused = asked.poll(&mut Context::from_waker(Waker::noop()));
    let full = matches!(
        refused,
        Poll::Ready(ResolveOutcome::Failure(ResolveFailure::Full))
    );
    assert!(full);
}

#[test]
fn a_query_takes_room_for_its_own_bytes_too() {
    let (poller, blocking) = (Poller::new().unwrap(), Pool::new("test", Closures, 0));
    let net = LaneNet::new(&poller, &blocking);
    let forwarder = Forwarder::new(vec![([127, 0, 0, 1], 5399).into()], Duration::from_secs(1));
    let base = Base::from(forwarder);
    for (bytes, asking, copied) in [
        (0, 1, 1),
        (EXCHANGE_BYTES - 1, 1, 1),
        (3 * EXCHANGE_BYTES, 4, 7),
    ] {
        for (base, held) in [(Some(&base), asking), (None, copied)] {
            net.start(0, Now::read(), bytes);
            assert!(net.admit(base));
            assert_eq!(net.held(), held, "{bytes} 바이트");
            net.end(0);
        }
    }
    net.start(0, Now::read(), 0);
    assert!(net.admit(Some(&base)));
    net.start(1, Now::read(), EXCHANGE_BYTES);
    static SMALL: Rooms = Rooms::new(|| 7);
    net.limit_to(&SMALL);
    assert!(!net.admit(None), "질의의 사본이 들어갈 자리가 없습니다");
    assert!(net.refused() && !net.has_room());
    static ENOUGH: Rooms = Rooms::new(|| 8);
    net.limit_to(&ENOUGH);
    assert!(net.has_room());
}

#[test]
fn a_query_asked_alone_gives_its_room_back() {
    let (poller, blocking) = (Poller::new().unwrap(), Pool::new("test", Closures, 0));
    let net = Rc::new(LaneNet::new(&poller, &blocking));
    let mut asked = Alone::new(&net);
    asked.ask(async { (net.admit(None), net.held()) });
    assert_eq!(asked.next(None), Some((true, 1)));
    assert_eq!(net.held(), 0);
}
