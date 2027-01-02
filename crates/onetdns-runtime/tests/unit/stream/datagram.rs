use std::collections::HashSet;
use std::io::Read;
use std::net::{TcpListener, TcpStream, UdpSocket};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{mpsc, Arc};
use std::time::{Duration, Instant};

use onetdns_core::admission::{ConnectionLimiter, CONNECTION_BYTES};
use onetdns_core::tcp::DRAIN_LIMIT;
use onetdns_core::test_time::{wait_until, WAIT};

use crate::stream::{PlainDns, StreamConfig, StreamListener, Streams};
use crate::testing::{
    error_count, id, loopback_client, query_wire, seen, Correspondent, EchoA, Finish, Letters,
    Script, KEPT, LOOPBACK,
};
use crate::Handler;

fn start(handler: Arc<dyn Handler>, connections: Arc<ConnectionLimiter>) -> Streams {
    let config = StreamConfig {
        loops: 1,
        pin_cores: false,
        connections,
        ..StreamConfig::default()
    };
    Streams::start(handler, &config).unwrap()
}

fn of_process() -> Arc<ConnectionLimiter> {
    onetdns_core::quota::clients().clone()
}

fn sockets<const COUNT: usize>() -> Vec<UdpSocket> {
    [(); COUNT]
        .map(|()| onetdns_core::udp::bind(LOOPBACK).unwrap())
        .into()
}

fn serve(handler: Arc<dyn Handler>, letters: &Letters) -> StreamListener<UdpSocket> {
    let streams = start(handler, of_process());
    streams.listen_udp(sockets::<1>(), letters.clone()).unwrap()
}

fn serve_letters() -> (Letters, StreamListener<UdpSocket>) {
    let letters = Letters::default();
    let listener = serve(Arc::new(EchoA::default()), &letters);
    (letters, listener)
}

#[test]
fn a_datagram_reaches_the_connection_it_names() {
    let (letters, listener) = serve_letters();
    let clients = [1, 2, 3].map(|route| Correspondent::opened(listener.addr(), route));
    for client in clients.iter().rev() {
        assert!(client.is_connected());
    }
    assert_eq!(letters.0.opened.lock().unwrap().len(), 3);
}

#[test]
fn a_connection_is_reached_by_either_route_of_a_datagram() {
    let (letters, listener) = serve_letters();
    let client = Correspondent::of(listener.addr(), 1);
    client.send(b'f', b"!");
    assert_eq!([client.hears(), client.hears()], ["first", "!"]);
    client.send(b'f', b"?");
    assert_eq!(client.hears(), "?");
    client.with_route(1u64.reverse_bits()).send(b'd', b"+");
    assert_eq!(client.hears(), "+");
    assert_eq!(letters.0.opened.lock().unwrap().len(), 1);
}

#[test]
fn the_service_decides_about_a_datagram_of_no_connection() {
    let (letters, listener) = serve_letters();
    let client = Correspondent::of(listener.addr(), 1);
    for unanswered in [&b"!"[..], b"d", b"d12345678q", b""] {
        client.socket.send(unanswered).unwrap();
    }
    client.send(b'?', b"");
    assert_eq!(client.hears(), "who, asks 0");
    assert!(letters.0.opened.lock().unwrap().is_empty());
}

#[test]
fn a_datagram_longer_than_the_protocol_has_does_no_harm() {
    let (_letters, listener) = serve_letters();
    let client = Correspondent::opened(listener.addr(), 1);
    client.send(b'd', &[b'k'; 1_500]);
    assert!(client.is_connected());
}

#[test]
fn a_connection_does_not_follow_its_client_to_another_address() {
    let (_letters, listener) = serve_letters();
    let client = Correspondent::opened(listener.addr(), 1);
    let refused = error_count("letters", "connection_migration");
    let elsewhere = Correspondent::of(listener.addr(), 1);
    elsewhere.send(b'd', b"e");
    wait_until(
        "다른 주소의 데이터그램을 기록하지 않았습니다",
        || error_count("letters", "connection_migration") > refused,
    );
    assert!(client.is_connected());
}

#[test]
fn a_datagram_reaches_no_connection_of_another_listener() {
    let streams = start(Arc::new(EchoA::default()), of_process());
    let [mine, other] = [(); 2].map(|()| {
        let listener = streams.listen_udp(sockets::<1>(), Letters::default());
        listener.unwrap()
    });
    let client = Correspondent::opened(mine.addr(), 1);
    for (listener, connected) in [(&other, false), (&mine, true)] {
        client.socket.connect(listener.addr()).unwrap();
        assert_eq!(client.is_connected(), connected);
    }
    let same = Correspondent::of(other.addr(), 1);
    same.send(b'o', b"!");
    assert!(!same.is_connected(), "같은 경로를 두 번 내주었습니다");
}

#[test]
fn a_source_to_ignore_loses_its_connection_in_silence() {
    let (letters, listener) = serve_letters();
    let client = Correspondent::opened(listener.addr(), 1);
    let elsewhere = Correspondent::of(listener.addr(), 1);
    let ignore = |ignoring| letters.0.ignoring.store(ignoring, Ordering::SeqCst);
    let timeout = Some(Duration::from_millis(200));
    for (sender, connected) in [(&elsewhere, true), (&client, false)] {
        ignore(true);
        sender.send(b'?', b"!");
        sender.socket.set_read_timeout(timeout).unwrap();
        assert!(sender.socket.recv(&mut [0; 8]).is_err());
        ignore(false);
        client.socket.set_read_timeout(Some(WAIT)).unwrap();
        assert_eq!(client.is_connected(), connected);
    }
}

#[test]
fn every_way_to_an_answer_leads_back_to_the_stream() {
    let script = Arc::new(Script::new(Finish::Answer));
    let listener = serve(script.clone(), &Letters::default());
    let client = Correspondent::opened(listener.addr(), 1);
    let answered = |at, name| {
        client.asks(&query_wire(at, name));
        id(&client.receives()) == at
    };
    assert!(answered(1, "hit.example"), "바로 한 답");
    assert!(answered(2, "miss.example"), "레인의 답");
    script.transfers.store(true, Ordering::SeqCst);
    assert!(answered(3, "miss.example"), "풀의 답");
}

#[test]
fn a_query_without_an_answer_ends_alone() {
    let script = Arc::new(Script::new(Finish::Drop));
    let listener = serve(script, &Letters::default());
    let client = Correspondent::opened(listener.addr(), 1);
    client.asks(&query_wire(1, "miss.example"));
    assert_eq!(client.hears(), "none");
    assert!(client.is_connected());
}

#[test]
fn a_query_the_pool_has_no_memory_for_ends_alone() {
    let script = Arc::new(Script::new(Finish::Never));
    let connections = Arc::new(ConnectionLimiter::new(|| 1, || usize::MAX));
    let streams = start(script.clone(), connections.clone());
    let listener = streams.listen_udp(sockets::<1>(), Letters::default());
    let listener = listener.unwrap();
    let client = Correspondent::opened(listener.addr(), 1);
    script.transfers.store(true, Ordering::SeqCst);
    let shares = [(); 2].map(|()| connections.share());
    assert!(shares[0].resize(0, shares[0].room()));
    assert!(shares[1].resize(0, 1));
    client.asks(&query_wire(1, "miss.example"));
    assert_eq!(client.hears(), "silent");
    assert!(client.is_connected());
}

#[test]
fn a_query_waits_until_the_lane_has_room() {
    let script = Arc::new(Script::new(Finish::Never));
    let listener = serve(script.clone(), &Letters::default());
    let client = Correspondent::opened(listener.addr(), 1);
    script.room.store(0, Ordering::SeqCst);
    client.asks(&query_wire(1, "miss.example"));
    wait_until("레인에 자리가 있었습니다", || {
        !seen(&script.full).is_empty()
    });
    client.send(b'd', b"");
    assert!(seen(&script.taken).is_empty());
    script.room.store(1, Ordering::SeqCst);
    client.send(b'd', b"");
    wait_until("자리가 나도 묻지 않았습니다", || {
        !seen(&script.taken).is_empty()
    });
    let asked = [&script.full, &script.taken].map(|queries| seen(queries)[0]);
    assert_eq!(asked[0], asked[1], "받은 시각이 바뀌었습니다");
    script.finish(Finish::Answer);
    assert_eq!(id(&client.receives()), 1);
}

#[test]
fn a_new_datagram_does_not_let_a_query_that_waits_jump_the_queue() {
    let script = Arc::new(Script::new(Finish::Never));
    let listener = serve(script.clone(), &Letters::default());
    let clients = [1, 2].map(|route| Correspondent::opened(listener.addr(), route));
    script.room.store(0, Ordering::SeqCst);
    for (client, id) in clients.iter().zip(1..) {
        client.asks(&query_wire(id, "miss.example"));
        wait_until("레인에 자리가 있었습니다", || {
            seen(&script.full).iter().any(|query| query.0 == id)
        });
    }
    script.room.store(1, Ordering::SeqCst);
    clients[1].send(b'd', b"");
    wait_until("자리가 나도 묻지 않았습니다", || {
        !seen(&script.taken).is_empty()
    });
    assert_eq!(seen(&script.taken)[0].0, 1);
}

#[test]
fn a_query_is_received_when_its_datagram_comes() {
    let script = Arc::new(Script::new(Finish::Answer));
    let listener = serve(script.clone(), &Letters::default());
    let client = Correspondent::opened(listener.addr(), 1);
    let asked = Instant::now();
    client.asks(&query_wire(1, "miss.example"));
    client.receives();
    assert!(seen(&script.taken)[0].1 >= asked);
}

#[test]
fn each_handshake_gets_a_turn() {
    let (_letters, listener) = serve_letters();
    let clients = [1, 2, 3].map(|route| Correspondent::of(listener.addr(), route));
    for client in &clients {
        client.send(b'o', b"h!h");
    }
    for client in &clients {
        for words in ["shaken", "!", "shaken"] {
            assert_eq!(client.hears(), words);
        }
    }
}

#[test]
fn an_answer_does_not_wait_for_the_handshake_of_another() {
    let (letters, listener) = serve_letters();
    let clients = [1, 2, 3].map(|route| Correspondent::opened(listener.addr(), route));
    let (pass, passes) = mpsc::sync_channel(0);
    *letters.0.passes.lock().unwrap() = Some(passes);
    let release = || {
        wait_until("연결이 차례를 기다리지 않습니다", || {
            pass.try_send(()).is_ok()
        })
    };
    clients[0].send(b'd', b"pp");
    release();
    clients[1].send(b'd', b"hp");
    clients[2].send(b'd', b"!");
    release();
    assert_eq!(clients[2].hears(), "!");
    release();
    assert_eq!(clients[1].hears(), "shaken");
}

#[test]
fn a_session_that_panics_takes_only_its_connection_along() {
    let (_letters, listener) = serve_letters();
    let clients = [1, 2].map(|route| Correspondent::opened(listener.addr(), route));
    clients[0].send(b'd', b"x");
    assert!(!clients[0].is_connected());
    assert!(clients[1].is_connected());
    assert!(Correspondent::opened(listener.addr(), 1).is_connected());
}

#[test]
fn a_session_hears_of_its_timeout_and_ends_without_one() {
    let (_letters, listener) = serve_letters();
    let client = Correspondent::opened(listener.addr(), 1);
    client.send(b'd', b"t");
    assert_eq!(client.hears(), "late");
    assert!(client.is_connected());
    client.send(b'd', b"e");
    wait_until("끝난 연결이 남아 있습니다", || {
        !client.is_connected()
    });
}

#[test]
fn a_session_knows_what_it_may_come_to_hold() {
    let letters = Letters::default();
    let connections = Arc::new(ConnectionLimiter::new(|| 1, || usize::MAX));
    let streams = start(Arc::new(EchoA::default()), connections.clone());
    let listener = streams.listen_udp(sockets::<1>(), letters.clone()).unwrap();
    let client = Correspondent::opened(listener.addr(), 1);
    let last = || *letters.0.rooms.lock().unwrap().last().unwrap();
    let whole = last();
    assert_eq!(letters.0.rooms.lock().unwrap()[0], whole);
    assert_eq!(connections.share().room(), whole);
    client.send(b'd', b"k!");
    assert_eq!(client.hears(), "!");
    assert_eq!(last(), whole - KEPT);
    assert_eq!(connections.share().room(), whole - KEPT);
    client.send(b'd', b"r");
    assert_eq!(
        client.hears(),
        "room",
        "늘어난 자리를 다음 차례에 알렸습니다"
    );
}

#[test]
fn a_connection_that_alone_outgrows_the_budget_is_told_so() {
    let connections = Arc::new(ConnectionLimiter::new(|| 1, || usize::MAX));
    let streams = start(Arc::new(EchoA::default()), connections.clone());
    let listener = streams.listen_udp(sockets::<1>(), Letters::default());
    let listener = listener.unwrap();
    let whole = connections.share().room();
    let client = Correspondent::opened(listener.addr(), 1);
    client.send(b'd', b"k!");
    assert_eq!(client.hears(), "!");
    client.send(b'd', b"m");
    assert_eq!(client.hears(), "Overload");
    assert!(!client.is_connected());
    assert_eq!(connections.share().room(), whole);
}

mod limit {
    use super::*;

    fn with_room(max_sockets: usize, memory: fn() -> usize) -> Streams {
        let connections = Arc::new(ConnectionLimiter::new(move || max_sockets, memory));
        start(Arc::new(EchoA::default()), connections)
    }

    #[test]
    fn a_new_connection_replaces_one_nobody_uses() {
        let streams = with_room(0, || 2 * CONNECTION_BYTES);
        let listener = streams.listen_udp(sockets::<1>(), Letters::default());
        let listener = listener.unwrap();
        let used = Correspondent::opened(listener.addr(), 1);
        used.asks(&query_wire(1, "example.com"));
        used.receives();
        let unused = Correspondent::opened(listener.addr(), 2);
        let limited = error_count("letters", "connection_limit");
        let new = Correspondent::opened(listener.addr(), 3);
        assert_eq!(unused.hears(), "Overload");
        assert!(!unused.is_connected());
        assert!(used.is_connected() && new.is_connected());
        assert!(error_count("letters", "connection_limit") > limited);
    }

    #[test]
    fn a_service_hears_that_a_new_connection_would_replace_another() {
        let streams = with_room(0, || CONNECTION_BYTES);
        let listener = streams.listen_udp(sockets::<1>(), Letters::default());
        let listener = listener.unwrap();
        let [first, second] = [1, 2].map(|route| Correspondent::of(listener.addr(), route));
        first.send(b'f', b"!");
        assert_eq!([first.hears(), first.hears()], ["first", "!"]);
        second.send(b'f', b"!");
        assert_eq!(second.hears(), "full");
        assert!(first.is_connected());
        first.send(b'd', b"e");
        wait_until("닫힌 연결의 자리가 비지 않았습니다", || {
            second.send(b'f', b"!");
            second.hears() == "first"
        });
    }

    #[test]
    fn a_connection_that_needs_a_descriptor_does_not_replace_one_without() {
        let streams = with_room(0, || usize::MAX);
        let listener = streams.listen_udp(sockets::<1>(), Letters::default());
        let listener = listener.unwrap();
        let client = Correspondent::opened(listener.addr(), 1);
        let tcp = TcpListener::bind(LOOPBACK).unwrap();
        let tcp = streams.listen(vec![tcp], PlainDns::new(None)).unwrap();
        let mut refused = TcpStream::connect(tcp.addr()).unwrap();
        refused.set_read_timeout(Some(WAIT)).unwrap();
        assert_eq!(refused.read(&mut [0; 1]).unwrap(), 0);
        assert!(client.is_connected());
    }

    #[test]
    fn either_kind_gives_its_memory_to_the_other() {
        static ROOM: AtomicUsize = AtomicUsize::new(2 * CONNECTION_BYTES);
        let streams = with_room(1, || ROOM.load(Ordering::SeqCst));
        let listener = streams.listen_udp(sockets::<1>(), Letters::default());
        let listener = listener.unwrap();
        let tcp = TcpListener::bind(LOOPBACK).unwrap();
        let tcp = streams.listen(vec![tcp], PlainDns::new(None)).unwrap();
        let shared = [1, 2].map(|route| Correspondent::opened(listener.addr(), route));
        let mut own = TcpStream::connect(tcp.addr()).unwrap();
        for closed in &shared {
            assert_eq!(closed.hears(), "Overload");
        }
        let next = [3, 4].map(|route| Correspondent::opened(listener.addr(), route));
        own.set_read_timeout(Some(WAIT)).unwrap();
        assert_eq!(own.read(&mut [0; 1]).unwrap(), 0);
        assert!(next.iter().all(Correspondent::is_connected));
    }
}

mod stop {
    use super::*;

    #[test]
    fn a_stopped_listener_reads_until_its_connections_are_done() {
        let (_letters, mut listener) = serve_letters();
        let addr = listener.addr();
        let [idle, busy] = [1, 2].map(|route| Correspondent::opened(addr, route));
        busy.send(b'd', b"u!");
        assert_eq!(busy.hears(), "!");
        listener.signal_stop();
        for client in [&idle, &busy] {
            assert_eq!(client.hears(), "stop");
        }
        assert_eq!(idle.hears(), "Stopped");
        let late = Correspondent::of(addr, 3);
        late.send(b'o', b"!");
        assert!(busy.is_connected() && !listener.drained());
        busy.send(b'd', b"v");
        assert_eq!(busy.hears(), "Stopped");
        listener.drain();
        assert!(listener.drained());
        late.socket.set_nonblocking(true).unwrap();
        assert!(late.socket.recv(&mut [0; 8]).is_err());
        onetdns_core::udp::bind(addr).expect("멈춘 뒤에도 포트를 쥐고 있습니다");
    }

    #[test]
    fn a_stopped_listener_waits_for_the_answers() {
        wait_until("답한 뒤에도 기다립니다", || {
            let script = Arc::new(Script::new(Finish::Never));
            let mut listener = serve(script.clone(), &Letters::default());
            let client = Correspondent::opened(listener.addr(), 1);
            client.asks(&query_wire(1, "miss.example"));
            wait_until("레인이 질의를 받지 않았습니다", || {
                !seen(&script.taken).is_empty()
            });
            let stopped = Instant::now();
            listener.signal_stop();
            assert_eq!(client.hears(), "stop");
            script.finish(Finish::Answer);
            assert_eq!(id(&client.receives()), 1);
            assert_eq!(client.hears(), "Stopped");
            listener.drain();
            stopped.elapsed() < DRAIN_LIMIT
        });
    }

    #[test]
    fn a_stopped_listener_does_not_wait_forever() {
        let script = Arc::new(Script::new(Finish::Never));
        let mut listener = serve(script.clone(), &Letters::default());
        let addr = listener.addr();
        let [unfinished, unanswered] = [1, 2].map(|route| Correspondent::opened(addr, route));
        unfinished.send(b'd', b"u!");
        assert_eq!(unfinished.hears(), "!");
        unanswered.asks(&query_wire(1, "miss.example"));
        wait_until("레인이 질의를 받지 않았습니다", || {
            !seen(&script.taken).is_empty()
        });
        let recorded = error_count("letters", "drain");
        let started = Instant::now();
        listener.stop_reading();
        let took = started.elapsed();
        assert!(took >= DRAIN_LIMIT && took < WAIT);
        for client in [unfinished, unanswered] {
            assert_eq!([client.hears(), client.hears()], ["stop", "Stopped"]);
        }
        assert!(error_count("letters", "drain") > recorded);
    }

    #[test]
    fn a_connection_that_is_closing_does_not_hold_up_a_stop() {
        let (_letters, mut listener) = serve_letters();
        let client = Correspondent::opened(listener.addr(), 1);
        client.send(b'd', b"c");
        assert_eq!(client.hears(), "Overload");
        let started = Instant::now();
        listener.stop_reading();
        assert!(started.elapsed() < WAIT);
    }

    #[test]
    fn another_listener_takes_over_the_socket() {
        let streams = start(Arc::new(EchoA::default()), of_process());
        let serve = |sockets| streams.listen_udp(sockets, Letters::default()).unwrap();
        let mut old = serve(sockets::<1>());
        let handed = old.sockets().unwrap();
        old.stop_reading();
        let new = serve(handed);
        assert_eq!(new.addr(), old.addr());
        assert!(Correspondent::opened(new.addr(), 1).is_connected());
    }
}

#[test]
fn listeners_with_few_sockets_share_the_loops() {
    let config = StreamConfig {
        loops: 3,
        pin_cores: false,
        ..StreamConfig::default()
    };
    let streams = Streams::start(Arc::new(EchoA::default()), &config).unwrap();
    let letters = Letters::default();
    let listeners = [sockets::<2>(), sockets::<1>()]
        .map(|sockets| streams.listen_udp(sockets, letters.clone()).unwrap());
    let addrs: Vec<_> = listeners
        .iter()
        .flat_map(|listener| listener.sockets().unwrap())
        .map(|socket| socket.local_addr().unwrap())
        .collect();
    let asked = addrs.iter().map(|addr| {
        let stranger = Correspondent::of(*addr, 9);
        stranger.send(b'?', b"");
        stranger.hears()
    });
    assert!(asked.eq(["who, asks 0", "who, asks 1", "who, asks 0"]));
    for (route, addr) in (1..).zip(&addrs) {
        Correspondent::opened(*addr, route);
    }
    let opened = letters.0.opened.lock().unwrap();
    let (places, threads): (Vec<_>, HashSet<_>) = opened.iter().copied().unzip();
    assert_eq!(places, [0, 1, 0]);
    assert_eq!(threads.len(), 3);
}

#[test]
fn a_stray_datagram_does_not_keep_the_loop_from_the_rest() {
    let (_letters, listener) = serve_letters();
    let client = Correspondent::opened(listener.addr(), 1);
    // The answer to a client that has gone comes back as an error on some systems.
    let gone = loopback_client();
    gone.send_to(b"?12345678", listener.addr()).unwrap();
    drop(gone);
    for _ in 0..3 {
        assert!(client.is_connected());
    }
}
