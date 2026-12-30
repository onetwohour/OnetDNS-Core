use std::cell::RefCell;
use std::net::TcpListener;
use std::sync::atomic::Ordering;
use std::sync::mpsc;

use onetdns_core::workers::Pool;
use onetdns_core::IpNet;

use super::super::fallback::Resolve;
use super::super::inbox::{Event, Inbox};
use super::super::{PlainDns, Service};
use super::*;
use crate::testing::{
    framed, query_wire, seen, v2_ipv4, wait_until, Commands, Finish, Script, LOOPBACK,
};
use crate::Handler;

const IDLE: Duration = Duration::from_secs(4);

/// A connection whose clock only the test moves.
struct Driven<'a, 'b> {
    start: Instant,
    client: &'b mut TcpStream,
    connection: Connection,
    engine: &'b mut Engine<'a>,
    cx: &'b mut Context<'a>,
    script: &'b Script,
}

impl Driven<'_, '_> {
    fn at(&self, seconds: u64) -> Instant {
        self.start + Duration::from_secs(seconds)
    }

    fn read(&mut self, bytes: &[u8], seconds: u64) -> bool {
        self.client.write_all(bytes).unwrap();
        let mut input = vec![0; bytes.len()];
        while self.connection.stream.peek(&mut input).unwrap() < bytes.len() {}
        self.cx.now.instant = self.at(seconds);
        self.connection.read(&mut input, self.engine, self.cx) && self.connection.settle(self.cx)
    }

    fn send(&mut self, seconds: u64) -> bool {
        self.cx.now.instant = self.at(seconds);
        self.connection.send(&mut [], self.engine, self.cx) && self.connection.settle(self.cx)
    }

    fn due(&self) -> Option<Instant> {
        self.connection.due(Some(IDLE))
    }
}

fn driven(trusted_proxies: Option<Vec<IpNet>>, test: impl FnOnce(Driven<'_, '_>)) {
    driven_by(PlainDns::new(trusted_proxies), test);
}

fn driven_by(service: impl Service, test: impl FnOnce(Driven<'_, '_>)) {
    let listener = TcpListener::bind(LOOPBACK).unwrap();
    let mut client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
    let (stream, peer) = listener.accept().unwrap();
    let now = Now::read();
    let connections = Arc::new(ConnectionLimiter::new(1, || usize::MAX));
    let service = Box::new(service);
    let session = service.open(peer).unwrap();
    let accepted = Accepted {
        stream,
        peer,
        place: connections.try_acquire().unwrap(),
        listener: Arc::new(Listener::new(service, mpsc::channel().0, mpsc::channel().0)),
    };
    let connection = Connection::new(accepted, session, Tag::default(), now.instant);
    let script = Arc::new(Script::new(Finish::Never));
    let resolve = Resolve {
        handler: script.clone(),
        inbox: Arc::new(Inbox::new().unwrap()),
    };
    let fallbacks = Pool::taking_turns("test-spare", resolve, usize::MAX);
    let poller = Poller::new().unwrap();
    let mut engine = Engine {
        lane: script.lane(&poller),
        writer: Writer::new(),
    };
    let mut cx = Context {
        poller: &poller,
        fallbacks: &fallbacks,
        connections: &connections,
        out: Vec::new(),
        now,
        idle: Some(IDLE),
    };
    test(Driven {
        start: now.instant,
        client: &mut client,
        connection,
        engine: &mut engine,
        cx: &mut cx,
        script: &script,
    });
}

#[test]
fn a_message_gets_its_deadline_at_its_first_byte() {
    driven(None, |mut driven| {
        let query = framed(&query_wire(1, "hit.example"));
        assert_eq!(driven.due(), Some(driven.at(0) + IDLE));
        assert!(driven.read(&query[..1], 3));
        assert_eq!(driven.due(), Some(driven.at(3) + MESSAGE_DEADLINE));
        assert!(driven.read(&query[1..5], 6));
        assert_eq!(driven.due(), Some(driven.at(3) + MESSAGE_DEADLINE));

        let rest_and_next = [&query[5..], &query[..1]].concat();
        assert!(driven.read(&rest_and_next, 7));
        assert_eq!(driven.due(), Some(driven.at(7) + MESSAGE_DEADLINE));
        assert!(driven.read(&query[1..], 8));
        assert_eq!(driven.due(), Some(driven.at(8) + IDLE));
    });
}

fn loopback_proxies() -> Option<Vec<IpNet>> {
    Some(vec![IpNet::host(LOOPBACK.ip())])
}

#[test]
fn a_header_that_trickles_in_earns_no_time() {
    driven(loopback_proxies(), |mut driven| {
        let header = v2_ipv4(100);
        for (second, piece) in (1..).zip(header.chunks(30)) {
            assert_eq!(driven.connection.session.deadline().is_some(), second > 1);
            assert!(driven.read(piece, second));
            if 30 * second < header.len() as u64 {
                assert_eq!(driven.due(), Some(driven.at(1) + MESSAGE_DEADLINE));
            }
        }
        assert_eq!(driven.due(), Some(driven.at(5) + IDLE));
    });
}

#[test]
fn a_stalled_header_ends_when_the_server_stops() {
    driven(loopback_proxies(), |mut driven| {
        assert!(driven.read(b"PROXY TCP4 192.0.2.7", 1));
        assert_eq!(driven.due(), Some(driven.at(1) + MESSAGE_DEADLINE));
        let stopped = &driven.connection.listener.stopped;
        stopped.set(driven.at(2)).unwrap();
        assert_eq!(driven.due(), Some(driven.at(2) + DRAIN_LIMIT));
    });
}

#[test]
fn an_idle_connection_closes_sooner_once_the_server_stops() {
    driven(None, |driven| {
        let stopped = &driven.connection.listener.stopped;
        stopped.set(driven.at(2)).unwrap();
        assert_eq!(driven.due(), Some(driven.at(0) + DRAIN_IDLE));
    });
}

#[test]
fn what_asks_nothing_does_not_keep_a_connection_open() {
    driven_by(Commands::default(), |mut driven| {
        assert!(driven.read(b"n", 3));
        assert_eq!(driven.due(), Some(driven.at(0) + IDLE));
        assert!(driven.read(b"b", 3));
        assert_eq!(driven.due(), Some(driven.at(3) + IDLE));
        assert!(driven.read(b"p", 5));
        assert_eq!(driven.due(), None);
        let answered = Then::Done {
            paid: 0,
            close: false,
        };
        driven.connection.answer(5, b"", answered, driven.at(7));
        driven.connection.out.clear();
        assert_eq!(driven.due(), Some(driven.at(7) + IDLE));
    });
}

#[test]
fn only_what_a_client_asks_is_a_use() {
    driven_by(Commands::default(), |mut driven| {
        for (command, asks) in [(b"b", false), (b"p", true), (b"n", false), (b"j", true)] {
            assert!(driven.read(command, 1));
            assert_eq!(driven.connection.take_use(), asks, "{command:?}");
        }
    });
}

#[test]
fn a_connection_that_waits_for_the_server_is_not_due() {
    driven(None, |mut driven| {
        driven.script.room.store(0, Ordering::SeqCst);
        assert!(driven.read(&framed(&query_wire(1, "miss.example")), 1));
        assert!(driven.connection.wants_room());
        assert_eq!(driven.due(), None);

        driven.script.room.store(1, Ordering::SeqCst);
        driven.cx.now.instant = driven.at(2);
        let turn = Turn {
            queries: 1,
            handshake: false,
        };
        assert!(driven.connection.resume(turn, driven.engine, driven.cx));
        assert!(!driven.connection.wants_room());
        assert_eq!(driven.due(), None);
        let received = [(1, driven.at(1))];
        assert_eq!(
            seen(&driven.script.taken),
            received,
            "받은 시각이 바뀌었습니다"
        );
    });
}

#[test]
fn no_more_is_asked_once_the_output_holds_the_longest_message() {
    driven(None, |driven| {
        driven.connection.stream.set_nonblocking(true).unwrap();
        let mut packet = query_wire(1, "hit.example");
        packet.resize(MAX_DNS_WIRE_LEN, 0);
        let query = framed(&packet);
        let mut input = [&query[..], &query[..]].concat();
        let mut connection = driven.connection;
        let used = connection.receive(&mut input, Turn::ORDINARY, driven.engine, driven.cx);
        assert_eq!(used, Some(query.len()));
        assert_eq!(connection.next, Next::Output);
    });
}

#[test]
fn what_the_socket_has_no_room_for_gets_a_deadline() {
    driven(None, |mut driven| {
        driven.connection.stream.set_nonblocking(true).unwrap();
        let mut packet = query_wire(1, "hit.example");
        packet.resize(MAX_DNS_WIRE_LEN, 0);
        let mut query = framed(&packet);
        driven.cx.now.instant = driven.at(3);
        let connection = &mut driven.connection;
        while connection.out.is_empty() {
            let used = connection.receive(&mut query, Turn::ORDINARY, driven.engine, driven.cx);
            assert_eq!(used, Some(query.len()));
        }
        assert_eq!(driven.due(), Some(driven.at(3) + MESSAGE_DEADLINE));
    });
}

#[test]
fn a_client_earns_time_with_the_answers_it_takes() {
    driven(None, |mut driven| {
        driven.connection.stream.set_nonblocking(true).unwrap();
        let (more, _left) = mpsc::channel();
        let mut waiting = 0;
        while waiting < 10 {
            let (then, now) = (Then::More(more.clone()), driven.at(0));
            driven.connection.answer(0, &[0; 60_000], then, now);
            assert!(driven.send(0));
            waiting += usize::from(!driven.connection.out.is_empty());
        }
        let from_start = driven.at(0) + MESSAGE_DEADLINE;
        assert!(driven.send(5));
        assert_eq!(driven.due(), Some(from_start));

        let take_some = |driven: &mut Driven<'_, '_>, second| {
            let sent = driven.connection.sent;
            while driven.connection.sent == sent && !driven.connection.out.is_empty() {
                driven.client.read_exact(&mut [0; 10_000]).unwrap();
                assert!(driven.send(second));
            }
            driven.due().filter(|_| !driven.connection.out.is_empty())
        };
        // None on Windows, which takes the rest at once when it has room.
        let Some(due) = take_some(&mut driven, 0) else {
            return;
        };
        assert_eq!(due, from_start, "먼저 받은 만큼 시간을 쌓았습니다");
        let due = take_some(&mut driven, 5).unwrap();
        assert!(due > from_start);
        assert!(due <= driven.at(5) + MESSAGE_DEADLINE);
    });
}

#[test]
fn a_connection_closes_when_there_is_no_memory_for_what_it_holds() {
    let hit = framed(&query_wire(1, "hit.example"));
    let miss = framed(&query_wire(1, "miss.example"));
    let inputs = [
        ("답한 질의", &hit[..], true),
        ("메시지 일부", &hit[..5], false),
        ("풀에 맡길 질의", &miss[..], false),
    ];
    for (held, input, stays) in inputs {
        driven(None, |mut driven| {
            driven.script.active.store(false, Ordering::SeqCst);
            let shares = [(); 2].map(|()| driven.cx.connections.share());
            assert!(shares[0].resize(0, shares[0].room()));
            assert!(shares[1].resize(0, 1));
            assert_eq!(driven.read(input, 1), stays, "{held}");

            let then = Then::More(mpsc::channel().0);
            driven.connection.answer(0, &[0; 100], then, driven.at(1));
            assert!(!driven.connection.settle(driven.cx), "보내지 못한 답");
        });
    }
}

#[test]
fn what_a_session_holds_takes_memory() {
    driven_by(Commands::default(), |mut driven| {
        let other = driven.cx.connections.share();
        let room = other.room();
        assert!(driven.read(b"k", 1));
        assert!(other.room() + 1_000 <= room, "세션이 쥔 입력");
        let room = other.room();
        assert!(driven.read(b"p", 1));
        assert!(other.room() + 1_000 <= room, "약속이 쥔 것");
        let then = Then::Done {
            paid: 1_000,
            close: false,
        };
        driven.connection.answer(5, b"", then, driven.at(1));
        assert_eq!(other.room(), room);
    });
}

#[test]
fn what_the_pool_cannot_take_costs_no_memory() {
    driven(None, |driven| {
        let resolve = Resolve {
            handler: Arc::new(Script::new(Finish::Never)),
            inbox: Arc::new(Inbox::new().unwrap()),
        };
        let closed = Pool::taking_turns("test-closed", resolve, usize::MAX);
        closed.close(None);
        let connections = driven.cx.connections;
        let other = connections.share();
        let room = other.room();
        let mut in_flight = InFlight::default();
        let make = |_| panic!("닫힌 풀이 일을 만들었습니다");
        assert!(!in_flight.leave(connections, &closed, 1_000, make));
        assert_eq!(other.room(), room);
    });
}

#[test]
fn a_connection_goes_on_only_once_its_output_has_left() {
    driven(None, |driven| {
        let mut connection = driven.connection;
        for (at, next) in [Next::Room, Next::Handshake, Next::Leave]
            .into_iter()
            .enumerate()
        {
            connection.next = next;
            for (out, goes_on) in [(&b"rest"[..], false), (b"", true)] {
                connection.out = out.to_vec();
                let mut wants = [false; 3];
                wants[at] = goes_on;
                let found = [
                    connection.wants_room(),
                    connection.wants_handshake(),
                    connection.wants_to_leave(),
                ];
                assert_eq!(found, wants, "{next:?}");
            }
        }
    });
}

#[test]
fn a_client_that_waits_for_its_handshake_keeps_its_deadline() {
    driven_by(Commands::default(), |mut driven| {
        assert!(driven.read(b"dh", 1));
        assert!(driven.connection.wants_handshake());
        assert_eq!(driven.due(), driven.connection.session.deadline());
    });
}

#[test]
fn a_connection_that_has_ended_keeps_no_input_and_hears_of_no_stop() {
    driven_by(Commands::default(), |mut driven| {
        let at = driven.at(9);
        driven.connection.stop(at);
        assert_eq!(driven.connection.out, b"stop");
        assert_eq!(driven.due(), Some(at + MESSAGE_DEADLINE));
        driven.connection.out.clear();
        assert!(driven.read(b"pxrest", 1));
        assert!(driven.connection.unread.is_empty());
        driven.connection.stop(at);
        assert!(driven.connection.out.is_empty());
    });
}

#[test]
fn the_last_word_does_not_go_into_an_unfinished_answer() {
    for (left, word) in [(&b""[..], &b"bye"[..]), (b"rest", b"")] {
        driven_by(Commands::default(), |mut driven| {
            driven.connection.out.extend_from_slice(left);
            drop(driven.connection.close(driven.cx));
            let mut received = Vec::new();
            driven.client.read_to_end(&mut received).unwrap();
            assert_eq!(received, word);
        });
    }
}

#[test]
fn a_query_in_the_pool_takes_memory_until_it_is_answered() {
    driven(None, |mut driven| {
        driven.script.active.store(false, Ordering::SeqCst);
        let other = driven.cx.connections.share();
        let room = other.room();
        assert!(driven.read(&framed(&query_wire(1, "miss.example")), 1));
        assert!(other.room() < room);

        let events = RefCell::new(Vec::new());
        wait_until("풀이 답하지 않았습니다", || {
            let inbox = &driven.cx.fallbacks.work().inbox;
            inbox.take(&mut events.borrow_mut());
            !events.borrow().is_empty()
        });
        for event in events.into_inner() {
            let Event::Answer { tag, wire, then } = event else {
                panic!("답이 아닌 사건을 받았습니다");
            };
            let now = driven.at(1);
            driven.connection.answer(tag.stream, &wire, then, now);
        }
        assert!(driven.send(2));
        assert_eq!(other.room(), room);
        assert_eq!(driven.due(), Some(driven.at(2) + IDLE));
    });
}
