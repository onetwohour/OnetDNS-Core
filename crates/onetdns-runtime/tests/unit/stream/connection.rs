use std::cell::RefCell;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::atomic::Ordering;
use std::sync::mpsc;

use onetdns_core::admission::Socket;
use onetdns_core::tcp::{DRAIN_IDLE, DRAIN_LIMIT};
use onetdns_core::workers::Pool;
use onetdns_core::IpNet;
use onetdns_proto::wire::MAX_DNS_WIRE_LEN;

use super::output::Output;
use super::*;
use crate::stream::inbox::{Event, Inbox};
use crate::stream::spare::Spare;
use crate::stream::{PlainDns, Service, MESSAGE_DEADLINE};
use crate::testing::{
    framed, query_wire, seen, v2_ipv4, wait_until, Commands, EchoA, Finish, Script, LOOPBACK,
};
use crate::Handler;

const IDLE: Duration = Duration::from_secs(4);

struct Driven<'a, 'b> {
    start: Instant,
    client: &'b mut TcpStream,
    connection: Connection,
    engine: &'b mut Engine<'a>,
    cx: &'b mut Context<'a>,
    script: &'b Script,
}

impl Driven<'_, '_> {
    fn tcp(&mut self) -> &mut Tcp {
        match &mut self.connection.link {
            Link::Tcp(tcp) => tcp,
            Link::Udp(_) => unreachable!(),
        }
    }

    fn receive(&mut self, input: &mut [u8]) -> Option<usize> {
        let Link::Tcp(tcp) = &mut self.connection.link else {
            unreachable!();
        };
        let common = &mut self.connection.common;
        tcp.receive(common, input, Turn::ORDINARY, self.engine, self.cx)
    }

    fn at(&self, seconds: u64) -> Instant {
        self.start + Duration::from_secs(seconds)
    }

    fn answer(&mut self, stream: u32, wire: &[u8], then: Then, at: Instant) {
        self.cx.now.instant = at;
        self.connection.answer(stream, wire, then, self.cx);
    }

    fn stop(&mut self, at: Instant) {
        self.cx.now.instant = at;
        self.connection.stop(self.cx);
    }

    fn take_output(&mut self) -> Vec<u8> {
        let mut taken = Vec::new();
        let mut out = std::mem::take(&mut self.tcp().out);
        let take = |bytes: &[u8]| {
            taken.extend_from_slice(bytes);
            Ok(bytes.len())
        };
        out.send(&self.cx.landed, take).unwrap();
        taken
    }

    fn read(&mut self, bytes: &[u8], seconds: u64) -> bool {
        self.client.write_all(bytes).unwrap();
        let mut input = vec![0; bytes.len()];
        while self.tcp().stream.peek(&mut input).unwrap() < bytes.len() {}
        self.cx.now.instant = self.at(seconds);
        self.connection.on_ready(&mut input, self.engine, self.cx)
            && self.connection.settle(self.cx)
    }

    fn send(&mut self, seconds: u64) -> bool {
        self.cx.now.instant = self.at(seconds);
        self.connection.send(&mut [], self.engine, self.cx) && self.connection.settle(self.cx)
    }

    fn due(&self) -> Option<Instant> {
        self.connection.due(Some(IDLE))
    }

    fn on_due(&mut self) -> bool {
        self.connection.on_due(&mut [], self.engine, self.cx)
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
    let connections = Arc::new(ConnectionLimiter::new(|| 1, || usize::MAX));
    let session = service.open(peer).unwrap();
    let open = mpsc::channel().0;
    let listener = Listener::new(service.name(), service.idle_timeout(), open);
    let accepted = Accepted {
        stream,
        peer,
        place: connections.try_acquire(Socket::Own).unwrap(),
        listener: Arc::new(listener),
    };
    let connection = Connection::over_tcp(accepted, session, Tag::default(), now.instant);
    let script = Arc::new(Script::new(Finish::Never));
    let spare = Spare {
        handler: script.clone(),
        inbox: Arc::new(Inbox::new().unwrap()),
    };
    let spares = Pool::taking_turns("test-spare", spare, usize::MAX);
    let poller = Poller::new().unwrap();
    let mut engine = Engine {
        lane: script.lane(&poller),
        writer: Writer::new(),
    };
    let mut cx = Context {
        poller: &poller,
        spares: &spares,
        connections: &connections,
        out: Vec::new(),
        landed: Vec::new(),
        outgoing: Outgoing::default(),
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
            assert_eq!(driven.tcp().session.deadline().is_some(), second > 1);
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
        let stopped = &driven.connection.common.listener.stopped;
        stopped.set(driven.at(2)).unwrap();
        assert_eq!(driven.due(), Some(driven.at(2) + DRAIN_LIMIT));
    });
}

#[test]
fn an_idle_connection_closes_sooner_once_the_server_stops() {
    driven(None, |driven| {
        let stopped = &driven.connection.common.listener.stopped;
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
        driven.answer(5, b"", answered, driven.at(7));
        driven.take_output();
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
        assert!(driven.connection.waits_for(Next::Room));
        assert_eq!(driven.due(), None);

        driven.script.room.store(1, Ordering::SeqCst);
        driven.cx.now.instant = driven.at(2);
        let turn = Turn {
            queries: 1,
            handshake: false,
        };
        assert!(driven.connection.resume(turn, driven.engine, driven.cx));
        assert!(!driven.connection.waits_for(Next::Room));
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
    driven(None, |mut driven| {
        driven.tcp().stream.set_nonblocking(true).unwrap();
        let mut packet = query_wire(1, "hit.example");
        packet.resize(MAX_DNS_WIRE_LEN, 0);
        let query = framed(&packet);
        let mut input = [&query[..], &query[..]].concat();
        assert_eq!(driven.receive(&mut input), Some(query.len()));
        assert_eq!(driven.connection.common.next, Next::Output);
    });
}

#[test]
fn what_the_socket_has_no_room_for_gets_a_deadline() {
    driven(None, |mut driven| {
        driven.tcp().stream.set_nonblocking(true).unwrap();
        let mut packet = query_wire(1, "hit.example");
        packet.resize(MAX_DNS_WIRE_LEN, 0);
        let mut query = framed(&packet);
        driven.cx.now.instant = driven.at(3);
        while driven.tcp().out.is_empty() {
            assert_eq!(driven.receive(&mut query), Some(query.len()));
        }
        assert_eq!(driven.due(), Some(driven.at(3) + MESSAGE_DEADLINE));
    });
}

#[test]
fn a_client_that_takes_no_more_of_an_answer_gets_a_deadline() {
    driven_by(Commands::default(), |mut driven| {
        assert!(driven.read(b"p", 1));
        let then = Then::Done {
            paid: 1_000,
            close: false,
        };
        driven.answer(5, b"parts", then, driven.at(2));
        driven.take_output();
        assert_eq!(driven.due(), Some(driven.at(2) + MESSAGE_DEADLINE));
        assert!(driven.send(3));
        assert!(driven.tcp().out.is_empty());
        assert_eq!(driven.due(), Some(driven.at(3) + MESSAGE_DEADLINE));
        assert!(driven.send(4));
        assert_eq!(driven.due(), Some(driven.at(4) + IDLE), "모두 보낸 뒤");
    });
}

#[test]
fn a_stopped_connection_takes_no_more_input_but_sends_its_answers() {
    driven_by(Commands::default(), |mut driven| {
        assert!(driven.read(b"pd", 1));
        let stopped = &driven.connection.common.listener.stopped;
        stopped.set(driven.at(1)).unwrap();
        let last = driven.at(1) + DRAIN_LIMIT;
        driven.cx.now.instant = last;
        assert!(driven.on_due(), "답을 기다리는 질의가 있음");
        assert_eq!(driven.connection.common.next, Next::End);
        assert_eq!(driven.due(), None);

        let then = Then::Done {
            paid: 1_000,
            close: false,
        };
        driven.answer(5, b"parts", then, last);
        assert_eq!(driven.connection.common.next, Next::Output);
        assert_eq!(driven.due(), Some(last + MESSAGE_DEADLINE));
        assert!(!driven.on_due(), "받아 가지 않는 클라이언트를 기다립니다");
    });
}

#[test]
fn a_client_earns_time_with_the_answers_it_takes() {
    driven(None, |mut driven| {
        driven.tcp().stream.set_nonblocking(true).unwrap();
        let mut waiting = 0;
        while waiting < 10 {
            let (then, now) = (Then::More(Box::new(|| {})), driven.at(0));
            driven.answer(0, &[0; 60_000], then, now);
            assert!(driven.send(0));
            waiting += usize::from(!driven.tcp().out.is_empty());
        }
        let from_start = driven.at(0) + MESSAGE_DEADLINE;
        assert!(driven.send(5));
        assert_eq!(driven.due(), Some(from_start));

        let take_some = |driven: &mut Driven<'_, '_>, second| {
            let sent = |driven: &mut Driven<'_, '_>| match driven.tcp().out {
                Output::Waiting { sent, .. } => Some(sent),
                Output::Landed(_) => None,
            };
            let before = sent(driven);
            while before.is_some() && sent(driven) == before {
                driven.client.read_exact(&mut [0; 10_000]).unwrap();
                assert!(driven.send(second));
            }
            let left = !driven.tcp().out.is_empty();
            driven.due().filter(|_| left)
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
            driven.script.transfers.store(true, Ordering::SeqCst);
            let shares = [(); 2].map(|()| driven.cx.connections.share());
            assert!(shares[0].resize(0, shares[0].room()));
            assert!(shares[1].resize(0, 1));
            assert_eq!(driven.read(input, 1), stays, "{held}");

            driven.tcp().out = Output::waiting(&[0; 100]);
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
        driven.answer(5, b"", then, driven.at(1));
        assert_eq!(other.room(), room);
    });
}

#[test]
fn what_the_pool_cannot_take_costs_no_memory() {
    driven(None, |driven| {
        let spare = Spare {
            handler: Arc::new(Script::new(Finish::Never)),
            inbox: Arc::new(Inbox::new().unwrap()),
        };
        let closed = Pool::taking_turns("test-closed", spare, usize::MAX);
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
    driven(None, |mut driven| {
        let all = [Next::Room, Next::Handshake];
        for next in all {
            driven.connection.common.next = next;
            for (out, goes_on) in [(&b"rest"[..], false), (b"", true)] {
                driven.tcp().out = Output::waiting(out);
                let wants = all.map(|other| goes_on && other == next);
                let found = all.map(|other| driven.connection.waits_for(other));
                assert_eq!(found, wants, "{next:?}");
            }
        }
    });
}

#[test]
fn a_client_that_waits_for_its_handshake_keeps_its_deadline() {
    driven_by(Commands::default(), |mut driven| {
        assert!(driven.read(b"dh", 1));
        assert!(driven.connection.waits_for(Next::Handshake));
        let by = driven.tcp().session.deadline();
        assert_eq!(driven.due(), by);
    });
}

#[test]
fn a_connection_that_has_ended_keeps_no_input_and_hears_of_no_stop() {
    driven_by(Commands::default(), |mut driven| {
        let at = driven.at(9);
        driven.stop(at);
        assert_eq!(driven.due(), Some(at + MESSAGE_DEADLINE));
        assert_eq!(driven.take_output(), b"stop");
        assert!(driven.read(b"pxrest", 1));
        assert!(driven.tcp().unread.is_empty());
        driven.stop(at);
        assert_eq!(driven.take_output(), b"");
    });
}

#[test]
fn a_session_that_goes_on_hears_of_the_stop_it_missed() {
    for (stopped, out) in [(false, &b"part"[..]), (true, b"partstop")] {
        driven_by(Commands::default(), |mut driven| {
            assert!(driven.read(b"px", 1));
            let at = driven.at(2);
            if stopped {
                driven.stop(at);
            }
            assert!(driven.tcp().out.is_empty());
            for out in [out, b"part"] {
                let then = Then::More(Box::new(|| {}));
                driven.answer(5, b"parts", then, at);
                assert_eq!(driven.take_output(), out);
            }
        });
    }
}

#[test]
fn answers_of_one_round_leave_in_order_whoever_they_are_mixed_with() {
    for between in [&b""[..], b"of another"] {
        driven(None, |mut driven| {
            let mut expected = Vec::new();
            for wire in [&b"first"[..], b"second", b"third"] {
                driven.cx.landed.extend_from_slice(between);
                let then = Then::More(Box::new(|| {}));
                driven.answer(0, wire, then, driven.at(1));
                expected.extend_from_slice(&framed(wire));
            }
            assert_eq!(driven.tcp().out.held() == 0, between.is_empty());
            assert!(driven.send(1));
            assert!(driven.tcp().out.is_empty());
            let mut received = vec![0; expected.len()];
            driven.client.read_exact(&mut received).unwrap();
            assert_eq!(received, expected);
        });
    }
}

#[test]
fn an_answer_that_lands_later_allocates_nothing() {
    assert_eq!(size_of::<Output>(), size_of::<(Vec<u8>, usize)>());
    driven(None, |mut driven| {
        driven.cx.landed.reserve_exact(400);
        for _ in 0..3 {
            let then = Then::More(Box::new(|| {}));
            driven.answer(0, &[7; 300], then, driven.at(1));
            assert!(driven.send(1));
            driven.cx.landed.clear();
            assert_eq!(driven.tcp().out.held(), 0);
            assert_eq!(driven.cx.landed.capacity(), 400);
        }
    });
}

#[test]
fn the_last_word_does_not_go_into_an_unfinished_answer() {
    for (landed, left, word) in [
        (&b""[..], &b""[..], &b"bye"[..]),
        (b"", b"rest", b""),
        (b"answer", b"", b""),
    ] {
        driven_by(Commands::default(), |mut driven| {
            driven.cx.landed.extend_from_slice(landed);
            driven.tcp().out = match left {
                [] => Output::Landed(0..landed.len()),
                left => Output::waiting(left),
            };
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
        driven.script.transfers.store(true, Ordering::SeqCst);
        let other = driven.cx.connections.share();
        let room = other.room();
        assert!(driven.read(&framed(&query_wire(1, "miss.example")), 1));
        assert!(other.room() < room);

        let events = RefCell::new(Vec::new());
        wait_until("풀이 답하지 않았습니다", || {
            let inbox = &driven.cx.spares.work().inbox;
            inbox.take(&mut events.borrow_mut());
            !events.borrow().is_empty()
        });
        for event in events.into_inner() {
            let Event::Answer { tag, wire, then } = event else {
                panic!("답이 아닌 사건을 받았습니다");
            };
            let now = driven.at(1);
            driven.answer(tag.stream, &wire, then, now);
        }
        assert!(driven.send(2));
        assert_eq!(other.room(), room);
        assert_eq!(driven.due(), Some(driven.at(2) + IDLE));
    });
}

#[test]
fn a_turn_for_handshakes_is_good_for_one() {
    let mut queries = TestQueries::new(Arc::<EchoA>::default());
    queries.with(|queries| {
        assert!(queries.handshake());
        assert!(queries.take_handshake());
        assert!(!queries.handshake());
        assert!(!queries.take_handshake());
    });
}
