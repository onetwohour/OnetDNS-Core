use std::cell::RefCell;
use std::net::TcpListener;
use std::sync::atomic::Ordering;
use std::sync::{mpsc, OnceLock};

use onetdns_core::workers::Pool;
use onetdns_core::IpNet;

use super::super::fallback::Resolve;
use super::super::inbox::{Event, Inbox};
use super::super::{PlainDns, Service};
use super::*;
use crate::testing::{framed, query_wire, seen, v2_ipv4, wait_until, Finish, Script, LOOPBACK};
use crate::Handler;

const IDLE: Duration = Duration::from_secs(4);

/// A connection whose clock only the test moves.
struct Driven<'a, 'b> {
    start: Instant,
    client: &'b mut TcpStream,
    connection: &'b mut Connection,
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
        self.connection.due(IDLE)
    }
}

fn driven(trusted_proxies: Option<Vec<IpNet>>, test: impl FnOnce(Driven<'_, '_>)) {
    let listener = TcpListener::bind(LOOPBACK).unwrap();
    let mut client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
    let (stream, peer) = listener.accept().unwrap();
    let now = Now::read();
    let connections = ConnectionLimiter::new(1);
    let service = Box::new(PlainDns::new(trusted_proxies));
    let session = service.open(peer).unwrap();
    let accepted = Accepted {
        stream,
        peer,
        place: connections.try_acquire().unwrap(),
        listener: Arc::new(Listener {
            service,
            stopped: OnceLock::new(),
            _open: mpsc::channel().0,
        }),
    };
    let mut connection = Connection::new(accepted, session, Tag::default(), now.instant);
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
        idle: IDLE,
    };
    test(Driven {
        start: now.instant,
        client: &mut client,
        connection: &mut connection,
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
fn a_connection_that_waits_for_the_server_is_not_due() {
    driven(None, |mut driven| {
        driven.script.room.store(0, Ordering::SeqCst);
        assert!(driven.read(&framed(&query_wire(1, "miss.example")), 1));
        assert!(driven.connection.wants_room());
        assert_eq!(driven.due(), None);

        driven.script.room.store(1, Ordering::SeqCst);
        driven.cx.now.instant = driven.at(2);
        assert!(driven.connection.resume(1, driven.engine, driven.cx));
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
        let input = [&query[..], &query[..]].concat();
        let connection = driven.connection;
        let used = connection.receive(&input, u32::MAX, driven.engine, driven.cx);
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
        let query = framed(&packet);
        driven.cx.now.instant = driven.at(3);
        let connection = &mut driven.connection;
        while connection.out.is_empty() {
            let used = connection.receive(&query, u32::MAX, driven.engine, driven.cx);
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
