use super::*;

use std::io::{Read, Write};
use std::net::{TcpStream, UdpSocket};
use std::sync::mpsc::{self, TryRecvError};

use onetdns_core::memory::{Holder, Share};
use onetdns_core::test_time::{wait_until, WAIT};

use crate::stream::inbox::ListenSocket;
use crate::stream::{PlainDns, PlainUdp, Queries, Received, Session, StreamConfig};
use crate::testing::{error_count, Correspondent, EchoA, Letters, LOOPBACK};

fn by_hand(test: impl for<'a> FnOnce(&mut Loop<'a>, &mut Engine<'a>, &Inbox)) {
    let handler: Arc<dyn Handler> = Arc::new(EchoA::default());
    let [inbox, others] = [(); 2].map(|()| Arc::new(Inbox::new().unwrap()));
    let setup = Setup {
        at: 0,
        input: StreamConfig::default().input,
        inboxes: Arc::new([inbox.clone(), others]),
        handler: handler.clone(),
        connections: Arc::new(ConnectionLimiter::new(|| usize::MAX, || usize::MAX)),
    };
    let poller = Poller::new().unwrap();
    let spare = Spare {
        handler: handler.clone(),
        answers: inbox.clone(),
    };
    let spares = Pool::taking_turns("test-spare", spare, usize::MAX);
    let mut engine = Engine {
        lane: handler.lane(&poller),
        writer: Writer::new(),
    };
    let context = Context {
        poller: &poller,
        spares: &spares,
        connections: &setup.connections,
        out: Vec::new(),
        landed: Vec::new(),
        outgoing: Outgoing::default(),
        now: Now::read(),
        idle: None,
    };
    test(&mut Loop::new(&setup, context), &mut engine, &inbox);
}

#[test]
fn answers_leave_no_more_room_behind_than_one_message_takes() {
    by_hand(|serving, engine, _| {
        serving.cx.landed = vec![0; 2 * MAX_DNS_WIRE_LEN];
        serving.send_answers(engine);
        let landed = &serving.cx.landed;
        assert!(landed.is_empty() && landed.capacity() < 2 * MAX_DNS_WIRE_LEN);
    });
}

#[test]
fn a_burst_of_events_leaves_little_room_behind() {
    by_hand(|serving, engine, inbox| {
        for events in [10_000, 1, 1] {
            for _ in 0..events {
                inbox.post(Event::End);
            }
            serving.take_events(engine);
        }
        assert!(serving.events.capacity() < 100);
    });
}

fn listen(serving: &mut Loop<'_>, socket: UdpSocket) -> Arc<Listener> {
    let (listener, outcome) = try_to_listen(serving, Arc::new(socket));
    outcome.unwrap();
    listener
}

fn try_to_listen(
    serving: &mut Loop<'_>,
    socket: Arc<UdpSocket>,
) -> (Arc<Listener>, io::Result<()>) {
    socket.set_nonblocking(true).unwrap();
    let socket = ListenSocket::Udp {
        socket,
        service: Arc::new(Letters::default()),
        at: 0,
    };
    listen_on(serving, socket, mpsc::channel().0)
}

fn listen_on(
    serving: &mut Loop<'_>,
    socket: ListenSocket,
    reading: Sender<()>,
) -> (Arc<Listener>, io::Result<()>) {
    let idle = 2 * WAIT;
    let listener = Arc::new(Listener::new("letters", idle, mpsc::channel().0));
    let outcome = serving.listen(Listen {
        socket,
        listener: listener.clone(),
        reading,
        parked: false,
    });
    (listener, outcome)
}

fn query_socket(crew: Option<Arc<Crew>>) -> (UdpSocket, ListenSocket) {
    let socket = onetdns_core::udp::bind(LOOPBACK).unwrap();
    #[cfg(windows)]
    socket.set_nonblocking(true).unwrap();
    let taken = socket.try_clone().unwrap();
    let (socket, service) = (Arc::new(socket), Arc::new(PlainUdp));
    let queries = ListenSocket::Queries {
        socket,
        service,
        crew,
    };
    (taken, queries)
}

const MOMENT: Duration = Duration::from_millis(50);

fn a_datagram_wakes(serving: &Loop<'_>, socket: &UdpSocket, within: Duration) -> bool {
    Correspondent::of(socket.local_addr().unwrap(), 1).send(b'?', b"");
    let mut ready = Vec::new();
    serving.cx.poller.wait(&mut ready, Some(within)).unwrap();
    !ready.is_empty()
}

#[test]
fn a_loop_that_finds_nothing_leaves_the_socket_to_the_others() {
    for loops in [1, 2] {
        by_hand(|serving, _, _| {
            let (taken, socket) = query_socket(Some(Arc::new(Crew::new(loops))));
            let (_, outcome) = listen_on(serving, socket, mpsc::channel().0);
            outcome.unwrap();
            serving.share(0, 0);
            let alone = loops == 1;
            let within = if alone { WAIT } else { MOMENT };
            assert_eq!(a_datagram_wakes(serving, &taken, within), alone);
        });
    }
}

#[test]
fn a_stopped_socket_is_left_alone_and_the_stop_is_over_once_it_is_closed() {
    by_hand(|serving, _, _| {
        let (taken, socket) = query_socket(None);
        let addr = taken.local_addr().unwrap();
        let (reading, read) = mpsc::channel();
        let (listener, outcome) = listen_on(serving, socket, reading);
        outcome.unwrap();
        listener.stopped.set(Instant::now()).unwrap();
        serving.stop(&listener);
        serving.accept_again();
        assert!(!a_datagram_wakes(serving, &taken, MOMENT));

        drop(taken);
        assert_eq!(read.try_recv(), Err(TryRecvError::Empty));
        serving.end_sources();
        assert_eq!(read.try_recv(), Err(TryRecvError::Disconnected));
        onetdns_core::udp::bind(addr).unwrap();
    });
}

#[test]
fn a_flood_of_new_connections_leaves_the_others_their_turn() {
    const FLOOD: usize = EVENTS + 1;
    by_hand(|serving, engine, _| {
        let socket = listen::tcp(LOOPBACK).unwrap();
        listen::prepare(&socket).unwrap();
        let addr = socket.local_addr().unwrap();
        let socket = ListenSocket::Tcp {
            socket: Arc::new(socket),
            service: Arc::new(PlainDns::new(None)),
            deal: false,
        };
        let (_listener, outcome) = listen_on(serving, socket, mpsc::channel().0);
        outcome.unwrap();
        let _clients: Vec<_> = (0..FLOOD).map(|_| TcpStream::connect(addr)).collect();

        let mut open = 0;
        for _ in 0..FLOOD {
            if open == FLOOD {
                break;
            }
            serving.turn(engine);
            let before = std::mem::replace(&mut open, serving.slots.len() - serving.free.len());
            assert!(open - before <= EVENTS, "한 회차에 {}개", open - before);
        }
        assert_eq!(open, FLOOD);
    });
}

struct Hoards;

impl Service for Hoards {
    fn name(&self) -> &'static str {
        "hoards"
    }

    fn idle_timeout(&self) -> Duration {
        2 * WAIT
    }

    fn open(&self, _: SocketAddr) -> Option<Box<dyn Session>> {
        Some(Box::<Hoard>::default())
    }
}

#[derive(Default)]
struct Hoard {
    held: usize,
    own: Option<Share>,
}

impl Session for Hoard {
    fn receive(
        &mut self,
        input: &mut [u8],
        queries: &mut Queries<'_>,
        out: &mut Vec<u8>,
    ) -> Received {
        let bytes = usize::from_ne_bytes(input.try_into().unwrap());
        let own = self.own.get_or_insert_with(|| queries.share());
        own.charge(own.held(), bytes / 2);
        self.held = bytes - bytes / 2;
        out.push(b'!');
        Received {
            used: input.len(),
            next: Next::Input,
        }
    }

    fn answer(&mut self, _: u32, _: &[u8], _: &mut Vec<u8>) -> Option<Next> {
        None
    }

    fn deadline(&self) -> Option<Instant> {
        None
    }

    fn held(&self) -> usize {
        self.held
    }

    fn paid(&self) -> usize {
        self.own.as_ref().map_or(0, Share::held)
    }
}

fn hoarding(test: impl for<'a> FnOnce(&mut Loop<'a>, &mut Engine<'a>, &dyn Fn() -> TcpStream)) {
    by_hand(|serving, engine, _| {
        let socket = listen::tcp(LOOPBACK).unwrap();
        listen::prepare(&socket).unwrap();
        let addr = socket.local_addr().unwrap();
        let socket = ListenSocket::Tcp {
            socket: Arc::new(socket),
            service: Arc::new(Hoards),
            deal: false,
        };
        let (_listener, outcome) = listen_on(serving, socket, mpsc::channel().0);
        outcome.unwrap();
        test(serving, engine, &|| {
            let client = TcpStream::connect(addr).unwrap();
            client.set_read_timeout(Some(WAIT)).unwrap();
            client
        });
    });
}

fn asked_to_give_way(serving: &Loop<'_>, at: usize) -> Vec<usize> {
    let mut events = Vec::new();
    serving.setup.inboxes[at].take(&mut events);
    let to = |event| match event {
        Event::GiveWay(to) => Some(to),
        _ => None,
    };
    events.into_iter().filter_map(to).collect()
}

#[test]
fn whoever_holds_the_most_makes_room_for_the_others() {
    let tenth = Holder::Connections.bytes() / 10;
    hoarding(|serving, engine, connect| {
        let mut hold = |client: &mut TcpStream, tenths: usize| {
            client.write_all(&(tenths * tenth).to_ne_bytes()).unwrap();
            serving.turn(engine);
            let answered = matches!(client.read(&mut [0; 2]), Ok(1));
            (
                answered,
                serving
                    .slots
                    .iter()
                    .filter(|slot| slot.connection.is_some())
                    .count(),
            )
        };
        let mut clients = [(); 4].map(|()| connect());
        for (client, tenths) in clients.iter_mut().zip([6, 3, 0]) {
            assert_eq!(hold(client, tenths), (true, 4));
        }
        assert_eq!(hold(&mut clients[3], 2), (true, 3));
        assert_eq!(
            clients[0].read(&mut [0]).unwrap_or(0),
            0,
            "가장 많이 쥔 연결이 남았습니다"
        );
        assert_eq!(hold(&mut clients[1], 1), (true, 3));
        let mut late = connect();
        assert_eq!(hold(&mut late, 2), (true, 4));
    });
}

#[test]
fn a_loop_with_nobody_past_their_part_asks_the_others() {
    let all = Holder::Connections.bytes();
    hoarding(|serving, engine, connect| {
        let elsewhere = serving.cx.connections.share();
        assert!(elsewhere.resize(0, all));
        let mut clients = [(); 2].map(|()| connect());
        for client in &mut clients {
            client.write_all(&1usize.to_ne_bytes()).unwrap();
        }
        for _ in 0..2 {
            serving.turn(engine);
            assert_eq!(asked_to_give_way(serving, 1).len(), 1);
            assert!(matches!(clients[0].read(&mut [0; 2]), Ok(1)));
            clients[0].write_all(&1usize.to_ne_bytes()).unwrap();
        }
        drop(elsewhere);
        serving.turn(engine);
        assert!(
            asked_to_give_way(serving, 1).is_empty(),
            "넘치지 않은 예산에서 자리를 달라고 했습니다"
        );
    });
}

#[test]
fn a_connection_past_its_part_goes_at_once_though_the_others_were_asked() {
    let all = Holder::Connections.bytes();
    hoarding(|serving, engine, connect| {
        let mut client = connect();
        client.write_all(&0usize.to_ne_bytes()).unwrap();
        serving.turn(engine);
        assert!(matches!(client.read(&mut [0; 2]), Ok(1)));
        client.write_all(&(all + 1).to_ne_bytes()).unwrap();
        serving.asked_for_room = true;
        let serving = std::cell::RefCell::new(serving);
        let engine = std::cell::RefCell::new(engine);
        wait_until("몫을 넘긴 연결이 남았습니다", || {
            let mut serving = serving.borrow_mut();
            serving.serve(0, &mut engine.borrow_mut(), Connection::on_ready);
            serving.slots[0].connection.is_none()
        });
        assert!(asked_to_give_way(&serving.borrow(), 1).is_empty());
    });
}

#[test]
fn room_another_connection_makes_leaves_the_smaller_ones() {
    let all = Holder::Connections.bytes();
    hoarding(|serving, engine, connect| {
        let mut clients = [(); 2].map(|()| connect());
        for (client, held) in clients.iter_mut().zip([all / 2, all / 4]) {
            client.write_all(&held.to_ne_bytes()).unwrap();
            serving.turn(engine);
            assert!(matches!(client.read(&mut [0; 2]), Ok(1)));
        }
        let elsewhere = serving.cx.connections.share();
        elsewhere.charge(0, all);
        assert!(serving.cx.connections.overspent() < Some(all / 4));
        serving.make_room();
        let part = serving.cx.connections.overspent().unwrap();
        assert!(part > all / 4);
        let held: Vec<_> = serving.holders().map(|(held, _)| held).collect();
        assert!(held.contains(&(all / 4)), "{held:?}");
        assert_eq!(clients[0].read(&mut [0]).unwrap_or(0), 0);
        assert_eq!(asked_to_give_way(serving, 1), [part]);
    });
}

#[test]
fn a_loop_that_is_asked_for_room_makes_it() {
    let all = Holder::Connections.bytes();
    hoarding(|serving, engine, connect| {
        let mut client = connect();
        client.write_all(&all.to_ne_bytes()).unwrap();
        serving.turn(engine);
        assert!(matches!(client.read(&mut [0; 2]), Ok(1)));
        let elsewhere = serving.cx.connections.share();
        assert!(elsewhere.resize(0, 1));
        assert!(serving.cx.connections.overspent().is_some());
        serving.setup.inboxes[0].post(Event::GiveWay(all));
        serving.take_events(engine);
        assert_eq!(serving.cx.connections.overspent(), None);
        assert_eq!(client.read(&mut [0]).unwrap_or(0), 0);
    });
}

#[test]
fn a_loop_gives_way_to_a_smaller_connection_of_another() {
    let half = Holder::Connections.bytes() / 2;
    hoarding(|serving, engine, connect| {
        let mut client = connect();
        client.write_all(&half.to_ne_bytes()).unwrap();
        serving.turn(engine);
        assert!(matches!(client.read(&mut [0; 2]), Ok(1)));
        let mut told = |to| {
            serving.setup.inboxes[0].post(Event::GiveWay(to));
            serving.take_events(engine);
            serving.holders().any(|(held, _)| held == half)
        };
        assert!(told(half), "더 크지 않은 연결을 닫았습니다");
        assert!(!told(half - 1), "더 큰 연결이 남았습니다");
        assert_eq!(client.read(&mut [0]).unwrap_or(0), 0);
    });
}

#[test]
fn a_loop_tells_the_others_what_it_had_to_close() {
    let all = Holder::Connections.bytes();
    let recorded = || error_count("letters", "connection_memory");
    let before = recorded();
    hoarding(|serving, engine, connect| {
        let _elsewhere = serving.cx.connections.share();
        let mut client = connect();
        client.write_all(&(all + 1).to_ne_bytes()).unwrap();
        serving.turn(engine);
        assert!(matches!(client.read(&mut [0; 2]), Ok(1)));
        assert_eq!(client.read(&mut [0]).unwrap_or(0), 0);
        assert_eq!(asked_to_give_way(serving, 1), [all + 1]);
        assert!(asked_to_give_way(serving, 0).is_empty());
        assert!(recorded() > before);
    });
}

#[test]
fn a_connection_waits_for_its_handshake_only_once() {
    by_hand(|serving, engine, _| {
        let socket = onetdns_core::udp::bind(LOOPBACK).unwrap();
        let clients = [1, 2].map(|route| Correspondent::of(socket.local_addr().unwrap(), route));
        listen(serving, socket);
        for client in &clients {
            client.send(b'o', b"h");
        }
        serving.turn(engine);
        assert_eq!(serving.shaking.len(), 1);
        clients[1].send(b'd', b"h");
        serving.turn(engine);
        assert!(serving.shaking.is_empty());
    });
}

#[test]
fn a_connection_goes_on_sending_while_it_waits_for_its_turn() {
    by_hand(|serving, engine, _| {
        let socket = onetdns_core::udp::bind(LOOPBACK).unwrap();
        let clients = [1, 2].map(|route| Correspondent::of(socket.local_addr().unwrap(), route));
        listen(serving, socket);
        for client in &clients {
            client.send(b'o', b"t!h");
        }
        serving.turn(engine);
        assert_eq!([clients[0].hears(), clients[0].hears()], ["!", "shaken"]);
        assert_eq!(clients[1].hears(), "!");
        let waiting = &serving.slots[serving.shaking[0] as usize].connection;
        assert!(waiting.as_ref().unwrap().due(None).is_some());
        serving.turn(engine);
        assert_eq!(clients[1].hears(), "shaken");
    });
}

#[test]
fn a_round_takes_what_the_receive_buffer_holds_and_no_more() {
    by_hand(|serving, engine, _| {
        let socket = onetdns_core::udp::bind(LOOPBACK).unwrap();
        let holds = onetdns_core::udp::receive_buffer(&socket).unwrap();
        let client = Correspondent::of(socket.local_addr().unwrap(), 1);
        listen(serving, socket);
        let kind = serving.sources[0].as_mut().map(|source| &mut source.kind);
        let Some(Kind::Udp(endpoint)) = kind else {
            unreachable!();
        };
        let endpoint = Rc::get_mut(endpoint).unwrap();
        assert!(endpoint.batches * serving.setup.input >= holds);
        endpoint.batches = 2;
        let batch = endpoint.outlet.batch;
        for _ in 0..3 * batch {
            client.send(b'?', b"");
        }
        for answers in [2 * batch, batch] {
            serving.turn(engine);
            client.socket.set_nonblocking(false).unwrap();
            for _ in 0..answers {
                client.receives();
            }
            client.socket.set_nonblocking(true).unwrap();
            assert!(client.socket.recv(&mut [0; 8]).is_err());
        }
    });
}

#[test]
#[cfg(target_os = "linux")]
fn a_socket_the_poller_refuses_is_not_kept() {
    by_hand(|serving, _, _| {
        let socket = Arc::new(onetdns_core::udp::bind(LOOPBACK).unwrap());
        try_to_listen(serving, socket.clone()).1.unwrap();
        let refused = try_to_listen(serving, socket).1.unwrap_err();
        assert_eq!(refused.kind(), ErrorKind::AlreadyExists);
        assert_eq!(serving.sources.len(), 1);
    });
}

#[test]
fn a_socket_another_listener_took_over_does_not_wake_the_loop() {
    by_hand(|serving, _, _| {
        let socket = onetdns_core::udp::bind(LOOPBACK).unwrap();
        let taken = socket.try_clone().unwrap();
        let listener = listen(serving, socket);
        listener.stopped.set(Instant::now()).unwrap();
        serving.end_sources();
        assert!(serving.sources[0].is_none());
        Correspondent::of(taken.local_addr().unwrap(), 1).send(b'?', b"");
        let mut ready = Vec::new();
        serving.cx.poller.wait(&mut ready, Some(MOMENT)).unwrap();
        assert!(ready.is_empty());
    });
}
