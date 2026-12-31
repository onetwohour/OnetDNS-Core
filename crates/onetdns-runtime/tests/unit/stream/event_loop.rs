use std::net::UdpSocket;
use std::sync::mpsc::{self, TryRecvError};

use super::*;
use crate::stream::inbox::ListenSocket;
use crate::stream::{PlainUdp, StreamConfig};
use crate::testing::{Correspondent, EchoA, Letters, LOOPBACK};

fn by_hand(test: impl for<'a> FnOnce(&mut Loop<'a>, &mut Engine<'a>, &Inbox)) {
    let handler: Arc<dyn Handler> = Arc::new(EchoA::default());
    let inbox = Arc::new(Inbox::new().unwrap());
    let setup = Setup {
        at: 0,
        input: StreamConfig::default().input,
        inboxes: Arc::new([inbox.clone()]),
        handler: handler.clone(),
        connections: Arc::new(ConnectionLimiter::new(|| 1, || usize::MAX)),
    };
    let poller = Poller::new().unwrap();
    let spare = Spare {
        handler: handler.clone(),
        inbox: inbox.clone(),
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
    let listener = Arc::new(Listener::new("letters", Duration::MAX, mpsc::channel().0));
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

fn a_datagram_wakes(serving: &Loop<'_>, socket: &UdpSocket) -> bool {
    Correspondent::of(socket.local_addr().unwrap(), 1).send(b'?', b"");
    let mut ready = Vec::new();
    let moment = Some(Duration::from_millis(50));
    serving.cx.poller.wait(&mut ready, moment).unwrap();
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
            assert_eq!(a_datagram_wakes(serving, &taken), loops == 1);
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
        assert!(!a_datagram_wakes(serving, &taken));

        drop(taken);
        assert_eq!(read.try_recv(), Err(TryRecvError::Empty));
        serving.end_sources();
        assert_eq!(read.try_recv(), Err(TryRecvError::Disconnected));
        onetdns_core::udp::bind(addr).unwrap();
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
        let moment = Some(Duration::from_millis(50));
        serving.cx.poller.wait(&mut ready, moment).unwrap();
        assert!(ready.is_empty());
    });
}
