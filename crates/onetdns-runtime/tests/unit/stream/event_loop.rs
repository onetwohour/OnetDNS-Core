use std::net::UdpSocket;
use std::sync::mpsc;

use super::*;
use crate::stream::inbox::ListenSocket;
use crate::testing::{Correspondent, EchoA, Letters, LOOPBACK};
use crate::Transport;

/// A loop that moves only when `test` tells it to.
fn by_hand(test: impl for<'a> FnOnce(&mut Loop<'a>, &mut Engine<'a>, &Inbox)) {
    let handler: Arc<dyn Handler> = Arc::new(EchoA::default());
    let inbox = Arc::new(Inbox::new().unwrap());
    let setup = Setup {
        at: 0,
        inboxes: Arc::new([inbox.clone()]),
        handler: handler.clone(),
        connections: Arc::new(ConnectionLimiter::new(|| 1, || usize::MAX)),
    };
    let poller = Poller::new().unwrap();
    let resolve = Resolve {
        handler: handler.clone(),
        inbox: inbox.clone(),
    };
    let fallbacks = Pool::taking_turns("test-spare", resolve, usize::MAX);
    let mut engine = Engine {
        lane: handler.lane(&poller),
        writer: Writer::new(),
    };
    let context = Context {
        poller: &poller,
        fallbacks: &fallbacks,
        connections: &setup.connections,
        out: Vec::new(),
        outgoing: Outgoing::default(),
        now: Now::read(),
        idle: None,
    };
    test(&mut Loop::new(&setup, context), &mut engine, &inbox);
}

#[test]
fn a_burst_of_events_leaves_little_room_behind() {
    by_hand(|serving, engine, inbox| {
        // The loop and its inbox take turns with two queues.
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
    let (open, left) = (mpsc::channel().0, mpsc::channel().0);
    let (outcome, told) = mpsc::channel();
    let listener = Arc::new(Listener::new(Transport::DoQ, Duration::MAX, open, left));
    serving.listen(Listen {
        socket: ListenSocket::Udp {
            socket,
            service: Arc::new(Letters::default()),
            at: 0,
        },
        listener: listener.clone(),
        reading: mpsc::channel().0,
        outcome,
    });
    (listener, told.recv().unwrap())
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
fn a_connection_keeps_still_until_its_turn_for_the_handshake() {
    by_hand(|serving, engine, _| {
        let socket = onetdns_core::udp::bind(LOOPBACK).unwrap();
        let clients = [1, 2].map(|route| Correspondent::of(socket.local_addr().unwrap(), route));
        listen(serving, socket);
        for client in &clients {
            client.send(b'o', b"t!h");
        }
        serving.turn(engine);
        assert_eq!([clients[0].hears(), clients[0].hears()], ["!", "shaken"]);
        let waiting = &serving.slots[serving.shaking[0] as usize].connection;
        assert_eq!(waiting.as_ref().unwrap().due(None), None);
        clients[1].socket.set_nonblocking(true).unwrap();
        assert!(clients[1].socket.recv(&mut [0; 8]).is_err());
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
        assert!(endpoint.batches * READ_BYTES >= holds);
        endpoint.batches = 2;
        let batch = endpoint.batch();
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
