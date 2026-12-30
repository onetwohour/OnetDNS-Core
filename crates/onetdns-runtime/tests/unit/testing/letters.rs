use std::collections::VecDeque;
use std::net::{IpAddr, SocketAddr, UdpSocket};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::Receiver;
use std::sync::{Arc, Mutex};
use std::thread::ThreadId;
use std::time::{Duration, Instant};

use super::loopback_client;
use crate::stream::{
    Asked, DatagramService, DatagramSession, Ending, Greeting, Next, Queries, Route,
};
use crate::{RequestCtx, Transport};

/// What a session holds after the command `k`. After `m` it holds more than there is.
pub(crate) const KEPT: usize = 1_000;

/// How long a session goes on once it is closed.
pub(crate) const CLOSING: Duration = Duration::from_millis(300);

/// A service whose datagrams have one byte for what they are, eight for their connection and then
/// commands of one byte each. Those that are `o` open a connection, and those that are `?` get a
/// reply.
#[derive(Clone, Default)]
pub(crate) struct Letters(pub(crate) Arc<Post>);

#[derive(Default)]
pub(crate) struct Post {
    pub(crate) ignoring: AtomicBool,
    /// The socket and the thread each connection came to.
    pub(crate) opened: Mutex<Vec<(usize, ThreadId)>>,
    /// What each session was allowed, the first time at its start.
    pub(crate) rooms: Mutex<Vec<usize>>,
    /// The command `p` waits here for one.
    pub(crate) passes: Mutex<Option<Receiver<()>>>,
}

impl DatagramService for Letters {
    fn transport(&self) -> Transport {
        Transport::DoQ
    }

    fn datagram_bytes(&self) -> usize {
        1_400
    }

    fn ignores(&self, _: IpAddr) -> bool {
        self.0.ignoring.load(Ordering::SeqCst)
    }

    fn route(&self, datagram: &[u8]) -> Option<Route> {
        assert_ne!(datagram.first(), Some(&b'!'), "crafted datagram");
        let route = datagram.get(1..9)?;
        Some(Route::from_be_bytes(route.try_into().unwrap()))
    }

    fn greet(
        &self,
        socket: usize,
        datagram: &[u8],
        _: SocketAddr,
        reply: &mut Vec<u8>,
    ) -> Greeting {
        match (datagram.first(), self.route(datagram)) {
            (Some(b'?'), _) => {
                reply.extend_from_slice(b"who");
                Greeting::Reply
            }
            (Some(b'o'), Some(route)) => Greeting::Open {
                route,
                ticket: vec![socket as u8],
            },
            _ => Greeting::Ignore,
        }
    }

    fn open(
        &self,
        _: Route,
        ticket: Vec<u8>,
        client: SocketAddr,
        room: usize,
        now: Instant,
    ) -> Box<dyn DatagramSession> {
        let socket = usize::from(ticket[0]);
        let opened = (socket, std::thread::current().id());
        self.0.opened.lock().unwrap().push(opened);
        self.0.rooms.lock().unwrap().push(room);
        Box::new(Letter {
            post: self.0.clone(),
            client,
            pending: Vec::new(),
            out: VecDeque::new(),
            due: Some(now + Duration::from_secs(30)),
            closed: false,
            delivered: true,
            held: 0,
            asks_for_room: false,
        })
    }
}

struct Letter {
    post: Arc<Post>,
    client: SocketAddr,
    pending: Vec<u8>,
    out: VecDeque<Vec<u8>>,
    due: Option<Instant>,
    closed: bool,
    delivered: bool,
    held: usize,
    asks_for_room: bool,
}

impl Letter {
    fn say(&mut self, words: impl Into<Vec<u8>>) {
        self.out.push_back(words.into());
    }

    /// The rest of the datagram, once the lane has room for it.
    fn ask(&mut self, at: usize, queries: &mut Queries<'_>) -> Next {
        let ctx = RequestCtx {
            src: self.client,
            transport: Transport::DoQ,
            raw: None,
            auth_identity: None,
        };
        let answer = match queries.ask(7, &self.pending[at + 1..], &ctx) {
            Asked::Answer(wire) => wire.to_vec(),
            Asked::Silent => b"silent".to_vec(),
            Asked::Later => return Next::Input,
            Asked::Full => {
                self.pending.drain(..at);
                return Next::Room;
            }
        };
        self.say(answer);
        Next::Input
    }
}

impl DatagramSession for Letter {
    fn receive(&mut self, datagram: &mut [u8], queries: &mut Queries<'_>) -> Next {
        if self.closed {
            self.say("closed");
            return Next::Input;
        }
        self.pending.extend_from_slice(&datagram[9..]);
        self.resume(queries)
    }

    fn resume(&mut self, queries: &mut Queries<'_>) -> Next {
        for at in 0..self.pending.len() {
            match self.pending[at] {
                b'q' => {
                    let next = self.ask(at, queries);
                    if next == Next::Input {
                        self.pending.clear();
                    }
                    return next;
                }
                b'h' if !queries.handshake() => {
                    self.pending.drain(..at);
                    return Next::Handshake;
                }
                b'h' => self.say("shaken"),
                b'k' => self.held = KEPT,
                b'm' => self.held = usize::MAX,
                b'r' => self.asks_for_room = true,
                b't' => self.due = Some(queries.now() + Duration::from_millis(50)),
                b'e' => self.due = None,
                b'u' => self.delivered = false,
                b'v' => self.delivered = true,
                b'p' => drop(
                    self.post
                        .passes
                        .lock()
                        .unwrap()
                        .as_ref()
                        .map(Receiver::recv),
                ),
                b'x' => panic!("crafted command"),
                other => self.say([other]),
            }
        }
        self.pending.clear();
        Next::Input
    }

    fn answer(&mut self, stream: u32, wire: &[u8]) {
        assert_eq!(stream, 7);
        self.say(if wire.is_empty() { b"none" } else { wire });
    }

    fn allow(&mut self, room: usize) {
        self.post.rooms.lock().unwrap().push(room);
        if std::mem::take(&mut self.asks_for_room) {
            self.say("room");
        }
    }

    fn transmit(&mut self, _: Instant, out: &mut Vec<u8>) -> bool {
        let next = self.out.pop_front();
        out.extend(next.iter().flatten());
        next.is_some()
    }

    fn due(&self) -> Option<Instant> {
        self.due
    }

    fn on_timeout(&mut self, now: Instant) {
        self.say("late");
        self.due = (!self.closed).then(|| now + Duration::from_secs(30));
    }

    fn held(&self) -> usize {
        self.held
    }

    fn is_delivered(&self) -> bool {
        self.delivered
    }

    fn stop(&mut self, _: Instant) {
        self.say("stop");
    }

    fn close(&mut self, why: Ending, now: Instant) {
        if self.closed || self.due.is_none() {
            return;
        }
        self.closed = true;
        self.held = 0;
        self.due = Some(now + CLOSING);
        self.say(format!("{why:?}"));
    }
}

pub(crate) struct Correspondent {
    pub(crate) socket: UdpSocket,
    route: [u8; 8],
}

impl Correspondent {
    pub(crate) fn of(server: SocketAddr, route: Route) -> Self {
        let socket = loopback_client();
        socket.connect(server).unwrap();
        Self {
            socket,
            route: route.to_be_bytes(),
        }
    }

    /// With its connection open.
    pub(crate) fn opened(server: SocketAddr, route: Route) -> Self {
        let correspondent = Self::of(server, route);
        correspondent.send(b'o', b"!");
        assert_eq!(correspondent.hears(), "!");
        correspondent
    }

    pub(crate) fn send(&self, kind: u8, commands: &[u8]) {
        let datagram = [&[kind], &self.route[..], commands].concat();
        self.socket.send(&datagram).unwrap();
    }

    pub(crate) fn asks(&self, query: &[u8]) {
        self.send(b'd', &[b"q", query].concat());
    }

    pub(crate) fn receives(&self) -> Vec<u8> {
        let mut datagram = [0; 1_400];
        let len = self
            .socket
            .recv(&mut datagram)
            .expect("답이 오지 않았습니다");
        datagram[..len].to_vec()
    }

    pub(crate) fn hears(&self) -> String {
        String::from_utf8_lossy(&self.receives()).into_owned()
    }

    /// Whether its connection answers, and not the listener for want of one.
    pub(crate) fn is_connected(&self) -> bool {
        self.send(b'?', b"!");
        self.hears() == "!"
    }
}
