use std::collections::VecDeque;
use std::net::{IpAddr, SocketAddr, UdpSocket};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::Receiver;
use std::sync::{Arc, Mutex};
use std::thread::ThreadId;
use std::time::{Duration, Instant};

use onetdns_core::memory::Holder;
use onetdns_core::test_time::WAIT;

use super::loopback_client;
use crate::stream::{
    Asked, DatagramService, DatagramSession, Ending, Greeting, Next, Queries, Route,
};
use crate::{RequestCtx, Transport};

pub(crate) const KEPT: usize = 1_000;

const CLOSING: Duration = Duration::from_secs(2 * WAIT.as_secs());

#[derive(Clone, Default)]
pub(crate) struct Letters(pub(crate) Arc<Post>);

#[derive(Default)]
pub(crate) struct Post {
    pub(crate) ignoring: AtomicBool,
    pub(crate) opened: Mutex<Vec<(usize, ThreadId)>>,
    pub(crate) rooms: Mutex<Vec<usize>>,
    pub(crate) passes: Mutex<Option<Receiver<()>>>,
}

impl DatagramService for Letters {
    fn name(&self) -> &'static str {
        "letters"
    }

    fn datagram_bytes(&self) -> usize {
        1_400
    }

    fn ignores(&self, _: IpAddr) -> bool {
        self.0.ignoring.load(Ordering::SeqCst)
    }

    fn routes(&self, datagram: &[u8], _: SocketAddr) -> [Option<Route>; 2] {
        assert_ne!(datagram.first(), Some(&b'!'), "crafted datagram");
        let route = datagram.get(1..9);
        let route = route.map(|route| Route::from_be_bytes(route.try_into().unwrap()));
        [route, route.map(Route::reverse_bits)]
    }

    fn greet(
        &self,
        socket: usize,
        datagram: &[u8],
        client: SocketAddr,
        full: bool,
        reply: &mut Vec<u8>,
    ) -> Greeting {
        let [route, first] = self.routes(datagram, client);
        let (route, ticket) = match datagram.first() {
            Some(b'?') => {
                reply.extend_from_slice(format!("who, asks {socket}").as_bytes());
                return Greeting::Reply;
            }
            Some(b'f') if full => {
                reply.extend_from_slice(b"full");
                return Greeting::Reply;
            }
            Some(b'f') => (first, b"first".to_vec()),
            Some(b'o') => (route, Vec::new()),
            _ => (None, Vec::new()),
        };
        route.map_or(Greeting::Ignore, |route| Greeting::Open { route, ticket })
    }

    fn open(
        &self,
        socket: usize,
        _: Route,
        ticket: Vec<u8>,
        client: SocketAddr,
        room: usize,
        now: Instant,
    ) -> Box<dyn DatagramSession> {
        let opened = (socket, std::thread::current().id());
        self.0.opened.lock().unwrap().push(opened);
        self.0.rooms.lock().unwrap().push(room);
        Box::new(Letter {
            post: self.0.clone(),
            client,
            pending: Vec::new(),
            out: VecDeque::from_iter((!ticket.is_empty()).then_some(ticket)),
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
                b'm' => self.held = Holder::Connections.bytes() + 1,
                b'c' => self.close(Ending::Overload, queries.now()),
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

    pub(crate) fn with_route(&self, route: Route) -> Self {
        Self {
            socket: self.socket.try_clone().unwrap(),
            route: route.to_be_bytes(),
        }
    }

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

    pub(crate) fn is_connected(&self) -> bool {
        self.send(b'?', b"!");
        self.hears() == "!"
    }
}
