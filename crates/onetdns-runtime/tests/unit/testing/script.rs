use std::net::UdpSocket;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use onetdns_core::listen::ACCEPT_RETRY;
use onetdns_core::poll::{Interest, Poller, Ready, Watch};
use onetdns_proto::{Message, Writer};

use super::{asks, echo, id, response_to};
use crate::{Asker, Handler, Lane, LaneDisposition, LaneSink, Now, RequestCtx, Tag, Transmit};

const TICK: Duration = Duration::from_millis(10);

const SIDE: u32 = 7;

#[derive(Clone, Copy, PartialEq)]
pub(crate) enum Finish {
    Never,
    Answer,
    GiveBack,
    Drop,
}

pub(crate) type Seen = Mutex<Vec<(u16, Instant)>>;

pub(crate) struct Script {
    pub(crate) active: AtomicBool,
    pub(crate) room: AtomicUsize,
    pub(crate) crash: AtomicBool,
    pub(crate) finish: Mutex<Finish>,
    pub(crate) side: Option<UdpSocket>,
    pub(crate) opened: AtomicUsize,
    pub(crate) closed: AtomicUsize,
    pub(crate) rounds: AtomicUsize,
    pub(crate) strays: AtomicUsize,
    pub(crate) full: Seen,
    pub(crate) taken: Seen,
    pub(crate) resolved: Seen,
}

impl Script {
    pub(crate) fn new(finish: Finish) -> Self {
        Self {
            active: AtomicBool::new(true),
            room: AtomicUsize::new(usize::MAX),
            crash: AtomicBool::new(false),
            finish: Mutex::new(finish),
            side: None,
            opened: AtomicUsize::new(0),
            closed: AtomicUsize::new(0),
            rounds: AtomicUsize::new(0),
            strays: AtomicUsize::new(0),
            full: Seen::default(),
            taken: Seen::default(),
            resolved: Seen::default(),
        }
    }

    pub(crate) fn finish(&self, finish: Finish) {
        *self.finish.lock().unwrap() = finish;
    }

    pub(crate) fn rounds(&self) -> usize {
        self.rounds.load(Ordering::SeqCst)
    }

    pub(crate) fn assert_only_retries(&self) {
        let (rounds, began) = (self.rounds(), Instant::now());
        std::thread::sleep(Duration::from_millis(200));
        let rounds = self.rounds() - rounds;
        let retries = began.elapsed().as_millis() / ACCEPT_RETRY.as_millis();
        assert!(
            rounds as u128 <= retries + 10,
            "자리를 기다리는 동안 {rounds}번 헛돌았습니다"
        );
    }
}

pub(crate) fn seen(queries: &Seen) -> Vec<(u16, Instant)> {
    queries.lock().unwrap().clone()
}

impl Handler for Script {
    fn handle(&self, request: &Message, _ctx: &RequestCtx<'_>) -> Option<Message> {
        Some(response_to(request))
    }

    fn respond(
        &self,
        request: &Message,
        ctx: &RequestCtx<'_>,
        received: Instant,
        out: &mut dyn Transmit,
    ) -> bool {
        let query = (request.header.id, received);
        self.resolved.lock().unwrap().push(query);
        self.handle(request, ctx)
            .is_some_and(|response| out.send(&response).is_some())
    }

    fn reactor_active(&self) -> bool {
        self.active.load(Ordering::SeqCst)
    }

    fn lane<'a>(&'a self, poller: &'a Poller) -> Box<dyn Lane + 'a> {
        self.opened.fetch_add(1, Ordering::SeqCst);
        let mut watch = Watch::default();
        if let Some(side) = &self.side {
            watch.follow(poller, side, Interest::Read, SIDE).unwrap();
        }
        Box::new(Taken {
            script: self,
            _watch: watch,
            queries: Vec::new(),
            driven: Instant::now(),
        })
    }
}

struct Taken<'a> {
    script: &'a Script,
    _watch: Watch,
    queries: Vec<(Asker, Box<[u8]>, Instant)>,
    driven: Instant,
}

impl Drop for Taken<'_> {
    fn drop(&mut self) {
        self.script.closed.fetch_add(1, Ordering::SeqCst);
    }
}

impl Lane for Taken<'_> {
    fn submit(
        &mut self,
        packet: &[u8],
        ctx: &RequestCtx<'_>,
        tag: Tag,
        received: Instant,
        _now: Now,
        out: &mut Writer,
    ) -> LaneDisposition {
        assert!(!asks(packet, b"\x05panic"), "crafted query");
        if asks(packet, b"\x03hit") {
            return echo(packet, out);
        }
        if !self.script.reactor_active() {
            return LaneDisposition::Fallback;
        }
        let query = (id(packet), received);
        if !self.has_room() {
            self.script.full.lock().unwrap().push(query);
            return LaneDisposition::Full;
        }
        self.script.taken.lock().unwrap().push(query);
        let asker = Asker {
            src: ctx.src,
            transport: ctx.transport,
            tag,
        };
        self.queries.push((asker, packet.into(), received));
        LaneDisposition::Submitted
    }

    fn has_room(&mut self) -> bool {
        self.queries.len() < self.script.room.load(Ordering::SeqCst)
    }

    fn busy(&self) -> bool {
        !self.queries.is_empty()
    }

    fn next_wake(&self) -> Option<Instant> {
        (self.busy() && self.script.side.is_none()).then(|| self.driven + TICK)
    }

    fn advance(
        &mut self,
        ready: &[Ready],
        now: Instant,
        _out: &mut Writer,
        sink: &mut dyn LaneSink,
    ) {
        self.script.rounds.fetch_add(1, Ordering::SeqCst);
        self.driven = now;
        assert!(
            !self.script.crash.swap(false, Ordering::SeqCst),
            "crafted reply"
        );
        for event in ready {
            match &self.script.side {
                Some(side) if event.tag == SIDE => {
                    side.recv_from(&mut [0u8; 1]).unwrap();
                    self.script.finish(Finish::Answer);
                }
                _ => {
                    self.script.strays.fetch_add(1, Ordering::SeqCst);
                }
            }
        }
        match *self.script.finish.lock().unwrap() {
            Finish::Never => {}
            Finish::Answer => {
                for (asker, mut packet, _) in self.queries.drain(..) {
                    packet[2] |= 0x80;
                    sink.answer(&asker, &packet);
                }
            }
            Finish::GiveBack => {
                for (asker, packet, received) in self.queries.drain(..) {
                    sink.hold(asker, packet, received);
                }
            }
            Finish::Drop => {
                for (asker, ..) in self.queries.drain(..) {
                    sink.answer(&asker, &[]);
                }
            }
        }
    }
}
