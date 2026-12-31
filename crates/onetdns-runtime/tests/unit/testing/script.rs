use std::net::UdpSocket;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use onetdns_core::listen::ACCEPT_RETRY;
use onetdns_core::poll::{Interest, Poller, Ready, Watch};
use onetdns_proto::Writer;

use super::{asks, echo, id};
use crate::{Asker, Handler, Lane, LaneDisposition, LaneSink, Now, RequestCtx, Tag};

const TICK: Duration = Duration::from_millis(10);

const SIDE: u32 = 7;

#[derive(Clone, Copy, PartialEq)]
pub(crate) enum Finish {
    Never,
    Answer,
    Drop,
}

pub(crate) type Seen = Mutex<Vec<(u16, Instant)>>;

pub(crate) struct Script {
    pub(crate) transfers: AtomicBool,
    pub(crate) room: AtomicUsize,
    pub(crate) crash: AtomicBool,
    pub(crate) finish: Mutex<Finish>,
    pub(crate) side: Option<UdpSocket>,
    pub(crate) opened: AtomicUsize,
    pub(crate) rounds: AtomicUsize,
    pub(crate) strays: AtomicUsize,
    pub(crate) passed: Seen,
    pub(crate) full: Seen,
    pub(crate) taken: Seen,
    pub(crate) sent: Seen,
}

impl Script {
    pub(crate) fn new(finish: Finish) -> Self {
        Self {
            transfers: AtomicBool::new(false),
            room: AtomicUsize::new(usize::MAX),
            crash: AtomicBool::new(false),
            finish: Mutex::new(finish),
            side: None,
            opened: AtomicUsize::new(0),
            rounds: AtomicUsize::new(0),
            strays: AtomicUsize::new(0),
            passed: Seen::default(),
            full: Seen::default(),
            taken: Seen::default(),
            sent: Seen::default(),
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
    fn transfer(
        &self,
        packet: &[u8],
        _: &RequestCtx<'_>,
        received: Instant,
        out: &mut Writer,
        emit: &mut dyn FnMut(&[u8]) -> bool,
    ) -> bool {
        self.sent.lock().unwrap().push((id(packet), received));
        echo(packet, out);
        emit(&out.buf)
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
            fresh: false,
        })
    }
}

struct Taken<'a> {
    script: &'a Script,
    _watch: Watch,
    queries: Vec<(Asker, Box<[u8]>)>,
    driven: Instant,
    fresh: bool,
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
        let query = (id(packet), received);
        if self.script.transfers.load(Ordering::SeqCst) {
            self.script.passed.lock().unwrap().push(query);
            return LaneDisposition::Transfer;
        }
        if !self.has_room() {
            self.script.full.lock().unwrap().push(query);
            return LaneDisposition::Full;
        }
        if asks(packet, b"\x04late") {
            return echo(packet, out);
        }
        self.script.taken.lock().unwrap().push(query);
        let asker = Asker {
            src: ctx.src,
            transport: ctx.transport,
            limit: u16::MAX,
            tag,
        };
        self.queries.push((asker, packet.into()));
        self.fresh = true;
        LaneDisposition::Submitted
    }

    fn has_room(&mut self) -> bool {
        self.queries.len() < self.script.room.load(Ordering::SeqCst)
    }

    fn next_wake(&self) -> Option<Instant> {
        if self.fresh {
            return Some(self.driven);
        }
        let busy = !self.queries.is_empty();
        (busy && self.script.side.is_none()).then(|| self.driven + TICK)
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
        self.fresh = false;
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
                for (asker, packet) in self.queries.drain(..) {
                    let mut wire = packet.into_vec();
                    wire[2] |= 0x80;
                    sink.answer(&asker, &mut wire);
                }
            }
            Finish::Drop => {
                for (asker, _) in self.queries.drain(..) {
                    sink.answer(&asker, &mut Vec::new());
                }
            }
        }
    }
}
