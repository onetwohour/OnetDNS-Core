use std::cell::RefCell;
use std::net::Ipv4Addr;
use std::ops::{Deref, DerefMut};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::mpsc::{channel, Receiver, Sender};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use onetdns_core::poll::{Poller, Ready};
use onetdns_core::test_time::WAIT;
use onetdns_core::MutexExt;
use onetdns_proto::{Message, RData};

use crate::forwarder::{Forwarder, Strategy};
use crate::reactor::{Completion, ForwardReactor, RelayRequest, Submit, Token};
use crate::upstream::Upstream;
use crate::ForwardError;

pub(crate) struct TestReactor {
    pub(crate) poller: &'static Poller,
    reactor: ForwardReactor<'static>,
    pub(crate) now: Instant,
}

pub(crate) type Answered = (Token, Option<Ipv4Addr>, usize);
type Settled = fn(&ForwardReactor<'static>) -> bool;

impl TestReactor {
    pub(crate) fn new() -> Self {
        let poller = Box::leak(Box::new(Poller::new().unwrap()));
        Self {
            poller,
            reactor: ForwardReactor::new(poller),
            now: Instant::now(),
        }
    }

    pub(crate) fn submit(
        &mut self,
        forwarder: &Arc<Forwarder>,
        request: &Message,
        token: Token,
    ) -> Submit {
        self.reactor.submit(forwarder, request, token, self.now)
    }

    pub(crate) fn relay(&mut self, request: &Arc<RelayRequest>, token: Token) -> Submit {
        self.reactor.relay(request, token, self.now)
    }

    pub(crate) fn advance(&mut self, ready: &[Ready]) {
        self.reactor.advance(ready, self.now);
    }

    pub(crate) fn turn(&mut self, wait: Duration) -> usize {
        let mut ready = Vec::new();
        self.poller.wait(&mut ready, Some(wait)).unwrap();
        self.advance(&ready);
        ready.len()
    }

    pub(crate) fn wait_for(&mut self, mut met: impl FnMut(&ForwardReactor<'static>) -> bool) {
        let since = Instant::now();
        self.turn(Duration::ZERO);
        while !met(&self.reactor) {
            assert!(since.elapsed() < WAIT, "기다리던 일이 일어나지 않습니다");
            self.turn(Duration::from_millis(1));
        }
    }

    pub(crate) fn finish(&mut self, want: usize) -> Vec<Completion> {
        self.wait_for(|reactor| reactor.done.len() >= want);
        std::mem::take(&mut self.reactor.done)
    }

    pub(crate) fn answers(&mut self, want: usize) -> Vec<Answered> {
        let mut answers: Vec<_> = self.finish(want).iter().map(answer).collect();
        answers.sort_unstable();
        answers
    }

    pub(crate) fn pass(&mut self, time: Duration) -> usize {
        self.go_to(self.now + time, |_| true)
    }

    pub(crate) fn pass_settled(&mut self, time: Duration) -> usize {
        self.go_to(self.now + time, ForwardReactor::is_settled)
    }

    pub(crate) fn pass_until(&mut self, limit: Duration, met: Settled) -> usize {
        let until = self.now + limit;
        self.turn(Duration::ZERO);
        while !met(&self.reactor) {
            assert!(self.step(until, |_| true), "기한 안에 일어나지 않았습니다");
        }
        self.reactor.done.len()
    }

    fn step(&mut self, until: Instant, settled: Settled) -> bool {
        let Some(due) = self.reactor.next_wake().filter(|&due| due <= until) else {
            return false;
        };
        self.now = self.now.max(due);
        self.wait_for(settled);
        let next = self.reactor.next_wake();
        assert!(
            next.is_none_or(|next| next > self.now),
            "지난 시한이 남았습니다"
        );
        true
    }

    fn go_to(&mut self, until: Instant, settled: Settled) -> usize {
        self.wait_for(settled);
        while self.step(until, settled) {}
        self.now = until;
        self.wait_for(settled);
        self.reactor.done.len()
    }
}

impl Deref for TestReactor {
    type Target = ForwardReactor<'static>;

    fn deref(&self) -> &Self::Target {
        &self.reactor
    }
}

impl DerefMut for TestReactor {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.reactor
    }
}

pub(crate) struct Lane {
    forwarder: Arc<Forwarder>,
    reactor: RefCell<TestReactor>,
}

impl Forwarder {
    pub(crate) fn on_a_lane(self) -> Lane {
        Lane {
            forwarder: Arc::new(self),
            reactor: RefCell::new(TestReactor::new()),
        }
    }
}

impl Lane {
    pub(crate) fn resolve(&self, request: &Message) -> Result<Message, ForwardError> {
        self.resolve_from(request).map(|(answer, _)| answer)
    }

    pub(crate) fn resolve_from(&self, request: &Message) -> Result<(Message, usize), ForwardError> {
        self.resolve_by(request, |_| 0)
    }

    pub(crate) fn resolve_by(
        &self,
        request: &Message,
        meanwhile: impl FnOnce(&mut TestReactor) -> usize,
    ) -> Result<(Message, usize), ForwardError> {
        let mut reactor = self.reactor.borrow_mut();
        match reactor.submit(&self.forwarder, request, 0) {
            Submit::Accepted => {}
            Submit::Rejected => return Err(ForwardError::NoUpstream),
            Submit::Merged | Submit::Full => panic!("새 질의를 따로 묻지 않았습니다"),
        }
        meanwhile(&mut reactor);
        match reactor.finish(1).pop() {
            Some(Completion::Answer(_, answer, upstream)) => Ok((answer, upstream)),
            Some(Completion::Fail(_, error)) => Err(error),
            Some(Completion::Relayed(..)) | None => panic!("질의가 끝나지 않았습니다"),
        }
    }

    pub(crate) fn pass(&self, time: Duration) {
        assert_eq!(self.reactor.borrow_mut().pass_settled(time), 0);
    }

    pub(crate) fn renewed_in(&self) -> Duration {
        let reactor = self.reactor.borrow();
        let at = reactor.next_renewal().expect("키를 갱신할 때가 없습니다");
        at.saturating_duration_since(reactor.now)
    }
}

impl Deref for Lane {
    type Target = Forwarder;

    fn deref(&self) -> &Forwarder {
        &self.forwarder
    }
}

pub(crate) fn answer(completion: &Completion) -> Answered {
    match completion {
        Completion::Answer(token, message, upstream) => {
            let address = message
                .answers
                .iter()
                .find_map(|record| match record.rdata {
                    RData::A(address) => Some(address),
                    _ => None,
                });
            (*token, address, *upstream)
        }
        Completion::Fail(token, error) => panic!("질의 {token} 실패: {error}"),
        Completion::Relayed(token, _) => panic!("질의 {token}이 릴레이로 끝났습니다"),
    }
}

pub(crate) fn forwarder(upstreams: Vec<Upstream>, strategy: Strategy) -> Arc<Forwarder> {
    Arc::new(Forwarder::with_upstreams(upstreams, Duration::from_secs(2)).with_strategy(strategy))
}

pub(crate) struct Gate {
    opener: Sender<()>,
    reached: Arc<AtomicUsize>,
}

pub(crate) struct Gated {
    opened: Mutex<Receiver<()>>,
    reached: Arc<AtomicUsize>,
}

pub(crate) fn gate() -> (Gate, Gated) {
    let (opener, opened) = channel();
    let reached = Arc::<AtomicUsize>::default();
    let gate = Gate {
        opener,
        reached: reached.clone(),
    };
    let opened = Mutex::new(opened);
    (gate, Gated { opened, reached })
}

impl Gate {
    pub(crate) fn reached(&self) -> usize {
        self.reached.load(Ordering::SeqCst)
    }

    pub(crate) fn open(&self) {
        self.opener.send(()).unwrap();
    }
}

impl Gated {
    pub(crate) fn wait(&self) {
        self.reached.fetch_add(1, Ordering::SeqCst);
        let _ = self.opened.lock_recover().recv();
    }
}
