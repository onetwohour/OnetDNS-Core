use std::cell::{OnceCell, RefCell};
use std::future::{poll_fn, Future};
use std::pin::Pin;
use std::rc::Rc;
use std::sync::{Arc, Mutex};
use std::task::Poll;
use std::time::{Duration, Instant};

use onetdns_core::flight::Follower;
use onetdns_core::isolation::catch_request;
use onetdns_core::listen::ACCEPT_RETRY;
use onetdns_core::memory::shrink_after;
use onetdns_core::places::Room;
use onetdns_core::poll::{Interest, Mailbox, Poller, Ready, Watch, WAITER};
use onetdns_core::quota::{EXCHANGES, EXCHANGE_BYTES};
use onetdns_core::timers::Timers;
use onetdns_core::workers::{Closures, Pool};
use onetdns_core::MutexExt;
use onetdns_forward::reactor::{
    Completion, ForwardReactor, RelayError, RelayRequest, Relayed, Submit,
};
use onetdns_forward::ForwardError;
use onetdns_proto::{Message, Writer};
use onetdns_recurse::reactor::{Reactor, SubmitOutcome};
use onetdns_recurse::{RecurseError, Resolved};
use onetdns_runtime::Now;

use crate::answer::forwarded_answer;
use crate::backend::{Base, Recursion};
use crate::cache::Lead;
use crate::outcome::{ResolveFailure, ResolveOutcome};
use crate::trace::{AnsweredBy, Trace};

/// No reactor counts this high, so none takes the event for its own.
const MAIL: u32 = WAITER >> 2;

#[derive(Clone, Copy)]
pub struct Cx<'a, 'p> {
    pub net: &'a LaneNet<'p>,
    pub trace: &'a Trace,
}

impl Cx<'_, '_> {
    pub(crate) async fn resolve(&self, base: &Base, request: &Message) -> ResolveOutcome {
        let failed = ResolveOutcome::Failure;
        if request.question.is_none() {
            return failed(ResolveFailure::Permanent(None));
        }
        if !self.net.admit(Some(base)) {
            return failed(ResolveFailure::Full);
        }
        match (base, self.net.ask(base, request).await) {
            (Base::Forward(forwarder), Arrival::Forwarded(Ok((answer, upstream)))) => {
                self.trace
                    .answered_by(|| AnsweredBy::upstream(forwarder.label(upstream)));
                ResolveOutcome::Response(forwarded_answer(request, answer))
            }
            (Base::Recurse(recursion), Arrival::Recursed(Ok(found))) => {
                if let Some(server) = found.answered_by {
                    self.trace.answered_by(|| AnsweredBy::Server(server));
                }
                recursion.outcome(request, found)
            }
            (_, Arrival::Forwarded(Err(error))) => failed(error.into()),
            (_, Arrival::Recursed(Err(error))) => failed(error.into()),
            _ => failed(ResolveFailure::Busy),
        }
    }
}

pub type Aside<'a, T = ()> = Pin<Box<dyn Future<Output = T> + 'a>>;

/// Keeps a wait that few queries take out of the state and the stack of all the others.
#[inline(never)]
pub fn aside<'a, F: Future + 'a>(wait: impl FnOnce() -> F) -> Aside<'a, F::Output> {
    Box::pin(wait())
}

pub trait Renew {
    fn renew<'p>(
        self: Arc<Self>,
        net: Rc<LaneNet<'p>>,
        request: Message,
        lead: Lead<'static>,
    ) -> Aside<'p>;
}

pub struct Renewal {
    from: Arc<dyn Renew>,
    request: Message,
    lead: Lead<'static>,
}

impl Renewal {
    pub(crate) fn new(from: Arc<dyn Renew>, request: &Message, lead: Lead<'static>) -> Self {
        Self {
            from,
            request: request.clone(),
            lead,
        }
    }

    pub fn bytes(&self) -> usize {
        self.request.footprint()
    }

    pub fn run<'p>(self, net: Rc<LaneNet<'p>>) -> Aside<'p> {
        self.from.renew(net, self.request, self.lead)
    }
}

pub struct LaneNet<'p> {
    state: RefCell<State<'p>>,
    mail: OnceCell<(Arc<Mailbox<u64>>, Watch)>,
    blocking: &'p Arc<Pool<Closures>>,
    renewals: RefCell<Vec<Renewal>>,
    pub out: RefCell<Writer>,
}

struct State<'p> {
    poller: &'p Poller,
    now: Now,
    /// Until its first wait, the lane still holds the packet and can take it back.
    starting: bool,
    running: usize,
    waits: Waits,
    timers: Timers,
    forward: ForwardReactor<'p>,
    recursing: Vec<Recursing<'p>>,
    submitted: bool,
    room: Room,
    held: usize,
    refused: Option<Refused>,
}

struct Refused {
    base: Option<Base>,
    exchanges: usize,
}

struct Recursing<'p> {
    recursion: Arc<Recursion>,
    reactor: Reactor<'p>,
    asked: usize,
}

#[derive(Default)]
struct Waits {
    list: Vec<Wait>,
    /// By ticket. Without an arrival, a timer went off.
    woken: Vec<(u64, Option<Arrival>)>,
    arrived: Option<Arrival>,
    turn: u32,
}

#[derive(Default)]
struct Wait {
    turn: u32,
    /// Exchanges' worth of memory that the query itself takes.
    own: usize,
    held: usize,
}

pub enum Arrival {
    Forwarded(Result<(Message, usize), ForwardError>),
    Recursed(Result<Resolved, RecurseError>),
    Relayed(Result<Relayed, RelayError>),
    Mail,
    Lost,
}

impl Waits {
    fn open(&mut self, slot: usize) {
        if self.list.len() <= slot {
            self.list.resize_with(slot + 1, Wait::default);
        }
    }

    fn ticket(&mut self, running: usize) -> u64 {
        self.turn = self.turn.wrapping_add(1);
        self.arrived = None;
        self.list[running].turn = self.turn;
        self.list[running].ticket(running)
    }

    fn waiter(&self, ticket: u64) -> Option<usize> {
        let slot = ticket as u32 as usize;
        let wait = self.list.get(slot)?;
        (wait.ticket(slot) == ticket).then_some(slot)
    }

    fn lose_all(&mut self) {
        let slots = self.list.iter().enumerate();
        let lost = slots.map(|(slot, wait)| (wait.ticket(slot), Some(Arrival::Lost)));
        self.woken.extend(lost);
    }

    /// None when the reactor panicked: what it was asked is lost.
    fn outlive<T>(&mut self, reactor: impl FnOnce() -> T) -> Option<T> {
        let done = catch_request(reactor).ok();
        if done.is_none() {
            self.lose_all();
        }
        done
    }

    fn time_out(&mut self, slot: usize) {
        if let Some(wait) = self.list.get(slot) {
            self.woken.push((wait.ticket(slot), None));
        }
    }
}

impl Wait {
    fn ticket(&self, slot: usize) -> u64 {
        u64::from(self.turn) << 32 | slot as u64
    }
}

impl<'p> State<'p> {
    fn admit(&mut self, base: Option<&Base>) -> bool {
        let &Wait { own, held, .. } = &self.waits.list[self.running];
        let exchanges = own + base.map_or(own + 1, Base::exchanges);
        let more = exchanges.saturating_sub(held);
        if more > 0 && !self.fits(base, more) && self.starting && held == 0 {
            let base = base.cloned();
            self.refused = Some(Refused { base, exchanges });
            return false;
        }
        self.held += more;
        self.waits.list[self.running].held += more;
        true
    }

    fn fits(&self, base: Option<&Base>, more: usize) -> bool {
        let free = match base {
            Some(Base::Forward(forwarder)) => self.forward.has_capacity(forwarder),
            Some(Base::Recurse(recursion)) => {
                let mut recursing = self.recursing.iter();
                recursing
                    .find(|running| Arc::ptr_eq(&running.recursion, recursion))
                    .is_none_or(|running| running.reactor.has_capacity())
            }
            None => true,
        };
        // One at a time always fits, however long it is.
        free && (self.held == 0 || self.room.fits(self.held + more))
    }

    /// The request must have a question.
    fn submit(&mut self, base: &Base, request: &Message) -> Option<Submit> {
        match base {
            Base::Forward(forwarder) => {
                self.forward(|reactor, ticket, now| reactor.submit(forwarder, request, ticket, now))
            }
            Base::Recurse(recursion) => self.submit_recursion(recursion, request),
        }
    }

    fn forward(
        &mut self,
        submit: impl FnOnce(&mut ForwardReactor<'p>, u64, Instant) -> Submit,
    ) -> Option<Submit> {
        let ticket = self.waits.ticket(self.running);
        self.submitted = true;
        let submit = || submit(&mut self.forward, ticket, self.now.instant);
        let submitted = self.waits.outlive(submit);
        if submitted.is_none() {
            self.forward = ForwardReactor::new(self.poller);
        }
        submitted
    }

    fn submit_recursion(
        &mut self,
        recursion: &Arc<Recursion>,
        request: &Message,
    ) -> Option<Submit> {
        let ticket = self.waits.ticket(self.running);
        self.submitted = true;
        let mut recursing = self.recursing.iter();
        let at = recursing.position(|running| Arc::ptr_eq(&running.recursion, recursion));
        let at = at.unwrap_or_else(|| {
            self.recursing.push(Recursing {
                recursion: recursion.clone(),
                reactor: Reactor::new(self.poller),
                asked: 0,
            });
            self.recursing.len() - 1
        });
        let running = &mut self.recursing[at];
        let question = request.asked();
        let recursor = &recursion.recursor;
        let validate = recursor.validates(request.header.checking_disabled);
        let submitted = self.waits.outlive(|| {
            let (name, qtype) = (question.name.clone(), question.qtype);
            let reactor = &mut running.reactor;
            reactor.submit(recursor, name, qtype, validate, ticket, self.now.instant)
        });
        let submitted = match submitted {
            Some(SubmitOutcome::Full) => return Some(Submit::Full),
            Some(SubmitOutcome::Accepted) => Submit::Accepted,
            Some(SubmitOutcome::Merged) => Submit::Merged,
            None => {
                self.recursing.swap_remove(at);
                return None;
            }
        };
        running.asked += 1;
        Some(submitted)
    }

    fn drive(&mut self, ready: &[Ready]) {
        self.submitted = false;
        let now = self.now.instant;
        let forwarded = self.waits.outlive(|| self.forward.advance(ready, now));
        if forwarded.is_none() {
            self.forward = ForwardReactor::new(self.poller);
        }
        self.recursing.retain_mut(|running| {
            let recursor = &running.recursion.recursor;
            let reactor = &mut running.reactor;
            let advance = || reactor.advance(recursor, ready, now);
            self.waits.outlive(advance).is_some()
        });
    }

    fn arrival(&mut self) -> Option<(u64, Option<Arrival>)> {
        if let Some(ended) = self.forward.done.pop() {
            let (ticket, arrival) = match ended {
                Completion::Answer(ticket, answer, upstream) => {
                    (ticket, Arrival::Forwarded(Ok((answer, upstream))))
                }
                Completion::Fail(ticket, error) => (ticket, Arrival::Forwarded(Err(error))),
                Completion::Relayed(ticket, result) => (ticket, Arrival::Relayed(result)),
            };
            return Some((ticket, Some(arrival)));
        }
        for running in &mut self.recursing {
            let done = &mut running.reactor.done;
            let Some(ended) = done.last_mut() else {
                continue;
            };
            running.asked -= 1;
            let (ticket, result) = match ended.merged.pop() {
                Some(ticket) => (ticket, ended.result.clone()),
                None => done.pop().map(|ended| (ended.leader, ended.result))?,
            };
            return Some((ticket, Some(Arrival::Recursed(result))));
        }
        self.waits.woken.pop()
    }

    fn next_woken(&mut self) -> Option<usize> {
        while let Some((ticket, arrived)) = self.arrival() {
            if let Some(slot) = self.waits.waiter(ticket) {
                self.waits.arrived = arrived;
                return Some(slot);
            }
        }
        None
    }

    fn reached(&mut self, at: Instant) -> Poll<()> {
        if self.now.instant >= at {
            return Poll::Ready(());
        }
        self.timers.arm(self.running, at);
        Poll::Pending
    }
}

impl<'p> LaneNet<'p> {
    pub fn new(poller: &'p Poller, blocking: &'p Arc<Pool<Closures>>) -> Self {
        Self {
            state: RefCell::new(State {
                poller,
                now: Now::read(),
                starting: false,
                running: 0,
                waits: Waits::default(),
                timers: Timers::default(),
                forward: ForwardReactor::new(poller),
                recursing: Vec::new(),
                submitted: false,
                room: Room::of(&EXCHANGES),
                held: 0,
                refused: None,
            }),
            mail: OnceCell::new(),
            blocking,
            renewals: RefCell::default(),
            out: RefCell::default(),
        }
    }

    pub(crate) fn poller(&self) -> &'p Poller {
        self.state.borrow().poller
    }

    pub fn start(&self, slot: usize, now: Now, bytes: usize) {
        let state = &mut *self.state.borrow_mut();
        state.now = now;
        state.starting = true;
        state.running = slot;
        state.refused = None;
        state.waits.open(slot);
        state.waits.list[slot].own = bytes / EXCHANGE_BYTES;
    }

    pub fn renewing(
        &self,
        slot: usize,
        now: Now,
        bytes: usize,
        run: impl FnOnce() -> bool,
    ) -> bool {
        let refused = self.state.borrow_mut().refused.take();
        self.start(slot, now, bytes);
        let ended = run();
        self.state.borrow_mut().refused = refused;
        ended
    }

    pub(crate) fn wake(&self, slot: usize) {
        let waits = &mut self.state.borrow_mut().waits;
        waits.open(slot);
        waits.time_out(slot);
    }

    pub(crate) fn renew(&self, renewal: Renewal) {
        self.renewals.borrow_mut().push(renewal);
    }

    pub fn next_renewal(&self) -> Option<Renewal> {
        self.renewals.borrow_mut().pop()
    }

    /// None for a worker thread, which gets a copy of the query.
    pub fn admit(&self, base: Option<&Base>) -> bool {
        self.state.borrow_mut().admit(base)
    }

    pub fn refused(&self) -> bool {
        self.state.borrow().refused.is_some()
    }

    pub fn has_room(&self) -> bool {
        let state = self.state.borrow();
        let fits = |refused: &Refused| state.fits(refused.base.as_ref(), refused.exchanges);
        state.refused.as_ref().is_none_or(fits)
    }

    pub fn end(&self, slot: usize) {
        let state = &mut *self.state.borrow_mut();
        let ended = std::mem::take(&mut state.waits.list[slot]);
        state.held -= ended.held;
    }

    pub fn shrink(&self, slots: usize, busiest: usize) {
        let state = &mut *self.state.borrow_mut();
        state.waits.list.truncate(slots);
        shrink_after(&mut state.waits.list, busiest);
        shrink_after(&mut state.waits.woken, busiest);
        if slots == 0 {
            state.timers = Timers::default();
        }
        state.room.shrink(state.held);
    }

    pub fn advance(&self, ready: &[Ready], now: Now) {
        let state = &mut *self.state.borrow_mut();
        state.now = now;
        state.drive(ready);
        if ready.iter().any(|event| event.tag == MAIL) {
            let mut tickets = Vec::new();
            if let Some((mailbox, _)) = self.mail.get() {
                mailbox.collect(&mut tickets);
            }
            let mail = tickets.into_iter().map(|at| (at, Some(Arrival::Mail)));
            state.waits.woken.extend(mail);
        }
        while let Some(slot) = state.timers.due(now.instant) {
            state.waits.time_out(slot);
        }
    }

    pub fn next_woken(&self) -> Option<usize> {
        let state = &mut *self.state.borrow_mut();
        state.running = state.next_woken()?;
        state.starting = false;
        Some(state.running)
    }

    pub fn send(&self) -> bool {
        let mut state = self.state.borrow_mut();
        let submitted = state.submitted;
        if submitted {
            state.drive(&[]);
        }
        submitted
    }

    pub fn keep_recursion(&self, configured: impl FnOnce() -> Option<Arc<Recursion>>) {
        let recursing = &mut self.state.borrow_mut().recursing;
        if recursing.iter().any(|running| running.asked == 0) {
            let configured = configured();
            let in_use = |recursion: &Arc<Recursion>| {
                let configured = configured.as_ref();
                configured.is_some_and(|now| Arc::ptr_eq(now, recursion))
            };
            recursing.retain(|running| running.asked > 0 || in_use(&running.recursion));
        }
    }

    pub fn writing<R>(&self, out: &mut Writer, f: impl FnOnce() -> R) -> R {
        std::mem::swap(&mut *self.out.borrow_mut(), out);
        let result = f();
        std::mem::swap(&mut *self.out.borrow_mut(), out);
        result
    }

    pub fn next_wake(&self) -> Option<Instant> {
        let state = self.state.borrow();
        let recursing = state.recursing.iter();
        recursing
            .filter_map(|running| running.reactor.next_wake())
            .chain(state.forward.next_wake())
            .chain(state.timers.next_due())
            .chain(state.submitted.then_some(state.now.instant))
            .min()
    }

    pub(crate) fn now(&self) -> Now {
        self.state.borrow().now
    }

    fn arrival(&self) -> impl Future<Output = Arrival> + use<'_, 'p> {
        poll_fn(|_| {
            let arrived = self.state.borrow_mut().waits.arrived.take();
            arrived.map_or(Poll::Pending, Poll::Ready)
        })
    }

    async fn pause(&self, give_up: Instant) -> bool {
        let again = self.now().instant + ACCEPT_RETRY;
        if again > give_up {
            return false;
        }
        poll_fn(|_| self.state.borrow_mut().reached(again)).await;
        true
    }

    async fn ask(&self, base: &Base, request: &Message) -> Arrival {
        let give_up = onetdns_core::instant_after(self.now().instant, base.timeout());
        let mut lost = false;
        loop {
            let submit = |state: &mut State<'p>| state.submit(base, request);
            match self.submitted(give_up, submit).await {
                Some(Submit::Accepted | Submit::Merged) => match self.arrival().await {
                    Arrival::Lost if !lost => lost = true,
                    arrival => return arrival,
                },
                Some(Submit::Rejected) => return Arrival::Forwarded(Err(ForwardError::NoUpstream)),
                Some(Submit::Full) | None => return Arrival::Lost,
            }
        }
    }

    /// Lost to a panic, it is not sent again: the server may have seen it.
    pub async fn relay(&self, request: &Arc<RelayRequest>) -> Result<Relayed, RelayError> {
        let give_up = onetdns_core::instant_after(self.now().instant, request.timeout);
        let submit = |state: &mut State<'p>| {
            state.forward(|reactor, ticket, now| reactor.relay(request, ticket, now))
        };
        if let Some(Submit::Accepted) = self.submitted(give_up, submit).await {
            if let Arrival::Relayed(result) = self.arrival().await {
                return result;
            }
        }
        Err(RelayError::ProxyInternal)
    }

    async fn submitted(
        &self,
        give_up: Instant,
        submit: impl Fn(&mut State<'p>) -> Option<Submit>,
    ) -> Option<Submit> {
        loop {
            let submitted = submit(&mut self.state.borrow_mut());
            match submitted {
                Some(Submit::Full) if self.pause(give_up).await => {}
                submitted => return submitted,
            }
        }
    }

    fn mailbox(&self) -> Option<&Arc<Mailbox<u64>>> {
        if self.mail.get().is_none() {
            let mailbox = Mailbox::new().ok()?;
            let mut watch = Watch::default();
            watch
                .follow(self.poller(), mailbox.waker(), Interest::Read, MAIL)
                .ok()?;
            let _ = self.mail.set((Arc::new(mailbox), watch));
        }
        self.mail.get().map(|(mailbox, _)| mailbox)
    }

    pub(crate) async fn offload<T: Send + 'static>(
        &self,
        job: impl FnOnce() -> T + Send + 'static,
    ) -> Option<T> {
        let ask = |reply: Reply<T>| {
            let run = move || reply.send(job());
            let _ = self.blocking.submit(Box::new(run));
        };
        self.answered(ask).await
    }

    pub async fn answered<T>(&self, ask: impl FnOnce(Reply<T>)) -> Option<T> {
        let mailbox = self.mailbox()?.clone();
        let answer = Arc::new(Mutex::new(None));
        let ticket = {
            let state = &mut *self.state.borrow_mut();
            state.waits.ticket(state.running)
        };
        ask(Reply {
            answer: answer.clone(),
            mailbox,
            ticket,
        });
        while !matches!(self.arrival().await, Arrival::Mail) {}
        let answer = answer.lock_recover().take();
        answer
    }

    pub(crate) async fn land<K, V: Clone>(&self, follower: &Follower<K, V>) -> V {
        let landed = self.land_by(follower, None).await;
        landed.expect("without a deadline only the landing ends the wait")
    }

    pub(crate) async fn land_within<K, V: Clone>(
        &self,
        follower: &Follower<K, V>,
        patience: Duration,
    ) -> Option<V> {
        let until = onetdns_core::instant_after(follower.started(), patience);
        self.land_by(follower, Some(until)).await
    }

    pub(crate) async fn land_by<K, V: Clone>(
        &self,
        follower: &Follower<K, V>,
        until: Option<Instant>,
    ) -> Option<V> {
        let told = self.mailbox().is_some_and(|mailbox| {
            let state = &mut *self.state.borrow_mut();
            follower.notify(mailbox, state.waits.ticket(state.running))
        });
        poll_fn(|_| {
            if let Some(landed) = follower.landed() {
                return Poll::Ready(Some(landed));
            }
            let state = &mut *self.state.borrow_mut();
            if let Some(until) = until {
                if state.reached(until).is_ready() {
                    return Poll::Ready(None);
                }
            }
            if !told {
                state
                    .timers
                    .arm(state.running, state.now.instant + ACCEPT_RETRY);
            }
            Poll::Pending
        })
        .await
    }
}

/// Dropped unsent, it ends the wait without an answer.
pub struct Reply<T> {
    answer: Arc<Mutex<Option<T>>>,
    mailbox: Arc<Mailbox<u64>>,
    ticket: u64,
}

impl<T> Reply<T> {
    pub fn send(self, answer: T) {
        *self.answer.lock_recover() = Some(answer);
    }
}

impl<T> Drop for Reply<T> {
    fn drop(&mut self) {
        self.mailbox.post(self.ticket);
    }
}

#[cfg(any(test, feature = "testing"))]
#[path = "../tests/unit/net/testing.rs"]
mod testing;
#[cfg(test)]
#[path = "../tests/unit/net.rs"]
mod tests;
