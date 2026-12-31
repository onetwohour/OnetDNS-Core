mod budget;
mod children;
mod memory;
mod session;
mod settle;

use std::collections::HashMap;
use std::rc::Rc;
use std::time::Instant;

use onetdns_core::poll::{Handle, Poller, Ready};
use onetdns_core::timers::Timers;
use onetdns_core::upstream::UdpSockets;
use onetdns_proto::{Message, Name, Record, RecordType};

use crate::keys::FetchedKeys;
use crate::resolve::Resolved;
use crate::validate::SecurityStatus;
use crate::walk::ZoneStep;
use crate::{RecurseError, Recursor};
use budget::{Budgets, QueryBudget};
use memory::Memory;
use session::{AddressWait, Place, Session, SessionEnd};

pub type Token = u64;

pub struct Completion {
    pub leader: Token,
    pub merged: Vec<Token>,
    pub result: Result<Resolved, RecurseError>,
}

pub enum SubmitOutcome {
    Accepted,
    Merged,
    Full,
}

struct Root {
    leader: Token,
    merged: Vec<Token>,
    qname: Name,
    answers: Vec<Record>,
    proofs: Vec<Record>,
    aliases: usize,
    status: SecurityStatus,
    chain: Option<Vec<ZoneStep>>,
    ahead: Option<usize>,
    kept: usize,
}

enum SlotKind {
    Root(Root),
    NsAddr {
        parent: usize,
        name: Name,
        aliases: usize,
        ttl: u32,
    },
    Dnskey {
        root: usize,
        waiters: Vec<usize>,
        waiting: usize,
    },
}

enum Wait {
    Address(AddressWait),
    Keys(KeyWait),
}

struct KeyWait {
    reply: Message,
    fetched: Vec<Rc<FetchedKeys>>,
    fetch: usize,
    kept: usize,
}

struct Slot {
    session: Session,
    kind: SlotKind,
    wait: Option<Wait>,
    depth: usize,
    counted: usize,
}

impl Slot {
    fn footprint(&self) -> usize {
        let kind = match &self.kind {
            SlotKind::Root(root) => root.kept,
            SlotKind::NsAddr { .. } | SlotKind::Dnskey { .. } => 0,
        };
        let wait = match &self.wait {
            Some(Wait::Address(wait)) => wait.kept,
            Some(Wait::Keys(wait)) => wait.kept,
            None => 0,
        };
        std::mem::size_of::<Self>() + self.session.footprint() + kind + wait
    }
}

enum Call {
    Ask,
    Ready(Handle),
    Timer,
    Resume(AddressWait),
}

pub struct Reactor<'a> {
    left: fn() -> usize,
    udp: UdpSockets<'a>,
    slots: Vec<Option<Box<Slot>>>,
    free: Vec<usize>,
    timers: Timers,
    inflight: HashMap<Vec<u8>, usize>,
    key_fetches: HashMap<Vec<u8>, usize>,
    /// Those past the one each root counts for, whoever holds it.
    extra: usize,
    memory: Memory,
    budgets: Budgets,
    ended: Vec<(usize, SessionEnd)>,
    pub done: Vec<Completion>,
}

impl<'a> Reactor<'a> {
    pub fn new(poller: &'a Poller) -> Self {
        Self {
            left: onetdns_core::upstream::left,
            udp: UdpSockets::new(poller),
            slots: Vec::new(),
            free: Vec::new(),
            timers: Timers::default(),
            inflight: HashMap::new(),
            key_fetches: HashMap::new(),
            extra: 0,
            memory: Memory::default(),
            budgets: Budgets::default(),
            ended: Vec::new(),
            done: Vec::new(),
        }
    }

    /// Every resolution in flight keeps a socket, so none waits for another to end.
    pub fn has_capacity(&self) -> bool {
        self.in_use() < (self.left)().max(1)
    }

    fn in_use(&self) -> usize {
        self.inflight.len() + self.extra
    }

    pub fn submit(
        &mut self,
        r: &Recursor,
        qname: Name,
        qtype: RecordType,
        validate: bool,
        token: Token,
        now: Instant,
    ) -> SubmitOutcome {
        let mut key = [0; QUERY_KEY_MAX];
        let key = query_key(&qname, qtype, validate, &mut key);
        let same = self
            .inflight
            .get(key)
            .and_then(|&idx| self.slots[idx].as_deref_mut());
        if let Some(SlotKind::Root(root)) = same.map(|slot| &mut slot.kind) {
            root.merged.push(token);
            return SubmitOutcome::Merged;
        }
        if !self.has_capacity() {
            return SubmitOutcome::Full;
        }
        let deadline = onetdns_core::instant_after(now, r.timeout);
        let budget = QueryBudget::new(&self.budgets, deadline);
        let root = Root {
            leader: token,
            merged: Vec::new(),
            qname: qname.clone(),
            answers: Vec::new(),
            proofs: Vec::new(),
            aliases: 0,
            status: SecurityStatus::Secure,
            chain: None,
            ahead: None,
            kept: 0,
        };
        let idx = self.fill(Slot {
            session: Session::new(r, qname, qtype, validate, None, budget),
            kind: SlotKind::Root(root),
            wait: None,
            depth: 0,
            counted: 0,
        });
        self.inflight.insert(key.to_vec(), idx);
        self.run(r, idx, Call::Ask, now);
        self.settle_all(r, now);
        SubmitOutcome::Accepted
    }

    /// An event may be stale; reads never block, so that costs one empty read.
    pub fn advance(&mut self, r: &Recursor, ready: &[Ready], now: Instant) {
        for event in ready {
            let idx = event.tag as usize;
            let slot = self.slots.get(idx).and_then(Option::as_deref);
            if slot.is_some_and(|slot| slot.session.waits_on(event.socket)) {
                self.run(r, idx, Call::Ready(event.socket), now);
                self.settle_all(r, now);
            } else {
                self.udp.close_spare(event.socket);
            }
        }
        while let Some(idx) = self.timers.due(now) {
            self.on_timer(r, idx, now);
            self.settle_all(r, now);
        }
    }

    fn on_timer(&mut self, r: &Recursor, idx: usize, now: Instant) {
        let Some(slot) = self.slots[idx].as_deref_mut() else {
            return;
        };
        match &slot.wait {
            None => self.run(r, idx, Call::Timer, now),
            Some(Wait::Address(_)) => {}
            Some(Wait::Keys(_)) => self.end_key_wait(r, idx, now),
        }
    }

    /// What a submit left to do is not counted: the caller advances before it waits.
    pub fn next_wake(&self) -> Option<Instant> {
        self.timers.next_due()
    }

    fn fill(&mut self, slot: Slot) -> usize {
        let idx = self.free.pop().unwrap_or_else(|| {
            self.slots.push(None);
            self.slots.len() - 1
        });
        self.slots[idx] = Some(Box::new(slot));
        idx
    }

    fn run(&mut self, r: &Recursor, idx: usize, call: Call, now: Instant) {
        self.udp.fit(self.in_use());
        let crowded = !self.has_capacity();
        let Some(slot) = self.slots[idx].as_deref_mut() else {
            return;
        };
        let session = &mut slot.session;
        let place = &mut Place {
            udp: &mut self.udp,
            tag: idx as u32,
            crowded,
        };
        let sockets = session.sockets().saturating_sub(1);
        let end = match call {
            Call::Ask => session.ask(r, place, now),
            Call::Ready(socket) => session.on_ready(r, place, socket, now),
            Call::Timer => session.on_timers(r, place, now),
            Call::Resume(wait) => session.resume(r, place, wait, now),
        };
        let end = match end {
            Some(SessionEnd::Failed(error)) => session.start_over(r, place, error, now),
            end => end,
        };
        let held = slot.footprint();
        self.memory.recount(&mut slot.counted, held);
        let fits = self.memory.fits(self.inflight.len());
        let end = end.or_else(|| (!fits).then_some(SessionEnd::Failed(RecurseError::Busy)));
        let session = &mut slot.session;
        if end.is_some() {
            session.close(place.udp);
        }
        self.extra += session.sockets().saturating_sub(1);
        self.extra -= sockets;
        match end {
            Some(end) => self.ended.push((idx, end)),
            None => {
                if let Some(at) = session.next_wake() {
                    self.timers.arm(idx, at);
                }
                self.fetch_keys_ahead(r, idx, now);
            }
        }
    }

    fn settle_all(&mut self, r: &Recursor, now: Instant) {
        while let Some((idx, end)) = self.ended.pop() {
            self.settle(r, idx, end, now);
        }
        self.memory.shrink(self.inflight.len());
    }

    fn begin_wait(&mut self, idx: usize, wait: Wait) -> bool {
        if let Some(slot) = self.slots[idx].as_deref_mut() {
            slot.wait = Some(wait);
            let held = slot.footprint();
            self.memory.recount(&mut slot.counted, held);
        }
        self.memory.fits(self.inflight.len())
    }
}

/// The longest name, a type, and whether the answer is validated.
const QUERY_KEY_MAX: usize = 255 + 2 + 1;

fn query_key<'a>(
    qname: &Name,
    qtype: RecordType,
    validate: bool,
    buf: &'a mut [u8; QUERY_KEY_MAX],
) -> &'a [u8] {
    let len = qname.canonical_key_into(buf).map_or(0, <[u8]>::len);
    let [high, low] = qtype.0.to_be_bytes();
    buf[len..len + 3].copy_from_slice(&[high, low, u8::from(validate)]);
    &buf[..len + 3]
}

#[cfg(test)]
#[path = "../tests/unit/reactor/mod.rs"]
mod tests;
