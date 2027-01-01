mod budget;
pub mod children;
mod memory;
mod session;
mod settle;

use std::collections::hash_map::RandomState;
use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::rc::Rc;
use std::time::Instant;

use onetdns_core::poll::{Handle, Poller, Ready};
use onetdns_core::timers::Timers;
use onetdns_core::upstream::UdpSockets;
use onetdns_core::{Hashed, HashedMap};
use onetdns_proto::name::Caseless;
use onetdns_proto::{Message, Name, Record, RecordType};

use crate::chain::ZoneStep;
use crate::keys::FetchedKeys;
use crate::validate::SecurityStatus;
use crate::{RecurseError, Recursor};
use budget::{Budgets, QueryBudget};
use memory::Memory;
use session::{AddressWait, Place, Session, SessionEnd};

pub type Token = u64;

#[derive(Clone)]
pub struct Resolved {
    pub message: Message,
    pub servers: NameServers,
    pub answered_by: Option<SocketAddr>,
}

#[derive(Clone)]
pub struct NameServers(pub(crate) Vec<ZoneStep>);

impl NameServers {
    pub fn names(&self) -> impl Iterator<Item = &Name> {
        self.0.iter().flat_map(|step| &step.ns_names)
    }

    pub fn addresses(&self) -> impl Iterator<Item = IpAddr> + '_ {
        let servers = self.0.iter().flat_map(|step| &step.servers);
        servers.map(|server| server.ip())
    }
}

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

#[derive(Clone, PartialEq, Eq, Hash)]
struct Key {
    name: Caseless,
    qtype: RecordType,
    validate: bool,
}

struct Root {
    leader: Token,
    merged: Vec<Token>,
    key: Hashed<Key>,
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
    NsAddr(Lookup),
    Dnskey { root: usize },
}

struct Lookup {
    name: Name,
    aliases: usize,
    ttl: u32,
}

impl Lookup {
    fn new(name: Name) -> Self {
        Self {
            name,
            aliases: 0,
            ttl: u32::MAX,
        }
    }
}

enum Wait {
    Address(AddressWait),
    Keys(KeyWait),
}

struct KeyWait {
    reply: Message,
    fetched: Vec<Rc<FetchedKeys>>,
    kept: usize,
}

struct Line {
    waits_for: usize,
    ahead: Option<usize>,
    behind: Option<usize>,
}

struct Slot {
    session: Session,
    kind: SlotKind,
    wait: Option<Wait>,
    line: Option<Line>,
    last_waiter: Option<usize>,
    depth: usize,
    counted: usize,
}

impl Slot {
    fn new(session: Session, kind: SlotKind, depth: usize) -> Self {
        Self {
            session,
            kind,
            wait: None,
            line: None,
            last_waiter: None,
            depth,
            counted: 0,
        }
    }

    fn footprint(&self) -> usize {
        let kind = match &self.kind {
            SlotKind::Root(root) => root.kept,
            SlotKind::NsAddr(_) | SlotKind::Dnskey { .. } => 0,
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
    inflight: HashedMap<Key, usize>,
    hasher: RandomState,
    lookups: HashedMap<(Caseless, RecordType), usize>,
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
            inflight: HashedMap::default(),
            hasher: RandomState::new(),
            lookups: HashedMap::default(),
            key_fetches: HashMap::new(),
            extra: 0,
            memory: Memory::new(),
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
        let key = Key {
            name: Caseless(qname.clone()),
            qtype,
            validate,
        };
        let key = Hashed::by(&self.hasher, key);
        let same = self
            .inflight
            .get(&key)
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
            key: key.clone(),
            answers: Vec::new(),
            proofs: Vec::new(),
            aliases: 0,
            status: SecurityStatus::Secure,
            chain: None,
            ahead: None,
            kept: 0,
        };
        let session = Session::new(r, qname, qtype, validate, None, budget);
        let idx = self.fill(Slot::new(session, SlotKind::Root(root), 0));
        self.inflight.insert(key, idx);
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
        let Some(slot) = self.slots[idx].as_deref() else {
            return;
        };
        let deadline = slot.session.budget.deadline;
        match &slot.wait {
            None => self.run(r, idx, Call::Timer, now),
            Some(_) if now < deadline => self.timers.arm(idx, deadline),
            Some(Wait::Address(_)) => self.end_address_wait(r, idx, now),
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
            self.timers.arm(idx, slot.session.budget.deadline);
            let held = slot.footprint();
            self.memory.recount(&mut slot.counted, held);
        }
        self.memory.fits(self.inflight.len())
    }
}

#[cfg(test)]
#[path = "../tests/unit/reactor/mod.rs"]
mod tests;
