//! Recursive resolution driven by socket events, many resolutions on one thread. A walk that needs
//! a name server's address or a zone's keys waits for a slot of its own to find them.

mod budget;
mod children;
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
use session::{AddressWait, Place, Session, SessionEnd};

/// Identifies a submitted query. The caller picks it and gets it back in the completion.
pub type Token = u64;

pub struct Completion {
    pub leader: Token,
    pub merged: Vec<Token>,
    pub result: Result<Resolved, RecurseError>,
}

pub enum SubmitOutcome {
    /// Taken; it may be over already.
    Accepted,
    /// Joined a resolution of the same question.
    Merged,
    Full,
}

/// A client query and the aliases followed for it.
struct Root {
    leader: Token,
    merged: Vec<Token>,
    /// The name asked for. The session's is where its aliases led.
    qname: Name,
    /// The aliases, and the wildcard proofs of those that validated.
    answers: Vec<Record>,
    proofs: Vec<Record>,
    cnames: usize,
    dnames: usize,
    /// Of the aliases so far.
    status: SecurityStatus,
    /// How `qname` was found, once its alias leads elsewhere.
    chain: Option<Vec<ZoneStep>>,
    /// The slot of the key fetch that runs ahead of the answer.
    ahead: Option<usize>,
}

enum SlotKind {
    Root(Root),
    /// Looks up an address of a name server for the slot `parent`.
    NsAddr {
        parent: usize,
        /// The name server. The session's name is where its aliases led.
        name: Name,
        aliases: usize,
        /// The least TTL of those aliases.
        ttl: u32,
    },
    Dnskey {
        /// The root it was started for, which may be gone.
        root: usize,
        /// The roots that waited for it, also those that left when their time ran out.
        waiters: Vec<usize>,
        /// How many still wait.
        waiting: usize,
    },
}

/// What a slot waits for meanwhile, its session holding no socket.
enum Wait {
    Address(AddressWait),
    Keys(KeyWait),
}

/// A reply that cannot be validated yet.
struct KeyWait {
    reply: Message,
    fetched: Vec<Rc<FetchedKeys>>,
    /// The slot fetching the next zone's keys.
    fetch: usize,
}

struct Slot {
    session: Session,
    kind: SlotKind,
    wait: Option<Wait>,
    /// Levels of name server address lookups that may still nest below this slot.
    ns_budget: usize,
}

enum Call {
    Ask,
    Ready(Handle),
    Timer,
    Resume(AddressWait),
}

pub struct Reactor<'a> {
    /// Upstream sockets it may hold at once.
    share: usize,
    udp: UdpSockets<'a>,
    slots: Vec<Option<Slot>>,
    free: Vec<usize>,
    timers: Timers,
    /// The roots by `query_key`.
    inflight: HashMap<Vec<u8>, usize>,
    /// The DNSKEY fetches by zone, so a zone is asked once at a time.
    key_fetches: HashMap<Vec<u8>, usize>,
    /// Sockets beyond the one each root counts for, held by it or by the slot it waits for: those
    /// after a session's first, and one for each key fetch no root waits for.
    extra: usize,
    budgets: Budgets,
    /// Sessions that ended, not acted on yet.
    ended: Vec<(usize, SessionEnd)>,
    /// Queries that ended, for the caller to take.
    pub done: Vec<Completion>,
}

impl<'a> Reactor<'a> {
    pub fn new(poller: &'a Poller) -> Self {
        Self {
            share: onetdns_core::upstream::limit(),
            udp: UdpSockets::new(poller),
            slots: Vec::new(),
            free: Vec::new(),
            timers: Timers::default(),
            inflight: HashMap::new(),
            key_fetches: HashMap::new(),
            extra: 0,
            budgets: Budgets::default(),
            ended: Vec::new(),
            done: Vec::new(),
        }
    }

    /// Whether a socket is left once every resolution in flight has one, so none waits for another
    /// to end. Even a share of none resolves one query at a time.
    pub fn has_capacity(&self) -> bool {
        self.in_use() < self.share.max(1)
    }

    fn in_use(&self) -> usize {
        self.inflight.len() + self.extra
    }

    /// For a caller whose share of sockets changes; resolutions already over it run to the end.
    pub fn set_sockets(&mut self, sockets: usize) {
        self.share = sockets;
    }

    /// `validate` is what `Recursor::validates` says of the query.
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
            .and_then(|&idx| self.slots.get_mut(idx));
        if let Some(Some(Slot {
            kind: SlotKind::Root(root),
            ..
        })) = same
        {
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
            cnames: 0,
            dnames: 0,
            status: SecurityStatus::Secure,
            chain: None,
            ahead: None,
        };
        let idx = self.fill(Slot {
            session: Session::new(r, qname, qtype, validate, None, budget),
            kind: SlotKind::Root(root),
            wait: None,
            ns_budget: r.max_ns_depth,
        });
        self.inflight.insert(key.to_vec(), idx);
        self.run(r, idx, Call::Ask, now);
        self.settle_all(r, now);
        SubmitOutcome::Accepted
    }

    /// `ready` is what the poller found. An event may be stale, its slot in other hands by now;
    /// reads never block and are checked, so it costs one empty read.
    pub fn advance(&mut self, r: &Recursor, ready: &[Ready], now: Instant) {
        for event in ready {
            let idx = event.tag as usize;
            let slot = self.slots.get(idx).and_then(Option::as_ref);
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
        let Some(slot) = self.slots[idx].as_mut() else {
            return;
        };
        match &slot.wait {
            None => self.run(r, idx, Call::Timer, now),
            // The lookup has the same deadline.
            Some(Wait::Address(_)) => {}
            Some(Wait::Keys(_)) => self.end_key_wait(r, idx, now),
        }
    }

    /// When to call `advance` again though the poller finds nothing ready. What a submit left to do
    /// is not counted: the caller advances after its submits, before it waits.
    pub fn next_wake(&self) -> Option<Instant> {
        self.timers.next_due()
    }

    fn fill(&mut self, slot: Slot) -> usize {
        match self.free.pop() {
            Some(idx) => {
                self.slots[idx] = Some(slot);
                idx
            }
            None => {
                self.slots.push(Some(slot));
                self.slots.len() - 1
            }
        }
    }

    fn run(&mut self, r: &Recursor, idx: usize, call: Call, now: Instant) {
        self.udp.fit(self.in_use());
        let crowded = !self.has_capacity();
        let Some(Slot { session, .. }) = self.slots[idx].as_mut() else {
            return;
        };
        let place = &mut Place {
            udp: &mut self.udp,
            tag: idx as u32,
            crowded,
        };
        let held = session.sockets().saturating_sub(1);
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
        if end.is_some() {
            session.close(place.udp);
        }
        self.extra += session.sockets().saturating_sub(1);
        self.extra -= held;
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
