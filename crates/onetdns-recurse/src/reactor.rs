//! Event-driven recursive resolution: one thread runs many resolutions at once, where the sync path
//! holds a thread per resolution. Decisions reuse the sync path's logic, so both paths give the
//! same answer.
//!
//! Bugs here come from lifetimes, not decisions: if slots, deadlines, or budgets are not handed
//! correctly between parent and child, resolutions leak or starve each other.

mod budget;
mod children;
mod session;
mod settle;

use std::collections::HashMap;
use std::net::SocketAddr;
use std::time::Instant;

use onetdns_core::poll::{Poller, Ready};
use onetdns_core::timers::Timers;
use onetdns_proto::{Message, Name, Record, RecordType};

use crate::walk::PendingReferral;
use crate::Recursor;
use budget::{Budgets, QueryBudget};
use session::{Place, Session, SessionEnd, Start};

/// Identifies a submitted resolution. The caller picks it and gets it back in the completion.
pub type Token = u64;

pub enum Completion {
    Answer(Token, Message),

    Fail(Token, crate::RecurseError),

    /// The lane cannot handle this; hand it to the sync path.
    Retry(Token),
}

pub enum SubmitOutcome {
    /// Taken. One that could ask no server fails at the next `advance`.
    Accepted,

    /// Joined an identical resolution already in flight.
    Merged,

    Full,

    /// Only the sync path can resolve it.
    Rejected,
}

/// Context of one client resolution: merged requests and alias-chase progress.
struct RootCtx {
    leader: Token,
    followers: Vec<Token>,

    /// Singleflight index key. Remove it when the resolution ends, or later requests attach to an
    /// orphaned entry.
    sf_key: (Vec<u8>, RecordType),

    /// The name the client asked for.
    qname: Name,

    /// Answers gathered while following aliases.
    acc_answers: Vec<Record>,
    /// Wildcard proofs of the aliases that validated.
    acc_proofs: Vec<Record>,
    /// Counted across the whole chain.
    cname_hops: usize,
    dname_hops: usize,

    /// DNSSEC status so far; one broken link breaks the whole chain.
    acc_status: crate::validate::SecurityStatus,
}

enum SlotKind {
    Root(RootCtx),

    /// Resolving a nameserver address for `parent`.
    NsAddr {
        parent: usize,
    },

    /// Fetching a zone's DNSKEY, ahead of validation or for the roots in `waiters`, which stay
    /// parked until it ends.
    Dnskey {
        zone: Name,
        waiters: Vec<usize>,
        /// The root this fetch runs ahead for, asked for its next zone when this ends. The slot
        /// may hold another resolution by then, which only asks that one instead.
        ahead_of: Option<usize>,
    },
}

/// A reply parked until the keys to validate it arrive.
struct AwaitingKeys {
    msg: Message,
    terminal: crate::response::Terminal,

    /// Zones already tried, so none is fetched twice. They lie on the referral path, which only
    /// goes deeper, so the name's labels bound the fetches.
    tried: Vec<Vec<u8>>,
}

/// A referral parked until its nameserver addresses arrive.
struct Parked {
    pending: Box<PendingReferral>,
    /// Names not asked for yet; children start one at a time.
    missing: std::vec::IntoIter<Name>,
    asking: Option<(Name, RecordType)>,
    addrs: Vec<SocketAddr>,

    addr_ttl: Option<u32>,
}

struct Slot {
    session: Session,
    kind: SlotKind,
    parked: Option<Parked>,

    awaiting: Option<Box<AwaitingKeys>>,

    /// Levels of name server address lookups that may still nest below this slot.
    ns_budget: usize,
}

/// One event-driven lane running many resolutions at once, one per worker thread. It takes no
/// locks, so it is never shared between threads.
pub struct Reactor<'a> {
    /// Upstream sockets it may hold at once. It has as many slots, each holding at most one.
    sockets: usize,
    poller: &'a Poller,
    slots: Vec<Option<Slot>>,
    free: Vec<usize>,
    timers: Timers,

    /// Singleflight index: query key to slot.
    inflight: HashMap<(Vec<u8>, RecordType), usize>,

    /// DNSKEY fetches in flight: zone key to slot. A zone is asked once at a time.
    key_fetches: HashMap<Vec<u8>, usize>,

    budgets: Budgets,

    /// Resolutions that failed as they were submitted, handed out with the next `advance`.
    done: Vec<Completion>,

    pub merged: u64,
    pub completed: u64,
    pub failed: u64,

    /// Resolutions handed to the sync path.
    pub retried: u64,
}

impl<'a> Reactor<'a> {
    pub fn new(poller: &'a Poller) -> Self {
        Self {
            sockets: onetdns_core::upstream::limit(),
            poller,
            slots: Vec::new(),
            free: Vec::new(),
            timers: Timers::default(),
            inflight: HashMap::new(),
            key_fetches: HashMap::new(),
            budgets: Budgets::default(),
            done: Vec::new(),
            merged: 0,
            completed: 0,
            failed: 0,
            retried: 0,
        }
    }

    /// `slots` never shrinks and every emptied index goes to `free`, so this subtracts instead of
    /// scanning; it runs for every admitted packet. `free` has no duplicates, and each slot it
    /// names is `None`.
    pub fn live(&self) -> usize {
        self.slots.len() - self.free.len()
    }

    /// New resolutions take at most half the slots, so the children they wait on find the rest.
    pub fn has_capacity(&self) -> bool {
        self.live() < self.slot_max() / 2
    }

    /// For a caller whose share of sockets changes; resolutions already over it run to the end.
    pub fn set_sockets(&mut self, sockets: usize) {
        self.sockets = sockets;
    }

    /// Slots for resolutions and their children together. Never fewer than a resolution and one
    /// child, so a share too small for that still resolves one query at a time.
    fn slot_max(&self) -> usize {
        self.sockets.max(2)
    }

    /// Checked against `slot_max`, not the client limit. With one shared limit, parents fill every
    /// slot, cannot start children, and deadlock waiting for them.
    fn has_child_capacity(&self) -> bool {
        self.live() < self.slot_max()
    }

    fn claim(&mut self) -> usize {
        self.free.pop().unwrap_or_else(|| {
            self.slots.push(None);
            self.slots.len() - 1
        })
    }

    fn place(&self, idx: usize) -> Place<'a> {
        Place {
            poller: self.poller,
            slot: idx,
        }
    }

    fn start_session(
        &mut self,
        r: &Recursor,
        qname: Name,
        qtype: RecordType,
        start: Start,
        budget: QueryBudget,
        now: Instant,
    ) -> Result<(usize, Session), crate::RecurseError> {
        let idx = self.claim();
        let started = Session::start(r, qname, qtype, start, budget, self.place(idx), now);
        if started.is_err() {
            self.free.push(idx);
        }
        started.map(|session| (idx, session))
    }

    fn fill(&mut self, idx: usize, slot: Slot) {
        if let Some(at) = slot.session.next_wake() {
            self.timers.arm(idx, at);
        }
        self.slots[idx] = Some(slot);
    }

    /// Submits a resolution, joining an identical query already in flight instead of sending it
    /// again.
    pub fn submit(
        &mut self,
        r: &Recursor,
        qname: Name,
        qtype: RecordType,
        token: Token,
        now: Instant,
        cd: bool,
    ) -> SubmitOutcome {
        if cd && !r.ignore_cd {
            return SubmitOutcome::Rejected;
        }
        // The lane sends only UDP, so the sync path takes over while authorities must be asked over
        // TCP.
        if r.authority_over_tcp() {
            return SubmitOutcome::Rejected;
        }
        let key = (qname.canonical_key(), qtype);
        if let Some(&leader) = self.inflight.get(&key) {
            if let Some(slot) = self.slots[leader].as_mut() {
                if let SlotKind::Root(root) = &mut slot.kind {
                    if root.sf_key == key {
                        root.followers.push(token);
                        self.merged += 1;
                        return SubmitOutcome::Merged;
                    }
                }
            }
        }
        if !self.has_capacity() {
            return SubmitOutcome::Full;
        }
        let budget = QueryBudget::new(&self.budgets, onetdns_core::instant_after(now, r.timeout));
        let start = Start::Closest { validated: true };
        match self.start_session(r, qname, qtype, start, budget, now) {
            Ok((idx, session)) => {
                let root = RootCtx {
                    leader: token,
                    followers: vec![],
                    sf_key: key.clone(),
                    qname: session.qname.clone(),
                    acc_answers: vec![],
                    acc_proofs: vec![],
                    cname_hops: 0,
                    dname_hops: 0,
                    acc_status: crate::validate::SecurityStatus::Secure,
                };
                self.fill(
                    idx,
                    Slot {
                        session,
                        kind: SlotKind::Root(root),
                        parked: None,
                        awaiting: None,
                        ns_budget: r.max_ns_depth,
                    },
                );
                self.inflight.insert(key, idx);
                self.fetch_keys_ahead(r, idx, now);
                SubmitOutcome::Accepted
            }
            // The sync path would fail the same way, after taking a blocking worker.
            Err(error) => {
                self.failed += 1;
                self.done.push(Completion::Fail(token, error));
                SubmitOutcome::Accepted
            }
        }
    }

    /// Removes the singleflight entry only if it still points at `idx`; otherwise it would remove
    /// the entry of another resolution that reused the slot.
    fn forget_inflight(&mut self, key: &(Vec<u8>, RecordType), idx: usize) {
        if self.inflight.get(key) == Some(&idx) {
            self.inflight.remove(key);
        }
    }

    /// `ready` is what the poller found. An event may be stale, its slot in other hands; every read
    /// is non-blocking and checked, so it costs one empty read.
    pub fn advance(
        &mut self,
        r: &Recursor,
        ready: &[Ready],
        now: Instant,
        out: &mut Vec<Completion>,
    ) {
        out.append(&mut self.done);
        for event in ready {
            let idx = event.tag as usize;
            let place = self.place(idx);
            let Some(slot) = self.slots.get_mut(idx).and_then(Option::as_mut) else {
                continue;
            };
            if let Some((resp, answered)) = slot.session.try_recv(r) {
                let end = slot.session.on_response(r, place, resp, answered, now);
                self.go_on(r, idx, end, now, out);
            }
        }
        while let Some(idx) = self.timers.due(now) {
            let place = self.place(idx);
            // While a slot waits on another, the other's timers run.
            if let Some(slot) = self.slots[idx]
                .as_mut()
                .filter(|slot| slot.parked.is_none() && slot.awaiting.is_none())
            {
                let end = slot.session.on_timers(r, place, now);
                self.go_on(r, idx, end, now, out);
            }
        }
    }

    fn go_on(
        &mut self,
        r: &Recursor,
        idx: usize,
        end: Option<SessionEnd>,
        now: Instant,
        out: &mut Vec<Completion>,
    ) {
        let place = self.place(idx);
        let Some(slot) = self.slots[idx].as_mut() else {
            return;
        };
        let end = match end {
            Some(SessionEnd::Failed(error)) => slot.session.start_over(r, place, error, now),
            end => end,
        };
        if let Some(end) = end {
            return self.settle(r, idx, end, now, out);
        }
        if let Some(at) = slot.session.next_wake() {
            self.timers.arm(idx, at);
        }
        self.fetch_keys_ahead(r, idx, now);
    }

    /// When to call `advance` again though the poller finds nothing ready. What a submit left to do
    /// is not counted: the caller advances after its submits, before it waits.
    pub fn next_wake(&self) -> Option<Instant> {
        self.timers.next_due()
    }
}

#[cfg(test)]
#[path = "../tests/unit/reactor/mod.rs"]
mod tests;
