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
use std::os::fd::AsRawFd;
use std::time::{Duration, Instant};

use onetdns_proto::{Message, Name, Record, RecordType};

use crate::walk::PendingReferral;
use crate::Recursor;
use budget::{Budgets, QueryBudget};
use session::{Session, SessionEnd};

/// Identifies a submitted resolution. The caller picks it and gets it back in the completion.
pub type Token = u64;

pub enum Completion {
    Answer(Token, Message),

    Fail(Token, crate::RecurseError),

    /// The lane cannot handle this; hand it to the sync path.
    Retry(Token),
}

pub enum SubmitOutcome {
    /// Taken. One that found no socket to start with fails as `Busy` at the next tick.
    Accepted,

    /// Joined an identical resolution already in flight.
    Merged,

    /// No free slot.
    Rejected,

    /// The resolution could not start.
    Failed,
}

pub struct ReactorConfig {
    /// Upstream sockets the reactor may hold at once. Its slots are as many as fit, each slot
    /// waiting on at most `MAX_EXCHANGES_PER_QUERY` exchanges of a socket each.
    pub sockets: usize,

    /// Total deadline of one resolution, shared with its children.
    pub session_budget: Duration,

    /// Merge identical in-flight queries, so a burst for one name sends one upstream query.
    pub singleflight: bool,
}

impl Default for ReactorConfig {
    fn default() -> Self {
        Self {
            sockets: onetdns_core::upstream::limit(),
            session_budget: Duration::from_secs(5),
            singleflight: true,
        }
    }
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
    missing: Vec<Name>,
    /// Next name to resolve; children start one at a time.
    next_missing: usize,
    /// The address type the running child asks for the name before `next_missing`.
    asking: RecordType,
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
pub struct Reactor {
    cfg: ReactorConfig,
    slots: Vec<Option<Slot>>,
    free: Vec<usize>,

    /// Singleflight index: query key to slot.
    inflight: HashMap<(Vec<u8>, RecordType), usize>,

    /// DNSKEY fetches in flight: zone key to slot. A zone is asked once at a time.
    key_fetches: HashMap<Vec<u8>, usize>,

    budgets: Budgets,

    /// Resolutions that failed as they were submitted, handed out at the next tick.
    done: Vec<Completion>,

    pub merged: u64,
    pub completed: u64,
    pub failed: u64,

    /// Resolutions handed to the sync path.
    pub retried: u64,
}

impl Reactor {
    pub fn new(cfg: ReactorConfig) -> Self {
        Self {
            cfg,
            slots: Vec::new(),
            free: Vec::new(),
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
        self.cfg.sockets = sockets;
    }

    /// Slots for resolutions and their children together. Never fewer than a resolution and one
    /// child, so a share too small for that still resolves one query at a time.
    fn slot_max(&self) -> usize {
        (self.cfg.sockets / crate::exchange::MAX_EXCHANGES_PER_QUERY).max(2)
    }

    /// Checked against `slot_max`, not the client limit. With one shared limit, parents fill every
    /// slot, cannot start children, and deadlock waiting for them.
    fn has_child_capacity(&self) -> bool {
        self.live() < self.slot_max()
    }

    /// The parent's budget, for a child, unless its time is up.
    fn child_budget(&self, parent: usize, now: Instant) -> Option<QueryBudget> {
        let budget = &self.slots[parent].as_ref()?.session.budget;
        (now < budget.deadline).then(|| budget.clone())
    }

    fn insert(&mut self, slot: Slot) -> usize {
        match self.free.pop() {
            Some(i) => {
                self.slots[i] = Some(slot);
                i
            }
            None => {
                self.slots.push(Some(slot));
                self.slots.len() - 1
            }
        }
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
        if self.cfg.singleflight {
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
        }
        if !self.has_capacity() {
            return SubmitOutcome::Rejected;
        }
        let budget = QueryBudget::new(&self.budgets, now + self.cfg.session_budget);
        match Session::start(r, qname, qtype, budget, now) {
            Ok(session) => {
                let qname = session.qname.clone();
                let idx = self.insert(Slot {
                    session,
                    kind: SlotKind::Root(RootCtx {
                        leader: token,
                        followers: vec![],
                        sf_key: key.clone(),
                        qname,
                        acc_answers: vec![],
                        acc_proofs: vec![],
                        cname_hops: 0,
                        dname_hops: 0,
                        acc_status: crate::validate::SecurityStatus::Secure,
                    }),
                    parked: None,
                    awaiting: None,
                    ns_budget: r.max_ns_depth,
                });
                if self.cfg.singleflight {
                    self.inflight.insert(key, idx);
                }
                self.fetch_keys_ahead(r, idx, now);
                SubmitOutcome::Accepted
            }
            // The sync path would fail the same way, after taking a blocking worker.
            Err(crate::RecurseError::Busy) => {
                self.failed += 1;
                self.done
                    .push(Completion::Fail(token, crate::RecurseError::Busy));
                SubmitOutcome::Accepted
            }
            Err(_) => SubmitOutcome::Failed,
        }
    }

    /// Removes the singleflight entry only if it still points at `idx`; otherwise it would remove
    /// the entry of another resolution that reused the slot.
    fn forget_inflight(&mut self, key: &(Vec<u8>, RecordType), idx: usize) {
        if self.inflight.get(key) == Some(&idx) {
            self.inflight.remove(key);
        }
    }

    /// Collects the sockets of slots waiting on the network, for the caller to poll in one call;
    /// `map[i]` is the slot of `fds[i]`.
    pub fn collect_pollfds(&self, fds: &mut Vec<libc::pollfd>, map: &mut Vec<usize>) {
        for (i, s) in self.slots.iter().enumerate() {
            if let Some(slot) = s {
                if slot.parked.is_none() && slot.awaiting.is_none() {
                    fds.push(libc::pollfd {
                        fd: slot.session.sock.as_raw_fd(),
                        events: libc::POLLIN,
                        revents: 0,
                    });
                    map.push(i);
                }
            }
        }
    }

    /// Reads replies from ready sockets and advances their resolutions.
    pub fn pump(
        &mut self,
        r: &Recursor,
        fds: &[libc::pollfd],
        base: usize,
        map: &[usize],
        now: Instant,
        out: &mut Vec<Completion>,
    ) {
        for (k, &slot_idx) in map.iter().enumerate() {
            if fds[base + k].revents & libc::POLLIN == 0 {
                continue;
            }
            let mut end: Option<SessionEnd> = None;
            if let Some(slot) = self.slots[slot_idx].as_mut() {
                while let Some((resp, answered)) = slot.session.try_recv(r) {
                    end = slot.session.on_response(r, resp, answered, now);
                    if end.is_some() {
                        break;
                    }
                }
            }
            match end {
                Some(e) => self.settle(r, slot_idx, e, now, out),
                None => self.fetch_keys_ahead(r, slot_idx, now),
            }
        }
    }

    /// Hands out resolutions that failed as they were submitted, then expires timed-out exchanges
    /// and resolutions past their deadline.
    pub fn on_tick(&mut self, r: &Recursor, now: Instant, out: &mut Vec<Completion>) {
        out.append(&mut self.done);
        for i in 0..self.slots.len() {
            let mut end: Option<SessionEnd> = None;
            if let Some(slot) = self.slots[i].as_mut() {
                if slot.parked.is_some() || slot.awaiting.is_some() {
                    continue;
                }
                if now >= slot.session.budget.deadline {
                    end = Some(SessionEnd::Failed(
                        slot.session.failure(crate::RecurseError::NoResponse),
                    ));
                } else if slot.session.on_timers(r, now).is_err() {
                    end = Some(slot.session.exhausted(crate::RecurseError::NoResponse));
                }
            }
            if let Some(e) = end {
                self.settle(r, i, e, now, out);
            }
        }
    }

    /// Time until the nearest deadline; sets the caller's poll timeout.
    pub fn next_deadline_in(&self, now: Instant) -> Option<Duration> {
        if !self.done.is_empty() {
            return Some(Duration::ZERO);
        }
        self.slots
            .iter()
            .flatten()
            .filter(|s| s.parked.is_none())
            .filter_map(|s| s.session.next_wake())
            .min()
            .map(|d| d.saturating_duration_since(now))
    }
}

#[cfg(test)]
mod tests;
