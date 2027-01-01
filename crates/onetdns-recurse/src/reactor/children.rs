use std::rc::Rc;
use std::time::Instant;

use onetdns_core::Hashed;
use onetdns_proto::alias::MAX_ALIASES;
use onetdns_proto::name::Caseless;
use onetdns_proto::{Message, Name, RecordType};

use super::{
    Call, KeyWait, Line, Lookup, Reactor, Root, Session, SessionEnd, Slot, SlotKind, Wait,
};
use crate::alias::alias_hop;
use crate::keys::FetchedKeys;
use crate::walk::{Walk, WalkStart};
use crate::{RecurseError, Recursor};

/// Each keeps the ones above it waiting. PowerDNS looks this deep and BIND less.
pub(crate) const MAX_NS_DEPTH: usize = 16;

impl Reactor<'_> {
    pub(super) fn find_address(&mut self, r: &Recursor, idx: usize, now: Instant) {
        while let Some((name, rtype)) = self.next_address(r, idx, now) {
            if self.look_up(r, idx, name, rtype, now) {
                return;
            }
        }
        self.stop_waiting(r, idx, now);
    }

    fn next_address(
        &mut self,
        r: &Recursor,
        idx: usize,
        now: Instant,
    ) -> Option<(Name, RecordType)> {
        let slot = self.slots[idx].as_deref_mut()?;
        let Some(Wait::Address(wait)) = &mut slot.wait else {
            return None;
        };
        let Session { walk, budget, .. } = &slot.session;
        while now < budget.deadline && wait.found.is_empty() {
            let (name, rtype) = wait.lookups.next(r)?;
            let Some((addrs, ttl)) = r.ns_addr_cached(&name, rtype) else {
                return Some((name, rtype));
            };
            wait.add(r, walk, &addrs, ttl);
        }
        None
    }

    fn stop_waiting(&mut self, r: &Recursor, idx: usize, now: Instant) {
        let slot = self.slots[idx].as_deref_mut();
        if let Some(Wait::Address(wait)) = slot.and_then(|slot| slot.wait.take()) {
            self.run(r, idx, Call::Resume(wait), now);
        }
    }

    fn look_up(
        &mut self,
        r: &Recursor,
        idx: usize,
        name: Name,
        rtype: RecordType,
        now: Instant,
    ) -> bool {
        let Some(slot) = self.slots[idx].as_deref() else {
            return false;
        };
        let key = (slot.depth == 0).then(|| self.address_key(&name, rtype));
        if let Some(&under_way) = key.as_ref().and_then(|key| self.lookups.get(key)) {
            self.line_up(idx, under_way);
            return true;
        }
        if slot.depth == MAX_NS_DEPTH {
            return false;
        }
        let budget = slot.session.budget.clone();
        let session = Session::new(r, name.clone(), rtype, false, None, budget);
        if self.goes_in_circles(idx, &name, session.walk.zone()) {
            return false;
        }
        let kind = SlotKind::NsAddr(Lookup::new(name));
        let lookup = Slot::new(session, kind, slot.depth + 1);
        let lookup = self.fill(lookup);
        if let Some(key) = key {
            self.lookups.insert(key, lookup);
        }
        self.line_up(idx, lookup);
        self.run(r, lookup, Call::Ask, now);
        true
    }

    fn address_key(&self, name: &Name, rtype: RecordType) -> Hashed<(Caseless, RecordType)> {
        Hashed::by(&self.hasher, (Caseless(name.clone()), rtype))
    }

    fn goes_in_circles(&self, from: usize, name: &Name, start: &Name) -> bool {
        let mut at = from;
        while let Some(Slot {
            session,
            kind,
            wait: Some(Wait::Address(wait)),
            last_waiter,
            ..
        }) = self.slots[at].as_deref()
        {
            let blocked = wait.blocks(&session.walk, name, start);
            let SlotKind::NsAddr(lookup) = kind else {
                return at == from && blocked && wait.is_for_a_new_zone();
            };
            if blocked || lookup.name.eq_ignore_case(name) {
                return true;
            }
            let Some(waiter) = last_waiter else {
                break;
            };
            at = *waiter;
        }
        false
    }

    fn line_mut(&mut self, idx: usize) -> Option<&mut Line> {
        self.slots[idx].as_deref_mut()?.line.as_mut()
    }

    fn is_waited_for(&self, idx: usize) -> bool {
        let slot = self.slots[idx].as_deref();
        slot.is_some_and(|slot| slot.last_waiter.is_some())
    }

    fn line_up(&mut self, idx: usize, waits_for: usize) {
        let shared = self.slots[waits_for].as_deref_mut();
        let ahead = shared.and_then(|shared| shared.last_waiter.replace(idx));
        if let Some(line) = ahead.and_then(|ahead| self.line_mut(ahead)) {
            line.behind = Some(idx);
        }
        if let Some(slot) = self.slots[idx].as_deref_mut() {
            slot.line = Some(Line {
                waits_for,
                ahead,
                behind: None,
            });
        }
    }

    fn leave_line(&mut self, idx: usize) -> Option<usize> {
        let Line {
            waits_for,
            ahead,
            behind,
        } = self.slots[idx].as_deref_mut()?.line.take()?;
        if let Some(line) = ahead.and_then(|ahead| self.line_mut(ahead)) {
            line.behind = behind;
        }
        if let Some(line) = behind.and_then(|behind| self.line_mut(behind)) {
            line.ahead = ahead;
        } else if let Some(shared) = self.slots[waits_for].as_deref_mut() {
            shared.last_waiter = ahead;
        }
        Some(waits_for)
    }

    fn tell_all(&mut self, mut last: Option<usize>, mut tell: impl FnMut(&mut Self, usize)) {
        while let Some(waiter) = last {
            let slot = self.slots[waiter].as_deref_mut();
            let line = slot.and_then(|slot| slot.line.take());
            last = line.and_then(|line| line.ahead);
            tell(self, waiter);
        }
    }

    pub(super) fn end_address_wait(&mut self, r: &Recursor, idx: usize, now: Instant) {
        self.leave_line(idx);
        self.stop_waiting(r, idx, now);
    }

    pub(super) fn take_address(&mut self, r: &Recursor, idx: usize, reply: &Message, now: Instant) {
        let Some(Slot {
            session,
            kind: SlotKind::NsAddr(lookup),
            ..
        }) = self.slots[idx].as_deref_mut()
        else {
            return;
        };
        let Walk { qname, qtype, .. } = &session.walk;
        if let Some(hop) = alias_hop(reply, qname, *qtype).filter(|_| lookup.aliases < MAX_ALIASES)
        {
            lookup.aliases += 1;
            let ttls = hop.records.iter().map(|record| record.ttl);
            lookup.ttl = ttls.fold(lookup.ttl, u32::min);
            let budget = session.budget.clone();
            *session = Session::new(r, hop.target, *qtype, false, None, budget);
            return self.run(r, idx, Call::Ask, now);
        }
        let (addrs, ttl) = r.own_addrs(reply, qname, *qtype);
        let ttl = ttl.map_or(0, |ttl| ttl.min(lookup.ttl));
        r.ns_addr_store(&lookup.name, *qtype, &addrs, ttl);
        self.end_lookup(idx, |reactor, waiter| {
            if let Some(Slot {
                session,
                wait: Some(Wait::Address(wait)),
                ..
            }) = reactor.slots[waiter].as_deref_mut()
            {
                wait.add(r, &session.walk, &addrs, ttl);
            }
            reactor.find_address(r, waiter, now);
        });
    }

    fn end_lookup(&mut self, idx: usize, tell: impl FnMut(&mut Self, usize)) {
        let Some(Slot {
            session,
            kind: SlotKind::NsAddr(lookup),
            last_waiter,
            depth,
            ..
        }) = self.release(idx)
        else {
            return;
        };
        if depth == 1 {
            let key = self.address_key(&lookup.name, session.walk.qtype);
            self.lookups.remove(&key);
        }
        self.tell_all(last_waiter, tell);
    }

    pub(super) fn fail_lookup(
        &mut self,
        r: &Recursor,
        idx: usize,
        error: &RecurseError,
        now: Instant,
    ) {
        let Some(lookup) = self.slots[idx].as_deref() else {
            return;
        };
        let is_busy = *error == RecurseError::Busy;
        let ran_out = is_busy || !lookup.session.budget.can_ask(now);
        let given_up = lookup.last_waiter.filter(|_| is_busy);
        if let Some(waiter) = given_up {
            self.leave_line(waiter);
        }
        if !(ran_out && self.charge_another(r, idx, now)) {
            self.end_lookup(idx, |reactor, waiter| {
                if error.is_shortage() {
                    let end = SessionEnd::Failed(error.clone());
                    reactor.ended.push((waiter, end));
                } else {
                    reactor.find_address(r, waiter, now);
                }
            });
        }
        if let Some(waiter) = given_up {
            let end = SessionEnd::Failed(RecurseError::Busy);
            self.ended.push((waiter, end));
        }
    }

    fn charge_another(&mut self, r: &Recursor, idx: usize, now: Instant) -> bool {
        let slot = |idx: usize| self.slots[idx].as_deref();
        let ahead = |waiter: &&Slot| slot(waiter.line.as_ref()?.ahead?);
        let last = slot(idx).and_then(|lookup| slot(lookup.last_waiter?));
        let budget = std::iter::successors(last, ahead)
            .map(|waiter| &waiter.session.budget)
            .find(|budget| budget.can_ask(now));
        let Some(budget) = budget.cloned() else {
            return false;
        };
        let Some(slot) = self.slots[idx].as_deref_mut() else {
            return false;
        };
        let SlotKind::NsAddr(Lookup { name, .. }) = &slot.kind else {
            return false;
        };
        let (name, qtype) = (name.clone(), slot.session.walk.qtype);
        let session = Session::new(r, name.clone(), qtype, false, None, budget);
        *slot = Slot {
            last_waiter: slot.last_waiter,
            counted: slot.counted,
            ..Slot::new(session, SlotKind::NsAddr(Lookup::new(name)), slot.depth)
        };
        self.run(r, idx, Call::Ask, now);
        true
    }

    /// One zone at a time, or a query would hold a socket for each zone of a signed chain.
    pub(super) fn fetch_keys_ahead(&mut self, r: &Recursor, idx: usize, now: Instant) {
        if !self.has_capacity() {
            return;
        }
        if let Some(Slot {
            session,
            kind: SlotKind::Root(Root { ahead: None, .. }),
            ..
        }) = self.slots[idx].as_deref_mut()
        {
            if let Some(start) = session.next_unkeyed(r, &self.key_fetches) {
                let fetch = self.start_key_fetch(r, idx, start, now);
                if let Some(root) = self.root_mut(idx) {
                    root.ahead = fetch;
                }
            }
        }
    }

    /// For as long as a query may take, since others may come to wait for the keys.
    fn start_key_fetch(
        &mut self,
        r: &Recursor,
        idx: usize,
        start: WalkStart,
        now: Instant,
    ) -> Option<usize> {
        let slot = self.slots[idx].as_deref()?;
        let mut budget = slot.session.budget.clone();
        budget.deadline = onetdns_core::instant_after(now, r.timeout);
        let zone = start.zone.clone();
        let key = zone.canonical_key();
        let session = Session::new(r, zone, RecordType::DNSKEY, false, Some(start), budget);
        let fetch = self.fill(Slot::new(session, SlotKind::Dnskey { root: idx }, 0));
        self.key_fetches.insert(key, fetch);
        self.extra += 1;
        self.run(r, fetch, Call::Ask, now);
        Some(fetch)
    }

    pub(super) fn wait_for_keys(
        &mut self,
        r: &Recursor,
        idx: usize,
        start: WalkStart,
        reply: Message,
        fetched: Vec<Rc<FetchedKeys>>,
        now: Instant,
    ) {
        let mut key = [0; 255];
        let zone = start.zone.canonical_key_into(&mut key);
        let under_way = zone.and_then(|zone| self.key_fetches.get(zone).copied());
        let fetch = under_way.or_else(|| self.start_key_fetch(r, idx, start, now));
        let Some(fetch) = fetch else {
            return;
        };
        self.extra -= usize::from(!self.is_waited_for(fetch));
        self.line_up(idx, fetch);
        let keys = fetched.iter().map(|keys| keys.footprint());
        let wait = KeyWait {
            kept: reply.footprint() + keys.sum::<usize>(),
            reply,
            fetched,
        };
        if !self.begin_wait(idx, Wait::Keys(wait)) {
            self.leave_keys(idx);
            let end = SessionEnd::Failed(RecurseError::Busy);
            self.ended.push((idx, end));
        }
    }

    pub(super) fn end_key_wait(&mut self, r: &Recursor, idx: usize, now: Instant) {
        if let Some(wait) = self.leave_keys(idx) {
            self.answer_root(r, idx, wait.reply, wait.fetched, now);
        }
    }

    fn leave_keys(&mut self, idx: usize) -> Option<KeyWait> {
        let slot = self.slots[idx].as_deref_mut()?;
        let Some(Wait::Keys(wait)) = slot.wait.take() else {
            return None;
        };
        let fetch = self.leave_line(idx)?;
        self.extra += usize::from(!self.is_waited_for(fetch));
        Some(wait)
    }

    pub(super) fn end_key_fetch(
        &mut self,
        r: &Recursor,
        idx: usize,
        result: Result<Message, RecurseError>,
        now: Instant,
    ) {
        let Some(Slot {
            session,
            kind: SlotKind::Dnskey { root },
            last_waiter,
            ..
        }) = self.release(idx)
        else {
            return;
        };
        self.extra -= usize::from(last_waiter.is_none());
        let ran_ahead = |root: &mut Root| root.ahead.take_if(|fetch| *fetch == idx).is_some();
        let ran_ahead = self.root_mut(root).is_some_and(ran_ahead);
        let zone = session.walk.qname;
        let mut key = [0; 255];
        if let Some(key) = zone.canonical_key_into(&mut key) {
            self.key_fetches.remove(key);
        }
        let shortage = result.as_ref().err().filter(|error| error.is_shortage());
        let shortage = shortage.cloned();
        let keys = result.ok();
        let keys = keys.map(|reply| r.absorb_dnskey_response(&zone, &reply));
        let keys = Rc::new(FetchedKeys { zone, keys });
        self.tell_all(last_waiter, |reactor, waiter| {
            let Some(Slot { session, wait, .. }) = reactor.slots[waiter].as_deref_mut() else {
                return;
            };
            let Some(Wait::Keys(mut wait)) = wait.take() else {
                return;
            };
            match &shortage {
                Some(error) if *error == RecurseError::Busy || !session.budget.can_ask(now) => {
                    let end = SessionEnd::Failed(error.clone());
                    return reactor.ended.push((waiter, end));
                }
                Some(_) => {}
                None => wait.fetched.push(keys.clone()),
            }
            reactor.answer_root(r, waiter, wait.reply, wait.fetched, now);
        });
        if ran_ahead {
            self.fetch_keys_ahead(r, root, now);
        }
    }

    fn root_mut(&mut self, idx: usize) -> Option<&mut Root> {
        match &mut self.slots[idx].as_deref_mut()?.kind {
            SlotKind::Root(root) => Some(root),
            _ => None,
        }
    }
}
