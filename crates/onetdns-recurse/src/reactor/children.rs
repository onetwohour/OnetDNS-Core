//! What a walk cannot go on without, found in slots of their own: name server addresses and zone
//! keys. They ask on the budget of the query they serve.

use std::rc::Rc;
use std::time::Instant;

use onetdns_proto::{Message, RecordType};

use super::{Call, KeyWait, Reactor, Root, Session, SessionEnd, Slot, SlotKind, Wait};
use crate::alias::alias_hop;
use crate::keys::FetchedKeys;
use crate::walk::{Walk, WalkStart};
use crate::{RecurseError, Recursor};

impl Slot {
    /// The slot to look up the next address this one, `idx`, waits for. None once an address found
    /// will do, or no name, nesting depth or time is left.
    fn next_lookup(&mut self, r: &Recursor, idx: usize, now: Instant) -> Option<Slot> {
        let Some(Wait::Address(wait)) = &mut self.wait else {
            return None;
        };
        let Session { walk, budget, .. } = &self.session;
        while now < budget.deadline && wait.found.is_empty() {
            let (name, rtype) = wait.lookups.next(r)?;
            if let Some((addrs, ttl)) = r.ns_addr_cached(&name, rtype) {
                wait.add(r, walk, &addrs, ttl);
                continue;
            }
            return Some(Slot {
                ns_budget: self.ns_budget.checked_sub(1)?,
                session: Session::new(r, name.clone(), rtype, false, None, budget.clone()),
                kind: SlotKind::NsAddr {
                    parent: idx,
                    name,
                    aliases: 0,
                    ttl: u32::MAX,
                },
                wait: None,
            });
        }
        None
    }
}

impl Reactor<'_> {
    pub(super) fn find_address(&mut self, r: &Recursor, idx: usize, now: Instant) {
        let Some(slot) = self.slots[idx].as_deref_mut() else {
            return;
        };
        if let Some(lookup) = slot.next_lookup(r, idx, now) {
            let lookup = self.fill(lookup);
            self.run(r, lookup, Call::Ask, now);
        } else if let Some(Wait::Address(wait)) = slot.wait.take() {
            self.run(r, idx, Call::Resume(wait), now);
        }
    }

    pub(super) fn take_address(&mut self, r: &Recursor, idx: usize, reply: &Message, now: Instant) {
        let Some(Slot {
            session,
            kind: SlotKind::NsAddr { aliases, ttl, .. },
            ..
        }) = self.slots[idx].as_deref_mut()
        else {
            return;
        };
        let Walk { qname, qtype, .. } = &session.walk;
        if let Some(hop) = alias_hop(reply, qname, *qtype).filter(|_| *aliases < r.max_cnames) {
            *aliases += 1;
            *ttl = hop
                .records
                .iter()
                .fold(*ttl, |ttl, record| ttl.min(record.ttl));
            let budget = session.budget.clone();
            *session = Session::new(r, hop.target, *qtype, false, None, budget);
            return self.run(r, idx, Call::Ask, now);
        }
        let (addrs, own_ttl) = r.own_addrs(reply, qname, *qtype);
        let Some(Slot {
            session,
            kind: SlotKind::NsAddr {
                parent, name, ttl, ..
            },
            ..
        }) = self.release(idx)
        else {
            return;
        };
        if !addrs.is_empty() {
            let ttl = ttl.min(own_ttl);
            r.ns_addr_store(&name, session.walk.qtype, &addrs, ttl);
            if let Some(Slot {
                session,
                wait: Some(Wait::Address(wait)),
                ..
            }) = self.slots[parent].as_deref_mut()
            {
                wait.add(r, &session.walk, &addrs, ttl);
            }
        }
        self.find_address(r, parent, now);
    }

    /// Fetches the keys of the zones the walk in slot `idx` enters, so the answer finds them there.
    /// One zone at a time, or a query would hold a socket for each zone of a long signed chain.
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

    /// Asks for the keys of the zone at `start` on the budget of the root in slot `idx`, but for as
    /// long as a query may take: others may come to wait for them too.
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
        let fetch = Slot {
            session: Session::new(r, zone, RecordType::DNSKEY, false, Some(start), budget),
            kind: SlotKind::Dnskey {
                root: idx,
                waiters: Vec::new(),
                waiting: 0,
            },
            wait: None,
            ns_budget: slot.ns_budget,
        };
        let fetch = self.fill(fetch);
        self.key_fetches.insert(key, fetch);
        self.extra += 1;
        self.run(r, fetch, Call::Ask, now);
        Some(fetch)
    }

    /// Keeps `reply` until the keys of the zone at `start` have come, or the time has run out.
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
        if let Some(Slot {
            kind: SlotKind::Dnskey {
                waiters, waiting, ..
            },
            ..
        }) = self.slots[fetch].as_deref_mut()
        {
            self.extra -= usize::from(*waiting == 0);
            *waiting += 1;
            waiters.push(idx);
        }
        if let Some(slot) = self.slots[idx].as_deref_mut() {
            self.timers.arm(idx, slot.session.budget.deadline);
            slot.wait = Some(Wait::Keys(KeyWait {
                reply,
                fetched,
                fetch,
            }));
        }
    }

    /// The timer of a root that waits for keys. After one left from before the wait, it waits on.
    pub(super) fn end_key_wait(&mut self, r: &Recursor, idx: usize, now: Instant) {
        let Some(slot) = self.slots[idx].as_deref_mut() else {
            return;
        };
        let Some(Wait::Keys(wait)) = slot.wait.take() else {
            return;
        };
        if let Some(Slot {
            kind: SlotKind::Dnskey { waiting, .. },
            ..
        }) = self.slots[wait.fetch].as_deref_mut()
        {
            *waiting -= 1;
            self.extra += usize::from(*waiting == 0);
        }
        self.answer_root(r, idx, wait.reply, wait.fetched, now);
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
            kind:
                SlotKind::Dnskey {
                    root,
                    waiters,
                    waiting,
                },
            ..
        }) = self.slots[idx].take().map(|slot| *slot)
        else {
            return;
        };
        self.extra -= usize::from(waiting == 0);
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
        for waiter in waiters {
            let Some(slot) = self.slots[waiter].as_deref_mut() else {
                continue;
            };
            let waits = |wait: &mut Wait| matches!(wait, Wait::Keys(wait) if wait.fetch == idx);
            let Some(Wait::Keys(mut wait)) = slot.wait.take_if(waits) else {
                continue;
            };
            if let Some(error) = &shortage {
                self.ended.push((waiter, SessionEnd::Failed(error.clone())));
                continue;
            }
            wait.fetched.push(keys.clone());
            self.answer_root(r, waiter, wait.reply, wait.fetched, now);
        }
        // Only now, as a slot that waits for another fetch in this one would look like a waiter.
        self.free.push(idx);
        let ran_ahead = |root: &mut Root| root.ahead.take_if(|fetch| *fetch == idx).is_some();
        if self.root_mut(root).is_some_and(ran_ahead) {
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
