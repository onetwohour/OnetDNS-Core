//! Side resolutions in child slots, for nameserver addresses and DNSKEY sets, each bounded by its
//! parent's deadline and budget.

use std::net::SocketAddr;
use std::time::Instant;

use onetdns_proto::{Name, RecordType};

use super::session::Session;
use super::settle::Settled;
use super::{AwaitingKeys, Completion, Parked, Reactor, Slot, SlotKind};
use crate::Recursor;

impl Reactor {
    /// Starts a side resolution of `qname`'s `rtype` addresses in a child slot, with budget and
    /// deadline inherited from the parent.
    pub(super) fn spawn_child(
        &mut self,
        r: &Recursor,
        parent: usize,
        qname: Name,
        rtype: RecordType,
        now: Instant,
        out: &mut Vec<Completion>,
    ) {
        let depth_left = self.slots[parent]
            .as_ref()
            .map(|slot| slot.ns_budget)
            .unwrap_or(0)
            .checked_sub(1)
            .filter(|_| self.has_child_capacity());
        let started = match depth_left.zip(self.child_budget(parent, now)) {
            Some((_, budget)) => Session::start(r, qname, rtype, budget, now),
            None => Err(crate::RecurseError::NoReachableNs),
        };
        match started {
            Ok(mut session) => {
                session.collect_ds = false;
                self.insert(Slot {
                    session,
                    kind: SlotKind::NsAddr { parent },
                    parked: None,
                    awaiting: None,
                    ns_budget: depth_left.unwrap_or(0),
                });
            }
            Err(error) => {
                if let Some(pslot) = self.slots[parent].take() {
                    self.finish(r, parent, pslot, Settled::Failed(error), now, out);
                }
            }
        }
    }

    /// Fetches `zone`'s DNSKEY in a child slot with the budget and name server lookup depth of slot
    /// `from`. Without waiters it runs ahead for `from`. False when it cannot start.
    pub(super) fn spawn_key_child(
        &mut self,
        r: &Recursor,
        from: usize,
        zone: Name,
        servers: Vec<SocketAddr>,
        waiters: Vec<usize>,
        now: Instant,
    ) -> bool {
        let session = self.child_budget(from, now).and_then(|budget| {
            Session::start_at(
                r,
                zone.clone(),
                RecordType::DNSKEY,
                crate::walk::WalkStart {
                    zone: zone.clone(),
                    servers,
                    trust: None,
                },
                budget,
                now,
            )
            .ok()
        });
        let Some(session) = session else {
            return false;
        };
        let ns_budget = self.slots[from]
            .as_ref()
            .map(|slot| slot.ns_budget)
            .unwrap_or(0);
        let key = zone.canonical_key();
        let ahead_of = waiters.is_empty().then_some(from);
        let idx = self.insert(Slot {
            session,
            kind: SlotKind::Dnskey {
                zone,
                waiters,
                ahead_of,
            },
            parked: None,
            awaiting: None,
            ns_budget,
        });
        self.key_fetches.insert(key, idx);
        true
    }

    /// Fetches the DNSKEY of the next zone a root's walk entered whose keys are neither cached nor
    /// being fetched, so the answer finds them ready instead of asking zone by zone. As in the sync
    /// path's `KeyPrefetch`, one fetch runs ahead per root at a time, and the next starts when it
    /// ends; a zone it does not reach is fetched in `complete_terminal`.
    pub(super) fn fetch_keys_ahead(&mut self, r: &Recursor, idx: usize, now: Instant) {
        let capacity = self.has_child_capacity();
        let Some(slot) = self.slots[idx].as_mut() else {
            return;
        };
        let session = &mut slot.session;
        let busy = session
            .keys_ahead
            .as_ref()
            .is_some_and(|zone| self.key_fetches.contains_key(zone));
        if !capacity
            || busy
            || !matches!(slot.kind, SlotKind::Root(_))
            || !session.collect_ds
            || session.keys_seen == session.state.chain.len()
            || r.is_domain_insecure(&session.qname)
        {
            return;
        }
        let next = crate::keys::keyed_steps(&session.state.chain)
            .enumerate()
            .skip(session.keys_seen)
            .find(|(_, step)| {
                r.lacks_keys(step) && !self.key_fetches.contains_key(&step.zone.canonical_key())
            });
        session.keys_seen = next
            .as_ref()
            .map_or(session.state.chain.len(), |(i, _)| i + 1);
        let Some((_, step)) = next else {
            return;
        };
        let (zone, servers) = (step.zone.clone(), step.servers.clone());
        session.keys_ahead = Some(zone.canonical_key());
        self.spawn_key_child(r, idx, zone, servers, Vec::new(), now);
    }

    pub(super) fn resume_key_parent(
        &mut self,
        r: &Recursor,
        parent: usize,
        now: Instant,
        out: &mut Vec<Completion>,
    ) {
        let Some(mut pslot) = self.slots[parent].take() else {
            return;
        };

        let Some(awaiting) = pslot.awaiting.take() else {
            self.finish(
                r,
                parent,
                pslot,
                Settled::Failed(crate::RecurseError::NoReachableNs),
                now,
                out,
            );
            return;
        };
        let SlotKind::Root(root) = pslot.kind else {
            self.free.push(parent);
            return;
        };
        self.free.push(parent);
        self.forget_inflight(&root.sf_key, parent);
        let AwaitingKeys {
            msg,
            terminal,
            tried,
        } = *awaiting;
        let ns_budget = pslot.ns_budget;
        self.complete_terminal(
            r,
            pslot.session,
            root,
            msg,
            terminal,
            tried,
            ns_budget,
            now,
            out,
        );
    }

    pub(super) fn resume_parent(
        &mut self,
        r: &Recursor,
        parent: usize,
        addrs: Vec<SocketAddr>,
        addr_ttl: Option<u32>,
        now: Instant,
        out: &mut Vec<Completion>,
    ) {
        let Some(mut pslot) = self.slots[parent].take() else {
            return;
        };
        let Some(mut parked) = pslot.parked.take() else {
            self.finish(
                r,
                parent,
                pslot,
                Settled::Failed(crate::RecurseError::NoReachableNs),
                now,
                out,
            );
            return;
        };
        parked.addrs.extend(addrs);
        parked.addr_ttl = crate::ttl::min_optional_ttl(parked.addr_ttl, addr_ttl);

        // Once a usable address exists, descend without resolving the remaining names. If those
        // addresses all fail, the sync path resolves the rest.
        let have_usable = parked.addrs.iter().any(|addr| r.usable_server(addr.ip()));
        if let Some((name, rtype)) = (!have_usable).then(|| parked.next_lookup(r)).flatten() {
            pslot.parked = Some(parked);
            self.slots[parent] = Some(pslot);
            self.spawn_child(r, parent, name, rtype, now, out);
            return;
        }
        let mut pending = *parked.pending;
        pending.unresolved = parked
            .missing
            .split_off(parked.next_missing.min(parked.missing.len()));
        match pslot
            .session
            .resume_with_addrs(r, pending, parked.addrs, parked.addr_ttl, now)
        {
            None => {
                self.slots[parent] = Some(pslot);
                self.fetch_keys_ahead(r, parent, now);
            }
            Some(e) => {
                self.slots[parent] = Some(pslot);
                self.settle(r, parent, e, now, out);
            }
        }
    }
}

impl Parked {
    /// The same name's next address type, else the next name's first, as the sync path asks them.
    fn next_lookup(&mut self, r: &Recursor) -> Option<(Name, RecordType)> {
        let asking = self.asking;
        if let Some(rtype) = r.ns_address_types().skip_while(|t| *t != asking).nth(1) {
            self.asking = rtype;
            return Some((self.missing[self.next_missing - 1].clone(), rtype));
        }
        let name = self.missing.get(self.next_missing)?.clone();
        self.asking = r.ns_address_types().next()?;
        self.next_missing += 1;
        Some((name, self.asking))
    }
}
