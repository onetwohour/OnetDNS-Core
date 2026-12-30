//! Side resolutions in child slots, for nameserver addresses and DNSKEY sets, each bounded by its
//! parent's deadline and budget.

use std::net::{IpAddr, SocketAddr};
use std::time::Instant;

use onetdns_proto::{DnsClass, Message, Name, RData, RecordType};

use super::session::Start;
use super::settle::Settled;
use super::{AwaitingKeys, Completion, Parked, QueryBudget, Reactor, Slot, SlotKind};
use crate::ttl::min_optional_ttl;
use crate::walk::WalkStart;
use crate::Recursor;

impl Reactor<'_> {
    /// Looks up in a child slot the next address the referral parked in slot `parent` lacks. Once
    /// one is usable or none is left to look up, the resolution goes on; if every server found
    /// fails, the sync path resolves the names left.
    pub(super) fn find_addresses(
        &mut self,
        r: &Recursor,
        parent: usize,
        now: Instant,
        out: &mut Vec<Completion>,
    ) {
        while let Some((name, rtype, budget, ns_budget)) = self.next_lookup(r, parent, now) {
            if !self.has_child_capacity() {
                return self.finish(r, parent, Settled::NeedsSync, now, out);
            }
            let start = Start::Closest { validated: false };
            match self.start_session(r, name, rtype, start, budget, now) {
                Ok((idx, session)) => {
                    let slot = Slot {
                        session,
                        kind: SlotKind::NsAddr { parent },
                        parked: None,
                        awaiting: None,
                        ns_budget,
                    };
                    return self.fill(idx, slot);
                }
                Err(error) if error.is_shortage() => {
                    return self.finish(r, parent, Settled::Failed(error), now, out);
                }
                Err(_) => {}
            }
        }
        let place = self.place(parent);
        let Some(slot) = self.slots[parent].as_mut() else {
            return;
        };
        if let Some(parked) = slot.parked.take() {
            let end = slot.session.resume(r, place, parked, now);
            self.go_on(r, parent, end, now, out);
        }
    }

    /// None also once no time or nesting depth is left.
    fn next_lookup(
        &mut self,
        r: &Recursor,
        parent: usize,
        now: Instant,
    ) -> Option<(Name, RecordType, QueryBudget, usize)> {
        let slot = self.slots[parent].as_mut()?;
        let ns_budget = slot.ns_budget.checked_sub(1)?;
        let budget = slot.session.budget_left(now)?;
        let (name, rtype) = slot.parked.as_mut()?.next_lookup(r)?;
        Some((name, rtype, budget, ns_budget))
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
        let budget = self.slots[from]
            .as_ref()
            .and_then(|slot| slot.session.budget_left(now));
        let started = budget.and_then(|budget| {
            let start = Start::At(WalkStart {
                zone: zone.clone(),
                servers,
                trust: None,
            });
            let qtype = RecordType::DNSKEY;
            self.start_session(r, zone.clone(), qtype, start, budget, now)
                .ok()
        });
        let Some((idx, session)) = started else {
            return false;
        };
        let ns_budget = self.slots[from]
            .as_ref()
            .map(|slot| slot.ns_budget)
            .unwrap_or(0);
        let key = zone.canonical_key();
        let ahead_of = waiters.is_empty().then_some(from);
        self.fill(
            idx,
            Slot {
                session,
                kind: SlotKind::Dnskey {
                    zone,
                    waiters,
                    ahead_of,
                },
                parked: None,
                awaiting: None,
                ns_budget,
            },
        );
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
        let Some(slot) = self.slots[parent].take() else {
            return;
        };
        self.free.push(parent);
        let (Some(awaiting), SlotKind::Root(root)) = (slot.awaiting, slot.kind) else {
            return;
        };
        self.forget_inflight(&root.sf_key, parent);
        let AwaitingKeys {
            msg,
            terminal,
            tried,
        } = *awaiting;
        self.complete_terminal(
            r,
            slot.session,
            root,
            msg,
            terminal,
            tried,
            slot.ns_budget,
            now,
            out,
        );
    }
}

impl Parked {
    /// The same name's next address type, else the next name's first, as the sync path asks them.
    /// None once an address found is usable.
    fn next_lookup(&mut self, r: &Recursor) -> Option<(Name, RecordType)> {
        if self.addrs.iter().any(|addr| r.usable_server(addr.ip())) {
            return None;
        }
        self.asking = self
            .asking
            .take()
            .and_then(|(name, asked)| {
                let next = r.ns_address_types().skip_while(|t| *t != asked).nth(1)?;
                Some((name, next))
            })
            .or_else(|| Some((self.missing.next()?, r.ns_address_types().next()?)));
        self.asking.clone()
    }

    /// Adds the addresses `answer` gives for the name server `name`, but not those of other names.
    pub(super) fn add_addresses(&mut self, r: &Recursor, name: &Name, answer: &Message) {
        let own = answer
            .answers
            .iter()
            .filter(|record| record.class == DnsClass::IN && record.name.eq_ignore_case(name));
        for record in own {
            let ip = match &record.rdata {
                RData::A(ip) => IpAddr::V4(*ip),
                RData::Aaaa(ip) => IpAddr::V6(*ip),
                _ => continue,
            };
            if r.server_eligible(ip) {
                self.addrs.push(SocketAddr::new(ip, r.port));
                self.addr_ttl = min_optional_ttl(self.addr_ttl, Some(record.ttl));
            }
        }
    }
}
