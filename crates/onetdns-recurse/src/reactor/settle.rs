//! What a slot's ended session leads to: a root answers, follows an alias, fails, or goes to the
//! sync path, and a child hands its result to its parent.

use std::net::{IpAddr, SocketAddr};
use std::time::{Duration, Instant};

use onetdns_proto::{Message, Name, RData, RecordType};

use super::session::{Session, SessionEnd};
use super::{AwaitingKeys, Completion, Parked, Reactor, RootCtx, Slot, SlotKind, MAX_KEY_FETCHES};
use crate::response::{sanitize_terminal_response, Terminal};
use crate::validate::{bogus_servfail, SecurityStatus};
use crate::Recursor;

/// Result of `settle`.
pub(super) enum Settled {
    Answer(Message),
    Failed(crate::RecurseError),
    /// The lane cannot finish this; the resolver chain usually does.
    NeedsSync,
}

impl Reactor {
    pub(super) fn settle(
        &mut self,
        r: &Recursor,
        idx: usize,
        end: SessionEnd,
        now: Instant,
        out: &mut Vec<Completion>,
    ) {
        let Some(mut slot) = self.slots[idx].take() else {
            return;
        };
        match end {
            SessionEnd::NeedAddrs { missing, pending } => {
                if missing.is_empty() || slot.parked.is_some() {
                    self.finish(
                        r,
                        idx,
                        slot,
                        Settled::Failed(crate::RecurseError::NoReachableNs),
                        now,
                        out,
                    );
                    return;
                }
                let first = missing[0].clone();
                slot.parked = Some(Parked {
                    pending,
                    missing,
                    next_missing: 1,
                    addrs: vec![],
                    addr_ttl: None,
                    children_spawned: 1,
                });
                self.slots[idx] = Some(slot);
                self.spawn_child(r, idx, first, now, out);
            }
            SessionEnd::Done(final_msg) => {
                self.finish(r, idx, slot, Settled::Answer(final_msg), now, out)
            }
            SessionEnd::Failed(error) => {
                self.finish(r, idx, slot, Settled::Failed(error), now, out)
            }
            SessionEnd::NeedsSync => self.finish(r, idx, slot, Settled::NeedsSync, now, out),
        }
    }

    /// A root may chase an alias; a child wakes its parent. Either way the singleflight entry and
    /// the slot must be released, or the slot leaks.
    #[expect(clippy::too_many_lines)]
    pub(super) fn finish(
        &mut self,
        r: &Recursor,
        idx: usize,
        slot: Slot,
        outcome: Settled,
        now: Instant,
        out: &mut Vec<Completion>,
    ) {
        self.free.push(idx);
        match slot.kind {
            SlotKind::Root(mut root) => {
                self.forget_inflight(&root.sf_key, idx);
                match outcome {
                    Settled::Answer(final_msg) => {
                        let qname = &slot.session.qname;
                        let qtype = slot.session.qtype;
                        let chain = &slot.session.state.chain;
                        let validating = r.is_validating();
                        if let Some(mut hop) = crate::alias::alias_hop(&final_msg, qname, qtype) {
                            let dname = hop.atype == RecordType::DNAME;
                            let (hops, limit, over) = if dname {
                                (
                                    root.dname_hops,
                                    r.max_dnames,
                                    crate::RecurseError::TooManyDnames,
                                )
                            } else {
                                (
                                    root.cname_hops,
                                    r.max_cnames,
                                    crate::RecurseError::TooManyCnames,
                                )
                            };
                            if hops < limit {
                                if validating {
                                    let Some((status, validated)) = r
                                        .validate_terminal_without_fetch(
                                            &hop.owner,
                                            hop.atype,
                                            Terminal::Answer,
                                            &final_msg,
                                            chain,
                                        )
                                    else {
                                        self.retry_root(&root, out);
                                        return;
                                    };
                                    root.acc_status = root.acc_status.combine(status);
                                    root.acc_proofs.extend(validated.authorities);
                                }

                                root.acc_answers.append(&mut hop.records);
                                if dname {
                                    root.dname_hops += 1;
                                } else {
                                    root.cname_hops += 1;
                                }

                                let remaining =
                                    slot.session.session_deadline.saturating_duration_since(now);
                                let ns_budget = slot.ns_budget;
                                self.restart_root(
                                    r, root, hop.target, remaining, ns_budget, now, out,
                                );
                                return;
                            }
                            self.fail_root(&root, &over, out);
                            return;
                        }
                        let terminal = Terminal::of(&final_msg, qname, qtype);
                        let ns_budget = slot.ns_budget;
                        self.complete_terminal(
                            r,
                            slot.session,
                            root,
                            final_msg,
                            terminal,
                            0,
                            Vec::new(),
                            ns_budget,
                            now,
                            out,
                        );
                    }
                    Settled::Failed(error) => self.fail_root(&root, &error, out),
                    Settled::NeedsSync => self.retry_root(&root, out),
                }
            }
            SlotKind::Dnskey {
                zone,
                waiters,
                ahead_of,
            } => {
                if let Settled::Answer(m) = outcome {
                    r.absorb_dnskey_response(&zone, &m);
                }
                let key = zone.canonical_key();
                if self.key_fetches.get(&key) == Some(&idx) {
                    self.key_fetches.remove(&key);
                }
                for waiter in waiters {
                    self.resume_key_parent(r, waiter, now, out);
                }
                if let Some(root) = ahead_of {
                    self.fetch_keys_ahead(r, root, now);
                }
            }
            SlotKind::NsAddr { parent } => {
                if matches!(outcome, Settled::NeedsSync) {
                    if let Some(pslot) = self.slots[parent].take() {
                        self.finish(r, parent, pslot, Settled::NeedsSync, now, out);
                    }
                    return;
                }
                let (addrs, addr_ttl) = match outcome {
                    Settled::Answer(m) => {
                        let mut ttl = None;
                        let addrs = m
                            .answers
                            .iter()
                            .filter_map(|rec| {
                                let ip = match &rec.rdata {
                                    RData::A(ip) => IpAddr::V4(*ip),
                                    RData::Aaaa(ip) => IpAddr::V6(*ip),
                                    _ => return None,
                                };

                                if !r.server_eligible(ip) {
                                    return None;
                                }
                                ttl = crate::ttl::min_optional_ttl(ttl, Some(rec.ttl));
                                Some(SocketAddr::new(ip, r.port))
                            })
                            .collect::<Vec<_>>();
                        (addrs, ttl)
                    }
                    _ => (vec![], None),
                };
                self.resume_parent(r, parent, addrs, addr_ttl, now, out);
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    /// Finalizes the answer for its requesters, in the order the sync path does: the end is
    /// validated and trimmed, the aliases go in front, and only then is the whole chain judged.
    /// When validation needs keys that are missing, parks here and fetches them, since the lane
    /// cannot query inline like the sync path.
    pub(super) fn complete_terminal(
        &mut self,
        r: &Recursor,
        session: Session,
        mut root: RootCtx,
        mut msg: Message,
        terminal: Terminal,
        fetches: usize,
        tried: Vec<Vec<u8>>,
        ns_budget: usize,
        now: Instant,
        out: &mut Vec<Completion>,
    ) {
        msg.header.authentic_data = false;

        msg.header.authoritative = false;
        let mut status = SecurityStatus::Insecure;
        if r.is_validating() {
            let chain = &session.state.chain;
            if let Some((zone, servers)) = r.first_chain_zone_missing_dnskey(chain, &tried) {
                let key = zone.canonical_key();
                let in_flight = self.key_fetches.get(&key).copied();
                if fetches < MAX_KEY_FETCHES && (in_flight.is_some() || self.has_child_capacity()) {
                    let mut tried = tried;
                    tried.push(key);
                    let sf_key = root.sf_key.clone();
                    let idx = self.insert(Slot {
                        session,
                        kind: SlotKind::Root(root),
                        parked: None,
                        awaiting: Some(Box::new(AwaitingKeys {
                            msg,
                            terminal,
                            fetches: fetches + 1,
                            tried,
                        })),
                        ns_budget,
                    });
                    if self.cfg.singleflight {
                        self.inflight.insert(sf_key, idx);
                    }
                    match in_flight.and_then(|fetch| self.slots[fetch].as_mut()) {
                        Some(Slot {
                            kind: SlotKind::Dnskey { waiters, .. },
                            ..
                        }) => waiters.push(idx),
                        _ => {
                            if !self.spawn_key_child(r, idx, zone, servers, vec![idx], now) {
                                self.resume_key_parent(r, idx, now, out);
                            }
                        }
                    }
                    return;
                }
                self.retry_root(&root, out);
                return;
            }
            let Some((end, validated)) = r.validate_terminal_without_fetch(
                &session.qname,
                session.qtype,
                terminal,
                &msg,
                chain,
            ) else {
                self.retry_root(&root, out);
                return;
            };
            if end == SecurityStatus::Secure {
                msg.answers = validated.answers;
                msg.authorities = validated.authorities;
            }
            status = root.acc_status.combine(end);
        }

        sanitize_terminal_response(
            &mut msg,
            &session.qname,
            session.qtype,
            terminal,
            session.state.chain.last().map(|step| &step.zone),
        );
        root.acc_answers.append(&mut msg.answers);
        msg.answers = root.acc_answers;
        root.acc_proofs.append(&mut msg.authorities);
        msg.authorities = root.acc_proofs;
        match status {
            SecurityStatus::Secure => msg.header.authentic_data = true,
            SecurityStatus::Bogus(ede) if !r.permissive => msg = bogus_servfail(&msg, ede),
            _ => {}
        }
        r.apply_sentinel(&root.qname, session.qtype, &mut msg);
        for f in &root.followers {
            out.push(Completion::Answer(*f, msg.clone()));
            self.completed += 1;
        }
        out.push(Completion::Answer(root.leader, msg));
        self.completed += 1;
    }

    /// Hands this resolution to the sync path.
    fn retry_root(&mut self, root: &RootCtx, out: &mut Vec<Completion>) {
        for f in &root.followers {
            out.push(Completion::Retry(*f));
            self.retried += 1;
        }
        out.push(Completion::Retry(root.leader));
        self.retried += 1;
    }

    /// Fails this resolution and every request merged into it.
    fn fail_root(
        &mut self,
        root: &RootCtx,
        error: &crate::RecurseError,
        out: &mut Vec<Completion>,
    ) {
        for f in &root.followers {
            out.push(Completion::Fail(*f, error.clone()));
            self.failed += 1;
        }
        out.push(Completion::Fail(root.leader, error.clone()));
        self.failed += 1;
    }

    #[allow(clippy::too_many_arguments)]
    /// Follows an alias with a new resolution in the same slot, keeping the accumulated state.
    fn restart_root(
        &mut self,
        r: &Recursor,
        root: RootCtx,
        qname: Name,
        budget: Duration,
        ns_budget: usize,
        now: Instant,
        out: &mut Vec<Completion>,
    ) {
        if budget.is_zero() {
            self.fail_root(&root, &crate::RecurseError::NoResponse, out);
            return;
        }
        match Session::start(r, qname, root.sf_key.1, budget, now) {
            Some(session) => {
                let sf_key = root.sf_key.clone();
                let idx = self.insert(Slot {
                    session,
                    kind: SlotKind::Root(root),
                    parked: None,
                    awaiting: None,
                    ns_budget,
                });
                if self.cfg.singleflight {
                    self.inflight.insert(sf_key, idx);
                }
                self.fetch_keys_ahead(r, idx, now);
            }
            None => self.fail_root(&root, &crate::RecurseError::NoReachableNs, out),
        }
    }
}
