//! What a slot's ended session leads to: a root answers, follows an alias, fails, or goes to the
//! sync path, and a child hands its result to its parent.

use std::time::Instant;

use onetdns_proto::{Message, Name, RecordType, ResponseCode};

use super::session::{Session, SessionEnd, Start};
use super::{AwaitingKeys, Completion, Parked, QueryBudget, Reactor, RootCtx, Slot, SlotKind};
use crate::alias::alias_hop;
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

impl Reactor<'_> {
    pub(super) fn settle(
        &mut self,
        r: &Recursor,
        idx: usize,
        end: SessionEnd,
        now: Instant,
        out: &mut Vec<Completion>,
    ) {
        let Some(slot) = self.slots[idx].as_mut() else {
            return;
        };
        slot.session.close();
        let outcome = match end {
            SessionEnd::NeedAddrs { missing, pending } => {
                slot.parked = Some(Parked {
                    pending,
                    missing: missing.into_iter(),
                    asking: None,
                    addrs: vec![],
                    addr_ttl: None,
                });
                return self.find_addresses(r, idx, now, out);
            }
            SessionEnd::Done(answer) => Settled::Answer(answer),
            SessionEnd::Failed(error) => Settled::Failed(error),
            SessionEnd::NeedsSync => Settled::NeedsSync,
        };
        self.finish(r, idx, outcome, now, out);
    }

    /// A root may chase an alias; a child wakes its parent. Either way the singleflight entry and
    /// the slot must be released, or the slot leaks.
    pub(super) fn finish(
        &mut self,
        r: &Recursor,
        idx: usize,
        outcome: Settled,
        now: Instant,
        out: &mut Vec<Completion>,
    ) {
        let Some(slot) = self.slots[idx].take() else {
            return;
        };
        self.free.push(idx);
        match slot.kind {
            SlotKind::Root(root) => {
                self.forget_inflight(&root.sf_key, idx);
                match outcome {
                    Settled::Answer(msg) => {
                        self.answer_root(r, slot.session, root, msg, slot.ns_budget, now, out);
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
                let Session { qname, qtype, .. } = &slot.session;
                let parked = self.slots[parent]
                    .as_mut()
                    .and_then(|slot| slot.parked.as_mut());
                match outcome {
                    // The sync path follows an alias.
                    Settled::Answer(answer) if alias_hop(&answer, qname, *qtype).is_some() => {
                        return self.finish(r, parent, Settled::NeedsSync, now, out);
                    }
                    Settled::Answer(answer) => {
                        if let Some(parked) = parked {
                            parked.add_addresses(r, qname, &answer);
                        }
                    }
                    // The name has no address to give; the next one may.
                    Settled::Failed(error) if !error.is_shortage() => {}
                    outcome => return self.finish(r, parent, outcome, now, out),
                }
                self.find_addresses(r, parent, now, out);
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    /// Follows the alias the answer leads on with, or completes the resolution at its end.
    fn answer_root(
        &mut self,
        r: &Recursor,
        session: Session,
        mut root: RootCtx,
        msg: Message,
        ns_budget: usize,
        now: Instant,
        out: &mut Vec<Completion>,
    ) {
        let qtype = session.qtype;
        let Some(mut hop) = alias_hop(&msg, &session.qname, qtype) else {
            let terminal = Terminal::of(&msg, &session.qname, qtype);
            self.complete_terminal(
                r,
                session,
                root,
                msg,
                terminal,
                Vec::new(),
                ns_budget,
                now,
                out,
            );
            return;
        };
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
        if hops >= limit {
            self.fail_root(&root, &over, out);
            return;
        }
        let mut status = SecurityStatus::Insecure;
        if r.is_validating() {
            let chain = &session.state.chain;
            let Some((link, validated)) = r.validate_terminal_without_fetch(
                &hop.owner,
                hop.atype,
                Terminal::Answer,
                &msg,
                chain,
            ) else {
                self.retry_root(&root, out);
                return;
            };
            root.acc_status = root.acc_status.combine(link);
            root.acc_proofs.extend(validated.authorities);
            status = root.acc_status;
        }
        root.acc_answers.append(&mut hop.records);
        if dname {
            root.dname_hops += 1;
        } else {
            root.cname_hops += 1;
        }
        if qtype == RecordType::CNAME {
            // The CNAME the DNAME stands for answers the question, so its target is not asked.
            let mut msg = msg;
            msg.header.rcode = ResponseCode::NoError.0;
            msg.answers.clear();
            msg.authorities.clear();
            self.deliver(r, root, msg, status, qtype, out);
            return;
        }
        self.restart_root(r, root, hop.target, session.budget, ns_budget, now, out);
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
        root: RootCtx,
        mut msg: Message,
        terminal: Terminal,
        tried: Vec<Vec<u8>>,
        ns_budget: usize,
        now: Instant,
        out: &mut Vec<Completion>,
    ) {
        let mut status = SecurityStatus::Insecure;
        if r.is_validating() {
            let chain = &session.state.chain;
            if let Some((zone, servers)) = r.first_chain_zone_missing_dnskey(chain, &tried) {
                let key = zone.canonical_key();
                let in_flight = self.key_fetches.get(&key).copied();
                if in_flight.is_some() || self.has_child_capacity() {
                    let mut tried = tried;
                    tried.push(key);
                    let sf_key = root.sf_key.clone();
                    let awaiting = AwaitingKeys {
                        msg,
                        terminal,
                        tried,
                    };
                    let idx = self.claim();
                    self.slots[idx] = Some(Slot {
                        session,
                        kind: SlotKind::Root(root),
                        parked: None,
                        awaiting: Some(Box::new(awaiting)),
                        ns_budget,
                    });
                    self.inflight.insert(sf_key, idx);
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
        self.deliver(r, root, msg, status, session.qtype, out);
    }

    /// Puts the aliases in front of the end, marks the answer by the status of the whole chain,
    /// and hands it to every requester merged into this resolution.
    fn deliver(
        &mut self,
        r: &Recursor,
        mut root: RootCtx,
        mut msg: Message,
        status: SecurityStatus,
        qtype: RecordType,
        out: &mut Vec<Completion>,
    ) {
        msg.header.authentic_data = false;
        msg.header.authoritative = false;
        root.acc_answers.append(&mut msg.answers);
        msg.answers = root.acc_answers;
        root.acc_proofs.append(&mut msg.authorities);
        msg.authorities = root.acc_proofs;
        match status {
            SecurityStatus::Secure => msg.header.authentic_data = true,
            SecurityStatus::Bogus(ede) if !r.permissive => msg = bogus_servfail(&msg, ede),
            _ => {}
        }
        r.apply_sentinel(&root.qname, qtype, &mut msg);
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
        budget: QueryBudget,
        ns_budget: usize,
        now: Instant,
        out: &mut Vec<Completion>,
    ) {
        if now >= budget.deadline {
            self.fail_root(&root, &crate::RecurseError::NoResponse, out);
            return;
        }
        let start = Start::Closest { validated: true };
        match self.start_session(r, qname, root.sf_key.1, start, budget, now) {
            Ok((idx, session)) => {
                let sf_key = root.sf_key.clone();
                self.fill(
                    idx,
                    Slot {
                        session,
                        kind: SlotKind::Root(root),
                        parked: None,
                        awaiting: None,
                        ns_budget,
                    },
                );
                self.inflight.insert(sf_key, idx);
                self.fetch_keys_ahead(r, idx, now);
            }
            Err(error) => self.fail_root(&root, &error, out),
        }
    }
}
