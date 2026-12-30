//! What the end of a session leads to: a root waits for keys, follows an alias or answers, and a
//! child hands on what it found.

use std::rc::Rc;
use std::time::Instant;

use onetdns_proto::{ede_code, Message, Record, RecordType, ResponseCode};

use super::{
    query_key, Call, Completion, Reactor, Root, Session, SessionEnd, Slot, SlotKind, Wait,
    QUERY_KEY_MAX,
};
use crate::alias::{alias_hop, AliasHop};
use crate::keys::FetchedKeys;
use crate::resolve::{NameServers, Resolved};
use crate::response::{sanitize_terminal_response, Terminal};
use crate::trace::rtrace;
use crate::validate::{bogus_servfail, SecurityStatus, Validated};
use crate::walk::{Walk, WalkStart};
use crate::{RecurseError, Recursor};

impl Root {
    fn past_limit(&self, r: &Recursor, atype: RecordType) -> Option<RecurseError> {
        let (followed, limit, error) = match atype {
            RecordType::DNAME => (self.dnames, r.max_dnames, RecurseError::TooManyDnames),
            _ => (self.cnames, r.max_cnames, RecurseError::TooManyCnames),
        };
        (followed >= limit).then_some(error)
    }

    /// Puts the aliases in front of the end they led to.
    fn complete(&mut self, end: &mut Message) {
        end.answers.splice(..0, std::mem::take(&mut self.answers));
        end.authorities
            .splice(..0, std::mem::take(&mut self.proofs));
    }
}

impl Reactor<'_> {
    pub(super) fn settle(&mut self, r: &Recursor, idx: usize, end: SessionEnd, now: Instant) {
        let Some(slot) = self.slots[idx].as_deref_mut() else {
            return;
        };
        let result = match end {
            SessionEnd::NeedAddress(wait) => {
                slot.wait = Some(Wait::Address(wait));
                return self.find_address(r, idx, now);
            }
            SessionEnd::Done(reply) => Ok(reply),
            SessionEnd::Failed(error) => Err(error),
        };
        match (&slot.kind, result) {
            (SlotKind::Root(_), Ok(reply)) => self.answer_root(r, idx, reply, Vec::new(), now),
            (SlotKind::Root(_), Err(error)) => self.deliver(r, idx, Err(error)),
            (SlotKind::NsAddr { .. }, Ok(reply)) => self.take_address(r, idx, &reply, now),
            (&SlotKind::NsAddr { parent, .. }, Err(error)) => {
                self.release(idx);
                if error.is_shortage() {
                    self.ended.push((parent, SessionEnd::Failed(error)));
                } else {
                    self.find_address(r, parent, now);
                }
            }
            (SlotKind::Dnskey { .. }, result) => self.end_key_fetch(r, idx, result, now),
        }
    }

    pub(super) fn release(&mut self, idx: usize) -> Option<Slot> {
        let slot = self.slots[idx].take()?;
        self.free.push(idx);
        Some(*slot)
    }

    /// `reply` is an alias to follow or the answer. Either is validated first.
    pub(super) fn answer_root(
        &mut self,
        r: &Recursor,
        idx: usize,
        mut reply: Message,
        fetched: Vec<Rc<FetchedKeys>>,
        now: Instant,
    ) {
        let Some(Slot {
            session,
            kind: SlotKind::Root(root),
            ..
        }) = self.slots[idx].as_deref_mut()
        else {
            return;
        };
        let Walk {
            qname,
            qtype,
            chain,
            ..
        } = &session.walk;
        let hop = alias_hop(&reply, qname, *qtype);
        if let Some(error) = hop.as_ref().and_then(|hop| root.past_limit(r, hop.atype)) {
            return self.deliver(r, idx, Err(error));
        }
        let (owner, rtype, terminal) = match &hop {
            Some(hop) => (&hop.owner, hop.atype, Terminal::Answer),
            None => (qname, *qtype, Terminal::of(&reply, qname, *qtype)),
        };
        let validated = if session.validate {
            r.validate_terminal(owner, rtype, terminal, &reply, chain, &fetched)
        } else {
            Ok((SecurityStatus::Insecure, Validated::default()))
        };
        let (status, validated) = match validated {
            Ok(validated) => validated,
            Err(step) if now < session.budget.deadline => {
                let start = WalkStart::at(step);
                return self.wait_for_keys(r, idx, start, reply, fetched, now);
            }
            Err(_) => (
                SecurityStatus::Bogus(ede_code::NO_REACHABLE_AUTHORITY),
                Validated::default(),
            ),
        };
        rtrace!(
            "Finished a walk: name={}, rcode={}, answers={}, alias_target={:?}, delegation_steps={}, status={status:?}",
            qname.to_ascii_lower(),
            reply.header.rcode,
            reply.answers.len(),
            hop.as_ref().map(|hop| hop.target.to_ascii_lower()),
            chain.len()
        );
        root.status = root.status.combine(status);
        match (root.status, hop) {
            (SecurityStatus::Bogus(code), _) if !r.permissive => {
                self.deliver(r, idx, Ok(bogus_servfail(&reply, code)));
            }
            (_, Some(hop)) => self.follow_alias(r, idx, hop, reply, validated.authorities, now),
            (_, None) => {
                if status == SecurityStatus::Secure {
                    reply.answers = validated.answers;
                    reply.authorities = validated.authorities;
                }
                let zone = chain.last().map(|step| &step.zone);
                sanitize_terminal_response(&mut reply, qname, *qtype, terminal, zone);
                root.complete(&mut reply);
                self.deliver(r, idx, Ok(reply));
            }
        }
    }

    /// `proofs` are of the wildcard the alias in `reply` came from.
    fn follow_alias(
        &mut self,
        r: &Recursor,
        idx: usize,
        hop: AliasHop,
        mut reply: Message,
        proofs: Vec<Record>,
        now: Instant,
    ) {
        let Some(Slot {
            session,
            kind: SlotKind::Root(root),
            ..
        }) = self.slots[idx].as_deref_mut()
        else {
            return;
        };
        match hop.atype {
            RecordType::DNAME => root.dnames += 1,
            _ => root.cnames += 1,
        }
        root.answers.extend(hop.records);
        root.proofs.extend(proofs);
        let qtype = session.walk.qtype;
        if qtype == RecordType::CNAME {
            // The CNAME the DNAME stands for answers the question, so its target is not asked.
            reply.header.rcode = ResponseCode::NoError.0;
            reply.answers.clear();
            reply.authorities.clear();
            reply
                .additionals
                .retain(|record| record.rtype == RecordType::OPT);
            root.complete(&mut reply);
            return self.deliver(r, idx, Ok(reply));
        }
        let chain = std::mem::take(&mut session.walk.chain);
        root.chain.get_or_insert(chain);
        let budget = session.budget.clone();
        *session = Session::new(r, hop.target, qtype, session.validate, None, budget);
        self.run(r, idx, Call::Ask, now);
    }

    fn deliver(&mut self, r: &Recursor, idx: usize, result: Result<Message, RecurseError>) {
        let Some(Slot {
            session,
            kind: SlotKind::Root(root),
            ..
        }) = self.release(idx)
        else {
            return;
        };
        let qtype = session.walk.qtype;
        let mut key = [0; QUERY_KEY_MAX];
        let key = query_key(&root.qname, qtype, session.validate, &mut key);
        self.inflight.remove(key);
        let result = result.map(|mut message| {
            let header = &mut message.header;
            header.response = true;
            header.authoritative = false;
            header.recursion_available = true;
            header.authentic_data = root.status == SecurityStatus::Secure;
            if let Some(question) = message.questions.first_mut() {
                question.name = root.qname.clone();
                question.qtype = qtype;
            }
            r.apply_sentinel(&root.qname, qtype, &mut message);
            Resolved {
                message,
                servers: NameServers(root.chain.unwrap_or(session.walk.chain)),
                answered_by: session.answered_by,
            }
        });
        self.done.push(Completion {
            leader: root.leader,
            merged: root.merged,
            result,
        });
    }
}
