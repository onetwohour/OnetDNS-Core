use std::rc::Rc;
use std::time::Instant;

use onetdns_proto::alias::MAX_ALIASES;
use onetdns_proto::{ede_code, Message, Record, RecordType, ResponseCode};

use super::{
    query_key, Call, Completion, Reactor, Root, Session, SessionEnd, Slot, SlotKind, Wait,
    QUERY_KEY_MAX,
};
use crate::alias::{alias_hop, AliasHop};
use crate::keys::{records_bytes, FetchedKeys};
use crate::resolve::{NameServers, Resolved};
use crate::response::{sanitize_terminal_response, Terminal};
use crate::trace::rtrace;
use crate::validate::{bogus_servfail, SecurityStatus, Validated};
use crate::walk::{Walk, WalkStart};
use crate::{RecurseError, Recursor};

impl Root {
    fn complete(&mut self, end: &mut Message) {
        end.answers.splice(..0, std::mem::take(&mut self.answers));
        end.authorities
            .splice(..0, std::mem::take(&mut self.proofs));
    }
}

impl Reactor<'_> {
    pub(super) fn settle(&mut self, r: &Recursor, idx: usize, end: SessionEnd, now: Instant) {
        let result = match end {
            SessionEnd::NeedAddress(wait) => {
                if self.begin_wait(idx, Wait::Address(wait)) {
                    return self.find_address(r, idx, now);
                }
                Err(RecurseError::Busy)
            }
            SessionEnd::Done(reply) => Ok(reply),
            SessionEnd::Failed(error) => Err(error),
        };
        let Some(slot) = self.slots[idx].as_deref_mut() else {
            return;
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
        let slot = self.empty(idx)?;
        self.free.push(idx);
        Some(slot)
    }

    pub(super) fn empty(&mut self, idx: usize) -> Option<Slot> {
        let mut slot = *self.slots[idx].take()?;
        self.memory.recount(&mut slot.counted, 0);
        Some(slot)
    }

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
        if hop.is_some() && root.aliases == MAX_ALIASES {
            return self.deliver(r, idx, Err(RecurseError::TooManyAliases));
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
        root.aliases += 1;
        root.kept += records_bytes(&hop.records) + records_bytes(&proofs);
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
        if root.chain.is_none() {
            root.kept += session.walk.footprint();
            root.chain = Some(std::mem::take(&mut session.walk.chain));
        }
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
