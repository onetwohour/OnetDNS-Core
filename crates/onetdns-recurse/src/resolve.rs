//! Entry points, the per-query budget, and finishing an abandoned walk in the background.

use std::sync::Arc;
use std::time::Instant;

use onetdns_core::workers::{self, Extra};
use onetdns_core::MutexExt;
use onetdns_proto::{Message, Name, Question, RecordType, ResponseCode};

use crate::alias::alias_hop;
use crate::response::{sanitize_terminal_response, Terminal};
use crate::trace::rtrace;
use crate::validate::{bogus_servfail, SecurityStatus, Validated};
use crate::walk::ZoneStep;
use crate::{RecurseError, Recursor};

thread_local! {

    /// Per query: whether the client asked to skip validation.
    static HONOR_CD: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// Thread-local so the CD state does not have to be threaded through every call.
fn honor_cd_active() -> bool {
    HONOR_CD.with(|h| h.get())
}

/// Restores the previous CD state on drop, also when nested.
struct HonorCdScope {
    previous: bool,
}

impl HonorCdScope {
    fn enter(honor: bool) -> Self {
        Self {
            previous: HONOR_CD.with(|state| state.replace(honor)),
        }
    }
}

impl Drop for HonorCdScope {
    fn drop(&mut self) {
        HONOR_CD.with(|state| state.set(self.previous));
    }
}

fn with_honor_cd<T>(honor: bool, f: impl FnOnce() -> T) -> T {
    let _scope = HonorCdScope::enter(honor);
    f()
}

/// A query finishing in the background. Dropping it, also when the run panics or its thread never
/// starts, lets the query be handed on again and gives the thread's place back.
struct BackgroundRun {
    recursor: Arc<Recursor>,
    key: (Vec<u8>, RecordType),
    _place: Extra,
}

impl Drop for BackgroundRun {
    fn drop(&mut self) {
        self.recursor.background.lock_recover().remove(&self.key);
    }
}

/// No server answered, or the resolution hit its deadline; past the deadline the keys for
/// validation may be missing, which can also end in SERVFAIL. A resolution short of sockets is
/// not finished later, which would need sockets too.
fn unfinished(result: &Result<(Message, NsContext), RecurseError>, deadline: Instant) -> bool {
    match result {
        Err(RecurseError::NoResponse) => true,
        Err(RecurseError::Busy) => false,
        Err(_) => Instant::now() >= deadline,
        Ok((message, _)) => {
            message.header.rcode == ResponseCode::ServFail.0 && Instant::now() >= deadline
        }
    }
}

/// Total outgoing queries one client query may cause: an absolute counter against delegation
/// chasing and NS address resolution feeding each other (NXNSAttack), like BIND's
/// max-recursion-queries. The normal worst case is about half of it.
pub const MAX_TOTAL_QUERIES: usize = 256;

/// Resources one client query may use, passed as `&mut` into nested resolutions such as glueless
/// NS lookups so the whole tree shares it; a fresh one per level would void the limits. `queries`
/// only decreases.
pub(crate) struct Budget {
    /// How deep name server address lookups may still nest. A lookup runs one level below the
    /// walk that needs it, and the names of one level share that level.
    pub(crate) ns_depth: usize,
    pub(crate) queries: usize,
    /// Shared by nested resolutions.
    pub(crate) deadline: Instant,
}

impl Recursor {
    /// What one client query starts with.
    pub(crate) fn budget(&self) -> Budget {
        Budget {
            ns_depth: self.max_ns_depth,
            queries: MAX_TOTAL_QUERIES,
            deadline: self.query_deadline(),
        }
    }
}

#[derive(Debug, Default, Clone)]
/// Name servers involved in this resolution, passed upward with the answer.
pub struct NsContext {
    pub names: Vec<Name>,
    pub ips: Vec<std::net::IpAddr>,
}

impl NsContext {
    /// Deduplicated names and addresses from the whole chain.
    fn from_chain(chain: &[ZoneStep]) -> Self {
        let mut names: Vec<Name> = Vec::new();
        let mut ips: Vec<std::net::IpAddr> = Vec::new();
        for step in chain {
            for n in &step.ns_names {
                if !names.iter().any(|x| x.eq_ignore_case(n)) {
                    names.push(n.clone());
                }
            }
            for s in &step.servers {
                let ip = s.ip();
                if !ips.contains(&ip) {
                    ips.push(ip);
                }
            }
        }
        NsContext { names, ips }
    }
}

impl Recursor {
    pub fn resolve(&self, qname: &Name, qtype: RecordType) -> Result<Message, RecurseError> {
        self.resolve_collect(qname, qtype).map(|(m, _)| m)
    }

    /// Unfinished resolutions continue in the background (`complete_in_background`), filling this
    /// recursor's cache so the client's retry needs only the remaining steps.
    pub fn resolve_with_ns_cd(
        self: &Arc<Self>,
        qname: &Name,
        qtype: RecordType,
        cd: bool,
    ) -> Result<(Message, NsContext), RecurseError> {
        let deadline = self.query_deadline();
        let result = self.resolve_once_cd(qname, qtype, cd);
        if unfinished(&result, deadline) {
            self.complete_in_background(qname.clone(), qtype, cd);
        }
        result
    }

    /// Does not continue in the background.
    fn resolve_once_cd(
        &self,
        qname: &Name,
        qtype: RecordType,
        cd: bool,
    ) -> Result<(Message, NsContext), RecurseError> {
        let honor = cd && !self.ignore_cd;
        with_honor_cd(honor, || self.resolve_collect(qname, qtype))
    }

    /// The result is dropped; only the cache is kept. The run takes a thread of its own in an
    /// `Extra` place and is dropped when none is free. A query runs at most once at a time, and a
    /// failed background run is not handed on again.
    pub fn complete_in_background(self: &Arc<Self>, qname: Name, qtype: RecordType, cd: bool) {
        let Some(place) = Extra::try_new() else {
            return;
        };
        let key = (qname.canonical_key(), qtype);
        if !self.background.lock_recover().insert(key.clone()) {
            return;
        }
        let run = BackgroundRun {
            recursor: Arc::clone(self),
            key,
            _place: place,
        };
        let _ = std::thread::Builder::new()
            .name("recurse-complete".into())
            .stack_size(workers::STACK_BYTES)
            .spawn(move || {
                rtrace!(
                    "Finishing an unfinished recursion in the background: name={}, type={:?}",
                    qname.to_ascii_lower(),
                    qtype
                );
                let _ = run.recursor.resolve_once_cd(&qname, qtype, cd);
            });
    }

    pub fn resolve_with_ns(
        &self,
        qname: &Name,
        qtype: RecordType,
    ) -> Result<(Message, NsContext), RecurseError> {
        self.resolve_collect(qname, qtype)
    }

    /// Takes a fresh budget and collects the chain.
    fn resolve_collect(
        &self,
        qname: &Name,
        qtype: RecordType,
    ) -> Result<(Message, NsContext), RecurseError> {
        let (mut out, ns) = self.iterate_to_answer(qname, qtype)?;

        out.header.authoritative = false;
        Ok((out, ns))
    }

    /// Clears AD before deciding it: passing on the upstream's bit would mark an unvalidated
    /// answer as validated.
    fn iterate_to_answer(
        &self,
        qname: &Name,
        qtype: RecordType,
    ) -> Result<(Message, NsContext), RecurseError> {
        if self.roots.is_empty() {
            return Err(RecurseError::NoRoots);
        }
        let mut budget = self.budget();
        rtrace!(
            "Starting recursion: name={}, type={:?}, dnssec={}",
            qname.to_ascii_lower(),
            qtype,
            self.validating()
        );
        let (mut out, status, chain) = self.resolve_inner(qname, qtype, &mut budget, true)?;

        out.header.authentic_data = false;
        match status {
            SecurityStatus::Secure => out.header.authentic_data = true,
            SecurityStatus::Bogus(code) if !self.permissive && !honor_cd_active() => {
                rtrace!(
                    "DNSSEC validation failed; returning SERVFAIL: name={}",
                    qname.to_ascii_lower()
                );
                out = bogus_servfail(&out, code);
            }
            _ => {}
        }
        self.apply_sentinel(qname, qtype, &mut out);
        out.header.response = true;
        out.header.recursion_available = true;
        Ok((out, NsContext::from_chain(&chain)))
    }

    /// Follows `qname` through its aliases to the answer or the denial at the end, and returns that
    /// with its DNSSEC status and the chain of the zone `qname` lies in. Each alias and the end are
    /// validated in their own zones, and a secure end keeps in the authority section only the
    /// proofs that validated. With `validate` false it neither collects DS nor validates and
    /// returns Insecure; only name server address lookups, whose result decides nothing, turn it
    /// off.
    pub(crate) fn resolve_inner(
        &self,
        qname: &Name,
        qtype: RecordType,
        budget: &mut Budget,
        validate: bool,
    ) -> Result<(Message, SecurityStatus, Vec<ZoneStep>), RecurseError> {
        let validate = validate && self.validating();
        let check =
            |owner: &Name, rtype, terminal, resp: &Message, chain: &[ZoneStep], deadline| {
                if validate {
                    self.validate_terminal(owner, rtype, terminal, resp, chain, deadline)
                } else {
                    (SecurityStatus::Insecure, Validated::default())
                }
            };
        let mut status = SecurityStatus::Secure;
        let (mut answers, mut proofs) = (Vec::new(), Vec::new());
        let (mut cnames, mut dnames) = (0, 0);
        let mut first: Option<(Vec<Question>, Vec<ZoneStep>)> = None;
        let mut name = qname.clone();
        loop {
            let (mut resp, chain) = self.iterate(&name, qtype, budget, validate)?;
            let hop = alias_hop(&resp, &name, qtype);
            rtrace!(
                "Finished recursion: name={}, rcode={}, answers={}, alias_target={:?}, delegation_steps={}",
                name.to_ascii_lower(),
                resp.header.rcode,
                resp.answers.len(),
                hop.as_ref().map(|hop| hop.target.to_ascii_lower()),
                chain.len()
            );
            let Some(hop) = hop else {
                let terminal = Terminal::of(&resp, &name, qtype);
                let (end, validated) =
                    check(&name, qtype, terminal, &resp, &chain, budget.deadline);
                rtrace!(
                    "DNSSEC validation: name={}, end={terminal:?}, status={end:?}",
                    name.to_ascii_lower()
                );
                if end == SecurityStatus::Secure {
                    resp.answers = validated.answers;
                    resp.authorities = validated.authorities;
                }
                let zone = chain.last().map(|step| &step.zone);
                sanitize_terminal_response(&mut resp, &name, qtype, terminal, zone);
                answers.append(&mut resp.answers);
                resp.answers = answers;
                proofs.append(&mut resp.authorities);
                resp.authorities = proofs;
                let (questions, chain) = first.unwrap_or((resp.questions, chain));
                resp.questions = questions;
                return Ok((resp, status.combine(end), chain));
            };
            if hop.atype == RecordType::DNAME {
                dnames += 1;
            } else {
                cnames += 1;
            }
            if cnames > self.max_cnames {
                return Err(RecurseError::TooManyCnames);
            }
            if dnames > self.max_dnames {
                return Err(RecurseError::TooManyDnames);
            }
            let (link, validated) = check(
                &hop.owner,
                hop.atype,
                Terminal::Answer,
                &resp,
                &chain,
                budget.deadline,
            );
            status = status.combine(link);
            answers.extend(hop.records);
            proofs.extend(validated.authorities);
            if qtype == RecordType::CNAME {
                // The CNAME the DNAME stands for answers the question, so its target is not asked.
                resp.header.rcode = ResponseCode::NoError.0;
                resp.answers = answers;
                resp.authorities = proofs;
                return Ok((resp, status, chain));
            }
            first.get_or_insert((resp.questions, chain));
            name = hop.target;
        }
    }
}

#[cfg(test)]
#[path = "../tests/unit/resolve.rs"]
mod tests;
