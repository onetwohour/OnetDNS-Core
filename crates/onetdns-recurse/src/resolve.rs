//! Entry points, the per-query budget, and finishing an abandoned walk in the background.

use std::time::Instant;

use onetdns_core::MutexExt;
use onetdns_proto::{DnsClass, Message, Name, RData, RecordType, ResponseCode};

use crate::alias::{alias_hop, alias_rrset_records, cname_target, dname_rewrite, AliasHop};
use crate::response::{has_direct_qtype_answer, is_dname_yxdomain, sanitize_terminal_response};
use crate::trace::rtrace;
use crate::validate::{bogus_servfail, SecurityStatus};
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

/// More unfinished queries than this means the authorities' network is jammed; more threads would
/// spend queries without filling the cache.
const MAX_BACKGROUND_COMPLETIONS: usize = 16;

/// No server answered, or the resolution hit its deadline; past the deadline the keys for
/// validation may be missing, which can also end in SERVFAIL.
fn unfinished(result: &Result<(Message, NsContext), RecurseError>, deadline: Instant) -> bool {
    match result {
        Err(RecurseError::NoResponse) => true,
        Err(_) => Instant::now() >= deadline,
        Ok((message, _)) => {
            message.header.rcode == ResponseCode::ServFail.0 && Instant::now() >= deadline
        }
    }
}

/// Total outgoing queries one client query may cause: an absolute counter against delegation
/// chasing and NS address resolution feeding each other (NXNSAttack), like BIND's
/// max-recursion-queries. The normal worst case is about half of it. Unlike `ns_resolves` it is
/// never refunded, or it would stop being a limit.
pub(crate) const MAX_TOTAL_QUERIES: usize = 256;

/// Resources one client query may use, passed as `&mut` into nested resolutions such as glueless
/// NS lookups so the whole tree shares it; a fresh one per level would void the limits. `queries`
/// only decreases.
pub(crate) struct Budget {
    /// One per NS name resolved. Refunded when an attempt from a cached delegation fails, to avoid
    /// a false SERVFAIL, so it is not an absolute limit; `queries` is.
    pub(crate) ns_resolves: usize,
    /// Never refunded.
    pub(crate) queries: usize,
    /// Shared by nested resolutions.
    pub(crate) deadline: Instant,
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
        self: &std::sync::Arc<Self>,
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

    /// The result is dropped; only the cache is kept. A query runs at most once at a time, at most
    /// `MAX_BACKGROUND_COMPLETIONS` run together, and a failed background run is not handed on
    /// again.
    pub fn complete_in_background(
        self: &std::sync::Arc<Self>,
        qname: Name,
        qtype: RecordType,
        cd: bool,
    ) {
        let key = (qname.canonical_key(), qtype);
        {
            let mut running = self.background.lock_recover();
            if running.len() >= MAX_BACKGROUND_COMPLETIONS || !running.insert(key.clone()) {
                return;
            }
        }
        let this = std::sync::Arc::clone(self);
        let task_key = key.clone();
        let spawned = std::thread::Builder::new()
            .name("recurse-complete".into())
            .spawn(move || {
                rtrace!(
                    "Finishing an unfinished recursion in the background: name={}, type={:?}",
                    qname.to_ascii_lower(),
                    qtype
                );
                let _ = this.resolve_once_cd(&qname, qtype, cd);
                this.background.lock_recover().remove(&task_key);
            });
        if spawned.is_err() {
            self.background.lock_recover().remove(&key);
        }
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

    /// Ends in one of three cases: a DNAME result exceeding the name length, no alias, or an alias
    /// to follow; each validates and cleans up differently. The AD bit must be cleared before
    /// anything goes out: passing on the upstream's bit would mark an unvalidated answer as
    /// validated.
    fn iterate_to_answer(
        &self,
        qname: &Name,
        qtype: RecordType,
    ) -> Result<(Message, NsContext), RecurseError> {
        if self.roots.is_empty() {
            return Err(RecurseError::NoRoots);
        }
        let mut budget = Budget {
            ns_resolves: self.max_ns_resolves,
            queries: MAX_TOTAL_QUERIES,
            deadline: self.query_deadline(),
        };
        rtrace!(
            "Starting recursion: name={}, type={:?}, dnssec={}",
            qname.to_ascii_lower(),
            qtype,
            self.validating()
        );
        let (resp, chain) = self.iterate(qname, qtype, &mut budget, self.validating())?;

        let ns = NsContext::from_chain(&chain);

        if is_dname_yxdomain(&resp, qname) {
            let mut out = resp;
            out.header.authentic_data = false;
            out.answers.retain(|record| {
                record.class == DnsClass::IN
                    && (matches!(record.rdata, RData::Dname(_))
                        || onetdns_dnssec::Rrsig::from_record(record)
                            .is_some_and(|sig| sig.type_covered == RecordType::DNAME.0))
            });
            out.authorities.clear();
            out.additionals.clear();
            out.header.response = true;
            out.header.recursion_available = true;
            return Ok((out, ns));
        }

        let alias = alias_hop(&resp, qname, qtype);
        rtrace!(
            "Finished recursion: rcode={}, answers={}, cname_response={}, cname_target={:?}, delegation_steps={}",
            resp.header.rcode,
            resp.answers.len(),
            alias.is_some(),
            alias.as_ref().map(|hop| hop.target.to_ascii_lower()),
            chain.len()
        );

        if alias.is_none() {
            let mut out = resp;

            out.header.authentic_data = false;
            let positive = out.header.rcode == ResponseCode::NoError.0
                && has_direct_qtype_answer(&out, qname, qtype);
            if self.validating() {
                if positive {
                    let status =
                        self.validate_answer_status(qname, qtype, &out, &chain, budget.deadline);
                    rtrace!(
                        "DNSSEC response validation: name={}, status={:?}",
                        qname.to_ascii_lower(),
                        status
                    );
                    match status {
                        SecurityStatus::Secure => out.header.authentic_data = true,

                        SecurityStatus::Bogus(code) if !self.permissive && !honor_cd_active() => {
                            rtrace!(
                                "DNSSEC validation failed; returning SERVFAIL: name={}",
                                qname.to_ascii_lower()
                            );
                            out = bogus_servfail(&out, code)
                        }

                        _ => {}
                    }
                } else {
                    let (status, proof) =
                        self.validate_denial_status(qname, qtype, &out, &chain, budget.deadline);
                    if !proof.is_empty() {
                        out.authorities = proof;
                    }
                    rtrace!(
                        "DNSSEC denial proof validation: name={}, status={:?}",
                        qname.to_ascii_lower(),
                        status
                    );
                    match status {
                        SecurityStatus::Secure => out.header.authentic_data = true,

                        SecurityStatus::Bogus(code) if !self.permissive && !honor_cd_active() => {
                            rtrace!(
                                "DNSSEC denial proof failed; returning SERVFAIL: name={}",
                                qname.to_ascii_lower()
                            );
                            out = bogus_servfail(&out, code)
                        }

                        _ => {}
                    }
                }
            }
            sanitize_terminal_response(
                &mut out,
                qname,
                qtype,
                positive,
                chain.last().map(|step| &step.zone),
            );
            self.apply_sentinel(qname, qtype, &mut out);
            out.header.response = true;
            out.header.recursion_available = true;
            return Ok((out, ns));
        }

        let AliasHop {
            target,
            owner: alias_owner,
            atype: alias_type,
            records: mut merged,
        } = alias.expect("Returned in the alias.is_none() branch");
        let (cname_depth, dname_depth) = if alias_type == RecordType::DNAME {
            (0, 1)
        } else {
            (1, 0)
        };
        let alias_status = if self.validating() {
            self.validate_answer_status(&alias_owner, alias_type, &resp, &chain, budget.deadline)
        } else {
            SecurityStatus::Insecure
        };
        let (mut tail, tail_status) =
            self.resolve_inner(&target, qtype, cname_depth, dname_depth, &mut budget, true)?;
        merged.append(&mut tail.answers);
        tail.answers = merged;
        tail.questions = resp.questions.clone();

        let mut out = tail;

        out.header.authentic_data = false;
        let status = alias_status.combine(tail_status);
        if self.validating() {
            match status {
                SecurityStatus::Secure => out.header.authentic_data = true,
                SecurityStatus::Bogus(code) if !self.permissive && !honor_cd_active() => {
                    out = bogus_servfail(&out, code)
                }
                _ => {}
            }
        }
        out.header.response = true;
        out.header.recursion_available = true;
        Ok((out, ns))
    }

    /// Inherits the chain depth so the budget carries on; restarting the count would void the limit
    /// for aliases that chain to aliases. With `validate` false it neither collects DS nor
    /// validates and returns Insecure; only name server address lookups, whose result decides
    /// nothing, turn it off.
    pub(crate) fn resolve_inner(
        &self,
        qname: &Name,
        qtype: RecordType,
        cname_depth: usize,
        dname_depth: usize,
        budget: &mut Budget,
        validate: bool,
    ) -> Result<(Message, SecurityStatus), RecurseError> {
        if cname_depth > self.max_cnames {
            return Err(RecurseError::TooManyCnames);
        }
        if dname_depth > self.max_dnames {
            return Err(RecurseError::TooManyDnames);
        }
        let validate = validate && self.validating();
        let (mut resp, chain) = self.iterate(qname, qtype, budget, validate)?;

        if let Some((dname_record, target, synthetic_cname)) = dname_rewrite(&resp, qname) {
            let dname_status = if validate {
                self.validate_answer_status(
                    &dname_record.name,
                    RecordType::DNAME,
                    &resp,
                    &chain,
                    budget.deadline,
                )
            } else {
                SecurityStatus::Insecure
            };
            let (mut tail, tail_status) = self.resolve_inner(
                &target,
                qtype,
                cname_depth,
                dname_depth + 1,
                budget,
                validate,
            )?;
            let mut merged = alias_rrset_records(&resp, &dname_record.name, RecordType::DNAME);
            merged.push(synthetic_cname);
            merged.append(&mut tail.answers);
            tail.answers = merged;
            tail.questions = resp.questions.clone();
            return Ok((tail, dname_status.combine(tail_status)));
        }

        if has_direct_qtype_answer(&resp, qname, qtype) {
            let status = if validate {
                self.validate_answer_status(qname, qtype, &resp, &chain, budget.deadline)
            } else {
                SecurityStatus::Insecure
            };
            sanitize_terminal_response(&mut resp, qname, qtype, true, None);
            return Ok((resp, status));
        }
        if resp.header.rcode == ResponseCode::NXDomain.0 {
            let status = if validate {
                let (status, proof) =
                    self.validate_denial_status(qname, qtype, &resp, &chain, budget.deadline);
                if !proof.is_empty() {
                    resp.authorities = proof;
                }
                status
            } else {
                SecurityStatus::Insecure
            };
            sanitize_terminal_response(
                &mut resp,
                qname,
                qtype,
                false,
                chain.last().map(|step| &step.zone),
            );
            return Ok((resp, status));
        }
        if let Some(target) = cname_target(&resp, qname) {
            let cname_status = if validate {
                self.validate_answer_status(
                    qname,
                    RecordType::CNAME,
                    &resp,
                    &chain,
                    budget.deadline,
                )
            } else {
                SecurityStatus::Insecure
            };
            let (mut tail, tail_status) = self.resolve_inner(
                &target,
                qtype,
                cname_depth + 1,
                dname_depth,
                budget,
                validate,
            )?;
            let mut merged = alias_rrset_records(&resp, qname, RecordType::CNAME);
            merged.append(&mut tail.answers);
            tail.answers = merged;
            tail.questions = resp.questions.clone();
            return Ok((tail, cname_status.combine(tail_status)));
        }

        let status = if validate {
            let (status, proof) =
                self.validate_denial_status(qname, qtype, &resp, &chain, budget.deadline);
            if !proof.is_empty() {
                resp.authorities = proof;
            }
            status
        } else {
            SecurityStatus::Insecure
        };
        sanitize_terminal_response(
            &mut resp,
            qname,
            qtype,
            false,
            chain.last().map(|step| &step.zone),
        );
        Ok((resp, status))
    }
}

#[cfg(test)]
mod tests;
