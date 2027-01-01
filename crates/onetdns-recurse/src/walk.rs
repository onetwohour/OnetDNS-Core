use std::net::SocketAddr;

use onetdns_proto::{DnsClass, Message, Name, RData, RecordType, ResponseCode};

use crate::chain::{names_bytes, ZoneStep};
use crate::keys::{DsEvidence, ValidatedKeyEntry};
use crate::nameservers::{Glue, NsLookups};
use crate::response::{
    hidden_zone_cut, is_authoritative_negative, is_closer, is_dname_yxdomain, is_relevant_positive,
    is_terminal_response, is_within, referral_servers, referral_zone,
    strip_out_of_bailiwick_dnames,
};
use crate::trace::rtrace;
use crate::{RecurseError, Recursor, MAX_TOTAL_QUERIES};

pub(crate) struct Walk {
    pub(crate) qname: Name,
    pub(crate) qtype: RecordType,

    depth: usize,

    minimize: bool,

    pub(crate) chain: Vec<ZoneStep>,

    failed: usize,

    pub(crate) lookups: NsLookups,

    collect_ds: bool,

    pub(crate) keys_seen: usize,

    kept: usize,
}

pub(crate) struct NextQuery {
    pub(crate) target: usize,
    pub(crate) is_final: bool,
    pub(crate) mname: Name,
    pub(crate) mtype: RecordType,
}

impl NextQuery {
    pub(crate) fn ds(zone: &Name) -> Self {
        Self {
            target: zone.num_labels(),
            is_final: true,
            mname: zone.clone(),
            mtype: RecordType::DS,
        }
    }
}

pub(crate) struct PendingReferral {
    pub(crate) zone: Name,
    ns_ttl: Option<u32>,
    ns_names: Vec<Name>,

    pub(crate) addrs: Vec<SocketAddr>,
    pub(crate) address_ttl: Option<u32>,
    pub(crate) ds: DsEvidence,
    pub(crate) lookups: NsLookups,
    answer: Option<Message>,
}

impl PendingReferral {
    fn new(resp: &Message, zone: &Name, ns_names: Vec<Name>, glue: Glue) -> Self {
        Self {
            zone: zone.clone(),
            ns_ttl: min_ns_ttl(resp, zone),
            ns_names,
            addrs: glue.addrs,
            address_ttl: glue.ttl,
            ds: DsEvidence::default(),
            lookups: NsLookups::of(glue.missing),
            answer: None,
        }
    }

    pub(crate) fn footprint(&self) -> usize {
        std::mem::size_of::<Self>()
            + self.zone.heap_bytes()
            + names_bytes(&self.ns_names)
            + self.addrs.capacity() * std::mem::size_of::<SocketAddr>()
            + self.ds.footprint()
            + self.lookups.footprint()
            + self.answer.as_ref().map_or(0, Message::footprint)
    }
}

pub(crate) enum StepOutcome {
    Done(Message),

    Continue,

    Answered(Message),

    NeedAddress(Box<PendingReferral>),

    NeedDs(Box<PendingReferral>),

    Failed(RecurseError),
}

pub(crate) struct WalkStart {
    pub(crate) zone: Name,
    pub(crate) servers: Vec<SocketAddr>,
    pub(crate) trust: Option<ValidatedKeyEntry>,
}

impl WalkStart {
    pub(crate) fn root(servers: Vec<SocketAddr>) -> Self {
        Self {
            zone: Name::root(),
            servers,
            trust: None,
        }
    }

    pub(crate) fn at(step: &ZoneStep) -> Self {
        Self {
            zone: step.zone.clone(),
            servers: step.servers.clone(),
            trust: None,
        }
    }
}

impl Walk {
    pub(crate) fn start(qname: Name, qtype: RecordType, start: WalkStart, validate: bool) -> Self {
        let WalkStart {
            zone,
            servers,
            trust,
        } = start;
        let insecure = trust.as_ref().is_some_and(ValidatedKeyEntry::is_insecure);
        let depth = zone.num_labels();
        let step = ZoneStep {
            zone,
            servers,
            ns_names: vec![],
            ds: DsEvidence::default(),
            start_trust: trust,
        };
        Self {
            kept: step.footprint(),
            chain: vec![step],
            qname,
            qtype,
            depth,
            minimize: true,
            failed: 0,
            lookups: NsLookups::default(),
            collect_ds: validate && !insecure,
            keys_seen: 0,
        }
    }

    pub(crate) fn footprint(&self) -> usize {
        self.kept + self.lookups.footprint()
    }

    pub(crate) fn step(&self) -> &ZoneStep {
        self.chain.last().expect("a walk is always at a zone")
    }

    pub(crate) fn zone(&self) -> &Name {
        &self.step().zone
    }

    pub(crate) fn servers(&self) -> &[SocketAddr] {
        &self.step().servers[self.failed..]
    }

    pub(crate) fn add_servers(&mut self, found: &[SocketAddr]) {
        if let Some(step) = self.chain.last_mut() {
            self.failed = step.servers.len();
            step.servers.extend(found);
            self.kept += std::mem::size_of_val(found);
        }
    }

    /// One more label each time, or every server on the path would learn the full name.
    pub(crate) fn next_query(&self) -> NextQuery {
        let total = self.qname.num_labels();
        let target = if self.minimize {
            (self.depth + 1).min(total)
        } else {
            total
        };
        let is_final = target >= total;
        NextQuery {
            target,
            is_final,
            mname: self.qname.suffix(target),
            mtype: if is_final { self.qtype } else { RecordType::NS },
        }
    }
}

impl Recursor {
    /// A zone whose keys are not established cannot be a start: nothing above it is checked.
    pub(crate) fn cached_walk_start(
        &self,
        qname: &Name,
        qtype: RecordType,
        validate: bool,
    ) -> Option<WalkStart> {
        let deepest = qname
            .num_labels()
            .saturating_sub(usize::from(qtype == RecordType::DS));
        let anchors = validate.then(|| self.trust_anchors.load());
        let mut key = [0; 255];
        (1..=deepest).rev().find_map(|labels| {
            let key = qname.canonical_suffix_key_into(labels, &mut key)?;
            let trust = match &anchors {
                Some(anchors) => Some(self.zone_trust(key, anchors.as_arc())?),
                None => None,
            };
            Some(WalkStart {
                servers: self.cached_delegation(key)?,
                zone: qname.suffix(labels),
                trust,
            })
        })
    }

    /// Bailiwick: a referral must lead closer to the name, or any server could lead elsewhere.
    pub(crate) fn advance(
        &self,
        walk: &mut Walk,
        mut resp: Message,
        plan: &NextQuery,
    ) -> StepOutcome {
        rtrace!(
            "Got recursive response: name={}, type={:?}, final_step={}, rcode={}, answers={}, authority={}, additional={}, nameservers={}, zone={}",
            plan.mname.to_ascii_lower(),
            plan.mtype,
            plan.is_final,
            resp.header.rcode,
            resp.answers.len(),
            resp.authorities.len(),
            resp.additionals.len(),
            walk.servers().len(),
            walk.zone().to_ascii_lower()
        );

        if plan.is_final {
            strip_out_of_bailiwick_dnames(&mut resp, walk.zone());
            let positive = is_relevant_positive(&resp, &walk.qname, walk.qtype);
            // An unvalidated positive answer is complete as it is.
            if walk.collect_ds || !positive {
                if let Some(apex) = hidden_zone_cut(&resp, &walk.qname, walk.zone()) {
                    rtrace!(
                        "Found a zone cut in a final answer: zone={}",
                        apex.to_ascii_lower()
                    );
                    return self.follow_hidden_cut(walk, resp, apex);
                }
            }
            if positive {
                rtrace!("Got final response: name={}", walk.qname.to_ascii_lower());
                return StepOutcome::Done(resp);
            }
        }

        if is_dname_yxdomain(&resp, &walk.qname) {
            return StepOutcome::Done(resp);
        }

        if resp.header.rcode == ResponseCode::NXDomain.0 {
            return self.take_nxdomain(walk, resp, plan);
        }
        if let Some(ns_names) = answer_zone_cut(&resp, plan, walk.zone()) {
            return self.follow_answered_cut(walk, &resp, &plan.mname, ns_names);
        }

        let referred = referral_zone(&resp, &walk.qname);
        if let Some(zone) = referred.filter(|zone| is_closer(zone, walk.zone())) {
            let ns_names = referral_servers(&resp, zone);
            let glue = self.glue_addrs(&resp, &ns_names, walk.zone());
            let mut pending = PendingReferral::new(&resp, zone, ns_names, glue);
            if walk.collect_ds {
                pending.ds = DsEvidence::of(&resp.authorities, zone);
            }
            return self.descend(walk, pending);
        }
        stay_in_zone(walk, resp, plan)
    }

    fn follow_hidden_cut(&self, walk: &mut Walk, resp: Message, apex: Name) -> StepOutcome {
        let pending = PendingReferral {
            ns_ttl: min_ns_ttl(&resp, &apex),
            zone: apex,
            ns_names: walk.step().ns_names.clone(),
            addrs: walk.servers().to_vec(),
            address_ttl: None,
            ds: DsEvidence::default(),
            lookups: walk.lookups.clone(),
            answer: Some(resp),
        };
        walk.minimize = false;
        self.follow_cut(walk, pending)
    }

    fn take_nxdomain(&self, walk: &mut Walk, resp: Message, plan: &NextQuery) -> StepOutcome {
        if !plan.is_final && !self.qname_min_strict {
            rtrace!(
                "Got NXDOMAIN during QNAME minimization; querying the full name: name={}",
                plan.mname.to_ascii_lower()
            );
            walk.minimize = false;
            return StepOutcome::Continue;
        }
        if is_authoritative_negative(&resp, &plan.mname, walk.zone()) {
            return StepOutcome::Done(resp);
        }
        rtrace!(
            "Rejected an NXDOMAIN that is unrelated to the current zone or not authoritative: zone={}",
            walk.zone().to_ascii_lower()
        );
        StepOutcome::Failed(RecurseError::NoReachableNs)
    }

    fn follow_answered_cut(
        &self,
        walk: &mut Walk,
        resp: &Message,
        apex: &Name,
        ns_names: Vec<Name>,
    ) -> StepOutcome {
        rtrace!(
            "Found a zone cut in an authoritative NS answer: zone={}",
            apex.to_ascii_lower()
        );
        let mut glue = self.glue_addrs(resp, &ns_names, walk.zone());
        if glue.addrs.is_empty() && glue.missing.iter().all(|name| is_within(name, apex)) {
            glue.addrs = walk.servers().to_vec();
        }
        self.follow_cut(walk, PendingReferral::new(resp, apex, ns_names, glue))
    }

    /// An answer carries no DS as a referral does, and without it a signed zone is Insecure.
    fn follow_cut(&self, walk: &mut Walk, pending: PendingReferral) -> StepOutcome {
        if walk.collect_ds {
            StepOutcome::NeedDs(Box::new(pending))
        } else {
            self.descend(walk, pending)
        }
    }

    /// At the first address: resolving every name first would exhaust the budget.
    pub(crate) fn descend(&self, walk: &mut Walk, pending: PendingReferral) -> StepOutcome {
        rtrace!(
            "Following a delegation: have_address={}, need_address={}",
            pending.addrs.len(),
            pending.lookups.left(self)
        );
        if pending.addrs.is_empty() && pending.lookups.left(self) > 0 {
            return StepOutcome::NeedAddress(Box::new(pending));
        }
        self.finish_referral(walk, pending)
    }

    pub(crate) fn finish_referral(&self, walk: &mut Walk, pending: PendingReferral) -> StepOutcome {
        let PendingReferral {
            zone: nz,
            ns_ttl,
            ns_names,
            mut addrs,
            address_ttl,
            ds,
            lookups,
            answer,
        } = pending;
        addrs.sort_unstable();
        addrs.dedup();
        addrs.truncate(MAX_TOTAL_QUERIES);
        if addrs.is_empty() {
            rtrace!("  no reachable nameserver for {}", nz.to_ascii_lower());
            return StepOutcome::Failed(RecurseError::NoReachableNs);
        }
        rtrace!(
            "  following delegation {} ({} nameserver addresses)",
            nz.to_ascii_lower(),
            addrs.len()
        );
        if let Some(ttl) = ns_ttl {
            self.deleg_store(&nz, &addrs, address_ttl.map_or(ttl, |a| a.min(ttl)));
        }

        let step = ZoneStep {
            zone: nz,
            servers: addrs,
            ns_names,
            ds,
            start_trust: None,
        };
        walk.collect_ds &= step.ds.is_supported;
        walk.depth = step.zone.num_labels();
        walk.kept += step.footprint();
        walk.chain.push(step);
        walk.failed = 0;
        walk.lookups = lookups;
        answer.map_or(StepOutcome::Continue, StepOutcome::Answered)
    }
}

fn min_ns_ttl(resp: &Message, zone: &Name) -> Option<u32> {
    resp.authorities
        .iter()
        .chain(&resp.answers)
        .filter(|r| {
            r.class == DnsClass::IN && r.rtype == RecordType::NS && r.name.eq_ignore_case(zone)
        })
        .map(|r| r.ttl)
        .min()
}

fn stay_in_zone(walk: &mut Walk, resp: Message, plan: &NextQuery) -> StepOutcome {
    if !plan.is_final {
        rtrace!(
            "No usable delegation; reducing QNAME minimization depth: depth={}",
            plan.target
        );
        walk.depth = plan.target;
        return StepOutcome::Continue;
    }
    if is_terminal_response(&resp, &walk.qname, walk.zone()) {
        rtrace!(
            "Got a final response with no answers: name={}",
            walk.qname.to_ascii_lower()
        );
        return StepOutcome::Done(resp);
    }
    rtrace!(
        "Final response is unusable; treating as unreachable nameservers: name={}",
        walk.qname.to_ascii_lower()
    );
    StepOutcome::Failed(RecurseError::NoReachableNs)
}

/// RFC 9156: a server of both parent and child answers from the child, which is a cut too.
fn answer_zone_cut(resp: &Message, plan: &NextQuery, zone: &Name) -> Option<Vec<Name>> {
    if plan.is_final
        || plan.mtype != RecordType::NS
        || resp.header.rcode != ResponseCode::NoError.0
        || !resp.header.authoritative
        || !is_closer(&plan.mname, zone)
    {
        return None;
    }
    let ns: Vec<Name> = resp
        .answers
        .iter()
        .filter_map(|record| match &record.rdata {
            RData::Ns(target)
                if record.class == DnsClass::IN && record.name.eq_ignore_case(&plan.mname) =>
            {
                Some(target.clone())
            }
            _ => None,
        })
        .collect();
    (!ns.is_empty()).then_some(ns)
}

#[cfg(test)]
#[path = "../tests/unit/walk.rs"]
mod tests;
