use std::net::SocketAddr;

use onetdns_proto::{DnsClass, Message, Name, RecordType, ResponseCode};

use crate::keys::{DsEvidence, ValidatedKeyEntry};
use crate::nameservers::NsLookups;
use crate::response::{
    answer_zone_cut, hidden_zone_cut, is_authoritative_negative, is_closer, is_dname_yxdomain,
    is_relevant_positive, is_terminal_response, is_within, referral_servers, referral_zone,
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

fn names_bytes(names: &Vec<Name>) -> usize {
    let text = names.iter().map(Name::heap_bytes);
    names.capacity() * std::mem::size_of::<Name>() + text.sum::<usize>()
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

#[derive(Clone)]
pub(crate) struct ZoneStep {
    pub(crate) zone: Name,
    pub(crate) servers: Vec<SocketAddr>,

    pub(crate) ns_names: Vec<Name>,
    pub(crate) ds: DsEvidence,
    pub(crate) start_trust: Option<ValidatedKeyEntry>,
}

impl ZoneStep {
    pub(crate) fn footprint(&self) -> usize {
        std::mem::size_of::<Self>()
            + self.zone.heap_bytes()
            + self.servers.capacity() * std::mem::size_of::<SocketAddr>()
            + names_bytes(&self.ns_names)
            + self.ds.footprint()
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
    #[expect(clippy::too_many_lines)]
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
                    return self.follow_cut(walk, pending);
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
            if !is_authoritative_negative(&resp, &plan.mname, walk.zone()) {
                rtrace!(
                    "Rejected an NXDOMAIN that is unrelated to the current zone or not authoritative: zone={}",
                    walk.zone().to_ascii_lower()
                );
                return StepOutcome::Failed(RecurseError::NoReachableNs);
            }
            if plan.is_final {
                return StepOutcome::Done(resp);
            }

            if self.qname_min_strict {
                return StepOutcome::Done(resp);
            }
            rtrace!(
                "Got NXDOMAIN during QNAME minimization; querying the full name: name={}",
                plan.mname.to_ascii_lower()
            );
            walk.minimize = false;
            return StepOutcome::Continue;
        }

        if let Some(ns_names) = answer_zone_cut(&resp, plan, walk.zone()) {
            rtrace!(
                "Found a zone cut in an authoritative NS answer: zone={}",
                plan.mname.to_ascii_lower()
            );
            let (mut addrs, missing, address_ttl) = self.glue_addrs(&resp, &ns_names, walk.zone());
            if addrs.is_empty() && missing.iter().all(|name| is_within(name, &plan.mname)) {
                addrs = walk.servers().to_vec();
            }
            let pending = PendingReferral {
                ns_ttl: min_ns_ttl(&resp, &plan.mname),
                zone: plan.mname.clone(),
                ns_names,
                addrs,
                address_ttl,
                ds: DsEvidence::default(),
                lookups: NsLookups::of(missing),
                answer: None,
            };
            return self.follow_cut(walk, pending);
        }

        let referred = referral_zone(&resp, &walk.qname);
        rtrace!(
            "Checked delegation: zone={:?}, closer_than_current={}",
            referred.map(Name::to_ascii_lower),
            referred.is_some_and(|zone| is_closer(zone, walk.zone()))
        );
        match referred {
            Some(nz) if is_closer(nz, walk.zone()) => {
                let ns_names = referral_servers(&resp, nz);
                let (addrs, missing, address_ttl) = self.glue_addrs(&resp, &ns_names, walk.zone());
                let ds = walk
                    .collect_ds
                    .then(|| DsEvidence::of(&resp.authorities, nz));
                let pending = PendingReferral {
                    ns_ttl: min_ns_ttl(&resp, nz),
                    zone: nz.clone(),
                    ns_names,
                    addrs,
                    address_ttl,
                    ds: ds.unwrap_or_default(),
                    lookups: NsLookups::of(missing),
                    answer: None,
                };
                self.descend(walk, pending)
            }
            rejected_referral => {
                if plan.is_final {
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
                    return StepOutcome::Failed(RecurseError::NoReachableNs);
                }
                if self.harden_referral_path
                    && (rejected_referral.is_some() || !resp.header.authoritative)
                {
                    rtrace!("Found no safe delegation path; treating as unreachable nameservers");
                    return StepOutcome::Failed(RecurseError::NoReachableNs);
                }
                rtrace!(
                    "No usable delegation; reducing QNAME minimization depth: depth={}",
                    plan.target
                );
                walk.depth = plan.target;
                StepOutcome::Continue
            }
        }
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

#[cfg(test)]
#[path = "../tests/unit/walk.rs"]
mod tests;
