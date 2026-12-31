use std::net::SocketAddr;

use onetdns_proto::{DnsClass, Message, Name, Record, RecordType, ResponseCode};

use crate::keys::{extract_ds, ValidatedKeyEntry};
use crate::nameservers::NsLookups;
use crate::response::{
    answer_zone_cut, extract_referral, hidden_zone_cut, is_authoritative_negative, is_closer,
    is_dname_yxdomain, is_relevant_positive, is_terminal_response, is_within,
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
    resp: Message,
    ns_names: Vec<Name>,

    pub(crate) addrs: Vec<SocketAddr>,
    pub(crate) address_ttl: Option<u32>,
    /// An answer carries no DS as a referral does, and without it a signed zone is Insecure.
    pub(crate) ds_evidence: Option<Vec<Record>>,
    pub(crate) lookups: NsLookups,
}

pub(crate) enum StepOutcome {
    Done(Message),

    Continue,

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
        let chain = vec![ZoneStep {
            zone,
            servers,
            ns_names: vec![],
            ds_records: vec![],
            ds_rrsigs: vec![],
            ds_nsec_records: vec![],
            ds_nsec3_records: vec![],
            ds_denial_rrsigs: vec![],
            ds: vec![],
            start_trust: trust,
        }];
        Self {
            qname,
            qtype,
            depth,
            minimize: true,
            chain,
            failed: 0,
            lookups: NsLookups::default(),
            collect_ds: validate && !insecure,
            keys_seen: 0,
        }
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

pub(crate) struct ZoneStep {
    pub(crate) zone: Name,
    pub(crate) servers: Vec<SocketAddr>,

    pub(crate) ns_names: Vec<Name>,
    pub(crate) ds_records: Vec<Record>,
    pub(crate) ds_rrsigs: Vec<onetdns_dnssec::Rrsig>,
    pub(crate) ds_nsec_records: Vec<Record>,
    pub(crate) ds_nsec3_records: Vec<Record>,
    pub(crate) ds_denial_rrsigs: Vec<Record>,
    pub(crate) ds: Vec<onetdns_dnssec::Ds>,
    pub(crate) start_trust: Option<ValidatedKeyEntry>,
}

impl ZoneStep {
    pub(crate) fn has_supported_ds(&self) -> bool {
        !self.ds_records.is_empty() && self.ds.iter().any(onetdns_dnssec::ds_is_supported)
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
        let (zone, servers) = self.deepest_cached_delegation(qname, qtype)?;
        let trust = if validate {
            let mut key = [0u8; 255];
            Some(self.validated_key_entry(
                zone.canonical_key_into(&mut key)?,
                self.trust_anchors.load().as_arc(),
            )?)
        } else {
            None
        };
        Some(WalkStart {
            zone,
            servers,
            trust,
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
                        zone: apex,
                        resp,
                        ns_names: walk.step().ns_names.clone(),
                        addrs: walk.servers().to_vec(),
                        address_ttl: None,
                        ds_evidence: None,
                        lookups: walk.lookups.clone(),
                    };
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
            let (addrs, missing, address_ttl) = self.glue_addrs(&resp, &ns_names, walk.zone());
            let pending = PendingReferral {
                zone: plan.mname.clone(),
                resp,
                ns_names,
                addrs,
                address_ttl,
                ds_evidence: None,
                lookups: NsLookups::of(missing),
            };
            return self.follow_cut(walk, pending);
        }

        let (referral_zone, ns_names) = extract_referral(&resp, &walk.qname);
        rtrace!(
            "Checked delegation: zone={:?}, ns_names={}, closer_than_current={}, contains_qname={}",
            referral_zone.as_ref().map(|z| z.to_ascii_lower()),
            ns_names.len(),
            referral_zone
                .as_ref()
                .map(|nz| is_closer(nz, walk.zone()))
                .unwrap_or(false),
            referral_zone
                .as_ref()
                .map(|nz| is_within(&walk.qname, nz))
                .unwrap_or(false)
        );
        match referral_zone {
            Some(nz) if is_closer(&nz, walk.zone()) && is_within(&walk.qname, &nz) => {
                let (addrs, missing, address_ttl) = self.glue_addrs(&resp, &ns_names, walk.zone());
                let pending = PendingReferral {
                    zone: nz,
                    resp,
                    ns_names,
                    addrs,
                    address_ttl,
                    ds_evidence: None,
                    lookups: NsLookups::of(missing),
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
        // The chain holds the start and one step for each delegation followed.
        if walk.chain.len() > self.max_referrals {
            rtrace!(
                "Delegation limit exceeded: name={}",
                walk.qname.to_ascii_lower()
            );
            return StepOutcome::Failed(RecurseError::TooManyReferrals);
        }
        let PendingReferral {
            zone: nz,
            resp,
            ns_names,
            mut addrs,
            address_ttl,
            ds_evidence,
            lookups,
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
        if let Some(ttl) = min_ns_ttl(&resp, &nz) {
            self.deleg_store(&nz, &addrs, address_ttl.map_or(ttl, |a| a.min(ttl)));
        }

        let (ds_records, ds_rrsigs, ds_nsec_records, ds_nsec3_records, ds_denial_rrsigs, ds) =
            if walk.collect_ds {
                extract_ds(ds_evidence.as_deref().unwrap_or(&resp.authorities), &nz)
            } else {
                (vec![], vec![], vec![], vec![], vec![], vec![])
            };
        let step = ZoneStep {
            zone: nz,
            servers: addrs,
            ns_names,
            ds_records,
            ds_rrsigs,
            ds_nsec_records,
            ds_nsec3_records,
            ds_denial_rrsigs,
            ds,
            start_trust: None,
        };
        walk.collect_ds &= step.has_supported_ds();
        walk.depth = step.zone.num_labels();
        walk.chain.push(step);
        walk.failed = 0;
        walk.lookups = lookups;
        StepOutcome::Continue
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
