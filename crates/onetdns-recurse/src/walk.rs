//! The walk down the delegations from the closest known zone cut to the answer.

use std::net::SocketAddr;

use onetdns_proto::{DnsClass, Message, Name, Record, RecordType, ResponseCode};

use crate::exchange::make_query;
use crate::keys::{extract_ds, KeyPrefetch, ValidatedKeyEntry};
use crate::nameservers::MAX_CACHED_NS_ADDRS;
use crate::resolve::Budget;
use crate::response::{
    answer_zone_cut, extract_referral, hidden_zone_cut, is_authoritative_negative, is_closer,
    is_dname_yxdomain, is_relevant_positive, is_terminal_response, is_within,
    response_usable_for_iteration, strip_out_of_bailiwick_dnames,
};
use crate::trace::rtrace;
use crate::ttl::min_optional_ttl;
use crate::{RecurseError, Recursor};

pub(crate) struct IterationState {
    pub(crate) zone: Name,

    pub(crate) servers: Vec<SocketAddr>,

    /// Labels settled so far: how far minimization has got.
    depth: usize,

    /// Turned off, falling back to the full name, when a server rejects minimization.
    minimize: bool,

    /// Steps from the root, the material for the DNSSEC chain.
    pub(crate) chain: Vec<ZoneStep>,

    /// Name servers of the current zone whose addresses are not resolved yet. Resolution stops once
    /// one address is usable; more are resolved one at a time only when those all fail to answer.
    pub(crate) unresolved_ns: Vec<Name>,
}

pub(crate) struct NextQuery {
    pub(crate) target: usize,
    pub(crate) is_final: bool,
    /// Only a suffix while minimizing.
    pub(crate) mname: Name,
    /// NS while minimizing.
    pub(crate) mtype: RecordType,
}

pub(crate) struct IterationContext<'a> {
    pub(crate) qname: &'a Name,
    pub(crate) qtype: RecordType,
    pub(crate) total: usize,
    /// Always true: clients asking with DO=1 need signatures even when this server does not
    /// validate, and a validating stub behind it would get nothing to check otherwise. Signatures
    /// are kept and stripped on the way to clients without DO.
    pub(crate) do_bit: bool,
    /// Only for building the chain of trust; without validation the per-delegation copies are
    /// skipped.
    pub(crate) collect_ds: bool,
}

/// A referral paused on a glueless delegation until the name server addresses are resolved.
pub(crate) struct PendingReferral {
    zone: Name,
    resp: Message,
    ns_names: Vec<Name>,

    pub(crate) addrs: Vec<SocketAddr>,
    /// For caching.
    pub(crate) address_ttl: Option<u32>,
    /// DS and its denial proof fetched from the parent, only for cuts revealed in an answer
    /// section. A referral carries DS evidence in its authority section, an authoritative answer
    /// does not; without it a signed zone would drop to Insecure unproven.
    ds_evidence: Option<Vec<Record>>,
    /// Moved to the iteration state after descending.
    pub(crate) unresolved: Vec<Name>,
}

pub(crate) enum StepOutcome {
    Done(Message),

    Continue,

    NeedNsAddrs {
        missing: Vec<Name>,
        pending: Box<PendingReferral>,
    },

    /// A cut revealed in an answer section; ask the parent for the DS first. Only when validating.
    NeedDs {
        /// No glue, so their addresses are unknown.
        missing: Vec<Name>,
        pending: Box<PendingReferral>,
    },

    Failed(RecurseError),
}

/// Where a walk begins. Below the root, `trust` holds the keys the chain is validated from.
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
}

impl IterationState {
    /// Also creates the chain's first step.
    pub(crate) fn start(start: WalkStart) -> Self {
        let WalkStart {
            zone,
            servers,
            trust,
        } = start;
        let depth = zone.num_labels();
        let chain = vec![ZoneStep {
            zone: zone.clone(),
            servers: servers.clone(),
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
            zone,
            servers,
            depth,
            minimize: true,
            chain,
            unresolved_ns: Vec::new(),
        }
    }

    /// While minimizing, asks NS with one more label each time; sending the full name at once would
    /// tell every server on the path what the client is after.
    pub(crate) fn next_query(&self, ctx: &IterationContext<'_>) -> NextQuery {
        let target = if self.minimize {
            (self.depth + 1).min(ctx.total)
        } else {
            ctx.total
        };
        let is_final = target >= ctx.total;
        NextQuery {
            target,
            is_final,
            mname: ctx.qname.suffix(target),
            mtype: if is_final { ctx.qtype } else { RecordType::NS },
        }
    }
}

/// One step of the chain: a zone and its delegation evidence.
pub(crate) struct ZoneStep {
    pub(crate) zone: Name,
    pub(crate) servers: Vec<SocketAddr>,

    pub(crate) ns_names: Vec<Name>,
    pub(crate) ds_records: Vec<Record>,
    pub(crate) ds_rrsigs: Vec<onetdns_dnssec::Rrsig>,
    /// DS absence proven with NSEC.
    pub(crate) ds_nsec_records: Vec<Record>,
    /// DS absence proven with NSEC3.
    pub(crate) ds_nsec3_records: Vec<Record>,
    pub(crate) ds_denial_rrsigs: Vec<Record>,
    /// Parsed DS, the trust basis for the next step.
    pub(crate) ds: Vec<onetdns_dnssec::Ds>,
    /// Only on the first step of a walk that started below the root: the zone's keys as validated
    /// earlier, which the chain is validated from.
    pub(crate) start_trust: Option<ValidatedKeyEntry>,
}

impl Recursor {
    /// The deepest cached delegation for `qname`, with the keys a chain starting there is validated
    /// from. When validating, a zone whose keys are not established cannot be a start: the chain
    /// above it would go unchecked.
    pub(crate) fn cached_walk_start(
        &self,
        qname: &Name,
        qtype: RecordType,
        validate: bool,
    ) -> Option<WalkStart> {
        let (zone, servers) = self.deepest_cached_delegation(qname, qtype)?;
        let trust = if validate && self.validating() {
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

    /// Starting from the root every time multiplies queries, so a cached delegation is tried first;
    /// if that fails, the path is evicted and the walk restarts at the root. With `validate` false
    /// it collects no DS and does not require validated keys for a cached start.
    pub(crate) fn iterate(
        &self,
        qname: &Name,
        qtype: RecordType,
        budget: &mut Budget,
        validate: bool,
    ) -> Result<(Message, Vec<ZoneStep>), RecurseError> {
        if let Some(start) = self.cached_walk_start(qname, qtype, validate) {
            let zone = start.zone.clone();
            rtrace!(
                "Starting from cached delegation {} ({} servers): name={}",
                zone.to_ascii_lower(),
                start.servers.len(),
                qname.to_ascii_lower()
            );
            match self.iterate_from(qname, qtype, budget, start, validate) {
                Ok(v) => return Ok(v),
                Err(e) if e.is_shortage() => return Err(e),
                Err(e) => {
                    rtrace!(
                        "Query from cached delegation {} failed ({:?}); dropping that path and retrying from the root",
                        zone.to_ascii_lower(),
                        e
                    );
                    self.deleg_evict_path(qname);
                }
            }
        }
        self.iterate_from(
            qname,
            qtype,
            budget,
            WalkStart::root(self.roots.clone()),
            validate,
        )
    }

    /// When validating, the keys of each zone entered are fetched alongside the walk; returning
    /// waits for those fetches, so validation finds the keys cached. The walk drops its queue when
    /// it ends, which lets the fetching thread finish.
    pub(crate) fn iterate_from(
        &self,
        qname: &Name,
        qtype: RecordType,
        budget: &mut Budget,
        start: WalkStart,
        validate: bool,
    ) -> Result<(Message, Vec<ZoneStep>), RecurseError> {
        std::thread::scope(|scope| {
            let keys = (validate && !self.is_domain_insecure(qname)).then_some(KeyPrefetch {
                scope,
                recursor: self,
                queue: None,
                seen: 0,
            });
            self.walk(qname, qtype, budget, start, validate, keys)
        })
    }

    /// One query per turn, then a step down, an address lookup, or the end. Minimization needs the
    /// referral budget plus the label count in turns, which caps them; `finish_referral` counts the
    /// delegations followed.
    pub(crate) fn walk(
        &self,
        qname: &Name,
        qtype: RecordType,
        budget: &mut Budget,
        start: WalkStart,
        validate: bool,
        mut keys: Option<KeyPrefetch<'_, '_>>,
    ) -> Result<(Message, Vec<ZoneStep>), RecurseError> {
        let ctx = IterationContext {
            qname,
            qtype,
            total: qname.num_labels(),
            do_bit: true,
            collect_ds: validate,
        };
        let mut state = IterationState::start(start);

        for _ in 0..(self.max_referrals + ctx.total + 2) {
            if let Some(keys) = keys.as_mut() {
                keys.ask(&state.chain, budget.deadline);
            }
            let plan = state.next_query(&ctx);

            if budget.queries == 0 {
                rtrace!(
                    "Used up the total outgoing query budget: name={}",
                    qname.to_ascii_lower()
                );
                return Err(RecurseError::TooManyQueries);
            }
            budget.queries -= 1;

            let query = make_query(&plan.mname, plan.mtype, ctx.do_bit);
            let resp = loop {
                let error = match self.query_any_reserving(
                    &state.servers,
                    &query,
                    &state.zone,
                    budget.deadline,
                    state.unresolved_ns.len(),
                ) {
                    // Servers that cannot answer a minimized name may answer the whole one.
                    Ok(r)
                        if !plan.is_final
                            || response_usable_for_iteration(&r, &query, &state.zone) =>
                    {
                        break r
                    }
                    Ok(_) => RecurseError::NoReachableNs,
                    Err(e) => e,
                };
                // No server of this zone answered; ask again with the addresses of the name servers
                // left unresolved. Without a free socket those would go unasked too.
                if error != RecurseError::Busy
                    && budget.queries > 0
                    && self.resolve_more_ns_addrs(&mut state, budget)?
                {
                    budget.queries -= 1;
                    continue;
                }
                rtrace!(
                    "Recursive query failed: name={}, type={:?}, final_step={}, error={:?}, nameservers={}, zone={}",
                    plan.mname.to_ascii_lower(),
                    plan.mtype,
                    plan.is_final,
                    error,
                    state.servers.len(),
                    state.zone.to_ascii_lower()
                );
                return Err(error);
            };

            let mut outcome = self.advance(&mut state, resp, &plan, &ctx);

            if let StepOutcome::NeedDs { missing, pending } = outcome {
                let mut pending = *pending;
                pending.ds_evidence = Some(self.fetch_ds_evidence(
                    &pending.zone,
                    &state.zone,
                    &state.servers,
                    budget,
                )?);
                outcome = self.descend(&mut state, &ctx, pending, missing);
            }
            if let StepOutcome::NeedNsAddrs { missing, pending } = outcome {
                let mut pending = *pending;
                match self.resolve_ns_addrs(&missing, budget) {
                    Ok((extra, side_ttl, rest)) => {
                        pending.addrs.extend(extra);
                        pending.address_ttl = min_optional_ttl(pending.address_ttl, side_ttl);
                        pending.unresolved = rest;
                        outcome = self.finish_referral(&mut state, &ctx, pending);
                    }
                    Err(e) => {
                        rtrace!(
                            "  nameserver address lookup failed for zone {}: {:?}",
                            pending.zone.to_ascii_lower(),
                            e
                        );
                        return Err(e);
                    }
                }
            }
            match outcome {
                StepOutcome::Done(resp) => return Ok((resp, state.chain)),
                StepOutcome::Failed(e) => return Err(e),
                StepOutcome::Continue => {}
                StepOutcome::NeedNsAddrs { .. } | StepOutcome::NeedDs { .. } => unreachable!(),
            }
        }
        rtrace!("Delegation limit exceeded: name={}", qname.to_ascii_lower());
        Err(RecurseError::TooManyReferrals)
    }

    /// The order makes this safe. At the final step the answer must be for the question sent, and
    /// an NXDOMAIN must come from a server authoritative for the name. A referral is followed only
    /// when it is closer than the current zone and contains the query name: the bailiwick check,
    /// without which any server could lead this one into another zone. An NXDOMAIN during
    /// minimization is retried with the full name, as some servers answer empty non-terminals that
    /// way. An empty authoritative answer without a delegation means the name is inside the current
    /// zone, as for an empty non-terminal; referral hardening stops only when the path is suspect.
    #[expect(clippy::too_many_lines)]
    pub(crate) fn advance(
        &self,
        state: &mut IterationState,
        mut resp: Message,
        plan: &NextQuery,
        ctx: &IterationContext<'_>,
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
            state.servers.len(),
            state.zone.to_ascii_lower()
        );

        if plan.is_final {
            strip_out_of_bailiwick_dnames(&mut resp, &state.zone);
            let positive = is_relevant_positive(&resp, ctx.qname, ctx.qtype);
            // An unvalidated positive answer is complete as it is; anything else needs the zone it
            // came from as the chain's last step.
            if ctx.collect_ds || !positive {
                if let Some(apex) = hidden_zone_cut(&resp, ctx.qname, &state.zone) {
                    rtrace!(
                        "Found a zone cut in a final answer: zone={}",
                        apex.to_ascii_lower()
                    );
                    let pending = PendingReferral {
                        zone: apex,
                        resp,
                        ns_names: state
                            .chain
                            .last()
                            .map(|step| step.ns_names.clone())
                            .unwrap_or_default(),
                        addrs: state.servers.clone(),
                        address_ttl: None,
                        ds_evidence: None,
                        unresolved: state.unresolved_ns.clone(),
                    };
                    if ctx.collect_ds {
                        return StepOutcome::NeedDs {
                            missing: Vec::new(),
                            pending: Box::new(pending),
                        };
                    }
                    return self.descend(state, ctx, pending, Vec::new());
                }
            }
            if positive {
                rtrace!("Got final response: name={}", ctx.qname.to_ascii_lower());
                return StepOutcome::Done(resp);
            }
        }

        if is_dname_yxdomain(&resp, ctx.qname) {
            return StepOutcome::Done(resp);
        }

        if resp.header.rcode == ResponseCode::NXDomain.0 {
            if !is_authoritative_negative(&resp, &plan.mname, &state.zone) {
                rtrace!(
                    "Rejected an NXDOMAIN that is unrelated to the current zone or not authoritative: zone={}",
                    state.zone.to_ascii_lower()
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
            state.minimize = false;
            return StepOutcome::Continue;
        }

        if let Some(ns_names) = answer_zone_cut(&resp, plan, &state.zone) {
            rtrace!(
                "Found a zone cut in an authoritative NS answer: zone={}",
                plan.mname.to_ascii_lower()
            );
            let (addrs, missing, address_ttl) = self.glue_addrs(&resp, &ns_names, &state.zone);
            let pending = PendingReferral {
                zone: plan.mname.clone(),
                resp,
                ns_names,
                addrs,
                address_ttl,
                ds_evidence: None,
                unresolved: Vec::new(),
            };
            if ctx.collect_ds {
                return StepOutcome::NeedDs {
                    missing,
                    pending: Box::new(pending),
                };
            }
            return self.descend(state, ctx, pending, missing);
        }

        let (referral_zone, ns_names) = extract_referral(&resp, ctx.qname);
        rtrace!(
            "Checked delegation: zone={:?}, ns_names={}, closer_than_current={}, contains_qname={}",
            referral_zone.as_ref().map(|z| z.to_ascii_lower()),
            ns_names.len(),
            referral_zone
                .as_ref()
                .map(|nz| is_closer(nz, &state.zone))
                .unwrap_or(false),
            referral_zone
                .as_ref()
                .map(|nz| is_within(ctx.qname, nz))
                .unwrap_or(false)
        );
        match referral_zone {
            Some(nz) if is_closer(&nz, &state.zone) && is_within(ctx.qname, &nz) => {
                let (addrs, missing_ns, address_ttl) =
                    self.glue_addrs(&resp, &ns_names, &state.zone);
                let pending = PendingReferral {
                    zone: nz,
                    resp,
                    ns_names,
                    addrs,
                    address_ttl,
                    ds_evidence: None,
                    unresolved: Vec::new(),
                };
                self.descend(state, ctx, pending, missing_ns)
            }
            rejected_referral => {
                if plan.is_final {
                    if is_terminal_response(&resp, ctx.qname, &state.zone) {
                        rtrace!(
                            "Got a final response with no answers: name={}",
                            ctx.qname.to_ascii_lower()
                        );
                        return StepOutcome::Done(resp);
                    }

                    rtrace!(
                        "Final response is unusable; treating as unreachable nameservers: name={}",
                        ctx.qname.to_ascii_lower()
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
                state.depth = plan.target;
                StepOutcome::Continue
            }
        }
    }

    /// Resolves addresses first when every name server lacks one; `missing` are the names without
    /// glue.
    fn descend(
        &self,
        state: &mut IterationState,
        ctx: &IterationContext<'_>,
        mut pending: PendingReferral,
        missing: Vec<Name>,
    ) -> StepOutcome {
        // Descend as soon as the parent gave one address. Resolving the remaining names first would
        // turn each into a resolution from the root and exhaust the budget.
        if !missing.is_empty() && pending.addrs.is_empty() {
            rtrace!(
                "Looking up addresses of nameservers without glue: need_address={}, have_address={}",
                missing.len(),
                pending.addrs.len()
            );

            return StepOutcome::NeedNsAddrs {
                missing,
                pending: Box::new(pending),
            };
        }
        if !missing.is_empty() {
            rtrace!(
                "Leaving {} glueless nameservers and descending with the {} addresses already known",
                missing.len(),
                pending.addrs.len()
            );
            pending.unresolved = missing;
        }
        self.finish_referral(state, ctx, pending)
    }

    /// Sorts, deduplicates and caps the addresses; otherwise one delegation packed with addresses
    /// inflates both the cache and the attempts. Fails when no address is usable, or when the walk
    /// has followed as many delegations as it may.
    pub(crate) fn finish_referral(
        &self,
        state: &mut IterationState,
        ctx: &IterationContext<'_>,
        pending: PendingReferral,
    ) -> StepOutcome {
        // The chain holds the start and one step for each delegation followed.
        if state.chain.len() > self.max_referrals {
            rtrace!(
                "Delegation limit exceeded: name={}",
                ctx.qname.to_ascii_lower()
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
            unresolved,
        } = pending;
        addrs.sort_unstable();
        addrs.dedup();
        addrs.truncate(MAX_CACHED_NS_ADDRS);
        if addrs.is_empty() {
            rtrace!("  no reachable nameserver for {}", nz.to_ascii_lower());
            return StepOutcome::Failed(RecurseError::NoReachableNs);
        }
        rtrace!(
            "  following delegation {} ({} nameserver addresses)",
            nz.to_ascii_lower(),
            addrs.len()
        );
        state.servers = addrs;

        if let Some(ttl) = min_ns_ttl(&resp, &nz) {
            self.deleg_store(&nz, &state.servers, address_ttl.map_or(ttl, |a| a.min(ttl)));
        }

        let (ds_records, ds_rrsigs, ds_nsec_records, ds_nsec3_records, ds_denial_rrsigs, ds) =
            if ctx.collect_ds {
                extract_ds(ds_evidence.as_deref().unwrap_or(&resp.authorities), &nz)
            } else {
                (vec![], vec![], vec![], vec![], vec![], vec![])
            };
        state.chain.push(ZoneStep {
            zone: nz.clone(),
            servers: state.servers.clone(),
            ns_names,
            ds_records,
            ds_rrsigs,
            ds_nsec_records,
            ds_nsec3_records,
            ds_denial_rrsigs,
            ds,
            start_trust: None,
        });
        state.depth = nz.num_labels();
        state.zone = nz;
        state.unresolved_ns = unresolved;
        StepOutcome::Continue
    }
}

/// Becomes the delegation cache lifetime. In the authority section for a referral, in the answer
/// section for a cut revealed by an authoritative answer.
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
