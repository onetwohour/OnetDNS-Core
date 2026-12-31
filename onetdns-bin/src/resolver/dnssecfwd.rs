//! Asks with CD set, or the upstream hides a broken signature behind SERVFAIL.

use crate::cache::BoundedReadMostly;
use crate::native::{ResolveFailure, ResolveOutcome};
use onetdns_dnssec::{Denial, Dnskey, VerificationBudget, ZoneKeys};
use onetdns_proto::alias::{next_alias, Alias, MAX_ALIASES};
use onetdns_proto::{ede_code, DnsClass, Edns, Message, Name, Record, RecordType, ResponseCode};
use std::sync::atomic::{AtomicU16, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

fn chain_cache_entries() -> usize {
    onetdns_core::memory::Holder::ForwardChains.bytes() / crate::cache::ENTRY_ALLOWANCE
}

/// What recursion may send for one client query.
const MAX_CHAIN_QUERIES: usize = onetdns_recurse::MAX_TOTAL_QUERIES;

#[derive(Clone)]
enum ChainVerdict {
    Secure { keys: Arc<[Dnskey]>, apex: Name },
    Insecure,
}

struct CachedChain {
    verdict: ChainVerdict,
    /// Unix seconds.
    expires: u32,
    anchor_tag: u64,
}

impl CachedChain {
    fn footprint(&self) -> usize {
        let verdict = match &self.verdict {
            ChainVerdict::Secure { keys, apex } => {
                keys.iter().map(Dnskey::footprint).sum::<usize>() + apex.heap_bytes()
            }
            ChainVerdict::Insecure => 0,
        };
        std::mem::size_of::<Self>() + verdict
    }
}

pub struct ForwardValidateLayer {
    anchors: Arc<onetdns_core::SnapshotCell<Vec<onetdns_dnssec::Ds>>>,
    /// Read for every ancestor of every name validated, so reads take no lock.
    chains: BoundedReadMostly<CachedChain>,
    next_id: AtomicU16,
    policy: ForwardValidationPolicy,
    max_queries: usize,
}

pub struct ForwardValidationPolicy {
    pub strict: bool,
    pub permissive: bool,
    pub ignore_cd: bool,
    pub insecure_domains: Vec<Name>,
    pub root_key_sentinel: bool,
    pub nsec3_max_iterations: u16,
    pub time_limit: Duration,
    pub max_ttl: u32,
}

enum Verdict {
    Secure {
        answers: Vec<Record>,
        authorities: Vec<Record>,
    },
    Insecure,
    Bogus(u16),
}

impl Verdict {
    const BOGUS: Verdict = Verdict::Bogus(ede_code::DNSSEC_BOGUS);

    fn and(self, next: Verdict) -> Verdict {
        match (self, next) {
            (Verdict::Bogus(code), _) | (_, Verdict::Bogus(code)) => Verdict::Bogus(code),
            (Verdict::Insecure, _) | (_, Verdict::Insecure) => Verdict::Insecure,
            (
                Verdict::Secure {
                    mut answers,
                    mut authorities,
                },
                Verdict::Secure {
                    answers: more_answers,
                    authorities: more_authorities,
                },
            ) => {
                answers.extend(more_answers);
                authorities.extend(more_authorities);
                Verdict::Secure {
                    answers,
                    authorities,
                }
            }
        }
    }
}

/// Shared by every step of the alias chain, or each could spend a full budget.
struct Budget {
    verification: VerificationBudget,
    queries: usize,
    deadline: Instant,
}

struct Validation<'a, B> {
    layer: &'a ForwardValidateLayer,
    below: &'a B,
    now: u32,
    budget: Budget,
}

struct Reached {
    apex: Name,
    keys: Arc<[Dnskey]>,
    expires: u32,
}

impl Reached {
    fn verdict(&self) -> ChainVerdict {
        ChainVerdict::Secure {
            keys: self.keys.clone(),
            apex: self.apex.clone(),
        }
    }
}

enum Placement {
    Inside,
    Insecure,
    Nonexistent,
}

enum Source {
    Reached,
    Below(Name),
    NotAZone(Name),
    Unknown,
}

struct DsAnswer {
    ds: Vec<Record>,
    ds_rrsigs: Vec<onetdns_dnssec::Rrsig>,
    nsec: Vec<Record>,
    nsec3: Vec<Record>,
    rrsigs: Vec<Record>,
    /// Only a claim.
    zone_labels: Option<usize>,
    lifetime: Option<u32>,
}

impl DsAnswer {
    fn read(response: &Message, name: &Name, now: u32) -> Self {
        let ds_lifetime = onetdns_dnssec::cache_lifetime(&response.answers, now, |owner, rtype| {
            rtype == RecordType::DS && owner.eq_ignore_case(name)
        });
        let denial_lifetime =
            onetdns_dnssec::cache_lifetime(&response.authorities, now, |_, rtype| {
                rtype == RecordType::NSEC || rtype == RecordType::NSEC3
            });
        let ds_rrsigs = onetdns_dnssec::rrsigs_over(&response.answers, name, RecordType::DS);
        let nsec_rrsigs = rrsigs_covering_type(&response.authorities, RecordType::NSEC);
        let nsec3_rrsigs = rrsigs_covering_type(&response.authorities, RecordType::NSEC3);
        let soa_owners = response
            .authorities
            .iter()
            .filter(|record| record.class == DnsClass::IN && record.rtype == RecordType::SOA)
            .map(|record| &record.name);
        let zone_labels = ds_rrsigs
            .iter()
            .chain(&nsec_rrsigs)
            .chain(&nsec3_rrsigs)
            .map(|rrsig| &rrsig.signer)
            .chain(soa_owners)
            .filter(|zone| {
                zone.num_labels() < name.num_labels() && name.ends_with_ignore_case(zone)
            })
            .map(Name::num_labels)
            .max();
        DsAnswer {
            ds: section_records(&response.answers, name, RecordType::DS),
            ds_rrsigs,
            nsec: records_of_type(&response.authorities, RecordType::NSEC),
            nsec3: records_of_type(&response.authorities, RecordType::NSEC3),
            rrsigs: records_of_type(&response.authorities, RecordType::RRSIG),
            zone_labels,
            lifetime: ds_lifetime.into_iter().chain(denial_lifetime).min(),
        }
    }

    fn source(&self, name: &Name, reached: &Name, placed: usize) -> Source {
        match self.zone_labels {
            Some(labels) if labels > placed => Source::Below(name.suffix(labels)),
            Some(labels) if labels > reached.num_labels() => Source::NotAZone(name.suffix(labels)),
            Some(labels) if labels == reached.num_labels() => Source::Reached,
            _ => Source::Unknown,
        }
    }

    fn denial(&self) -> onetdns_dnssec::DenialEvidence<'_> {
        onetdns_dnssec::DenialEvidence {
            nsec: &self.nsec,
            nsec3: &self.nsec3,
            rrsigs: &self.rrsigs,
        }
    }
}

impl ForwardValidateLayer {
    pub fn new(
        anchors: Arc<onetdns_core::SnapshotCell<Vec<onetdns_dnssec::Ds>>>,
        policy: ForwardValidationPolicy,
    ) -> Self {
        ForwardValidateLayer {
            anchors,
            chains: BoundedReadMostly::new(chain_cache_entries()),
            next_id: AtomicU16::new(1),
            policy,
            max_queries: MAX_CHAIN_QUERIES,
        }
    }

    /// Not retryable: another upstream would send the same signatures.
    pub(crate) async fn resolve(
        &self,
        request: &Message,
        below: impl AsyncFn(&Message) -> ResolveOutcome,
    ) -> ResolveOutcome {
        let honor_cd = request.header.checking_disabled && !self.policy.ignore_cd;
        if honor_cd || request.questions.len() != 1 {
            return below(request).await;
        }
        let mut upstream = request.clone();
        upstream.header.checking_disabled = true;
        set_dnssec_ok(&mut upstream);

        let (response, rule) = match below(&upstream).await {
            ResolveOutcome::Response(response) | ResolveOutcome::Stale(response) => {
                (response, None)
            }
            ResolveOutcome::NsRule(response, rule) => (response, Some(rule)),
            failure @ ResolveOutcome::Failure(_) => return failure,
        };
        match (self.validated(request, response, &below).await, rule) {
            (Ok(response), None) => ResolveOutcome::Response(response),
            (Ok(response), Some(rule)) => ResolveOutcome::NsRule(response, rule),
            (Err(failure), _) => ResolveOutcome::Failure(failure),
        }
    }

    /// Strips by the original query, as the inner layers see one with DO set.
    async fn validated(
        &self,
        request: &Message,
        mut response: Message,
        below: &impl AsyncFn(&Message) -> ResolveOutcome,
    ) -> Result<Message, ResolveFailure> {
        let rcode = response.header.rcode;
        let verdict = if rcode == ResponseCode::NoError.0 || rcode == ResponseCode::NXDomain.0 {
            let mut validation = Validation {
                layer: self,
                below,
                now: onetdns_core::unix_now() as u32,
                budget: self.budget(),
            };
            validation.verdict_for(&response).await
        } else {
            // An error carries nothing to validate and passes without AD.
            Verdict::Insecure
        };
        let qname = &request.questions[0].name;
        match verdict {
            Verdict::Secure {
                answers,
                authorities,
            } => {
                let sentinel = self.sentinel(request);
                if sentinel == Some(true) {
                    response.answers.clear();
                    response.authorities.clear();
                    response
                        .additionals
                        .retain(|record| record.rtype == RecordType::OPT);
                    response.header.rcode = ResponseCode::ServFail.0;
                    response.header.authentic_data = false;
                    return Ok(response);
                }
                response.answers = answers;
                response.authorities = authorities;
                // The verdict follows the anchors, which RFC 5011 may change at any time.
                if sentinel.is_some() {
                    for record in response.answers.iter_mut().chain(&mut response.authorities) {
                        record.ttl = 0;
                    }
                }
                response.header.authentic_data = asks_for_ad(request);
            }
            Verdict::Insecure => response.header.authentic_data = false,
            Verdict::Bogus(_) if self.policy.permissive => {
                onetdns_core::warn!(
                    event = "dnssec.forward_bogus_permissive",
                    qname = %qname.to_ascii_lower(),
                    "Could not verify signatures; answering without AD because permissive mode is on"
                );
                response.header.authentic_data = false;
            }
            Verdict::Bogus(code) => {
                crate::native::note_dnssec_bogus(qname);
                return Err(ResolveFailure::Permanent(Some(code)));
            }
        }
        crate::native::strip_dnssec_unless_requested(request, &mut response);
        Ok(response)
    }

    fn budget(&self) -> Budget {
        Budget {
            verification: VerificationBudget::new(),
            queries: self.max_queries,
            deadline: onetdns_core::instant_after(Instant::now(), self.policy.time_limit),
        }
    }

    /// RFC 8509. None for a query that is not a root key sentinel.
    fn sentinel(&self, request: &Message) -> Option<bool> {
        let question = request.questions.first()?;
        if !self.policy.root_key_sentinel
            || (question.qtype != RecordType::A && question.qtype != RecordType::AAAA)
        {
            return None;
        }
        let sentinel = onetdns_dnssec::RootKeySentinel::parse(question.name.labels().first()?)?;
        Some(sentinel.fails(&self.anchors.load()))
    }

    fn query_id(&self) -> u16 {
        self.next_id.fetch_add(1, Ordering::Relaxed) | 1
    }

    fn anchor_tag(anchors: &[onetdns_dnssec::Ds]) -> u64 {
        let mut tag: u64 = 0xcbf2_9ce4_8422_2325;
        for ds in anchors {
            for byte in ds
                .key_tag
                .to_be_bytes()
                .iter()
                .chain(std::slice::from_ref(&ds.algorithm))
                .chain(std::slice::from_ref(&ds.digest_type))
                .chain(ds.digest.iter())
            {
                tag ^= u64::from(*byte);
                tag = tag.wrapping_mul(0x0000_0100_0000_01b3);
            }
        }
        tag
    }

    /// (label count, verdict, expiry).
    fn deepest_cached(
        &self,
        name: &Name,
        now: u32,
        anchor_tag: u64,
    ) -> Option<(usize, ChainVerdict, u32)> {
        // Each ancestor's key is a tail of the name's, so the lookups do not allocate.
        let mut buffer = [0u8; 255];
        let key = name.canonical_key_into(&mut buffer)?;
        let mut start = 0;
        for labels in (0..=name.num_labels()).rev() {
            let suffix = &key[start..];
            start += usize::from(key[start]) + 1;
            let found = self.chains.with(suffix, |entry| {
                (entry.anchor_tag == anchor_tag && entry.expires > now)
                    .then(|| (entry.verdict.clone(), entry.expires))
            });
            if let Some((verdict, expires)) = found.flatten() {
                return Some((labels, verdict, expires));
            }
        }
        None
    }

    fn remember(&self, name: &Name, verdict: &ChainVerdict, expires: u32, anchor_tag: u64) {
        let mut buffer = [0u8; 255];
        let Some(key) = name.canonical_key_into(&mut buffer) else {
            return;
        };
        let entry = CachedChain {
            verdict: verdict.clone(),
            expires,
            anchor_tag,
        };
        let bytes = entry.footprint();
        self.chains.insert(key, entry, bytes);
    }

    fn expiry(&self, now: u32, lifetime: u32) -> u32 {
        now.saturating_add(lifetime.min(self.policy.max_ttl))
    }

    fn zone_for<'a>(&self, apex: &'a Name, keys: &'a [Dnskey], now: u32) -> ZoneKeys<'a> {
        ZoneKeys {
            apex,
            keys,
            now,
            nsec3_max_iterations: self.policy.nsec3_max_iterations,
        }
    }

    fn not_validated(&self, name: &Name) -> bool {
        self.policy
            .insecure_domains
            .iter()
            .any(|domain| name.ends_with_ignore_case(domain))
    }
}

impl<B: AsyncFn(&Message) -> ResolveOutcome> Validation<'_, B> {
    /// NXDOMAIN counts only for the name the aliases end at.
    async fn verdict_for(&mut self, response: &Message) -> Verdict {
        let Some(question) = response.questions.first() else {
            return Verdict::BOGUS;
        };
        if question.qtype == RecordType::RRSIG {
            // Signatures are not signed themselves.
            return Verdict::Insecure;
        }
        let nxdomain = response.header.rcode == ResponseCode::NXDomain.0;
        let mut verdict = Verdict::Secure {
            answers: Vec::new(),
            authorities: Vec::new(),
        };
        let mut current = question.name.clone();
        for _ in 0..=MAX_ALIASES {
            let Ok(alias) = next_alias(&current, DnsClass::IN, &response.answers) else {
                onetdns_core::debug!(
                    event = "dnssec.forward_alias_conflict",
                    name = %current.to_ascii_lower(),
                    "The answers lead one name two ways"
                );
                return Verdict::BOGUS;
            };
            // ANY takes a CNAME at the name as part of its answer.
            let alias = alias.filter(|alias| {
                question.qtype != RecordType::ANY || matches!(alias, Alias::Dname { .. })
            });
            let Some(alias) = alias else {
                let end = if !nxdomain && has_rrset(&response.answers, &current, question.qtype) {
                    self.check_answer(response, &current, question.qtype).await
                } else {
                    self.check_denial(response, &current, question.qtype, nxdomain)
                        .await
                };
                return verdict.and(end);
            };
            verdict = verdict.and(match &alias {
                Alias::Cname(_) => {
                    self.check_answer(response, &current, RecordType::CNAME)
                        .await
                }
                // The CNAME a DNAME makes is unsigned; next_alias matched it to the DNAME.
                Alias::Dname { record, .. } => self
                    .check_answer(response, &record.name, RecordType::DNAME)
                    .await
                    .and(Verdict::Secure {
                        answers: section_records(&response.answers, &current, RecordType::CNAME),
                        authorities: Vec::new(),
                    }),
            });
            if matches!(verdict, Verdict::Bogus(_)) || question.qtype == RecordType::CNAME {
                return verdict;
            }
            current = alias.target().clone();
        }
        Verdict::BOGUS
    }

    /// Ignores a signer elsewhere, or naming any unsigned zone would pass as insecure.
    async fn check_answer(
        &mut self,
        response: &Message,
        owner: &Name,
        rtype: RecordType,
    ) -> Verdict {
        if self.layer.not_validated(owner) {
            return Verdict::Insecure;
        }
        let signer = onetdns_dnssec::rrsigs_over(&response.answers, owner, rtype)
            .into_iter()
            .map(|rrsig| rrsig.signer)
            .filter(|signer| onetdns_dnssec::zone_holds(signer, owner, rtype))
            .max_by_key(Name::num_labels);
        let Some(signer) = signer else {
            return self.unsigned(owner, rtype).await;
        };
        let (layer, now) = (self.layer, self.now);
        self.with_keys_at(
            &signer,
            |keys, verification| match onetdns_dnssec::validate_answer(
                owner,
                rtype,
                &response.answers,
                &response.authorities,
                &layer.zone_for(&signer, keys, now),
                verification,
            ) {
                Some(valid) => Verdict::Secure {
                    answers: valid.records,
                    authorities: valid.wildcard_proof,
                },
                None => {
                    onetdns_core::debug!(
                        event = "dnssec.forward_answer_bogus",
                        owner = %owner.to_ascii_lower(),
                        rtype = rtype.0,
                        signer = %signer.to_ascii_lower(),
                        "Signature on the answer did not verify"
                    );
                    Verdict::BOGUS
                }
            },
        )
        .await
    }

    async fn check_denial(
        &mut self,
        response: &Message,
        name: &Name,
        qtype: RecordType,
        nxdomain: bool,
    ) -> Verdict {
        if self.layer.not_validated(name) {
            return Verdict::Insecure;
        }
        let apex = response
            .authorities
            .iter()
            .filter(|record| {
                record.class == DnsClass::IN
                    && record.rtype == RecordType::SOA
                    && onetdns_dnssec::zone_holds(&record.name, name, qtype)
            })
            .map(|record| &record.name)
            .max_by_key(|apex| apex.num_labels());
        let Some(apex) = apex else {
            return self.unsigned(name, qtype).await;
        };
        let (layer, now) = (self.layer, self.now);
        self.with_keys_at(apex, |keys, verification| {
            match onetdns_dnssec::validate_denial(
                name,
                qtype,
                nxdomain,
                &response.authorities,
                &layer.zone_for(apex, keys, now),
                verification,
            ) {
                Denial::Proven {
                    records,
                    opt_out: false,
                } => Verdict::Secure {
                    answers: Vec::new(),
                    authorities: records,
                },
                // An opted-out span may hold an unsigned delegation.
                Denial::Proven { opt_out: true, .. } => Verdict::Insecure,
                Denial::Unproven { excessive_nsec3 } => {
                    onetdns_core::debug!(
                        event = "dnssec.forward_denial_bogus",
                        name = %name.to_ascii_lower(),
                        qtype = qtype.0,
                        excessive_nsec3 = excessive_nsec3,
                        "No signed proof for the negative answer"
                    );
                    Verdict::Bogus(if excessive_nsec3 {
                        ede_code::UNSUPPORTED_NSEC3_ITERATIONS
                    } else {
                        ede_code::DNSSEC_BOGUS
                    })
                }
            }
        })
        .await
    }

    /// Right only below an unsigned delegation.
    async fn unsigned(&mut self, owner: &Name, rtype: RecordType) -> Verdict {
        let holder = onetdns_dnssec::holding_name(owner, rtype);
        if let Some(ChainVerdict::Insecure) = self.chain_to(&holder).await {
            return Verdict::Insecure;
        }
        onetdns_core::debug!(
            event = "dnssec.forward_unsigned",
            owner = %owner.to_ascii_lower(),
            rtype = rtype.0,
            "Records from a signed zone carry no usable signature"
        );
        Verdict::BOGUS
    }

    /// Lent in place: cloning the shared Arc would bounce its count between cores.
    async fn with_keys_at(
        &mut self,
        apex: &Name,
        mut check: impl FnMut(&[Dnskey], &mut VerificationBudget) -> Verdict,
    ) -> Verdict {
        let anchor_tag = ForwardValidateLayer::anchor_tag(&self.layer.anchors.load());
        let lent = apex.canonical_key_into(&mut [0u8; 255]).and_then(|key| {
            self.layer.chains.with(key, |entry| match &entry.verdict {
                ChainVerdict::Secure { keys, apex: found }
                    if entry.anchor_tag == anchor_tag
                        && entry.expires > self.now
                        && found.eq_ignore_case(apex) =>
                {
                    Some(check(keys, &mut self.budget.verification))
                }
                _ => None,
            })
        });
        if let Some(Some(verdict)) = lent {
            return verdict;
        }
        match self.chain_to(apex).await {
            Some(ChainVerdict::Secure { keys, apex: found }) if found.eq_ignore_case(apex) => {
                check(&keys, &mut self.budget.verification)
            }
            Some(ChainVerdict::Insecure) => Verdict::Insecure,
            Some(ChainVerdict::Secure { apex: found, .. }) => {
                onetdns_core::debug!(
                    event = "dnssec.forward_signer_not_apex",
                    signer = %apex.to_ascii_lower(),
                    apex = %found.to_ascii_lower(),
                    "Signer name is not the zone apex"
                );
                Verdict::BOGUS
            }
            None => Verdict::BOGUS,
        }
    }

    /// Each name is asked at most once, so an honest chain costs about one DS per cut.
    async fn chain_to(&mut self, name: &Name) -> Option<ChainVerdict> {
        let anchors = self.layer.anchors.load();
        if anchors.is_empty() {
            return None;
        }
        let anchor_tag = ForwardValidateLayer::anchor_tag(&anchors);
        let (mut placed, mut reached) = match self.layer.deepest_cached(name, self.now, anchor_tag)
        {
            Some((_, ChainVerdict::Insecure, _)) => return Some(ChainVerdict::Insecure),
            Some((labels, ChainVerdict::Secure { keys, apex }, expires)) => (
                labels,
                Reached {
                    apex,
                    keys,
                    expires,
                },
            ),
            None => {
                let (keys, lifetime) = self.zone_keys(&Name::root(), &anchors).await?;
                let reached = Reached {
                    apex: Name::root(),
                    keys,
                    expires: self.layer.expiry(self.now, lifetime),
                };
                self.layer.remember(
                    &reached.apex,
                    &reached.verdict(),
                    reached.expires,
                    anchor_tag,
                );
                (0, reached)
            }
        };

        // Each goal lies below the one pushed after it.
        let mut goals: Vec<(Name, Option<DsAnswer>)> = Vec::new();
        if placed < name.num_labels() {
            goals.push((name.clone(), None));
        }
        while let Some((goal, answer)) = goals.pop() {
            let next = goal.suffix(placed + 1);
            let far = next.num_labels() < goal.num_labels();
            let answer = match answer {
                Some(answer) => answer,
                None if far && placed == reached.apex.num_labels() => {
                    goals.push((goal, None));
                    goals.push((next, None));
                    continue;
                }
                None => self.ds_answer(&goal).await?,
            };
            match answer.source(&goal, &reached.apex, placed) {
                Source::Below(zone) => {
                    goals.push((goal, Some(answer)));
                    goals.push((zone, None));
                    continue;
                }
                Source::Unknown if far => {
                    goals.push((goal, Some(answer)));
                    goals.push((next, None));
                    continue;
                }
                Source::NotAZone(zone) => {
                    onetdns_core::debug!(
                        event = "dnssec.forward_not_a_zone",
                        name = %goal.to_ascii_lower(),
                        zone = %zone.to_ascii_lower(),
                        "A DS answer came from a name the chain shows is not a zone apex"
                    );
                    return None;
                }
                Source::Reached | Source::Unknown => {}
            }
            match self.place(&mut reached, &goal, &answer).await? {
                Placement::Inside => {
                    placed = goal.num_labels();
                    self.layer
                        .remember(&goal, &reached.verdict(), reached.expires, anchor_tag);
                }
                Placement::Insecure => {
                    self.layer.remember(
                        &goal,
                        &ChainVerdict::Insecure,
                        reached.expires,
                        anchor_tag,
                    );
                    return Some(ChainVerdict::Insecure);
                }
                Placement::Nonexistent => {
                    let verdict = reached.verdict();
                    self.layer
                        .remember(&goal, &verdict, reached.expires, anchor_tag);
                    return Some(verdict);
                }
            }
        }
        Some(reached.verdict())
    }

    /// Taking every missing DS for a delegation would let a stripped answer pass.
    async fn place(
        &mut self,
        reached: &mut Reached,
        name: &Name,
        answer: &DsAnswer,
    ) -> Option<Placement> {
        if let Some(lifetime) = answer.lifetime {
            reached.expires = reached.expires.min(self.layer.expiry(self.now, lifetime));
        }
        if !answer.ds.is_empty() {
            if onetdns_dnssec::validate_rrset_in_zone(
                &answer.ds,
                &answer.ds_rrsigs,
                &reached.keys,
                &reached.apex,
                self.now,
            )
            .is_err()
            {
                onetdns_core::debug!(
                    event = "dnssec.forward_ds_bogus",
                    zone = %name.to_ascii_lower(),
                    "Delegation's DS signature does not verify with the parent key"
                );
                return None;
            }
            let supported: Vec<onetdns_dnssec::Ds> = answer
                .ds
                .iter()
                .filter_map(onetdns_dnssec::Ds::from_record)
                .filter(onetdns_dnssec::ds_is_supported)
                .collect();
            if supported.is_empty() {
                return Some(Placement::Insecure);
            }
            let (keys, lifetime) = self.zone_keys(name, &supported).await?;
            *reached = Reached {
                apex: name.clone(),
                keys,
                expires: reached.expires.min(self.layer.expiry(self.now, lifetime)),
            };
            return Some(Placement::Inside);
        }
        let denial = answer.denial();
        match onetdns_dnssec::classify_ds_absence(
            &reached.apex,
            &reached.keys,
            &denial,
            name,
            self.now,
        ) {
            onetdns_dnssec::DsAbsence::InsecureDelegation => Some(Placement::Insecure),
            onetdns_dnssec::DsAbsence::NotACut => Some(Placement::Inside),
            onetdns_dnssec::DsAbsence::Nonexistent => Some(Placement::Nonexistent),
            onetdns_dnssec::DsAbsence::Unproven if self.layer.policy.strict => {
                onetdns_core::debug!(
                    event = "dnssec.forward_ds_unproven",
                    zone = %name.to_ascii_lower(),
                    "No signed proof that the DS is absent"
                );
                None
            }
            onetdns_dnssec::DsAbsence::Unproven => Some(Placement::Insecure),
        }
    }

    async fn zone_keys(
        &mut self,
        zone: &Name,
        trusted_ds: &[onetdns_dnssec::Ds],
    ) -> Option<(Arc<[Dnskey]>, u32)> {
        let Some((dnskeys, dnskey_rrsigs, lifetime)) = self.dnskey_rrset(zone).await else {
            onetdns_core::debug!(
                event = "dnssec.forward_no_dnskey",
                zone = %zone.to_ascii_lower(),
                "Could not get this zone's DNSKEY and its signatures; cannot build the chain"
            );
            return None;
        };
        match onetdns_dnssec::validate_dnskey_set(
            &dnskeys,
            &dnskey_rrsigs,
            trusted_ds,
            zone,
            self.now,
        ) {
            Ok(keys) => Some((keys.into(), lifetime)),
            Err(error) => {
                onetdns_core::debug!(
                    event = "dnssec.forward_chain_bogus",
                    zone = %zone.to_ascii_lower(),
                    error = ?error,
                    "Zone key does not match the DS established above"
                );
                None
            }
        }
    }

    async fn dnskey_rrset(
        &mut self,
        zone: &Name,
    ) -> Option<(Vec<Record>, Vec<onetdns_dnssec::Rrsig>, u32)> {
        let response = self.ask(zone, RecordType::DNSKEY).await?;
        let (dnskeys, dnskey_rrsigs) =
            onetdns_dnssec::anchor::extract_dnskey_rrset(&response.answers, zone);
        if dnskeys.is_empty() || dnskey_rrsigs.is_empty() {
            return None;
        }
        let lifetime =
            onetdns_dnssec::cache_lifetime(&response.answers, self.now, |owner, rtype| {
                rtype == RecordType::DNSKEY && owner.eq_ignore_case(zone)
            })?;
        Some((dnskeys, dnskey_rrsigs, lifetime))
    }

    async fn ds_answer(&mut self, name: &Name) -> Option<DsAnswer> {
        let Some(response) = self.ask(name, RecordType::DS).await else {
            onetdns_core::debug!(
                event = "dnssec.forward_no_ds",
                zone = %name.to_ascii_lower(),
                "Could not get a DS response; cannot build the chain"
            );
            return None;
        };
        Some(DsAnswer::read(&response, name, self.now))
    }

    async fn ask(&mut self, name: &Name, qtype: RecordType) -> Option<Message> {
        let Some(left) = self.budget.queries.checked_sub(1) else {
            onetdns_core::debug!(
                event = "dnssec.forward_query_budget",
                name = %name.to_ascii_lower(),
                "Validating this response has made as many upstream queries as it may"
            );
            return None;
        };
        if Instant::now() >= self.budget.deadline {
            onetdns_core::debug!(
                event = "dnssec.forward_time_budget",
                name = %name.to_ascii_lower(),
                "Validating this response has asked upstream for as long as it may"
            );
            return None;
        }
        self.budget.queries = left;
        let mut query = Message::query(self.layer.query_id(), name.clone(), qtype);
        query.header.checking_disabled = true;
        let edns = Edns {
            dnssec_ok: true,
            ..Edns::default()
        };
        query.additionals.push(edns.try_to_record().ok()?);
        let response = (self.below)(&query).await.into_response()?;
        if response.header.rcode != ResponseCode::NoError.0
            && response.header.rcode != ResponseCode::NXDomain.0
        {
            return None;
        }
        Some(response)
    }
}

/// RFC 6840.
fn asks_for_ad(request: &Message) -> bool {
    request.header.authentic_data
        || request
            .additionals
            .iter()
            .filter(|record| record.rtype == RecordType::OPT)
            .filter_map(Edns::from_record)
            .any(|edns| edns.dnssec_ok)
}

pub(crate) fn set_dnssec_ok(request: &mut Message) {
    if let Some(existing) = request
        .additionals
        .iter()
        .position(|record| record.rtype == RecordType::OPT)
    {
        if let Some(mut edns) = Edns::from_record(&request.additionals[existing]) {
            if edns.dnssec_ok {
                return;
            }
            edns.dnssec_ok = true;
            if let Ok(record) = edns.try_to_record() {
                request.additionals[existing] = record;
            }
            return;
        }
        request.additionals.remove(existing);
    }
    let edns = Edns {
        dnssec_ok: true,
        ..Edns::default()
    };
    if let Ok(record) = edns.try_to_record() {
        request.additionals.push(record);
    }
}

fn section_records(section: &[Record], name: &Name, rtype: RecordType) -> Vec<Record> {
    section
        .iter()
        .filter(|record| is_rrset_member(record, name, rtype))
        .cloned()
        .collect()
}

fn has_rrset(section: &[Record], name: &Name, rtype: RecordType) -> bool {
    section
        .iter()
        .any(|record| is_rrset_member(record, name, rtype))
}

fn is_rrset_member(record: &Record, name: &Name, rtype: RecordType) -> bool {
    record.class == DnsClass::IN
        && (rtype == RecordType::ANY || record.rtype == rtype)
        && record.name.eq_ignore_case(name)
}

fn records_of_type(section: &[Record], qtype: RecordType) -> Vec<Record> {
    section
        .iter()
        .filter(|record| record.rtype == qtype)
        .cloned()
        .collect()
}

fn rrsigs_covering_type(section: &[Record], qtype: RecordType) -> Vec<onetdns_dnssec::Rrsig> {
    section
        .iter()
        .filter(|record| record.rtype == RecordType::RRSIG)
        .filter_map(onetdns_dnssec::Rrsig::from_record)
        .filter(|rrsig| rrsig.type_covered == qtype.0)
        .collect()
}

#[cfg(test)]
#[path = "../../tests/unit/resolver/dnssecfwd/mod.rs"]
mod tests;
