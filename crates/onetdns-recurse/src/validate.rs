//! DNSSEC validation of answers and denials, and the SERVFAIL a bogus answer turns into.

use std::time::Instant;

use onetdns_proto::{ede_code, DnsClass, Edns, Message, Name, Record, RecordType, ResponseCode};

use crate::keys::keyed_steps;
use crate::walk::ZoneStep;
use crate::{RecurseError, Recursor};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
/// Insecure and Bogus must stay apart: an insecure zone is answered, a bogus one gets SERVFAIL.
pub(crate) enum SecurityStatus {
    Secure,

    Insecure,

    /// Carries the EDE code for the client. Covers a signature that does not verify and also
    /// missing keys that leave the zone neither validated nor proven unsigned; both block the
    /// answer, for different reasons.
    Bogus(u16),
}

impl SecurityStatus {
    /// The worse status wins: one broken RRset makes the whole answer untrustworthy.
    pub(crate) fn combine(self, other: Self) -> Self {
        match (self, other) {
            (Self::Bogus(code), _) => Self::Bogus(code),
            (_, Self::Bogus(code)) => Self::Bogus(code),
            (Self::Insecure, _) | (_, Self::Insecure) => Self::Insecure,
            _ => Self::Secure,
        }
    }
}

impl Recursor {
    /// Settles what needs no keys first, then validates the chain for keys and checks the answer
    /// RRsets with them.
    pub(crate) fn validate_answer_status(
        &self,
        qname: &Name,
        qtype: RecordType,
        answer_msg: &Message,
        chain: &[ZoneStep],
        deadline: Instant,
    ) -> SecurityStatus {
        if let Some(status) = self.answer_status_without_keys(qname, qtype) {
            return status;
        }
        let keys = match self.validated_chain_keys(chain, deadline) {
            Ok(keys) => keys,
            Err(status) => return status,
        };
        self.validate_answer_with_keys(qname, qtype, answer_msg, chain, &keys)
    }

    /// A query for RRSIG itself is Insecure, since signatures are not signed.
    fn answer_status_without_keys(
        &self,
        qname: &Name,
        qtype: RecordType,
    ) -> Option<SecurityStatus> {
        if self.is_domain_insecure(qname) {
            return Some(SecurityStatus::Insecure);
        }

        if qtype == RecordType::RRSIG {
            return Some(SecurityStatus::Insecure);
        }
        None
    }

    /// Accepts only the leaf zone as signer. Fewer RRSIG labels than the name means wildcard
    /// expansion, which must also be proven; without that proof a more specific name could be
    /// hidden behind the wildcard.
    fn validate_answer_with_keys(
        &self,
        qname: &Name,
        qtype: RecordType,
        answer_msg: &Message,
        chain: &[ZoneStep],
        keys: &[onetdns_dnssec::Dnskey],
    ) -> SecurityStatus {
        let now = now_secs();
        let rrset: Vec<Record> = answer_msg
            .answers
            .iter()
            .filter(|r| r.class == DnsClass::IN && r.rtype == qtype && r.name.eq_ignore_case(qname))
            .cloned()
            .collect();
        if rrset.is_empty() {
            return SecurityStatus::Bogus(ede_code::DNSSEC_BOGUS);
        }
        let answer_rrsigs = extract_rrsigs(&answer_msg.answers, qtype.0, qname);
        if answer_rrsigs.is_empty() {
            return SecurityStatus::Bogus(ede_code::DNSSEC_BOGUS);
        }

        let Some(apex) = chain.last().map(|step| &step.zone) else {
            return SecurityStatus::Bogus(ede_code::DNSSEC_BOGUS);
        };
        let mut verification_budget = onetdns_dnssec::VerificationBudget::new();
        if onetdns_dnssec::validate_rrset_in_zone_with_budget_and(
            &rrset,
            &answer_rrsigs,
            keys,
            apex,
            now,
            &mut verification_budget,
            |signature, budget| {
                let labels = usize::from(signature.labels);
                labels == qname.num_labels()
                    || validated_wildcard_expansion(
                        answer_msg,
                        qname,
                        labels,
                        WildcardValidation {
                            keys,
                            apex,
                            now,
                            nsec3_max_iterations: self.nsec3_max_iterations,
                            verification_budget: budget,
                        },
                    )
            },
        )
        .is_ok()
        {
            return SecurityStatus::Secure;
        }
        SecurityStatus::Bogus(ede_code::DNSSEC_BOGUS)
    }

    /// Each step's DNSKEY is fetched from that zone, except a start whose keys are already trusted;
    /// its DS comes from the child step, where the parent's referral recorded it.
    pub(crate) fn build_chain_links(
        &self,
        chain: &[ZoneStep],
        deadline: Instant,
    ) -> Result<Vec<onetdns_dnssec::ChainLink>, RecurseError> {
        let mut links = Vec::with_capacity(chain.len());
        let keyed = keyed_steps(chain).count();
        for (i, step) in chain.iter().enumerate() {
            let (dnskeys, dnskey_rrsigs) = if step.start_trust.is_some() || i >= keyed {
                (Vec::new(), Vec::new())
            } else {
                self.fetch_dnskey(&step.zone, &step.servers, deadline)?
            };
            let (
                ds_records,
                ds_rrsigs,
                ds_nsec_records,
                ds_nsec_rrsigs,
                ds_nsec3_records,
                ds_nsec3_rrsigs,
                ds,
            ) = if i + 1 < chain.len() {
                (
                    chain[i + 1].ds_records.clone(),
                    chain[i + 1].ds_rrsigs.clone(),
                    chain[i + 1].ds_nsec_records.clone(),
                    chain[i + 1].ds_nsec_rrsigs.clone(),
                    chain[i + 1].ds_nsec3_records.clone(),
                    chain[i + 1].ds_nsec3_rrsigs.clone(),
                    chain[i + 1].ds.clone(),
                )
            } else {
                (vec![], vec![], vec![], vec![], vec![], vec![], vec![])
            };
            links.push(onetdns_dnssec::ChainLink {
                zone: step.zone.clone(),
                dnskeys,
                dnskey_rrsigs,
                ds_records,
                ds_rrsigs,
                ds_nsec_records,
                ds_nsec_rrsigs,
                ds_nsec3_records,
                ds_nsec3_rrsigs,
                ds,
            });
        }
        Ok(links)
    }

    /// Such a chain is not validated.
    pub(crate) fn chain_has_excessive_nsec3(&self, links: &[onetdns_dnssec::ChainLink]) -> bool {
        links.iter().any(|link| {
            onetdns_dnssec::nsec3_max_iterations(&link.ds_nsec3_records) > self.nsec3_max_iterations
        })
    }

    /// Returns the status and, when validation holds, the authority records to keep; otherwise they
    /// are empty and the caller keeps the original answer.
    pub(crate) fn validate_denial_status(
        &self,
        qname: &Name,
        qtype: RecordType,
        out: &Message,
        chain: &[ZoneStep],
        deadline: Instant,
    ) -> (SecurityStatus, Vec<Record>) {
        if self.is_domain_insecure(qname) {
            return (SecurityStatus::Insecure, Vec::new());
        }
        let keys = match self.validated_chain_keys(chain, deadline) {
            Ok(keys) => keys,
            Err(status) => return (status, Vec::new()),
        };
        self.validate_denial_with_keys(qname, qtype, out, chain, &keys)
    }

    /// Validates the SOA first, which decides the zone the answer came from, then proves the denial
    /// with NSEC or NSEC3. The minimal syntactic proof is selected first and only those RRsets are
    /// validated; the other order would let an answer padded with unrelated signatures force
    /// public-key operations. Returns the status and the authority records to keep: the apex SOA,
    /// the proof actually validated, and their signatures. The caller overwrites the authority
    /// section with them so no unvalidated NSEC remains.
    fn validate_denial_with_keys(
        &self,
        qname: &Name,
        qtype: RecordType,
        out: &Message,
        chain: &[ZoneStep],
        keys: &[onetdns_dnssec::Dnskey],
    ) -> (SecurityStatus, Vec<Record>) {
        let now = now_secs();
        let Some(apex) = chain.last().map(|step| &step.zone) else {
            return (SecurityStatus::Bogus(ede_code::DNSSEC_BOGUS), Vec::new());
        };

        let soa: Vec<Record> = out
            .authorities
            .iter()
            .filter(|record| {
                record.class == DnsClass::IN
                    && record.rtype == RecordType::SOA
                    && record.name.eq_ignore_case(apex)
            })
            .cloned()
            .collect();
        if soa.len() != 1 {
            return (SecurityStatus::Bogus(ede_code::DNSSEC_BOGUS), Vec::new());
        }
        let mut verification_budget = onetdns_dnssec::VerificationBudget::new();
        let soa_sigs = extract_rrsigs(&out.authorities, RecordType::SOA.0, apex);
        if onetdns_dnssec::validate_rrset_in_zone_with_budget(
            &soa,
            &soa_sigs,
            keys,
            apex,
            now,
            &mut verification_budget,
        )
        .is_err()
        {
            return (SecurityStatus::Bogus(ede_code::DNSSEC_BOGUS), Vec::new());
        }

        let denial_records = |rtype| {
            out.authorities
                .iter()
                .filter(|record| record.class == DnsClass::IN && record.rtype == rtype)
                .cloned()
                .collect::<Vec<_>>()
        };
        let nsec = denial_records(RecordType::NSEC);
        let nsec3 = denial_records(RecordType::NSEC3);
        let nsec3_allowed =
            onetdns_dnssec::nsec3_max_iterations(&nsec3) <= self.nsec3_max_iterations;
        // With NSEC3 alone and too many iterations, the proof could not be examined. RFC 9276 gives
        // this case its own code.
        let excessive_nsec3_only = !nsec3_allowed && nsec.is_empty() && !nsec3.is_empty();
        let denial_bogus = if excessive_nsec3_only {
            SecurityStatus::Bogus(ede_code::UNSUPPORTED_NSEC3_ITERATIONS)
        } else {
            SecurityStatus::Bogus(ede_code::DNSSEC_BOGUS)
        };

        if out.header.rcode == ResponseCode::NXDomain.0 {
            if let Some(proof) = onetdns_dnssec::nsec_name_nonexistent_proof(&nsec, qname) {
                if validate_denial_proof(
                    &proof,
                    &out.authorities,
                    keys,
                    apex,
                    now,
                    &mut verification_budget,
                ) {
                    let records = validated_denial_records(&soa, &proof, &out.authorities);
                    return (SecurityStatus::Secure, records);
                }
            }
            if nsec3_allowed {
                if let Some((proof, relies_on_opt_out)) =
                    onetdns_dnssec::nsec3_name_nonexistent_proof_status(&nsec3, qname)
                {
                    if validate_denial_proof(
                        &proof,
                        &out.authorities,
                        keys,
                        apex,
                        now,
                        &mut verification_budget,
                    ) {
                        let status = if relies_on_opt_out {
                            SecurityStatus::Insecure
                        } else {
                            SecurityStatus::Secure
                        };
                        let records = validated_denial_records(&soa, &proof, &out.authorities);
                        return (status, records);
                    }
                }
            }
            return (SecurityStatus::Bogus(ede_code::DNSSEC_BOGUS), Vec::new());
        }

        if let Some(proof) = onetdns_dnssec::nsec_nodata_proof(&nsec, qname, qtype.0) {
            if validate_denial_proof(
                &proof,
                &out.authorities,
                keys,
                apex,
                now,
                &mut verification_budget,
            ) {
                let records = validated_denial_records(&soa, &proof, &out.authorities);
                return (SecurityStatus::Secure, records);
            }
        }
        if nsec3_allowed {
            if let Some(proof) = onetdns_dnssec::nsec3_nodata_proof(&nsec3, qname, qtype.0) {
                if validate_denial_proof(
                    &proof,
                    &out.authorities,
                    keys,
                    apex,
                    now,
                    &mut verification_budget,
                ) {
                    let records = validated_denial_records(&soa, &proof, &out.authorities);
                    return (SecurityStatus::Secure, records);
                }
            }
        }
        (denial_bogus, Vec::new())
    }

    #[cfg(unix)]
    /// For the event-driven path, which cannot issue synchronous queries here: decides only when
    /// everything is cached. `None` means the caller must fetch the missing DNSKEY first.
    pub(crate) fn validate_terminal_without_fetch(
        &self,
        qname: &Name,
        qtype: RecordType,
        msg: &Message,
        chain: &[ZoneStep],
        positive: bool,
    ) -> Option<(SecurityStatus, Vec<Record>)> {
        if positive {
            if let Some(status) = self.answer_status_without_keys(qname, qtype) {
                return Some((status, Vec::new()));
            }
        } else if self.is_domain_insecure(qname) {
            return Some((SecurityStatus::Insecure, Vec::new()));
        }
        if self.cached_chain_trust(chain).is_none() {
            if !chain
                .first()
                .is_some_and(|step| step.zone.is_root() || step.start_trust.is_some())
            {
                return None;
            }
            if self.first_chain_zone_missing_dnskey(chain, &[]).is_some() {
                return None;
            }
        }

        let keys = match self.validated_chain_keys(chain, Instant::now()) {
            Ok(keys) => keys,
            Err(status) => return Some((status, Vec::new())),
        };
        Some(if positive {
            (
                self.validate_answer_with_keys(qname, qtype, msg, chain, &keys),
                Vec::new(),
            )
        } else {
            self.validate_denial_with_keys(qname, qtype, msg, chain, &keys)
        })
    }
}

/// Answers blocked as bogus, exported as a metric.
pub static VALIDATION_BOGUS_TOTAL: std::sync::atomic::AtomicU64 =
    std::sync::atomic::AtomicU64::new(0);

#[cfg(test)]
std::thread_local! {
    /// Observes only this thread's increments, so parallel tests do not interfere.
    static TEST_THREAD_VALIDATION_BOGUS_TOTAL: std::cell::Cell<u64> = const {
        std::cell::Cell::new(0)
    };
}

pub fn validation_bogus_total() -> u64 {
    VALIDATION_BOGUS_TOTAL.load(std::sync::atomic::Ordering::Relaxed)
}

fn record_validation_bogus() {
    VALIDATION_BOGUS_TOTAL.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    #[cfg(test)]
    TEST_THREAD_VALIDATION_BOGUS_TOTAL.with(|total| {
        total.set(total.get().saturating_add(1));
    });
}

#[cfg(test)]
pub(crate) fn test_thread_validation_bogus_total() -> u64 {
    TEST_THREAD_VALIDATION_BOGUS_TOTAL.with(std::cell::Cell::get)
}

/// Each code gets its own text so operators know what to fix: a broken signature and a refused
/// computation need different responses.
fn ede_text_for(code: u16) -> &'static str {
    match code {
        ede_code::UNSUPPORTED_NSEC3_ITERATIONS => "NSEC3 iterations above local limit",
        ede_code::NO_REACHABLE_AUTHORITY => "Could not fetch the DNSSEC keys from the authority",
        _ => "DNSSEC validation failed",
    }
}

/// Keeps only the question; any record left from a broken answer could be used by the client.
pub(crate) fn bogus_servfail(template: &Message, ede: u16) -> Message {
    // A missing key means the authorities were unreachable, not that validation failed. Counting it
    // as a validation failure would make a network outage look like a signature problem.
    if ede != ede_code::NO_REACHABLE_AUTHORITY {
        record_validation_bogus();
    }
    let mut sf = Message::default();
    sf.header.id = template.header.id;
    sf.header.rcode = ResponseCode::ServFail.0;
    sf.questions = template.questions.clone();
    let mut e = Edns::default();
    e.push_ede(ede, ede_text_for(ede));
    sf.additionals.push(e.try_to_record().unwrap());
    sf
}

pub(crate) fn now_secs() -> u32 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as u32)
        .unwrap_or(0)
}

pub(crate) fn extract_rrsigs(
    records: &[Record],
    type_covered: u16,
    owner: &Name,
) -> Vec<onetdns_dnssec::Rrsig> {
    records
        .iter()
        .filter(|r| {
            r.class == DnsClass::IN && r.rtype == RecordType::RRSIG && r.name.eq_ignore_case(owner)
        })
        .filter_map(onetdns_dnssec::Rrsig::from_record)
        .filter(|sig| sig.type_covered == type_covered)
        .collect()
}

/// A wildcard expansion needs a signed NSEC or NSEC3 proving the next closer absent; otherwise a
/// more specific name may be hidden.
struct WildcardValidation<'a> {
    keys: &'a [onetdns_dnssec::Dnskey],
    /// The signer must match this apex.
    apex: &'a Name,
    now: u32,
    nsec3_max_iterations: u16,
    /// The response-wide public-key budget, carried on from the answer RRsets.
    verification_budget: &'a mut onetdns_dnssec::VerificationBudget,
}

fn validated_wildcard_expansion(
    response: &Message,
    qname: &Name,
    closest_encloser_labels: usize,
    validation: WildcardValidation<'_>,
) -> bool {
    let denial_records = |rtype| {
        response
            .authorities
            .iter()
            .filter(|record| record.class == DnsClass::IN && record.rtype == rtype)
            .cloned()
            .collect::<Vec<_>>()
    };
    let nsecs = denial_records(RecordType::NSEC);
    if let Some(proof) =
        onetdns_dnssec::nsec_wildcard_expansion_proof(&nsecs, qname, closest_encloser_labels)
    {
        if validate_denial_proof(
            &proof,
            &response.authorities,
            validation.keys,
            validation.apex,
            validation.now,
            validation.verification_budget,
        ) {
            return true;
        }
    }
    let nsec3s = denial_records(RecordType::NSEC3);
    onetdns_dnssec::nsec3_max_iterations(&nsec3s) <= validation.nsec3_max_iterations
        && onetdns_dnssec::nsec3_wildcard_expansion_proof(&nsec3s, qname, closest_encloser_labels)
            .is_some_and(|proof| {
                validate_denial_proof(
                    &proof,
                    &response.authorities,
                    validation.keys,
                    validation.apex,
                    validation.now,
                    validation.verification_budget,
                )
            })
}

/// Validates the signatures of every RRset in the selected minimal NSEC or NSEC3 proof.
fn validate_denial_proof(
    proof: &[Record],
    response_records: &[Record],
    keys: &[onetdns_dnssec::Dnskey],
    apex: &Name,
    now: u32,
    verification_budget: &mut onetdns_dnssec::VerificationBudget,
) -> bool {
    !proof.is_empty()
        && proof.iter().all(|record| {
            let signatures = extract_rrsigs(response_records, record.rtype.0, &record.name);
            onetdns_dnssec::validate_rrset_in_zone_with_budget(
                std::slice::from_ref(record),
                &signatures,
                keys,
                apex,
                now,
                verification_budget,
            )
            .is_ok()
        })
}

/// Keeps the apex SOA, the selected proof records and their signatures. An AD answer carrying an
/// unvalidated NSEC would let the denial synthesis layer above trust it and deny unrelated names
/// in the zone.
fn validated_denial_records(
    soa: &[Record],
    proof: &[Record],
    authorities: &[Record],
) -> Vec<Record> {
    let mut kept: Vec<Record> = Vec::with_capacity(soa.len() + proof.len());
    kept.extend(soa.iter().cloned());
    kept.extend(proof.iter().cloned());
    let covered: Vec<(Vec<u8>, u16)> = kept
        .iter()
        .map(|record| (record.name.canonical_key(), record.rtype.0))
        .collect();
    let signatures: Vec<Record> = authorities
        .iter()
        .filter(|record| record.class == DnsClass::IN && record.rtype == RecordType::RRSIG)
        .filter(|record| {
            onetdns_dnssec::Rrsig::from_record(record).is_some_and(|signature| {
                let owner = record.name.canonical_key();
                covered
                    .iter()
                    .any(|(name, rtype)| *rtype == signature.type_covered && *name == owner)
            })
        })
        .cloned()
        .collect();
    kept.extend(signatures);
    kept
}

#[cfg(test)]
mod tests;
