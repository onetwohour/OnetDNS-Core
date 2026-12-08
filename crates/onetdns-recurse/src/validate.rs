//! DNSSEC validation of answers and denials, and the SERVFAIL a bogus answer turns into.

use std::time::Instant;

use onetdns_proto::{ede_code, Edns, Message, Name, Record, RecordType, ResponseCode};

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

    /// Accepts only the leaf zone as signer.
    fn validate_answer_with_keys(
        &self,
        qname: &Name,
        qtype: RecordType,
        answer_msg: &Message,
        chain: &[ZoneStep],
        keys: &[onetdns_dnssec::Dnskey],
    ) -> SecurityStatus {
        let Some(apex) = chain.last().map(|step| &step.zone) else {
            return SecurityStatus::Bogus(ede_code::DNSSEC_BOGUS);
        };
        if onetdns_dnssec::validate_answer(
            qname,
            qtype,
            &answer_msg.answers,
            &answer_msg.authorities,
            &self.zone_keys(apex, keys),
            &mut onetdns_dnssec::VerificationBudget::new(),
        )
        .is_some()
        {
            SecurityStatus::Secure
        } else {
            SecurityStatus::Bogus(ede_code::DNSSEC_BOGUS)
        }
    }

    fn zone_keys<'a>(
        &self,
        apex: &'a Name,
        keys: &'a [onetdns_dnssec::Dnskey],
    ) -> onetdns_dnssec::ZoneKeys<'a> {
        onetdns_dnssec::ZoneKeys {
            apex,
            keys,
            now: now_secs(),
            nsec3_max_iterations: self.nsec3_max_iterations,
        }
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

    /// Returns the status and the authority records to keep. The caller overwrites the authority
    /// section with them so no unvalidated NSEC remains.
    fn validate_denial_with_keys(
        &self,
        qname: &Name,
        qtype: RecordType,
        out: &Message,
        chain: &[ZoneStep],
        keys: &[onetdns_dnssec::Dnskey],
    ) -> (SecurityStatus, Vec<Record>) {
        let Some(apex) = chain.last().map(|step| &step.zone) else {
            return (SecurityStatus::Bogus(ede_code::DNSSEC_BOGUS), Vec::new());
        };
        match onetdns_dnssec::validate_denial(
            qname,
            qtype,
            out.header.rcode == ResponseCode::NXDomain.0,
            &out.authorities,
            &self.zone_keys(apex, keys),
            &mut onetdns_dnssec::VerificationBudget::new(),
        ) {
            onetdns_dnssec::Denial::Proven { records, opt_out } if opt_out => {
                (SecurityStatus::Insecure, records)
            }
            onetdns_dnssec::Denial::Proven { records, .. } => (SecurityStatus::Secure, records),
            // RFC 9276 gives a proof too costly to examine its own code.
            onetdns_dnssec::Denial::Unproven {
                excessive_nsec3: true,
            } => (
                SecurityStatus::Bogus(ede_code::UNSUPPORTED_NSEC3_ITERATIONS),
                Vec::new(),
            ),
            onetdns_dnssec::Denial::Unproven { .. } => {
                (SecurityStatus::Bogus(ede_code::DNSSEC_BOGUS), Vec::new())
            }
        }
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
    onetdns_core::unix_now() as u32
}

#[cfg(test)]
mod tests;
