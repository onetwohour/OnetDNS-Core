//! DNSSEC validation of answers and denials, and the SERVFAIL a bogus answer turns into.

use std::time::Instant;

use onetdns_proto::{ede_code, Edns, Message, Name, Record, RecordType, ResponseCode};

use crate::keys::keyed_steps;
use crate::response::Terminal;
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

/// The records a secure status vouches for, with their signatures: the only ones the response may
/// then keep. Empty with any other status.
#[derive(Debug, Default)]
pub(crate) struct Validated {
    pub(crate) answers: Vec<Record>,
    pub(crate) authorities: Vec<Record>,
}

impl Recursor {
    /// Validates how `msg` ends for `qname`, fetching the keys of the chain it lacks.
    pub(crate) fn validate_terminal(
        &self,
        qname: &Name,
        qtype: RecordType,
        terminal: Terminal,
        msg: &Message,
        chain: &[ZoneStep],
        deadline: Instant,
    ) -> (SecurityStatus, Validated) {
        if let Some(status) = self.status_without_keys(qname, qtype, terminal) {
            return (status, Validated::default());
        }
        match self.validated_chain_keys(chain, deadline) {
            Ok(keys) => self.validate_with_keys(qname, qtype, terminal, msg, chain, &keys),
            Err(status) => (status, Validated::default()),
        }
    }

    /// A name configured insecure, signatures asked for themselves, which are not signed, and a
    /// DNAME overflow, which carries nothing to check.
    fn status_without_keys(
        &self,
        qname: &Name,
        qtype: RecordType,
        terminal: Terminal,
    ) -> Option<SecurityStatus> {
        let unsigned = match terminal {
            Terminal::Answer => qtype == RecordType::RRSIG,
            Terminal::Denial => false,
            Terminal::DnameOverflow => true,
        };
        (unsigned || self.is_domain_insecure(qname)).then_some(SecurityStatus::Insecure)
    }

    /// Accepts only the leaf zone as signer.
    fn validate_with_keys(
        &self,
        qname: &Name,
        qtype: RecordType,
        terminal: Terminal,
        msg: &Message,
        chain: &[ZoneStep],
        keys: &[onetdns_dnssec::Dnskey],
    ) -> (SecurityStatus, Validated) {
        let bogus = || {
            (
                SecurityStatus::Bogus(ede_code::DNSSEC_BOGUS),
                Validated::default(),
            )
        };
        let Some(apex) = chain.last().map(|step| &step.zone) else {
            return bogus();
        };
        let zone = self.zone_keys(apex, keys);
        let budget = &mut onetdns_dnssec::VerificationBudget::new();
        let nxdomain = msg.header.rcode == ResponseCode::NXDomain.0;
        match terminal {
            Terminal::Answer => match onetdns_dnssec::validate_answer(
                qname,
                qtype,
                &msg.answers,
                &msg.authorities,
                &zone,
                budget,
            ) {
                Some(valid) => (
                    SecurityStatus::Secure,
                    Validated {
                        answers: valid.records,
                        authorities: valid.wildcard_proof,
                    },
                ),
                None => bogus(),
            },
            Terminal::Denial => {
                match onetdns_dnssec::validate_denial(
                    qname,
                    qtype,
                    nxdomain,
                    &msg.authorities,
                    &zone,
                    budget,
                ) {
                    onetdns_dnssec::Denial::Proven {
                        records,
                        opt_out: false,
                    } => (
                        SecurityStatus::Secure,
                        Validated {
                            answers: Vec::new(),
                            authorities: records,
                        },
                    ),
                    // Opt-out leaves room for an unsigned delegation.
                    onetdns_dnssec::Denial::Proven { opt_out: true, .. } => {
                        (SecurityStatus::Insecure, Validated::default())
                    }
                    // RFC 9276 gives a proof too costly to examine its own code.
                    onetdns_dnssec::Denial::Unproven {
                        excessive_nsec3: true,
                    } => (
                        SecurityStatus::Bogus(ede_code::UNSUPPORTED_NSEC3_ITERATIONS),
                        Validated::default(),
                    ),
                    onetdns_dnssec::Denial::Unproven { .. } => bogus(),
                }
            }
            Terminal::DnameOverflow => (SecurityStatus::Insecure, Validated::default()),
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

    #[cfg(unix)]
    /// `validate_terminal` for the event-driven path, which cannot issue synchronous queries here:
    /// decides only when everything is cached. `None` means the caller must fetch the missing
    /// DNSKEY first.
    pub(crate) fn validate_terminal_without_fetch(
        &self,
        qname: &Name,
        qtype: RecordType,
        terminal: Terminal,
        msg: &Message,
        chain: &[ZoneStep],
    ) -> Option<(SecurityStatus, Validated)> {
        if let Some(status) = self.status_without_keys(qname, qtype, terminal) {
            return Some((status, Validated::default()));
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

        Some(match self.validated_chain_keys(chain, Instant::now()) {
            Ok(keys) => self.validate_with_keys(qname, qtype, terminal, msg, chain, &keys),
            Err(status) => (status, Validated::default()),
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
