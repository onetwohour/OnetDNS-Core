//! A layer whose answers depend on more than the question must close the fast path.

mod acme_challenge;
mod aggressive_nsec;
mod authority;
mod below_nxdomain;
mod cache_db;
mod ddr;
mod dhcp_dns;
mod dynamic_record;
mod ecs;
mod fallback;
mod ipset;
mod local_address;
mod local_only;
mod name_rate_limit;
mod prefetch;
mod serve_stale;
mod split;
mod stub;
#[cfg(test)]
#[path = "../../../tests/unit/resolver/layers/testing.rs"]
mod testing;

pub use acme_challenge::AcmeChallengeLayer;
pub use aggressive_nsec::AggressiveNsecLayer;
pub(crate) use authority::authority_message;
pub use authority::AuthorityLayer;
pub use below_nxdomain::BelowNxdomainLayer;
pub use cache_db::{CacheDbLayer, CacheDbScope, LONGEST_SHARED_VALUE, SHARED_KEY_PREFIX};
pub use ddr::{DdrEndpoint, DdrLayer};
pub use dhcp_dns::DhcpDnsLayer;
pub(crate) use dhcp_dns::LeaseNameScope;
pub use dynamic_record::{DynamicRecordLayer, HealthChecks};
pub use ecs::EcsLayer;
pub use fallback::FallbackLayer;
pub use ipset::IpsetLayer;
pub(crate) use ipset::TrackedDomains;
pub use local_address::{LocalAddressLayer, LocalAddressTable};
pub use local_only::{LocalOnlyLayer, LocalOnlyNames};
pub use name_rate_limit::NameRateLimitLayer;
pub use prefetch::PrefetchLayer;
pub use serve_stale::ServeStaleLayer;
pub use split::{Route, SplitResolver};
pub use stub::StubLayer;

use onetdns_config::configured_name_key;
use onetdns_proto::{DnsClass, Message, Name, Question, Record, RecordType};

use crate::native::ResolveOutcome;

/// The tail from any label start is the key of that ancestor.
fn name_class_key<'a>(name: &Name, class: DnsClass, buf: &'a mut [u8; 257]) -> Option<&'a [u8]> {
    let len = name.canonical_key_into(&mut buf[..255])?.len();
    buf[len..len + 2].copy_from_slice(&class.0.to_be_bytes());
    Some(&buf[..len + 2])
}

fn suffix_starts(wire: &[u8]) -> impl Iterator<Item = usize> + '_ {
    let mut next = Some(0);
    std::iter::from_fn(move || {
        let start = next?;
        let len = *wire.get(start)?;
        next = (len != 0).then(|| start + 1 + usize::from(len));
        Some(start)
    })
}

fn retarget_message(mut response: Message, request: &Message) -> Message {
    crate::cache::retarget(&mut response, request);
    response
}

pub(crate) fn cap_message_ttls(message: &mut Message, cap: u32) {
    for record in message
        .answers
        .iter_mut()
        .chain(message.authorities.iter_mut())
        .chain(message.additionals.iter_mut())
    {
        if record.rtype != RecordType::OPT {
            record.ttl = record.ttl.min(cap);
        }
    }
}

fn answer_message(id: u16, name: Name, qtype: RecordType, answers: Vec<Record>) -> Message {
    let mut m = Message::default();
    m.header.id = id;
    m.header.response = true;
    m.questions = vec![Question {
        name,
        qtype,
        qclass: DnsClass::IN,
    }];
    m.answers = answers;
    m
}

fn is_zone_ancestor(zone: &Name, qname: &Name) -> bool {
    zone.num_labels() <= qname.num_labels() && qname.suffix(zone.num_labels()).eq_ignore_case(zone)
}

/// With opt-out, nonexistence cannot be concluded.
fn nsec3_has_optout(records: &[Record]) -> bool {
    records
        .iter()
        .filter_map(onetdns_dnssec::Nsec3::from_record)
        .any(|n| n.flags & 1 != 0)
}

/// Backends strip proofs from answers to requests without DO.
fn with_dnssec_records(req: &Message) -> std::borrow::Cow<'_, Message> {
    if req.dnssec_ok() {
        return std::borrow::Cow::Borrowed(req);
    }
    let mut asked = req.clone();
    super::dnssecfwd::set_dnssec_ok(&mut asked);
    std::borrow::Cow::Owned(asked)
}

/// A caller that wants a bare message cannot apply a name server rule.
pub(crate) fn outcome_to_option(outcome: ResolveOutcome) -> Option<Message> {
    match outcome {
        ResolveOutcome::Response(response) => Some(response),
        ResolveOutcome::NsRule(..) | ResolveOutcome::Failure(_) => None,
    }
}

#[cfg(test)]
#[path = "../../../tests/unit/resolver/layers/mod.rs"]
mod tests;
