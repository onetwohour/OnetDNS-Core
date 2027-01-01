//! A layer whose answers depend on more than the question must close the fast path.

pub mod acme_challenge;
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
mod split;
#[cfg(any(test, feature = "testing"))]
#[path = "../../tests/unit/layers/testing.rs"]
pub mod testing;

use onetdns_config::configured_name_key;
use onetdns_proto::{DnsClass, Message, Name, Question, Record, RecordType};

use crate::answer::retarget;

pub use acme_challenge::AcmeChallengeLayer;
pub(crate) use aggressive_nsec::AggressiveNsecLayer;
pub use authority::{authority_message, AuthorityLayer};
pub(crate) use below_nxdomain::BelowNxdomainLayer;
pub(crate) use cache_db::{CacheDbLayer, CacheDbScope};
pub use ddr::{encrypted_endpoints, DdrEndpoint, DdrLayer};
pub(crate) use dhcp_dns::DhcpDnsLayer;
pub use dhcp_dns::LeaseNameScope;
pub use dynamic_record::DynamicRecordLayer;
pub(crate) use dynamic_record::HealthChecks;
pub(crate) use ecs::EcsLayer;
pub use fallback::FallbackLayer;
pub(crate) use ipset::IpsetLayer;
pub use ipset::{ipset_layer_active, tracked_domains};
pub use local_address::{LocalAddressLayer, LocalAddressTable};
pub use local_only::{LocalOnlyLayer, LocalOnlyNames};
pub use name_rate_limit::NameRateLimitLayer;
pub use split::{Route, SplitRoutes};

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
    retarget(&mut response, request);
    response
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

#[cfg(test)]
#[path = "../../tests/unit/layers/mod.rs"]
mod tests;
