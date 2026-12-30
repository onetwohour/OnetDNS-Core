//! Answers forward and reverse names from the DHCP lease pool.

use std::net::Ipv4Addr;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::Arc;

use onetdns_proto::{Message, Name, RData, Record, RecordType};

use super::{answer_message, outcome_to_option};
use crate::native::{ResolveOutcome, Resolver};
use onetdns_edge::dhcp::{hostname_key, valid_host_label, LeaseNameIndex, MAX_HOSTNAME};

/// A question lease data can answer.
enum LeaseQuestion<'a> {
    /// A or AAAA for a name one label under the local domain, with no dot in the label; holds that
    /// label.
    Host(&'a [u8]),
    /// PTR for an IPv4 reverse name.
    Reverse(Ipv4Addr),
}

/// The one rule for which questions the lease layer takes. Both names are uncompressed wire in any
/// case.
fn lease_question<'a>(qname: &'a [u8], qtype: u16, domain: &[u8]) -> Option<LeaseQuestion<'a>> {
    match RecordType(qtype) {
        RecordType::A | RecordType::AAAA => {
            let len = usize::from(*qname.first()?);
            let (label, rest) = qname.get(1..)?.split_at_checked(len)?;
            let host = len != 0 && !label.contains(&b'.') && rest.eq_ignore_ascii_case(domain);
            host.then_some(LeaseQuestion::Host(label))
        }
        RecordType::PTR => ipv4_reverse(qname).map(LeaseQuestion::Reverse),
        _ => None,
    }
}

/// `d.c.b.a.in-addr.arpa` with decimal labels and no leading zeros.
fn ipv4_reverse(qname: &[u8]) -> Option<Ipv4Addr> {
    const SUFFIX: &[u8] = b"\x07in-addr\x04arpa\x00";
    let mut octets = [0u8; 4];
    let mut rest = qname;
    for octet in octets.iter_mut().rev() {
        let (&len, tail) = rest.split_first()?;
        let (digits, tail) = tail.split_at_checked(usize::from(len))?;
        let canonical = matches!(digits, [b'0'] | [b'1'..=b'9', ..]);
        if !canonical || digits.len() > 3 || !digits.iter().all(u8::is_ascii_digit) {
            return None;
        }
        let value = digits
            .iter()
            .fold(0u16, |value, digit| value * 10 + u16::from(digit - b'0'));
        *octet = u8::try_from(value).ok()?;
        rest = tail;
    }
    rest.eq_ignore_ascii_case(SUFFIX)
        .then(|| Ipv4Addr::from(octets))
}

fn local_domain(domain: &str) -> Option<Name> {
    Name::from_str(domain.trim().trim_end_matches('.'))
        .ok()
        .filter(|name| !name.is_root())
}

/// The questions the fast paths leave to this layer. Leases only hold addresses in the served
/// subnet, so reverse names outside it stay on the fast paths.
#[derive(Clone)]
pub(crate) struct LeaseNameScope {
    domain: Name,
    network: u32,
    mask: u32,
}

impl LeaseNameScope {
    /// None when the domain is empty or the root.
    pub(crate) fn new(domain: &str, server_ip: Ipv4Addr, mask: Ipv4Addr) -> Option<Self> {
        let mask = u32::from(mask);
        Some(Self {
            domain: local_domain(domain)?,
            network: u32::from(server_ip) & mask,
            mask,
        })
    }

    /// `qname` is uncompressed wire in any case.
    pub(crate) fn takes(&self, qname: &[u8], qtype: u16) -> bool {
        match lease_question(qname, qtype, self.domain.as_uncompressed_wire()) {
            Some(LeaseQuestion::Host(_)) => true,
            Some(LeaseQuestion::Reverse(ip)) => u32::from(ip) & self.mask == self.network,
            None => false,
        }
    }
}

pub struct DhcpDnsLayer {
    inner: Arc<dyn Resolver>,
    names: LeaseNameIndex,
    /// None disables name answers.
    domain: Option<Name>,
    /// Cap on answer TTLs.
    local_ttl: Arc<AtomicU32>,
}

impl DhcpDnsLayer {
    pub fn new(
        inner: Arc<dyn Resolver>,
        names: LeaseNameIndex,
        domain: &str,
        local_ttl: Arc<AtomicU32>,
    ) -> Self {
        DhcpDnsLayer {
            inner,
            names,
            domain: local_domain(domain),
            local_ttl,
        }
    }

    /// Never longer than the lease; None once it expired. Lease times are uptime seconds.
    fn lease_ttl(&self, expiry: u64, now: u64) -> Option<u32> {
        let remaining = expiry.saturating_sub(now).min(u64::from(u32::MAX)) as u32;
        (remaining > 0).then(|| self.local_ttl.load(Ordering::Acquire).min(remaining))
    }

    fn answer(&self, req: &Message, domain: &Name) -> Option<Message> {
        let q = req.questions.first()?;
        let record = match lease_question(
            q.name.as_uncompressed_wire(),
            q.qtype.0,
            domain.as_uncompressed_wire(),
        )? {
            LeaseQuestion::Host(host) => {
                let mut buf = [0u8; MAX_HOSTNAME];
                let key = hostname_key(host, &mut buf)?;
                if !self.names.may_hold_name(key) {
                    return None;
                }
                let now = onetdns_core::uptime().as_secs();
                let (ip, expiry) = self.names.read().address(key, now)?;
                let ttl = self.lease_ttl(expiry, now)?;
                (q.qtype == RecordType::A).then(|| Record::new(q.name.clone(), ttl, RData::A(ip)))
            }
            LeaseQuestion::Reverse(ip) => {
                if !self.names.may_hold_address(ip) {
                    return None;
                }
                let now = onetdns_core::uptime().as_secs();
                let (host, expiry) = {
                    let names = self.names.read();
                    let (host, expiry) = names.hostname(ip)?;
                    if !valid_host_label(host) {
                        return None;
                    }
                    (host.as_bytes().to_vec(), expiry)
                };
                let ttl = self.lease_ttl(expiry, now)?;
                let mut labels = Vec::with_capacity(domain.num_labels() + 1);
                labels.push(host);
                labels.extend(domain.labels().map(<[u8]>::to_vec));
                let target = Name::from_labels(labels).ok()?;
                Some(Record::new(q.name.clone(), ttl, RData::Ptr(target)))
            }
        };
        Some(answer_message(
            req.header.id,
            q.name.clone(),
            q.qtype,
            record.into_iter().collect(),
        ))
    }
}

impl Resolver for DhcpDnsLayer {
    fn resolve(&self, req: &Message) -> Option<Message> {
        outcome_to_option(self.resolve_outcome(req))
    }

    fn resolve_outcome(&self, req: &Message) -> ResolveOutcome {
        if let Some(answer) = self
            .domain
            .as_ref()
            .and_then(|domain| self.answer(req, domain))
        {
            return ResolveOutcome::Response(answer);
        }
        self.inner.resolve_outcome(req)
    }
}

#[cfg(test)]
#[path = "../../../tests/unit/resolver/layers/dhcp_dns.rs"]
mod tests;
