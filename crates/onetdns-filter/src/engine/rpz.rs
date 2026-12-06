//! Response policy zone rules on addresses and nameservers.

use onetdns_core::{FilterVerdict, IpNet};
use onetdns_proto::Name;

use super::BlockEngine;

#[derive(Debug, Clone)]
pub struct RpzIpRule {
    pub net: IpNet,
    pub verdict: FilterVerdict,
    /// Shown to identify the rule.
    pub display: Box<str>,
}

impl RpzIpRule {
    pub fn new(net: IpNet, verdict: FilterVerdict) -> Self {
        let display = net.to_string().into_boxed_str();
        Self {
            net,
            verdict,
            display,
        }
    }
}

#[derive(Debug, Clone)]
/// Nameserver-based RPZ rule.
pub struct RpzNameRule {
    pub(crate) suffix: Name,
    pub verdict: FilterVerdict,
}

impl RpzNameRule {
    pub fn new(domain: &str, verdict: FilterVerdict) -> Option<Self> {
        let suffix = Name::from_str(domain.trim_end_matches('.')).ok()?;
        Some(Self { suffix, verdict })
    }

    pub fn matches(&self, ns: &Name) -> bool {
        ns.ends_with_ignore_case(&self.suffix)
    }

    /// When several match, the more specific wins.
    fn specificity(&self) -> usize {
        self.suffix.labels().len()
    }
}

impl BlockEngine {
    pub fn has_rpz_ip(&self) -> bool {
        !self.parts.rpz_ip.is_empty()
    }

    pub fn rpz_ip_verdict(&self, ip: std::net::IpAddr) -> Option<&FilterVerdict> {
        self.rpz_ip_nets
            .longest(&ip)
            .map(|(_, at)| &self.parts.rpz_ip[at].verdict)
    }

    pub fn has_rpz_ns(&self) -> bool {
        !self.parts.rpz_nsdname.is_empty() || !self.parts.rpz_nsip.is_empty()
    }

    /// The most specific rule wins.
    pub fn rpz_ns_verdict(
        &self,
        ns_names: &[Name],
        ns_ips: &[std::net::IpAddr],
    ) -> Option<FilterVerdict> {
        if !self.has_rpz_ns() {
            return None;
        }
        if let Some((_, at)) = ns_ips
            .iter()
            .filter_map(|ip| self.rpz_nsip_nets.longest(ip))
            .max_by_key(|(prefix, _)| *prefix)
        {
            return Some(self.parts.rpz_nsip[at].verdict.clone());
        }
        ns_names
            .iter()
            .flat_map(|name| {
                self.parts
                    .rpz_nsdname
                    .iter()
                    .filter(move |rule| rule.matches(name))
            })
            .max_by_key(|rule| rule.specificity())
            .map(|rule| rule.verdict.clone())
    }
}

#[cfg(test)]
mod tests;
