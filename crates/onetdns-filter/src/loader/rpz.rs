use std::convert::Infallible;
use std::io::{self, Read};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use onetdns_core::{BlockResponse, CnameTarget, FilterVerdict, IpNet, RewriteTarget};
use onetdns_proto::master_file::for_each_record;
use onetdns_proto::Name;

use super::file::{max_list_bytes, too_large};
use super::rule::is_unspecified_or_loopback;
use crate::engine::{EngineParts, RpzIpRule, RpzNameRule};

pub fn read_rpz_list(list: impl Read, parts: &mut EngineParts) -> io::Result<()> {
    let max = max_list_bytes();
    let mut list = list.take(max + 1);
    let mut text = String::new();
    list.read_to_string(&mut text)?;
    if list.limit() == 0 {
        return Err(too_large(max));
    }
    parse_rpz_text(&text, parts);
    Ok(())
}

pub fn parse_rpz_text(text: &str, parts: &mut EngineParts) {
    let mut reader = ZoneReader {
        zone: parts.rpz_zones,
        ..ZoneReader::default()
    };
    parts.rpz_zones += 1;
    let Ok(()) = for_each_record(text, |omits_owner, fields| {
        reader.read(omits_owner, fields, parts);
        Ok::<_, Infallible>(())
    });
}

#[derive(Default)]
struct ZoneReader {
    zone: u32,
    origin: String,
    apex: Option<String>,
    owner: String,
}

impl ZoneReader {
    fn read(&mut self, omits_owner: bool, fields: &[&str], parts: &mut EngineParts) {
        let mut fields = fields.iter().copied();
        if !omits_owner {
            let Some(owner) = fields.next() else {
                return;
            };
            if owner.starts_with('$') {
                return self.direct(owner, fields.next());
            }
            absolute_into(&self.origin, owner, &mut self.owner);
            self.owner.make_ascii_lowercase();
        }
        let (Some(rtype), Some(rdata)) =
            (fields.find(|field| !is_ttl_or_class(field)), fields.next())
        else {
            return;
        };
        let apex = self.apex.get_or_insert_with(|| {
            if rtype.eq_ignore_ascii_case("SOA") {
                self.owner.clone()
            } else {
                self.origin.clone()
            }
        });
        let Some(owner) = below(&self.owner, apex) else {
            return;
        };
        if let Some(verdict) = action(rtype, rdata, &self.origin) {
            add_trigger(owner, verdict, self.zone, parts);
        }
    }

    /// `$INCLUDE` would read a local file.
    fn direct(&mut self, directive: &str, value: Option<&str>) {
        let Some(origin) = value.filter(|_| directive.eq_ignore_ascii_case("$ORIGIN")) else {
            return;
        };
        let mut absolute = String::new();
        absolute_into(&self.origin, origin, &mut absolute);
        absolute.make_ascii_lowercase();
        self.origin = absolute;
    }
}

/// In either order (RFC 1035); a TTL starts with a digit, and no type does.
fn is_ttl_or_class(field: &str) -> bool {
    field.starts_with(|c: char| c.is_ascii_digit())
        || ["IN", "CH", "HS", "CS"]
            .iter()
            .any(|class| field.eq_ignore_ascii_case(class))
}

fn absolute_into(origin: &str, name: &str, out: &mut String) {
    out.clear();
    if name == "@" {
        out.push_str(origin);
    } else if let Some(absolute) = name.strip_suffix('.') {
        out.push_str(absolute);
    } else {
        out.push_str(name);
        if !origin.is_empty() {
            out.push('.');
            out.push_str(origin);
        }
    }
}

fn below<'a>(name: &'a str, apex: &str) -> Option<&'a str> {
    if apex.is_empty() {
        return (!name.is_empty()).then_some(name);
    }
    name.strip_suffix(apex)?.strip_suffix('.')
}

/// rpz-drop is answered as a block: clients would take silence for an outage.
fn action(rtype: &str, rdata: &str, origin: &str) -> Option<FilterVerdict> {
    if rtype.eq_ignore_ascii_case("CNAME") {
        let special = rdata.strip_suffix('.').unwrap_or(rdata);
        if special.eq_ignore_ascii_case("rpz-passthru") {
            return Some(FilterVerdict::Allow);
        }
        if special.eq_ignore_ascii_case("rpz-drop") {
            return Some(FilterVerdict::Block(BlockResponse::NxDomain));
        }
        if special.eq_ignore_ascii_case("rpz-tcp-only") {
            return None;
        }
        let mut target = String::new();
        absolute_into(origin, rdata, &mut target);
        let alias = match target.as_str() {
            "" => return Some(FilterVerdict::Block(BlockResponse::NxDomain)),
            "*" => return Some(FilterVerdict::Block(BlockResponse::NoData)),
            _ => match target.strip_prefix("*.") {
                Some(suffix) => CnameTarget::Wildcard(Name::from_str(suffix).ok()?),
                None => CnameTarget::Name(Name::from_str(&target).ok()?),
            },
        };
        return Some(FilterVerdict::Rewrite(RewriteTarget::Cname(alias)));
    }
    if !rtype.eq_ignore_ascii_case("A") && !rtype.eq_ignore_ascii_case("AAAA") {
        return None;
    }
    let ip: IpAddr = rdata.parse().ok()?;
    Some(if is_unspecified_or_loopback(&ip) {
        FilterVerdict::Block(BlockResponse::NxDomain)
    } else {
        FilterVerdict::Rewrite(RewriteTarget::ip(ip))
    })
}

fn add_trigger(owner: &str, verdict: FilterVerdict, zone: u32, parts: &mut EngineParts) {
    let (encoded, mark) = owner.rsplit_once('.').unwrap_or(("", owner));
    match mark {
        "rpz-client-ip" => add_net(&mut parts.rpz_client_ip, encoded, verdict, zone),
        "rpz-ip" => add_net(&mut parts.rpz_ip, encoded, verdict, zone),
        "rpz-nsip" => add_net(&mut parts.rpz_nsip, encoded, verdict, zone),
        "rpz-nsdname" => {
            let rule = hostname(encoded)
                .and_then(|(name, subdomains)| RpzNameRule::new(name, subdomains, verdict, zone));
            if let Some(rule) = rule {
                parts.rpz_nsdname.push(rule);
            }
        }
        _ => {
            if let Some((name, subdomains)) = hostname(owner) {
                parts.rpz_qnames.insert(name, subdomains, verdict, zone);
            }
        }
    }
}

fn add_net(rules: &mut Vec<RpzIpRule>, encoded: &str, verdict: FilterVerdict, zone: u32) {
    if let Some(net) = rpz_ip_to_net(encoded) {
        rules.push(RpzIpRule::new(net, verdict, zone));
    }
}

/// `*` alone covers every name.
fn hostname(name: &str) -> Option<(&str, bool)> {
    if name == "*" {
        return Some(("", true));
    }
    let (name, subdomains) = match name.strip_prefix("*.") {
        Some(parent) => (parent, true),
        None => (name, false),
    };
    let hostname_label = |label: &str| {
        !label.is_empty()
            && label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    };
    name.split('.')
        .all(hostname_label)
        .then_some((name, subdomains))
}

/// The prefix length, then the address with its last part first.
fn rpz_ip_to_net(encoded: &str) -> Option<IpNet> {
    let (prefix, reversed) = encoded.split_once('.')?;
    let address = match reversed_v4(reversed) {
        Some(v4) => IpAddr::V4(v4),
        None => IpAddr::V6(reversed_v6(reversed)?),
    };
    IpNet::new(address, prefix.parse().ok()?)
}

fn reversed_v4(reversed: &str) -> Option<Ipv4Addr> {
    let mut octets = [0u8; 4];
    let mut labels = reversed.split('.');
    for octet in octets.iter_mut().rev() {
        let label = labels.next()?;
        if !label.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        *octet = label.parse().ok()?;
    }
    labels.next().is_none().then_some(Ipv4Addr::from(octets))
}

/// `zz` stands for the zero groups that `::` leaves out.
fn reversed_v6(reversed: &str) -> Option<Ipv6Addr> {
    let labels = reversed.split('.').count();
    let mut groups = [0u16; 8];
    let mut next = groups.len();
    let mut zeros_seen = false;
    for label in reversed.split('.') {
        if label == "zz" {
            let zeros = groups
                .len()
                .checked_sub(labels - 1)
                .filter(|&zeros| zeros > 0 && !zeros_seen)?;
            zeros_seen = true;
            next = next.checked_sub(zeros)?;
        } else {
            next = next.checked_sub(1)?;
            groups[next] = u16::from_str_radix(label, 16).ok()?;
        }
    }
    (next == 0).then_some(Ipv6Addr::from(groups))
}

#[cfg(test)]
#[path = "../../tests/unit/loader/rpz.rs"]
mod tests;
