//! Response policy zone text: its triggers, and the verdict each action gives.

use std::convert::Infallible;
use std::io::{self, Read};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use onetdns_core::{BlockResponse, CnameTarget, FilterVerdict, IpNet, RewriteTarget};
use onetdns_proto::master_file::for_each_logical_line;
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

/// Reads the zone as a master file (RFC 1035), so `$ORIGIN`, `@`, absolute names, and lines that
/// leave out the owner mean what they mean in any zone. A trigger is its owner's name below the
/// apex: the owner of the SOA when the zone starts with one, and otherwise the origin at the first
/// record. Records at the apex or outside it, and actions this server does not take, are skipped.
/// The zone ranks after those read into `parts` before it.
pub fn parse_rpz_text(text: &str, parts: &mut EngineParts) {
    let mut reader = ZoneReader {
        zone: parts.rpz_zones,
        ..ZoneReader::default()
    };
    parts.rpz_zones += 1;
    let Ok(()) = for_each_logical_line(text, |omits_owner, line| {
        reader.read(omits_owner, line, parts);
        Ok::<_, Infallible>(())
    });
}

/// Names are absolute and without the final dot, so the root is empty. Owners and the origin are
/// lowercase.
#[derive(Default)]
struct ZoneReader {
    zone: u32,
    origin: String,
    /// Fixed by the first record.
    apex: Option<String>,
    /// The owner of the last record, which a line without one takes.
    owner: String,
}

impl ZoneReader {
    fn read(&mut self, omits_owner: bool, line: &str, parts: &mut EngineParts) {
        let mut tokens = line.split_whitespace();
        if line.starts_with('$') {
            // Other directives are ignored; `$INCLUDE` would read a local file.
            if let (Some(directive), Some(origin)) = (tokens.next(), tokens.next()) {
                if directive.eq_ignore_ascii_case("$ORIGIN") {
                    let mut absolute = String::new();
                    absolute_into(&self.origin, origin, &mut absolute);
                    absolute.make_ascii_lowercase();
                    self.origin = absolute;
                }
            }
            return;
        }
        if !omits_owner {
            let Some(owner) = tokens.next() else {
                return;
            };
            absolute_into(&self.origin, owner, &mut self.owner);
            self.owner.make_ascii_lowercase();
        }
        let (Some(rtype), Some(rdata)) =
            (tokens.find(|token| !is_ttl_or_class(token)), tokens.next())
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
}

/// TTL and class come before the type in either order. A TTL starts with a digit, and no type does.
fn is_ttl_or_class(token: &str) -> bool {
    token.starts_with(|c: char| c.is_ascii_digit())
        || ["IN", "CH", "HS", "CS"]
            .iter()
            .any(|class| token.eq_ignore_ascii_case(class))
}

/// Writes `name` as an absolute name without the final dot. `@` is the origin, and a name without
/// the final dot is relative to it.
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

/// The part of `name` below `apex`; None for the apex itself and for names outside it.
fn below<'a>(name: &'a str, apex: &str) -> Option<&'a str> {
    if apex.is_empty() {
        return (!name.is_empty()).then_some(name);
    }
    name.strip_suffix(apex)?.strip_suffix('.')
}

/// rpz-drop means no answer, but it is answered with the configured block response: silence from a
/// fetched zone makes clients treat the block as an outage and retry until they time out. Silence
/// is used only for names the operator chose with NORESPONSE. rpz-tcp-only is not supported and the
/// rule is skipped. Neither is taken as a CNAME target, with or without the final dot. Of the other
/// targets, the root is NXDOMAIN, `*.` is NODATA, and `*.suffix` puts the query name before suffix.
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

/// Files a trigger by its last label, the one right below the apex, which marks the kinds other
/// than QNAME.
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

/// The name a QNAME or NSDNAME trigger stands for, and whether it began with `*.`, which covers
/// only the names under it. `*` alone is `*.` over the root, the empty name, so it covers every
/// name. None unless every label is a nonempty hostname label.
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

/// Decodes RPZ's address notation: the prefix length, then the address with its last part first.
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

/// `zz` stands for the zero groups that `::` would leave out, at least one.
fn reversed_v6(reversed: &str) -> Option<Ipv6Addr> {
    let labels = reversed.split('.').count();
    let mut groups = [0u16; 8];
    let mut next = groups.len();
    let mut zeros_seen = false;
    for label in reversed.split('.') {
        if label == "zz" {
            // Every other label is one group.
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
