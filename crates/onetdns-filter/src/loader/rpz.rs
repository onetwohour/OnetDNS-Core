//! Response policy zone text: its triggers, and the verdict each action gives.

use std::net::IpAddr;

use onetdns_core::{BlockResponse, FilterVerdict, IpNet, RewriteTarget};
use onetdns_proto::Name;

use super::rule::{is_unspecified_or_loopback, looks_like_domain};
use crate::engine::{EngineParts, RpzIpRule, RpzNameRule};

/// Handles the subset this server supports: name-based and address-based rules.
pub fn parse_rpz_text(text: &str, parts: &mut EngineParts) {
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty()
            || line.starts_with(';')
            || line.starts_with('$')
            || line.starts_with("@")
        {
            continue;
        }
        let mut toks = line.split_whitespace();
        let owner = match toks.next() {
            Some(o) => o.trim_end_matches('.'),
            None => continue,
        };

        let rest: Vec<&str> = toks.collect();
        let (rtype, rdata) = match find_type(&rest) {
            Some(x) => x,
            None => continue,
        };

        let verdict = match rpz_action_verdict(rtype, rdata) {
            Some(v) => v,
            None => continue,
        };

        if let Some(enc) = rpz_ip_owner(owner, "rpz-client-ip") {
            if let Some(net) = rpz_ip_to_net(enc) {
                parts.rpz_client_ip.push(RpzIpRule::new(net, verdict));
            }
            continue;
        }
        if let Some(enc) = rpz_ip_owner(owner, "rpz-ip") {
            if let Some(net) = rpz_ip_to_net(enc) {
                parts.rpz_ip.push(RpzIpRule::new(net, verdict));
            }
            continue;
        }

        if let Some(enc) = rpz_ip_owner(owner, "rpz-nsip") {
            if let Some(net) = rpz_ip_to_net(enc) {
                parts.rpz_nsip.push(RpzIpRule::new(net, verdict));
            }
            continue;
        }

        if let Some(nsd) = rpz_ip_owner(owner, "rpz-nsdname") {
            let (dom, subdomains) = split_wildcard(nsd);
            if looks_like_domain(dom) {
                if let Some(rule) = RpzNameRule::new(dom, subdomains, verdict) {
                    parts.rpz_nsdname.push(rule);
                }
            }
            continue;
        }

        if owner.starts_with("rpz-") || owner.is_empty() {
            continue;
        }
        let (dom, subdomains) = split_wildcard(owner);
        if !looks_like_domain(dom) {
            continue;
        }
        apply_rpz_verdict_qname(parts, dom, subdomains, verdict);
    }
}

/// rpz-drop means no answer, but it is answered with the configured block response: silence from a
/// fetched zone makes clients treat the block as an outage and retry until they time out. Silence
/// is used only for names the operator chose with NORESPONSE. rpz-tcp-only is not supported and the
/// rule is skipped. Neither is taken as a CNAME target.
fn rpz_action_verdict(rtype: &str, rdata: &[&str]) -> Option<FilterVerdict> {
    match rtype.to_ascii_uppercase().as_str() {
        "CNAME" => {
            let target = rdata.first().copied().unwrap_or(".");
            Some(match target.to_ascii_lowercase().as_str() {
                "." => FilterVerdict::Block(BlockResponse::NxDomain),
                "*." => FilterVerdict::Block(BlockResponse::NoData),
                "rpz-passthru." | "rpz-passthru" => FilterVerdict::Allow,
                "rpz-drop." | "rpz-drop" => FilterVerdict::Block(BlockResponse::NxDomain),
                "rpz-tcp-only." | "rpz-tcp-only" => return None,
                t => FilterVerdict::Rewrite(RewriteTarget::Cname(
                    Name::from_str(t.trim_end_matches('.')).ok()?,
                )),
            })
        }
        "A" | "AAAA" => {
            let ip: IpAddr = rdata.first()?.parse().ok()?;
            if is_unspecified_or_loopback(&ip) {
                Some(FilterVerdict::Block(BlockResponse::NxDomain))
            } else {
                Some(FilterVerdict::Rewrite(RewriteTarget::ip(ip)))
            }
        }
        _ => None,
    }
}

/// An RPZ owner name covers only that name; subdomains are covered by a separate owner starting
/// with `*.`. The engine's suffix rules also cover the parent name itself, so a `*.example` rule
/// matches example too: the domain sets have no rule that covers subdomains only.
fn apply_rpz_verdict_qname(
    parts: &mut EngineParts,
    dom: &str,
    subdomains: bool,
    verdict: FilterVerdict,
) {
    let set = match verdict {
        FilterVerdict::Allow => &mut parts.allow,
        FilterVerdict::Block(BlockResponse::NoData) => &mut parts.nodata,
        FilterVerdict::Block(BlockResponse::Refused) => &mut parts.refuse,
        FilterVerdict::Block(_) => &mut parts.block,
        FilterVerdict::Drop => &mut parts.no_response,
        FilterVerdict::Rewrite(target) => {
            if subdomains {
                parts.rewrites.add_suffix(dom, target);
            } else {
                parts.rewrites.add_exact(dom, target);
            }
            return;
        }
    };
    if subdomains {
        set.add_suffix(dom);
    } else {
        set.add_exact(dom);
    }
}

/// The name an owner stands for, and whether it began with `*.`, which covers only the names
/// under it.
fn split_wildcard(owner: &str) -> (&str, bool) {
    match owner.strip_prefix("*.") {
        Some(parent) => (parent, true),
        None => (owner, false),
    }
}

fn rpz_ip_owner<'a>(owner: &'a str, marker: &str) -> Option<&'a str> {
    let pat = format!(".{marker}");
    let idx = owner.find(&pat)?;
    let enc = &owner[..idx];
    (!enc.is_empty()).then_some(enc)
}

/// Decodes RPZ's reversed address notation into a network.
fn rpz_ip_to_net(enc: &str) -> Option<IpNet> {
    let labels: Vec<&str> = enc.split('.').collect();
    if labels.len() < 2 {
        return None;
    }
    let prefix: u8 = labels[0].parse().ok()?;
    let rev = &labels[1..];

    if rev.len() == 4
        && rev
            .iter()
            .all(|l| !l.is_empty() && l.bytes().all(|b| b.is_ascii_digit()))
    {
        let o: Vec<u8> = rev.iter().filter_map(|l| l.parse::<u8>().ok()).collect();
        if o.len() == 4 && prefix <= 32 {
            return format!("{}.{}.{}.{}/{}", o[3], o[2], o[1], o[0], prefix)
                .parse()
                .ok();
        }
        return None;
    }

    if prefix > 128 {
        return None;
    }
    let mut net_order: Vec<&str> = rev.to_vec();
    net_order.reverse();
    let zz = net_order.iter().filter(|g| **g == "zz").count();
    if zz > 1 {
        return None;
    }
    let non_zz = net_order.len() - zz;
    let mut groups: Vec<String> = Vec::with_capacity(8);
    for g in &net_order {
        if *g == "zz" {
            let zeros = 8usize.checked_sub(non_zz)?;
            if zeros == 0 {
                return None;
            }
            for _ in 0..zeros {
                groups.push("0".to_string());
            }
        } else {
            let v = u16::from_str_radix(g, 16).ok()?;
            groups.push(format!("{v:x}"));
        }
    }
    if groups.len() != 8 {
        return None;
    }
    format!("{}/{}", groups.join(":"), prefix).parse().ok()
}

fn find_type<'a>(rest: &'a [&'a str]) -> Option<(&'a str, &'a [&'a str])> {
    for (i, t) in rest.iter().enumerate() {
        let up = t.to_ascii_uppercase();
        if matches!(up.as_str(), "CNAME" | "A" | "AAAA" | "PTR" | "TXT") {
            return Some((rest[i], &rest[i + 1..]));
        }
    }
    None
}

#[cfg(test)]
mod tests;
