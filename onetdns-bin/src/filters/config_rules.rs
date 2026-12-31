use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use onetdns_config::{Config, LocalZone, LocalZoneKind};
use onetdns_core::RewriteTarget;
use onetdns_filter::{DomainSet, EngineParts, LocalZoneAction, StaticZone};

pub(super) fn merge_config_filters(config: &Config, parts: &mut EngineParts) -> Result<(), String> {
    parts.refuse = DomainSet::of_domains(&config.refused_domains);
    for (index, rw) in config.rewrites.iter().enumerate() {
        let target = parse_rewrite_answer(&rw.answer).ok_or_else(|| {
            format!("rewrites[{index}].answer needs a valid IP address or DNS name")
        })?;
        add_rewrite(parts, &rw.domain, target)
            .map_err(|error| format!("rewrites[{index}].domain: {error}"))?;
    }
    for (index, lz) in config.local_zones.iter().enumerate() {
        apply_local_zone(parts, lz).map_err(|error| format!("local_zones[{index}]: {error}"))?;
    }
    Ok(())
}

fn parse_rewrite_answer(answer: &str) -> Option<RewriteTarget> {
    let a = answer.trim();
    if let Ok(ip) = a.parse::<IpAddr>() {
        Some(RewriteTarget::ip(ip))
    } else {
        onetdns_proto::Name::from_str(a)
            .ok()
            .map(RewriteTarget::cname)
    }
}

/// Of these only the last applies.
pub(crate) fn same_rewrite(a: &str, b: &str) -> bool {
    let key = |domain: &str| {
        let below = domain.trim().starts_with("*.");
        (below, onetdns_filter::normalize_str(domain))
    };
    key(a) == key(b)
}

fn add_rewrite(parts: &mut EngineParts, domain: &str, target: RewriteTarget) -> Result<(), String> {
    let domain = domain.trim();
    let parsed = domain.strip_prefix("*.").unwrap_or(domain);
    if parsed.is_empty() || parsed.contains('*') || onetdns_proto::Name::from_str(parsed).is_err() {
        return Err("Not a valid exact name or `*.subdomain` pattern".to_string());
    }
    if domain.starts_with("*.") {
        parts.rewrites.add_suffix(domain, target);
    } else {
        parts.rewrites.add_exact(domain, target);
    }
    Ok(())
}

fn local_answer_target(answer: &onetdns_config::LocalAnswer) -> Result<RewriteTarget, String> {
    Ok(match answer {
        onetdns_config::LocalAnswer::Addresses(ips) => RewriteTarget::Records(
            ips.iter()
                .map(|ip| match ip {
                    IpAddr::V4(v4) => onetdns_proto::RData::A(*v4),
                    IpAddr::V6(v6) => onetdns_proto::RData::Aaaa(*v6),
                })
                .collect(),
        ),
        onetdns_config::LocalAnswer::Alias(name) => RewriteTarget::cname(
            onetdns_proto::Name::from_str(name)
                .map_err(|_| format!("CNAME target '{name}' is not a valid DNS name"))?,
        ),
    })
}

/// Only the most specific zone applies, so a transparent one lifts the one around it.
fn apply_local_zone(parts: &mut EngineParts, lz: &LocalZone) -> Result<(), String> {
    if onetdns_proto::Name::from_str(lz.name.trim()).is_err() {
        return Err("name needs a valid DNS zone name".to_string());
    }
    let action = match lz.kind {
        LocalZoneKind::Deny => LocalZoneAction::Deny,
        LocalZoneKind::Refuse => LocalZoneAction::Refuse,
        LocalZoneKind::Transparent => LocalZoneAction::Transparent,
        LocalZoneKind::AlwaysNull => LocalZoneAction::Rewrite(RewriteTarget::Records(vec![
            onetdns_proto::RData::A(Ipv4Addr::UNSPECIFIED),
            onetdns_proto::RData::Aaaa(Ipv6Addr::UNSPECIFIED),
        ])),
        LocalZoneKind::Redirect => {
            let answers = lz.answers()?;
            let [(_, answer)] = answers.as_slice() else {
                return Err(
                    "A redirect zone must have answers only for the zone name itself".to_string(),
                );
            };
            LocalZoneAction::Rewrite(local_answer_target(answer)?)
        }
        LocalZoneKind::Static => {
            let mut data = StaticZone::new(&lz.name);
            for (name, answer) in lz.answers()? {
                data.insert(&name, local_answer_target(&answer)?)?;
            }
            LocalZoneAction::Static(data)
        }
    };
    parts.local_zones.insert(&lz.name, action)
}

#[cfg(test)]
#[path = "../../tests/unit/filters/config_rules.rs"]
mod tests;
