//! The rules the config itself holds: rewrites, local zones, refused names, and RPZ files.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::PathBuf;

use onetdns_config::{LocalZone, LocalZoneKind, Rewrite};
use onetdns_core::fs::read_text_limited;
use onetdns_core::RewriteTarget;
use onetdns_filter::{EngineParts, LocalZoneAction, StaticZone};

pub(super) fn merge_config_filters(
    parts: &mut EngineParts,
    rewrites: &[Rewrite],
    local_zones: &[LocalZone],
    refused_domains: &[String],
    rpz_files: &[PathBuf],
) -> Result<(), String> {
    for h in refused_domains {
        parts.refuse.add_suffix(h);
    }
    for (index, rw) in rewrites.iter().enumerate() {
        let target = parse_rewrite_answer(&rw.answer).ok_or_else(|| {
            format!("rewrites[{index}].answer needs a valid IP address or DNS name")
        })?;
        add_rewrite(parts, &rw.domain, target)
            .map_err(|error| format!("rewrites[{index}].domain: {error}"))?;
    }
    for (index, lz) in local_zones.iter().enumerate() {
        apply_local_zone(parts, lz).map_err(|error| format!("local_zones[{index}]: {error}"))?;
    }
    for f in rpz_files {
        let text = read_text_limited(f, onetdns_filter::MAX_LIST_BYTES)
            .map_err(|error| format!("Could not read the RPZ file ({}): {error}", f.display()))?;
        onetdns_filter::parse_rpz_text(&text, parts);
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

/// Whether two `rewrites` domains are one rule, of which only the last applies.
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

/// Only the most specific local zone applies to a name, so a transparent zone lifts the
/// enclosing local zone's action and leaves blocklists and user rules alone.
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
mod tests {
    use super::*;
    use onetdns_filter::BlockEngine;

    #[test]
    fn invalid_rewrite_and_local_zone_cannot_disappear_silently() {
        let mut parts = EngineParts::default();
        let rewrites = vec![Rewrite {
            domain: "router.example".to_string(),
            answer: "bad..answer".to_string(),
        }];
        assert!(merge_config_filters(&mut parts, &rewrites, &[], &[], &[]).is_err());

        let zones = vec![LocalZone {
            name: "local".to_string(),
            kind: LocalZoneKind::Static,
            records: vec![
                "local 192.0.2.1".to_string(),
                "local target.example".to_string(),
            ],
        }];
        assert!(merge_config_filters(&mut parts, &[], &zones, &[], &[]).is_err());
    }

    #[test]
    /// Loading a static zone like a redirect would answer unlisted names with the same address.
    fn static_local_zone_from_config_answers_listed_names_only() {
        let zones = vec![LocalZone {
            name: "corp.example".to_string(),
            kind: LocalZoneKind::Static,
            records: vec![
                "www.corp.example 192.0.2.2".to_string(),
                "mail.corp.example www.corp.example".to_string(),
            ],
        }];
        let mut parts = EngineParts::default();
        merge_config_filters(&mut parts, &[], &zones, &[], &[]).unwrap();
        let engine = BlockEngine::new(parts, onetdns_core::BlockResponse::ZeroIp);
        let client = onetdns_core::ClientInfo {
            source_ip: "127.0.0.1".parse().unwrap(),
            client_id: None,
            transport: onetdns_core::Transport::Do53Udp,
            authenticated: false,
        };
        let verdict = |q: &str| {
            onetdns_core::FilterEngine::verdict(
                &engine,
                &onetdns_proto::Name::from_str(q).unwrap(),
                onetdns_proto::RecordType::A,
                &client,
            )
        };
        assert!(matches!(
            verdict("www.corp.example"),
            onetdns_core::FilterVerdict::Rewrite(RewriteTarget::Records(_))
        ));
        assert!(matches!(
            verdict("mail.corp.example"),
            onetdns_core::FilterVerdict::Rewrite(RewriteTarget::Cname(_))
        ));
        assert!(matches!(
            verdict("other.corp.example"),
            onetdns_core::FilterVerdict::Block(onetdns_core::BlockResponse::NxDomain)
        ));
        assert!(matches!(
            verdict("corp.example"),
            onetdns_core::FilterVerdict::Block(onetdns_core::BlockResponse::NoData)
        ));
    }

    #[test]
    /// A no-op transparent zone would silently ignore lifting a deny zone; lifting blocklists too
    /// would disable the subscribed lists.
    fn transparent_local_zone_lifts_enclosing_local_zone_only() {
        let zone = |name: &str, kind| LocalZone {
            name: name.to_string(),
            kind,
            records: vec![],
        };
        let zones = vec![
            zone("corp.example", LocalZoneKind::Deny),
            zone("api.corp.example", LocalZoneKind::Transparent),
            zone("ads.api.corp.example", LocalZoneKind::Transparent),
        ];
        let no_lists: [PathBuf; 0] = [];
        let mut parts = onetdns_filter::load_parts_with_subscriptions(
            &no_lists,
            &no_lists,
            &[],
            &["||ads.api.corp.example^"],
            &[],
        )
        .unwrap();
        merge_config_filters(&mut parts, &[], &zones, &[], &[]).unwrap();
        let engine = BlockEngine::new(parts, onetdns_core::BlockResponse::NxDomain);
        let client = onetdns_core::ClientInfo {
            source_ip: "127.0.0.1".parse().unwrap(),
            client_id: None,
            transport: onetdns_core::Transport::Do53Udp,
            authenticated: false,
        };
        let verdict = |q: &str| {
            onetdns_core::FilterEngine::verdict(
                &engine,
                &onetdns_proto::Name::from_str(q).unwrap(),
                onetdns_proto::RecordType::A,
                &client,
            )
        };
        assert!(matches!(
            verdict("www.corp.example"),
            onetdns_core::FilterVerdict::Block(_)
        ));
        assert!(matches!(
            verdict("v1.api.corp.example"),
            onetdns_core::FilterVerdict::Allow
        ));
        assert!(matches!(
            verdict("ads.api.corp.example"),
            onetdns_core::FilterVerdict::Block(_)
        ));
    }
}
