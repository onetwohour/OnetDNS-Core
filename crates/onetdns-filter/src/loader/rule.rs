use std::net::IpAddr;

use onetdns_core::RewriteTarget;
use onetdns_proto::{Name, RecordType};

use super::place::{Accum, Kind, Placement};
use crate::engine::{
    ClientAction, ClientCond, ClientRule, RegexAction, RewriteException, RewriteValue, TypeSet,
};
use crate::names::normalize_str;
use crate::regex::RegexSet;

fn split_mods(s: &str) -> (&str, Vec<&str>) {
    match s.find('$') {
        Some(i) => (&s[..i], s[i + 1..].split(',').collect()),
        None => (s, vec![]),
    }
}

#[derive(Default)]
struct RuleMods<'a> {
    important: bool,
    badfilter: bool,
    types: Option<TypeSet>,
    /// `Some(None)` for `$dnsrewrite` without a value.
    dnsrewrite: Option<Option<&'a str>>,
    clients: Vec<ClientCond>,
    ctags: Vec<(bool, String)>,
    denyallow: Vec<String>,
}

impl RuleMods<'_> {
    fn needs_client_rule(&self) -> bool {
        !self.clients.is_empty()
            || !self.ctags.is_empty()
            || !self.denyallow.is_empty()
            || self.types.is_some() && self.dnsrewrite.is_some()
    }
}

/// Counted as not applicable, or real errors would drown in the report.
fn parse_mods<'a>(mods: &[&'a str], acc: &mut Accum, line: &str) -> Option<RuleMods<'a>> {
    let mut out = RuleMods::default();
    let (mut types, mut excluded) = (Vec::new(), Vec::new());
    let mut dnstype_present = false;
    for m in mods {
        let m = m.trim();
        if m.is_empty() {
            continue;
        } else if m == "important" {
            out.important = true;
        } else if m == "badfilter" {
            out.badfilter = true;
        } else if let Some(v) = m.strip_prefix("dnstype=") {
            dnstype_present = true;
            for t in v.split('|') {
                let t = t.trim();

                if let Some(rest) = t.strip_prefix('~') {
                    if let Some(rt) = RecordType::from_name(rest.trim()) {
                        excluded.push(rt);
                    }
                } else if let Some(rt) = RecordType::from_name(t) {
                    types.push(rt);
                }
            }
        } else if m == "dnsrewrite" {
            out.dnsrewrite = Some(None);
        } else if let Some(v) = m.strip_prefix("dnsrewrite=") {
            out.dnsrewrite = Some(Some(v));
        } else if let Some(v) = m.strip_prefix("client=") {
            for part in v.split('|') {
                let (negated, val) = match part.strip_prefix('~') {
                    Some(r) => (true, r.trim()),
                    None => (false, part.trim()),
                };
                if val.is_empty() {
                    continue;
                }

                out.clients.push(match val.parse::<onetdns_core::IpNet>() {
                    Ok(net) => ClientCond::Net { negated, net },
                    Err(_) => ClientCond::Id {
                        negated,
                        id: onetdns_core::canonical_client_id(val),
                    },
                });
            }
        } else if let Some(v) = m.strip_prefix("ctag=") {
            for part in v.split('|') {
                let (negated, val) = match part.strip_prefix('~') {
                    Some(r) => (true, r.trim()),
                    None => (false, part.trim()),
                };
                if !val.is_empty() {
                    out.ctags.push((negated, val.to_ascii_lowercase()));
                }
            }
        } else if let Some(v) = m.strip_prefix("denyallow=") {
            for part in v.split('|') {
                let d = part.trim().trim_start_matches("*.").to_ascii_lowercase();
                if !d.is_empty() {
                    out.denyallow.push(d);
                }
            }
        } else {
            onetdns_core::trace!(modifier = m, "Excluded a rule with an unsupported modifier");
            let key = m.split('=').next().unwrap_or(m).trim_start_matches('~');
            acc.parts.report.rules_skipped += 1;
            if is_network_modifier(key) {
                acc.parts.report.not_applicable += 1;
            } else {
                acc.rules_held += acc.parts.report.skip_unsupported(key);
            }
            return None;
        }
    }

    if !excluded.is_empty() {
        out.types = Some(TypeSet::except(excluded));
    } else if !types.is_empty() {
        out.types = Some(TypeSet::only(types));
    } else if dnstype_present {
        onetdns_core::debug!(
            event = "filter.dnstype_rule_invalid",
            rule = line,
            "Excluded a rule whose dnstype modifier has no valid record type"
        );
        acc.parts.report.rules_skipped += 1;
        acc.parts.report.invalid_pattern += 1;
        return None;
    }
    Some(out)
}

fn split_regex_rule(body: &str) -> Option<(&str, Vec<&str>)> {
    let rest = body.strip_prefix('/')?;
    let bytes = rest.as_bytes();
    let mut close = None;
    for (i, &b) in bytes.iter().enumerate() {
        if b == b'/' && (i + 1 == bytes.len() || bytes[i + 1] == b'$') {
            close = Some(i);
        }
    }
    let close = close?;
    let pat = &rest[..close];
    if pat.is_empty() {
        return None;
    }
    let mods = match rest[close + 1..].strip_prefix('$') {
        Some(tail) => tail.split(',').collect(),
        None => vec![],
    };
    Some((pat, mods))
}

fn place_client_rule(
    domain: String,
    regex: Option<String>,
    mods: RuleMods,
    allow: bool,
    acc: &mut Accum,
) {
    let action = match mods.dnsrewrite {
        None if allow => ClientAction::Allow,
        None => ClientAction::Block,
        Some(_) if allow => {
            acc.parts.report.rules_skipped += 1;
            acc.rules_held += acc.parts.report.skip_unsupported("dnsrewrite");
            return;
        }
        Some(value) => match value.and_then(parse_dnsrewrite) {
            Some(value) => ClientAction::Rewrite(value),
            None => return skip_invalid_pattern(acc),
        },
    };
    let rule = ClientRule {
        domain,
        regex,
        action,
        types: mods.types,
        clients: mods.clients,
        ctags: mods.ctags,
        denyallow: mods.denyallow,
    };
    acc.emit(Placement::Client(rule), mods.badfilter);
}

fn route_regex_rule(pat: &str, mods: RuleMods, allow: bool, acc: &mut Accum) {
    if mods.needs_client_rule() {
        let regex = Some(pat.to_string());
        return place_client_rule(String::new(), regex, mods, allow, acc);
    }

    let action = if let Some(value) = mods.dnsrewrite {
        let value = value.map(parse_dnsrewrite);
        match value {
            Some(None) => None,
            Some(Some(value)) if !allow => Some(RegexAction::Rewrite(value)),
            None if !allow => None,
            value => Some(RegexAction::LiftRewrite(value.flatten())),
        }
    } else {
        Some(match (mods.types, Kind::of(allow, mods.important)) {
            (Some(types), _) if allow => RegexAction::AllowTyped(types),
            (Some(types), _) => RegexAction::BlockTyped(types),
            (None, Kind::AllowImportant) => RegexAction::AllowImportant,
            (None, Kind::Allow) => RegexAction::Allow,
            (None, Kind::BlockImportant) => RegexAction::BlockImportant,
            (None, _) => RegexAction::Block,
        })
    };
    match action {
        Some(action) => {
            let pattern = pat.to_string();
            acc.emit(Placement::Regex { pattern, action }, mods.badfilter);
        }
        None => skip_invalid_pattern(acc),
    }
}

pub(super) fn parse_line(line: &str, acc: &mut Accum, into_allow: bool) {
    let line = line.trim();
    if !is_rule_line(line) {
        return;
    }

    acc.parts.report.rules_total += 1;

    let (body, force_allow) = match line.strip_prefix("@@") {
        Some(r) => (r, true),
        None => (line, false),
    };
    let allow = into_allow || force_allow;

    if body.starts_with('/') {
        let Some((pat, mods)) = split_regex_rule(body) else {
            acc.parts.report.rules_skipped += 1;
            acc.parts.report.invalid_regex += 1;
            return;
        };
        let Some(m) = parse_mods(&mods, acc, line) else {
            return;
        };
        route_regex_rule(pat, m, allow, acc);
        return;
    }

    let (pattern, mods) = split_mods(body);
    let Some(mods) = parse_mods(&mods, acc, line) else {
        return;
    };

    if mods.needs_client_rule() {
        let domain = match pattern.trim() {
            "" | "*" => Some(String::new()),
            _ => extract_domain(pattern).map(|domain| normalize_str(&domain)),
        };
        return match domain {
            Some(domain) => place_client_rule(domain, None, mods, allow, acc),
            None => skip_invalid_pattern(acc),
        };
    }

    let badfilter = mods.badfilter;
    if let Some(value) = mods.dnsrewrite {
        let placement =
            extract_domain(pattern).and_then(|domain| dnsrewrite_placement(domain, value, allow));
        match placement {
            Some(placement) => acc.emit(placement, badfilter),
            None => skip_invalid_pattern(acc),
        }
        return;
    }

    let mut toks = pattern.split_whitespace();
    if let Some(first) = toks.clone().next() {
        if let Ok(ip) = first.parse::<IpAddr>() {
            toks.next();
            for host in toks {
                let host = host.trim();
                if host.is_empty() || host.eq_ignore_ascii_case("localhost") {
                    continue;
                }
                let domain = host.to_string();
                // In an allow list the line only exempts the name.
                let placement = if allow || is_unspecified_or_loopback(&ip) {
                    Placement::Domain {
                        kind: Kind::of(allow, mods.important),
                        domain,
                        exact: true,
                    }
                } else {
                    Placement::Rewrite {
                        domain,
                        exact: true,
                        target: RewriteTarget::ip(ip),
                    }
                };
                acc.emit(placement, badfilter);
            }
            return;
        }
    }

    let dom = match extract_domain(pattern) {
        Some(d) => d,
        None => {
            skip_invalid_pattern(acc);
            return;
        }
    };

    let placement = match mods.types {
        Some(types) => Placement::Typed {
            allow,
            types,
            domain: dom,
        },
        None => Placement::Domain {
            kind: Kind::of(allow, mods.important),
            domain: dom,
            exact: false,
        },
    };
    acc.emit(placement, badfilter);
}

pub(super) fn is_rule_line(line: &str) -> bool {
    !(line.is_empty() || line.starts_with('#') || line.starts_with('!'))
}

fn skip_invalid_pattern(acc: &mut Accum) {
    acc.parts.report.rules_skipped += 1;
    acc.parts.report.invalid_pattern += 1;
}

fn is_network_modifier(key: &str) -> bool {
    matches!(
        key,
        "third-party"
            | "3p"
            | "first-party"
            | "1p"
            | "document"
            | "doc"
            | "script"
            | "image"
            | "stylesheet"
            | "css"
            | "object"
            | "xmlhttprequest"
            | "xhr"
            | "subdocument"
            | "ping"
            | "websocket"
            | "webrtc"
            | "font"
            | "media"
            | "other"
            | "popup"
            | "object-subrequest"
            | "elemhide"
            | "ehide"
            | "generichide"
            | "ghide"
            | "specifichide"
            | "shide"
            | "content"
            | "jsinject"
            | "urlblock"
            | "genericblock"
            | "extension"
            | "removeparam"
            | "redirect"
            | "redirect-rule"
            | "csp"
            | "replace"
            | "cookie"
            | "header"
            | "method"
            | "removeheader"
            | "domain"
            | "match-case"
            | "all"
    )
}

fn dnsrewrite_placement(domain: String, value: Option<&str>, allow: bool) -> Option<Placement> {
    if allow {
        let value = match value {
            Some(value) => Some(parse_dnsrewrite(value)?),
            None => None,
        };
        let domain = normalize_str(&domain);
        return Some(Placement::RewriteException(RewriteException {
            domain,
            value,
        }));
    }
    let kind = match parse_dnsrewrite(value?)? {
        RewriteValue::Answer(target) => {
            return Some(Placement::Rewrite {
                domain,
                exact: false,
                target,
            })
        }
        RewriteValue::NxDomain => Kind::NxDomain,
        RewriteValue::Refused => Kind::Refuse,
        RewriteValue::NoData => Kind::Nodata,
        RewriteValue::NoResponse => Kind::NoResponse,
    };
    Some(Placement::Domain {
        kind,
        domain,
        exact: false,
    })
}

fn parse_dnsrewrite(value: &str) -> Option<RewriteValue> {
    let segs: Vec<&str> = value.split(';').collect();
    let val = match segs.as_slice() {
        [code, _, value] if value.trim().is_empty() => *code,
        [_, _, value] => *value,
        _ => segs[0],
    };
    let upper = val.trim().to_ascii_uppercase();

    match upper.as_str() {
        "NXDOMAIN" => return Some(RewriteValue::NxDomain),
        "REFUSED" => return Some(RewriteValue::Refused),
        "" | "NODATA" | "NOERROR" => return Some(RewriteValue::NoData),
        "NORESPONSE" => return Some(RewriteValue::NoResponse),
        _ => {}
    }

    if let Ok(ip) = val.parse::<IpAddr>() {
        return Some(RewriteValue::Answer(RewriteTarget::ip(ip)));
    }
    if looks_like_domain(val) {
        if let Ok(name) = Name::from_str(val) {
            return Some(RewriteValue::Answer(RewriteTarget::cname(name)));
        }
    }
    None
}

fn extract_domain(pattern: &str) -> Option<String> {
    let p = pattern.trim();
    let p = p.strip_prefix("||").unwrap_or(p);
    let p = p.strip_prefix('|').unwrap_or(p);
    let end = p.find(['^', '/', '*', '|']).unwrap_or(p.len());
    let dom = &p[..end];
    if looks_like_domain(dom) {
        Some(dom.to_string())
    } else {
        None
    }
}

fn looks_like_domain(s: &str) -> bool {
    !s.is_empty()
        && s.contains('.')
        && s.chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '-' || c == '_')
}

/// The addresses that mean blocked in hosts files.
pub(super) fn is_unspecified_or_loopback(ip: &IpAddr) -> bool {
    ip.is_unspecified() || ip.is_loopback()
}

pub fn validate_rule(line: &str, allow: bool) -> Result<(), String> {
    let trimmed = line.trim();
    if !is_rule_line(trimmed) {
        return Err("Empty rule or comment".to_string());
    }

    let body = trimmed.strip_prefix("@@").unwrap_or(trimmed);
    if body.starts_with('/') {
        let Some((pat, _)) = split_regex_rule(body) else {
            return Err("Regex rule is missing its closing slash".to_string());
        };
        RegexSet::check(pat).map_err(|error| error.to_string())?;
    }

    let mut acc = Accum::new();
    parse_line(trimmed, &mut acc, allow);
    let report = &acc.parts.report;
    if report.rules_skipped == 0 {
        return Ok(());
    }
    if let Some(name) = report.unsupported_modifier.keys().next() {
        return Err(format!("Unsupported modifier: ${name}"));
    }
    if report.not_applicable > 0 {
        return Err("Modifier does not apply to DNS filtering".to_string());
    }
    if report.invalid_regex > 0 {
        return Err("Invalid regex rule".to_string());
    }
    Err("Not a valid domain or rule pattern".to_string())
}

#[cfg(test)]
#[path = "../../tests/unit/loader/rule.rs"]
mod tests;
