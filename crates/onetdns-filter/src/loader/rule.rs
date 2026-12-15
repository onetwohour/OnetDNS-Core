//! One rule line in AdGuard, ABP, or hosts syntax, read into the placement it makes.

use std::net::IpAddr;

use onetdns_core::RewriteTarget;
use onetdns_proto::{Name, RecordType};

use super::place::{Accum, Kind, Placement, Slot};
use crate::engine::{RewriteException, RewriteValue};
use crate::regex::Regex;

fn split_mods(s: &str) -> (&str, Vec<&str>) {
    match s.find('$') {
        Some(i) => (&s[..i], s[i + 1..].split(',').collect()),
        None => (s, vec![]),
    }
}

struct RuleMods<'a> {
    important: bool,
    badfilter: bool,
    dnstypes: Vec<RecordType>,
    dnstype_excluded: Vec<RecordType>,
    /// `Some(None)` for `$dnsrewrite` without a value.
    dnsrewrite: Option<Option<&'a str>>,
    client_conds: Vec<crate::engine::ClientCond>,
    ctags: Vec<(bool, String)>,
    denyallow: Vec<String>,
}

/// Browser-only modifiers that mean nothing to a DNS server are counted as not applicable, not as
/// errors; counting them as errors would bury real problems in the report.
fn parse_mods<'a>(mods: &[&'a str], acc: &mut Accum, line: &str) -> Option<RuleMods<'a>> {
    let mut out = RuleMods {
        important: false,
        badfilter: false,
        dnstypes: vec![],
        dnstype_excluded: vec![],
        dnsrewrite: None,
        client_conds: vec![],
        ctags: vec![],
        denyallow: vec![],
    };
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
                    if let Some(rt) = parse_rtype(rest) {
                        out.dnstype_excluded.push(rt);
                    }
                } else if let Some(rt) = parse_rtype(t) {
                    out.dnstypes.push(rt);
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

                match val.parse::<onetdns_core::IpNet>() {
                    Ok(net) => out
                        .client_conds
                        .push(crate::engine::ClientCond::Net { negated, net }),
                    Err(_) => out.client_conds.push(crate::engine::ClientCond::Id {
                        negated,
                        id: onetdns_core::canonical_client_id(val),
                    }),
                }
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
                *acc.parts
                    .report
                    .unsupported_modifier
                    .entry(key.to_string())
                    .or_default() += 1;
            }
            return None;
        }
    }

    if dnstype_present && out.dnstypes.is_empty() && out.dnstype_excluded.is_empty() {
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

fn route_regex_rule(pat: &str, m: RuleMods, allow: bool, acc: &mut Accum) {
    let RuleMods {
        important,
        badfilter,
        dnstypes,
        dnstype_excluded,
        dnsrewrite,
        client_conds,
        ctags,
        denyallow,
    } = m;

    if !client_conds.is_empty() || !ctags.is_empty() || !denyallow.is_empty() {
        let rule = crate::engine::ClientRule {
            domain: String::new(),
            regex: Some(pat.to_string()),
            allow,
            clients: client_conds,
            ctags,
            denyallow,
        };
        acc.emit(Placement::Client(rule), badfilter);
        return;
    }

    let pattern = pat.to_string();
    if let Some(value) = dnsrewrite {
        match dnsrewrite_placement(pattern, true, value, allow) {
            Some(placement) => acc.emit(placement, badfilter),
            None => skip_invalid_pattern(acc),
        }
        return;
    }

    if let Some(slots) = typed_slots(allow, dnstypes, dnstype_excluded) {
        for slot in slots {
            let pattern = pattern.clone();
            acc.emit(Placement::Regex { slot, pattern }, badfilter);
        }
        return;
    }

    let slot = Slot::Plain(Kind::of(allow, important));
    acc.emit(Placement::Regex { slot, pattern }, badfilter);
}

/// Formats are told apart by prefix: `||` is a domain, `@@` an allow rule, `/` a regex, anything
/// else a hosts line or a bare domain.
#[expect(clippy::too_many_lines)]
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
        if let Err(error) = Regex::new(pat) {
            onetdns_core::debug!(event = "filter.regex_rule_invalid", pat, %error, "Could not compile a regex rule; excluded it");
            acc.parts.report.rules_skipped += 1;
            acc.parts.report.invalid_regex += 1;
            return;
        }
        let Some(m) = parse_mods(&mods, acc, line) else {
            return;
        };
        route_regex_rule(pat, m, allow, acc);
        return;
    }

    let (pattern, mods) = split_mods(body);
    let Some(m) = parse_mods(&mods, acc, line) else {
        return;
    };
    let RuleMods {
        important,
        badfilter,
        dnstypes,
        dnstype_excluded,
        dnsrewrite,
        client_conds,
        ctags,
        denyallow,
    } = m;

    if !client_conds.is_empty() || !ctags.is_empty() || !denyallow.is_empty() {
        let domain = if pattern.trim().is_empty() || pattern.trim() == "*" {
            String::new()
        } else {
            match extract_domain(pattern) {
                Some(d) => crate::engine::normalize_str(&d),
                None => {
                    skip_invalid_pattern(acc);
                    return;
                }
            }
        };
        let rule = crate::engine::ClientRule {
            domain,
            regex: None,
            allow,
            clients: client_conds,
            ctags,
            denyallow,
        };
        acc.emit(Placement::Client(rule), badfilter);
        return;
    }

    if let Some(value) = dnsrewrite {
        let placement = extract_domain(pattern)
            .and_then(|domain| dnsrewrite_placement(domain, false, value, allow));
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
                // In an allow list the line only exempts the name; the address is not used.
                let placement = if allow || is_unspecified_or_loopback(&ip) {
                    Placement::Domain {
                        slot: Slot::Plain(Kind::of(allow, important)),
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

    if let Some(slots) = typed_slots(allow, dnstypes, dnstype_excluded) {
        for slot in slots {
            let placement = Placement::Domain {
                slot,
                domain: dom.clone(),
                exact: false,
            };
            acc.emit(placement, badfilter);
        }
        return;
    }

    let placement = Placement::Domain {
        slot: Slot::Plain(Kind::of(allow, important)),
        domain: dom,
        exact: false,
    };
    acc.emit(placement, badfilter);
}

/// The per-type sets a `$dnstype` rule lands in, or None without one. Exclusions win over
/// inclusions.
fn typed_slots(
    allow: bool,
    dnstypes: Vec<RecordType>,
    mut excluded: Vec<RecordType>,
) -> Option<Vec<Slot>> {
    if !excluded.is_empty() {
        excluded.sort_by_key(|t| t.0);
        excluded.dedup();
        return Some(vec![if allow {
            Slot::TypedAllowExcept(excluded)
        } else {
            Slot::TypedExcept(excluded)
        }]);
    }
    if dnstypes.is_empty() {
        return None;
    }
    Some(
        dnstypes
            .into_iter()
            .map(|t| {
                if allow {
                    Slot::TypedAllow(t)
                } else {
                    Slot::Typed(t)
                }
            })
            .collect(),
    )
}

/// Takes a trimmed line. Anything else is a blank line or a comment and does not change the filter.
pub(super) fn is_rule_line(line: &str) -> bool {
    !(line.is_empty() || line.starts_with('#') || line.starts_with('!'))
}

fn skip_invalid_pattern(acc: &mut Accum) {
    acc.parts.report.rules_skipped += 1;
    acc.parts.report.invalid_pattern += 1;
}

/// Browser-only modifiers, which do not apply to a DNS server.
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

/// Places a `$dnsrewrite` rule; `value` is None for `$dnsrewrite` without one. In an allow rule it
/// is an exception that lifts the `$dnsrewrite` rules with that value, or all of them without one,
/// and never answers by itself.
fn dnsrewrite_placement(
    pattern: String,
    regex: bool,
    value: Option<&str>,
    allow: bool,
) -> Option<Placement> {
    if allow {
        let value = match value {
            Some(value) => Some(parse_dnsrewrite(value)?),
            None => None,
        };
        let pattern = if regex {
            pattern
        } else {
            crate::engine::normalize_str(&pattern)
        };
        return Some(Placement::RewriteException(RewriteException {
            pattern,
            regex,
            value,
        }));
    }
    let kind = match parse_dnsrewrite(value?)? {
        RewriteValue::Answer(target) if regex => {
            return Some(Placement::RegexRewrite { pattern, target })
        }
        RewriteValue::Answer(target) => {
            return Some(Placement::Rewrite {
                domain: pattern,
                exact: false,
                target,
            })
        }
        RewriteValue::NxDomain => Kind::NxDomain,
        RewriteValue::Refused => Kind::Refuse,
        RewriteValue::NoData => Kind::Nodata,
        RewriteValue::NoResponse => Kind::NoResponse,
    };
    let slot = Slot::Plain(kind);
    Some(if regex {
        Placement::Regex { slot, pattern }
    } else {
        Placement::Domain {
            slot,
            domain: pattern,
            exact: false,
        }
    })
}

/// Takes `VALUE` or `RCODE;RRTYPE;VALUE`; the full form with an empty value answers with the code.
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

fn parse_rtype(s: &str) -> Option<RecordType> {
    Some(match s.trim().to_ascii_uppercase().as_str() {
        "A" => RecordType::A,
        "AAAA" => RecordType::AAAA,
        "CNAME" => RecordType::CNAME,
        "DNAME" => RecordType::DNAME,
        "MX" => RecordType::MX,
        "TXT" => RecordType::TXT,
        "NS" => RecordType::NS,
        "SOA" => RecordType::SOA,
        "SRV" => RecordType::SRV,
        "PTR" => RecordType::PTR,
        "HTTPS" => RecordType::HTTPS,
        "SVCB" => RecordType::SVCB,
        "CAA" => RecordType::CAA,
        "ANY" => RecordType::ANY,
        _ => return None,
    })
}

fn looks_like_domain(s: &str) -> bool {
    !s.is_empty()
        && s.contains('.')
        && s.chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '-' || c == '_')
}

/// The addresses that mean blocked in hosts format.
pub(super) fn is_unspecified_or_loopback(ip: &IpAddr) -> bool {
    ip.is_unspecified() || ip.is_loopback()
}

/// The dashboard shows the reason.
/// `allow` is whether the rule goes into an allow list, where every rule is an exception.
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
        if let Err(error) = Regex::new(pat) {
            return Err(error.to_string());
        }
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
mod tests;
