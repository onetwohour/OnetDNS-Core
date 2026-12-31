use std::collections::HashMap;
use std::io::Read;

use onetdns_core::{BlockResponse, CnameTarget, FilterVerdict, RewriteTarget};
use onetdns_proto::RecordType;

use super::codec::{
    decode_name, decode_option, decode_rdata, decode_strings, decode_vec, encode_name,
    encode_option, encode_rdata, encode_strings, encode_vec, Decoder, Encoder,
};
use super::CacheError;
use crate::engine::{
    ClientAction, ClientCond, ClientRule, LocalZoneAction, LocalZoneSet, RegexAction, RegexRule,
    Rewrite, RewriteSet, RewriteValue, RpzIpRule, StaticZone, TypeSet,
};

pub(super) fn encode_regex_rule(w: &mut Encoder<'_>, rule: &RegexRule) -> Result<(), CacheError> {
    w.string(&rule.pattern)?;
    w.u32(rule.source);
    match &rule.action {
        RegexAction::Block => w.u8(0),
        RegexAction::BlockImportant => w.u8(1),
        RegexAction::Allow => w.u8(2),
        RegexAction::AllowImportant => w.u8(3),
        RegexAction::BlockTyped(types) => {
            w.u8(4);
            encode_type_set(w, types)?;
        }
        RegexAction::AllowTyped(types) => {
            w.u8(5);
            encode_type_set(w, types)?;
        }
        RegexAction::Rewrite(value) => {
            w.u8(6);
            encode_rewrite_value(w, value)?;
        }
        RegexAction::LiftRewrite(value) => {
            w.u8(7);
            encode_option(w, value.as_ref(), encode_rewrite_value)?;
        }
    }
    Ok(())
}

pub(super) fn decode_regex_rule(r: &mut Decoder<impl Read>) -> Result<RegexRule, CacheError> {
    let pattern = r.string()?;
    let source = r.u32()?;
    let action = match r.u8()? {
        0 => RegexAction::Block,
        1 => RegexAction::BlockImportant,
        2 => RegexAction::Allow,
        3 => RegexAction::AllowImportant,
        4 => RegexAction::BlockTyped(decode_type_set(r)?),
        5 => RegexAction::AllowTyped(decode_type_set(r)?),
        6 => RegexAction::Rewrite(decode_rewrite_value(r)?),
        7 => RegexAction::LiftRewrite(decode_option(r, decode_rewrite_value)?),
        _ => {
            return Err(CacheError::new(
                "Invalid regex action in compiled filter cache",
            ))
        }
    };
    Ok(RegexRule {
        pattern,
        action,
        source,
    })
}

pub(super) fn encode_type_set(w: &mut Encoder<'_>, types: &TypeSet) -> Result<(), CacheError> {
    w.u8(u8::from(matches!(types, TypeSet::Except(_))));
    encode_vec(w, types.listed(), |w, rtype| {
        w.u16(rtype.0);
        Ok(())
    })
}

pub(super) fn decode_type_set(r: &mut Decoder<impl Read>) -> Result<TypeSet, CacheError> {
    let except = r.boolean()?;
    let types = decode_vec(r, |r| Ok(RecordType(r.u16()?)))?;
    if types.is_empty() || !types.is_sorted_by(|earlier, later| earlier < later) {
        return Err(CacheError::new(
            "Invalid record type set in compiled filter cache",
        ));
    }
    let types = types.into_boxed_slice();
    Ok(match except {
        true => TypeSet::Except(types),
        false => TypeSet::Only(types),
    })
}

pub(super) fn encode_rewrite_set(w: &mut Encoder<'_>, set: &RewriteSet) -> Result<(), CacheError> {
    encode_rewrite_map(w, &set.exact)?;
    encode_rewrite_map(w, &set.suffix)?;
    let mut rules: Vec<_> = set.rules.iter().collect();
    rules.sort_unstable_by(|left, right| left.0.cmp(right.0));
    w.len(rules.len())?;
    for (domain, rewrites) in rules {
        w.string(domain)?;
        encode_vec(w, rewrites, encode_rewrite)?;
    }
    Ok(())
}

fn encode_rewrite(w: &mut Encoder<'_>, rewrite: &Rewrite) -> Result<(), CacheError> {
    encode_rewrite_target(w, &rewrite.target)?;
    w.u32(rewrite.source);
    Ok(())
}

fn decode_rewrite(r: &mut Decoder<impl Read>) -> Result<Rewrite, CacheError> {
    let target = decode_rewrite_target(r)?;
    Ok(Rewrite::new(target, r.u32()?))
}

pub(super) fn encode_rewrite_value(
    w: &mut Encoder<'_>,
    value: &RewriteValue,
) -> Result<(), CacheError> {
    match value {
        RewriteValue::NxDomain => w.u8(0),
        RewriteValue::Refused => w.u8(1),
        RewriteValue::NoData => w.u8(2),
        RewriteValue::NoResponse => w.u8(3),
        RewriteValue::Answer(target) => {
            w.u8(4);
            return encode_rewrite_target(w, target);
        }
    }
    Ok(())
}

pub(super) fn decode_rewrite_value(r: &mut Decoder<impl Read>) -> Result<RewriteValue, CacheError> {
    Ok(match r.u8()? {
        0 => RewriteValue::NxDomain,
        1 => RewriteValue::Refused,
        2 => RewriteValue::NoData,
        3 => RewriteValue::NoResponse,
        4 => RewriteValue::Answer(decode_rewrite_target(r)?),
        _ => {
            return Err(CacheError::new(
                "Invalid rewrite value in compiled filter cache",
            ))
        }
    })
}

fn encode_rewrite_map(
    w: &mut Encoder<'_>,
    map: &HashMap<Box<str>, Rewrite>,
) -> Result<(), CacheError> {
    let mut entries: Vec<_> = map.iter().collect();
    entries.sort_unstable_by(|left, right| left.0.cmp(right.0));
    w.len(entries.len())?;
    for (domain, rewrite) in entries {
        w.string(domain)?;
        encode_rewrite(w, rewrite)?;
    }
    Ok(())
}

pub(super) fn decode_rewrite_set(r: &mut Decoder<impl Read>) -> Result<RewriteSet, CacheError> {
    let exact = decode_rewrite_map(r)?;
    let suffix = decode_rewrite_map(r)?;
    let entries: Vec<(Box<str>, Vec<Rewrite>)> = decode_vec(r, |r| {
        let domain = r.string()?.into_boxed_str();
        let rewrites = decode_vec(r, decode_rewrite)?;
        if rewrites.is_empty() {
            return Err(CacheError::new(
                "Compiled filter cache has an empty rewrite rule",
            ));
        }
        Ok((domain, rewrites))
    })?;
    let count = entries.len();
    let rules: HashMap<_, _> = entries.into_iter().collect();
    if rules.len() != count {
        return Err(CacheError::new(
            "Compiled filter cache has a duplicate rewrite entry",
        ));
    }
    Ok(RewriteSet {
        exact,
        suffix,
        rules,
    })
}

fn decode_rewrite_map(
    r: &mut Decoder<impl Read>,
) -> Result<HashMap<Box<str>, Rewrite>, CacheError> {
    let entries: Vec<(Box<str>, Rewrite)> = decode_vec(r, |r| {
        Ok((r.string()?.into_boxed_str(), decode_rewrite(r)?))
    })?;
    let count = entries.len();
    let map: HashMap<_, _> = entries.into_iter().collect();
    if map.len() != count {
        return Err(CacheError::new(
            "Compiled filter cache has a duplicate rewrite entry",
        ));
    }
    Ok(map)
}

/// Sorted by name, so the same config gives the same bytes.
pub(super) fn encode_local_zones(
    w: &mut Encoder<'_>,
    set: &LocalZoneSet,
) -> Result<(), CacheError> {
    let mut entries: Vec<_> = set.iter().collect();
    entries.sort_unstable_by(|left, right| left.0.cmp(right.0));
    w.len(entries.len())?;
    for (zone, action) in entries {
        w.string(zone)?;
        match action {
            LocalZoneAction::Deny => w.u8(0),
            LocalZoneAction::Refuse => w.u8(1),
            LocalZoneAction::Rewrite(target) => {
                w.u8(2);
                encode_rewrite_target(w, target)?;
            }
            LocalZoneAction::Transparent => w.u8(3),
            LocalZoneAction::Static(data) => {
                w.u8(4);
                let mut names: Vec<_> = data.iter().collect();
                names.sort_unstable_by(|left, right| left.0.cmp(right.0));
                w.len(names.len())?;
                for (name, target) in names {
                    w.string(name)?;
                    encode_rewrite_target(w, target)?;
                }
            }
        }
    }
    Ok(())
}

pub(super) fn decode_local_zones(r: &mut Decoder<impl Read>) -> Result<LocalZoneSet, CacheError> {
    let entries = decode_vec(r, |r| {
        let zone = r.string()?;
        let action = match r.u8()? {
            0 => LocalZoneAction::Deny,
            1 => LocalZoneAction::Refuse,
            2 => LocalZoneAction::Rewrite(decode_rewrite_target(r)?),
            3 => LocalZoneAction::Transparent,
            4 => {
                let names = decode_vec(r, |r| Ok((r.string()?, decode_rewrite_target(r)?)))?;
                let mut data = StaticZone::new(&zone);
                for (name, target) in names {
                    data.insert(&name, target).map_err(|_| {
                        CacheError::new(
                            "Compiled filter cache static zone has an out-of-zone or overlapping name",
                        )
                    })?;
                }
                LocalZoneAction::Static(data)
            }
            _ => {
                return Err(CacheError::new(
                    "Invalid local zone type in compiled filter cache",
                ))
            }
        };
        Ok((zone, action))
    })?;
    let mut set = LocalZoneSet::default();
    for (zone, action) in entries {
        set.insert(&zone, action)
            .map_err(|_| CacheError::new("Compiled filter cache has a duplicate local zone"))?;
    }
    Ok(set)
}

pub(super) fn encode_client_rule(w: &mut Encoder<'_>, rule: &ClientRule) -> Result<(), CacheError> {
    w.string(&rule.domain)?;
    encode_option(w, rule.regex.as_ref(), |w, value| w.string(value))?;
    match &rule.action {
        ClientAction::Allow => w.u8(0),
        ClientAction::Rewrite(value) => {
            w.u8(1);
            encode_rewrite_value(w, value)?;
        }
        ClientAction::Block => w.u8(2),
    }
    encode_option(w, rule.types.as_ref(), encode_type_set)?;
    encode_vec(w, &rule.clients, |w, condition| match condition {
        ClientCond::Net { negated, net } => {
            w.u8(0);
            w.u8(u8::from(*negated));
            w.string(&net.to_string())
        }
        ClientCond::Id { negated, id } => {
            w.u8(1);
            w.u8(u8::from(*negated));
            w.string(id)
        }
    })?;
    encode_vec(w, &rule.ctags, |w, (negated, tag)| {
        w.u8(u8::from(*negated));
        w.string(tag)
    })?;
    encode_strings(w, &rule.denyallow)
}

pub(super) fn decode_client_rule(r: &mut Decoder<impl Read>) -> Result<ClientRule, CacheError> {
    let domain = r.string()?;
    let regex = decode_option(r, |r| r.string())?;
    let action = match r.u8()? {
        0 => ClientAction::Allow,
        1 => ClientAction::Rewrite(decode_rewrite_value(r)?),
        2 => ClientAction::Block,
        _ => {
            return Err(CacheError::new(
                "Invalid client rule action in compiled filter cache",
            ))
        }
    };
    let types = decode_option(r, decode_type_set)?;
    let clients = decode_vec(r, |r| {
        let tag = r.u8()?;
        let negated = r.boolean()?;
        match tag {
            0 => Ok(ClientCond::Net {
                negated,
                net: r
                    .string()?
                    .parse()
                    .map_err(|_| CacheError::new("Invalid client CIDR in compiled filter cache"))?,
            }),
            1 => Ok(ClientCond::Id {
                negated,
                id: r.string()?,
            }),
            _ => Err(CacheError::new(
                "Invalid client condition type in compiled filter cache",
            )),
        }
    })?;
    let ctags = decode_vec(r, |r| Ok((r.boolean()?, r.string()?)))?;
    let denyallow = decode_strings(r)?;
    Ok(ClientRule {
        domain,
        regex,
        action,
        types,
        clients,
        ctags,
        denyallow,
    })
}

pub(super) fn encode_rpz_ip(w: &mut Encoder<'_>, rule: &RpzIpRule) -> Result<(), CacheError> {
    w.u32(rule.zone);
    w.string(&rule.net.to_string())?;
    w.string(&rule.display)?;
    encode_verdict(w, &rule.verdict)
}

pub(super) fn decode_rpz_ip(r: &mut Decoder<impl Read>) -> Result<RpzIpRule, CacheError> {
    let zone = r.u32()?;
    let net = r
        .string()?
        .parse()
        .map_err(|_| CacheError::new("Invalid RPZ CIDR in compiled filter cache"))?;
    let display = r.string()?.into_boxed_str();
    let verdict = decode_verdict(r)?;
    Ok(RpzIpRule {
        net,
        verdict,
        display,
        zone,
    })
}

pub(super) fn encode_verdict(
    w: &mut Encoder<'_>,
    verdict: &FilterVerdict,
) -> Result<(), CacheError> {
    match verdict {
        FilterVerdict::Allow => w.u8(0),
        FilterVerdict::Block(response) => {
            w.u8(1);
            encode_block_response(w, response);
        }
        FilterVerdict::Rewrite(target) => {
            w.u8(2);
            encode_rewrite_target(w, target)?;
        }
        FilterVerdict::Drop => w.u8(3),
    }
    Ok(())
}

pub(super) fn decode_verdict(r: &mut Decoder<impl Read>) -> Result<FilterVerdict, CacheError> {
    match r.u8()? {
        0 => Ok(FilterVerdict::Allow),
        1 => Ok(FilterVerdict::Block(decode_block_response(r)?)),
        2 => Ok(FilterVerdict::Rewrite(decode_rewrite_target(r)?)),
        3 => Ok(FilterVerdict::Drop),
        _ => Err(CacheError::new(
            "Invalid verdict type in compiled filter cache",
        )),
    }
}

fn encode_block_response(w: &mut Encoder<'_>, response: &BlockResponse) {
    match response {
        BlockResponse::NxDomain => w.u8(0),
        BlockResponse::ZeroIp => w.u8(1),
        BlockResponse::Refused => w.u8(2),
        BlockResponse::NoData => w.u8(3),
        BlockResponse::Custom { v4, v6 } => {
            w.u8(4);
            w.u8(u8::from(v4.is_some()));
            if let Some(ip) = v4 {
                w.write(&ip.octets());
            }
            w.u8(u8::from(v6.is_some()));
            if let Some(ip) = v6 {
                w.write(&ip.octets());
            }
        }
    }
}

fn decode_block_response(r: &mut Decoder<impl Read>) -> Result<BlockResponse, CacheError> {
    match r.u8()? {
        0 => Ok(BlockResponse::NxDomain),
        1 => Ok(BlockResponse::ZeroIp),
        2 => Ok(BlockResponse::Refused),
        3 => Ok(BlockResponse::NoData),
        4 => {
            let v4 = if r.boolean()? {
                Some(std::net::Ipv4Addr::from(
                    <[u8; 4]>::try_from(r.take(4)?).map_err(|_| {
                        CacheError::new("Invalid IPv4 address in compiled filter cache")
                    })?,
                ))
            } else {
                None
            };
            let v6 = if r.boolean()? {
                Some(std::net::Ipv6Addr::from(
                    <[u8; 16]>::try_from(r.take(16)?).map_err(|_| {
                        CacheError::new("Invalid IPv6 address in compiled filter cache")
                    })?,
                ))
            } else {
                None
            };
            Ok(BlockResponse::Custom { v4, v6 })
        }
        _ => Err(CacheError::new(
            "Invalid block response type in compiled filter cache",
        )),
    }
}

pub(super) fn encode_rewrite_target(
    w: &mut Encoder<'_>,
    target: &RewriteTarget,
) -> Result<(), CacheError> {
    match target {
        RewriteTarget::Records(records) => {
            w.u8(0);
            encode_vec(w, records, encode_rdata)
        }
        RewriteTarget::Cname(CnameTarget::Name(name)) => {
            w.u8(1);
            encode_name(w, name)
        }
        RewriteTarget::Cname(CnameTarget::Wildcard(suffix)) => {
            w.u8(2);
            encode_name(w, suffix)
        }
    }
}

pub(super) fn decode_rewrite_target(
    r: &mut Decoder<impl Read>,
) -> Result<RewriteTarget, CacheError> {
    match r.u8()? {
        0 => Ok(RewriteTarget::Records(decode_vec(r, decode_rdata)?)),
        1 => Ok(RewriteTarget::cname(decode_name(r)?)),
        2 => Ok(RewriteTarget::Cname(CnameTarget::Wildcard(decode_name(r)?))),
        _ => Err(CacheError::new(
            "Invalid rewrite type in compiled filter cache",
        )),
    }
}
