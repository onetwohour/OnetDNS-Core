use std::borrow::Cow;

use crate::{DnsClass, Message, Name, RData, Record, RecordType};

/// PowerDNS and systemd-resolved follow this many and others fewer, so no name in use needs more.
pub const MAX_ALIASES: usize = 16;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Alias<'a> {
    Cname(&'a Name),
    Dname { record: &'a Record, target: Name },
}

impl Alias<'_> {
    pub fn target(&self) -> &Name {
        match self {
            Alias::Cname(target) => target,
            Alias::Dname { target, .. } => target,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AliasConflict;

/// RFC 6672: a CNAME beside a DNAME that applies was synthesized from it, so both must agree.
pub fn next_alias<'a>(
    name: &Name,
    class: DnsClass,
    answers: &'a [Record],
) -> Result<Option<Alias<'a>>, AliasConflict> {
    let is_alias = |record: &Record| matches!(record.rdata, RData::Cname(_) | RData::Dname(_));
    if !answers.iter().any(is_alias) {
        return Ok(None);
    }
    let cname = cname_at(name, class, answers)?;
    let Some((record, suffix)) = dname_above(name, class, answers)? else {
        return Ok(cname.map(Alias::Cname));
    };
    let target = name
        .replace_suffix(record.name.num_labels(), suffix)
        .ok_or(AliasConflict)?;
    if cname.is_some_and(|cname| !cname.eq_ignore_case(&target)) {
        return Err(AliasConflict);
    }
    Ok(Some(Alias::Dname { record, target }))
}

pub fn answers_question(request: &Message, answers: &[Record]) -> bool {
    walk(request, answers).is_some_and(|(_, answered)| answered)
}

pub fn chain_end(request: &Message, answers: &[Record]) -> Option<Name> {
    walk(request, answers).map(|(end, _)| end.into_owned())
}

fn walk<'a>(request: &'a Message, answers: &'a [Record]) -> Option<(Cow<'a, Name>, bool)> {
    let question = request.questions.first()?;
    let mut current = Cow::Borrowed(&question.name);
    for _ in 0..=MAX_ALIASES {
        let alias = next_alias(&current, question.qclass, answers).ok()?;
        let answered = answers.iter().any(|record| {
            record.class == question.qclass
                && record.name.eq_ignore_case(&current)
                && (question.qtype == RecordType::ANY || record.rtype == question.qtype)
        });
        match alias {
            Some(Alias::Cname(target)) if !answered => current = Cow::Borrowed(target),
            Some(Alias::Dname { target, .. }) if !answered => current = Cow::Owned(target),
            _ => return Some((current, answered)),
        }
    }
    None
}

fn cname_at<'a>(
    name: &Name,
    class: DnsClass,
    answers: &'a [Record],
) -> Result<Option<&'a Name>, AliasConflict> {
    let mut target: Option<&Name> = None;
    let mut beside = false;
    for record in answers
        .iter()
        .filter(|record| record.class == class && record.name.eq_ignore_case(name))
    {
        if let RData::Cname(candidate) = &record.rdata {
            if target.is_some_and(|current| !current.eq_ignore_case(candidate)) {
                return Err(AliasConflict);
            }
            target = Some(candidate);
        } else if !matches!(
            record.rtype,
            RecordType::CNAME | RecordType::RRSIG | RecordType::NSEC
        ) {
            beside = true;
        }
    }
    if target.is_some() && beside {
        return Err(AliasConflict);
    }
    Ok(target)
}

fn dname_above<'a>(
    name: &Name,
    class: DnsClass,
    answers: &'a [Record],
) -> Result<Option<(&'a Record, &'a Name)>, AliasConflict> {
    let above = || {
        answers.iter().filter_map(|record| match &record.rdata {
            RData::Dname(suffix)
                if record.class == class
                    && name.num_labels() > record.name.num_labels()
                    && name.ends_with_ignore_case(&record.name) =>
            {
                Some((record, suffix))
            }
            _ => None,
        })
    };
    let Some((record, suffix)) = above().max_by_key(|(record, _)| record.name.num_labels()) else {
        return Ok(None);
    };
    if above().any(|(other, other_suffix)| {
        other.name.eq_ignore_case(&record.name) && !other_suffix.eq_ignore_case(suffix)
    }) {
        return Err(AliasConflict);
    }
    Ok(Some((record, suffix)))
}

#[cfg(test)]
#[path = "../tests/unit/alias.rs"]
mod tests;
