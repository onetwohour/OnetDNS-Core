//! Following CNAME and DNAME through an answer section (RFC 1034, RFC 6672).

use crate::{DnsClass, Message, Name, RData, Record, RecordType};

/// The aliases a walk follows from the question, so it looks at one name more than this. A longer
/// chain counts as unanswered, and so does a loop.
pub const MAX_ALIASES: usize = 16;

/// Where the answers lead from one name.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Alias<'a> {
    /// The CNAME at the name points here.
    Cname(&'a Name),
    /// The DNAME `record` at an ancestor of the name rewrites it to `target`.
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

/// The answers lead one name two ways, or to a name that cannot exist.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AliasConflict;

/// The alias `answers` give `name`. A DNAME at an ancestor decides, the longest owner first, and a
/// CNAME at the name is then the one a server synthesized from it, so it must match. Following
/// either one when they disagree would make the answer depend on which was read.
pub fn next_alias<'a>(
    name: &Name,
    class: DnsClass,
    answers: &'a [Record],
) -> Result<Option<Alias<'a>>, AliasConflict> {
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

/// Whether `answers` answer the question: the walk from it reaches a name holding the asked type.
/// False on a conflict or a chain longer than `MAX_ALIASES`: caching such a response as an answer
/// would let a peer that sent only unrelated records occupy the cache.
pub fn answers_question(request: &Message, answers: &[Record]) -> bool {
    walk(request, answers).is_some_and(|(_, answered)| answered)
}

/// The name the walk from the question stops at, which a negative answer is about. None on a
/// conflict or a chain longer than `MAX_ALIASES`.
pub fn chain_end(request: &Message, answers: &[Record]) -> Option<Name> {
    walk(request, answers).map(|(end, _)| end)
}

/// Follows the aliases from the question until a name holds the asked type, ANY taking any record
/// and so a CNAME too (RFC 1034), or no alias leads on. Returns that name and whether it answers.
fn walk(request: &Message, answers: &[Record]) -> Option<(Name, bool)> {
    let question = request.questions.first()?;
    let mut current = question.name.clone();
    for _ in 0..=MAX_ALIASES {
        let alias = next_alias(&current, question.qclass, answers).ok()?;
        let answered = answers.iter().any(|record| {
            record.class == question.qclass
                && record.name.eq_ignore_case(&current)
                && (question.qtype == RecordType::ANY || record.rtype == question.qtype)
        });
        match alias {
            Some(alias) if !answered => current = alias.target().clone(),
            _ => return Some((current, answered)),
        }
    }
    None
}

/// Records other than the CNAME's own signatures and NSEC beside it are a conflict.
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
mod tests {
    use super::*;

    fn name(text: &str) -> Name {
        Name::from_str(text).unwrap()
    }

    fn cname(owner: &str, target: &str) -> Record {
        Record::new(name(owner), 300, RData::Cname(name(target)))
    }

    fn dname(owner: &str, target: &str) -> Record {
        Record::new(name(owner), 300, RData::Dname(name(target)))
    }

    fn next(answers: &[Record], from: &str) -> Result<Option<String>, AliasConflict> {
        next_alias(&name(from), DnsClass::IN, answers)
            .map(|alias| alias.map(|alias| alias.target().to_ascii_lower()))
    }

    #[test]
    fn a_cname_leads_to_its_target() {
        let answers = [cname("a.test", "b.test")];
        assert_eq!(next(&answers, "a.test"), Ok(Some("b.test".into())));
        assert_eq!(next(&answers, "b.test"), Ok(None));
    }

    #[test]
    fn answers_that_lead_one_name_two_ways_are_a_conflict() {
        let two_targets = [cname("a.test", "b.test"), cname("a.test", "c.test")];
        assert_eq!(next(&two_targets, "a.test"), Err(AliasConflict));

        let beside_data = [
            cname("a.test", "b.test"),
            Record::new(name("a.test"), 300, RData::A([192, 0, 2, 1].into())),
        ];
        assert_eq!(next(&beside_data, "a.test"), Err(AliasConflict));

        let two_dnames = [
            dname("old.test", "new.test"),
            dname("old.test", "other.test"),
        ];
        assert_eq!(next(&two_dnames, "www.old.test"), Err(AliasConflict));

        let forged_cname = [
            dname("old.test", "new.test"),
            cname("www.old.test", "elsewhere.test"),
        ];
        assert_eq!(
            next(&forged_cname, "www.old.test"),
            Err(AliasConflict),
            "DNAME 과 다른 CNAME 을 따라갔습니다"
        );
    }

    #[test]
    fn the_longest_dname_rewrites_the_name() {
        let answers = [
            dname("old.test", "broad.example"),
            dname("deep.old.test", "narrow.example"),
            cname("www.deep.old.test", "www.narrow.example"),
        ];
        assert_eq!(
            next(&answers, "www.deep.old.test"),
            Ok(Some("www.narrow.example".into()))
        );
        assert_eq!(
            next(&answers, "deep.old.test"),
            Ok(Some("deep.broad.example".into())),
            "DNAME 은 자기 owner 가 아니라 그 아래 이름만 바꿉니다"
        );
        let Ok(Some(Alias::Dname { record, .. })) =
            next_alias(&name("www.deep.old.test"), DnsClass::IN, &answers)
        else {
            panic!("DNAME 을 찾지 못했습니다");
        };
        assert_eq!(record.name.to_ascii_lower(), "deep.old.test");
    }

    #[test]
    fn the_walk_stops_where_the_question_is_answered() {
        let answers = [
            cname("a.test", "b.test"),
            Record::new(name("b.test"), 300, RData::A([192, 0, 2, 1].into())),
        ];
        let walked = |qtype| {
            let request = Message::query(1, name("a.test"), qtype);
            (
                answers_question(&request, &answers),
                chain_end(&request, &answers).map(|end| end.to_ascii_lower()),
            )
        };
        assert_eq!(walked(RecordType::A), (true, Some("b.test".into())));
        assert_eq!(
            walked(RecordType::AAAA),
            (false, Some("b.test".into())),
            "답이 없으면 별칭이 더 이어지지 않는 이름에서 멈춰야 합니다"
        );
        for qtype in [RecordType::ANY, RecordType::CNAME] {
            assert_eq!(
                walked(qtype),
                (true, Some("a.test".into())),
                "{qtype:?} 질문은 질문 이름의 CNAME 이 답이므로 그 이름에서 멈춰야 합니다"
            );
        }
    }

    #[test]
    fn the_walk_follows_max_aliases_and_no_more() {
        let chain = |aliases: usize| {
            let link = |index: usize| format!("n{index}.test");
            let mut answers: Vec<_> = (0..aliases)
                .map(|index| cname(&link(index), &link(index + 1)))
                .collect();
            answers.push(Record::new(
                name(&link(aliases)),
                300,
                RData::A([192, 0, 2, 1].into()),
            ));
            answers_question(&Message::query(1, name(&link(0)), RecordType::A), &answers)
        };
        assert!(
            chain(MAX_ALIASES),
            "별칭 {MAX_ALIASES}개 끝의 답을 보지 않았습니다"
        );
        assert!(!chain(MAX_ALIASES + 1), "한도를 넘는 별칭을 따라갔습니다");
    }
}
