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
