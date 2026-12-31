use onetdns_core::fuzz::Rng;
use onetdns_core::test_alloc::{kept, peak};

use super::*;
use crate::engine::testing::{branching_names, least_room, typed_names};
use crate::engine::NO_SOURCE;
use Edit::{Add, Remove};

const TYPES: [RecordType; 5] = [
    RecordType::A,
    RecordType::NS,
    RecordType::MX,
    RecordType::TXT,
    RecordType::AAAA,
];

impl TypedNames {
    pub(crate) fn entries(&self) -> Vec<(String, TypeSources)> {
        let names = self.names.entries().into_iter();
        let names = names.map(|(_, name, place)| (name, self.types[place as usize].clone()));
        names.collect()
    }
}

fn any_types(rng: &mut Rng) -> TypeSet {
    let types: Vec<RecordType> = (0..=rng.below(4)).map(|_| TYPES[rng.below(4)]).collect();
    match rng.below(2) {
        0 => TypeSet::only(types),
        _ => TypeSet::except(types),
    }
}

#[test]
fn the_first_rule_that_takes_a_type_decides_it() {
    let mut rng = Rng::new(41);
    for _ in 0..4000 {
        let rules: Vec<(TypeSet, u32)> = (0..rng.below(6))
            .map(|source| (any_types(&mut rng), source as u32))
            .collect();
        let types = TypeSources::of(rules.iter().map(|(types, source)| (types, *source)));
        for qtype in TYPES {
            let first = rules.iter().find(|(types, _)| types.contains(qtype));
            assert_eq!(
                types.get(qtype),
                first.map(|(_, source)| *source),
                "{qtype:?} {rules:?}"
            );
        }
        let used = TYPES.iter().filter_map(|&qtype| types.get(qtype)).min();
        assert_eq!(types.first(), used, "{rules:?}");
        assert!(types.listed.is_sorted_by(|(a, _), (b, _)| a < b));
    }
}

#[test]
fn a_name_answers_for_the_types_that_its_rules_and_those_above_it_take() {
    let names = ["test", "a.test", "b.a.test", "ba.test", "c.b.a.test"];
    let mut rng = Rng::new(43);
    for _ in 0..500 {
        let rules: Vec<(TypeSet, &str, u32)> = (0..rng.below(8))
            .map(|_| {
                let source = [3, 0, NO_SOURCE, 7][rng.below(4)];
                (any_types(&mut rng), names[rng.below(5)], source)
            })
            .collect();
        let typed = typed_names(rules.clone());
        assert_eq!(typed.is_empty(), rules.is_empty());
        for asked in names.into_iter().chain(["d.ba.test", "xa.test", "other"]) {
            for qtype in TYPES {
                let above = |name: &str| asked == name || asked.ends_with(&format!(".{name}"));
                let taken = rules
                    .iter()
                    .filter(|(types, name, _)| above(name) && types.contains(qtype));
                let longest = taken.clone().map(|(_, name, _)| *name);
                let longest = longest.max_by_key(|name| name.len());
                let source = taken.filter(|(_, name, _)| Some(*name) == longest);
                let source = source.map(|(_, _, source)| *source).min();
                let found = typed.find(asked, qtype);
                assert_eq!(found.map(|found| found.rule), longest, "{asked} {rules:?}");
                assert_eq!(found.map(|found| found.source), source, "{asked} {rules:?}");
            }
        }
    }
}

#[test]
fn removing_a_rule_leaves_the_other_types_of_its_name() {
    let (a, mx) = (RecordType::A, RecordType::MX);
    let only = |rtype| TypeSet::only(vec![rtype]);
    let edits = |changes: &[(Edit, &str)]| {
        let mut edits = NameEdits::default();
        for (edit, name) in changes {
            edits.push(*edit, name);
        }
        edits
    };
    let rules = [
        (
            only(a),
            edits(&[(Add(1), "x.test"), (Add(1), "y.test"), (Remove, "x.test")]),
        ),
        (only(mx), edits(&[(Add(2), "x.test"), (Remove, "z.test")])),
        (
            TypeSet::except(vec![a]),
            edits(&[(Add(4), "y.test"), (Remove, "y.test"), (Add(3), "y.test")]),
        ),
    ];
    let typed = TypedNames::build(rules, usize::MAX).unwrap();
    let source = |asked, qtype| Some(typed.find(asked, qtype)?.source);
    assert_eq!(source("x.test", a), None);
    assert_eq!(source("x.test", mx), Some(2));
    assert_eq!(source("y.test", a), Some(1));
    assert_eq!(source("y.test", mx), Some(3));
    assert_eq!(typed.names().len(), 2);
}

#[test]
fn removing_a_rule_removes_it_from_every_list() {
    let types = || TypeSet::only(vec![RecordType::A]);
    let mut edits = NameEdits::default();
    for edit in [Add(1), Add(2), Remove] {
        edits.push(edit, "x.test");
    }
    let typed = TypedNames::build([(types(), edits)], usize::MAX).unwrap();
    assert!(typed.is_empty());
}

#[test]
fn a_name_counts_for_the_first_list_that_has_it() {
    let a = || TypeSet::only(vec![RecordType::A]);
    let mx = TypeSet::except(vec![RecordType::A]);
    let rules = [(a(), "x.test", 7), (mx, "x.test", 5), (a(), "y.test", 9)];
    let typed = typed_names(rules);
    let mut sources: Vec<(u32, u64)> = typed.source_entries().collect();
    sources.sort_unstable();
    assert_eq!(sources, [(5, 0), (9, 0)]);
}

#[test]
fn names_with_the_same_rules_share_their_types() {
    let rules = |rtype, names: &[(&str, u32)]| {
        let mut edits = NameEdits::default();
        let names = names.iter();
        names.for_each(|(name, source)| edits.push(Add(*source), name));
        (TypeSet::only(vec![rtype]), edits)
    };
    let rules = [
        rules(
            RecordType::A,
            &[("x.test", 1), ("y.test", 1), ("z.test", 2), ("w.test", 2)],
        ),
        rules(RecordType::MX, &[("w.test", 2), ("z.test", 2)]),
    ];
    let typed = TypedNames::build(rules, usize::MAX).unwrap();
    assert_eq!(typed.names().len(), 4);
    assert_eq!(typed.types().len(), 2);
}

type Rules = Vec<(TypeSet, NameEdits)>;

fn listed(names: impl Iterator<Item = String>, edit: Edit) -> NameEdits {
    let mut edits = NameEdits::default();
    names.for_each(|name| edits.push(edit, &name));
    NameEdits::of_runs(edits.into_runs(), edit)
}

fn rules_of_many_types(names: usize) -> Rules {
    let names: Vec<(usize, String)> = branching_names(names).enumerate().collect();
    let rules = (0..64).map(|set| {
        let types = TypeSet::except(vec![RecordType(300 + set as u16)]);
        let covers = |number: usize| {
            (0..6).any(|bit| number >> bit & 1 == 1 && number / 64 % 11 * 5 + bit == set)
        };
        let names = names.iter().filter(|(number, _)| covers(*number));
        (types, listed(names.map(|(_, name)| name.clone()), Add(0)))
    });
    rules.collect()
}

fn rules_of_one_type(names: usize) -> Rules {
    let types = TypeSet::only(vec![RecordType::A]);
    vec![(types, listed(branching_names(names), Add(0)))]
}

fn rules_of_long_names(names: usize) -> Rules {
    let label = ".abcdefgh".repeat(26);
    let names = branching_names(names).map(|name| name + &label);
    vec![(TypeSet::only(vec![RecordType::A]), listed(names, Add(0)))]
}

fn removed_rules(names: usize) -> Rules {
    let mut rules = rules_of_one_type(names);
    rules[0].1.append(listed(branching_names(names), Remove));
    rules
}

fn rules_repeated_for_many_types(names: usize) -> Rules {
    let names: Vec<String> = branching_names(names / 8).collect();
    let rules = (0..64).map(|set| {
        let types = TypeSet::only(vec![RecordType(set as u16 % 2)]);
        let names = names.iter().enumerate();
        let names = names.filter(|(number, _)| number >> (set % 11) & 1 == set / 11 % 2);
        (types, listed(names.map(|(_, name)| name.clone()), Add(0)))
    });
    rules.collect()
}

fn rules_of_long_type_lists(names: usize) -> Rules {
    let types = |first: usize| (first..first + 64).map(|number| RecordType(number as u16));
    let rules = branching_names(names / 8).enumerate();
    let rules = rules.map(|(number, name)| {
        let types = TypeSet::only(types(number).collect());
        (types, listed(std::iter::once(name), Add(0)))
    });
    rules.collect()
}

const SHAPES: [(&str, fn(usize) -> Rules); 6] = [
    ("유형 여럿", rules_of_many_types),
    ("유형 하나", rules_of_one_type),
    ("긴 이름", rules_of_long_names),
    ("취소한 규칙", removed_rules),
    ("겹친 규칙", rules_repeated_for_many_types),
    ("긴 유형 목록", rules_of_long_type_lists),
];

#[test]
fn typed_names_count_what_they_hold() {
    for (shape, rules) in SHAPES {
        for names in [1, 2, 3, 8, 64, 3 << 9] {
            let build = |room| TypedNames::build(rules(names), room);
            let (bytes, places) = {
                let built = build(usize::MAX).unwrap();
                (built.storage_bytes(), built.types().len())
            };
            let held = kept(|| build(usize::MAX));
            assert!(
                held <= bytes && bytes <= held + 32 * places,
                "{shape} {names}: {bytes} 바이트로 셌지만 {held} 바이트를 쥡니다"
            );
            let short = bytes.checked_sub(1).and_then(build);
            assert!(short.is_none(), "{shape} {names}");
        }
    }
}

#[test]
fn typed_names_are_built_only_in_the_room_they_have() {
    for (shape, rules) in SHAPES {
        for names in [1 << 11, 3 << 10] {
            let least = least_room(|room| TypedNames::build(rules(names), room).is_some());
            let taken = kept(|| rules(names));
            let rules = rules(names);
            let peak = taken + peak(|| TypedNames::build(rules, least).unwrap());
            assert!(
                peak <= 2 * least,
                "{shape} {names}: {least} 바이트 안에서 짓는다고 했지만 {peak} 바이트를 씁니다"
            );
        }
    }
}

#[test]
fn the_types_of_names_count_what_they_hold() {
    let types = |first: u16| (first..first + 64).map(RecordType).collect();
    let sets: Vec<TypeSet> = (0..64).map(|first| TypeSet::only(types(first))).collect();
    let combined = || {
        let mut types = Combinations::new(&sets);
        for set in 0..64 {
            types.place(&[(0, set)]);
        }
        types
    };
    let (held, kept) = (combined().held, kept(combined));
    assert!(
        kept <= held && held < 2 * kept,
        "{held} 바이트로 셌지만 {kept} 바이트를 쥡니다"
    );
}

#[test]
fn a_place_without_types_is_refused() {
    let names = || NameMap::of([("x.test", 0), ("y.test", 1)]);
    let types = |others: [Option<u32>; 2]| {
        others.map(|others| TypeSources {
            others,
            ..TypeSources::default()
        })
    };
    let made = |all: &[TypeSources]| TypedNames::new(names(), all.into()).is_ok();
    let whole = types([Some(1), Some(NO_SOURCE)]);
    assert!(made(&whole));
    assert!(!made(&whole[..1]));
    assert!(!made(&types([Some(1), None])));
}
