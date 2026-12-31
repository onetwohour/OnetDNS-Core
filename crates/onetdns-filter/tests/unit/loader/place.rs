use std::cell::Cell;

use onetdns_proto::RecordType;

use super::*;
use crate::engine::testing::{branching_names, least_room};
use crate::loader::rule::parse_line;

#[derive(Clone, Copy)]
enum Set {
    Plain(Kind),
    Typed { allow: bool },
}

const SETS: [Set; 4] = [
    Set::Plain(Kind::Block),
    Set::Plain(Kind::BlockImportant),
    Set::Typed { allow: false },
    Set::Typed { allow: true },
];

fn rules(sets: &[Set]) -> NameRules {
    let mut rules = NameRules::default();
    for set in sets {
        for name in branching_names(1 << 10) {
            let edit = Edit::Add(0);
            match *set {
                Set::Plain(kind) => rules.plain[kind as usize].push(edit, &name, false),
                Set::Typed { allow } => {
                    let types = TypeSet::only(vec![RecordType::A]);
                    rules.typed(allow, types).push(edit, &name);
                }
            }
        }
    }
    rules
}

fn built(sets: &[Set], room: usize) -> Option<usize> {
    let mut parts = EngineParts::default();
    rules(sets).build(&mut parts, room, || Ok(())).unwrap()
}

#[test]
fn a_set_is_built_only_in_the_room_the_others_leave() {
    let least = |sets: &[Set]| least_room(|room| built(sets, room).is_some());
    for (number, pair) in SETS.windows(2).enumerate() {
        let [first, second] = [0, 1].map(|at| &pair[at..=at]);
        let while_first = least(first) + rules(second).held();
        let kept = built(first, usize::MAX).unwrap() + rules(first).table();
        assert_eq!(
            least(pair),
            while_first.max(kept + least(second)),
            "{number}"
        );
    }
}

#[test]
fn a_build_can_stop_before_each_set() {
    for allowed in 0..=SETS.len() {
        let left = Cell::new(allowed);
        let checkpoint = || match left.get() {
            0 => Err(io::Error::other("stopped")),
            more => {
                left.set(more - 1);
                Ok(())
            }
        };
        let built = rules(&SETS).build(&mut EngineParts::default(), usize::MAX, checkpoint);
        assert_eq!(built.is_ok(), allowed == SETS.len(), "{allowed}");
        assert_eq!(left.get(), 0);
    }
}

#[test]
fn the_running_count_is_what_the_rules_hold() {
    let mut acc = Accum::new();
    for n in 0..1 << 10 {
        for end in [
            "",
            "$important",
            "$dnstype=A",
            "$dnstype=~MX",
            "$client=192.0.2.1",
        ] {
            parse_line(&format!("||name{n}.example^{end}"), &mut acc, n % 2 == 0);
        }
        assert_eq!(acc.held(), acc.sets.held() + acc.rules_held);
    }
}
