use std::collections::BTreeMap;

use onetdns_core::fuzz::Rng;
use onetdns_core::test_alloc::{kept, kept_blocks, peak};
use onetdns_core::BlockResponse;

use super::*;
use crate::engine::testing::branching_names;

const VERDICTS: [FilterVerdict; 3] = [
    FilterVerdict::Allow,
    FilterVerdict::Block(BlockResponse::NxDomain),
    FilterVerdict::Block(BlockResponse::NoData),
];

fn address(last: u8) -> RData {
    RData::A([192, 0, 2, last].into())
}

fn local_data(records: impl IntoIterator<Item = RData>) -> FilterVerdict {
    FilterVerdict::Rewrite(RewriteTarget::Records(records.into_iter().collect()))
}

fn triggers(entries: &[(&str, bool, RpzAction)]) -> Triggers {
    let mut triggers = Triggers::default();
    for (owner, subdomains, action) in entries {
        triggers.push(owner, *subdomains, action.clone());
    }
    triggers
}

fn matched(names: &RpzNames, asked: &str) -> Option<(u32, FilterVerdict)> {
    let action = names.action(asked)?;
    Some((action.zone, action.verdict.clone()))
}

/// What the triggers mean when each is kept.
fn expected(entries: &[(&str, bool, RpzAction)], asked: &str) -> Option<(u32, FilterVerdict)> {
    let mut owners: BTreeMap<(&str, bool), RpzAction> = BTreeMap::new();
    for (owner, subdomains, action) in entries {
        let Some(kept) = owners.get_mut(&(*owner, *subdomains)) else {
            owners.insert((owner, *subdomains), action.clone());
            continue;
        };
        if kept.zone != action.zone {
            continue;
        }
        if let (
            FilterVerdict::Rewrite(RewriteTarget::Records(all)),
            FilterVerdict::Rewrite(RewriteTarget::Records(more)),
        ) = (&mut kept.verdict, &action.verdict)
        {
            let new: Vec<_> = more.iter().filter(|new| !all.contains(new)).collect();
            let new: Vec<_> = new.into_iter().cloned().collect();
            all.extend(new);
        } else {
            *kept = action.clone();
        }
    }
    let covers = |owner: &str, subdomains| match (owner, subdomains) {
        ("", true) => !asked.is_empty(),
        (_, true) => asked
            .strip_suffix(owner)
            .is_some_and(|below| below.ends_with('.')),
        (_, false) => owner == asked,
    };
    let hits = owners.iter();
    let hits = hits.filter(|((owner, subdomains), _)| covers(owner, *subdomains));
    let nearest = |((owner, subdomains), action): &(&(&str, bool), &RpzAction)| {
        let labels = owner.split('.').filter(|label| !label.is_empty()).count();
        (action.zone, *subdomains, usize::MAX - labels)
    };
    let (_, action) = hits.min_by_key(nearest)?;
    Some((action.zone, action.verdict.clone()))
}

#[test]
fn the_kept_triggers_decide_as_all_of_them_would() {
    let labels = ["a", "b", "ab", "a-b", "b_"];
    let mut rng = Rng::new(97);
    let mut covered = 0;
    for _ in 0..400 {
        let name = |rng: &mut Rng| {
            let depth = rng.below(4);
            let labels: Vec<_> = (0..depth).map(|_| labels[rng.below(5)]).collect();
            labels.join(".")
        };
        let mut owners: Vec<(String, bool, RpzAction)> = Vec::new();
        for zone in 0..1 + rng.below(3) as u32 {
            for _ in 0..rng.below(12) {
                let owner = name(&mut rng);
                let subdomains = owner.is_empty() || rng.below(2) == 0;
                let verdict = match rng.below(6) {
                    at @ 0..3 => VERDICTS[at].clone(),
                    last => local_data([address(last as u8)]),
                };
                owners.push((owner, subdomains, RpzAction { zone, verdict }));
            }
        }
        let entries = owners.iter();
        let entries: Vec<_> = entries
            .map(|(owner, subdomains, action)| (&**owner, *subdomains, action.clone()))
            .collect();
        let names = triggers(&entries).build(usize::MAX).unwrap();
        for _ in 0..60 {
            let asked = name(&mut rng);
            assert_eq!(
                matched(&names, &asked),
                expected(&entries, &asked),
                "{asked}: {entries:?}"
            );
        }
        let mut kinds: Vec<_> = entries
            .iter()
            .map(|(owner, sub, _)| (*owner, *sub))
            .collect();
        kinds.sort_unstable();
        kinds.dedup();
        covered += kinds.len() - names.len();
    }
    assert!(covered > 0, "앞 영역에 가려져 빠진 트리거가 없습니다");
}

#[test]
fn local_data_stops_at_what_one_message_can_carry() {
    let record = |i: usize| RData::A(std::net::Ipv4Addr::from(0x0a00_0000 + i as u32));
    let mut many = Triggers::default();
    for i in 0..=MAX_OWNER_RECORDS {
        let verdict = local_data([record(i)]);
        many.push("many.test", false, RpzAction { zone: 0, verdict });
    }
    let names = many.build(usize::MAX).unwrap();
    let all = local_data((0..MAX_OWNER_RECORDS).map(record));
    assert_eq!(matched(&names, "many.test"), Some((0, all)));
}

#[test]
fn owners_with_one_action_share_it() {
    let action = |zone, verdict: &FilterVerdict| RpzAction {
        zone,
        verdict: verdict.clone(),
    };
    let walled = local_data([address(1)]);
    let names = triggers(&[
        ("a.test", false, action(0, &walled)),
        ("b.test", false, action(0, &walled)),
        ("c.test", true, action(1, &walled)),
    ])
    .build(usize::MAX)
    .unwrap();
    assert_eq!(names.actions(), [action(0, &walled), action(1, &walled)]);
}

#[test]
fn an_owner_longer_than_any_query_is_left_out() {
    let action = || RpzAction {
        zone: 0,
        verdict: FilterVerdict::Allow,
    };
    let (longest, longer) = ("a".repeat(KEY_MAX), "a".repeat(KEY_MAX + 1));
    let names = triggers(&[(&longest, false, action()), (&longer, false, action())]);
    let names = names.build(usize::MAX).unwrap();
    assert_eq!(names.len(), 1);
    assert!(matched(&names, &longest).is_some());
}

#[test]
fn triggers_count_what_they_hold() {
    let filled = |owners: u32| {
        let mut triggers = Triggers::default();
        for i in 0..owners {
            let verdict = local_data([RData::A(i.into())]);
            let owner = format!("name{i}.example");
            triggers.push(&owner, false, RpzAction { zone: 0, verdict });
        }
        triggers
    };
    const OWNERS: u32 = 60_000;
    let held = filled(OWNERS).held();
    let kept = kept_blocks(|| filled(OWNERS));
    assert!(
        held.abs_diff(kept) < kept / 8,
        "{held} 바이트로 셌지만 {kept} 바이트를 쥡니다"
    );
}

#[test]
fn actions_count_what_they_hold() {
    let filled = || {
        let mut actions = Actions::default();
        for zone in 0..5000 {
            let verdict = FilterVerdict::Allow;
            actions.number(RpzAction { zone, verdict });
        }
        actions
    };
    let (held, kept) = (filled().held(), kept(filled));
    assert!(held.abs_diff(kept) < 64, "{held}, {kept}");
}

fn records_of_the_set_bits(n: usize) -> impl Iterator<Item = RData> {
    (0..12).filter(move |bit| n >> bit & 1 == 1).map(address)
}

#[test]
fn built_triggers_count_what_they_hold() {
    let filled = || {
        let mut triggers = Triggers::default();
        for (n, owner) in branching_names(1 << 12).enumerate() {
            for record in records_of_the_set_bits(n) {
                let verdict = local_data([record]);
                triggers.push(&owner, n % 2 == 0, RpzAction { zone: 0, verdict });
            }
        }
        triggers.build(usize::MAX).unwrap()
    };
    let (names, kept) = (filled(), kept(filled));
    let (counted, headers) = (names.storage_bytes(), 32 * names.actions().len());
    assert!(
        kept <= counted && counted <= kept + headers,
        "{counted} 바이트로 셌지만 {kept} 바이트를 쥡니다"
    );
}

#[test]
fn triggers_are_built_only_while_they_and_the_unread_ones_fit() {
    let closed = |fill: &dyn Fn(&mut Triggers)| {
        let mut filled = Triggers::default();
        fill(&mut filled);
        let mut closed = Triggers::default();
        closed.owners.append(filled.owners);
        closed.actions = filled.actions;
        closed
    };
    let owners = |subdomains: bool| {
        move |triggers: &mut Triggers| {
            for (n, owner) in branching_names(1 << 17).enumerate() {
                let (zone, verdict) = (n as u32 % 70_000, FilterVerdict::Allow);
                triggers.push(&owner, subdomains, RpzAction { zone, verdict });
            }
        }
    };
    let merged = |triggers: &mut Triggers| {
        for (n, owner) in branching_names(1 << 12).enumerate() {
            for record in records_of_the_set_bits(n) {
                let verdict = local_data([record]);
                triggers.push(&owner, false, RpzAction { zone: 0, verdict });
            }
        }
    };
    let cases: [&dyn Fn(&mut Triggers); 3] = [&owners(false), &owners(true), &merged];
    for (case, fill) in cases.into_iter().enumerate() {
        let built = closed(fill).build(usize::MAX).unwrap().storage_bytes();
        let triggers = closed(fill);
        let held = triggers.held();
        let refused = peak(|| assert!(triggers.build(held).is_none()));
        assert!(refused < built / 32, "{case}: {refused}, {built}");
    }

    let zones = |triggers: &mut Triggers| {
        for zone in 0..8 {
            for owner in branching_names(1 << 14) {
                let verdict = FilterVerdict::Allow;
                triggers.push(&owner, false, RpzAction { zone, verdict });
            }
        }
    };
    let built = closed(&zones).build(usize::MAX).unwrap().storage_bytes();
    let held = closed(&zones).held();
    assert!(3 * built < 2 * held, "{held}, {built}");
    assert!(closed(&zones).build(3 * built / 2).is_none());
    assert!(closed(&zones).build(held + built).is_some());
}
