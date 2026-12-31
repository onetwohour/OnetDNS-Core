use std::collections::BTreeMap;

use onetdns_core::fuzz::Rng;
use onetdns_core::test_alloc::kept;

use super::*;

impl NameMap {
    pub(crate) fn entries(&self) -> impl Iterator<Item = (String, u32)> + '_ {
        (0..self.len()).filter_map(|index| Some((self.name(index)?, self.sources.get(index)?)))
    }
}

fn map(names: &[(&str, u32)]) -> NameMap {
    NameMap::of(names.iter().copied())
}

fn found(found: Option<Found<'_>>) -> Option<(&str, u32)> {
    found.map(|found| (found.name, found.source))
}

#[test]
fn a_lookup_returns_the_longest_domain_and_its_source() {
    let map = map(&[
        ("example.com", 1),
        ("ads.example.com", 2),
        ("ample.com", 3),
        ("한글.example", 4),
    ]);
    assert_eq!(
        found(map.find("ads.example.com")),
        Some(("ads.example.com", 2))
    );
    assert_eq!(found(map.find("deep.ads.example.com")), None);
    for (name, expected) in [
        ("deep.ads.example.com", Some(("ads.example.com", 2))),
        ("ads.example.com", Some(("ads.example.com", 2))),
        ("bads.example.com", Some(("example.com", 1))),
        ("notexample.com", None),
        ("sample.com", None),
        ("com", None),
        ("", None),
        ("한글.example", Some(("한글.example", 4))),
        ("사이트.한글.example", Some(("한글.example", 4))),
        ("글.example", None),
    ] {
        assert_eq!(found(map.find_domain(name)), expected, "{name}");
    }
}

#[test]
fn a_match_borrows_the_query() {
    let map = map(&[("ads.example.com", 2)]);
    let query = String::from("deep.ads.example.com");
    let found = map.find_domain(&query).unwrap();
    assert!(std::ptr::eq(found.name, &query[5..]));
}

#[test]
fn the_first_source_of_a_name_stays() {
    let map = map(&[("b.test", 1), ("a.test", 2), ("b.test", 3), ("a.test", 4)]);
    let entries: Vec<_> = map.entries().collect();
    assert_eq!(entries, [("a.test".into(), 2), ("b.test".into(), 1)]);
}

#[test]
fn every_index_names_its_entry() {
    let parents = (0..97).map(|index| (format!("tenant{index}.example"), index));
    let children =
        (0..10_000).map(|index| (format!("ad{index}.tenant{}.example", index % 97), index));
    let entries: Vec<(String, u32)> = parents.chain(children).collect();
    let map = NameMap::of(entries.iter().map(|(name, source)| (name, *source)));
    assert_eq!(map.len(), entries.len());
    for (name, source) in &entries {
        let found = map.find(name).unwrap();
        assert_eq!((found.name, found.source), (&**name, *source));
        assert_eq!(map.name(found.index).as_ref(), Some(name));
    }
    assert_eq!(map.name(entries.len()), None);
}

#[test]
fn a_map_of_no_names_takes_no_memory() {
    let map = NameMap::default();
    assert_eq!((map.len(), map.name(0), map.storage_bytes()), (0, None, 0));
    for name in ["", "example.com"] {
        assert_eq!((map.find(name), map.find_domain(name)), (None, None));
    }
}

#[test]
fn a_map_counts_what_it_holds() {
    for count in [1, 1000, 100_000] {
        let names = |sources: u32| {
            let names = (0..count).map(move |n| (format!("name{n}.example"), n % sources));
            NameMap::of(names)
        };
        for sources in [1, 300] {
            let map = names(sources);
            assert_eq!(
                kept(|| names(sources)),
                map.storage_bytes(),
                "{count} {sources}"
            );
        }
    }
}

#[test]
fn a_map_in_the_making_counts_what_it_will_hold() {
    for count in [1000, 60_000] {
        let mut names: Vec<_> = (0..count).map(|n| format!("{n}").into_bytes()).collect();
        names.sort();
        let mut map = MapBuilder::default();
        for (name, source) in names.iter().zip((0..300).cycle()) {
            map.push(name, source);
        }
        let held = map.held();
        let built = map.finish().storage_bytes();
        assert!(held <= built && built < held + held / 16, "{held}, {built}");
    }
}

#[test]
fn an_empty_name_is_a_name_of_its_own() {
    for names in [&[("", 5)][..], &[("", 5), ("a.test", 6)]] {
        let map = map(names);
        assert_eq!(map.len(), names.len());
        assert_eq!(found(map.find("")), Some(("", 5)));
        assert_eq!(map.name(0).as_deref(), Some(""));
        assert_eq!(found(map.find_domain("b.test")), None);
    }
}

fn label(rng: &mut Rng) -> String {
    match rng.below(8) {
        0 => "한글".to_string(),
        1 => format!("x{}-{}", rng.below(97), rng.below(13)),
        2 => rng.below(3).to_string(),
        _ => {
            let letters = 1 + rng.below(9);
            let letters = (0..letters).map(|_| (b'a' + rng.below(26) as u8) as char);
            letters.collect()
        }
    }
}

fn random_names(rng: &mut Rng) -> BTreeMap<String, u32> {
    let tops = ["com", "net", "test", "example", "한국", "co.kr"];
    let mut names = BTreeMap::new();
    while names.len() < 1200 {
        let mut labels: Vec<_> = (0..=rng.below(5)).map(|_| label(rng)).collect();
        labels.push(tops[rng.below(tops.len())].to_string());
        for cut in 0..[3, 1, 1][rng.below(3)].min(labels.len()) {
            let source = names.len() as u32;
            names.entry(labels[cut..].join(".")).or_insert(source);
        }
    }
    names
}

fn asked(rng: &mut Rng, known: &str) -> String {
    match rng.below(8) {
        0 => known.to_string(),
        1 => format!("deep.sub.{known}"),
        2 => format!("not{known}"),
        3 => format!("random{}.unrelated.example", rng.next_u64()),
        4 => format!("{}.{known}", label(rng)),
        5 => known.split_once('.').map_or(known, |(_, rest)| rest).into(),
        6 => format!("{known}.{}", label(rng)),
        _ => format!(".{known}"),
    }
}

#[test]
fn lookups_agree_with_a_search_of_every_name() {
    let mut rng = Rng::new(0x4f4e_4554_444e_5355);
    let names = random_names(&mut rng);
    let known: Vec<&String> = names.keys().collect();
    let built = NameMap::of(names.iter().map(|(name, source)| (name, *source)));
    let read = NameMap::from_blocks(
        built.blocks().to_vec(),
        SourceTable::from_bytes(built.sources().width(), built.sources().bytes().to_vec()).unwrap(),
    );
    let read = read.unwrap();
    assert!(names.keys().all(|name| read.find(name).is_some()));
    for _ in 0..8000 {
        let name = known[rng.below(known.len())];
        let name = &asked(&mut rng, name);
        let is_in = |domain: &str| {
            let below = name.strip_suffix(domain);
            below.is_some_and(|below| below.is_empty() || below.ends_with('.'))
        };
        let domains = names.iter().filter(|(domain, _)| is_in(domain));
        let nearest = domains.max_by_key(|(domain, _)| domain.len());
        let nearest = nearest.map(|(domain, source)| (&**domain, *source));
        let same = names.get_key_value(name);
        let same = same.map(|(name, source)| (&**name, *source));
        for map in [&built, &read] {
            assert_eq!(found(map.find_domain(name)), nearest, "{name}");
            assert_eq!(found(map.find(name)), same, "{name}");
        }
    }
}

#[test]
fn blocks_need_a_source_for_each_name() {
    let map = map(&[("a.test", 1), ("b.test", 1), ("test", 1)]);
    for names in 0..6 {
        let read = NameMap::from_blocks(map.blocks().to_vec(), SourceTable::uniform(1, names));
        assert_eq!(read.is_ok(), names == 3, "{names}");
    }
}
