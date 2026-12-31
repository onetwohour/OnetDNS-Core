use super::*;

impl DomainSet {
    pub(crate) fn matches(&self, key: &str) -> bool {
        self.find(key).is_some()
    }

    pub(crate) fn source_of(&self, key: &str) -> Option<u32> {
        self.find(key).map(|found| found.source)
    }

    pub(crate) fn entries(&self) -> Vec<(bool, String, u32)> {
        let mut entries = Vec::new();
        for (exact, names) in [(true, &self.exact), (false, &self.suffixes)] {
            if let Some(names) = names {
                entries.extend(names.sources().map(|(index, source)| {
                    let name = names.name(index).expect("a set names its entries");
                    (exact, name.into_owned(), source)
                }));
            }
        }
        entries.sort();
        entries
    }
}

#[test]
fn compact_finalize_preserves_all_matches_and_releases_hashmaps() {
    let mut set = DomainSet::default();
    set.add_suffix("blocked.example");
    assert!(set.matches("deep.blocked.example"));

    for count in [0usize, 1, 10, 256, 257, 5000] {
        let mut set = DomainSet::default();
        let domains: Vec<String> = (0..count)
            .map(|i| format!("d{i}.blocked.example"))
            .collect();
        for d in &domains {
            set.add_suffix(d);
        }
        set.finalize();

        assert_eq!((set.len(), set.suffixes.is_some()), (count, count != 0));
        assert!(!set.halves().any(Names::is_open));

        for d in &domains {
            assert!(set.matches(d), "정확 매칭 실패 count={count} d={d}");
            assert!(
                set.matches(&format!("sub.{d}")),
                "접미사 매칭 실패 count={count} d={d}"
            );
        }
        assert!(!set.matches("totally.unrelated.test"));
    }
}

#[test]
fn compact_binary_roundtrip_preserves_exact_suffix_and_sources() {
    let mut set = DomainSet::default();
    set.add_exact_src("only.example", 7);
    set.add_exact_src("another.example", 8);
    set.add_suffix_src("blocked.example", 9);
    set.add_suffix_src("deep.blocked.example", 10);
    set.finalize();

    let mut bytes = Vec::new();
    set.encode_compact(&mut bytes).unwrap();
    let mut input = bytes.as_slice();
    let restored = DomainSet::decode_compact(&mut input).unwrap();

    assert!(input.is_empty());
    assert_eq!(restored.len(), set.len());
    assert_eq!(restored.source_of("only.example"), Some(7));
    assert_eq!(restored.source_of("another.example"), Some(8));
    assert_eq!(restored.source_of("x.blocked.example"), Some(9));
    assert_eq!(restored.source_of("x.deep.blocked.example"), Some(10));
    assert_eq!(restored.source_of("unrelated.test"), None);
}

#[test]
fn compact_binary_rejects_unfinalized_set() {
    let mut set = DomainSet::default();
    set.add_suffix("blocked.example");
    assert!(set.encode_compact(&mut Vec::new()).is_err());
}

#[test]
fn mutation_after_finalize_thaws_without_losing_rules() {
    let mut set = DomainSet::default();
    set.add_exact_src("only.example", 7);
    set.add_suffix_src("blocked.example", 8);
    set.finalize();

    set.add_suffix_src("new.example", 9);
    assert_eq!(set.source_of("only.example"), Some(7));
    assert_eq!(set.source_of("x.blocked.example"), Some(8));
    assert_eq!(set.source_of("x.new.example"), Some(9));

    set.remove_suffix("blocked.example");
    assert!(!set.matches("x.blocked.example"));
    assert!(set.matches("x.new.example"));

    set.remove_suffix("new.example");
    set.remove_exact("only.example");
    set.finalize();
    assert_eq!((set.len(), set.storage_bytes()), (0, 0));
}

#[test]
fn an_exact_name_answers_before_the_domain_it_is_in() {
    let mut set = DomainSet::default();
    set.add_exact_src("www.example", 7);
    set.add_suffix_src("www.example", 8);
    set.add_suffix_src("example", 9);
    for _ in 0..2 {
        for (name, source) in [("www.example", 7), ("a.www.example", 8), ("b.example", 9)] {
            assert_eq!(set.source_of(name), Some(source), "{name}");
        }
        set.finalize();
    }
}

#[test]
fn hit_tracking_off_stores_no_counter_maps() {
    let mut set = DomainSet::default();
    set.add_suffix("blocked.example");
    set.finalize();
    assert!(set.halves().all(|names| names.hits.is_empty()));

    let found = set.find("x.blocked.example").unwrap();
    assert_eq!(
        (found.rule, found.hits.is_some()),
        ("blocked.example", false)
    );
}
