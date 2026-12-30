use super::*;

impl DomainSet {
    /// `(exact, name, source)`, sorted.
    pub(crate) fn entries(&self) -> Vec<(bool, String, u32)> {
        let mut entries = Vec::new();
        for (exact, table, compact) in [
            (true, &self.exact, &self.exact_compact),
            (false, &self.suffixes, &self.suffix_compact),
        ] {
            entries.extend(
                table
                    .iter()
                    .map(|(key, source)| (exact, key.to_string(), source)),
            );
            compact
                .for_each_entry(|_, key, source| entries.push((exact, key.to_string(), source)))
                .expect("a built set lists its entries");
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

        assert!(set.suffixes.is_empty());
        assert_eq!(set.suffix_compact.len(), count);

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
}

#[test]
fn hit_tracking_off_stores_no_counter_maps() {
    let mut set = DomainSet::default();
    set.add_suffix("blocked.example");
    set.finalize();
    assert!(set.exact_hits.is_none());
    assert!(set.suffix_hits.is_none());

    assert_eq!(set.hit("x.blocked.example"), Some("blocked.example"));
}
