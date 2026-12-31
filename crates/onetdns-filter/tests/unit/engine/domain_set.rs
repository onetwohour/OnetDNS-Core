use super::*;
use crate::engine::testing::{branching_names, least_room};

impl DomainSet {
    pub(crate) fn matches(&self, key: &str) -> bool {
        self.find(key).is_some()
    }

    pub(crate) fn source_of(&self, key: &str) -> Option<u32> {
        self.find(key).map(|found| found.source)
    }

    pub(crate) fn entries(&self) -> Vec<(bool, String, u32)> {
        let halves = self.maps().into_iter().zip([true, false]);
        let names = halves.flat_map(|(map, exact)| {
            let entries = map.into_iter().flat_map(NameMap::entries);
            entries.map(move |(name, source)| (exact, name, source))
        });
        let mut names: Vec<_> = names.collect();
        names.sort();
        names
    }

    fn add(&mut self, name: &str, source: u32, exact: bool) {
        let mut edits = SetEdits::default();
        for (exact, name, source) in self.entries() {
            edits.push(Edit::Add(source), &name, exact);
        }
        edits.push(Edit::Add(source), name, exact);
        *self = edits.build(usize::MAX).unwrap();
    }

    pub(crate) fn add_exact_src(&mut self, name: &str, source: u32) {
        self.add(name, source, true);
    }

    pub(crate) fn add_suffix_src(&mut self, name: &str, source: u32) {
        self.add(name, source, false);
    }

    pub(crate) fn add_exact(&mut self, name: &str) {
        self.add_exact_src(name, NO_SOURCE);
    }

    pub(crate) fn add_suffix(&mut self, name: &str) {
        self.add_suffix_src(name, NO_SOURCE);
    }
}

#[test]
fn a_set_of_domains_holds_each_with_all_below_it() {
    let names = [
        "Ads.Example.",
        "*.wild.example",
        "",
        ".",
        "ads.example",
        "test",
    ];
    let set = DomainSet::of_domains(names);
    assert_eq!(
        set.entries(),
        ["ads.example", "test", "wild.example"].map(|name| (false, name.to_string(), NO_SOURCE))
    );
    for (name, matches) in [
        ("ads.example", true),
        ("x.ads.example", true),
        ("bads.example", false),
        ("example", false),
        ("", false),
    ] {
        assert_eq!(set.matches(name), matches, "{name}");
    }
}

#[test]
fn a_set_without_names_takes_no_memory() {
    let none = DomainSet::of_domains([] as [&str; 0]);
    assert_eq!((none.len(), none.storage_bytes()), (0, 0));
    assert!(none.is_empty() && none.exact.is_none() && none.domains.is_none());
    let one = DomainSet::of_domains(["a.test"]);
    assert!(!one.is_empty() && one.exact.is_none());
    assert!(one.storage_bytes() > size_of::<Names>());
}

#[test]
fn an_exact_name_answers_before_the_domain_it_is_in() {
    let mut set = DomainSet::default();
    set.add_exact_src("www.example", 7);
    set.add_suffix_src("www.example", 8);
    set.add_suffix_src("example", 9);
    for (name, source) in [("www.example", 7), ("a.www.example", 8), ("b.example", 9)] {
        assert_eq!(set.source_of(name), Some(source), "{name}");
    }
}

#[test]
fn changes_reach_the_half_they_are_for() {
    let mut edits = SetEdits::default();
    edits.push(Edit::Add(1), "Exact.Example.", true);
    edits.push(Edit::Add(1), "", true);
    edits.push(Edit::Add(2), "domain.example", false);
    edits.push(Edit::Add(2), "both.example", false);
    let mut later = SetEdits::default();
    later.push(Edit::Add(3), "both.example", true);
    later.push(Edit::Remove, "domain.example", true);
    later.push(Edit::Remove, "both.example", false);
    edits.append(later);
    let set = edits.build(usize::MAX).unwrap();
    let names = [
        (false, "domain.example", 2),
        (true, "", 1),
        (true, "both.example", 3),
        (true, "exact.example", 1),
    ];
    assert_eq!(
        set.entries(),
        names.map(|(exact, name, source)| (exact, name.to_string(), source))
    );
}

#[test]
fn both_halves_share_the_room() {
    let lists = |exact: usize, domains: usize| {
        let mut all = SetEdits::default();
        for list in 0..exact.max(domains) {
            let mut edits = SetEdits::default();
            for name in branching_names(1 << 10) {
                if list < exact {
                    edits.push(Edit::Add(0), &name, true);
                }
                if list < domains {
                    edits.push(Edit::Add(0), &name, false);
                }
            }
            all.append(edits);
        }
        all
    };
    let least = |exact, domains| least_room(|room| lists(exact, domains).build(room).is_some());
    let set = lists(1, 1).build(usize::MAX).unwrap();
    let [exact, _] = set.maps().map(|map| map.unwrap().storage_bytes());
    assert_eq!(least(1, 1), exact + least(0, 1));

    assert_eq!(least(8, 4), least(8, 0) + lists(0, 4).held());
}

#[test]
fn the_root_is_no_domain_of_a_set() {
    let mut edits = SetEdits::default();
    edits.push(Edit::Add(0), ".", false);
    assert!(edits.build(usize::MAX).unwrap().is_empty());
}

#[test]
fn hits_are_counted_only_once_enabled() {
    let mut set = DomainSet::default();
    set.add_exact("only.example");
    set.add_suffix("blocked.example");
    let hit = |set: &DomainSet| {
        let found = set.find("x.blocked.example").unwrap();
        assert_eq!(found.rule, "blocked.example");
        found.hits.map(|hits| hits.fetch_add(1, Ordering::Relaxed))
    };
    assert_eq!(hit(&set), None);
    assert_eq!(set.hit_entries().count(), 0);
    let bytes = set.storage_bytes();
    set.enable_hits();
    assert_eq!(set.storage_bytes(), bytes + 2 * size_of::<AtomicU64>());
    assert_eq!((hit(&set), hit(&set)), (Some(0), Some(1)));
    let hits: Vec<_> = set.hit_entries().collect();
    assert_eq!(hits, [("blocked.example".to_string(), 2)]);
    let sources: Vec<_> = set.source_entries().collect();
    assert_eq!(sources, [(NO_SOURCE, 0), (NO_SOURCE, 2)]);
}
