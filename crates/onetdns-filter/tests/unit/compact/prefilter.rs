use super::*;
use crate::compact::testing::compact;

#[test]
/// The prefilter may let an absent name through but must never stop a present one, at any
/// label boundary.
fn prefilter_passes_every_entry_and_its_subdomains() {
    let fillers: Vec<String> = (0..PREFILTER_MIN_NAMES)
        .map(|n| format!("filler{n}.test"))
        .collect();
    let mut entries = vec![
        ("ads.example.com", 1),
        ("tracker.test", 2),
        ("한글.example", 3),
        ("x", 4),
    ];
    entries.extend(fillers.iter().map(|name| (name.as_str(), 5)));
    let map = compact(&entries);
    assert!(
        !map.prefilter.blocks.is_empty(),
        "사전 필터가 붙지 않았습니다"
    );
    for (query, expected) in [
        ("ads.example.com", Some("ads.example.com")),
        ("deep.ads.example.com", Some("ads.example.com")),
        ("a.b.tracker.test", Some("tracker.test")),
        ("사이트.한글.example", Some("한글.example")),
        ("y.x", Some("x")),
        ("example.com", None),
        ("bads.example.com", None),
    ] {
        assert_eq!(
            map.lookup_suffix(query).map(|found| found.key),
            expected,
            "{query}"
        );
    }
    assert!(map.lookup_exact("tracker.test").is_some());
    assert!(map.lookup_exact("deep.tracker.test").is_none());

    let rejected = (0..1000)
        .filter(|n| {
            !map.prefilter
                .may_contain(format!("absent{n}.test").as_bytes())
        })
        .count();
    assert!(
        rejected > 900,
        "rejected only {rejected} of 1000 absent names"
    );
}
