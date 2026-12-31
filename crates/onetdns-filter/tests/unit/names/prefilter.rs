use super::*;
use crate::names::NameMap;

#[test]
fn names_and_all_below_them_pass_and_few_others_do() {
    let mut names: Vec<String> = (0..PREFILTER_MIN_NAMES)
        .map(|n| format!("filler{n}.test"))
        .collect();
    names.extend(["ads.example.com", "tracker.test", "한글.example", "x"].map(str::to_owned));
    let map = NameMap::of(names.iter().map(|name| (name, 0)));
    let filter = &map.prefilter;
    assert_eq!(filter.storage_bytes(), Prefilter::bytes_for(names.len()));
    for name in &names {
        assert!(filter.may_contain(name.as_bytes()), "{name}");
        for below in [name.clone(), format!("a.b.{name}")] {
            assert!(filter.may_contain_suffix(below.as_bytes()), "{below}");
        }
    }
    let absent = (0..1000).map(|n| format!("absent{n}.other"));
    let passed = absent.filter(|name| {
        filter.may_contain(name.as_bytes()) || filter.may_contain_suffix(name.as_bytes())
    });
    let passed = passed.count();
    assert!(passed < 50, "{passed} of 1000 absent names passed");
}

#[test]
fn a_small_set_has_no_filter() {
    let filter = |names: usize| {
        let map = NameMap::of((0..names).map(|n| (format!("name{n}.test"), 0)));
        (map.prefilter.storage_bytes(), Prefilter::bytes_for(names))
    };
    assert_eq!(filter(PREFILTER_MIN_NAMES - 1), (0, 0));
    let bytes = PREFILTER_MIN_NAMES * PREFILTER_BITS_PER_NAME / 8;
    assert_eq!(filter(PREFILTER_MIN_NAMES), (bytes, bytes));
}

#[test]
fn a_set_too_small_for_a_filter_lets_every_name_through() {
    let filter = Prefilter::default();
    assert!(filter.may_contain(b"absent.test"));
    assert!(filter.may_contain_suffix(b"absent.test"));
}
