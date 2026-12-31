use super::*;
use onetdns_proto::Name;

#[test]
fn only_a_search_host_itself_has_a_safe_target() {
    for (asked, target) in [
        ("WWW.Bing.com", Some("strict.bing.com")),
        ("bing.com", Some("strict.bing.com")),
        ("img.www.bing.com", None),
        (r"www\.bing.com", None),
        ("com", None),
        (".", None),
    ] {
        assert_eq!(
            safe_target(&Name::from_str(asked).unwrap()),
            target,
            "{asked}"
        );
    }
}
