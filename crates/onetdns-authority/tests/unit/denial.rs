use onetdns_proto::RecordType;

use crate::parse::parse_zone;
use crate::testing::n;

#[test]
fn a_name_is_denied_by_the_record_before_it_around_the_chain() {
    let zone = parse_zone(
        "$ORIGIN nsec.test.\n@ 60 SOA ns h 1 60 60 60 60\n@ 60 NS ns\nb 60 A 192.0.2.1\nb 60 AAAA 2001:db8::1\nb 60 NSEC d A AAAA NSEC\nd 60 A 192.0.2.2\nd 60 NSEC b A NSEC\n",
        "nsec.test",
    )
    .unwrap();
    let owner = |record: Option<&onetdns_proto::Record>| record.map(|it| it.name.to_ascii_lower());
    let nsec = RecordType::NSEC;
    for (name, before) in [("a", "d"), ("b", "d"), ("c", "b"), ("d", "b"), ("e", "d")] {
        let found = zone.preceding_denial_record(nsec, &n(&format!("{name}.nsec.test")));
        assert_eq!(owner(found), Some(format!("{before}.nsec.test")), "{name}");
    }
    let exact = |name: &str| owner(zone.exact_denial_record(nsec, &n(name)));
    assert_eq!(exact("d.nsec.test").as_deref(), Some("d.nsec.test"));
    assert_eq!(exact("c.nsec.test"), None);
    assert_eq!(
        owner(zone.first_denial_record(nsec)).as_deref(),
        Some("b.nsec.test")
    );
    assert!(!zone.has_denial_records(RecordType::NSEC3));
}
