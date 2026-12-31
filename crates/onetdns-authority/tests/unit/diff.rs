use super::*;
use crate::parse_zone;
use onetdns_proto::Name;

fn zone(serial: u32, body: &str) -> Zone {
    let text = format!(
        "$ORIGIN diff.test.\n@ 300 IN SOA ns admin {serial} 300 60 3600 60\n@ 300 IN NS ns\n{body}"
    );
    parse_zone(&text, "diff.test").unwrap()
}

fn lines(records: &[WireRecord]) -> Vec<String> {
    let line = |record: &WireRecord| {
        let owner = Name::from_uncompressed_wire(record.owner).unwrap();
        let (ttl, rtype) = (record.ttl, record.rtype.text());
        format!("{owner} {ttl} IN {rtype} {}", crate::rdata_text(record))
    };
    records.iter().map(line).collect()
}

#[test]
fn changes_holds_what_either_version_lacks() {
    let old = zone(
        1,
        "ns 60 IN A 192.0.2.1\nns 60 IN AAAA 2001:db8::1\ngone 60 IN A 192.0.2.2\nset 60 IN A 192.0.2.3\nset 60 IN A 192.0.2.4\nttl 60 IN TXT \"x\"\nsix 60 IN AAAA 2001:db8::6\n",
    );
    let new = zone(
        2,
        "ns 60 IN A 192.0.2.1\nns 60 IN AAAA 2001:db8::1\nset 60 IN A 192.0.2.4\nset 60 IN A 192.0.2.5\nset 60 IN TXT \"new\"\nttl 90 IN TXT \"x\"\nsix 60 IN AAAA 2001:db8::7\nzz 60 IN MX 10 ns\n",
    );
    let [deleted, added] = old.changes(&new).map(|records| lines(&records));
    assert_eq!(
        deleted,
        [
            "gone.diff.test. 60 IN A 192.0.2.2",
            "set.diff.test. 60 IN A 192.0.2.3",
            "six.diff.test. 60 IN AAAA 2001:db8::6",
            "ttl.diff.test. 60 IN TXT \"x\"",
        ]
    );
    assert_eq!(
        added,
        [
            "set.diff.test. 60 IN A 192.0.2.5",
            "set.diff.test. 60 IN TXT \"new\"",
            "six.diff.test. 60 IN AAAA 2001:db8::7",
            "ttl.diff.test. 90 IN TXT \"x\"",
            "zz.diff.test. 60 IN MX 10 ns.diff.test.",
        ]
    );
}

#[test]
fn a_name_that_only_changed_case_is_no_change() {
    let old = zone(1, "Mail 60 IN MX 10 Host\nmail 60 IN MX 20 other\n");
    let new = zone(2, "mail 60 IN MX 20 OTHER\nmail 60 IN MX 10 host\n");
    assert_eq!(old.changes(&new), [vec![], vec![]]);
    assert!(old.same_records(&new, |rtype| rtype != RecordType::SOA));
    assert!(!old.same_records(&new, |_| true), "SOA 일련번호가 다릅니다");
}
