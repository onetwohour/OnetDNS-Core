use super::*;
use onetdns_core::test_scratch::ScratchDir;
use onetdns_core::{ClientInfo, FilterEngine, Transport};
use onetdns_proto::{Name, RecordType};

#[test]
/// Needed to show which list blocked a name.
fn per_list_source_tracking() {
    let eng = build_from_named(
        &[
            ("listA".to_string(), "||ads.example.com^\n".to_string()),
            (
                "listB".to_string(),
                "||tracker.net^\n||beacon.io^\n".to_string(),
            ),
        ],
        "",
        BlockResponse::NxDomain,
    )
    .with_hit_tracking(true);

    for _ in 0..2 {
        eng.verdict(
            &Name::from_str("x.ads.example.com.").unwrap(),
            RecordType::A,
            &ClientInfo {
                source_ip: "127.0.0.1".parse().unwrap(),
                client_id: None,
                transport: Transport::Do53Udp,
                authenticated: false,
            },
        );
    }

    let stats = eng.source_stats();
    let stat = |name| {
        stats
            .iter()
            .find(|stat| stat.source.as_deref() == Some(name))
            .unwrap()
    };
    let a = stat("listA");
    assert_eq!(a.rules, 1);
    assert_eq!(a.hits, 2);
    let b = stat("listB");
    assert_eq!(b.rules, 2);
    assert_eq!(b.hits, 0);
}

#[test]
/// Extra rules outside any list have no source. Otherwise the query log would name the wrong
/// list.
fn subscription_rules_keep_their_list_as_source() {
    let dir = ScratchDir::new();
    let first = dir.join("first.list");
    std::fs::write(&first, "# cache header\n||first.example^\n").unwrap();
    let second = dir.join("second.list");
    std::fs::write(&second, "||second.example^\n").unwrap();
    let parts = load_parts_with_subscriptions(
        &[] as &[std::path::PathBuf],
        &[] as &[std::path::PathBuf],
        &[
            SubscriptionSource {
                name: "https://lists.example/first.txt",
                path: &first,
            },
            SubscriptionSource {
                name: "https://lists.example/second.txt",
                path: &second,
            },
        ],
        &["||inline.example^"],
        &[],
    )
    .unwrap();

    let source_name = |key: &str| {
        parts
            .block
            .source_of(key)
            .and_then(|id| parts.sources.get(id as usize))
            .cloned()
    };
    assert_eq!(
        source_name("deep.first.example").as_deref(),
        Some("https://lists.example/first.txt")
    );
    assert_eq!(
        source_name("second.example").as_deref(),
        Some("https://lists.example/second.txt")
    );
    assert_eq!(source_name("inline.example"), None);
}

#[test]
fn load_report_aggregates_applied_and_skipped() {
    let text = "\
# comment ignored
||good.example.com^
||typed.example.com^$dnstype=A
||unsup.example.com^$app=org.example
||stealthy.example.com^$stealth
/valid.*pat/
/unclosed
||rw.example.com^$dnsrewrite=1.2.3.4
$dnsrewrite=NXDOMAIN
";
    let eng = build_from_str(text, "", BlockResponse::NxDomain);
    let r = eng.load_report();
    assert_eq!(r.rules_total, 8, "비주석 규칙 8줄");
    assert_eq!(r.rules_skipped, 4);
    assert_eq!(r.rules_applied(), 4);
    assert_eq!(r.invalid_regex, 1, "닫는 슬래시 없는 정규식");
    assert_eq!(r.invalid_pattern, 1, "빈 도메인 dnsrewrite");
    assert_eq!(r.unsupported_modifier.get("app"), Some(&1));
    assert_eq!(r.unsupported_modifier.get("stealth"), Some(&1));

    let j = r.to_json();
    assert!(j.contains("\"rules_total\":8"));
    assert!(j.contains("\"rules_applied\":4"));
    assert!(j.contains("\"app\":1"));
}
