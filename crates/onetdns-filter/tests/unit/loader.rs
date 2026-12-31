use super::*;
use onetdns_core::test_scratch::ScratchDir;
use onetdns_core::{ClientInfo, FilterVerdict, Transport};
use onetdns_proto::{Name, RecordType};

#[test]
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
        let client = eng.client(ClientInfo {
            source_ip: "127.0.0.1".parse().unwrap(),
            client_id: None,
            transport: Transport::Do53Udp,
            authenticated: false,
        });
        let asked = Name::from_str("x.ads.example.com.").unwrap();
        client
            .verdict_with_rule(&asked, RecordType::A, &mut crate::NameKey::default())
            .count_hit();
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
fn zones_apply_in_order_with_files_before_subscriptions() {
    let dir = ScratchDir::new();
    let zone = |name: &str, target: &str| {
        let path = dir.join(name);
        std::fs::write(&path, format!("bad.example CNAME {target}\n")).unwrap();
        path
    };
    let files = [zone("file.rpz", "rpz-passthru.")];
    let [first, second] = [zone("first.rpz", "."), zone("second.rpz", "*.")];
    let feeds = [&first, &second].map(|path| Subscription {
        name: "zone",
        path,
        is_rpz: true,
    });
    let verdict = |rpz_files, subscriptions| {
        let sources = FilterSources {
            rpz_files,
            subscriptions,
            ..FilterSources::default()
        };
        let parts = load_parts(&sources, usize::MAX, None, &|| false).unwrap();
        testing::verdict(
            &BlockEngine::new(parts, BlockResponse::NxDomain),
            "bad.example",
        )
    };
    assert_eq!(verdict(&files, &feeds), FilterVerdict::Allow);
    let blocked = |response| FilterVerdict::Block(response);
    assert_eq!(verdict(&[], &feeds), blocked(BlockResponse::NxDomain));
    assert_eq!(verdict(&[], &feeds[1..]), blocked(BlockResponse::NoData));
}

#[test]
fn a_build_can_stop_before_each_file_and_before_the_zones_are_built() {
    let dir = ScratchDir::new();
    let zone = dir.join("zone.rpz");
    std::fs::write(&zone, "bad.example CNAME .\n").unwrap();
    let asked = |zones: usize| {
        let files = vec![zone.clone(); zones];
        let sources = FilterSources {
            rpz_files: &files,
            ..FilterSources::default()
        };
        let asked = std::cell::Cell::new(0);
        let stop = || {
            asked.set(asked.get() + 1);
            false
        };
        load_parts(&sources, usize::MAX, None, &stop).unwrap();
        asked.get()
    };
    assert_eq!([0, 1, 2].map(asked), [1, 2, 3]);
}

#[test]
fn a_zone_that_cannot_be_read_is_named_in_the_error() {
    let dir = ScratchDir::new();
    let missing = dir.join("missing.rpz");
    let sources = FilterSources {
        subscriptions: &[Subscription {
            name: "zone",
            path: &missing,
            is_rpz: true,
        }],
        ..FilterSources::default()
    };
    let error = load_parts(&sources, usize::MAX, None, &|| false).unwrap_err();
    let place = format!(
        "Could not read subscription RPZ cache '{}': ",
        missing.display()
    );
    assert!(
        error.error.to_string().starts_with(&place),
        "{}",
        error.error
    );
}

#[test]
fn subscription_rules_keep_their_list_as_source() {
    let dir = ScratchDir::new();
    let first = dir.join("first.list");
    std::fs::write(&first, "# cache header\n||first.example^\n").unwrap();
    let second = dir.join("second.list");
    std::fs::write(&second, "||second.example^\n").unwrap();
    let subscription = |name, path| Subscription {
        name,
        path,
        is_rpz: false,
    };
    let sources = FilterSources {
        subscriptions: &[
            subscription("https://lists.example/first.txt", &first),
            subscription("https://lists.example/second.txt", &second),
        ],
        block_rules: &["||inline.example^"],
        ..FilterSources::default()
    };
    let parts = load_parts(&sources, usize::MAX, None, &|| false).unwrap();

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
