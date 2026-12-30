use super::*;
use onetdns_core::test_scratch::ScratchDir;

#[test]
fn upstream_stats_persist_roundtrip() {
    let dir = ScratchDir::new();
    let path = dir.join(UPSTREAM_STATS_FILE);
    let reports = vec![onetdns_forward::UpstreamStatReport {
        label: "tls://dns.example".to_string(),
        key: "tls://dns.example 192.0.2.1:853".to_string(),
        queries: 42,
        ok: 40,
        fail: 2,
        ewma_ms: 12.3,
    }];
    save_upstream_stats(&path, &reports);
    let loaded = load_upstream_stats(&path);
    assert_eq!(loaded.len(), 1);
    assert_eq!(loaded[0].label, "tls://dns.example");
    assert_eq!(loaded[0].key, "tls://dns.example 192.0.2.1:853");
    assert_eq!(loaded[0].queries, 42);
    assert_eq!(loaded[0].ok, 40);
    assert_eq!(loaded[0].fail, 2);
    assert!((loaded[0].ewma_ms - 12.3).abs() < 0.05);

    assert!(load_upstream_stats(&dir.join("없는파일.json")).is_empty());
}

#[test]
/// What a later release adds and an earlier one lacks: a reader skips names it does not know
/// and reads missing ones as zero or empty, and refuses the whole file for a malformed value.
fn upstream_stats_read_names_they_do_not_know_and_misses() {
    let current = r#"{"reports":[{"label":"x","queries":3,"ok":2,"fail":1,"ewma_ms":4.5}]}"#;
    let read = |text: &str| match parse_upstream_stats(text) {
        Ok(reports) => reports
            .into_iter()
            .map(|r| (r.label, r.queries, r.ok, r.fail, r.ewma_ms))
            .collect::<Vec<_>>(),
        Err(error) => panic!("{text}: {error}"),
    };
    let full = vec![("x".to_string(), 3, 2, 1, 4.5)];
    assert_eq!(read(current), full);
    assert_eq!(
        read(&current.replace(r#"{"label""#, r#"{"new":[1],"label""#)),
        full
    );
    assert_eq!(
        read(&current.replace(r#"{"reports""#, r#"{"new":{},"reports""#)),
        full
    );
    assert_eq!(
        read(&current.replace(r#","ewma_ms":4.5"#, "")),
        [("x".to_string(), 3, 2, 1, 0.0)]
    );
    assert!(read("{}").is_empty());

    for malformed in [
        "[]".to_string(),
        current.replace(r#""queries":3"#, r#""queries":"3""#),
        current.replace(r#""queries":3"#, r#""queries":-3"#),
        current.replace("4.5", "-4.5"),
        current.replace(r#""label":"x""#, r#""label":1"#),
        current.replace("[{", "[1,{"),
        current
            .replace(r#""reports":["#, r#""reports":{"a":["#)
            .replace("}]}", "}]}}"),
    ] {
        assert!(parse_upstream_stats(&malformed).is_err(), "{malformed}");
    }
}
