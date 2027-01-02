use crate::Config;

fn read(line: &str) -> Result<Config, String> {
    Config::from_toml_str(line).map_err(|error| error.to_string())
}

#[test]
fn values_with_units_read_as_base_units() {
    let cfg = read(
        "querylog_retention_secs = \"90d\"\nquerylog_max_bytes = \"1 GiB\"\nmax_ttl = \"12h\"\nserve_expired_client_timeout_ms = \"2s\"\nlist_refresh_secs = 600\n",
    )
    .unwrap();
    assert_eq!(cfg.querylog_retention_secs, 90 * 86_400);
    assert_eq!(cfg.querylog_max_bytes, 1 << 30);
    assert_eq!(cfg.max_ttl, 12 * 3_600);
    assert_eq!(cfg.serve_expired_client_timeout_ms, 2_000);
    assert_eq!(
        cfg.list_refresh_secs, 600,
        "단위 없는 정수는 기본 단위로 읽어야 한다"
    );
}

#[test]
fn values_with_a_wrong_unit_are_refused() {
    for (line, expected) in [
        (
            "querylog_retention_secs = \"90x\"",
            "needs a whole number and one of s, m, h, d",
        ),
        ("querylog_retention_secs = \"d\"", "needs a whole number"),
        ("querylog_retention_secs = \"1.5h\"", "needs a whole number"),
        ("querylog_retention_secs = \"-1d\"", "needs a whole number"),
        ("querylog_retention_secs = \"90\"", "needs a whole number"),
        ("querylog_retention_secs = \"9/d\"", "needs a whole number"),
        ("querylog_retention_secs = \"9:d\"", "needs a whole number"),
        ("querylog_retention_secs = \"1GiB\"", "one of s, m, h, d"),
        ("querylog_max_bytes = \"1GB\"", "one of B, KiB, MiB, GiB"),
        (
            "querylog_retention_secs = \"99999999999999999999d\"",
            "is out of range",
        ),
        (
            "querylog_retention_secs = \"200000000000000d\"",
            "is out of range",
        ),
        ("max_ttl = \"50000d\"", "out of range"),
        ("edns_buffer_size = \"1KiB\"", "must be an integer"),
    ] {
        let error = read(line).expect_err(line);
        assert!(error.contains(expected), "{line}: {error}");
    }
}

#[test]
fn the_schema_lists_the_units_a_field_takes() {
    let text = crate::schema::Schema.to_string();
    let fields = onetdns_core::json::parse(&text).unwrap();
    let units = |key: &str| {
        let field = fields
            .as_array()
            .unwrap()
            .iter()
            .find(|field| field.get("key").and_then(|k| k.as_str()) == Some(key))
            .unwrap_or_else(|| panic!("{key} 가 스키마에 없다"));
        field.get("units").unwrap().to_string()
    };
    assert_eq!(
        units("querylog_retention_secs"),
        r#"[["s",1],["m",60],["h",3600],["d",86400]]"#
    );
    assert_eq!(
        units("querylog_max_bytes"),
        r#"[["B",1],["KiB",1024],["MiB",1048576],["GiB",1073741824]]"#
    );
    assert_eq!(
        units("edns_buffer_size"),
        "[]",
        "프로토콜 바이트 수는 단위를 바꾸지 않는다"
    );
}
