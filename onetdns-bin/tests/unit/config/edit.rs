use super::*;
use onetdns_config::Config;

#[test]
fn token_ids_are_stable_without_exposing_token_contents() {
    let first = token_id("secret-token-value");
    let same = token_id("secret-token-value");
    let other = token_id("different-token-value");
    assert_eq!(first, same);
    assert_ne!(first, other);
    assert!(first.starts_with("token-"));
    assert!(!first.contains("secret"));
}

#[test]
fn removing_an_unknown_token_id_fails_without_touching_the_config() {
    let admin = "a".repeat(24);
    let ro = "b".repeat(24);
    let text =
        format!("control_admin_tokens = [\"{admin}\"]\ncontrol_readonly_tokens = [\"{ro}\"]\n");

    assert!(remove_token_by_id(&text, "token-없는-지문").is_err());

    let (out, removed) = remove_token_by_id(&text, &token_id(&ro)).unwrap();
    assert_eq!(removed, 1);
    assert!(out.contains(&admin));
    assert!(!out.contains(&ro));
}

#[test]
fn config_patch_rejects_redacted_or_destructive_secret_placeholders() {
    use onetdns_core::json::Json;
    for pair in [
        (
            "zones_postgres",
            Json::Str("postgres://dns:***@localhost/zones".into()),
        ),
        (
            "zones_mysql",
            Json::Str("mysql://dns:<redacted>@localhost/zones".into()),
        ),
        ("cluster_raft_secret", Json::Str(String::new())),
        ("control_admin_tokens", Json::Arr(Vec::new())),
    ] {
        assert!(validate_config_patch_values(&[(pair.0.to_string(), pair.1)]).is_err());
    }
    assert!(validate_config_patch_values(&[(
        "zones_postgres".to_string(),
        Json::Str("postgres://dns:new-secret@localhost/zones".into()),
    )])
    .is_ok());
}

#[test]
fn rewriting_an_array_keeps_the_rest_of_the_file() {
    let set = |text: &str, urls: &[&str]| {
        let out = rewrite_config_string_array(text, "blocklist_urls", urls).unwrap();
        Config::from_toml_str(&out).unwrap();
        out
    };
    assert_eq!(
        set(
            "# my config\nblocklist_urls = [\n  \"https://old/a\",\n  \"https://old/b\"\n]\nupstreams = [\"1.1.1.1\"]\n\n[[clients]]\nname = \"kid\"\n",
            &["https://new/a", "https://new/b"]
        ),
        "# my config\nblocklist_urls = [\"https://new/a\", \"https://new/b\"]\nupstreams = [\"1.1.1.1\"]\n\n[[clients]]\nname = \"kid\"\n"
    );
    assert_eq!(
        set(
            "cache_size = 4096\n\n[[clients]]\nname = \"x\"\n",
            &["https://x/y"]
        ),
        "cache_size = 4096\n\nblocklist_urls = [\"https://x/y\"]\n[[clients]]\nname = \"x\"\n",
        "테이블 앞에 적어야 최상위 키로 읽힙니다"
    );
}

#[test]
fn removing_a_key_leaves_the_rest_alone() {
    let text = "listen = [\"0.0.0.0:53\"]
    control_listen = \"127.0.0.1:8553\"
    querylog = true

    [[users]]
    name = \"admin\"
    ";
    let out = remove_config_key(text, "control_listen").unwrap();
    assert!(!out.contains("control_listen"), "지운 항목이 남았습니다");
    assert!(out.contains("listen = "), "다른 항목이 함께 지워졌습니다");
    assert!(out.contains("querylog = true"));
    assert!(out.contains("[[users]]"), "테이블이 함께 지워졌습니다");

    // Removing an absent key is not a failure.
    let same = remove_config_key(&out, "control_listen").unwrap();
    assert_eq!(same, out);

    // The same name inside a table is left alone.
    let nested = "[[zones]]
    name = \"a\"
    ";
    assert_eq!(remove_config_key(nested, "name").unwrap(), nested);
}

#[test]
/// A line added or removed takes its own indentation along, so the lines around it keep theirs;
/// a replaced line keeps its place.
fn edits_leave_the_indentation_of_other_lines() {
    let text = "a = 1\n  b = 2\n  [x]\n  c = 3\n";
    let removed = remove_config_key(text, "b").unwrap();
    assert_eq!(removed, "a = 1\n  [x]\n  c = 3\n");
    let added = rewrite_config_kv(text, "d", "4").unwrap();
    assert_eq!(added, "a = 1\n  b = 2\nd = 4\n  [x]\n  c = 3\n");
    let replaced = rewrite_config_kv(text, "b", "5").unwrap();
    assert_eq!(replaced, "a = 1\n  b = 5\n  [x]\n  c = 3\n");
    let without_table = edit_config_keys(text, &[("x", None)]).unwrap();
    assert_eq!(without_table, "a = 1\n  b = 2\n");
    let client = "[[clients]]\n  name = \"a\"\n  disable_filtering = true\n  ids = []\n";
    let enabled = update_client_disable(client, "a", false).unwrap();
    assert_eq!(enabled, "[[clients]]\n  name = \"a\"\n  ids = []\n");
    assert_eq!(
        remove_config_key("\u{feff}  b = 2\n", "b").unwrap(),
        "\u{feff}"
    );
}

#[test]
fn deleting_a_key_skips_value_checks() {
    use onetdns_core::json::Json;
    let pairs = vec![("control_token".to_string(), Json::Null)];
    assert!(
        validate_config_patch_values(&pairs).is_ok(),
        "지우기는 넣기 규칙에 걸리면 안 됩니다"
    );
    let typo = vec![("contrl_token".to_string(), Json::Null)];
    assert!(
        validate_config_patch_values(&typo).is_err(),
        "없는 설정 이름을 지우는 요청을 받아들였습니다"
    );
}

#[test]
fn rewrite_config_kv_handles_bracket_in_string() {
    let text = "blocklist_urls = [\n  \"https://x/a]b.txt\",  # note ] here\n  \"https://x/c.txt\",\n]\nupstreams = [\"1.1.1.1\"]\n";
    let out = rewrite_config_kv(text, "blocklist_urls", "[\"https://new.txt\"]").unwrap();
    assert!(out.contains("blocklist_urls = [\"https://new.txt\"]"));
    assert!(!out.contains("a]b.txt"), "기존 배열 완전 제거");
    assert!(!out.contains("c.txt"));
    assert!(out.contains("upstreams = [\"1.1.1.1\"]"), "다른 키 보존");
}

#[test]
fn only_setting_names_are_written() {
    for key in ["cache_size = 1\nlisten", "cache size", ""] {
        assert!(rewrite_config_kv("", key, "1").is_err(), "{key:?}");
    }
    let out = rewrite_config_kv("", "cache_size", "1").unwrap();
    assert!(out.contains("cache_size = 1\n"), "{out:?}");
}

#[test]
fn many_keys_edit_in_one_pass_as_one_at_a_time() {
    let text = "# top\ncache_size = 1\nmin_ttl = 5\n\n[upstream_groups]\nname = \"a\"\n\n# clients\n[[clients]]\nname = \"x\"\n";
    let edits = [
        ("cache_size", Some("2".to_string())),
        ("min_ttl", None),
        ("max_ttl", Some("60".to_string())),
        ("clients", Some("[]".to_string())),
        ("absent", None),
    ];
    let together = edit_config_keys(text, &edits).unwrap();
    assert_eq!(
        together,
        "# top\ncache_size = 2\n\nmax_ttl = 60\nclients = []\n[upstream_groups]\nname = \"a\"\n\n# clients\n"
    );
    let mut one_by_one = text.to_string();
    for edit in &edits {
        one_by_one = edit_config_keys(&one_by_one, std::slice::from_ref(edit)).unwrap();
    }
    assert_eq!(together, one_by_one);

    let set_then_removed = [("min_ttl", Some("1".to_string())), ("min_ttl", None)];
    let removed_then_set = [("min_ttl", None), ("min_ttl", Some("1".to_string()))];
    assert!(!edit_config_keys(text, &set_then_removed)
        .unwrap()
        .contains("min_ttl"));
    let set = edit_config_keys(text, &removed_then_set).unwrap();
    assert_eq!(
        set.matches("min_ttl").count(),
        1,
        "나중 편집이 이겨야 합니다: {set}"
    );
    assert!(set.contains("min_ttl = 1\n"), "{set}");
}

#[test]
fn merge_config_snippet_preserves_unrelated_keys_and_comments() {
    let cur = "# 헤더 주석\ncontrol_token = \"0123456789abcdef01234567\"\ncache_size = 8192\nupstreams = [\"1.1.1.1\", \"1.0.0.1\"]\n";
    let out = merge_config_snippet(
        cur,
        "list_refresh_secs = 3600\nupstream_strategy = \"round_robin\"\n",
    )
    .unwrap();
    assert!(
        out.contains("control_token = \"0123456789abcdef01234567\""),
        "토큰 보존: {out}"
    );
    assert!(out.contains("# 헤더 주석"));
    assert!(out.contains("cache_size = 8192"));
    assert!(out.contains("upstreams = [\"1.1.1.1\", \"1.0.0.1\"]"));
    assert!(out.contains("list_refresh_secs = 3600"));
    assert!(out.contains("upstream_strategy = \"round_robin\""));
    Config::from_toml_str(&out).unwrap();
}

#[test]
fn merge_config_snippet_replaces_existing_and_multiline_arrays() {
    let cur = "cache_size = 1024\nblocklist_urls = [\n  \"https://a.txt\",\n  \"https://b.txt\",\n]\nmin_ttl = 5\n";
    let out = merge_config_snippet(
        cur,
        "blocklist_urls = [\n  \"https://c.txt\",\n]\ncache_size = 2048\n",
    )
    .unwrap();
    assert!(out.contains("cache_size = 2048"));
    assert!(!out.contains("cache_size = 1024"));
    assert!(out.contains("https://c.txt"));
    assert!(!out.contains("a.txt"), "기존 배열 완전 교체: {out}");
    assert!(out.contains("min_ttl = 5"));
    Config::from_toml_str(&out).unwrap();
}

#[test]
fn merge_config_snippet_replaces_table_blocks_by_root() {
    let cur =
        "cache_size = 8192\n[[clients]]\nname = \"old\"\nids = [\"10.0.0.1\"]\nupstreams = [\"9.9.9.9\"]\n";
    let out = merge_config_snippet(
        cur,
        "[[clients]]\nname = \"new\"\nids = [\"10.0.0.2\"]\nupstreams = [\"8.8.8.8\"]\n",
    )
    .unwrap();
    assert!(out.contains("cache_size = 8192"));
    assert!(out.contains("10.0.0.2"));
    assert!(!out.contains("10.0.0.1"), "기존 블록 전부 교체: {out}");
    Config::from_toml_str(&out).unwrap();
}

#[test]
/// Tables replace the key's inline value too, and a header names one key, dots and all.
fn snippet_tables_replace_their_key_and_only_it() {
    let inline =
        "clients = [{ name = \"old\", ids = [\"10.0.0.1\"], upstreams = [\"9.9.9.9\"] }]\n";
    let out = merge_config_snippet(
        inline,
        "[[clients]]\nname = \"new\"\nids = [\"10.0.0.2\"]\nupstreams = [\"8.8.8.8\"]\n",
    )
    .unwrap();
    let clients = Config::from_toml_str(&out).unwrap().clients;
    assert_eq!(clients.len(), 1, "인라인 배열을 남겼습니다: {out}");

    let dotted = "[a]\nk = 1\n\n[\"a.b\"]\nk = 2\n";
    let out = merge_config_snippet(dotted, "[a]\nk = 3\n").unwrap();
    assert!(
        out.contains("[\"a.b\"]\nk = 2\n")
            && out.contains("[a]\nk = 3\n")
            && !out.contains("k = 1"),
        "다른 표까지 바꿨습니다: {out}"
    );
}

#[test]
fn a_snippet_merges_as_its_keys_set_one_at_a_time() {
    let current = "a = 1\n\n[x]\nk = 1\n\n# y\n[y]\nm = 2\n";
    let merged = merge_config_snippet(current, "x = 5\nb = 2\na = 3\n").unwrap();
    let mut set = current.to_string();
    for (key, value) in [("x", "5"), ("b", "2"), ("a", "3")] {
        set = rewrite_config_kv(&set, key, value).unwrap();
    }
    assert_eq!(merged, set);
}

#[test]
/// A key goes back to the form it had, a value in its old line or tables, and the keys
/// around it keep what they hold now.
fn copied_keys_come_back_as_they_were() {
    let source = "cache_size = 1024\n# 주석\nmin_ttl = 5\n[[clients]]\nname = \"old\"\nids = [\"10.0.0.1\"]\nupstreams = [\"9.9.9.9\"]\n";
    let text = "cache_size = 2048\nmin_ttl = 7\nclients = []\n";

    let value = copy_config_keys(text, source, &["min_ttl"]).unwrap();
    assert_eq!(value, "cache_size = 2048\nmin_ttl = 5\nclients = []\n");

    let tables = copy_config_keys(text, source, &["clients"]).unwrap();
    let config = Config::from_toml_str(&tables).unwrap();
    assert_eq!(
        config.clients.len(),
        1,
        "블록을 되돌리지 않았습니다: {tables}"
    );
    assert!(!tables.contains("clients = []"), "{tables}");
    assert!(tables.contains("cache_size = 2048") && tables.contains("min_ttl = 7"));

    let back = copy_config_keys(&tables, text, &["clients"]).unwrap();
    assert_eq!(Config::from_toml_str(&back).unwrap().clients.len(), 0);
    assert!(!back.contains("[[clients]]"), "{back}");

    let gone = copy_config_keys(text, source, &["upstreams"]).unwrap();
    assert_eq!(gone, text, "어느 쪽에도 없는 키가 글을 바꿨습니다");
    let inline = copy_config_keys(source, text, &["clients"]).unwrap();
    assert!(inline.contains("# 주석") && inline.contains("clients = []"));
    assert!(!inline.contains("[[clients]]"), "{inline}");

    let together = copy_config_keys(text, source, &["min_ttl", "clients", "upstreams"]);
    let one_by_one = copy_config_keys(&value, source, &["clients"]).unwrap();
    assert_eq!(together.unwrap(), one_by_one);
}

#[test]
fn merge_config_snippet_empty_or_comment_only_keeps_current() {
    let cur = "cache_size = 8192\n";
    assert_eq!(merge_config_snippet(cur, "").unwrap(), cur);
    assert_eq!(merge_config_snippet(cur, "# 주석뿐\n\n").unwrap(), cur);
}

#[test]
fn upstream_key_classifies() {
    assert_eq!(upstream_key("1.1.1.1"), "upstreams");
    assert_eq!(upstream_key("tls://1.1.1.1#cf"), "upstream_urls");
    assert_eq!(upstream_key("https://8.8.8.8/dns-query"), "upstream_urls");
}

#[test]
/// The dashboard edits table keys only through snippets; without this, the last NOTIFY target
/// or secondary zone could not be removed.
fn empty_array_replaces_the_last_table_entry() {
    let current = "listen = [\"127.0.0.1:5300\"]\n\n[[notify]]\naddress = \"192.0.2.9:53\"\n";
    let merged = merge_config_snippet(current, "notify = []\n").unwrap();
    assert!(
        Config::from_toml_str(&merged).unwrap().notify.is_empty(),
        "{merged}"
    );
    let set = rewrite_config_kv(current, "notify", "[]").unwrap();
    assert!(
        Config::from_toml_str(&set).unwrap().notify.is_empty(),
        "{set}"
    );
    let removed = remove_config_key(current, "notify").unwrap();
    assert!(
        Config::from_toml_str(&removed).unwrap().notify.is_empty(),
        "{removed}"
    );
    assert!(merged.contains("listen"), "{merged}");
}

#[test]
/// An integer that JSON rounds is refused, not saved rounded.
fn json_numbers_are_written_only_when_exact() {
    let literal = |text: &str| json_to_toml_literal(&onetdns_core::json::parse(text).unwrap());
    assert!(
        literal("9007199254740993").is_err(),
        "반올림된 정수를 저장했습니다"
    );
    assert!(literal("[1, -9007199254740993]").is_err());
    assert_eq!(literal("9007199254740991").unwrap(), "9007199254740991");
    assert_eq!(literal("-3").unwrap(), "-3");
    assert_eq!(literal("0.5").unwrap(), "0.5");
}

#[test]
fn toml_quote_escapes_control_characters() {
    assert_eq!(toml_quote("a\n\tb\u{7f}"), "\"a\\n\\tb\\u007F\"");
    assert_eq!(
        toml_string_array(&["a\nb".to_string(), "c\"d".to_string()]),
        "[\"a\\nb\", \"c\\\"d\"]"
    );
}
