use super::*;

#[test]
fn items_marks_exactly_the_arrays_that_take_integers() {
    use crate::Config;
    use onetdns_core::json::{parse, Json};
    let text = Schema.to_string();
    let schema = parse(&text).unwrap();
    for field in schema.as_array().unwrap() {
        if field.get("kind").and_then(Json::as_str) != Some("array") {
            continue;
        }
        let key = field.get("key").and_then(Json::as_str).unwrap();
        let marked = field.get("items").and_then(Json::as_str) == Some("int");
        let takes_numbers = Config::from_toml_str(&format!("{key} = [53]\n")).is_ok();
        assert_eq!(marked, takes_numbers, "{key}");
        if marked {
            assert!(
                Config::from_toml_str(&format!("{key} = [\"53\"]\n")).is_err(),
                "{key}"
            );
        }
    }
}

#[test]
fn nullable_marks_only_settings_without_a_default() {
    use onetdns_core::json::{parse, Json};
    let text = Schema.to_string();
    let schema = parse(&text).unwrap();
    let nullable = |key: &str| {
        schema
            .as_array()
            .unwrap()
            .iter()
            .find(|field| field.get("key").and_then(Json::as_str) == Some(key))
            .and_then(|field| field.get("nullable"))
            .and_then(Json::as_bool)
    };
    for key in [
        "cachedb_redis_host",
        "cachedb_redis_username",
        "cachedb_redis_tls_ca",
        "tls_cert",
        "dhcp_router",
    ] {
        assert_eq!(nullable(key), Some(true), "{key}");
    }
    for key in [
        "dhcp_local_domain",
        "doh_path",
        "ddr_name",
        "cachedb_redis_port",
        "dnssec",
    ] {
        assert_eq!(nullable(key), Some(false), "{key}");
    }
}

#[test]
fn the_unit_column_carries_only_units() {
    const UNITS: &[&str] = &[
        "", "seconds", "ms", "bytes", "entries", "hits", "threads", "qps", "%",
    ];
    for key in KEYS {
        assert!(UNITS.contains(&field_unit(key)), "{}", key.name);
    }
}

#[test]
fn schema_omits_removed_keys_and_lifecycle_metadata() {
    let json = Schema.to_string();
    assert!(!json.contains("recursive_auto_fallback"));
    assert!(!json.contains("recursive_probe_interval_secs"));
    assert!(!json.contains("recursive_probe_max_backoff_secs"));
    assert!(!json.contains("\"deprecated\":"));
    assert!(!json.contains("\"effective\":"));
    assert!(!json.contains("\"ignored\":"));
}

#[test]
fn every_text_is_published_in_every_language() {
    let text = Schema.to_string();
    let schema = onetdns_core::json::parse(&text).unwrap();
    let fields = schema.as_array().unwrap();
    assert_eq!(fields.len(), KEYS.len());
    for (field, key) in fields.iter().zip(KEYS) {
        for column in [
            "group_i18n",
            "label_i18n",
            "description_i18n",
            "enum_labels_i18n",
        ] {
            let texts = field.get(column).unwrap();
            for language in LANGUAGES {
                let text = texts.get(language);
                assert!(text.is_some(), "{} {column} {language}", key.name);
            }
        }
    }
}
