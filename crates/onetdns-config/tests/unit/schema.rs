use super::*;
use crate::schema::copy::FIELD_COPY;

#[test]
fn items_marks_exactly_the_arrays_that_take_integers() {
    use crate::Config;
    use onetdns_core::json::{parse, Json};
    let schema = parse(&schema_json()).unwrap();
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
    let schema = parse(&schema_json()).unwrap();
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
fn every_enum_value_has_a_label() {
    for key in KEYS {
        if let Kind::Enum(values) = key.kind() {
            for value in values {
                assert!(
                    enum_label_i18n(key.name, value).is_some(),
                    "{}={value} 에 표시 이름이 없습니다",
                    key.name
                );
            }
        }
    }
}

#[test]
fn localized_copy_covers_every_field_without_generic_fallbacks() {
    assert_eq!(FIELD_COPY.len(), KEYS.len());
    for key in KEYS {
        let copy = field_copy(key.name);
        for (language, label, description) in [
            ("ko", copy.label_ko, copy.description_ko),
            ("en", copy.label_en, copy.description_en),
            ("ja", copy.label_ja, copy.description_ja),
            ("zh", copy.label_zh, copy.description_zh),
        ] {
            assert!(
                !label.trim().is_empty(),
                "{} {language} label missing",
                key.name
            );
            assert!(
                description.trim().len() >= 8,
                "{} {language} description is too short",
                key.name
            );
        }
        assert!(
            !copy.description_ko.contains("관련 보안·성능 영향을 확인"),
            "{} still uses a generic Korean description",
            key.name
        );
        assert!(
            !copy
                .description_en
                .contains("Value, address, or path used by"),
            "{} still uses a generic English description",
            key.name
        );
    }
}

#[test]
fn schema_omits_removed_keys_and_lifecycle_metadata() {
    let json = schema_json();
    assert!(!json.contains("recursive_auto_fallback"));
    assert!(!json.contains("recursive_probe_interval_secs"));
    assert!(!json.contains("recursive_probe_max_backoff_secs"));
    assert!(!json.contains("\"deprecated\":"));
    assert!(!json.contains("\"effective\":"));
    assert!(!json.contains("\"ignored\":"));
}

#[test]
fn every_field_has_multilingual_human_description() {
    let json = schema_json();
    for key in KEYS {
        let copy = field_copy(key.name);
        let ko = copy.description_ko;
        let en = copy.description_en;
        let ja = copy.description_ja;
        let zh = copy.description_zh;
        assert!(!ko.trim().is_empty(), "{} 한국어 설명 누락", key.name);
        assert!(!en.trim().is_empty(), "{} 영어 설명 누락", key.name);
        assert!(!ja.trim().is_empty(), "{} 일본어 설명 누락", key.name);
        assert!(!zh.trim().is_empty(), "{} 중국어 설명 누락", key.name);
    }
    for lang in LANGUAGES {
        assert!(
            json.contains(&format!("\"{lang}\":")),
            "{lang} 표기가 JSON에 없습니다"
        );
    }
    assert!(json.contains("\"description_i18n\""));
    assert!(json.contains("\"label_i18n\""));
    assert!(json.contains("\"group_i18n\""));
    assert!(json.contains("\"enum_labels_i18n\""));
    assert!(!json.contains("closed-refuse(기본)"));
}
