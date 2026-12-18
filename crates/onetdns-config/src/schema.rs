//! The schema the dashboard builds its settings editor from: each key in `KEYS` with its copy
//! in four languages.

mod copy;

use crate::key::{Key, Kind};
use crate::KEYS;
use copy::{enum_label_i18n, field_copy, group_i18n, LANGUAGES};

/// Token lists are replaced through their own screen, never edited as text.
fn field_editable(key: &Key) -> bool {
    let kind = key.kind();
    kind != Kind::Table && !(key.secret() && kind == Kind::Strings)
}

/// Unset means no value for these fields, so clearing the input removes the key instead of
/// saving an empty string; an empty host or path would make the whole config invalid. A string
/// field with a default is not marked, since an empty string is a value there.
fn field_nullable(defaults: &onetdns_core::json::Json, key: &str) -> bool {
    matches!(defaults.get(key), Some(onetdns_core::json::Json::Null))
}

fn field_unit(key: &Key) -> &'static str {
    if key.kind() != Kind::Int {
        return "";
    }
    match key.meta {
        "size" => "bytes",
        "seconds" | "ms" | "bytes" | "entries" | "hits" | "hops" | "threads" | "qps" | "%" => {
            key.meta
        }
        _ => "",
    }
}

/// `[["s",1],["m",60],...]`: the suffixes the value can be written with and their sizes.
fn field_units(key: &Key) -> String {
    let units: Vec<String> = crate::units::units(key.meta)
        .iter()
        .map(|(name, factor)| format!("[{},{factor}]", onetdns_core::json::escape(name)))
        .collect();
    format!("[{}]", units.join(","))
}

fn i18n_object(values: [&str; 4]) -> String {
    use onetdns_core::json;
    let pairs: Vec<String> = LANGUAGES
        .iter()
        .zip(values)
        .map(|(lang, value)| format!("\"{lang}\":{}", json::escape(value)))
        .collect();
    format!("{{{}}}", pairs.join(","))
}

pub fn schema_json() -> String {
    use onetdns_core::json;
    let defaults = json::parse(&crate::Config::default().effective_json())
        .expect("the default configuration serializes to valid JSON");
    let mut out = String::from("[");
    for (i, key) in KEYS.iter().filter(|key| key.offered()).enumerate() {
        if i > 0 {
            out.push(',');
        }
        let copy = field_copy(key.name);
        let kind = key.kind();
        let values: &[&str] = match kind {
            Kind::Enum(values) => values,
            _ => &[],
        };
        let meta = if values.is_empty() {
            key.meta.to_string()
        } else {
            values.join("|")
        };
        let enum_values: Vec<String> = values.iter().map(|value| json::escape(value)).collect();
        let mut enum_labels: [Vec<String>; 4] = Default::default();
        for value in values {
            let labels = enum_label_i18n(key.name, value).unwrap_or_else(|| {
                panic!("enum value {}={} has no localized label", key.name, value)
            });
            for (column, label) in enum_labels.iter_mut().zip(labels) {
                column.push(format!("{}:{}", json::escape(value), json::escape(label)));
            }
        }
        let enum_i18n: Vec<String> = LANGUAGES
            .iter()
            .zip(&enum_labels)
            .map(|(lang, column)| format!("\"{lang}\":{{{}}}", column.join(",")))
            .collect();
        out.push_str(&format!(
            "{{\"key\":{},\"kind\":{},\"group\":{},\"label\":{},\"meta\":{},\"unit\":{},\"units\":{},\"items\":{},\"sensitive\":{},\"write_only\":{},\"editable\":{},\"nullable\":{},\"enum_values\":[{}],\"enum_labels_i18n\":{{{}}},\"group_i18n\":{},\"label_i18n\":{},\"description_i18n\":{}}}",
            json::escape(key.name),
            json::escape(kind.name()),
            json::escape(key.group),
            json::escape(copy.label_en),
            json::escape(&meta),
            json::escape(field_unit(key)),
            field_units(key),
            json::escape(if kind == Kind::Ints { "int" } else { "" }),
            key.sensitive(),
            key.secret(),
            field_editable(key),
            field_nullable(&defaults, key.name),
            enum_values.join(","),
            enum_i18n.join(","),
            i18n_object(group_i18n(key.group)),
            i18n_object([copy.label_ko, copy.label_en, copy.label_ja, copy.label_zh]),
            i18n_object([
                copy.description_ko,
                copy.description_en,
                copy.description_ja,
                copy.description_zh
            ]),
        ));
    }
    out.push(']');
    out
}

#[cfg(test)]
mod tests {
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
        let offered: Vec<_> = KEYS.iter().filter(|key| key.offered()).collect();
        assert_eq!(FIELD_COPY.len(), offered.len());
        for key in offered {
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
    fn a_replaced_key_reads_but_is_not_offered() {
        let replaced: Vec<_> = KEYS.iter().filter(|key| !key.offered()).collect();
        assert!(!replaced.is_empty());
        let json = schema_json();
        for key in replaced {
            assert!(
                KEYS.iter()
                    .any(|other| other.offered() && other.name == key.replaced_by),
                "{} 를 대신하는 키가 대시보드에 없습니다",
                key.name
            );
            assert!(
                !json.contains(&format!("\"key\":\"{}\"", key.name)),
                "{} 가 대시보드에 보입니다",
                key.name
            );
        }
    }

    #[test]
    fn every_field_has_multilingual_human_description() {
        let json = schema_json();
        for key in KEYS.iter().filter(|key| key.offered()) {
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
}
