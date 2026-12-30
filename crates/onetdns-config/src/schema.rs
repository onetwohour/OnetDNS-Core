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
    for (i, key) in KEYS.iter().enumerate() {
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
#[path = "../tests/unit/schema.rs"]
mod tests;
