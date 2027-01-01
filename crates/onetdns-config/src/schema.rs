mod copy;

use std::fmt::{self, Display, Formatter};

use onetdns_core::json::{self, array, escape, object, strings, Json};

use crate::keys::Key;
use crate::value::Kind;
use crate::KEYS;
use copy::{enum_labels, field_copy, group_i18n, LANGUAGES};

fn field_editable(key: &Key) -> bool {
    let kind = key.kind();
    kind != Kind::Table && !(key.secret() && kind == Kind::Strings)
}

fn field_nullable(defaults: &Json, key: &str) -> bool {
    matches!(defaults.get(key), Some(Json::Null))
}

fn field_unit(key: &Key) -> &'static str {
    if key.kind() != Kind::Int {
        return "";
    }
    match key.meta {
        "size" => "bytes",
        "seconds" | "ms" | "bytes" | "entries" | "hits" | "threads" | "qps" | "%" => key.meta,
        _ => "",
    }
}

fn field_units(key: &Key) -> impl Display {
    array(crate::units::units(key.meta), |(name, factor), out| {
        write!(out, "[{},{factor}]", escape(name))
    })
}

fn in_every_language(texts: [&str; 4]) -> impl Display + '_ {
    let texts = LANGUAGES.into_iter().zip(texts);
    object(texts, |(lang, text), out| {
        write!(out, "\"{lang}\":{}", escape(text))
    })
}

fn labels_in_every_language<'a>(key: &'a Key, values: &'a [&str]) -> impl Display + 'a {
    object(LANGUAGES.into_iter().enumerate(), move |(at, lang), out| {
        let labels = object(values, |value, out| {
            let label = enum_labels(key.name, value)[at];
            write!(out, "{}:{}", escape(value), escape(label))
        });
        write!(out, "\"{lang}\":{labels}")
    })
}

fn write_field(key: &Key, defaults: &Json, out: &mut Formatter<'_>) -> fmt::Result {
    let copy = field_copy(key.name);
    let kind = key.kind();
    let values: &[&str] = match kind {
        Kind::Enum(values) => values,
        _ => &[],
    };
    let choices = values.join("|");
    let meta = if values.is_empty() {
        key.meta
    } else {
        &choices
    };
    write!(
        out,
        "{{\"key\":{},\"kind\":{},\"group\":{},\"label\":{},\"meta\":{},\"unit\":{},\"units\":{},\"items\":{},\"sensitive\":{},\"write_only\":{},\"editable\":{},\"nullable\":{},\"enum_values\":{},\"enum_labels_i18n\":{},\"group_i18n\":{},\"label_i18n\":{},\"description_i18n\":{}}}",
        escape(key.name),
        escape(kind.name()),
        escape(key.group),
        escape(copy.label_en),
        escape(meta),
        escape(field_unit(key)),
        field_units(key),
        escape(if kind == Kind::Ints { "int" } else { "" }),
        key.sensitive(),
        key.secret(),
        field_editable(key),
        field_nullable(defaults, key.name),
        strings(values),
        labels_in_every_language(key, values),
        in_every_language(group_i18n(key.group)),
        in_every_language([copy.label_ko, copy.label_en, copy.label_ja, copy.label_zh]),
        in_every_language([
            copy.description_ko,
            copy.description_en,
            copy.description_ja,
            copy.description_zh
        ]),
    )
}

pub struct Schema;

impl Display for Schema {
    fn fmt(&self, out: &mut Formatter<'_>) -> fmt::Result {
        let defaults = crate::Config::default().effective_json().to_string();
        let defaults =
            json::parse(&defaults).expect("the default configuration serializes to valid JSON");
        array(KEYS, |key, out| write_field(key, &defaults, out)).fmt(out)
    }
}

#[cfg(test)]
#[path = "../tests/unit/schema.rs"]
mod tests;
