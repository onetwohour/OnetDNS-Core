//! Durations and sizes written with a unit, such as `"90d"` or `"1GiB"`. A bare integer is still
//! read in the key's base unit.

use std::borrow::Cow;

use crate::settings::ConfigError;
use crate::toml::Value;

/// Suffixes a value can be written with, smallest first, and how many base units each one holds.
pub type Units = &'static [(&'static str, u64)];

const SECONDS: Units = &[("s", 1), ("m", 60), ("h", 3_600), ("d", 86_400)];
const MILLIS: Units = &[("ms", 1), ("s", 1_000), ("m", 60_000)];
const SIZE: Units = &[
    ("B", 1),
    ("KiB", 1 << 10),
    ("MiB", 1 << 20),
    ("GiB", 1 << 30),
];

/// The units a field with this schema meta takes; empty when it takes a bare number only.
pub fn units(meta: &str) -> Units {
    match meta {
        "seconds" => SECONDS,
        "ms" => MILLIS,
        "size" => SIZE,
        _ => &[],
    }
}

/// Replaces each value written with a unit by the integer it stands for, so the checks and the
/// decoding after this see what a bare number would give.
pub(crate) fn resolve(root: &Value) -> Result<Cow<'_, Value>, ConfigError> {
    let Some(table) = root.as_table() else {
        return Ok(Cow::Borrowed(root));
    };
    let mut resolved = None;
    for field in crate::schema::fields() {
        let units = units(field.meta);
        if units.is_empty() {
            continue;
        }
        let Some(text) = table.get(field.key).and_then(Value::as_str) else {
            continue;
        };
        let value = parse(text, units).map_err(|problem| {
            ConfigError::Invalid(format!("{}: \"{text}\" {problem}", field.key))
        })?;
        resolved
            .get_or_insert_with(|| table.clone())
            .insert(field.key.to_string(), Value::Int(value));
    }
    Ok(resolved.map_or(Cow::Borrowed(root), |table| Cow::Owned(Value::Table(table))))
}

fn parse(text: &str, units: Units) -> Result<i64, String> {
    let text = text.trim();
    let digits = text.bytes().take_while(u8::is_ascii_digit).count();
    let (number, suffix) = text.split_at(digits);
    let factor = units
        .iter()
        .find(|(name, _)| digits > 0 && *name == suffix.trim_start())
        .map(|(_, factor)| *factor)
        .ok_or_else(|| {
            let names: Vec<&str> = units.iter().map(|(name, _)| *name).collect();
            format!("needs a whole number and one of {}", names.join(", "))
        })?;
    number
        .parse::<u64>()
        .ok()
        .and_then(|n| n.checked_mul(factor))
        .and_then(|n| i64::try_from(n).ok())
        .ok_or_else(|| "is out of range".to_string())
}

#[cfg(test)]
mod tests {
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
        let fields = onetdns_core::json::parse(&crate::schema::schema_json()).unwrap();
        let units = |key: &str| {
            let field = fields
                .as_array()
                .unwrap()
                .iter()
                .find(|field| field.get("key").and_then(|k| k.as_str()) == Some(key))
                .unwrap_or_else(|| panic!("{key} 가 스키마에 없다"));
            field.get("units").unwrap().to_text()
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
}
