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
    for key in crate::KEYS {
        let units = units(key.meta);
        if units.is_empty() {
            continue;
        }
        let Some(text) = table.get(key.name).and_then(Value::as_str) else {
            continue;
        };
        let value = parse(text, units).map_err(|problem| {
            ConfigError::Invalid(format!("{}: \"{text}\" {problem}", key.name))
        })?;
        resolved
            .get_or_insert_with(|| table.clone())
            .insert(key.name.to_string(), Value::Int(value));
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
#[path = "../tests/unit/units.rs"]
mod tests;
