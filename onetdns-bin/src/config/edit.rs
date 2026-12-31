mod tables;

pub(crate) use tables::{
    add_client_id, append_user_block, client_block_from_json, remove_client_block,
    remove_client_id, replace_client_mac, rewrite_user_password_hash, set_rewrite,
    update_client_disable,
};

use std::collections::{HashMap, HashSet};

use crate::config::keys::KeyTotals;
use crate::native::config::stable_resource_id;

pub(crate) fn rewrite_config_string_array<T: AsRef<str>>(
    text: &str,
    key: &str,
    values: &[T],
) -> Result<String, String> {
    rewrite_config_kv(text, key, &toml_string_array(values))
}

type TomlEntry = onetdns_config::toml::TopEntry;

struct TomlBlock {
    /// The whole header name, dots and all.
    root: String,
    is_array: bool,
    header_idx: usize,
    start: usize,
    end: usize,
}

fn toml_blocks(text: &str, entries: &[TomlEntry]) -> Vec<TomlBlock> {
    let mut blocks: Vec<TomlBlock> = Vec::new();
    for (idx, entry) in entries.iter().enumerate() {
        match entry {
            TomlEntry::Header {
                name,
                is_array,
                start,
                end,
            } => blocks.push(TomlBlock {
                root: name.clone(),
                is_array: *is_array,
                header_idx: idx,
                start: line_start(text, *start),
                end: *end,
            }),
            TomlEntry::Assign {
                table: Some(header),
                end,
                ..
            } => {
                if let Some(block) = blocks.last_mut() {
                    if block.header_idx == *header {
                        block.end = block.end.max(*end);
                    }
                }
            }
            TomlEntry::Assign { .. } => {}
        }
    }
    blocks
}

/// Takes the indentation along. A BOM stays first.
fn line_start(text: &str, at: usize) -> usize {
    let before = text[..at].trim_end_matches([' ', '\t']);
    if before.is_empty() || before.ends_with('\n') || before == "\u{feff}" {
        before.len()
    } else {
        at
    }
}

fn splice_config_edits(text: &str, mut edits: Vec<(usize, usize, String)>) -> String {
    edits.sort_by_key(|(start, end, _)| (*start, *end));
    let mut out = String::with_capacity(text.len());
    let mut cursor = 0usize;
    for (start, end, replacement) in edits {
        if start > cursor {
            out.push_str(&text[cursor..start]);
        }
        out.push_str(&replacement);
        cursor = cursor.max(end);
    }
    out.push_str(&text[cursor..]);
    out
}

pub(crate) fn remove_config_key(text: &str, key: &str) -> Result<String, String> {
    edit_config_keys(text, &[(key, None)])
}

/// Before the first table header: a key after one would belong to that table.
pub(crate) fn edit_config_keys(
    text: &str,
    edits: &[(&str, Option<String>)],
) -> Result<String, String> {
    let mut wanted = HashMap::with_capacity(edits.len());
    let mut order = Vec::with_capacity(edits.len());
    for (key, value) in edits {
        // Only a bare key: other text could end the line and set another key.
        if value.is_some() && !bare_key(key) {
            return Err(format!("{key:?} is not a setting name"));
        }
        if wanted.insert(*key, value.as_deref()).is_none() {
            order.push(*key);
        }
    }
    let entries = onetdns_config::toml::top_entries(text)?;
    let mut cuts = Vec::new();
    let mut placed = HashSet::new();
    for entry in &entries {
        if let TomlEntry::Assign {
            key,
            table: None,
            start,
            end,
            ..
        } = entry
        {
            match wanted.get(key.as_str()) {
                Some(Some(value)) if placed.insert(key.as_str()) => {
                    cuts.push((*start, *end, format!("{key} = {value}\n")));
                }
                Some(None) => cuts.push((line_start(text, *start), *end, String::new())),
                _ => {}
            }
        }
    }
    let mut first_header = None;
    for block in toml_blocks(text, &entries) {
        if wanted.contains_key(block.root.as_str()) {
            cuts.push((block.start, block.end, String::new()));
        } else if first_header.is_none() {
            first_header = Some(block.start);
        }
    }
    let added: String = order
        .iter()
        .filter(|key| !placed.contains(*key))
        .filter_map(|key| Some(format!("{key} = {}\n", wanted.get(key).copied().flatten()?)))
        .collect();
    if let Some(at) = first_header.filter(|_| !added.is_empty()) {
        cuts.push((at, at, added));
        return Ok(splice_config_edits(text, cuts));
    }
    let mut out = splice_config_edits(text, cuts);
    if !added.is_empty() {
        if !out.is_empty() && !out.ends_with('\n') {
            out.push('\n');
        }
        out.push_str(&added);
    }
    Ok(out)
}

fn bare_key(key: &str) -> bool {
    !key.is_empty()
        && key
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_' || byte == b'-')
}

fn toml_key(key: &str) -> String {
    if bare_key(key) {
        key.to_string()
    } else {
        toml_quote(key)
    }
}

const NO_FLOATS: &str =
    "The configuration contains a floating-point number, which no setting takes";

fn toml_literal(value: &onetdns_config::toml::Value) -> Result<String, String> {
    use onetdns_config::toml::Value;
    Ok(match value {
        Value::String(text) => toml_quote(text),
        Value::Int(number) => number.to_string(),
        Value::Bool(flag) => flag.to_string(),
        Value::Float(_) => return Err(NO_FLOATS.into()),
        Value::Array(items) => {
            let items = items.iter().map(toml_literal);
            format!("[{}]", items.collect::<Result<Vec<_>, _>>()?.join(", "))
        }
        Value::Table(fields) => {
            let fields = fields
                .iter()
                .map(|(key, value)| Ok(format!("{} = {}", toml_key(key), toml_literal(value)?)));
            format!(
                "{{ {} }}",
                fields.collect::<Result<Vec<_>, String>>()?.join(", ")
            )
        }
    })
}

pub(crate) fn rewrite_config_kv(text: &str, key: &str, rhs: &str) -> Result<String, String> {
    edit_config_keys(text, &[(key, Some(rhs.to_string()))])
}

pub(crate) fn merge_config_snippet(current: &str, snippet: &str) -> Result<String, String> {
    let snip_entries = onetdns_config::toml::top_entries(snippet)?;
    if snip_entries.is_empty() {
        return Ok(current.to_string());
    }
    let cur_entries = onetdns_config::toml::top_entries(current)
        .map_err(|error| format!("Could not parse the current configuration: {error}"))?;
    let values: Vec<(&str, String)> = snip_entries
        .iter()
        .filter_map(|entry| match entry {
            TomlEntry::Assign {
                key,
                table: None,
                start,
                end,
                ..
            } => Some((key.as_str(), fragment(snippet, *start, *end))),
            _ => None,
        })
        .collect();
    let valued: HashSet<&str> = values.iter().map(|(key, _)| *key).collect();
    let snip_blocks = toml_blocks(snippet, &snip_entries);
    let tabled: HashSet<&str> = snip_blocks
        .iter()
        .map(|block| block.root.as_str())
        .collect();

    let mut edits: Vec<(usize, usize, String)> = Vec::new();
    let mut first_header = None;
    for block in toml_blocks(current, &cur_entries) {
        let root = block.root.as_str();
        // Left in place, the table would win over the value.
        if valued.contains(root) || tabled.contains(root) {
            edits.push((block.start, block.end, String::new()));
        }
        if first_header.is_none() && !valued.contains(root) {
            first_header = Some(block.start);
        }
    }
    let mut lines: HashMap<&str, (usize, usize)> = HashMap::new();
    for entry in &cur_entries {
        if let TomlEntry::Assign {
            key,
            table: None,
            start,
            end,
            ..
        } = entry
        {
            let key = key.as_str();
            // Left in place, the reader would add the tables to the value.
            if tabled.contains(key) && !valued.contains(key) {
                edits.push((line_start(current, *start), *end, String::new()));
            } else {
                lines.entry(key).or_insert((*start, *end));
            }
        }
    }
    let mut tail = String::new();
    for (key, piece) in values {
        match (lines.get(key), first_header) {
            (Some(&(start, end)), _) => edits.push((start, end, piece)),
            (None, Some(at)) => edits.push((at, at, piece)),
            (None, None) => tail.push_str(&piece),
        }
    }

    let mut out = splice_config_edits(current, edits);
    for block in &snip_blocks {
        tail.push_str(&fragment(snippet, block.start, block.end));
    }
    if !tail.is_empty() {
        if !out.is_empty() && !out.ends_with('\n') {
            out.push('\n');
        }
        out.push_str(&tail);
    }
    Ok(out)
}

pub(crate) fn copy_config_keys(text: &str, source: &str, keys: &[&str]) -> Result<String, String> {
    let wanted: HashSet<&str> = keys.iter().copied().collect();
    let entries = onetdns_config::toml::top_entries(source)?;
    let mut values = String::new();
    let mut valued = HashSet::new();
    for entry in &entries {
        if let TomlEntry::Assign {
            key,
            table: None,
            start,
            end,
            ..
        } = entry
        {
            if wanted.contains(key.as_str()) {
                values.push_str(&fragment(source, *start, *end));
                valued.insert(key.as_str());
            }
        }
    }
    let tables: String = toml_blocks(source, &entries)
        .iter()
        .filter(|block| wanted.contains(block.root.as_str()))
        .map(|block| fragment(source, block.start, block.end))
        .collect();
    let gone: Vec<(&str, Option<String>)> = keys
        .iter()
        .filter(|key| !valued.contains(**key))
        .map(|key| (*key, None))
        .collect();
    merge_config_snippet(&edit_config_keys(text, &gone)?, &(values + &tables))
}

fn fragment(source: &str, start: usize, end: usize) -> String {
    let mut piece = source[start..end].to_string();
    if !piece.ends_with('\n') {
        piece.push('\n');
    }
    piece
}

pub(crate) fn toml_quote(s: &str) -> String {
    use std::fmt::Write;
    let mut out = String::with_capacity(s.len().saturating_add(2));
    out.push('"');
    for character in s.chars() {
        match character {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\u{08}' => out.push_str("\\b"),
            '\u{0c}' => out.push_str("\\f"),
            control if control.is_control() => {
                let code = control as u32;
                if code <= 0xffff {
                    let _ = write!(out, "\\u{code:04X}");
                } else {
                    let _ = write!(out, "\\U{code:08X}");
                }
            }
            other => out.push(other),
        }
    }
    out.push('"');
    out
}

/// Does not reveal the token.
pub(crate) fn token_id(tok: &str) -> String {
    stable_resource_id("token", tok)
}

/// Fails when none matches, or the caller would restart the service for nothing.
pub(crate) fn remove_token_by_id(text: &str, id: &str) -> Result<(String, usize), String> {
    let cur = onetdns_config::Config::from_toml_str(text).map_err(|e| e.to_string())?;
    let before = cur.control_admin_tokens.len() + cur.control_readonly_tokens.len();
    let admin: Vec<_> = cur
        .control_admin_tokens
        .into_iter()
        .filter(|t| token_id(t) != id)
        .collect();
    let ro: Vec<_> = cur
        .control_readonly_tokens
        .into_iter()
        .filter(|t| token_id(t) != id)
        .collect();
    let removed = before - (admin.len() + ro.len());
    if removed == 0 {
        return Err(
            "No matching token, or the token is the primary control token, which cannot be deleted"
                .to_string(),
        );
    }
    let out = rewrite_config_string_array(text, "control_admin_tokens", &admin)?;
    let out = rewrite_config_string_array(&out, "control_readonly_tokens", &ro)?;
    Ok((out, removed))
}

pub(crate) fn token_mask(tok: &str) -> String {
    let count = tok.chars().count();
    if count > 10 {
        let head: String = tok.chars().take(6).collect();
        let tail: String = tok.chars().skip(count - 2).collect();
        format!("{head}…{tail}")
    } else {
        "••••••".to_string()
    }
}

/// Past `MAX_SAFE_INTEGER` the number read may not be the one sent.
fn toml_num(n: f64) -> Result<String, String> {
    use onetdns_core::json::MAX_SAFE_INTEGER;
    if n.fract() != 0.0 {
        return Ok(format!("{n}"));
    }
    if n.abs() > MAX_SAFE_INTEGER as f64 {
        return Err(format!(
            "Integers beyond {MAX_SAFE_INTEGER} cannot be set exactly through JSON"
        ));
    }
    Ok(format!("{}", n as i64))
}

pub(crate) fn materialize_mode_acl_patch(
    pairs: &mut Vec<(String, onetdns_core::json::Json)>,
) -> Result<(), String> {
    if pairs.iter().any(|(key, _)| key == "acl_allow") {
        return Ok(());
    }
    let Some((_, value)) = pairs.iter().find(|(key, _)| key == "mode") else {
        return Ok(());
    };
    let mode = value
        .as_str()
        .ok_or_else(|| "mode must be the string personal or public".to_string())?;
    let mode = match mode.to_ascii_lowercase().as_str() {
        "personal" => onetdns_config::Mode::Personal,
        "public" => onetdns_config::Mode::Public,
        _ => return Err("Mode must be personal or public".into()),
    };
    pairs.push((
        "acl_allow".into(),
        onetdns_core::json::Json::Arr(
            mode.preset_acl_allow()
                .into_iter()
                .map(|cidr| onetdns_core::json::Json::Str(cidr.to_string()))
                .collect(),
        ),
    ));
    Ok(())
}

/// A redacted value sent back would overwrite the real secret with the mask.
pub(crate) fn validate_config_patch_values(
    pairs: &[(String, onetdns_core::json::Json)],
) -> Result<(), String> {
    use onetdns_core::json::Json;
    const TOKEN_ARRAYS: &[&str] = &["control_admin_tokens", "control_readonly_tokens"];
    /// Never read back.
    const WRITE_ONLY_STRINGS: &[&str] = &[
        "control_token",
        "cluster_raft_secret",
        "cluster_raft_node_key",
        "cluster_raft_next_node_key",
        "zones_etcd_password",
        "cachedb_redis_secret",
        "cachedb_redis_password",
        "upstream_proxy_password",
    ];
    /// They embed passwords.
    const REDACTED_URLS: &[&str] = &["zones_postgres", "zones_mysql"];

    for (key, value) in pairs {
        if !onetdns_config::KEYS.iter().any(|known| known.name == key) {
            return Err(format!("Unknown configuration key: {key}"));
        }
        if matches!(value, Json::Null) {
            continue;
        }
        if TOKEN_ARRAYS.contains(&key.as_str()) {
            return Err(format!(
                "{key} cannot be changed in the general settings editor; use the access token screen"
            ));
        }
        if REDACTED_URLS.contains(&key.as_str()) {
            let Some(text) = value.as_str() else {
                return Err(format!("{key} needs a connection string"));
            };
            let lowered = text.to_ascii_lowercase();
            if text.contains("***") || lowered.contains("redacted") || lowered.contains("masked") {
                return Err(format!(
                    "{key} cannot be saved with a masked value; enter the new connection string"
                ));
            }
        }
        if WRITE_ONLY_STRINGS.contains(&key.as_str()) {
            match value {
                Json::Str(text)
                    if !text.trim().is_empty()
                        && !text.contains("***")
                        && !text.to_ascii_lowercase().contains("redacted") => {}
                _ => {
                    return Err(format!(
                        "{key} is a secret setting whose current value is never shown; enter the new value"
                    ))
                }
            }
        }
    }
    Ok(())
}

pub(crate) fn json_to_toml_literal(v: &onetdns_core::json::Json) -> Result<String, String> {
    use onetdns_core::json::Json;
    Ok(match v {
        Json::Bool(b) => b.to_string(),
        Json::Num(n) => toml_num(*n)?,
        Json::Str(s) => toml_quote(s),
        Json::Arr(a) => {
            let mut parts = Vec::with_capacity(a.len());
            for it in a {
                parts.push(match it {
                    Json::Str(s) => toml_quote(s),
                    Json::Num(n) => toml_num(*n)?,
                    Json::Bool(b) => b.to_string(),
                    _ => return Err("Arrays may contain only strings, numbers, or booleans".into()),
                });
            }
            format!("[{}]", parts.join(", "))
        }
        Json::Null => return Err("null is not allowed".into()),
        Json::Obj(_) => {
            return Err(
                "Nested settings must be changed through the DNS zone or client APIs".into(),
            )
        }
    })
}

/// The config lines one change through the cluster may carry. Heartbeats wait behind its frame.
pub(crate) const MAX_CHANGE_BYTES: usize = 1024 * 1024;

/// A `key = value` line is never shorter than the `"key":value,` of the patch.
pub(crate) const fn max_patch_bytes(keys: &KeyTotals) -> usize {
    MAX_CHANGE_BYTES + "{}".len() + keys.name_bytes + keys.count * r#""":null,"#.len()
}

pub(crate) const MAX_RAFT_VALUE_DEPTH: usize = 8;

/// JSON does not tell `2.0` from `2`, nor hold every integer exactly.
pub(crate) fn toml_value_to_json(
    value: &onetdns_config::toml::Value,
) -> Result<onetdns_core::json::Json, String> {
    use onetdns_config::toml::Value;
    use onetdns_core::json::{Json, MAX_SAFE_INTEGER};
    Ok(match value {
        Value::String(text) => Json::Str(text.to_string()),
        Value::Int(number) if number.unsigned_abs() <= MAX_SAFE_INTEGER => {
            Json::Num(*number as f64)
        }
        Value::Int(_) => {
            return Err(
                "The configuration contains an integer too large to replicate through Raft".into(),
            )
        }
        Value::Float(_) => return Err(NO_FLOATS.into()),
        Value::Bool(flag) => Json::Bool(*flag),
        Value::Array(items) => Json::Arr(
            items
                .iter()
                .map(toml_value_to_json)
                .collect::<Result<_, _>>()?,
        ),
        Value::Table(fields) => Json::Obj(
            fields
                .iter()
                .map(|(key, value)| Ok((key.clone(), toml_value_to_json(value)?)))
                .collect::<Result<_, String>>()?,
        ),
    })
}

/// Tables become inline tables. A top-level null is the caller's to handle.
pub(crate) fn json_to_raft_toml_literal(
    value: &onetdns_core::json::Json,
    depth: usize,
) -> Result<String, String> {
    use onetdns_core::json::Json;
    if depth > MAX_RAFT_VALUE_DEPTH {
        return Err("Raft configuration value is nested too deeply".into());
    }
    Ok(match value {
        Json::Null => return Err("Raft configuration values cannot contain null".into()),
        Json::Bool(flag) => flag.to_string(),
        Json::Num(number) if number.is_finite() => toml_num(*number)?,
        Json::Num(_) => return Err("Raft configuration value is not a finite number".into()),
        Json::Str(text) => toml_quote(text),
        Json::Arr(items) => {
            let parts = items
                .iter()
                .map(|item| json_to_raft_toml_literal(item, depth + 1))
                .collect::<Result<Vec<_>, _>>()?;
            format!("[{}]", parts.join(", "))
        }
        Json::Obj(fields) => {
            let mut parts = Vec::with_capacity(fields.len());
            for (key, value) in fields {
                parts.push(format!(
                    "{} = {}",
                    toml_key(key),
                    json_to_raft_toml_literal(value, depth + 1)?
                ));
            }
            format!("{{ {} }}", parts.join(", "))
        }
    })
}

pub(crate) fn upstream_key(entry: &str) -> &'static str {
    if entry.contains("://") {
        "upstream_urls"
    } else {
        "upstreams"
    }
}

pub(crate) fn upstream_values(cfg: &onetdns_config::Config, key: &str) -> Vec<String> {
    if key == "upstream_urls" {
        cfg.upstream_urls.clone()
    } else {
        cfg.upstreams.iter().map(|ip| ip.to_string()).collect()
    }
}

pub(crate) fn toml_string_array<T: AsRef<str>>(values: &[T]) -> String {
    let items: Vec<String> = values
        .iter()
        .map(|value| toml_quote(value.as_ref()))
        .collect();
    format!("[{}]", items.join(", "))
}

#[cfg(test)]
#[path = "../../tests/unit/config/edit.rs"]
mod tests;
