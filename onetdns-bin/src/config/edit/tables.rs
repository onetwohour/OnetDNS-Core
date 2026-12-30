//! Edits one table of an array such as `[[clients]]`: the other tables and the comments around them
//! stay as they are.

use onetdns_config::{Config, Rewrite};

use super::{
    line_start, rewrite_config_kv, splice_config_edits, toml_blocks, toml_key, toml_literal,
    toml_quote, toml_string_array, TomlEntry,
};
use crate::filters::same_rewrite;

/// Returns the `[[clients]]` block and the client name.
pub(crate) fn client_block_from_json(body: &str) -> Result<(String, String), String> {
    use onetdns_core::json;
    let j = json::parse(body).map_err(|e| format!("Could not parse the JSON request body: {e}"))?;
    let name = j
        .get("name")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let Some(name) = name else {
        return Err("`name` is required".to_string());
    };
    let arr = |k: &str| -> Vec<String> {
        j.get(k)
            .and_then(|v| v.as_array())
            .map(|a| {
                a.iter()
                    .filter_map(|x| x.as_str().map(String::from))
                    .collect()
            })
            .unwrap_or_default()
    };
    let boolean = |k: &str| j.get(k).and_then(|v| v.as_bool());
    let mut b = String::from("\n[[clients]]\n");
    b.push_str(&format!("name = {}\n", toml_quote(name)));
    for (k, json_k) in [
        ("ids", "ids"),
        ("client_ids", "client_ids"),
        ("mac", "mac"),
        ("tags", "tags"),
        ("block", "block"),
        ("allow", "allow"),
        ("blocked_services", "blocked_services"),
    ] {
        let v = arr(json_k);
        if !v.is_empty() {
            b.push_str(&format!("{k} = {}\n", toml_string_array(&v)));
        }
    }
    if boolean("disable_filtering") == Some(true) {
        b.push_str("disable_filtering = true\n");
    }
    // Left out, the client takes the global setting; false turns it off here only.
    if let Some(safe_search) = boolean("safe_search") {
        b.push_str(&format!("safe_search = {safe_search}\n"));
    }
    Ok((b, name.to_string()))
}

pub(crate) fn remove_client_block(text: &str, name: &str) -> Option<String> {
    edit_named_tables(text, "clients", name, |_| TableEdit::Remove).ok()?
}

/// One table of a `[[root]]` array, as the text writes it.
struct ArrayTable<'a> {
    entries: &'a [TomlEntry],
    header: usize,
}

impl ArrayTable<'_> {
    /// A table's keys follow its header up to the next one.
    fn assigned(&self, wanted: &str) -> Option<(usize, usize, &onetdns_config::toml::Value)> {
        self.entries[self.header + 1..]
            .iter()
            .map_while(|entry| match entry {
                TomlEntry::Assign {
                    key,
                    start,
                    end,
                    value,
                    ..
                } => Some((key, *start, *end, value)),
                TomlEntry::Header { .. } => None,
            })
            .find(|(key, ..)| *key == wanted)
            .map(|(_, start, end, value)| (start, end, value))
    }

    fn string(&self, key: &str) -> Option<&str> {
        self.assigned(key).and_then(|(_, _, value)| value.as_str())
    }

    fn is_named(&self, name: &str) -> bool {
        self.string("name") == Some(name)
    }

    /// Empty when the key is absent.
    fn strings(&self, key: &str) -> Vec<&str> {
        self.assigned(key)
            .and_then(|(_, _, value)| value.as_array())
            .map(|values| values.iter().filter_map(|value| value.as_str()).collect())
            .unwrap_or_default()
    }
}

enum TableEdit {
    /// Sets (`Some`, the TOML text of the value) or removes (`None`) keys.
    Keys(Vec<(&'static str, Option<String>)>),
    Remove,
}

/// Edits the `[[root]]` tables in place, so their comments stay and so does their order, which
/// decides the client entry a client matches first. Returns the new text and how many tables `edit`
/// picked, by naming keys or removing the table, even where the text stays as it was.
fn edit_array_tables(
    text: &str,
    root: &str,
    mut edit: impl FnMut(&ArrayTable<'_>) -> TableEdit,
) -> Result<(String, usize), String> {
    let text = &inline_written_as_tables(text, root)?;
    let entries = onetdns_config::toml::top_entries(text)?;
    let mut splices = Vec::new();
    let mut picked = 0;
    for block in toml_blocks(text, &entries) {
        if !(block.is_array && block.root == root) {
            continue;
        }
        let table = ArrayTable {
            entries: &entries,
            header: block.header_idx,
        };
        let keys = match edit(&table) {
            TableEdit::Keys(keys) => keys,
            TableEdit::Remove => {
                picked += 1;
                splices.push((block.start, block.end, String::new()));
                continue;
            }
        };
        picked += usize::from(!keys.is_empty());
        for (key, value) in keys {
            let line = value.map(|value| format!("{key} = {value}\n"));
            match (table.assigned(key), line) {
                (Some((start, end, _)), Some(line)) => splices.push((start, end, line)),
                (Some((start, end, _)), None) => {
                    splices.push((line_start(text, start), end, String::new()));
                }
                // The last line of a file may have no newline to follow.
                (None, Some(line)) if !text[..block.end].ends_with('\n') => {
                    splices.push((block.end, block.end, format!("\n{line}")));
                }
                (None, Some(line)) => splices.push((block.end, block.end, line)),
                (None, None) => {}
            }
        }
    }
    Ok((splice_config_edits(text, splices), picked))
}

/// `text` with an inline `root = [...]` written as `[[root]]` tables, the form edits work on. They
/// go ahead of the tables already written, which the reader adds after them; comments on the
/// inline array are lost.
fn inline_written_as_tables(text: &str, root: &str) -> Result<String, String> {
    let entries = onetdns_config::toml::top_entries(text)?;
    let inline = entries.iter().find_map(|entry| match entry {
        TomlEntry::Assign {
            key,
            table: None,
            start,
            end,
            value,
        } if key == root => Some((*start, *end, value)),
        _ => None,
    });
    let Some((start, end, value)) = inline else {
        return Ok(text.to_string());
    };
    let not_tables = || format!("{root} must be a list of tables");
    let mut tables = Vec::new();
    for item in value.as_array().ok_or_else(not_tables)? {
        let fields = item.as_table().ok_or_else(not_tables)?;
        let mut table = format!("[[{root}]]\n");
        // The name first, where a table written by hand has it.
        let name = fields.get_key_value("name");
        for (key, value) in name
            .into_iter()
            .chain(fields.iter().filter(|(key, _)| *key != "name"))
        {
            table.push_str(&format!("{} = {}\n", toml_key(key), toml_literal(value)?));
        }
        tables.push(table);
    }
    let mut edits = vec![(line_start(text, start), end, String::new())];
    if tables.is_empty() {
        return Ok(splice_config_edits(text, edits));
    }
    let tables = tables.join("\n");
    let written = toml_blocks(text, &entries)
        .into_iter()
        .find(|block| block.is_array && block.root == root);
    Ok(match written {
        Some(block) => {
            edits.push((block.start, block.start, tables + "\n"));
            splice_config_edits(text, edits)
        }
        None => append_table(&splice_config_edits(text, edits), &tables),
    })
}

/// `edit_array_tables` on the `[[root]]` tables named `name`; `None` when there is none.
fn edit_named_tables(
    text: &str,
    root: &str,
    name: &str,
    edit: impl Fn(&ArrayTable<'_>) -> TableEdit,
) -> Result<Option<String>, String> {
    let (out, picked) = edit_array_tables(text, root, |table| {
        if table.is_named(name) {
            edit(table)
        } else {
            TableEdit::Keys(Vec::new())
        }
    })?;
    Ok((picked > 0).then_some(out))
}

/// `text` with `table` at its end: anywhere else the table would take the keys after it.
fn append_table(text: &str, table: &str) -> String {
    let mut out = text.to_string();
    if !out.is_empty() {
        out.push_str(if out.ends_with('\n') { "\n" } else { "\n\n" });
    }
    out.push_str(table);
    out
}

pub(crate) fn update_client_disable(
    text: &str,
    name: &str,
    disable: bool,
) -> Result<String, String> {
    edit_named_tables(text, "clients", name, |_| {
        let value = disable.then(|| "true".to_string());
        TableEdit::Keys(vec![("disable_filtering", value)])
    })?
    .ok_or_else(|| format!("Client not found: {name}"))
}

/// Lists `id` in the `client_ids` of the client entries named `name`.
pub(crate) fn add_client_id(text: &str, name: &str, id: &str) -> Result<String, String> {
    edit_named_tables(text, "clients", name, |client| {
        let mut ids = client.strings("client_ids");
        ids.push(id);
        TableEdit::Keys(vec![("client_ids", Some(toml_string_array(&ids)))])
    })?
    .ok_or_else(|| format!("Client not found: {name}"))
}

/// Removes `id`, however it is spelled, from the `client_ids` of every client entry, and returns
/// the new text and how many entries listed it.
pub(crate) fn remove_client_id(text: &str, id: &str) -> Result<(String, usize), String> {
    let id = onetdns_core::canonical_client_id(id);
    edit_array_tables(text, "clients", |client| {
        let listed = client.strings("client_ids");
        let kept: Vec<&str> = listed
            .iter()
            .copied()
            .filter(|listed| onetdns_core::canonical_client_id(listed) != id)
            .collect();
        if kept.len() == listed.len() {
            return TableEdit::Keys(Vec::new());
        }
        TableEdit::Keys(vec![(
            "client_ids",
            (!kept.is_empty()).then(|| toml_string_array(&kept)),
        )])
    })
}

/// Writes `to` where the client entries named `name` list `from`, in `mac` or `client_ids`, however
/// it is spelled: a device that made up a new hardware address keeps its policy.
pub(crate) fn replace_client_mac(
    text: &str,
    name: &str,
    from: [u8; 6],
    to: [u8; 6],
) -> Result<String, String> {
    use onetdns_core::mac::{parse_mac, MacText};
    let to_text = MacText::new(to);
    let mut named = false;
    let (out, picked) = edit_array_tables(text, "clients", |client| {
        if !client.is_named(name) {
            return TableEdit::Keys(Vec::new());
        }
        named = true;
        let keys = ["mac", "client_ids"]
            .into_iter()
            .filter_map(|key| {
                let listed = client.strings(key);
                let mut placed =
                    from != to && listed.iter().any(|value| parse_mac(value) == Some(to));
                let mut replaced = false;
                let written: Vec<&str> = listed
                    .iter()
                    .filter_map(|&value| {
                        if parse_mac(value) != Some(from) {
                            return Some(value);
                        }
                        replaced = true;
                        (!std::mem::replace(&mut placed, true)).then_some(to_text.as_str())
                    })
                    .collect();
                replaced.then(|| (key, Some(toml_string_array(&written))))
            })
            .collect();
        TableEdit::Keys(keys)
    })?;
    if !named {
        return Err(format!("Client not found: {name}"));
    }
    if picked == 0 {
        return Err(format!(
            "Client {name} does not list {}",
            MacText::new(from)
        ));
    }
    Ok(out)
}

/// Adds the first admin account. Fails when a `users` entry already exists, so it is only for
/// creating the first account.
pub(crate) fn append_user_block(text: &str, name: &str, hash: &str) -> Result<String, String> {
    let users = onetdns_config::toml::parse(text)?;
    if users
        .get("users")
        .and_then(onetdns_config::toml::Value::as_array)
        .is_some_and(|users| !users.is_empty())
    {
        return Err("A user account already exists".to_string());
    }
    let table = format!(
        "[[users]]\nname = {}\npassword_hash = {}\nrole = \"admin\"\n",
        toml_quote(name),
        toml_quote(hash)
    );
    Ok(append_table(text, &table))
}

pub(crate) fn rewrite_user_password_hash(
    text: &str,
    name: &str,
    hash: &str,
) -> Result<String, String> {
    edit_named_tables(text, "users", name, |_| {
        TableEdit::Keys(vec![
            ("password_hash", Some(toml_quote(hash))),
            ("password", None),
        ])
    })?
    .ok_or_else(|| format!("User not found: {name}"))
}

/// Sets the rewrite rule for `domain`, or removes it without an `answer`. Returns the new text and
/// how many rules it replaced or removed.
pub(crate) fn set_rewrite(
    text: &str,
    domain: &str,
    mut answer: Option<&str>,
) -> Result<(String, usize), String> {
    let mut rules = Config::from_toml_str(text)
        .map_err(|error| error.to_string())?
        .rewrites;
    let inline = onetdns_config::toml::top_entries(text)?.iter().any(
        |entry| matches!(entry, TomlEntry::Assign { key, table: None, .. } if key == "rewrites"),
    );
    if inline || rules.is_empty() {
        let before = rules.len();
        rules.retain(|rule| !same_rewrite(&rule.domain, domain));
        let replaced = before - rules.len();
        rules.extend(answer.map(|answer| Rewrite {
            domain: domain.to_string(),
            answer: answer.to_string(),
        }));
        let text = rewrite_config_kv(text, "rewrites", &rewrites_to_toml(&rules))?;
        return Ok((text, replaced));
    }
    let (text, replaced) = edit_array_tables(text, "rewrites", |rule| {
        if !rule
            .string("domain")
            .is_some_and(|listed| same_rewrite(listed, domain))
        {
            return TableEdit::Keys(Vec::new());
        }
        match answer.take() {
            Some(answer) => TableEdit::Keys(vec![
                ("domain", Some(toml_quote(domain))),
                ("answer", Some(toml_quote(answer))),
            ]),
            None => TableEdit::Remove,
        }
    })?;
    let text = match answer {
        Some(answer) => append_table(
            &text,
            &format!(
                "[[rewrites]]\ndomain = {}\nanswer = {}\n",
                toml_quote(domain),
                toml_quote(answer)
            ),
        ),
        None => text,
    };
    Ok((text, replaced))
}

fn rewrites_to_toml(rules: &[Rewrite]) -> String {
    let items: Vec<String> = rules
        .iter()
        .map(|rule| {
            format!(
                "{{ domain = {}, answer = {} }}",
                toml_quote(&rule.domain),
                toml_quote(&rule.answer)
            )
        })
        .collect();
    format!("[{}]", items.join(", "))
}

#[cfg(test)]
#[path = "../../../tests/unit/config/edit/tables.rs"]
mod tests;
