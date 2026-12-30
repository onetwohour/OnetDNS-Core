//! What the MySQL and PostgreSQL sources share: the server hashes every row, and only rows whose
//! hash changed are fetched and parsed again.

use std::collections::HashSet;

use crate::budget::SourceZones;
use crate::source::HeldZones;
use crate::{Zone, ZoneStore};

/// Past this many changed rows, or this much query text, one read of the whole table is cheaper
/// than naming each row.
const MAX_NAMED_ROWS: usize = 256;
const MAX_NAMED_QUERY: usize = 64 * 1024;

/// A connection that runs a two-column query and returns the rows as text. A result with any other
/// column count is an error.
pub(crate) trait Query {
    fn rows(&mut self, sql: &str) -> Result<Vec<(String, String)>, String>;
}

pub(crate) struct Dialect {
    /// Hex SHA-256 of the `zone` column in UTF-8, as the rows are read.
    pub(crate) digest: &'static str,
    /// Appends a literal equal to the text byte for byte, whatever it contains.
    pub(crate) literal: fn(&mut String, &str),
}

/// The zones the last poll that succeeded read, by origin as stored.
#[derive(Default)]
pub(crate) struct RowCache {
    held: HeldZones<String>,
    /// Whether the last poll got no hashes, so only the first such poll warns.
    unhashed: bool,
}

/// What a poll builds its zones from.
struct Rows<'h> {
    /// The zones held for the rows that did not change.
    kept: Vec<(String, &'h Zone)>,
    /// Origin and text of every other row.
    texts: Vec<(String, String)>,
}

impl RowCache {
    /// The zones of the table, or None when they are the ones given last. A row is unchanged when
    /// the server's hash is that of the text its held zone was parsed from, so one that changes
    /// between the two queries still shows at the next poll. `source` names the table's database.
    pub(crate) fn poll(
        &mut self,
        source: &str,
        conn: &mut impl Query,
        dialect: &Dialect,
        table: &str,
    ) -> Result<Option<ZoneStore>, String> {
        check_table(table)?;
        let rows = match conn.rows(&digest_query(dialect, table)) {
            Ok(digests) => {
                self.unhashed = false;
                match changed_rows(&self.held, conn, dialect, table, digests)? {
                    Some(rows) => rows,
                    None => return Ok(None),
                }
            }
            Err(error) => {
                // The plain read working means the server cannot hash, not that it is down.
                let texts = conn.rows(&table_query(table))?;
                if !std::mem::replace(&mut self.unhashed, true) {
                    onetdns_core::warn!(event = "authority.sql_row_hash_unavailable", %source, %error, "The database could not hash zone rows; rereading the whole table every cycle");
                }
                Rows {
                    kept: Vec::new(),
                    texts,
                }
            }
        };
        let mut read = SourceZones::default();
        for (origin, zone) in rows.kept {
            read.push(origin, zone.clone())?;
        }
        for (origin, text) in rows.texts {
            let zone = self.held.read_row(&origin, &text)?;
            read.push(origin, zone)?;
        }
        Ok(self.held.replace_rows(source, read))
    }
}

/// The rows behind `digests`, with the text of those `held` has no zone for; None when `held` has
/// them all and no other.
fn changed_rows<'h>(
    held: &'h HeldZones<String>,
    conn: &mut impl Query,
    dialect: &Dialect,
    table: &str,
    digests: Vec<(String, String)>,
) -> Result<Option<Rows<'h>>, String> {
    let mut kept = Vec::new();
    let mut changed = Vec::new();
    for (origin, digest) in digests {
        let same = held.get(&origin).filter(|zone| {
            zone.source_digest()
                .is_some_and(|read| read.is_hex(&digest))
        });
        match same {
            Some(zone) => kept.push((origin, zone)),
            None => changed.push(origin),
        }
    }
    if changed.is_empty() && held.len() == Some(kept.len()) {
        return Ok(None);
    }
    Ok(Some(match named_rows(conn, dialect, table, &changed)? {
        Some(texts) => Rows { kept, texts },
        None => Rows {
            kept: Vec::new(),
            texts: conn.rows(&table_query(table))?,
        },
    }))
}

/// The rows at `origins`, or None when only a read of the whole table gives them.
fn named_rows(
    conn: &mut impl Query,
    dialect: &Dialect,
    table: &str,
    origins: &[String],
) -> Result<Option<Vec<(String, String)>>, String> {
    if origins.is_empty() {
        return Ok(Some(Vec::new()));
    }
    let Some(sql) = named_query(dialect, table, origins) else {
        return Ok(None);
    };
    let rows = conn.rows(&sql)?;
    // A row missing here was deleted since, or its origin does not round-trip as a literal; the
    // whole table settles both.
    let complete = {
        let read: HashSet<&str> = rows.iter().map(|(origin, _)| origin.as_str()).collect();
        origins.iter().all(|origin| read.contains(origin.as_str()))
    };
    Ok(complete.then_some(rows))
}

/// Identifiers cannot be bound, so the name goes into the query text as it is, and only letters,
/// digits, underscore and dot are allowed.
pub(crate) fn check_table(name: &str) -> Result<(), String> {
    let plain = |c: char| c.is_ascii_alphanumeric() || c == '_' || c == '.';
    if name.is_empty() || !name.chars().all(plain) {
        return Err(format!("Invalid table name: {name}"));
    }
    Ok(())
}

fn digest_query(dialect: &Dialect, table: &str) -> String {
    format!("SELECT origin, {} FROM {table}", dialect.digest)
}

fn table_query(table: &str) -> String {
    format!("SELECT origin, zone FROM {table}")
}

fn named_query(dialect: &Dialect, table: &str, origins: &[String]) -> Option<String> {
    if origins.len() > MAX_NAMED_ROWS {
        return None;
    }
    let mut sql = format!("{} WHERE origin IN (", table_query(table));
    for (index, origin) in origins.iter().enumerate() {
        if index > 0 {
            sql.push_str(", ");
        }
        (dialect.literal)(&mut sql, origin);
        if sql.len() > MAX_NAMED_QUERY {
            return None;
        }
    }
    sql.push(')');
    Some(sql)
}

#[cfg(test)]
#[path = "../tests/unit/sql.rs"]
mod tests;
