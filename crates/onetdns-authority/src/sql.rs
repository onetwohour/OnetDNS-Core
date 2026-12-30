//! What the MySQL and PostgreSQL sources share: the server hashes every row, and only rows whose
//! hash changed are fetched and parsed again.

use std::collections::{BTreeMap, HashSet};

use crate::source::HeldZones;
use crate::ZoneStore;

/// The smallest `max_allowed_packet` MySQL and MariaDB install with.
const MAX_QUERY: usize = 1 << 20;

pub(crate) trait Query {
    fn rows(
        &mut self,
        sql: &str,
        each: &mut dyn FnMut(&str, &str) -> Result<(), String>,
    ) -> Result<(), String>;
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
        let held = &self.held;
        let mut read = BTreeMap::new();
        let mut changed = NamedRows::new(table);
        let hashed = conn.rows(&digest_query(dialect, table), &mut |origin, digest| {
            let same = held.get(origin).filter(|zone| {
                let read = zone.source_digest();
                read.is_some_and(|read| read.is_hex(digest))
            });
            match same {
                Some(zone) => drop(read.insert(origin.to_string(), zone.clone())),
                None => changed.add(dialect, origin),
            }
            Ok(())
        });
        if hashed.is_ok() && changed.none() && held.len() == Some(read.len()) {
            self.unhashed = false;
            return Ok(None);
        }
        if hashed.is_err() || !changed.read(conn, held, &mut read)? {
            read.clear();
            conn.rows(&table_query(table), &mut |origin, text| {
                held.read_row(&mut read, origin, text)
            })?;
        }
        if let Err(error) = &hashed {
            if !self.unhashed {
                onetdns_core::warn!(event = "authority.sql_row_hash_unavailable", %source, %error, "The database could not hash zone rows; rereading the whole table every cycle");
            }
        }
        self.unhashed = hashed.is_err();
        Ok(self.held.replace_rows(source, read))
    }
}

struct NamedRows {
    sql: Option<String>,
    origins: HashSet<String>,
}

impl NamedRows {
    fn new(table: &str) -> Self {
        Self {
            sql: Some(format!("{} WHERE origin IN (", table_query(table))),
            origins: HashSet::new(),
        }
    }

    fn none(&self) -> bool {
        self.sql.is_some() && self.origins.is_empty()
    }

    fn add(&mut self, dialect: &Dialect, origin: &str) {
        let Some(sql) = &mut self.sql else {
            return;
        };
        if !self.origins.is_empty() {
            sql.push_str(", ");
        }
        (dialect.literal)(sql, origin);
        self.origins.insert(origin.to_string());
        if sql.len() + 1 >= MAX_QUERY {
            self.sql = None;
            self.origins.clear();
        }
    }

    fn read(
        mut self,
        conn: &mut impl Query,
        held: &HeldZones<String>,
        read: &mut BTreeMap<String, crate::Zone>,
    ) -> Result<bool, String> {
        let Some(mut sql) = self.sql else {
            return Ok(false);
        };
        if !self.origins.is_empty() {
            sql.push(')');
            conn.rows(&sql, &mut |origin, text| {
                self.origins.remove(origin);
                held.read_row(read, origin, text)
            })?;
        }
        Ok(self.origins.is_empty())
    }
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

#[cfg(test)]
#[path = "../tests/unit/sql.rs"]
mod tests;
