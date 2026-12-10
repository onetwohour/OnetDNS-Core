//! What the MySQL and PostgreSQL sources share: the server hashes every row, and only rows whose
//! hash changed are fetched and parsed again.

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Mutex, PoisonError};

use sha2::{Digest, Sha256};

use crate::source::parse_source_zone;
use crate::{Zone, ZoneStore};

/// Past this many changed rows, or this much query text, one read of the whole table is cheaper
/// than naming each row.
const MAX_NAMED_ROWS: usize = 256;
const MAX_NAMED_QUERY: usize = 64 * 1024;

pub(crate) const MAX_ROWS: usize = 100_000;
/// What the handshake or one query may read from the server, headers included, so it bounds the
/// message count as well as memory.
pub(crate) const MAX_READ_BYTES: usize = 512 * 1024 * 1024;

/// A connection that runs a two-column query and returns the rows as text. A result with any other
/// column count is an error.
pub(crate) trait Query {
    fn rows(&mut self, sql: &str) -> Result<Vec<(String, String)>, String>;
}

pub(crate) struct Dialect {
    /// Prefixes errors.
    pub(crate) name: &'static str,
    /// Hex SHA-256 of the `zone` column.
    pub(crate) digest: &'static str,
    /// Appends a literal equal to the text byte for byte, whatever it contains.
    pub(crate) literal: fn(&mut String, &str),
}

/// Zones from the rows the last load read, keyed by origin as stored.
#[derive(Default)]
pub(crate) struct RowCache {
    rows: Mutex<HashMap<String, Row>>,
    warned: AtomicBool,
}

struct Row {
    /// Of the hash text the server returned.
    digest: [u8; 32],
    zone: Zone,
}

pub(crate) struct Loaded {
    pub(crate) store: ZoneStore,
    /// Rows with an empty origin, read as the root zone.
    pub(crate) missing_origin: usize,
}

impl RowCache {
    /// Whether the table differs from what the last load read. A failed query counts as a change.
    pub(crate) fn changed(&self, conn: &mut impl Query, dialect: &Dialect, table: &str) -> bool {
        let Ok(digests) = conn.rows(&digest_query(dialect, table)) else {
            return true;
        };
        let rows = self.rows.lock().unwrap_or_else(PoisonError::into_inner);
        digests.len() != rows.len()
            || digests.iter().any(|(origin, digest)| {
                rows.get(origin)
                    .is_none_or(|row| row.digest != digest_of(digest))
            })
    }

    /// Fetches the rows whose hash differs from the last load and reuses the rest. Holds the cache
    /// for the whole load, so two loads cannot interleave their updates. On failure the cache stays
    /// as it was.
    pub(crate) fn load(
        &self,
        conn: &mut impl Query,
        dialect: &Dialect,
        table: &str,
    ) -> Result<Loaded, String> {
        let mut rows = self.rows.lock().unwrap_or_else(PoisonError::into_inner);
        let all_rows = format!("SELECT origin, zone FROM {table}");
        let digests = match conn.rows(&digest_query(dialect, table)) {
            Ok(digests) => digests,
            Err(error) => {
                // The plain read working means the server cannot hash, not that it is down.
                let texts = conn.rows(&all_rows)?;
                if !self.warned.swap(true, Ordering::Relaxed) {
                    onetdns_core::warn!(event = "authority.sql_row_hash_unavailable", backend = dialect.name, %error, "The database could not hash zone rows; rereading the whole table every cycle");
                }
                rows.clear();
                return parse_all(dialect, texts);
            }
        };
        let digests: Vec<(String, [u8; 32])> = digests
            .into_iter()
            .map(|(origin, digest)| (origin, digest_of(&digest)))
            .collect();
        let stale: Vec<&str> = digests
            .iter()
            .filter(|(origin, digest)| rows.get(origin).is_none_or(|row| row.digest != *digest))
            .map(|(origin, _)| origin.as_str())
            .collect();
        let mut texts: HashMap<String, String> = HashMap::new();
        if !stale.is_empty() {
            if let Some(sql) = named_query(dialect, table, &stale) {
                texts = conn.rows(&sql)?.into_iter().collect();
            }
            // A row missing from the named read was deleted since, or its origin does not
            // round-trip as a literal; the whole table settles both.
            if !stale.iter().all(|origin| texts.contains_key(*origin)) {
                texts = conn.rows(&all_rows)?.into_iter().collect();
            }
        }

        let mut next = HashMap::with_capacity(digests.len());
        let mut zones = Vec::with_capacity(digests.len());
        let mut missing_origin = 0usize;
        for (origin, digest) in digests {
            let zone = match rows.get(&origin) {
                Some(row) if row.digest == digest => row.zone.clone(),
                _ => match texts.get(&origin) {
                    Some(text) => parse_row(dialect, &origin, text)?,
                    None => continue,
                },
            };
            missing_origin += usize::from(origin.is_empty());
            zones.push(zone.clone());
            next.insert(origin, Row { digest, zone });
        }
        *rows = next;
        Ok(Loaded {
            store: ZoneStore::from_iter(zones),
            missing_origin,
        })
    }
}

fn parse_all(dialect: &Dialect, texts: Vec<(String, String)>) -> Result<Loaded, String> {
    let missing_origin = texts.iter().filter(|(origin, _)| origin.is_empty()).count();
    Ok(Loaded {
        store: texts
            .iter()
            .map(|(origin, text)| parse_row(dialect, origin, text))
            .collect::<Result<_, _>>()?,
        missing_origin,
    })
}

/// An empty origin is the root.
fn parse_row(dialect: &Dialect, origin: &str, text: &str) -> Result<Zone, String> {
    let default_origin = if origin.is_empty() { "." } else { origin };
    parse_source_zone(text, default_origin).map_err(|e| format!("{}[{origin}]: {e}", dialect.name))
}

fn digest_query(dialect: &Dialect, table: &str) -> String {
    format!("SELECT origin, {} FROM {table}", dialect.digest)
}

/// Hashes what the server returned rather than decoding it, so an unexpected format still
/// compares correctly.
fn digest_of(text: &str) -> [u8; 32] {
    Sha256::digest(text.as_bytes()).into()
}

fn named_query(dialect: &Dialect, table: &str, origins: &[&str]) -> Option<String> {
    if origins.len() > MAX_NAMED_ROWS {
        return None;
    }
    let mut sql = format!("SELECT origin, zone FROM {table} WHERE origin IN (");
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
mod tests {
    use super::*;

    const DIALECT: Dialect = Dialect {
        name: "test",
        digest: "DIGEST(zone)",
        literal: |sql, text| {
            sql.push('<');
            onetdns_core::push_hex(sql, text.as_bytes());
            sql.push('>');
        },
    };

    /// A table in memory that answers the three queries the cache sends.
    struct Table {
        rows: Vec<(String, String)>,
        hashes: bool,
        sent: Vec<String>,
    }

    impl Table {
        fn new(rows: &[(&str, &str)]) -> Self {
            Table {
                rows: rows
                    .iter()
                    .map(|(origin, text)| (origin.to_string(), text.to_string()))
                    .collect(),
                hashes: true,
                sent: Vec::new(),
            }
        }
    }

    impl Query for Table {
        fn rows(&mut self, sql: &str) -> Result<Vec<(String, String)>, String> {
            self.sent.push(sql.to_string());
            if sql.starts_with("SELECT origin, DIGEST(zone)") {
                if !self.hashes {
                    return Err("no such function".into());
                }
                return Ok(self.rows.clone());
            }
            let named = sql.split_once(" WHERE origin IN (").map(|(_, list)| list);
            Ok(self
                .rows
                .iter()
                .filter(|(origin, _)| {
                    named.is_none_or(|list| {
                        let mut literal = String::from("<");
                        onetdns_core::push_hex(&mut literal, origin.as_bytes());
                        literal.push('>');
                        list.contains(&literal)
                    })
                })
                .cloned()
                .collect())
        }
    }

    fn zone_text(origin: &str, serial: u32) -> String {
        format!("$ORIGIN {origin}.\n@ 60 IN SOA ns hostmaster {serial} 60 60 3600 60\n@ 60 IN NS ns\nns 60 IN A 192.0.2.1\n")
    }

    fn origins(store: &ZoneStore) -> Vec<String> {
        let mut listed: Vec<String> = store
            .zones()
            .map(|zone| zone.origin().to_ascii_lower())
            .collect();
        listed.sort();
        listed
    }

    #[test]
    fn only_changed_rows_are_fetched_and_parsed() {
        let (a1, b1, b2, c1) = (
            zone_text("a.test", 1),
            zone_text("b.test", 1),
            zone_text("b.test", 2),
            zone_text("c.test", 1),
        );
        let mut table = Table::new(&[("a.test", &a1), ("b.test", &b1)]);
        let cache = RowCache::default();
        let first = cache.load(&mut table, &DIALECT, "zones").unwrap().store;
        assert!(
            !cache.changed(&mut table, &DIALECT, "zones"),
            "바뀐 행이 없는데 바뀌었다고 했다"
        );

        table.rows = vec![
            ("a.test".into(), a1.clone()),
            ("b.test".into(), b2),
            ("c.test".into(), c1),
        ];
        assert!(cache.changed(&mut table, &DIALECT, "zones"));
        table.sent.clear();
        let second = cache.load(&mut table, &DIALECT, "zones").unwrap().store;
        assert_eq!(origins(&second), ["a.test", "b.test", "c.test"]);
        assert_eq!(table.sent.len(), 2, "{:?}", table.sent);
        let mut literal = String::new();
        (DIALECT.literal)(&mut literal, "a.test");
        assert!(
            !table.sent[1].contains(&literal),
            "바뀌지 않은 행까지 가져왔다: {}",
            table.sent[1]
        );
        let find = |store: &ZoneStore, origin: &str| {
            store
                .zone_exact(&onetdns_proto::Name::from_str(origin).unwrap())
                .unwrap()
                .clone()
        };
        assert!(
            find(&second, "a.test").same_build(&find(&first, "a.test")),
            "바뀌지 않은 행을 다시 파싱했다"
        );
        assert_eq!(find(&second, "b.test").soa().serial, 2);

        table.rows.retain(|(origin, _)| origin != "c.test");
        assert!(
            cache.changed(&mut table, &DIALECT, "zones"),
            "지운 행을 알아채지 못했다"
        );
        let third = cache.load(&mut table, &DIALECT, "zones").unwrap().store;
        assert_eq!(origins(&third), ["a.test", "b.test"]);
        assert!(!cache.changed(&mut table, &DIALECT, "zones"));
    }

    #[test]
    fn a_row_the_named_read_misses_falls_back_to_the_whole_table() {
        let text = zone_text("a.test", 1);
        let mut table = Table::new(&[("a.test", &text)]);
        let cache = RowCache::default();
        // The named read matches nothing, as when an origin does not survive the literal.
        let broken = Dialect {
            literal: |sql, _| sql.push_str("<>"),
            ..DIALECT
        };
        let store = cache.load(&mut table, &broken, "zones").unwrap().store;
        assert_eq!(origins(&store), ["a.test"], "이름으로 못 읽은 행을 지웠다");
        assert_eq!(table.sent.last().unwrap(), "SELECT origin, zone FROM zones");
    }

    #[test]
    fn a_server_that_cannot_hash_gets_the_whole_table_every_time() {
        let text = zone_text("a.test", 1);
        let mut table = Table::new(&[("a.test", &text)]);
        table.hashes = false;
        let cache = RowCache::default();
        let store = cache.load(&mut table, &DIALECT, "zones").unwrap().store;
        assert_eq!(origins(&store), ["a.test"]);
        assert!(
            cache.changed(&mut table, &DIALECT, "zones"),
            "해시를 못 받았는데 그대로라고 했다"
        );
    }

    #[test]
    fn a_failed_load_keeps_the_previous_rows() {
        let good = zone_text("a.test", 1);
        let mut table = Table::new(&[("a.test", &good)]);
        let cache = RowCache::default();
        cache.load(&mut table, &DIALECT, "zones").unwrap();
        table.rows[0].1 = "not a zone".into();
        assert!(cache.load(&mut table, &DIALECT, "zones").is_err());
        table.rows[0].1 = good;
        assert!(
            !cache.changed(&mut table, &DIALECT, "zones"),
            "실패한 읽기가 이전 행을 지웠다"
        );
    }

    #[test]
    fn too_many_changed_rows_read_the_whole_table() {
        let texts: Vec<(String, String)> = (0..=MAX_NAMED_ROWS)
            .map(|index| {
                let origin = format!("z{index}.test");
                let text = zone_text(&origin, 1);
                (origin, text)
            })
            .collect();
        let rows: Vec<(&str, &str)> = texts
            .iter()
            .map(|(origin, text)| (origin.as_str(), text.as_str()))
            .collect();
        let mut table = Table::new(&rows);
        let cache = RowCache::default();
        let store = cache.load(&mut table, &DIALECT, "zones").unwrap().store;
        assert_eq!(store.len(), MAX_NAMED_ROWS + 1);
        assert_eq!(table.sent.last().unwrap(), "SELECT origin, zone FROM zones");
    }
}
