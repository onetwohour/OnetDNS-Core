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
mod tests {
    use super::*;

    const DIALECT: Dialect = Dialect {
        digest: "DIGEST(zone)",
        literal: |sql, text| {
            sql.push('<');
            onetdns_core::push_hex(sql, text.as_bytes());
            sql.push('>');
        },
    };

    type TableRows = Vec<(String, String)>;

    /// A table in memory that answers the three queries a poll sends.
    struct Table {
        rows: TableRows,
        hashes: bool,
        /// What the rows become once the next query is answered.
        next: Option<TableRows>,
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
                next: None,
                sent: Vec::new(),
            }
        }

        fn answer(&self, sql: &str) -> Result<TableRows, String> {
            if sql.starts_with("SELECT origin, DIGEST(zone)") {
                if !self.hashes {
                    return Err("no such function".into());
                }
                let hashed = self.rows.iter().map(|(origin, text)| {
                    use sha2::Digest;
                    let mut hex = String::new();
                    onetdns_core::push_hex(&mut hex, &sha2::Sha256::digest(text.as_bytes()));
                    (origin.clone(), hex)
                });
                return Ok(hashed.collect());
            }
            let named = sql.split_once(" WHERE origin IN (").map(|(_, list)| list);
            Ok(self
                .rows
                .iter()
                .filter(|(origin, _)| {
                    named.is_none_or(|list| {
                        let mut literal = String::new();
                        (DIALECT.literal)(&mut literal, origin);
                        list.contains(&literal)
                    })
                })
                .cloned()
                .collect())
        }
    }

    impl Query for Table {
        fn rows(&mut self, sql: &str) -> Result<TableRows, String> {
            self.sent.push(sql.to_string());
            let answer = self.answer(sql);
            if let Some(next) = self.next.take() {
                self.rows = next;
            }
            answer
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

    fn find(store: &ZoneStore, origin: &str) -> Zone {
        let origin = onetdns_proto::Name::from_str(origin).unwrap();
        store.zone_exact(&origin).unwrap().clone()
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
        let mut cache = RowCache::default();
        let mut poll = |table: &mut Table| {
            table.sent.clear();
            cache.poll("test", table, &DIALECT, "zones").unwrap()
        };
        let first = poll(&mut table).unwrap();
        assert!(
            poll(&mut table).is_none(),
            "바뀐 행이 없는데 바뀌었다고 했다"
        );
        assert_eq!(table.sent.len(), 1, "{:?}", table.sent);

        table.rows = vec![
            ("a.test".into(), a1.clone()),
            ("b.test".into(), b2),
            ("c.test".into(), c1),
        ];
        let second = poll(&mut table).unwrap();
        assert_eq!(origins(&second), ["a.test", "b.test", "c.test"]);
        assert_eq!(table.sent.len(), 2, "{:?}", table.sent);
        let mut literal = String::new();
        (DIALECT.literal)(&mut literal, "a.test");
        assert!(
            !table.sent[1].contains(&literal),
            "바뀌지 않은 행까지 가져왔다: {}",
            table.sent[1]
        );
        assert!(
            find(&second, "a.test").same_build(&find(&first, "a.test")),
            "바뀌지 않은 행을 다시 파싱했다"
        );
        assert_eq!(find(&second, "b.test").soa().serial, 2);

        table.rows.retain(|(origin, _)| origin != "c.test");
        let third = poll(&mut table).expect("지운 행을 알아채지 못했다");
        assert_eq!(origins(&third), ["a.test", "b.test"]);
        assert!(poll(&mut table).is_none());
    }

    #[test]
    fn a_row_the_named_read_misses_falls_back_to_the_whole_table() {
        let text = zone_text("a.test", 1);
        let mut table = Table::new(&[("a.test", &text)]);
        // The named read matches nothing, as when an origin does not survive the literal.
        let broken = Dialect {
            literal: |sql, _| sql.push_str("<>"),
            ..DIALECT
        };
        let store = RowCache::default()
            .poll("test", &mut table, &broken, "zones")
            .unwrap()
            .unwrap();
        assert_eq!(origins(&store), ["a.test"], "이름으로 못 읽은 행을 지웠다");
        assert_eq!(table.sent.last().unwrap(), "SELECT origin, zone FROM zones");
    }

    #[test]
    /// The second query reads the table as it is by then, which is not what the hashes told of.
    fn a_row_put_back_after_it_changed_between_the_queries_is_read_again() {
        let (old, new) = (zone_text("a.test", 1), zone_text("a.test", 2));
        let mut table = Table::new(&[("a.test", &old)]);
        table.next = Some(vec![("a.test".into(), new)]);
        let mut cache = RowCache::default();
        let mut poll = |table: &mut Table| cache.poll("test", table, &DIALECT, "zones").unwrap();
        let first = poll(&mut table).unwrap();
        assert_eq!(find(&first, "a.test").soa().serial, 2);

        table.rows[0].1 = old;
        let second = poll(&mut table).expect("되돌린 행을 이미 읽은 것으로 봤습니다");
        assert_eq!(find(&second, "a.test").soa().serial, 1);
    }

    #[test]
    fn a_server_that_cannot_hash_gets_the_whole_table_every_time() {
        let text = zone_text("a.test", 1);
        let mut table = Table::new(&[("a.test", &text)]);
        table.hashes = false;
        let mut cache = RowCache::default();
        let mut poll = |table: &mut Table| cache.poll("test", table, &DIALECT, "zones").unwrap();
        assert_eq!(origins(&poll(&mut table).unwrap()), ["a.test"]);
        assert!(
            poll(&mut table).is_none(),
            "같은 표를 다시 읽고 바뀌었다고 했다"
        );
        table.rows[0].1 = zone_text("a.test", 2);
        assert!(
            poll(&mut table).is_some(),
            "해시 없이 바뀐 행을 알아채지 못했다"
        );

        table.hashes = true;
        table.rows.clear();
        let emptied = poll(&mut table).expect("해시가 돌아온 뒤 빈 표를 그대로라고 했습니다");
        assert!(emptied.is_empty());
        assert!(poll(&mut table).is_none());
    }

    #[test]
    fn a_failed_poll_keeps_the_previous_rows() {
        let good = zone_text("a.test", 1);
        let mut table = Table::new(&[("a.test", &good)]);
        let mut cache = RowCache::default();
        let mut poll = |table: &mut Table| cache.poll("test", table, &DIALECT, "zones");
        poll(&mut table).unwrap();
        table.rows[0].1 = "not a zone".into();
        assert!(poll(&mut table).is_err());
        table.rows[0].1 = good;
        assert!(
            poll(&mut table).unwrap().is_none(),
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
        let store = RowCache::default()
            .poll("test", &mut table, &DIALECT, "zones")
            .unwrap()
            .unwrap();
        assert_eq!(store.len(), MAX_NAMED_ROWS + 1);
        assert_eq!(table.sent.last().unwrap(), "SELECT origin, zone FROM zones");
    }

    #[test]
    fn a_table_name_cannot_carry_sql() {
        assert!(check_table("zones").is_ok());
        assert!(check_table("schema.zones").is_ok());
        assert!(check_table("").is_err());
        let mut table = Table::new(&[]);
        assert!(RowCache::default()
            .poll("test", &mut table, &DIALECT, "zones; DROP TABLE x")
            .is_err());
        assert!(table.sent.is_empty(), "{:?}", table.sent);
    }
}
