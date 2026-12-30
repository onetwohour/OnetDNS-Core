use super::*;
use crate::Zone;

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
    fn rows(
        &mut self,
        sql: &str,
        each: &mut dyn FnMut(&str, &str) -> Result<(), String>,
    ) -> Result<(), String> {
        self.sent.push(sql.to_string());
        let answer = self.answer(sql);
        if let Some(next) = self.next.take() {
            self.rows = next;
        }
        answer?
            .iter()
            .try_for_each(|(origin, value)| each(origin, value))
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
fn a_query_longer_than_the_server_reads_becomes_one_for_the_whole_table() {
    let text = zone_text("a.test", 1);
    let around = "SELECT origin, zone FROM zones WHERE origin IN ()".len();
    let queries = |dialect: Dialect| {
        let mut table = Table::new(&[("a.test", &text), ("a.test", &text)]);
        let store = RowCache::default()
            .poll("test", &mut table, &dialect, "zones")
            .unwrap();
        assert_eq!(origins(&store.unwrap()), ["a.test"]);
        table.sent.split_off(1)
    };
    let fits = queries(Dialect {
        literal: |sql, _| {
            let around = "SELECT origin, zone FROM zones WHERE origin IN ()".len();
            if !sql.contains('<') {
                sql.push_str("<612e74657374>");
                sql.push_str(&" ".repeat((MAX_QUERY - 1 - around).saturating_sub(16)));
            }
        },
        ..DIALECT
    });
    assert!(
        fits[0].len() > around && fits[0].len() < MAX_QUERY,
        "{}",
        fits[0].len()
    );
    let long = queries(Dialect {
        literal: |sql, _| sql.push_str(&" ".repeat(MAX_QUERY)),
        ..DIALECT
    });
    assert_eq!(long, ["SELECT origin, zone FROM zones"]);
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
