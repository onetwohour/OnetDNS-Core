use super::*;

#[test]
fn a_word_ends_at_a_character_no_name_holds() {
    let words: String = (0..=127).map(char::from).filter(|&c| in_word(c)).collect();
    assert_eq!(
        words,
        "$0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ_abcdefghijklmnopqrstuvwxyz"
    );
    assert!(in_word('\u{80}') && in_word('한'));
}

#[test]
fn each_stored_column_counts_once() {
    for (sql, want) in [
        (
            "CREATE TABLE zones (origin TEXT, zone TEXT)",
            &["origin", "zone"][..],
        ),
        (
            "CREATE TABLE t (\"id\" INTEGER PRIMARY KEY, [origin] TEXT, `zone` TEXT, PRIMARY KEY(id))",
            &["id", "origin", "zone"],
        ),
        (
            "CREATE TABLE t(origin TEXT, cost DECIMAL(10,2) DEFAULT (1+(2)), zone TEXT)",
            &["origin", "cost", "zone"],
        ),
        (
            "CREATE TABLE \"a(b\" (\"a \"\"b\"\", (c\" TEXT DEFAULT 'it''s, (', [x,y] TEXT, zone)",
            &["a \"b\", (c", "x,y", "zone"],
        ),
        (
            "CREATE TABLE t (origin TEXT, -- the name, as in DNS (no dot)\n /* , old ( */ zone TEXT)",
            &["origin", "zone"],
        ),
        (
            "CREATE TABLE t (v GENERATED ALWAYS AS (upper(origin)) VIRTUAL, w TEXT AS ('x') NOT NULL, \
             s TEXT AS (1) STORED, origin, zone)",
            &["s", "origin", "zone"],
        ),
        (
            "CREATE TABLE t (origin, \"check\", zone, CHECK (zone <> ''), CONSTRAINT one UNIQUE (origin))",
            &["origin", "check", "zone"],
        ),
        ("CREATE TABLE t (영역, zone)", &["영역", "zone"]),
        ("CREATE TABLE t", &[]),
        ("", &[]),
        ("CREATE TABLE t (origin, \"zone", &["origin", "zone"]),
    ] {
        assert_eq!(stored_columns(sql), want, "{sql}");
    }
}
