use super::*;

fn records(text: &str) -> Vec<(bool, Vec<&str>)> {
    let mut out = Vec::new();
    for_each_record(text, |omits_owner, fields| -> Result<(), ()> {
        out.push((omits_owner, fields.to_vec()));
        Ok(())
    })
    .unwrap();
    out
}

#[test]
fn comments_and_blank_lines_are_dropped() {
    assert_eq!(
        records("; header\n\n   \nwww A 192.0.2.1 ; web\n  ; indented comment\n"),
        [(false, vec!["www", "A", "192.0.2.1"])]
    );
}

#[test]
fn parentheses_join_lines_and_the_first_decides_the_owner() {
    let text = "@ SOA ns host (\n  1 ; serial\n  7200 )\n  NS ns\n";
    assert_eq!(
        records(text),
        [
            (false, vec!["@", "SOA", "ns", "host", "1", "7200"]),
            (true, vec!["NS", "ns"]),
        ]
    );
}

#[test]
fn quoted_and_escaped_text_keeps_its_parentheses_and_semicolons() {
    assert_eq!(
        records("a TXT \"x (y); z\" \\( \\;\n"),
        [(false, vec!["a", "TXT", "\"x (y); z\"", "\\(", "\\;"])]
    );
}

#[test]
fn only_whitespace_between_fields_is_dropped() {
    assert_eq!(
        records("a  TXT\t\"b  c\"d\\   ; note\r\nb TXT e\\ \nc SOA ns host(1\n 2)\u{a0}\u{e9}\n"),
        [
            (false, vec!["a", "TXT", "\"b  c\"d\\ "]),
            (false, vec!["b", "TXT", "e\\ "]),
            (false, vec!["c", "SOA", "ns", "host", "1", "2", "\u{e9}"]),
        ]
    );
}

#[test]
fn a_string_and_an_escape_end_with_their_line() {
    assert_eq!(
        records("a TXT ( \"open\n next )\nb TXT \\\r\nc TXT \\\u{e9}x\n"),
        [
            (false, vec!["a", "TXT", "\"open", "next"]),
            (false, vec!["b", "TXT", "\\"]),
            (false, vec!["c", "TXT", "\\\u{e9}x"]),
        ]
    );
}

#[test]
fn a_leading_bom_and_an_unclosed_group_do_not_lose_records() {
    assert_eq!(
        records("\u{feff}www A 192.0.2.1\nlast TXT ( \"cut\"\n"),
        [
            (false, vec!["www", "A", "192.0.2.1"]),
            (false, vec!["last", "TXT", "\"cut\""]),
        ]
    );
}

#[test]
fn a_stray_closing_parenthesis_does_not_end_the_next_group() {
    assert_eq!(
        records("a A 192.0.2.1 )\nb SOA ns host ( 1\n  2 )\n"),
        [
            (false, vec!["a", "A", "192.0.2.1"]),
            (false, vec!["b", "SOA", "ns", "host", "1", "2"]),
        ]
    );
}

#[test]
fn an_error_stops_the_walk() {
    let mut seen = 0;
    let result = for_each_record("a\nb\nc\n", |_, _| {
        seen += 1;
        if seen == 2 {
            Err("stop")
        } else {
            Ok(())
        }
    });
    assert_eq!((result, seen), (Err("stop"), 2));
}

#[test]
fn record_data_that_would_be_cut_short_has_no_fields() {
    assert_eq!(fields("10 mail"), Some(vec!["10", "mail"]));
    assert_eq!(fields("( 1\n2 )"), Some(vec!["1", "2"]));
    assert_eq!(fields(""), Some(vec![]));
    assert_eq!(fields("a; b"), None);
    assert_eq!(fields("( 1"), None);
}

#[test]
fn a_string_loses_its_quotes_and_escapes() {
    let read = |field: &str| {
        let mut out = vec![b'>'];
        read_string(field, &mut out).map(|()| out[1..].to_vec())
    };
    for (field, expected) in [
        ("plain", Some(&b"plain"[..])),
        ("\"a b\"", Some(b"a b")),
        ("a\"b c\"d", Some(b"ab cd")),
        ("\"\"", Some(b"")),
        (r"a\010b", Some(b"a\nb")),
        (r#"\"\\"#, Some(b"\"\\")),
        (r"\2551", Some(b"\xff1")),
        (r"\/15", Some(b"/15")),
        (r"\:15", Some(b":15")),
        ("\u{e9}", Some("\u{e9}".as_bytes())),
        ("\"open", None),
        ("end\\", None),
        (r"\256", None),
        (r"\12", None),
        (r"\1a", None),
        (r"\1/5", None),
        (r"\1:5", None),
        (r"\12/", None),
        (r"\12:", None),
    ] {
        assert_eq!(read(field).as_deref(), expected, "{field}");
    }
}
