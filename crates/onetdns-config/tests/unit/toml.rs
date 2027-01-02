use super::*;

#[test]
fn scalars_and_arrays() {
    let v = parse(
        r#"
            # 주석
            listen = ["127.0.0.1:53", "::1:53"]
            cache_size = 4096
            rate = 1.5
            on = true
            name = "onetdns"
            "#,
    )
    .unwrap();
    assert_eq!(v.get("cache_size").unwrap().as_int(), Some(4096));
    assert_eq!(v.get("on").unwrap().as_bool(), Some(true));
    assert_eq!(v.get("name").unwrap().as_str(), Some("onetdns"));
    assert_eq!(v.get("listen").unwrap().as_array().unwrap().len(), 2);
}

#[test]
fn inline_tables_and_nested_arrays() {
    let v = parse(
        r#"
            rewrites = [{ domain = "router.lan", answer = "192.168.1.1" }, { domain = "x", answer = "1.2.3.4" }]
            local_a = [["router.lan", "192.168.1.1"]]
            "#,
    )
    .unwrap();
    let rw = v.get("rewrites").unwrap().as_array().unwrap();
    assert_eq!(rw.len(), 2);
    assert_eq!(rw[0].get("domain").unwrap().as_str(), Some("router.lan"));
    let la = v.get("local_a").unwrap().as_array().unwrap();
    assert_eq!(la[0].as_array().unwrap()[0].as_str(), Some("router.lan"));
}

#[test]
fn array_of_tables() {
    let v = parse(
        r#"
            mode = "public"
            [[clients]]
            name = "kid"
            ids = ["192.168.1.50/32"]
            [[clients]]
            name = "tv"
            "#,
    )
    .unwrap();
    assert_eq!(v.get("mode").unwrap().as_str(), Some("public"));
    let clients = v.get("clients").unwrap().as_array().unwrap();
    assert_eq!(clients.len(), 2);
    assert_eq!(clients[0].get("name").unwrap().as_str(), Some("kid"));
    assert_eq!(clients[1].get("name").unwrap().as_str(), Some("tv"));
}

#[test]
fn multiline_array() {
    let v = parse("blocklists = [\n  \"a.txt\",\n  \"b.txt\",\n]\n").unwrap();
    assert_eq!(v.get("blocklists").unwrap().as_array().unwrap().len(), 2);
}

#[test]
fn preserves_utf8_and_unicode_escape() {
    let v = parse("name = \"한글 경로/사용자\"\nescaped = \"\\uD55C\\uAE00\"\n").unwrap();
    assert_eq!(
        v.get("name").and_then(Value::as_str),
        Some("한글 경로/사용자")
    );
    assert_eq!(v.get("escaped").and_then(Value::as_str), Some("한글"));
}

#[test]
fn a_unicode_escape_is_hex_digits_of_a_character() {
    let read = |escape: &str| {
        let value = parse(&format!("x = \"{escape}\"\n")).ok()?;
        value.get("x")?.as_str().map(str::to_owned)
    };
    for (escape, character) in [
        (r"\u0041", "A"),
        (r"\uaE00", "글"),
        (r"\U0001F600", "\u{1f600}"),
    ] {
        assert_eq!(read(escape).as_deref(), Some(character), "{escape}");
    }
    for refused in [
        r"\u+041",
        r"\u004:",
        r"\u004G",
        r"\u004",
        r"\U0000041",
        r"\uD800",
        r"\U00110000",
    ] {
        assert_eq!(read(refused), None, "{refused}");
    }
    assert!(parse(r#"x = "\u004"#).is_err());
}

#[test]
fn a_bare_key_ends_at_punctuation() {
    let taken = |c: &char| {
        let key = c.to_string();
        parse(&format!("{key} = 1\n")).is_ok_and(|table| table.get(&key).is_some())
    };
    let bare: String = (0..=127).map(char::from).filter(taken).collect();
    assert_eq!(
        bare,
        "-.0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ_abcdefghijklmnopqrstuvwxyz"
    );
}

#[test]
fn a_number_is_read_from_digits_alone() {
    for (value, refused) in [
        ("/1", "Unrecognized value"),
        (":1", "Unrecognized value"),
        ("1/", "Unexpected character '/'"),
        ("1:", "Unexpected character ':'"),
    ] {
        let error = parse(&format!("x = {value}\n")).unwrap_err();
        assert!(error.contains(refused), "{value}: {error}");
    }
}

#[test]
fn duplicate_keys_are_rejected() {
    assert!(parse("do_udp = true\ndo_udp = false\n").is_err());
    assert!(parse("x = { a = 1, a = 2 }\n").is_err());
    assert!(parse("[server]\na = 1\n[server]\nb = 2\n").is_err());
}

#[test]
fn separators_and_line_boundaries_are_strict() {
    assert!(parse("x = [1 2]\n").is_err());
    assert!(parse("x = { a = 1 b = 2 }\n").is_err());
    assert!(parse("a = 1 b = 2\n").is_err());
    assert!(parse("a = 1,\nb = 2\n").is_err());

    assert!(parse("x = [1, 2,]\n").is_ok());
    assert!(parse("x = { a = 1, b = 2 }\n").is_ok());
}

#[test]
fn excessive_nesting_is_rejected_without_stack_exhaustion() {
    let nested = |open: &str, depth: usize| {
        let close = if open == "[" { "]" } else { "}" };
        format!("x = {}0{}\n", open.repeat(depth), close.repeat(depth))
    };
    for open in ["[", "{x="] {
        assert!(parse(&nested(open, MAX_NESTING + 1)).is_err());
        let deepest = nested(open, MAX_NESTING);
        let run = move || {
            let value = parse(&deepest).unwrap();
            assert_eq!(value.clone(), value);
            assert!(!format!("{value:?}").is_empty());
        };
        let thread = std::thread::Builder::new().stack_size((1 << 20) / 4);
        thread.spawn(run).unwrap().join().unwrap();
    }
}

#[test]
fn utf8_bom_prefixed_document_parses() {
    let body = "listen = [\"127.0.0.1:53\"]\n[server]\nport = 53\n";
    let with_bom = format!("\u{feff}{body}");
    assert_eq!(parse(&with_bom).unwrap(), parse(body).unwrap());
}

#[test]
fn top_entries_spans_stay_original_relative_with_bom() {
    let body = "a = \"x\"\n[server]\nport = 53\n";
    let src = format!("\u{feff}{body}");
    let entries = top_entries(&src).unwrap();
    assert_eq!(entries.len(), top_entries(body).unwrap().len());
    match &entries[0] {
        TopEntry::Assign { start, end, .. } => {
            assert_eq!(&src[*start..*end], "a = \"x\"\n");
        }
        other => panic!("Assign 기대: {other:?}"),
    }
    match &entries[1] {
        TopEntry::Header { start, end, .. } => {
            assert_eq!(&src[*start..*end], "[server]\n");
        }
        other => panic!("Header 기대: {other:?}"),
    }
}

#[test]
fn top_entries_spans_cover_exact_source_slices() {
    let src = "# 헤더 주석\na = \"val ] ue # not-comment\"\nlist = [\n  \"x]y\",  # 주석\n  \"z\",\n]\n[server]\nport = 53\n[[clients]]\nname = \"kid\"\n";
    let entries = top_entries(src).unwrap();
    let slice = |s: usize, e: usize| &src[s..e];
    match &entries[0] {
        TopEntry::Assign {
            key, start, end, ..
        } => {
            assert_eq!(key, "a");
            assert_eq!(slice(*start, *end), "a = \"val ] ue # not-comment\"\n");
        }
        other => panic!("Assign 기대: {other:?}"),
    }
    match &entries[1] {
        TopEntry::Assign {
            key,
            start,
            end,
            value,
            ..
        } => {
            assert_eq!(key, "list");
            assert!(slice(*start, *end).starts_with("list = [\n"));
            assert!(slice(*start, *end).ends_with("]\n"), "여러 줄 배열 span");
            assert_eq!(value.as_array().unwrap().len(), 2);
        }
        other => panic!("Assign 기대: {other:?}"),
    }
    match &entries[2] {
        TopEntry::Header {
            name,
            is_array,
            start,
            end,
        } => {
            assert_eq!(name, "server");
            assert!(!is_array);
            assert_eq!(slice(*start, *end), "[server]\n");
        }
        other => panic!("Header 기대: {other:?}"),
    }
    match &entries[3] {
        TopEntry::Assign { key, table, .. } => {
            assert_eq!(key, "port");
            assert_eq!(*table, Some(2));
        }
        other => panic!("Assign 기대: {other:?}"),
    }
    match &entries[4] {
        TopEntry::Header { name, is_array, .. } => {
            assert_eq!(name, "clients");
            assert!(is_array);
        }
        other => panic!("Header 기대: {other:?}"),
    }
    match &entries[5] {
        TopEntry::Assign {
            key, table, value, ..
        } => {
            assert_eq!(key, "name");
            assert_eq!(*table, Some(4));
            assert_eq!(value.as_str(), Some("kid"));
        }
        other => panic!("Assign 기대: {other:?}"),
    }
}

#[test]
fn top_entries_rejects_what_parse_rejects() {
    for bad in [
        "do_udp = true\ndo_udp = false\n",
        "[server]\na = 1\n[server]\nb = 2\n",
        "a = 1 b = 2\n",
        "x = [1 2]\n",
    ] {
        assert!(parse(bad).is_err(), "parse: {bad}");
        assert!(top_entries(bad).is_err(), "top_entries: {bad}");
    }
}
