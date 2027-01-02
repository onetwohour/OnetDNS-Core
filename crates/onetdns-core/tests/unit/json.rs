use super::*;

#[test]
fn parse_object_array() {
    let j = parse(r#"{"domains":[["a.com",5],["b.net",3]],"n":42}"#).unwrap();
    assert_eq!(j.get("n").unwrap().as_num(), Some(42.0));
    let d = j.get("domains").unwrap().as_array().unwrap();
    assert_eq!(d[0].as_array().unwrap()[0].as_str(), Some("a.com"));
    assert_eq!(d[1].as_array().unwrap()[1].as_num(), Some(3.0));
}

#[test]
fn a_value_round_trips_through_its_text() {
    let source = r#"{"a":[1,2.5,-3,true,false,null],"b":{"c":"x\"y\n\u0001"},"d":[]}"#;
    let value = parse(source).unwrap();
    assert_eq!(parse(&value.to_string()).unwrap(), value);
    assert_eq!(Json::Num(f64::NAN).to_string(), "null");
    assert_eq!(Json::Num(1e19).to_string().parse(), Ok(1e19));
}

#[test]
fn escape_quotes() {
    assert_eq!(escape("a\"b").to_string(), "\"a\\\"b\"");
    assert_eq!(escape("a\\c\n\u{1}").to_string(), "\"a\\\\c\\n\\u0001\"");
    assert_eq!(escape("\u{8}\u{c}").to_string(), "\"\\b\\f\"");
}

#[test]
fn every_control_character_is_escaped() {
    for control in (0..0x20).map(char::from) {
        let text = escape(control).to_string();
        assert!(text.bytes().all(|byte| byte >= 0x20), "{control:?}");
        assert_eq!(parse(&text), Ok(Json::Str(control.to_string().into())));
    }
}

#[test]
fn text_made_in_pieces_is_escaped_as_one_string() {
    let pieces = format_args!("{}\"{}\n", 'é', 1).to_string();
    assert_eq!(
        escape(format_args!("{}\"{}\n", 'é', 1)).to_string(),
        escape(pieces).to_string()
    );
    assert_eq!(
        escape(format_args!("{}\"{}\n", 'é', 1)).to_string(),
        "\"é\\\"1\\n\""
    );
}

#[test]
fn lists_and_objects_are_written_an_item_at_a_time() {
    let none: [&str; 0] = [];
    assert_eq!(strings(none).to_string(), "[]");
    assert_eq!(strings(["a", "b\""]).to_string(), "[\"a\",\"b\\\"\"]");
    let squares = array(1..=3, |n, out| write!(out, "{}", n * n));
    assert_eq!(squares.to_string(), "[1,4,9]");
    let fields = object([("a", 1), ("b", 2)], |(key, value), out| {
        write!(out, "{}:{value}", escape(key))
    });
    assert_eq!(fields.to_string(), "{\"a\":1,\"b\":2}");
    assert_eq!(nullable(Some(escape("x"))).to_string(), "\"x\"");
    assert_eq!(nullable(None::<u8>).to_string(), "null");
}

#[test]
fn a_list_stops_at_the_item_that_does_not_fit() {
    struct Room(usize);

    impl fmt::Write for Room {
        fn write_str(&mut self, text: &str) -> fmt::Result {
            self.0 = self.0.checked_sub(text.len()).ok_or(fmt::Error)?;
            Ok(())
        }
    }

    let asked = std::cell::Cell::new(0);
    let endless = array(0.., |_, out| {
        asked.set(asked.get() + 1);
        out.write_char('7')
    });
    assert!(write!(Room(10), "{endless}").is_err());
    assert_eq!(asked.get(), 5);
}

#[test]
fn rejects_truncated_and_invalid_unicode_escapes_without_panicking() {
    for input in [
        r#""\u"#,
        r#""\u12"#,
        r#""\ud800"#,
        r#""\ud800\u0041"#,
        r#""\udc00"#,
    ] {
        assert!(parse(input).is_err(), "accepted invalid input: {input:?}");
    }
    assert_eq!(parse(r#""\ud83d\ude00""#).unwrap().as_str(), Some("😀"));
}

#[test]
fn preserves_utf8_and_rejects_trailing_data() {
    assert_eq!(parse(r#""한글""#).unwrap().as_str(), Some("한글"));
    assert!(parse("null true").is_err());
}

#[test]
fn a_comma_comes_only_between_items() {
    for input in [
        "[1,]",
        "[1 , ]",
        "[,]",
        "[,1]",
        "[1,,2]",
        r#"{"a":1,}"#,
        r#"{"a":1 , }"#,
        "{,}",
        r#"{,"a":1}"#,
        r#"{"a":1,,"b":2}"#,
        r#"{"a":[1,],"b":2}"#,
    ] {
        assert!(
            parse(input).is_err(),
            "쉼표가 어긋난 입력을 받았습니다: {input}"
        );
    }
    assert_eq!(parse(" [ ] ").unwrap(), Json::Arr(Vec::new()));
    assert_eq!(parse(" { } ").unwrap(), Json::Obj(Vec::new()));
    assert_eq!(
        parse(r#"{ "a" : [ 1 , 2 ] , "b" : { } }"#)
            .unwrap()
            .to_string(),
        r#"{"a":[1,2],"b":{}}"#
    );
}

#[test]
fn a_long_string_of_wide_characters_parses_in_one_pass() {
    let text = format!("\"{}\"", "한".repeat(200_000));
    let started = std::time::Instant::now();
    assert_eq!(parse(&text).unwrap().as_str().map(str::len), Some(600_000));
    assert!(
        started.elapsed() < std::time::Duration::from_secs(5),
        "긴 문자열을 읽는 데 {:?} 걸렸습니다",
        started.elapsed()
    );
}

#[test]
fn rejects_excessive_depth_and_duplicate_keys() {
    let nested = |depth: usize| format!("{}{}", "[".repeat(depth), "]".repeat(depth));
    assert!(parse(&nested(MAX_JSON_DEPTH)).is_ok());
    assert!(parse(&nested(MAX_JSON_DEPTH + 1)).is_err());
    assert!(parse(r#"{"same":1,"same":2}"#).is_err());
}

#[test]
fn the_deepest_value_takes_a_quarter_of_the_smallest_stack_at_most() {
    let deepest = "{\"a\":".repeat(MAX_JSON_DEPTH) + "1" + &"}".repeat(MAX_JSON_DEPTH);
    let run = move || {
        let value = parse(&deepest).unwrap();
        assert_eq!(value.clone(), value);
        assert_eq!(value.to_string(), deepest);
        assert!(!format!("{value:?}").is_empty());
    };
    let thread = std::thread::Builder::new().stack_size((1 << 20) / 4);
    thread.spawn(run).unwrap().join().unwrap();
}

#[test]
fn brackets_in_a_string_cost_what_other_text_costs() {
    let text = |byte: &str| format!("[\"{}\"]", byte.repeat(1000));
    assert_eq!(memory_bound(&text("[")), memory_bound(&text("a")));
    assert_eq!(memory_bound(&text("{")), memory_bound(&text("a")));
}

#[test]
fn only_the_size_bounds_how_many_items_fit() {
    let array = format!("[{}0]", "0,".repeat(299_999));
    assert_eq!(
        parse(&array).unwrap().as_array().map(<[Json]>::len),
        Some(300_000)
    );
    let object = format!(
        "{{{}}}",
        (0..150_000)
            .map(|key| format!("\"{key}\":0"))
            .collect::<Vec<_>>()
            .join(",")
    );
    let Json::Obj(entries) = parse_with_limit(&object, object.len()).unwrap() else {
        panic!("not an object");
    };
    assert_eq!(entries.len(), 150_000);
    assert!(parse_with_limit(&object, object.len() - 1).is_err());
}

#[test]
fn numbers_follow_json_grammar_and_integer_conversion_is_exact() {
    for input in ["01", "-", "1.", "1e", "1e+", "+1", "1e400"] {
        assert!(parse(input).is_err(), "accepted invalid number: {input}");
    }
    assert_eq!(parse("53").unwrap().as_u64(), Some(53));
    assert_eq!(parse("53.0").unwrap().as_u64(), Some(53));
    assert_eq!(parse("53.9").unwrap().as_u64(), None);
    assert_eq!(parse("-1").unwrap().as_u64(), None);
    assert_eq!(parse("9007199254740992").unwrap().as_u64(), None);
}

#[test]
fn a_character_beside_the_digits_is_no_part_of_a_number() {
    for beside in ['/', ':'] {
        let refusal = |text: String| parse(&text).unwrap_err();
        assert!(refusal(beside.to_string()).starts_with("Unexpected '"));
        let integer = "Invalid integer part in JSON number";
        assert_eq!(refusal(format!("-{beside}")), integer);
        for number in ["1", "0", "-1", "1.5", "1e5"] {
            let text = format!("{number}{beside}");
            assert_eq!(refusal(text), "Trailing data after JSON", "{number}");
        }
    }
    let unprintable = parse("\u{7f}").unwrap_err();
    assert!(unprintable.starts_with("Unexpected byte 0x7f"));
}

#[test]
fn only_a_string_with_an_escape_is_copied() {
    let text = r#"{"이름":"가나","\u0061":"b\nc"}"#;
    let Ok(Json::Obj(fields)) = parse(text) else {
        panic!("객체를 읽지 못했습니다");
    };
    let strings = fields.iter().flat_map(|(key, value)| match value {
        Json::Str(value) => [key, value],
        _ => panic!("문자열이 아닙니다"),
    });
    let copied: Vec<_> = strings
        .map(|text| (&**text, matches!(text, Cow::Owned(_))))
        .collect();
    let expected = [
        ("이름", false),
        ("가나", false),
        ("a", true),
        ("b\nc", true),
    ];
    assert_eq!(copied, expected);

    let bound = memory_bound(r#"["ab"]"#);
    assert_eq!(memory_bound(r#"["abcdefgh"]"#), bound);
    assert_eq!(memory_bound(r#"["ab\n"]"#), bound + r"ab\n".len());
}

#[test]
fn a_unicode_escape_takes_four_hexadecimal_digits() {
    assert_eq!(parse(r#""\u00eF1""#), Ok(Json::Str("ï1".into())));
    assert_eq!(parse(r#""\ud83D\uDe00!""#), Ok(Json::Str("😀!".into())));
    for refused in [
        r#""\u+041""#,
        r#""\u004""#,
        r#""\u004g""#,
        r#""\u가""#,
        r#""\ud83d""#,
        r#""\ud83d\u+e00""#,
        r#""\ud83d\n""#,
        r#""\ud83d\u0041""#,
        r#""\ud83d\ue000""#,
        r#""\ude00""#,
    ] {
        assert!(parse(refused).is_err(), "{refused}");
    }
}

#[test]
fn a_string_takes_only_the_escapes_of_the_grammar() {
    let read = |escaped: char| {
        parse(&format!(r#""\{escaped}""#))
            .ok()
            .map(|text| text.to_string())
    };
    let accepted: String = ('\0'..='\x7f')
        .filter(|escaped| read(*escaped).is_some())
        .collect();
    assert_eq!(accepted, r#""/\bfnrt"#);
    assert_eq!(
        parse(r#""\"\/\\\b\f\n\r\t""#),
        Ok(Json::Str("\"/\\\u{8}\u{c}\n\r\t".into()))
    );
}

#[test]
fn a_string_holds_no_bare_control_character() {
    let refused = ('\0'..='\x7f').filter(|text| parse(&format!(r#""a{text}b""#)).is_err());
    assert!(refused.eq(('\0'..' ').chain(['"'])));
}

#[test]
fn a_string_without_its_closing_quote_is_refused() {
    for open in ["\"", "\"abc", r#""abc\""#, r#"["a","b]"#, r#"{"a"#] {
        let refused = parse(open).unwrap_err();
        assert_eq!(refused, "String is missing its closing quote", "{open}");
    }
}
