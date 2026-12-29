//! JSON parser and serializer for the control API, the etcd client, and dashboard data. Input is
//! untrusted, so its size and depth are bounded; without the bounds one short input could recurse
//! without limit or exhaust memory. Item counts are not: nesting splits items across containers,
//! so only the size bounds them all.

/// The largest integer a JSON number, an f64 here, holds exactly.
pub const MAX_SAFE_INTEGER: u64 = (1 << 53) - 1;

/// Objects are a Vec, not a map, to keep key order; reordering would change signed bodies and
/// human-readable output on every write. Duplicate keys are rejected at parse time.
#[derive(Debug, Clone, PartialEq)]
#[allow(dead_code)]
pub enum Json {
    Null,
    Bool(bool),
    Num(f64),
    Str(String),
    Arr(Vec<Json>),
    Obj(Vec<(String, Json)>),
}

impl Json {
    pub fn get(&self, key: &str) -> Option<&Json> {
        match self {
            Json::Obj(m) => m.iter().find(|(k, _)| k == key).map(|(_, v)| v),
            _ => None,
        }
    }
    pub fn as_array(&self) -> Option<&[Json]> {
        match self {
            Json::Arr(a) => Some(a),
            _ => None,
        }
    }
    pub fn as_str(&self) -> Option<&str> {
        match self {
            Json::Str(s) => Some(s),
            _ => None,
        }
    }
    pub fn as_num(&self) -> Option<f64> {
        match self {
            Json::Num(n) => Some(*n),
            _ => None,
        }
    }

    /// Only exact non-negative integers. JSON numbers are f64 and cannot hold integers past 2^53
    /// exactly; converting past that would silently change the value, so out-of-range, fractional,
    /// and non-finite values are all rejected.
    pub fn as_u64(&self) -> Option<u64> {
        let number = self.as_num()?;
        (number.is_finite()
            && number >= 0.0
            && number.fract() == 0.0
            && number <= MAX_SAFE_INTEGER as f64)
            .then_some(number as u64)
    }
    pub fn as_bool(&self) -> Option<bool> {
        match self {
            Json::Bool(b) => Some(*b),
            _ => None,
        }
    }

    /// parse reads the result back to the same value. Non-finite numbers, absent from JSON, are
    /// written as null.
    pub fn to_text(&self) -> String {
        let mut out = String::new();
        self.write_text(&mut out);
        out
    }

    fn write_text(&self, out: &mut String) {
        match self {
            Json::Null => out.push_str("null"),
            Json::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
            Json::Num(n) if !n.is_finite() => out.push_str("null"),
            Json::Num(n) if n.fract() == 0.0 && n.abs() < 9.0e15 => {
                out.push_str(&(*n as i64).to_string())
            }
            Json::Num(n) => out.push_str(&n.to_string()),
            Json::Str(s) => out.push_str(&escape(s)),
            Json::Arr(items) => {
                out.push('[');
                for (index, item) in items.iter().enumerate() {
                    if index > 0 {
                        out.push(',');
                    }
                    item.write_text(out);
                }
                out.push(']');
            }
            Json::Obj(fields) => {
                out.push('{');
                for (index, (key, value)) in fields.iter().enumerate() {
                    if index > 0 {
                        out.push(',');
                    }
                    out.push_str(&escape(key));
                    out.push(':');
                    value.write_text(out);
                }
                out.push('}');
            }
        }
    }
}

/// Quoted JSON string literal, in its shortest form. Control characters become escapes; missing one
/// lets outside input break the JSON structure.
pub fn escape(s: &str) -> String {
    use std::fmt::Write as _;
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\u{08}' => out.push_str("\\b"),
            '\u{0c}' => out.push_str("\\f"),
            c if (c as u32) < 0x20 => {
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

/// Parser cursor over bytes; UTF-8 is decoded only where needed.
struct P<'a> {
    s: &'a [u8],
    i: usize,
    /// Items of each container still to open, in the order they open.
    sizes: std::vec::IntoIter<usize>,
    /// Room to sort one object's keys, as many as the widest object has.
    keys: Vec<usize>,
}

/// The parser is recursive, so this bound is the stack overflow defense: a few kilobytes of [[[[
/// would overflow the stack without it. A container nested deeper is refused.
const MAX_JSON_DEPTH: usize = 128;

impl<'a> P<'a> {
    fn ws(&mut self) {
        while matches!(self.s.get(self.i), Some(b' ' | b'\t' | b'\n' | b'\r')) {
            self.i += 1;
        }
    }
    /// `depth` is how many containers hold the value.
    fn value(&mut self, depth: usize) -> Result<Json, String> {
        self.ws();
        match self.s.get(self.i) {
            Some(b'{') => self.object(depth + 1),
            Some(b'[') => self.array(depth + 1),
            Some(b'"') => Ok(Json::Str(self.string()?)),
            Some(b't') => self.lit("true", Json::Bool(true)),
            Some(b'f') => self.lit("false", Json::Bool(false)),
            Some(b'n') => self.lit("null", Json::Null),
            Some(c) if *c == b'-' || c.is_ascii_digit() => self.number(),
            None => Err("Input ended before a value".into()),
            Some(c) if c.is_ascii_graphic() => Err(format!(
                "Unexpected '{}' where a value was expected",
                *c as char
            )),
            Some(c) => Err(format!(
                "Unexpected byte 0x{c:02x} where a value was expected"
            )),
        }
    }
    fn lit(&mut self, kw: &str, v: Json) -> Result<Json, String> {
        if self
            .s
            .get(self.i..)
            .is_some_and(|s| s.starts_with(kw.as_bytes()))
        {
            self.i += kw.len();
            Ok(v)
        } else {
            Err(format!("Expected '{kw}'"))
        }
    }
    /// Unescapes and checks surrogate pairs fully: a lone high or low surrogate is not a valid
    /// scalar value and would corrupt the string later. Unescaped control characters are rejected
    /// (RFC 8259). Text between escapes is copied a run at a time; a run ends before an ASCII byte,
    /// so it holds whole characters. An escape is longer than what it stands for, so the string
    /// never outgrows its text.
    fn string(&mut self) -> Result<String, String> {
        self.i += 1;
        let mut out = String::with_capacity(closing_quote(self.s, self.i) - self.i);
        loop {
            let rest = &self.s[self.i..];
            let run = rest
                .iter()
                .position(|&c| c == b'"' || c == b'\\' || c < 0x20)
                .unwrap_or(rest.len());
            out.push_str(
                std::str::from_utf8(&rest[..run]).map_err(|_| "JSON string is not valid UTF-8")?,
            );
            self.i += run;
            let Some(&c) = self.s.get(self.i) else {
                return Err("String is missing its closing quote".into());
            };
            self.i += 1;
            match c {
                b'"' => return Ok(out),
                b'\\' => {
                    let e = *self.s.get(self.i).ok_or("Input ended inside an escape")?;
                    self.i += 1;
                    match e {
                        b'"' => out.push('"'),
                        b'\\' => out.push('\\'),
                        b'/' => out.push('/'),
                        b'n' => out.push('\n'),
                        b't' => out.push('\t'),
                        b'r' => out.push('\r'),
                        b'b' => out.push('\u{0008}'),
                        b'f' => out.push('\u{000c}'),
                        b'u' => {
                            let first = self.hex4()?;
                            let cp = if (0xd800..=0xdbff).contains(&first) {
                                if self.s.get(self.i..self.i.saturating_add(2)) != Some(b"\\u") {
                                    return Err(
                                        "High surrogate is not followed by a low surrogate".into(),
                                    );
                                }
                                self.i += 2;
                                let second = self.hex4()?;
                                if !(0xdc00..=0xdfff).contains(&second) {
                                    return Err("Invalid low surrogate".into());
                                }
                                0x1_0000
                                    + (((first as u32 - 0xd800) << 10) | (second as u32 - 0xdc00))
                            } else if (0xdc00..=0xdfff).contains(&first) {
                                return Err("Lone low surrogate".into());
                            } else {
                                first as u32
                            };
                            out.push(char::from_u32(cp).ok_or("Invalid Unicode escape")?);
                        }
                        _ => return Err("Unsupported JSON escape".into()),
                    }
                }
                _ => return Err("JSON string contains a control character".into()),
            }
        }
    }
    /// Exactly 4 hex digits after the escape, or an error.
    fn hex4(&mut self) -> Result<u16, String> {
        let end = self.i.checked_add(4).ok_or("Unicode escape overflowed")?;
        let raw = self
            .s
            .get(self.i..end)
            .ok_or("Unicode escape is shorter than 4 digits")?;
        let hex = std::str::from_utf8(raw).map_err(|_| "Unicode escape is not valid UTF-8")?;
        let value =
            u16::from_str_radix(hex, 16).map_err(|_| "Unicode escape is not hexadecimal")?;
        self.i = end;
        Ok(value)
    }
    /// RFC 8259 grammar: rejects leading zeros, a point with no digits after it, and an empty
    /// exponent. Rejects values that overflow to infinity, since they cannot be written back as
    /// JSON.
    fn number(&mut self) -> Result<Json, String> {
        let start = self.i;
        if self.s.get(self.i) == Some(&b'-') {
            self.i += 1;
        }
        match self.s.get(self.i) {
            Some(b'0') => self.i += 1,
            Some(b'1'..=b'9') => {
                self.i += 1;
                while self.s.get(self.i).is_some_and(u8::is_ascii_digit) {
                    self.i += 1;
                }
            }
            _ => return Err("Invalid integer part in JSON number".into()),
        }
        if self.s.get(self.i) == Some(&b'.') {
            self.i += 1;
            let fraction_start = self.i;
            while self.s.get(self.i).is_some_and(u8::is_ascii_digit) {
                self.i += 1;
            }
            if self.i == fraction_start {
                return Err("Invalid fraction part in JSON number".into());
            }
        }
        if matches!(self.s.get(self.i), Some(b'e' | b'E')) {
            self.i += 1;
            if matches!(self.s.get(self.i), Some(b'+' | b'-')) {
                self.i += 1;
            }
            let exponent_start = self.i;
            while self.s.get(self.i).is_some_and(u8::is_ascii_digit) {
                self.i += 1;
            }
            if self.i == exponent_start {
                return Err("Invalid exponent part in JSON number".into());
            }
        }
        let number = std::str::from_utf8(&self.s[start..self.i])
            .ok()
            .and_then(|s| s.parse::<f64>().ok())
            .filter(|number| number.is_finite())
            .ok_or_else(|| "JSON number is out of range".to_string())?;
        Ok(Json::Num(number))
    }
    /// Steps into the container opening here, `depth` containers deep counting itself, and returns
    /// how many items the scan found in it.
    fn open(&mut self, depth: usize) -> Result<usize, String> {
        if depth > MAX_JSON_DEPTH {
            return Err("JSON nesting is too deep".into());
        }
        self.i += 1;
        Ok(self.sizes.next().unwrap_or(0))
    }
    /// After a comma comes a value, never the closing bracket: RFC 8259 has no trailing comma, and
    /// a parser that takes one reads some bodies differently from one that does not.
    fn array(&mut self, depth: usize) -> Result<Json, String> {
        let mut out = Vec::with_capacity(self.open(depth)?);
        self.ws();
        if self.s.get(self.i) == Some(&b']') {
            self.i += 1;
            return Ok(Json::Arr(out));
        }
        loop {
            out.push(self.value(depth)?);
            self.ws();
            match self.s.get(self.i) {
                Some(b',') => self.i += 1,
                Some(b']') => {
                    self.i += 1;
                    return Ok(Json::Arr(out));
                }
                _ => return Err("Expected ',' or ']' in JSON array".into()),
            }
        }
    }
    /// Rejects duplicate keys. Taking the last value would let implementations disagree on which
    /// value counts, a path for config injection. After a comma comes an entry, as in an array.
    fn object(&mut self, depth: usize) -> Result<Json, String> {
        let mut out = Vec::with_capacity(self.open(depth)?);
        self.ws();
        if self.s.get(self.i) == Some(&b'}') {
            self.i += 1;
            return Ok(Json::Obj(out));
        }
        loop {
            self.ws();
            if self.s.get(self.i) != Some(&b'"') {
                return Err("Object keys must be strings".into());
            }
            let key = self.string()?;
            self.ws();
            if self.s.get(self.i) != Some(&b':') {
                return Err("Object entry is missing ':'".into());
            }
            self.i += 1;
            let val = self.value(depth)?;
            out.push((key, val));
            self.ws();
            match self.s.get(self.i) {
                Some(b',') => self.i += 1,
                Some(b'}') => break,
                _ => return Err("Expected ',' or '}' in JSON object".into()),
            }
        }
        self.i += 1;
        if has_duplicate_key(&mut self.keys, &out) {
            return Err("JSON object has a duplicate key".into());
        }
        Ok(Json::Obj(out))
    }
}

/// Sorts the places of the entries by key in `order`, so no key is copied and no list is allocated.
fn has_duplicate_key(order: &mut Vec<usize>, entries: &[(String, Json)]) -> bool {
    if entries.len() < 2 {
        return false;
    }
    order.clear();
    order.extend(0..entries.len());
    order.sort_unstable_by(|&a, &b| entries[a].0.cmp(&entries[b].0));
    order
        .windows(2)
        .any(|pair| entries[pair[0]].0 == entries[pair[1]].0)
}

/// A container as the parser reads it.
#[derive(Clone, Copy)]
struct Container {
    /// Its place among the containers, in the order they open.
    order: usize,
    object: bool,
    items: usize,
}

/// What a scan finds besides each container.
struct Scanned {
    containers: usize,
    /// Bytes of text inside strings, keys included.
    string_bytes: usize,
    /// The most entries one object holds.
    widest_object: usize,
}

/// Reads `s` as the parser does without building anything, and calls `each` for every container
/// the parser can allocate, once its items are counted. Brackets and commas inside strings do not
/// count, and an item counts from its first byte, so a trailing comma adds none. The scan stops at
/// the first container nested deeper than `MAX_JSON_DEPTH`, which the parser refuses before it
/// allocates. A container still open where the scan ends counts the items begun in it, all the
/// parser can read there.
fn scan(s: &[u8], mut each: impl FnMut(Container)) -> Scanned {
    let (mut string_bytes, mut widest_object) = (0, 0);
    let mut close = |container: Container| {
        if container.object {
            widest_object = widest_object.max(container.items);
        }
        each(container);
    };
    // Each open container, and whether it is past its opening bracket or a comma and waiting for
    // an item.
    let mut stack = [(
        Container {
            order: 0,
            object: false,
            items: 0,
        },
        false,
    ); MAX_JSON_DEPTH];
    let (mut depth, mut opened, mut i) = (0usize, 0, 0);
    while let Some(&byte) = s.get(i) {
        i += 1;
        match byte {
            b' ' | b'\t' | b'\n' | b'\r' => continue,
            b',' => {
                if let Some(top) = depth.checked_sub(1) {
                    stack[top].1 = true;
                }
                continue;
            }
            b']' | b'}' => {
                if let Some(top) = depth.checked_sub(1) {
                    depth = top;
                    close(stack[top].0);
                }
                continue;
            }
            _ => {}
        }
        if let Some((container, waiting)) = depth.checked_sub(1).map(|top| &mut stack[top]) {
            if *waiting {
                *waiting = false;
                container.items += 1;
            }
        }
        match byte {
            b'"' => {
                let end = closing_quote(s, i);
                string_bytes += end - i;
                i = end + 1;
            }
            b'[' | b'{' if depth == MAX_JSON_DEPTH => break,
            b'[' | b'{' => {
                let object = byte == b'{';
                stack[depth] = (
                    Container {
                        order: opened,
                        object,
                        items: 0,
                    },
                    true,
                );
                opened += 1;
                depth += 1;
            }
            _ => {}
        }
    }
    for (container, _) in stack[..depth].iter().rev() {
        close(*container);
    }
    Scanned {
        containers: opened,
        string_bytes,
        widest_object,
    }
}

/// Where the string whose text starts at `i` ends: at its closing quote, or at the end of `s` if
/// it has none. The byte after a backslash is skipped, as the parser reads escapes.
fn closing_quote(s: &[u8], mut i: usize) -> usize {
    while let Some(offset) = s
        .get(i..)
        .and_then(|rest| rest.iter().position(|&b| b == b'"' || b == b'\\'))
    {
        i += offset;
        if s[i] == b'"' {
            return i;
        }
        i += 2;
    }
    s.len()
}

/// Rejects anything but whitespace after the value: accepting trailing data lets implementations
/// read one body differently. The size of `s` is bounded where it was read. Every container and
/// string is allocated at its final size: one scan of `s` counts the containers, and another their
/// items.
pub fn parse(s: &str) -> Result<Json, String> {
    let s = s.as_bytes();
    let mut sizes = vec![0; scan(s, |_| {}).containers];
    let found = scan(s, |container| sizes[container.order] = container.items);
    let mut p = P {
        s,
        i: 0,
        sizes: sizes.into_iter(),
        keys: Vec::with_capacity(found.widest_object),
    };
    let value = p.value(0)?;
    p.ws();
    if p.i != p.s.len() {
        return Err("Trailing data after JSON".into());
    }
    Ok(value)
}

/// `parse` for a value that must also fit `max_bytes`; a longer one is rejected unread.
pub fn parse_with_limit(s: &str, max_bytes: usize) -> Result<Json, String> {
    if s.len() > max_bytes {
        return Err("JSON input is too large".into());
    }
    parse(s)
}

/// More than the error `parse` returns holds: `format!` reserves twice its literal text.
const ERROR_BYTES: u128 = 128;

/// The most heap `parse` holds at once for `text`, its result included, so a caller can pay for
/// the parse before it runs. It is what the parse of valid text holds, plus room for an error.
pub fn memory_bound(text: &str) -> usize {
    let s = text.as_bytes();
    let mut slots = 0u128;
    let found = scan(s, |container| {
        let slot = if container.object {
            size_of::<(String, Json)>()
        } else {
            size_of::<Json>()
        };
        slots += container.items as u128 * slot as u128;
    });
    let places = found.containers as u128 + found.widest_object as u128;
    let total =
        slots + places * size_of::<usize>() as u128 + found.string_bytes as u128 + ERROR_BYTES;
    usize::try_from(total).unwrap_or(usize::MAX)
}

#[cfg(test)]
mod tests {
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
    fn to_text_round_trips_through_parse() {
        let source = r#"{"a":[1,2.5,-3,true,false,null],"b":{"c":"x\"y\n\u0001"},"d":[]}"#;
        let value = parse(source).unwrap();
        assert_eq!(parse(&value.to_text()).unwrap(), value);
        assert_eq!(Json::Num(f64::NAN).to_text(), "null");
    }

    #[test]
    fn escape_quotes() {
        assert_eq!(escape("a\"b"), "\"a\\\"b\"");
        assert_eq!(escape("a\\c\n\u{1}"), "\"a\\\\c\\n\\u0001\"");
        assert_eq!(escape("\u{8}\u{c}"), "\"\\b\\f\"");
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
                .to_text(),
            r#"{"a":[1,2],"b":{}}"#
        );
    }

    #[test]
    /// Reading each character by checking all the text after it takes time growing with the square
    /// of the length; this string then takes tens of seconds.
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
    /// Without the depth bound the stack overflows. A container past it is refused even empty.
    fn rejects_excessive_depth_and_duplicate_keys() {
        let nested = |depth: usize| format!("{}{}", "[".repeat(depth), "]".repeat(depth));
        assert!(parse(&nested(MAX_JSON_DEPTH)).is_ok());
        assert!(parse(&nested(MAX_JSON_DEPTH + 1)).is_err());
        assert!(parse(r#"{"same":1,"same":2}"#).is_err());
    }

    #[test]
    /// Brackets in a string open no containers, so they cost what any other text costs.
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
}
