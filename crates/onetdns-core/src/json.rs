use std::fmt::{self, Display, Formatter, Write as _};

/// The largest integer an f64 holds exactly.
pub const MAX_SAFE_INTEGER: u64 = (1 << 53) - 1;

/// A Vec keeps key order, which signed bodies and readers rely on.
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
}

/// JSON has no non-finite numbers, so those become null.
impl Display for Json {
    fn fmt(&self, out: &mut Formatter<'_>) -> fmt::Result {
        match self {
            Json::Null => out.write_str("null"),
            Json::Bool(value) => write!(out, "{value}"),
            Json::Num(number) if !number.is_finite() => out.write_str("null"),
            Json::Num(number) if number.fract() == 0.0 && number.abs() < 9.0e15 => {
                write!(out, "{}", *number as i64)
            }
            Json::Num(number) => write!(out, "{number}"),
            Json::Str(text) => escape(text).fmt(out),
            Json::Arr(items) => array(items, |item, out| item.fmt(out)).fmt(out),
            Json::Obj(fields) => object(fields, |(key, value), out| {
                write!(out, "{}:", escape(key))?;
                value.fmt(out)
            })
            .fmt(out),
        }
    }
}

pub fn escape<T: Display>(value: T) -> Escaped<T> {
    Escaped(value)
}

pub struct Escaped<T>(T);

impl<T: Display> Display for Escaped<T> {
    fn fmt(&self, out: &mut Formatter<'_>) -> fmt::Result {
        out.write_char('"')?;
        write!(Escaping(out), "{}", self.0)?;
        out.write_char('"')
    }
}

struct Escaping<'a, 'b>(&'a mut Formatter<'b>);

impl fmt::Write for Escaping<'_, '_> {
    fn write_str(&mut self, text: &str) -> fmt::Result {
        let Self(out) = self;
        let mut written = 0;
        for (at, byte) in text.bytes().enumerate() {
            let escape = match byte {
                b'"' => "\\\"",
                b'\\' => "\\\\",
                b'\n' => "\\n",
                b'\r' => "\\r",
                b'\t' => "\\t",
                0x08 => "\\b",
                0x0c => "\\f",
                0x20.. => continue,
                _ => "",
            };
            out.write_str(&text[written..at])?;
            if escape.is_empty() {
                write!(out, "\\u{byte:04x}")?;
            } else {
                out.write_str(escape)?;
            }
            written = at + 1;
        }
        out.write_str(&text[written..])
    }
}

pub fn nullable<T: Display>(value: Option<T>) -> Nullable<T> {
    Nullable(value)
}

pub struct Nullable<T>(Option<T>);

impl<T: Display> Display for Nullable<T> {
    fn fmt(&self, out: &mut Formatter<'_>) -> fmt::Result {
        match &self.0 {
            Some(value) => value.fmt(out),
            None => out.write_str("null"),
        }
    }
}

pub fn array<I, F>(items: I, each: F) -> List<I, F>
where
    I: IntoIterator + Clone,
    F: Fn(I::Item, &mut Formatter<'_>) -> fmt::Result,
{
    List(['[', ']'], items, each)
}

pub fn strings<I: IntoIterator<Item: Display> + Clone>(items: I) -> Strings<I> {
    Strings(items)
}

pub struct Strings<I>(I);

impl<I: IntoIterator<Item: Display> + Clone> Display for Strings<I> {
    fn fmt(&self, out: &mut Formatter<'_>) -> fmt::Result {
        array(self.0.clone(), |item, out| escape(item).fmt(out)).fmt(out)
    }
}

pub fn object<I, F>(fields: I, each: F) -> List<I, F>
where
    I: IntoIterator + Clone,
    F: Fn(I::Item, &mut Formatter<'_>) -> fmt::Result,
{
    List(['{', '}'], fields, each)
}

pub struct List<I, F>([char; 2], I, F);

impl<I, F> Display for List<I, F>
where
    I: IntoIterator + Clone,
    F: Fn(I::Item, &mut Formatter<'_>) -> fmt::Result,
{
    fn fmt(&self, out: &mut Formatter<'_>) -> fmt::Result {
        let Self([open, close], items, each) = self;
        out.write_char(*open)?;
        for (at, item) in items.clone().into_iter().enumerate() {
            if at > 0 {
                out.write_char(',')?;
            }
            each(item, out)?;
        }
        out.write_char(*close)
    }
}

struct P<'a> {
    s: &'a [u8],
    i: usize,
    sizes: std::vec::IntoIter<usize>,
    keys: Vec<usize>,
}

/// The largest power of two whose recursion fits in a quarter of the smallest stack, 1 MiB.
const MAX_JSON_DEPTH: usize = 128;

impl<'a> P<'a> {
    fn ws(&mut self) {
        while matches!(self.s.get(self.i), Some(b' ' | b'\t' | b'\n' | b'\r')) {
            self.i += 1;
        }
    }
    fn value(&mut self, depth: usize) -> Result<Json, String> {
        self.ws();
        match self.s.get(self.i) {
            Some(b'{') => self.object(depth + 1),
            Some(b'[') => self.array(depth + 1),
            _ => self.scalar(),
        }
    }
    fn scalar(&mut self) -> Result<Json, String> {
        match self.s.get(self.i) {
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
    /// An escape is longer than what it stands for, so the string never outgrows its text.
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
    /// RFC 8259.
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
    fn open(&mut self, depth: usize) -> Result<usize, String> {
        if depth > MAX_JSON_DEPTH {
            return Err("JSON nesting is too deep".into());
        }
        self.i += 1;
        Ok(self.sizes.next().unwrap_or(0))
    }
    /// RFC 8259 has no trailing comma.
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
    /// Readers disagree on which of two equal keys counts.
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

#[derive(Clone, Copy)]
struct Container {
    order: usize,
    object: bool,
    items: usize,
}

struct Scanned {
    containers: usize,
    string_bytes: usize,
    widest_object: usize,
}

/// Finds sizes as the parser would, so everything is allocated once at its final size.
fn scan(s: &[u8], mut each: impl FnMut(Container)) -> Scanned {
    let (mut string_bytes, mut widest_object) = (0, 0);
    let mut close = |container: Container| {
        if container.object {
            widest_object = widest_object.max(container.items);
        }
        each(container);
    };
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

/// Readers disagree on what trailing data means.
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

pub fn parse_with_limit(s: &str, max_bytes: usize) -> Result<Json, String> {
    if s.len() > max_bytes {
        return Err("JSON input is too large".into());
    }
    parse(s)
}

/// More than the error `parse` returns holds: `format!` reserves twice its literal text.
const ERROR_BYTES: u128 = 128;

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
#[path = "../tests/unit/json.rs"]
mod tests;
