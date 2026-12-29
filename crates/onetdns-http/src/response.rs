//! Reading a response: its head into memory, then its body as it is asked for.

use std::io::{self, BufRead, Read};
use std::sync::atomic::AtomicBool;
use std::sync::Arc;

use onetdns_core::json::{self, Json};
use onetdns_core::memory::{Buffer, Paid, Share};

use super::{is_set, valid_header_name, HttpError};

pub struct Resp {
    pub status: u16,
    /// The final response's head as received; `header` reads its fields.
    head: Buffer,
    pub body: Body,
}

impl Resp {
    /// Reads up to the final response's body, skipping interim responses. `share` pays for what the
    /// response takes in memory.
    pub(super) fn read(
        mut stream: Box<dyn BufRead>,
        stop: Option<Arc<AtomicBool>>,
        share: Share,
    ) -> Result<Self, HttpError> {
        let mut head = Buffer::new(share);
        loop {
            read_head(&mut stream, &mut head)?;
            if let Some((status, left)) = parse_head(&head)? {
                let body = Body { stream, left, stop };
                return Ok(Self { status, head, body });
            }
            head.consume(head.len());
        }
    }

    /// The first field with this name, matched case-insensitively.
    pub fn header(&self, name: &str) -> Option<&str> {
        self.head
            .split(|&byte| byte == b'\n')
            .skip(1)
            .flat_map(parse_header_line)
            .find(|(field, _)| field.eq_ignore_ascii_case(name))
            .map(|(_, value)| value)
    }

    pub fn into_bytes(self) -> Result<Buffer, HttpError> {
        let (mut bytes, mut body) = (self.head, self.body);
        bytes.consume(bytes.len());
        let size = match body.left {
            Left::Bytes(size) => usize::try_from(size).unwrap_or(usize::MAX),
            _ => usize::MAX,
        };
        loop {
            let received = body.fill_buf()?;
            if received.is_empty() {
                return Ok(bytes);
            }
            if !bytes.extend(received, size) {
                return Err(HttpError::NoRoom);
            }
            let taken = received.len();
            body.consume(taken);
        }
    }

    pub fn into_text(self) -> Result<Paid<String>, HttpError> {
        let (bytes, share) = self.into_bytes()?.into_parts();
        let text = String::from_utf8(bytes)
            .map_err(|error| HttpError::Protocol(format!("Body is not UTF-8: {error}")))?;
        Ok(Paid::new(text, share))
    }

    pub fn into_json(self) -> Result<Paid<Json>, HttpError> {
        let text = self.into_bytes()?;
        let (json, _) = parse_json(&text)?;
        let (text, share) = text.into_parts();
        let room = text.capacity();
        drop(text);
        share.resize(room, 0);
        Ok(Paid::new(json, share))
    }

    /// Parses the elements of the JSON array in the body one at a time, so that a long array takes
    /// no more memory than its largest element. What follows the array is not read.
    pub fn for_each_json(self, mut each: impl FnMut(&Json)) -> Result<(), HttpError> {
        let (mut element, mut bytes) = (self.head, self.body.bytes());
        element.consume(element.len());
        let start = bytes.find(|byte| !matches!(byte, Ok(b' ' | b'\t' | b'\r' | b'\n')));
        if start.transpose()? != Some(b'[') {
            return Err(HttpError::Protocol("Body is not a JSON array".into()));
        }
        let (mut depth, mut quoted, mut escaped, mut first) = (0usize, false, false, true);
        for byte in bytes {
            let byte = byte?;
            let mut ended = false;
            match byte {
                _ if escaped => escaped = false,
                b'\\' if quoted => escaped = true,
                b'"' => quoted = !quoted,
                _ if quoted => {}
                b'[' | b'{' => depth += 1,
                b']' | b'}' if depth > 0 => depth -= 1,
                b',' | b']' => ended = depth == 0,
                _ => {}
            }
            if !ended {
                if !element.extend(&[byte], usize::MAX) {
                    return Err(HttpError::NoRoom);
                }
                continue;
            }
            let last = byte == b']';
            if !(first && last && element.trim_ascii().is_empty()) {
                let (json, held) = parse_json(&element)?;
                each(&json);
                drop(json);
                element.share().resize(held, 0);
            }
            if last {
                return Ok(());
            }
            element.consume(element.len());
            first = false;
        }
        Err(HttpError::Protocol("Body is not a whole JSON array".into()))
    }

    /// The response that arrives whole as `raw` before the server closes.
    #[cfg(any(test, feature = "resp-test-parse"))]
    pub fn parsed(raw: &[u8]) -> Resp {
        let stream = Box::new(io::Cursor::new(raw.to_vec()));
        let share = Share::new(onetdns_core::memory::upstream_responses().clone());
        Self::read(stream, None, share).unwrap()
    }
}

/// A body without its framing, read from the connection as it is asked for.
pub struct Body {
    stream: Box<dyn BufRead>,
    left: Left,
    stop: Option<Arc<AtomicBool>>,
}

enum Left {
    Bytes(u64),
    /// Chunks, the next one's size line first.
    ChunkSize,
    /// Bytes of a chunk, then the CRLF that ends it and more chunks.
    Chunk(u64),
    UntilClose,
}

impl Body {
    /// What the connection has next; nothing once the server has closed it.
    fn receive(&mut self) -> io::Result<&[u8]> {
        let stop = &self.stop;
        self.stream.fill_buf().map_err(|error| {
            if is_set(stop) {
                HttpError::Stopped.into()
            } else {
                error
            }
        })
    }

    fn byte(&mut self) -> io::Result<u8> {
        let &byte = self.receive()?.first().ok_or_else(ended_early)?;
        self.stream.consume(1);
        Ok(byte)
    }

    /// Reads the line that gives the next chunk's size, without its extensions. A chunk of size 0
    /// ends the body; the trailers after it are not read.
    fn next_chunk(&mut self) -> io::Result<u64> {
        let mut size = None;
        let mut byte = self.byte()?;
        while let Some(digit) = char::from(byte).to_digit(16) {
            let scaled = size.unwrap_or(0u64).checked_mul(16);
            let scaled = scaled.ok_or_else(|| protocol("Chunk size is too large"))?;
            size = Some(scaled + u64::from(digit));
            byte = self.byte()?;
        }
        if byte == b';' {
            while byte > b' ' && byte != 0x7f {
                byte = self.byte()?;
            }
        }
        match size {
            Some(size) if byte == b'\r' && self.byte()? == b'\n' => {
                self.left = match size {
                    0 => Left::Bytes(0),
                    size => Left::Chunk(size),
                };
                Ok(size)
            }
            _ => Err(protocol("Invalid chunk size line")),
        }
    }
}

impl BufRead for Body {
    /// Nothing once the body has ended.
    fn fill_buf(&mut self) -> io::Result<&[u8]> {
        let left = match self.left {
            Left::UntilClose => return self.receive(),
            Left::ChunkSize => self.next_chunk()?,
            Left::Chunk(0) => {
                if self.byte()? != b'\r' || self.byte()? != b'\n' {
                    return Err(protocol("Chunk data is missing its trailing CRLF"));
                }
                self.next_chunk()?
            }
            Left::Bytes(left) | Left::Chunk(left) => left,
        };
        if left == 0 {
            return Ok(&[]);
        }
        let last = matches!(self.left, Left::Bytes(_));
        let received = self.receive()?;
        if received.is_empty() {
            return Err(ended_early());
        }
        if last && received.len() as u64 > left {
            return Err(protocol("Data follows the end of the HTTP response"));
        }
        Ok(&received[..left.min(received.len() as u64) as usize])
    }

    fn consume(&mut self, amount: usize) {
        self.stream.consume(amount);
        if let Left::Bytes(left) | Left::Chunk(left) = &mut self.left {
            *left -= amount as u64;
        }
    }
}

impl Read for Body {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        let read = self.fill_buf()?.read(out)?;
        self.consume(read);
        Ok(read)
    }
}

fn protocol(why: &str) -> io::Error {
    HttpError::Protocol(why.to_string()).into()
}

fn ended_early() -> io::Error {
    protocol("The connection closed before the response ended")
}

/// Parses `text` and says what the value holds, which the share that pays for `text` then pays for
/// too.
fn parse_json(text: &Buffer) -> Result<(Json, usize), HttpError> {
    let share = text.share();
    let text = std::str::from_utf8(text)
        .map_err(|error| HttpError::Protocol(format!("Body is not UTF-8: {error}")))?;
    let held = json::memory_bound(text);
    if !share.resize(0, held) {
        return Err(HttpError::NoRoom);
    }
    let json = json::parse(text)
        .map_err(|error| HttpError::Protocol(format!("Body is not JSON: {error}")))?;
    Ok((json, held))
}

/// Appends a head to `head`, with the empty line that ends it. A bare LF is refused: a middlebox
/// may not take it for the end of a line.
fn read_head(stream: &mut impl BufRead, head: &mut Buffer) -> Result<(), HttpError> {
    let mut line = 0;
    loop {
        let received = stream.fill_buf()?;
        if received.is_empty() {
            return Err(ended_early().into());
        }
        let end = received.iter().position(|&byte| byte == b'\n');
        let taken = end.map_or(received.len(), |end| end + 1);
        if !head.extend(&received[..taken], usize::MAX) {
            return Err(HttpError::NoRoom);
        }
        stream.consume(taken);
        if end.is_some() {
            match head[line..].strip_suffix(b"\r\n") {
                Some([]) => return Ok(()),
                Some(_) => line = head.len(),
                None => {
                    return Err(HttpError::Protocol(
                        "HTTP response header lines must end with CRLF".into(),
                    ))
                }
            }
        }
    }
}

/// The status of a final response and its body; `None` for an interim one, which is refused with
/// framing headers: honoring them would split one response in two.
fn parse_head(head: &[u8]) -> Result<Option<(u16, Left)>, HttpError> {
    let head = head.strip_suffix(b"\r\n\r\n").unwrap_or_default();
    let mut lines = head.split(|&byte| byte == b'\n');
    let status = parse_status(trim_cr(lines.next().unwrap_or_default()))?;
    if status == 101 {
        return Err(HttpError::Protocol(
            "HTTP protocol switch responses are not supported".into(),
        ));
    }
    let fields = lines.map(parse_header_line);
    if status >= 200 {
        return Ok(Some((status, body_framing(status, fields)?)));
    }
    for field in fields {
        let (name, _) = field?;
        if name.eq_ignore_ascii_case("content-length")
            || name.eq_ignore_ascii_case("transfer-encoding")
        {
            return Err(HttpError::Protocol(
                "Informational responses cannot use body framing headers".into(),
            ));
        }
    }
    Ok(None)
}

/// Rejects Content-Length together with chunked encoding, and conflicting lengths: devices
/// disagree on which to trust and split the response differently.
fn body_framing<'a>(
    status: u16,
    fields: impl Iterator<Item = Result<(&'a str, &'a str), HttpError>>,
) -> Result<Left, HttpError> {
    let mut chunked = false;
    let mut length = None::<u64>;
    for field in fields {
        let (name, value) = field?;
        if name.eq_ignore_ascii_case("transfer-encoding") {
            if chunked || !value.eq_ignore_ascii_case("chunked") {
                return Err(HttpError::Protocol("Unsupported Transfer-Encoding".into()));
            }
            chunked = true;
        } else if name.eq_ignore_ascii_case("content-length") {
            if length.is_some() {
                return Err(HttpError::Protocol("Duplicate Content-Length".into()));
            }
            if value.is_empty() || !value.bytes().all(|byte| byte.is_ascii_digit()) {
                return Err(HttpError::Protocol("Invalid Content-Length".into()));
            }
            let parsed = value
                .parse()
                .map_err(|_| HttpError::Protocol("Invalid Content-Length".into()))?;
            length = Some(parsed);
        }
    }
    if chunked && length.is_some() {
        return Err(HttpError::Protocol(
            "Responses that use both Transfer-Encoding and Content-Length are not allowed".into(),
        ));
    }
    if status == 204 && (chunked || length.is_some()) {
        return Err(HttpError::Protocol(
            "A 204 response cannot use body framing headers".into(),
        ));
    }
    Ok(match length {
        _ if matches!(status, 204 | 304) => Left::Bytes(0),
        _ if chunked => Left::ChunkSize,
        Some(length) => Left::Bytes(length),
        None => Left::UntilClose,
    })
}

fn parse_header_line(line: &[u8]) -> Result<(&str, &str), HttpError> {
    let line = trim_cr(line);
    if line
        .first()
        .is_some_and(|byte| matches!(byte, b' ' | b'\t'))
    {
        return Err(HttpError::Protocol(
            "Folded multi-line HTTP headers are not allowed".into(),
        ));
    }
    let index = line
        .iter()
        .position(|&byte| byte == b':')
        .ok_or_else(|| HttpError::Protocol("Malformed HTTP header".into()))?;
    let name = std::str::from_utf8(&line[..index])
        .map_err(|_| HttpError::Protocol("Header name encoding".into()))?;
    if !valid_header_name(name) {
        return Err(HttpError::Protocol("Invalid HTTP header name".into()));
    }
    let value = &line[index + 1..];
    if value
        .iter()
        .any(|&byte| byte != b'\t' && (byte < b' ' || byte == 0x7f))
    {
        return Err(HttpError::Protocol(
            "HTTP header value contains a character that is not allowed".into(),
        ));
    }
    let value = std::str::from_utf8(value)
        .map_err(|_| HttpError::Protocol("Header value encoding".into()))?
        .trim_matches([' ', '\t']);
    Ok((name, value))
}

fn parse_status(line: &[u8]) -> Result<u16, HttpError> {
    let line = std::str::from_utf8(line)
        .map_err(|_| HttpError::Protocol("Status line encoding".into()))?;
    if line.bytes().any(|byte| byte < b' ' || byte == 0x7f) {
        return Err(HttpError::Protocol(
            "HTTP status line contains a character that is not allowed".into(),
        ));
    }
    let (version, rest) = line
        .split_once(' ')
        .ok_or_else(|| HttpError::Protocol("HTTP version or status code is missing".into()))?;
    if !matches!(version, "HTTP/1.0" | "HTTP/1.1") {
        return Err(HttpError::Protocol("Unsupported HTTP version".into()));
    }
    let code = rest.split_once(' ').map_or(rest, |(code, _)| code);
    (code.len() == 3 && code.bytes().all(|byte| byte.is_ascii_digit()))
        .then(|| code.parse::<u16>().ok())
        .flatten()
        .filter(|code| (100..=599).contains(code))
        .ok_or_else(|| HttpError::Protocol("Could not parse the status code".into()))
}

fn trim_cr(line: &[u8]) -> &[u8] {
    line.strip_suffix(b"\r").unwrap_or(line)
}

#[cfg(test)]
mod tests {
    use super::*;
    use onetdns_core::memory::Budget;
    use std::io::{BufReader, Cursor};

    const CHUNKED: &[u8] = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n";

    fn read(stream: impl BufRead + 'static) -> Result<Resp, HttpError> {
        let budget = Arc::new(Budget::new(usize::MAX));
        Resp::read(Box::new(stream), None, Share::new(budget))
    }

    fn body(raw: &[u8]) -> Result<Buffer, HttpError> {
        read(Cursor::new(raw.to_vec()))?.into_bytes()
    }

    #[test]
    fn status_and_header_parsing() {
        let raw =
            b"HTTP/1.1 404 Not Found\r\nX-Foo: bar\r\nConnection: close\r\nX-Foo: baz\r\n\r\nnope";
        let r = Resp::parsed(raw);
        assert_eq!(r.status, 404);
        assert_eq!(r.header("x-foo"), Some("bar"));
        assert_eq!(r.header("CONNECTION"), Some("close"));
        assert_eq!(r.header("missing"), None);
        assert_eq!(*r.into_text().unwrap(), "nope");
    }

    #[test]
    fn rejects_ambiguous_or_malformed_framing() {
        for raw in [
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: gzip, chunked\r\n\r\n0\r\n\r\n".as_slice(),
            b"HTTP/2 200 OK\r\nContent-Length: 0\r\n\r\n".as_slice(),
            b"HTTP/1.1 200 OK\r\n Folded: x\r\n\r\n".as_slice(),
            b"HTTP/1.1\t200 OK\r\nContent-Length: 0\r\n\r\n".as_slice(),
            b"HTTP/1.1 200 OK\r\nContent-Length : 0\r\n\r\n".as_slice(),
            b"HTTP/1.1 200 OK\r\nContent-Length: 0\nX-Test: value\r\n\r\n".as_slice(),
            b"HTTP/1.1 200 OK\r\nContent-Length: 0\rX-Test: value\r\n\r\n".as_slice(),
            b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nX-Test: ok\x01bad\r\n\r\n".as_slice(),
            b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nContent-Length: 0\r\n\r\n".as_slice(),
            b"HTTP/1.1 200 OK\r\nContent-Length: +0\r\n\r\n".as_slice(),
            b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nok\r\n0\r\n\r\n"
                .as_slice(),
            b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nokX".as_slice(),
            b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n".as_slice(),
            b"HTTP/1.1 103 Early Hints\r\nContent-Length: 2\r\n\r\nHTTP/1.1 200 OK\r\n\r\n"
                .as_slice(),
            b"\r\nHTTP/1.1 200 OK\r\n\r\n".as_slice(),
        ] {
            assert!(body(raw).is_err(), "{}", raw.escape_ascii());
        }
        for chunks in [
            b" 2\r\nok\r\n0\r\n\r\n".as_slice(),
            b"2\r\nokAB2\r\nok\r\n0\r\n\r\n".as_slice(),
            b"2\nok\r\n0\r\n\r\n".as_slice(),
            b"2;a b\r\nok\r\n0\r\n\r\n".as_slice(),
            b"\r\nok\r\n0\r\n\r\n".as_slice(),
            b"10000000000000000\r\nok\r\n0\r\n\r\n".as_slice(),
        ] {
            let raw = [CHUNKED, chunks].concat();
            assert!(body(&raw).is_err(), "{}", chunks.escape_ascii());
        }
    }

    #[test]
    fn a_body_cut_short_is_an_error() {
        for (raw, body_text) in [
            (b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello".to_vec(), "hello"),
            ([CHUNKED, b"4\r\nWiki\r\n0\r\n"].concat(), "Wiki"),
            (b"HTTP/1.1 103 Early Hints\r\nLink: </x>\r\n\r\nHTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok".to_vec(), "ok"),
        ] {
            assert_eq!(body(&raw).unwrap()[..], *body_text.as_bytes());
            for end in 0..raw.len() {
                let cut = &raw[..end];
                assert!(body(cut).is_err(), "{}", cut.escape_ascii());
            }
        }
    }

    #[test]
    fn a_response_arriving_a_byte_at_a_time_parses() {
        let mut raw = b"HTTP/1.1 100 Continue\r\n\r\n".repeat(20);
        raw.extend_from_slice(b"HTTP/1.1 103 Early Hints\r\nLink: </x>\r\n\r\n");
        raw.extend_from_slice(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n");
        for i in 0..1000 {
            raw.extend_from_slice(format!("X-{i}: v\r\n").as_bytes());
        }
        raw.extend_from_slice(b"\r\n4;ext=1\r\nWiki\r\n5\r\npedia\r\n0\r\nX-T: v\r\n\r\n");
        let response = read(BufReader::with_capacity(1, Cursor::new(raw))).unwrap();
        assert_eq!(response.status, 200);
        assert_eq!(response.header("x-999"), Some("v"));
        let interim = response.header("link");
        assert_eq!(interim, None, "중간 응답의 헤더를 남겼습니다");
        assert_eq!(*response.into_text().unwrap(), "Wikipedia");
    }

    #[test]
    fn only_what_is_kept_takes_memory() {
        let budget = Arc::new(Budget::new(4096));
        let read = |raw: &[u8]| {
            let stream = Box::new(Cursor::new(raw.to_vec()));
            Resp::read(stream, None, Share::new(budget.clone()))
        };
        let long = [CHUNKED, &b"1;e=1\r\nx\r\n".repeat(8192), b"0\r\n\r\n"].concat();
        let taken = io::copy(&mut read(&long).unwrap().body, &mut io::sink());
        assert_eq!(taken.unwrap(), 8192);
        let kept = read(&long).unwrap().into_bytes();
        assert!(matches!(kept, Err(HttpError::NoRoom)), "{kept:?}");
        let mut head = b"HTTP/1.1 200 OK\r\nX: ".to_vec();
        head.resize(8192, b'v');
        assert!(matches!(read(&head), Err(HttpError::NoRoom)));

        let json = |text: &str| read(&[b"HTTP/1.1 200 OK\r\n\r\n", text.as_bytes()].concat());
        let parsed = json("{\"a\":[1,2]}").unwrap().into_json().unwrap();
        assert_eq!(budget.used(), json::memory_bound("{\"a\":[1,2]}"));
        assert_eq!(parsed.to_text(), "{\"a\":[1,2]}");
        drop(parsed);
        assert!(matches!(
            json(&format!("[{}]", "{},".repeat(1000)))
                .unwrap()
                .into_json(),
            Err(HttpError::NoRoom)
        ));
        assert_eq!(budget.used(), 0);
    }

    #[test]
    fn a_long_array_takes_no_more_than_its_largest_element() {
        let budget = Arc::new(Budget::new(4096));
        let elements = |text: &str| {
            let raw = format!("HTTP/1.1 200 OK\r\n\r\n{text}");
            let stream = Box::new(Cursor::new(raw.into_bytes()));
            let mut elements = Vec::new();
            Resp::read(stream, None, Share::new(budget.clone()))?
                .for_each_json(|element| elements.push(element.to_text()))?;
            Ok::<_, HttpError>(elements)
        };
        for text in [
            "[]",
            " [ ]",
            "[1]",
            r#"[{"a":"]},[\\\"\\"}, [[],{}] ,"\\\\",-1.5e3 , "x,y",null]"#,
        ] {
            let whole = json::parse(text).unwrap();
            let whole: Vec<_> = whole
                .as_array()
                .unwrap()
                .iter()
                .map(Json::to_text)
                .collect();
            assert_eq!(elements(text).unwrap(), whole, "{text}");
        }
        for text in [
            "",
            "{}",
            "1",
            "[",
            "[1",
            "[1,]",
            "[,1]",
            "[,]",
            "[1 2]",
            "[1}",
            "[\"a]",
            "[{\"a\":1]",
        ] {
            assert!(elements(text).is_err(), "{text}");
        }
        let long = format!("[{}{{}}]", "{},".repeat(1000));
        assert_eq!(elements(&long).unwrap().len(), 1001);
        let wide = format!("[[{}1]]", "1,".repeat(1000));
        assert!(matches!(elements(&wide), Err(HttpError::NoRoom)));
        assert_eq!(budget.used(), 0);
    }

    #[test]
    fn a_304_has_no_body() {
        let raw = b"HTTP/1.1 304 Not Modified\r\nContent-Length: 123\r\n\r\n";
        assert!(body(raw).unwrap().is_empty());
    }

    #[test]
    fn malformed_bytes_never_panic() {
        use onetdns_core::fuzz::{havoc, Rng};

        let seed = b"HTTP/1.1 103 Early Hints\r\nLink: </x>\r\n\r\nHTTP/1.1 200 OK\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\n\r\n13;e=1\r\n{\"kvs\":[],\"more\":0}\r\n0\r\nX-T: v\r\n\r\n";
        let mut rng = Rng::new(0xE7CD_0000_0000_0003);
        for index in 0..20_000u32 {
            let bytes = if index % 3 == 0 {
                rng.rand_bytes(300)
            } else {
                havoc(&mut rng, seed)
            };
            let read_at_once = 1 + rng.below(64);
            let response = || {
                let bytes = Cursor::new(bytes.clone());
                read(BufReader::with_capacity(read_at_once, bytes))
            };
            if let (Ok(whole), Ok(listed)) = (response(), response()) {
                let _ = whole.into_json();
                let _ = listed.for_each_json(|_| {});
            }
        }
    }
}
