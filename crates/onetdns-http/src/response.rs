//! Reading the response: where the final response starts, when all of it has arrived, and
//! its status, headers and body.

use super::{valid_header_name, HttpError, Resp};

/// Bounds each part of a response that must arrive whole before it parses: a head, a chunk size
/// line, the trailers. It also bounds what errors quote from a head.
pub const MAX_HEADER_BYTES: usize = 64 * 1024;

/// A response as it arrives. Heads, chunk size lines and trailers are held until they end, then
/// dropped; body bytes go straight to the body. So a response takes the memory of its body and one
/// part, and finding where a part ends reads each byte once, however the reads split it.
pub(super) struct ResponseParser {
    max_body: usize,
    state: State,
    /// The head, chunk size line or trailers being read.
    part: Vec<u8>,
    /// How many bytes of the end of `part` have arrived.
    matched: usize,
    received: bool,
    status: u16,
    /// The final response's head, without the CRLF CRLF that ends it.
    head: Vec<u8>,
    body: Vec<u8>,
}

#[derive(Clone, Copy)]
enum State {
    Head,
    /// Body bytes still to come.
    Length(usize),
    ChunkSize,
    /// Chunk bytes still to come, before the CRLF that ends the chunk.
    ChunkData(usize),
    ChunkEnd,
    Trailers,
    /// The body ends when the server closes the connection.
    UntilClose,
    Done,
    /// The body of a status other than success reached the limit; the rest is not read.
    Cut,
}

/// How the end of the body is found.
enum Framing {
    /// 204 and 304 responses.
    Bodyless,
    Length(usize),
    Chunked,
    CloseDelimited,
}

impl ResponseParser {
    pub(super) fn new(max_body: u64) -> Self {
        ResponseParser {
            max_body: usize::try_from(max_body).unwrap_or(usize::MAX),
            state: State::Head,
            part: Vec::new(),
            matched: 0,
            received: false,
            status: 0,
            head: Vec::new(),
            body: Vec::new(),
        }
    }

    pub(super) fn is_empty(&self) -> bool {
        !self.received
    }

    /// Adds received bytes and says whether the whole response is here. An error once the
    /// response is malformed, or a success body is larger than the limit.
    pub(super) fn push(&mut self, mut input: &[u8]) -> Result<bool, HttpError> {
        self.received |= !input.is_empty();
        loop {
            match self.state {
                State::Done if input.is_empty() => return Ok(true),
                State::Done => {
                    return Err(HttpError::Protocol(
                        "Data follows the end of the HTTP response".into(),
                    ))
                }
                State::Cut => return Ok(true),
                _ if input.is_empty() => return Ok(false),
                State::Head => {
                    let too_long = "Response headers exceed the size limit";
                    if self.read_part(&mut input, b"\r\n\r\n", too_long)? {
                        self.end_head()?;
                    }
                }
                State::Length(left) => {
                    let taken = left.min(input.len());
                    self.state = if taken == left {
                        State::Done
                    } else {
                        State::Length(left - taken)
                    };
                    self.add_body(&input[..taken])?;
                    input = &input[taken..];
                }
                State::ChunkSize => {
                    let too_long = "A chunk size line exceeds the size limit";
                    if self.read_part(&mut input, b"\r\n", too_long)? {
                        let size = parse_chunk_size(&self.part)?;
                        self.part.clear();
                        self.state = if size == 0 {
                            // The size line's CRLF begins the CRLF CRLF that ends empty trailers.
                            self.matched = 2;
                            State::Trailers
                        } else {
                            State::ChunkData(size)
                        };
                    }
                }
                State::ChunkData(left) => {
                    let taken = left.min(input.len());
                    self.state = if taken == left {
                        State::ChunkEnd
                    } else {
                        State::ChunkData(left - taken)
                    };
                    self.add_body(&input[..taken])?;
                    input = &input[taken..];
                }
                State::ChunkEnd => {
                    let taken = (2 - self.part.len()).min(input.len());
                    self.part.extend_from_slice(&input[..taken]);
                    input = &input[taken..];
                    if !b"\r\n".starts_with(&self.part) {
                        return Err(HttpError::Protocol(
                            "Chunk data is missing its trailing CRLF".into(),
                        ));
                    }
                    if self.part.len() == 2 {
                        self.part.clear();
                        self.state = State::ChunkSize;
                    }
                }
                State::Trailers => {
                    let too_long = "Chunk trailers exceed the size limit";
                    if self.read_part(&mut input, b"\r\n\r\n", too_long)? {
                        if !self.part.is_empty() {
                            validate_chunk_trailers(&self.part)?;
                        }
                        self.part.clear();
                        self.state = State::Done;
                    }
                }
                State::UntilClose => {
                    self.add_body(input)?;
                    input = &[];
                }
            }
        }
    }

    /// The response, once `push` said it is all here or the server closed the connection.
    pub(super) fn finish(self) -> Result<Resp, HttpError> {
        match self.state {
            State::Done | State::Cut | State::UntilClose => Ok(Resp {
                status: self.status,
                head: self.head,
                body: self.body,
            }),
            State::Head => Err(HttpError::Protocol("No final HTTP response".into())),
            State::Length(left) => Err(HttpError::Protocol(format!(
                "Content-Length mismatch: expected {}, got {}",
                self.body.len() + left,
                self.body.len()
            ))),
            State::ChunkSize | State::ChunkData(_) | State::ChunkEnd | State::Trailers => {
                Err(HttpError::Protocol("The chunked body ended early".into()))
            }
        }
    }

    /// Moves input into `part` up to `end`, which ends the part. True once it has: `part` then
    /// holds the part without `end`.
    fn read_part(
        &mut self,
        input: &mut &[u8],
        end: &[u8],
        too_long: &str,
    ) -> Result<bool, HttpError> {
        let bytes = *input;
        let mut taken = bytes.len();
        for (index, &byte) in bytes.iter().enumerate() {
            self.matched = if byte == end[self.matched] {
                self.matched + 1
            } else {
                usize::from(byte == b'\r')
            };
            if self.matched == end.len() {
                taken = index + 1;
                break;
            }
        }
        // The last `matched` bytes are, or may yet be, the end rather than the part.
        if self.part.len() + taken > MAX_HEADER_BYTES + self.matched {
            return Err(HttpError::Protocol(too_long.into()));
        }
        self.part.extend_from_slice(&bytes[..taken]);
        *input = &bytes[taken..];
        let ended = self.matched == end.len();
        if ended {
            self.part
                .truncate(self.part.len().saturating_sub(end.len()));
            self.matched = 0;
        }
        Ok(ended)
    }

    /// Reads a head in `part`: a 1xx response is skipped, and the final one sets how its body is
    /// read. A 1xx response with framing headers is rejected, since honoring them would split one
    /// response in two.
    fn end_head(&mut self) -> Result<(), HttpError> {
        let head = std::mem::take(&mut self.part);
        validate_http_head(&head)?;
        let mut lines = head.split(|&byte| byte == b'\n');
        let status = parse_status(trim_cr(lines.next().unwrap_or_default()))?;
        if status == 101 {
            return Err(HttpError::Protocol(
                "HTTP protocol switch responses are not supported".into(),
            ));
        }
        let fields = lines.map(parse_header_line);
        if (100..200).contains(&status) {
            for field in fields {
                if is_framing(field?.0) {
                    return Err(HttpError::Protocol(
                        "Informational responses cannot use body framing headers".into(),
                    ));
                }
            }
            return Ok(());
        }
        self.state = match body_framing(status, fields)? {
            Framing::Bodyless | Framing::Length(0) => State::Done,
            Framing::Length(length) => {
                if is_success(status) && length > self.max_body {
                    return Err(body_too_large(self.max_body));
                }
                // One allocation of the final size instead of doubling up to twice it.
                self.body
                    .try_reserve_exact(length.min(self.max_body))
                    .map_err(|_| {
                        HttpError::Protocol("Not enough memory for the response".into())
                    })?;
                State::Length(length)
            }
            Framing::Chunked => State::ChunkSize,
            Framing::CloseDelimited => State::UntilClose,
        };
        self.status = status;
        self.head = head;
        Ok(())
    }

    /// The caller acts on a success body, so one past the limit is an error. The body of any other
    /// status only explains it, so the body ends at the limit.
    fn add_body(&mut self, bytes: &[u8]) -> Result<(), HttpError> {
        let room = self.max_body - self.body.len();
        if bytes.len() > room {
            if is_success(self.status) {
                return Err(body_too_large(self.max_body));
            }
            self.state = State::Cut;
        }
        self.body.extend_from_slice(&bytes[..bytes.len().min(room)]);
        Ok(())
    }
}

fn is_success(status: u16) -> bool {
    (200..300).contains(&status)
}

fn body_too_large(max_body: usize) -> HttpError {
    HttpError::Protocol(format!(
        "The response body exceeds the limit of {max_body} bytes"
    ))
}

/// The value of the first field named `name`, matched case-insensitively, in a head that `push`
/// accepted, so every field line parses.
pub(super) fn field<'a>(head: &'a [u8], name: &str) -> Option<&'a str> {
    head.split(|&byte| byte == b'\n')
        .skip(1)
        .flat_map(parse_header_line)
        .find(|(field, _)| field.eq_ignore_ascii_case(name))
        .map(|(_, value)| value)
}

/// Rejects Content-Length together with chunked encoding, and conflicting lengths: devices
/// disagree on which to trust and split the response differently.
fn body_framing<'a>(
    status: u16,
    fields: impl Iterator<Item = Result<(&'a str, &'a str), HttpError>>,
) -> Result<Framing, HttpError> {
    let mut chunked = false;
    let mut length = None::<usize>;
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
                .parse::<usize>()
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
        _ if matches!(status, 204 | 304) => Framing::Bodyless,
        _ if chunked => Framing::Chunked,
        Some(length) => Framing::Length(length),
        None => Framing::CloseDelimited,
    })
}

fn is_framing(name: &str) -> bool {
    name.eq_ignore_ascii_case("content-length") || name.eq_ignore_ascii_case("transfer-encoding")
}

/// Requires CRLF line endings; a bare LF lets this client and a middlebox see different
/// message boundaries.
fn validate_http_head(head: &[u8]) -> Result<(), HttpError> {
    for (index, byte) in head.iter().copied().enumerate() {
        let paired = match byte {
            b'\r' => head.get(index + 1) == Some(&b'\n'),
            b'\n' => index > 0 && head.get(index - 1) == Some(&b'\r'),
            _ => true,
        };
        if !paired {
            return Err(HttpError::Protocol(
                "HTTP response header lines must end with CRLF".into(),
            ));
        }
    }
    Ok(())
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
    let s = std::str::from_utf8(line)
        .map_err(|_| HttpError::Protocol("Status line encoding".into()))?;
    if s.bytes().any(|byte| byte < b' ' || byte == 0x7f) {
        return Err(HttpError::Protocol(
            "HTTP status line contains a character that is not allowed".into(),
        ));
    }
    let (version, rest) = s
        .split_once(' ')
        .ok_or_else(|| HttpError::Protocol("HTTP version or status code is missing".into()))?;
    if !matches!(version, "HTTP/1.0" | "HTTP/1.1") {
        return Err(HttpError::Protocol(format!(
            "Unsupported HTTP version: {version}"
        )));
    }
    let code = rest.split_once(' ').map_or(rest, |(code, _)| code);
    let code = (code.len() == 3 && code.bytes().all(|byte| byte.is_ascii_digit()))
        .then(|| code.parse::<u16>().ok())
        .flatten()
        .filter(|code| (100..=599).contains(code))
        .ok_or_else(|| HttpError::Protocol(format!("Could not parse the status code: {s}")))?;
    Ok(code)
}

fn parse_chunk_size(line: &[u8]) -> Result<usize, HttpError> {
    let hex_end = line
        .iter()
        .position(|&byte| byte == b';')
        .unwrap_or(line.len());
    let hex = &line[..hex_end];
    if hex.is_empty() || !hex.iter().all(u8::is_ascii_hexdigit) {
        return Err(HttpError::Protocol("Invalid chunk size".into()));
    }
    let extension = &line[hex_end..];
    if extension.iter().any(|&byte| byte < b'!' || byte == 0x7f) {
        return Err(HttpError::Protocol(
            "Chunk extension contains a character that is not allowed".into(),
        ));
    }
    let hex =
        std::str::from_utf8(hex).map_err(|_| HttpError::Protocol("Chunk size encoding".into()))?;
    usize::from_str_radix(hex, 16)
        .map_err(|_| HttpError::Protocol("Chunk size is too large".into()))
}

/// Trailers are checked like headers, or they too could shift message boundaries.
fn validate_chunk_trailers(trailers: &[u8]) -> Result<(), HttpError> {
    validate_http_head(trailers)?;
    for field in trailers.split(|&byte| byte == b'\n').map(parse_header_line) {
        if is_framing(field?.0) {
            return Err(HttpError::Protocol(
                "Chunk trailers cannot contain framing fields".into(),
            ));
        }
    }
    Ok(())
}

fn trim_cr(line: &[u8]) -> &[u8] {
    match line.strip_suffix(b"\r") {
        Some(l) => l,
        None => line,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn response_is_complete(raw: &[u8], max_body: u64) -> Result<bool, HttpError> {
        ResponseParser::new(max_body).push(raw)
    }

    /// Parses `raw` as a response that arrived in one read before the server closed.
    fn parse_response(raw: &[u8]) -> Result<Resp, HttpError> {
        let mut parser = ResponseParser::new(1024);
        parser.push(raw)?;
        parser.finish()
    }

    #[test]
    fn status_and_header_parsing() {
        let raw =
            b"HTTP/1.1 404 Not Found\r\nX-Foo: bar\r\nConnection: close\r\nX-Foo: baz\r\n\r\nnope";
        let r = parse_response(raw).unwrap();
        assert_eq!(r.status, 404);
        assert_eq!(r.header("x-foo").as_deref(), Some("bar"));
        assert_eq!(r.header("CONNECTION").as_deref(), Some("close"));
        assert_eq!(r.header("missing"), None);
        assert_eq!(r.into_string().unwrap(), "nope");
    }

    #[test]
    fn rejects_ambiguous_or_malformed_framing() {
        assert!(parse_response(
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: gzip, chunked\r\n\r\n0\r\n\r\n"
        )
        .is_err());
        assert!(parse_response(b"HTTP/2 200 OK\r\nContent-Length: 0\r\n\r\n").is_err());
        assert!(parse_response(b"HTTP/1.1 200 OK\r\n Folded: x\r\n\r\n").is_err());
        assert!(parse_response(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nabc").is_err());
        assert!(parse_response(
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nok\r\n0\r\n"
        )
        .is_err());
        for raw in [
            b"HTTP/1.1\t200 OK\r\nContent-Length: 0\r\n\r\n".as_slice(),
            b"HTTP/1.1 200 OK\r\nContent-Length : 0\r\n\r\n".as_slice(),
            b"HTTP/1.1 200 OK\r\nContent-Length: 0\nX-Test: value\r\n\r\n".as_slice(),
            b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nX-Test: ok\x01bad\r\n\r\n".as_slice(),
            b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nContent-Length: 0\r\n\r\n".as_slice(),
            b"HTTP/1.1 200 OK\r\nContent-Length: +0\r\n\r\n".as_slice(),
            b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nok\r\n0\r\n\r\n"
                .as_slice(),
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n 2\r\nok\r\n0\r\n\r\n"
                .as_slice(),
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nokAB2\r\nok\r\n0\r\n\r\n"
                .as_slice(),
            b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nokX".as_slice(),
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nok\r\n0\r\n\r\nX"
                .as_slice(),
        ] {
            assert!(response_is_complete(raw, 1024).is_err(), "{raw:?}");
            assert!(parse_response(raw).is_err(), "{raw:?}");
        }
    }

    #[test]
    fn response_completion_uses_http_framing() {
        let partial = b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhel";
        let complete = b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello";
        assert!(!response_is_complete(partial, 1024).unwrap());
        assert!(response_is_complete(complete, 1024).unwrap());

        let chunked_partial =
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n4\r\nWiki\r\n0\r\n";
        let chunked_complete =
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n4\r\nWiki\r\n0\r\n\r\n";
        assert!(!response_is_complete(chunked_partial, 1024).unwrap());
        assert!(response_is_complete(chunked_complete, 1024).unwrap());

        let early_hints_then_final = b"HTTP/1.1 103 Early Hints\r\nLink: </x>\r\n\r\nHTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok";
        assert!(response_is_complete(early_hints_then_final, 1024).unwrap());
        assert_eq!(parse_response(early_hints_then_final).unwrap().status, 200);
    }

    #[test]
    fn chunk_framing_is_dropped_as_it_arrives() {
        let mut parser = ResponseParser::new(4096);
        assert!(!parser
            .push(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n")
            .unwrap());
        for _ in 0..4096 {
            assert!(!parser.push(b"1;e=1\r\nx\r\n").unwrap());
            assert!(
                parser.part.is_empty(),
                "다 읽은 청크의 프레이밍이 남았습니다"
            );
        }
        assert!(parser.push(b"0\r\n\r\n").unwrap());
        assert_eq!(parser.finish().unwrap().body, [b'x'; 4096]);
    }

    #[test]
    fn a_response_arriving_a_byte_at_a_time_parses() {
        let raw = b"HTTP/1.1 103 Early Hints\r\nLink: </x>\r\n\r\nHTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n4;ext=1\r\nWiki\r\n0\r\nX-T: v\r\n\r\n";
        let mut parser = ResponseParser::new(4);
        for byte in &raw[..raw.len() - 1] {
            assert!(!parser.push(&[*byte]).unwrap());
        }
        assert!(parser.push(b"\n").unwrap());
        let response = parser.finish().unwrap();
        assert_eq!(response.status, 200);
        assert_eq!(response.body, b"Wiki");
        assert_eq!(
            response.header("link"),
            None,
            "중간 응답의 헤더를 남겼습니다"
        );
    }

    #[test]
    fn a_head_of_the_largest_size_parses_however_its_end_is_split() {
        let mut head = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nX: ".to_vec();
        head.resize(MAX_HEADER_BYTES, b'v');

        let mut parser = ResponseParser::new(2);
        assert!(!parser.push(&head).unwrap());
        assert!(!parser.push(b"\r\n\r").unwrap());
        assert!(parser.push(b"\nok").unwrap());
        assert_eq!(parser.finish().unwrap().body, b"ok");

        let mut parser = ResponseParser::new(2);
        assert!(!parser.push(&head).unwrap());
        assert!(parser.push(b"v\r\n\r\n").is_err(), "한 바이트 넘는 헤더");

        head.push(b'v');
        assert!(
            ResponseParser::new(2).push(&head).is_err(),
            "끝이 오기 전이라도 한 바이트 넘은 헤더는 거부해야 합니다"
        );
    }

    #[test]
    /// What must arrive whole is bounded one part at a time; how many interim responses, header
    /// fields and chunks a response has is not, and neither counts toward the body.
    fn each_part_held_whole_is_bounded() {
        let mut raw = Vec::new();
        for _ in 0..20 {
            raw.extend_from_slice(b"HTTP/1.1 100 Continue\r\n\r\n");
        }
        raw.extend_from_slice(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n");
        for i in 0..1000 {
            raw.extend_from_slice(format!("X-{i}: v\r\n").as_bytes());
        }
        raw.extend_from_slice(b"X-Long: ");
        raw.resize(raw.len() + 20_000, b'l');
        raw.extend_from_slice(b"\r\n\r\n2;");
        raw.resize(raw.len() + 20_000, b'e');
        raw.extend_from_slice(b"\r\nok\r\n0\r\nX-Trailer: ");
        raw.resize(raw.len() + 20_000, b't');
        raw.extend_from_slice(b"\r\n\r\n");

        let mut parser = ResponseParser::new(2);
        assert!(parser.push(&raw).unwrap());
        let response = parser.finish().unwrap();
        assert_eq!(response.header("x-999").as_deref(), Some("v"));
        assert_eq!(
            response.header("x-long").map(|value| value.len()),
            Some(20_000)
        );
        assert_eq!(response.body, b"ok");

        let chunked = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n".as_slice();
        let filler = vec![b'e'; MAX_HEADER_BYTES];
        let size_line = [
            chunked,
            b"2;".as_slice(),
            filler.as_slice(),
            b"\r\nok\r\n0\r\n\r\n".as_slice(),
        ]
        .concat();
        assert!(
            ResponseParser::new(2).push(&size_line).is_err(),
            "긴 청크 크기 줄"
        );
        let trailers = [
            chunked,
            b"2\r\nok\r\n0\r\nX: ".as_slice(),
            filler.as_slice(),
            b"\r\n\r\n".as_slice(),
        ]
        .concat();
        assert!(
            ResponseParser::new(2).push(&trailers).is_err(),
            "긴 트레일러"
        );
    }

    #[test]
    /// The caller acts on a success body, so one past the limit fails. Any other status's body only
    /// explains the status, so it ends at the limit; a redirect or a 404 page never fails the call.
    fn only_a_success_body_past_the_limit_fails() {
        for framing in [
            "Content-Length: 5\r\n\r\nhello",
            "Transfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n",
            "\r\nhello",
        ] {
            let success = format!("HTTP/1.1 200 OK\r\n{framing}");
            let mut parser = ResponseParser::new(5);
            parser.push(success.as_bytes()).unwrap();
            assert_eq!(parser.finish().unwrap().body, b"hello", "{framing}");
            assert!(
                ResponseParser::new(4).push(success.as_bytes()).is_err(),
                "{framing}"
            );

            for status in ["302 Found", "404 Not Found"] {
                let other = format!("HTTP/1.1 {status}\r\n{framing}");
                let mut parser = ResponseParser::new(4);
                assert!(parser.push(other.as_bytes()).unwrap(), "{status} {framing}");
                assert_eq!(parser.finish().unwrap().body, b"hell", "{status} {framing}");
            }
        }
    }

    #[test]
    fn response_completion_rejects_oversized_content_length_early() {
        let raw = b"HTTP/1.1 200 OK\r\nContent-Length: 2048\r\n\r\n";
        assert!(response_is_complete(raw, 1024).is_err());
    }

    #[test]
    fn bodyless_status_and_chunk_trailers_obey_http_framing() {
        let not_modified =
            parse_response(b"HTTP/1.1 304 Not Modified\r\nContent-Length: 123\r\n\r\n").unwrap();
        assert_eq!(not_modified.status, 304);
        assert!(not_modified.body.is_empty());

        assert!(parse_response(b"HTTP/1.1 204 No Content\r\n\r\nunexpected").is_err());
        assert!(parse_response(
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nok\r\n0\r\nContent-Length: 2\r\n\r\n"
        )
        .is_err());
        assert!(parse_response(
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nok\r\n0\r\nX-Test: one\nX-Test: two\r\n\r\n"
        )
        .is_err());
    }

    /// Feeds the parser as the client does: pieces as they arrive, then `finish` once the
    /// response is complete or the server has closed.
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
            let mut parser = ResponseParser::new(64);
            let mut rest = bytes.as_slice();
            let mut failed = false;
            while !rest.is_empty() {
                let (piece, tail) = rest.split_at(1 + rng.below(rest.len()));
                rest = tail;
                match parser.push(piece) {
                    Ok(false) => {}
                    Ok(true) => break,
                    Err(_) => {
                        failed = true;
                        break;
                    }
                }
            }
            if !failed {
                let _ = parser.finish();
            }
        }
    }
}
