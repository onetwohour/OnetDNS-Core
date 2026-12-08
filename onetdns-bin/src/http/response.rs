//! Reading the response: where the final response starts, when all of it has arrived, and
//! its status, headers and body.

use super::{valid_header_name, HttpError, Resp};

const MAX_HEADER_BYTES: usize = 64 * 1024;
const MAX_HEADER_COUNT: usize = 200;
const MAX_HEADER_LINE: usize = 8 * 1024;
/// 1xx responses allowed before the final one.
const MAX_INTERIM_RESPONSES: usize = 8;

/// A response as it arrives: says when all of it is here, then parses it. Each search resumes
/// where the last one stopped, so the work stays linear in the response size however the reads
/// split it.
pub(super) struct ResponseParser {
    raw: Vec<u8>,
    max_response: u64,
    head: HeadState,
    headers: Vec<(String, String)>,
    /// Positions are relative to the start of the body.
    chunks: ChunkState,
}

enum HeadState {
    Reading(HeadScan),
    Done(Head),
}

/// The head being read starts at `start`, after `interims` 1xx responses, and the search for its
/// end resumes at `searched`.
#[derive(Default)]
struct HeadScan {
    start: usize,
    interims: usize,
    searched: usize,
}

#[derive(Clone, Copy)]
struct Head {
    status: u16,
    body_start: usize,
    framing: Framing,
}

/// How the end of the body is found.
#[derive(Clone, Copy)]
enum Framing {
    /// 204 and 304 responses.
    Bodyless,
    Length(usize),
    Chunked,
    /// The body ends when the server closes the connection.
    CloseDelimited,
}

/// What a chunked body waits for; a search for a line end resumes at `searched`.
#[derive(Clone, Copy, Debug)]
enum ChunkState {
    /// The size line that starts at `line`.
    Size { line: usize, searched: usize },
    /// The data and CRLF of a chunk, which end at `end`.
    Data { end: usize },
    /// The trailers after the last chunk, which start at `start`.
    Trailers { start: usize, searched: usize },
}

impl ResponseParser {
    pub(super) fn new(max_response: u64) -> Self {
        ResponseParser {
            raw: Vec::new(),
            max_response,
            head: HeadState::Reading(HeadScan::default()),
            headers: Vec::new(),
            chunks: ChunkState::Size {
                line: 0,
                searched: 0,
            },
        }
    }

    pub(super) fn is_empty(&self) -> bool {
        self.raw.is_empty()
    }

    /// Adds received bytes and says whether the whole response is here. An error once the
    /// response is larger than its limit or malformed.
    pub(super) fn push(&mut self, bytes: &[u8]) -> Result<bool, HttpError> {
        self.raw.extend_from_slice(bytes);
        if self.raw.len() as u64 > self.max_response {
            return Err(HttpError::Protocol(format!(
                "Response exceeds the size limit of {} MiB",
                self.max_response / 1024 / 1024
            )));
        }
        let head = match &mut self.head {
            HeadState::Done(head) => *head,
            HeadState::Reading(scan) => {
                let read = read_head(&self.raw, scan, self.max_response, |name, value| {
                    self.headers.push((name.to_string(), value.to_string()));
                })?;
                let Some(head) = read else {
                    return Ok(false);
                };
                self.head = HeadState::Done(head);
                if let Framing::Length(length) = head.framing {
                    // One allocation of the final size instead of doubling up to twice it.
                    let limit = usize::try_from(self.max_response).unwrap_or(usize::MAX);
                    let total = head.body_start.saturating_add(length).min(limit);
                    self.raw
                        .try_reserve_exact(total.saturating_sub(self.raw.len()))
                        .map_err(|_| {
                            HttpError::Protocol("Not enough memory for the response".into())
                        })?;
                }
                head
            }
        };
        let body = &self.raw[head.body_start..];
        Ok(match head.framing {
            Framing::Bodyless => true,
            Framing::Length(length) => body.len() >= length,
            Framing::Chunked => chunked_complete(body, &mut self.chunks)?,
            Framing::CloseDelimited => false,
        })
    }

    /// The response, once `push` said it is all here or the server closed the connection.
    pub(super) fn finish(self) -> Result<Resp, HttpError> {
        let HeadState::Done(head) = self.head else {
            return Err(HttpError::Protocol("No final HTTP response".into()));
        };
        let mut body = self.raw;
        let received = body.len() - head.body_start;
        match head.framing {
            Framing::Bodyless if received != 0 => {
                return Err(HttpError::Protocol(
                    "An HTTP response that must have no body contains data".into(),
                ))
            }
            Framing::Length(expected) if received != expected => {
                return Err(HttpError::Protocol(format!(
                    "Content-Length mismatch: expected {expected}, got {received}"
                )))
            }
            Framing::Chunked => decode_chunked(&mut body, head.body_start)?,
            Framing::Bodyless | Framing::Length(_) | Framing::CloseDelimited => {
                body.drain(..head.body_start);
            }
        }
        Ok(Resp {
            status: head.status,
            headers: self.headers,
            body,
        })
    }
}

/// Reads on to the head of the final response, past any 1xx responses, and hands each of its
/// header fields to `on_field`. `None` while the head is still arriving. A 1xx response with
/// framing headers is rejected, since honoring them would split one response in two.
fn read_head<'a>(
    raw: &'a [u8],
    scan: &mut HeadScan,
    max_response: u64,
    mut on_field: impl FnMut(&'a str, &'a str),
) -> Result<Option<Head>, HttpError> {
    loop {
        let Some(end) = find_from(raw, scan.start, &mut scan.searched, b"\r\n\r\n") else {
            // The last three bytes may begin the CRLF CRLF after a head of the largest size.
            if raw.len() - scan.start > MAX_HEADER_BYTES + 3 {
                return Err(HttpError::Protocol(
                    "Response headers exceed the size limit".into(),
                ));
            }
            return Ok(None);
        };
        let head = &raw[scan.start..end];
        if head.len() > MAX_HEADER_BYTES {
            return Err(HttpError::Protocol(
                "Response headers exceed the size limit".into(),
            ));
        }
        validate_http_head(head)?;
        let mut lines = head.split(|&byte| byte == b'\n');
        let status = parse_status(trim_cr(lines.next().unwrap_or_default()))?;
        if status == 101 {
            return Err(HttpError::Protocol(
                "HTTP protocol switch responses are not supported".into(),
            ));
        }
        let body_start = end + 4;
        if !(100..200).contains(&status) {
            let framing = body_framing(status, fields(lines), max_response, &mut on_field)?;
            return Ok(Some(Head {
                status,
                body_start,
                framing,
            }));
        }
        for field in fields(lines) {
            if is_framing(field?.0) {
                return Err(HttpError::Protocol(
                    "Informational responses cannot use body framing headers".into(),
                ));
            }
        }
        if scan.interims == MAX_INTERIM_RESPONSES {
            return Err(HttpError::Protocol(
                "Too many chained HTTP 1xx responses".into(),
            ));
        }
        scan.interims += 1;
        scan.start = body_start;
    }
}

/// Rejects Content-Length together with chunked encoding, and conflicting lengths: devices
/// disagree on which to trust and split the response differently.
fn body_framing<'a>(
    status: u16,
    fields: impl Iterator<Item = Result<(&'a str, &'a str), HttpError>>,
    max_response: u64,
    mut on_field: impl FnMut(&'a str, &'a str),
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
            if parsed as u64 > max_response {
                return Err(HttpError::Protocol(format!(
                    "Response exceeds the size limit: Content-Length={parsed}, limit={} MiB",
                    max_response / 1024 / 1024
                )));
            }
            length = Some(parsed);
        }
        on_field(name, value);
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

/// The fields of a header or trailer section, each held to the count and line limits.
fn fields<'a>(
    lines: impl Iterator<Item = &'a [u8]>,
) -> impl Iterator<Item = Result<(&'a str, &'a str), HttpError>> {
    lines.enumerate().map(|(index, line)| {
        if index >= MAX_HEADER_COUNT || line.len() > MAX_HEADER_LINE {
            return Err(HttpError::Protocol(
                "HTTP header section has too many fields or too long a line".into(),
            ));
        }
        parse_header_line(line)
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

/// Whether the whole chunked body is here: every chunk, the last chunk and its trailers.
fn chunked_complete(data: &[u8], state: &mut ChunkState) -> Result<bool, HttpError> {
    loop {
        *state = match state {
            ChunkState::Size { line, searched } => {
                let line = *line;
                let Some(eol) = find_from(data, line, searched, b"\r\n") else {
                    // The last byte may be the CR after a size line of the largest length.
                    if data.len() - line > MAX_HEADER_LINE + 1 {
                        return Err(HttpError::Protocol("Chunk size line is too long".into()));
                    }
                    return Ok(false);
                };
                let size = parse_chunk_size(&data[line..eol])?;
                let start = eol + 2;
                if size == 0 {
                    ChunkState::Trailers {
                        start,
                        searched: start,
                    }
                } else {
                    let end = start
                        .checked_add(size)
                        .and_then(|value| value.checked_add(2))
                        .ok_or_else(|| {
                            HttpError::Protocol("Chunk size calculation overflowed".into())
                        })?;
                    ChunkState::Data { end }
                }
            }
            ChunkState::Data { end } => {
                let end = *end;
                if data.len() < end {
                    return Ok(false);
                }
                if data[end - 2..end] != *b"\r\n" {
                    return Err(HttpError::Protocol(
                        "Chunk data is missing its trailing CRLF".into(),
                    ));
                }
                ChunkState::Size {
                    line: end,
                    searched: end,
                }
            }
            ChunkState::Trailers { start, searched } => {
                let start = *start;
                if data.len() < start + 2 {
                    return Ok(false);
                }
                if data[start..start + 2] == *b"\r\n" {
                    return Ok(true);
                }
                let Some(end) = find_from(data, start, searched, b"\r\n\r\n") else {
                    // The last three bytes may begin the CRLF CRLF after trailers of the largest
                    // size.
                    if data.len() - start > MAX_HEADER_BYTES + 3 {
                        return Err(HttpError::Protocol(
                            "Chunk trailer exceeds the size limit".into(),
                        ));
                    }
                    return Ok(false);
                };
                validate_chunk_trailers(&data[start..end])?;
                return Ok(true);
            }
        };
    }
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

/// Decodes the chunked body that starts at `start` and leaves only the decoded body in `data`.
/// Each chunk moves down over the bytes before it, so no second buffer is needed.
fn decode_chunked(data: &mut Vec<u8>, start: usize) -> Result<(), HttpError> {
    let (mut read, mut write) = (start, 0);
    loop {
        let rest = &data[read..];
        let eol = find(rest, b"\r\n")
            .ok_or_else(|| HttpError::Protocol("Chunk size line is missing".into()))?;
        let size = parse_chunk_size(&rest[..eol])?;
        let rest = &rest[eol + 2..];
        if size == 0 {
            if rest != b"\r\n" {
                let end = find(rest, b"\r\n\r\n").ok_or_else(|| {
                    HttpError::Protocol("Could not find the end of the chunk trailer".into())
                })?;
                if end + 4 != rest.len() {
                    return Err(HttpError::Protocol(
                        "Extra data after the chunked body".into(),
                    ));
                }
                validate_chunk_trailers(&rest[..end])?;
            }
            data.truncate(write);
            return Ok(());
        }
        let chunk_end = size
            .checked_add(2)
            .ok_or_else(|| HttpError::Protocol("Chunk size calculation overflowed".into()))?;
        if rest.len() < chunk_end {
            return Err(HttpError::Protocol("Chunk data is truncated".into()));
        }
        if rest[size..chunk_end] != *b"\r\n" {
            return Err(HttpError::Protocol(
                "Chunk data is missing its trailing CRLF".into(),
            ));
        }
        let chunk = read + eol + 2;
        data.copy_within(chunk..chunk + size, write);
        write += size;
        read = chunk + chunk_end;
    }
}

fn parse_chunk_size(line: &[u8]) -> Result<usize, HttpError> {
    if line.len() > MAX_HEADER_LINE {
        return Err(HttpError::Protocol("Chunk size line is too long".into()));
    }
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
        .map_err(|_| HttpError::Protocol(format!("Could not parse the chunk size: {hex}")))
}

/// Trailers are checked like headers, or they too could shift message boundaries.
fn validate_chunk_trailers(trailers: &[u8]) -> Result<(), HttpError> {
    if trailers.len() > MAX_HEADER_BYTES {
        return Err(HttpError::Protocol(
            "Chunk trailer exceeds the size limit".into(),
        ));
    }
    validate_http_head(trailers)?;
    for field in fields(trailers.split(|&byte| byte == b'\n')) {
        if is_framing(field?.0) {
            return Err(HttpError::Protocol(
                "Chunk trailers cannot contain framing fields".into(),
            ));
        }
    }
    Ok(())
}

/// Finds `needle` at or after `from`, resuming a search that found nothing before `searched`; on
/// another miss, `searched` moves to the end.
fn find_from(hay: &[u8], from: usize, searched: &mut usize, needle: &[u8]) -> Option<usize> {
    let start = searched.saturating_sub(needle.len() - 1).max(from);
    let found = find(&hay[start..], needle).map(|at| start + at);
    if found.is_none() {
        *searched = hay.len();
    }
    found
}

fn find(hay: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || hay.len() < needle.len() {
        return None;
    }
    hay.windows(needle.len()).position(|w| w == needle)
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

    fn response_is_complete(raw: &[u8], max_response: u64) -> Result<bool, HttpError> {
        ResponseParser::new(max_response).push(raw)
    }

    /// Parses `raw` as a response that arrived in one read before the server closed.
    fn parse_response(raw: &[u8]) -> Result<Resp, HttpError> {
        let mut parser = ResponseParser::new(1024);
        parser.push(raw)?;
        parser.finish()
    }

    #[test]
    fn status_and_header_parsing() {
        let raw = b"HTTP/1.1 404 Not Found\r\nX-Foo: bar\r\nConnection: close\r\n\r\nnope";
        let r = parse_response(raw).unwrap();
        assert_eq!(r.status, 404);
        assert_eq!(r.header("x-foo").as_deref(), Some("bar"));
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
        for raw in [
            b"HTTP/1.1\t200 OK\r\nContent-Length: 0\r\n\r\n".as_slice(),
            b"HTTP/1.1 200 OK\r\nContent-Length : 0\r\n\r\n".as_slice(),
            b"HTTP/1.1 200 OK\r\nContent-Length: 0\nX-Test: value\r\n\r\n".as_slice(),
            b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nX-Test: ok\x01bad\r\n\r\n".as_slice(),
            b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nContent-Length: 0\r\n\r\n".as_slice(),
            b"HTTP/1.1 200 OK\r\nContent-Length: +0\r\n\r\n".as_slice(),
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n 2\r\nok\r\n0\r\n\r\n"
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
    fn chunked_completion_resumes_after_the_last_complete_chunk() {
        let head = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n";
        let mut parser = ResponseParser::new(1024 * 1024);
        assert!(!parser.push(head).unwrap());

        for _ in 0..4096 {
            assert!(!parser.push(b"1\r\nx\r\n").unwrap());
            let body = parser.raw.len() - head.len();
            assert!(
                matches!(parser.chunks, ChunkState::Size { line, .. } if line == body),
                "{:?}",
                parser.chunks
            );
        }

        assert!(parser.push(b"0\r\n\r\n").unwrap());
    }

    #[test]
    fn heads_arriving_a_byte_at_a_time_are_searched_once() {
        let raw = b"HTTP/1.1 103 Early Hints\r\nLink: </x>\r\n\r\nHTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n";
        let mut parser = ResponseParser::new(1024);
        for byte in &raw[..raw.len() - 1] {
            assert!(!parser.push(&[*byte]).unwrap());
            let HeadState::Reading(scan) = &parser.head else {
                panic!("머리가 다 오기 전에 끝났다고 판단했습니다");
            };
            assert_eq!(scan.searched, parser.raw.len());
        }
        assert!(!parser.push(b"\n").unwrap());
        assert!(matches!(parser.head, HeadState::Done(_)));
    }

    #[test]
    fn chunk_lines_arriving_a_byte_at_a_time_are_searched_once() {
        let head = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n";
        let mut parser = ResponseParser::new(1024);
        assert!(!parser.push(head).unwrap());
        for byte in b"4;ext=1\r\nWiki\r\n0\r\nX-T: v\r\n\r" {
            assert!(!parser.push(&[*byte]).unwrap());
            if let ChunkState::Size { searched, .. } | ChunkState::Trailers { searched, .. } =
                parser.chunks
            {
                assert!(
                    searched + 1 >= parser.raw.len() - head.len(),
                    "{:?}",
                    parser.chunks
                );
            }
        }
        assert!(parser.push(b"\n").unwrap());
    }

    #[test]
    fn a_head_of_the_largest_size_parses_however_its_end_is_split() {
        let mut head = b"HTTP/1.1 200 OK\r\nContent-Length: 2".to_vec();
        while head.len() < MAX_HEADER_BYTES {
            head.extend_from_slice(b"\r\nX: ");
            let fill = (MAX_HEADER_BYTES - head.len()).min(MAX_HEADER_LINE - 4);
            head.resize(head.len() + fill, b'v');
        }
        assert_eq!(head.len(), MAX_HEADER_BYTES);
        head.extend_from_slice(b"\r\n\r");

        let mut parser = ResponseParser::new(1 << 20);
        assert!(!parser.push(&head).unwrap());
        assert!(parser.push(b"\nok").unwrap());
        assert_eq!(parser.finish().unwrap().body, b"ok");
    }

    #[test]
    fn lines_that_can_no_longer_fit_fail_before_they_end() {
        let mut parser = ResponseParser::new(1 << 20);
        assert!(!parser
            .push(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n1;")
            .unwrap());
        assert!(!parser.push(&vec![b'e'; MAX_HEADER_LINE - 1]).unwrap());
        assert!(parser.push(b"e").is_err());

        let mut parser = ResponseParser::new(1 << 20);
        assert!(!parser
            .push(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n0\r\nX: ")
            .unwrap());
        assert!(!parser.push(&vec![b'v'; MAX_HEADER_BYTES]).unwrap());
        assert!(parser.push(b"v").is_err());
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
}
