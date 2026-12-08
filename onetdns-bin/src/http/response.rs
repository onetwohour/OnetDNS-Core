//! Reading the response: where the final response starts, when all of it has arrived, and
//! its status, headers and body.

use super::{valid_header_name, HttpError, Resp};

const MAX_HEADER_BYTES: usize = 64 * 1024;
const MAX_HEADER_COUNT: usize = 200;
const MAX_HEADER_LINE: usize = 8 * 1024;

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

pub(super) fn ensure_response_limit(raw: &[u8], max_response: u64) -> Result<(), HttpError> {
    if raw.len() as u64 > max_response {
        Err(HttpError::Protocol(format!(
            "Response exceeds the size limit of {} MiB",
            max_response / 1024 / 1024
        )))
    } else {
        Ok(())
    }
}

/// 1xx responses allowed before the final one.
const MAX_INTERIM_RESPONSES: usize = 8;

/// Where the final response starts after any 1xx responses, or `None` while headers are
/// still arriving. A 1xx response with framing headers is rejected, since honoring them
/// would split one response in two.
fn final_response_start(raw: &[u8]) -> Result<Option<usize>, HttpError> {
    let mut start = 0usize;
    for _ in 0..=MAX_INTERIM_RESPONSES {
        let Some(relative_sep) = find(&raw[start..], b"\r\n\r\n") else {
            if raw.len().saturating_sub(start) > MAX_HEADER_BYTES {
                return Err(HttpError::Protocol(
                    "Response headers exceed the size limit".into(),
                ));
            }
            return Ok(None);
        };
        if relative_sep > MAX_HEADER_BYTES {
            return Err(HttpError::Protocol(
                "Response headers exceed the size limit".into(),
            ));
        }
        let sep = start
            .checked_add(relative_sep)
            .ok_or_else(|| HttpError::Protocol("Response offset calculation overflowed".into()))?;
        let head = &raw[start..sep];
        validate_http_head(head)?;
        let status_line = head
            .split(|&byte| byte == b'\n')
            .next()
            .ok_or_else(|| HttpError::Protocol("HTTP status line is missing".into()))?;
        let status = parse_status(trim_cr(status_line))?;
        if status == 101 {
            return Err(HttpError::Protocol(
                "HTTP protocol switch responses are not supported".into(),
            ));
        }
        if (100..200).contains(&status) {
            let mut header_count = 0usize;
            for line in head.split(|&byte| byte == b'\n').skip(1) {
                header_count = header_count.saturating_add(1);
                if header_count > MAX_HEADER_COUNT || line.len() > MAX_HEADER_LINE {
                    return Err(HttpError::Protocol(
                        "Informational response has too many headers or too long a line".into(),
                    ));
                }
                let (name, _) = parse_header_line(line)?;
                if name.eq_ignore_ascii_case("content-length")
                    || name.eq_ignore_ascii_case("transfer-encoding")
                {
                    return Err(HttpError::Protocol(
                        "Informational responses cannot use body framing headers".into(),
                    ));
                }
            }
            start = sep.checked_add(4).ok_or_else(|| {
                HttpError::Protocol("Response offset calculation overflowed".into())
            })?;
            continue;
        }
        return Ok(Some(start));
    }
    Err(HttpError::Protocol(
        "Too many chained HTTP 1xx responses".into(),
    ))
}

#[derive(Clone, Copy)]
enum ResponseFraming {
    Bodyless,
    ContentLength { body_start: usize, length: usize },
    Chunked { body_start: usize },
    CloseDelimited,
}

#[derive(Default)]
pub(super) struct ResponseCompletion {
    /// `None` until the headers have arrived.
    framing: Option<ResponseFraming>,
    /// How far chunks have been checked; rescanning from the start on every read would be
    /// quadratic.
    chunk_position: usize,
}

impl ResponseCompletion {
    pub(super) fn is_complete(&mut self, raw: &[u8], max_response: u64) -> Result<bool, HttpError> {
        if self.framing.is_none() {
            self.framing = response_framing(raw, max_response)?;
        }
        match self.framing {
            None | Some(ResponseFraming::CloseDelimited) => Ok(false),
            Some(ResponseFraming::Bodyless) => Ok(true),
            Some(ResponseFraming::ContentLength { body_start, length }) => Ok(raw
                .len()
                .checked_sub(body_start)
                .is_some_and(|actual| actual >= length)),
            Some(ResponseFraming::Chunked { body_start }) => {
                let body = raw.get(body_start..).ok_or_else(|| {
                    HttpError::Protocol("HTTP body offset is outside the response".into())
                })?;
                Ok(chunked_wire_len_from(body, &mut self.chunk_position)?.is_some())
            }
        }
    }
}

/// Rejects Content-Length together with chunked encoding, and conflicting lengths: devices
/// disagree on which to trust and split the response differently.
fn response_framing(raw: &[u8], max_response: u64) -> Result<Option<ResponseFraming>, HttpError> {
    let Some(start) = final_response_start(raw)? else {
        return Ok(None);
    };
    let final_raw = &raw[start..];
    let Some(sep) = find(final_raw, b"\r\n\r\n") else {
        if final_raw.len() > MAX_HEADER_BYTES {
            return Err(HttpError::Protocol(
                "Response headers exceed the size limit".into(),
            ));
        }
        return Ok(None);
    };
    if sep > MAX_HEADER_BYTES {
        return Err(HttpError::Protocol(
            "Response headers exceed the size limit".into(),
        ));
    }

    let head = &final_raw[..sep];
    let mut lines = head.split(|&byte| byte == b'\n');
    let status_line = lines
        .next()
        .ok_or_else(|| HttpError::Protocol("HTTP status line is missing".into()))?;
    let status = parse_status(trim_cr(status_line))?;
    let mut content_length = None::<usize>;
    let mut chunked = false;
    let mut transfer_encoding_count = 0usize;
    let mut header_count = 0usize;

    for line in lines {
        header_count = header_count.saturating_add(1);
        if header_count > MAX_HEADER_COUNT || line.len() > MAX_HEADER_LINE {
            return Err(HttpError::Protocol(
                "Response has too many headers or too long a line".into(),
            ));
        }
        let (name, value) = parse_header_line(line)?;
        if name.eq_ignore_ascii_case("transfer-encoding") {
            transfer_encoding_count = transfer_encoding_count.saturating_add(1);
            if transfer_encoding_count > 1 || !value.eq_ignore_ascii_case("chunked") {
                return Err(HttpError::Protocol("Unsupported Transfer-Encoding".into()));
            }
            chunked = true;
        } else if name.eq_ignore_ascii_case("content-length") {
            if content_length.is_some() {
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
            content_length = Some(parsed);
        }
    }
    if chunked && content_length.is_some() {
        return Err(HttpError::Protocol(
            "Responses that use both Transfer-Encoding and Content-Length are not allowed".into(),
        ));
    }
    if status == 204 && (chunked || content_length.is_some()) {
        return Err(HttpError::Protocol(
            "A 204 response cannot use body framing headers".into(),
        ));
    }
    if matches!(status, 204 | 304) {
        return Ok(Some(ResponseFraming::Bodyless));
    }
    let body_start = start
        .checked_add(sep)
        .and_then(|value| value.checked_add(4))
        .ok_or_else(|| HttpError::Protocol("HTTP body offset calculation overflowed".into()))?;
    if chunked {
        return Ok(Some(ResponseFraming::Chunked { body_start }));
    }
    if let Some(expected) = content_length {
        return Ok(Some(ResponseFraming::ContentLength {
            body_start,
            length: expected,
        }));
    }
    Ok(Some(ResponseFraming::CloseDelimited))
}

/// Where the chunked body ends, or `None` if it has not all arrived.
fn chunked_wire_len_from(
    data: &[u8],
    completed_position: &mut usize,
) -> Result<Option<usize>, HttpError> {
    let mut pos = *completed_position;
    if pos > data.len() {
        return Err(HttpError::Protocol(
            "Chunk position is outside the body".into(),
        ));
    }
    loop {
        let Some(relative_eol) = find(&data[pos..], b"\r\n") else {
            return Ok(None);
        };
        let eol = pos
            .checked_add(relative_eol)
            .ok_or_else(|| HttpError::Protocol("Chunk offset calculation overflowed".into()))?;
        let size = parse_chunk_size(&data[pos..eol])?;
        pos = eol
            .checked_add(2)
            .ok_or_else(|| HttpError::Protocol("Chunk offset calculation overflowed".into()))?;

        if size == 0 {
            if data.len() < pos.saturating_add(2) {
                return Ok(None);
            }
            if data.get(pos..pos + 2) == Some(&b"\r\n"[..]) {
                return Ok(Some(pos + 2));
            }
            let Some(trailer_end) = find(&data[pos..], b"\r\n\r\n") else {
                return Ok(None);
            };
            validate_chunk_trailers(&data[pos..pos + trailer_end])?;
            return pos
                .checked_add(trailer_end)
                .and_then(|value| value.checked_add(4))
                .map(Some)
                .ok_or_else(|| {
                    HttpError::Protocol("Chunk trailer offset calculation overflowed".into())
                });
        }

        let chunk_end = pos
            .checked_add(size)
            .and_then(|value| value.checked_add(2))
            .ok_or_else(|| HttpError::Protocol("Chunk size calculation overflowed".into()))?;
        if data.len() < chunk_end {
            return Ok(None);
        }
        if data.get(chunk_end - 2..chunk_end) != Some(&b"\r\n"[..]) {
            return Err(HttpError::Protocol(
                "Chunk data is missing its trailing CRLF".into(),
            ));
        }
        pos = chunk_end;
        *completed_position = pos;
    }
}

pub(super) fn parse_response(raw: &[u8]) -> Result<Resp, HttpError> {
    let start = final_response_start(raw)?
        .ok_or_else(|| HttpError::Protocol("No final HTTP response".into()))?;
    let raw = &raw[start..];
    let sep = find(raw, b"\r\n\r\n")
        .ok_or_else(|| HttpError::Protocol("Could not find the end of the HTTP headers".into()))?;
    if sep > MAX_HEADER_BYTES {
        return Err(HttpError::Protocol(
            "Response headers exceed the size limit".into(),
        ));
    }
    let head = &raw[..sep];
    let body_raw = &raw[sep + 4..];

    let mut lines = head.split(|&b| b == b'\n');
    let status_line = lines
        .next()
        .ok_or_else(|| HttpError::Protocol("HTTP status line is missing".into()))?;
    let status = parse_status(trim_cr(status_line))?;

    let mut headers = Vec::new();
    let mut chunked = false;
    let mut has_transfer_encoding = false;
    let mut content_length: Option<usize> = None;
    let mut transfer_encoding_count = 0usize;
    let mut header_count = 0usize;
    for line in lines {
        header_count = header_count.saturating_add(1);
        if header_count > MAX_HEADER_COUNT || line.len() > MAX_HEADER_LINE {
            return Err(HttpError::Protocol(
                "Response has too many headers or too long a line".into(),
            ));
        }
        let (k, v) = parse_header_line(line)?;
        if k.eq_ignore_ascii_case("transfer-encoding") {
            transfer_encoding_count = transfer_encoding_count.saturating_add(1);
            if transfer_encoding_count > 1 || !v.trim().eq_ignore_ascii_case("chunked") {
                return Err(HttpError::Protocol("Unsupported Transfer-Encoding".into()));
            }
            has_transfer_encoding = true;
            chunked = true;
        }
        if k.eq_ignore_ascii_case("content-length") {
            if content_length.is_some() {
                return Err(HttpError::Protocol("Duplicate Content-Length".into()));
            }
            if v.is_empty() || !v.bytes().all(|byte| byte.is_ascii_digit()) {
                return Err(HttpError::Protocol("Invalid Content-Length".into()));
            }
            let parsed = v
                .parse::<usize>()
                .map_err(|_| HttpError::Protocol("Invalid Content-Length".into()))?;
            content_length = Some(parsed);
        }
        headers.push((k.to_string(), v.to_string()));
    }
    if has_transfer_encoding && content_length.is_some() {
        return Err(HttpError::Protocol(
            "Responses that use both Transfer-Encoding and Content-Length are not allowed".into(),
        ));
    }
    if status == 204 && (chunked || content_length.is_some()) {
        return Err(HttpError::Protocol(
            "A 204 response cannot use body framing headers".into(),
        ));
    }

    let body = if matches!(status, 204 | 304) {
        if !body_raw.is_empty() {
            return Err(HttpError::Protocol(
                "An HTTP response that must have no body contains data".into(),
            ));
        }
        Vec::new()
    } else if chunked {
        decode_chunked(body_raw)?
    } else if let Some(expected) = content_length {
        if body_raw.len() != expected {
            return Err(HttpError::Protocol(format!(
                "Content-Length mismatch: expected {expected}, got {}",
                body_raw.len()
            )));
        }
        body_raw.to_vec()
    } else {
        body_raw.to_vec()
    };
    Ok(Resp {
        status,
        headers,
        body,
    })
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

fn decode_chunked(mut data: &[u8]) -> Result<Vec<u8>, HttpError> {
    let mut out = Vec::new();
    loop {
        let eol = find(data, b"\r\n")
            .ok_or_else(|| HttpError::Protocol("Chunk size line is missing".into()))?;
        let size = parse_chunk_size(&data[..eol])?;
        data = &data[eol + 2..];
        if size == 0 {
            if data == b"\r\n" {
                return Ok(out);
            }
            let end = find(data, b"\r\n\r\n").ok_or_else(|| {
                HttpError::Protocol("Could not find the end of the chunk trailer".into())
            })?;
            if end + 4 != data.len() {
                return Err(HttpError::Protocol(
                    "Extra data after the chunked body".into(),
                ));
            }
            validate_chunk_trailers(&data[..end])?;
            return Ok(out);
        }
        let chunk_end = size
            .checked_add(2)
            .ok_or_else(|| HttpError::Protocol("Chunk size calculation overflowed".into()))?;
        if data.len() < chunk_end {
            return Err(HttpError::Protocol("Chunk data is truncated".into()));
        }
        if &data[size..chunk_end] != b"\r\n" {
            return Err(HttpError::Protocol(
                "Chunk data is missing its trailing CRLF".into(),
            ));
        }
        out.extend_from_slice(&data[..size]);
        data = &data[chunk_end..];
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
    for (index, line) in trailers.split(|&byte| byte == b'\n').enumerate() {
        if index >= MAX_HEADER_COUNT || line.len() > MAX_HEADER_LINE {
            return Err(HttpError::Protocol(
                "Chunk trailer has too many fields or too long a line".into(),
            ));
        }
        let (name, _) = parse_header_line(line)?;
        if name.eq_ignore_ascii_case("content-length")
            || name.eq_ignore_ascii_case("transfer-encoding")
        {
            return Err(HttpError::Protocol(
                "Chunk trailers cannot contain framing fields".into(),
            ));
        }
    }
    Ok(())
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
        ResponseCompletion::default().is_complete(raw, max_response)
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
        let mut raw = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n".to_vec();
        let body_start = raw.len();
        let mut completion = ResponseCompletion::default();
        assert!(!completion.is_complete(&raw, 1024 * 1024).unwrap());

        for _ in 0..4096 {
            raw.extend_from_slice(b"1\r\nx\r\n");
            assert!(!completion.is_complete(&raw, 1024 * 1024).unwrap());
            assert_eq!(completion.chunk_position, raw.len() - body_start);
        }

        raw.extend_from_slice(b"0\r\n\r\n");
        assert!(completion.is_complete(&raw, 1024 * 1024).unwrap());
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
