//! What every downloaded list shares: the size limit, the check that turns away an error page, and
//! the copy kept on disk, whose header records the URL, the fetch time and the HTTP validators.

/// An HTML error page read as rules would block arbitrary names.
pub(super) fn looks_like_error_document(body: &str) -> bool {
    let prefix = body
        .trim_start()
        .chars()
        .take(512)
        .collect::<String>()
        .to_ascii_lowercase();
    prefix.starts_with("<!doctype html")
        || prefix.starts_with("<html")
        || prefix.contains("<head>")
        || prefix.contains("<body>")
        || body.as_bytes().contains(&0)
}

pub(super) const BLOCKLIST_MAX_RESPONSE: u64 = 128 * 1024 * 1024;

pub(super) fn blocklist_cache_key(url: &str) -> String {
    let mut h = 0xcbf29ce484222325u64;
    for b in url.as_bytes() {
        h ^= *b as u64;
        h = h.wrapping_mul(0x100000001b3);
    }
    format!("{h:016x}.list")
}

/// Cached lists start with header lines that all begin with this: the URL, when it was fetched,
/// and the validators.
pub(super) const CACHE_HEADER_PREFIX: &str = "# onetdns-";
pub(super) const BLOCKLIST_URL_LINE: &str = "# onetdns-url:";
pub(super) const RPZ_URL_LINE: &str = "# onetdns-rpz-url:";
pub(super) const UPDATED_LINE: &str = "# onetdns-updated:";
const ETAG_LINE: &str = "# onetdns-etag:";
const LAST_MODIFIED_LINE: &str = "# onetdns-last-modified:";

/// Splits a cached file into its header lines and the list after them.
pub(super) fn split_cache_header(text: &str) -> (Vec<&str>, &str) {
    let mut header = Vec::new();
    let mut rest = text;
    while rest.starts_with(CACHE_HEADER_PREFIX) {
        let (line, next) = rest.split_once('\n').unwrap_or((rest, ""));
        header.push(line.trim_end_matches('\r'));
        rest = next;
    }
    (header, rest)
}

/// HTTP validators kept in a cached list's header and sent back on the next refresh, so a list
/// that has not changed comes back as 304 instead of in full.
#[derive(Debug, Default, Clone, PartialEq)]
pub(super) struct Validators {
    pub(super) etag: Option<String>,
    pub(super) last_modified: Option<String>,
}

impl Validators {
    pub(super) fn from_response(resp: &onetdns_http::Resp) -> Self {
        Self {
            etag: header_value(resp.header("etag")),
            last_modified: header_value(resp.header("last-modified")),
        }
    }

    fn from_header(header: &[&str]) -> Self {
        let find = |prefix: &str| {
            header_value(
                header
                    .iter()
                    .find_map(|line| line.strip_prefix(prefix))
                    .map(str::to_string),
            )
        };
        Self {
            etag: find(ETAG_LINE),
            last_modified: find(LAST_MODIFIED_LINE),
        }
    }

    /// Reads only the header of the file at `path`, and only when its first line is `url_line`.
    pub(super) fn read(path: &std::path::Path, url_line: &str) -> Self {
        use std::io::{BufRead, Read};

        // The URL line and one response head after it: the validators came from one, and a header
        // that runs longer only loses them.
        let max_header = url_line.len() + onetdns_http::MAX_HEADER_BYTES;
        let Ok(file) = std::fs::File::open(path) else {
            return Self::default();
        };
        let mut lines = Vec::new();
        for line in std::io::BufReader::new(file.take(max_header as u64)).lines() {
            let Ok(line) = line else {
                break;
            };
            if !line.starts_with(CACHE_HEADER_PREFIX) {
                break;
            }
            lines.push(line);
        }
        if lines.first().map(String::as_str) != Some(url_line) {
            return Self::default();
        }
        let header: Vec<&str> = lines.iter().map(String::as_str).collect();
        Self::from_header(&header)
    }

    /// A 304 may carry new validators; the ones it leaves out stay.
    pub(super) fn refreshed(self, resp: &onetdns_http::Resp) -> Self {
        let fresh = Self::from_response(resp);
        Self {
            etag: fresh.etag.or(self.etag),
            last_modified: fresh.last_modified.or(self.last_modified),
        }
    }

    pub(super) fn is_empty(&self) -> bool {
        self.etag.is_none() && self.last_modified.is_none()
    }

    pub(super) fn apply(&self, mut req: onetdns_http::Req) -> onetdns_http::Req {
        if let Some(etag) = &self.etag {
            req = req.header("If-None-Match", etag);
        }
        if let Some(last_modified) = &self.last_modified {
            req = req.header("If-Modified-Since", last_modified);
        }
        req
    }

    pub(super) fn write_header(&self, out: &mut String) {
        for (prefix, value) in [
            (ETAG_LINE, &self.etag),
            (LAST_MODIFIED_LINE, &self.last_modified),
        ] {
            if let Some(value) = value {
                out.push_str(prefix);
                out.push_str(value);
                out.push('\n');
            }
        }
    }
}

/// A value that could break a header line, here or in the next request, is dropped.
fn header_value(value: Option<String>) -> Option<String> {
    value.filter(|value| !value.is_empty() && !value.chars().any(char::is_control))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_header_value_that_could_split_a_line_is_dropped() {
        assert_eq!(header_value(Some("\"ok\"".into())), Some("\"ok\"".into()));
        assert_eq!(header_value(Some("a\r\nX-Injected: 1".into())), None);
        assert_eq!(header_value(Some(String::new())), None);
    }
}
