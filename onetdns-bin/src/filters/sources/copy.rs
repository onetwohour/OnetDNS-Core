//! The copy of a downloaded list on disk: a header with the list's URL, its fetch time and its HTTP
//! validators, then the list as it came.

use std::fs::File;
use std::io::{self, BufRead, BufReader, BufWriter, Read, Write};
use std::path::Path;

use onetdns_filter::{read_list, MAX_LIST_BYTES};

use super::Kind;
use crate::atomic_file::atomic_write_with;

/// Every header line starts with this.
const HEADER_PREFIX: &str = "# onetdns-";
const UPDATED_LINE: &str = "# onetdns-updated:";
const ETAG_LINE: &str = "# onetdns-etag:";
const LAST_MODIFIED_LINE: &str = "# onetdns-last-modified:";

#[derive(Debug, PartialEq)]
pub(super) struct Header {
    pub(super) updated_unix: u64,
    pub(super) validators: Validators,
}

impl Header {
    /// `url_line` comes first and says which list the copy holds.
    fn text(&self, url_line: &str) -> String {
        let mut text = format!("{url_line}\n{UPDATED_LINE}{}\n", self.updated_unix);
        for (name, value) in [
            (ETAG_LINE, &self.validators.etag),
            (LAST_MODIFIED_LINE, &self.validators.last_modified),
        ] {
            if let Some(value) = value {
                text.extend([name, value.as_str(), "\n"]);
            }
        }
        text
    }
}

fn invalid(why: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, why)
}

/// Opens the copy saved under `url_line` and reads its header. The reader is left at the list.
pub(super) fn open(path: &Path, url_line: &str) -> io::Result<(Header, BufReader<File>)> {
    let mut reader = BufReader::new(File::open(path)?);
    let mut lines = Vec::new();
    loop {
        let mut line = Vec::new();
        let mut start = reader.by_ref().take(HEADER_PREFIX.len() as u64);
        let read = start.read_until(b'\n', &mut line)?;
        if line != HEADER_PREFIX.as_bytes() {
            reader.seek_relative(-(read as i64))?;
            break;
        }
        reader.read_until(b'\n', &mut line)?;
        lines.push(String::from_utf8(line).map_err(|_| invalid("The header is not UTF-8"))?);
    }
    let mut lines = lines.iter().map(|line| line.trim_end_matches(['\r', '\n']));
    if lines.next() != Some(url_line) {
        return Err(invalid("The file holds another list"));
    }
    let updated_unix = lines
        .next()
        .and_then(|line| line.strip_prefix(UPDATED_LINE)?.parse().ok())
        .ok_or_else(|| invalid("The header has no fetch time"))?;
    let mut validators = Validators::default();
    for line in lines {
        if let Some(etag) = line.strip_prefix(ETAG_LINE) {
            validators.etag = header_value(etag);
        } else if let Some(date) = line.strip_prefix(LAST_MODIFIED_LINE) {
            validators.last_modified = header_value(date);
        }
    }
    let header = Header {
        updated_unix,
        validators,
    };
    Ok((header, reader))
}

/// Replaces the copy at `path`. What a build would refuse for its size is not saved.
pub(super) fn write(
    path: &Path,
    url_line: &str,
    header: &Header,
    list: impl Read,
) -> io::Result<()> {
    let header = header.text(url_line);
    let room = MAX_LIST_BYTES.saturating_sub(header.len() as u64);
    // Windows does not replace an open file, so `list`, which may read the old copy, has to be
    // closed when this returns.
    atomic_write_with(path, false, move |file| {
        let mut out = BufWriter::new(file);
        out.write_all(header.as_bytes())?;
        if io::copy(&mut list.take(room + 1), &mut out)? > room {
            return Err(invalid("The list exceeds the 128 MiB size limit"));
        }
        out.flush()
    })
}

/// What the dashboard shows of a list.
#[derive(Debug, Default, PartialEq)]
pub(super) struct Summary {
    /// Empty when the list names none.
    pub(super) title: String,
    pub(super) rules: usize,
}

/// The title stands at the top; a list further down only mentions one.
const TITLE_LINES: usize = 64;
/// Enough of a list to tell it from a web page.
const START_BYTES: usize = 512;

/// Reads a list to its end under the limits a build reads it with. Refuses one that a build could
/// not use, and a web page, whose text would block arbitrary names.
pub(super) fn summarize(kind: Kind, list: impl BufRead) -> Result<Summary, String> {
    let mut summary = Summary::default();
    let mut lines = 0;
    let mut start = String::new();
    let mut binary = false;
    read_list(list, |line| {
        if start.len() < START_BYTES {
            let text = if start.is_empty() {
                line.trim_start()
            } else {
                line
            };
            start.extend(
                text.chars()
                    .take(START_BYTES)
                    .map(|c| c.to_ascii_lowercase()),
            );
        }
        binary |= line.contains('\0');
        let line = line.trim();
        match kind {
            Kind::Blocklist => {
                if lines < TITLE_LINES && summary.title.is_empty() {
                    summary.title = title_in(line).unwrap_or_default().to_string();
                }
                let comment = line.starts_with(['!', '#']);
                summary.rules += usize::from(!line.is_empty() && !comment);
            }
            Kind::Rpz => summary.rules += usize::from(is_rpz_rule(line)),
        }
        lines += 1;
    })
    .map_err(|error| error.to_string())?;
    let web_page = start.starts_with("<!doctype html")
        || start.starts_with("<html")
        || start.contains("<head>")
        || start.contains("<body>");
    if binary || web_page {
        return Err("The download is not a filter list".to_string());
    }
    if summary.rules == 0 {
        return Err("The list has no rules".to_string());
    }
    Ok(summary)
}

fn title_in(line: &str) -> Option<&str> {
    let comment = line.strip_prefix(['!', '#'])?.trim();
    let title = comment
        .strip_prefix("Title:")
        .or_else(|| comment.strip_prefix("title:"))?;
    Some(title.trim())
}

fn is_rpz_rule(line: &str) -> bool {
    !line.starts_with([';', '$', '@'])
        && line.split_whitespace().any(|token| {
            ["CNAME", "A", "AAAA", "PTR", "TXT"]
                .iter()
                .any(|record| token.eq_ignore_ascii_case(record))
        })
}

/// HTTP validators kept in a copy's header and sent back on the next refresh, so a list that has
/// not changed comes back as 304 instead of in full.
#[derive(Debug, Default, Clone, PartialEq)]
pub(super) struct Validators {
    pub(super) etag: Option<String>,
    pub(super) last_modified: Option<String>,
}

impl Validators {
    pub(super) fn from_response(response: &onetdns_http::Resp) -> Self {
        let value = |name| header_value(response.header(name)?);
        Self {
            etag: value("etag"),
            last_modified: value("last-modified"),
        }
    }

    /// A 304 may carry new validators; the ones it leaves out stay.
    pub(super) fn refreshed(&self, response: &onetdns_http::Resp) -> Self {
        let fresh = Self::from_response(response);
        Self {
            etag: fresh.etag.or_else(|| self.etag.clone()),
            last_modified: fresh.last_modified.or_else(|| self.last_modified.clone()),
        }
    }

    pub(super) fn is_empty(&self) -> bool {
        self.etag.is_none() && self.last_modified.is_none()
    }

    pub(super) fn apply(&self, mut request: onetdns_http::Req) -> onetdns_http::Req {
        if let Some(etag) = &self.etag {
            request = request.header("If-None-Match", etag);
        }
        if let Some(last_modified) = &self.last_modified {
            request = request.header("If-Modified-Since", last_modified);
        }
        request
    }
}

/// A value that could break a header line, here or in the next request, is dropped.
fn header_value(value: &str) -> Option<String> {
    (!value.is_empty() && !value.chars().any(char::is_control)).then(|| value.to_string())
}

#[cfg(test)]
#[path = "../../../tests/unit/filters/sources/copy.rs"]
mod tests;
