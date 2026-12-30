//! Reading a list file: its size and line limits, and the digest of its rule lines that the
//! parsed-list store is keyed by.

use std::fs::File;
use std::io::{BufRead, BufReader, Read, Seek};
use std::path::Path;

use super::rule::is_rule_line;

/// The largest list file that is read.
pub const MAX_LIST_BYTES: u64 = 128 * 1024 * 1024;
const MAX_LINE_BYTES: u64 = 1024 * 1024;

/// Calls `on_line` with each line of a list, line ending included. Fails partway on a list over
/// [`MAX_LIST_BYTES`], a line over 1 MiB, or text that is not UTF-8.
pub fn read_list(list: impl BufRead, mut on_line: impl FnMut(&str)) -> std::io::Result<()> {
    let refuse = |why: &str| Err(std::io::Error::new(std::io::ErrorKind::InvalidData, why));
    let mut list = list.take(MAX_LIST_BYTES + 1);
    let mut line = String::new();
    let mut total = 0;
    loop {
        line.clear();
        let read = (&mut list).take(MAX_LINE_BYTES + 1).read_line(&mut line)? as u64;
        if read == 0 {
            return Ok(());
        }
        if read > MAX_LINE_BYTES {
            return refuse("Filter rule line exceeds the 1 MiB size limit");
        }
        total += read;
        if total > MAX_LIST_BYTES {
            return refuse("Filter list exceeds the 128 MiB size limit");
        }
        on_line(&line);
    }
}

/// Reads the whole file once before any rule of it is applied, so a file that fails partway
/// applies none. With `digest`, also feeds it every line on the way.
pub(super) fn open_validated_list_file(
    path: &Path,
    mut digest: Option<&mut RulesDigest>,
) -> std::io::Result<File> {
    let mut file = File::open(path)?;
    read_list(BufReader::new(&file), |line| {
        if let Some(digest) = digest.as_deref_mut() {
            digest.line(line);
        }
    })?;
    file.rewind()?;
    Ok(file)
}

/// Identifies what parsing a list depends on: its trimmed rule lines in order, and whether they
/// are read as allow rules. Comments are left out, so a list that changed only its header keeps
/// its parsed form.
pub(super) struct RulesDigest(sha2::Sha256);

impl RulesDigest {
    pub(super) fn new(allow: bool) -> Self {
        use sha2::Digest;
        Self(sha2::Sha256::new_with_prefix([u8::from(allow)]))
    }

    fn line(&mut self, line: &str) {
        use sha2::Digest;
        let line = line.trim();
        if is_rule_line(line) {
            self.0.update(line.as_bytes());
            self.0.update(b"\n");
        }
    }

    pub(super) fn finish(self) -> [u8; 32] {
        use sha2::Digest;
        self.0.finalize().into()
    }
}

#[cfg(test)]
#[path = "../../tests/unit/loader/file.rs"]
mod tests;
