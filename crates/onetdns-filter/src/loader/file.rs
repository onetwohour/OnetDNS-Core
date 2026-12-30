//! Reading a list file.

use std::fs::File;
use std::io::{self, BufRead, BufReader, Seek};
use std::path::Path;

use onetdns_core::fs::open_regular;
use onetdns_core::memory;

use super::rule::is_rule_line;

/// Half: a one-line list doubles its buffer, and an RPZ zone sits beside its rules.
pub fn max_list_bytes() -> u64 {
    memory::configured() as u64 / 2
}

pub fn read_list(list: impl BufRead, on_line: impl FnMut(&str)) -> io::Result<()> {
    read_list_within(list, max_list_bytes(), on_line)
}

fn read_list_within(list: impl BufRead, max: u64, mut on_line: impl FnMut(&str)) -> io::Result<()> {
    let mut list = list.take(max + 1);
    let mut line = String::new();
    loop {
        line.clear();
        let read = list.read_line(&mut line)?;
        if list.limit() == 0 {
            return Err(too_large(max));
        }
        if read == 0 {
            return Ok(());
        }
        on_line(&line);
    }
}

pub(super) fn too_large(max: u64) -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        format!(
            "The list is larger than {} MiB, the most this system's memory allows",
            max >> 20
        ),
    )
}

/// Reads the whole file once before any rule of it is applied, so a file that fails partway
/// applies none. With `digest`, also feeds it every line on the way.
pub(super) fn open_validated_list_file(
    path: &Path,
    mut digest: Option<&mut RulesDigest>,
) -> io::Result<File> {
    let mut file = open_regular(path)?;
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
