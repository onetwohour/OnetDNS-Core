use std::fs::File;
use std::io::{self, BufRead, BufReader, Seek};
use std::path::Path;

use onetdns_core::fs::open_regular;
use onetdns_core::memory;

use super::rule::is_rule_line;

/// A one-line list doubles its buffer.
pub fn max_list_bytes() -> u64 {
    memory::settings().limit() as u64 / 2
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

fn too_large(max: u64) -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        format!(
            "The list is larger than {} MiB, the most this system's memory allows",
            max >> 20
        ),
    )
}

pub fn check_rpz_file(path: &Path) -> io::Result<()> {
    let file = open_regular(path);
    let read = file.and_then(|file| read_list(BufReader::new(file), |_| {}));
    read.map_err(unreadable("RPZ file", path))
}

pub(super) fn unreadable<'a>(
    label: &'a str,
    path: &'a Path,
) -> impl Fn(io::Error) -> io::Error + Copy + 'a {
    move |error| {
        let path = path.display();
        io::Error::new(
            error.kind(),
            format!("Could not read {label} '{path}': {error}"),
        )
    }
}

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

/// Comments are left out, so a list that changed only its header keeps its parsed form.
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
