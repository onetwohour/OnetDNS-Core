//! The newest lines are in the file and the ones before in `<file>.1`.

use std::collections::VecDeque;
use std::fs::File;
use std::io::{self, BufRead, BufReader, Write};
use std::path::{Path, PathBuf};

use onetdns_core::fs::{open_private, PrivateOpen};
use onetdns_core::json;

use super::{audit_action, AuditEntry};
use crate::api::auth::Role;

pub(super) struct AuditFile {
    path: PathBuf,
    file: Option<File>,
    lines: usize,
    /// A crash during a write leaves the last line torn; the next entry starts a new one.
    torn: bool,
    failing: bool,
}

impl AuditFile {
    pub(super) fn open(path: &Path, cap: usize) -> (VecDeque<AuditEntry>, Self) {
        let mut kept = VecDeque::with_capacity(cap);
        read(&previous(path), cap, &mut kept);
        let (lines, torn) = read(path, cap, &mut kept);
        let file = AuditFile {
            path: path.to_path_buf(),
            file: None,
            lines,
            torn,
            failing: false,
        };
        (kept, file)
    }

    pub(super) fn append(&mut self, entry: &AuditEntry, cap: usize) {
        match self.write(entry, cap) {
            Ok(()) => self.failing = false,
            Err(error) => {
                if !std::mem::replace(&mut self.failing, true) {
                    onetdns_core::warn!(
                        event = "audit.save_failed",
                        path = %self.path.display(),
                        %error,
                        "Could not write the audit log file; new entries are kept in memory only"
                    );
                }
            }
        }
    }

    fn write(&mut self, entry: &AuditEntry, cap: usize) -> io::Result<()> {
        if self.lines >= cap {
            self.file = None;
            std::fs::rename(&self.path, previous(&self.path))?;
            (self.lines, self.torn) = (0, false);
        }
        let file = match &mut self.file {
            Some(file) => file,
            None => {
                if let Some(dir) = self.path.parent().filter(|dir| !dir.as_os_str().is_empty()) {
                    crate::persist::create_dir_private(dir)?;
                }
                self.file
                    .insert(open_private(&self.path, PrivateOpen::Append)?)
            }
        };
        let mut line = String::from(if self.torn { "\n" } else { "" });
        line.push_str(&entry.json());
        line.push('\n');
        file.write_all(line.as_bytes())?;
        (self.lines, self.torn) = (self.lines + 1, false);
        Ok(())
    }
}

fn previous(path: &Path) -> PathBuf {
    let mut name = path.as_os_str().to_owned();
    name.push(".1");
    PathBuf::from(name)
}

fn read(path: &Path, cap: usize, kept: &mut VecDeque<AuditEntry>) -> (usize, bool) {
    let file = match File::open(path) {
        Ok(file) => file,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return (0, false),
        Err(error) => {
            onetdns_core::warn!(
                event = "audit.load_failed",
                path = %path.display(),
                %error,
                "Could not read the saved audit log; the entries in it are not shown"
            );
            return (0, false);
        }
    };
    let mut reader = BufReader::new(file);
    let (mut lines, mut torn) = (0, false);
    let mut line = Vec::new();
    loop {
        line.clear();
        match reader.read_until(b'\n', &mut line) {
            Ok(0) => break,
            Ok(_) => {}
            Err(error) => {
                onetdns_core::warn!(
                    event = "audit.load_failed",
                    path = %path.display(),
                    %error,
                    "Could not read the rest of the saved audit log"
                );
                break;
            }
        }
        lines += 1;
        torn = line.last() != Some(&b'\n');
        let Some(entry) = std::str::from_utf8(&line).ok().and_then(parse) else {
            continue;
        };
        if kept.len() == cap {
            kept.pop_front();
        }
        kept.push_back(entry);
    }
    (lines, torn)
}

fn parse(line: &str) -> Option<AuditEntry> {
    let entry = json::parse(line).ok()?;
    let text = |key: &str| entry.get(key)?.as_str().map(str::to_string);
    let role = match entry.get("role")?.as_str()? {
        "none" => None,
        name => Some(Role::from_name(name)?),
    };
    let method = text("method")?;
    Some(AuditEntry {
        ts_ms: entry.get("ts_ms")?.as_u64()?,
        actor: text("actor")?,
        role,
        action: audit_action(&method),
        method,
        path: text("path")?,
        peer: text("peer")?,
        detail: text("detail")?,
        status: u16::try_from(entry.get("status")?.as_u64()?).ok()?,
    })
}

#[cfg(test)]
#[path = "../../../tests/unit/api/audit/disk.rs"]
mod tests;
