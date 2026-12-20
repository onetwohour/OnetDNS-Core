//! Audit entries kept on disk as JSON Lines, so a restart or an update does not lose them. The
//! newest are in the file itself and the ones before in `<file>.1`. Each file holds at most the
//! ring's capacity, so the two together hold what the ring shows and no more.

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
    /// Opened at the first entry.
    file: Option<File>,
    /// Lines in `path`; at the ring's capacity the file becomes `<path>.1`.
    lines: usize,
    /// The file ends inside a line, as a crash during a write leaves it; the next entry starts on a
    /// line of its own.
    torn: bool,
    /// A failure was reported and no write has succeeded since.
    failing: bool,
}

impl AuditFile {
    /// Also returns the newest `cap` entries kept, oldest first.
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

/// Adds the entries in `path` to `kept`, keeping the newest `cap`. Returns how many lines the file
/// holds and whether its last one is torn.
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

/// `None` for a line this version did not write whole.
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
mod tests {
    use super::super::{AuditContext, AuditLog};
    use super::*;
    use onetdns_core::test_scratch::ScratchDir;

    fn record_as(log: &AuditLog, role: Option<Role>, path: &str) {
        log.record_detail(
            AuditContext {
                role,
                actor: "operator",
                method: "POST",
                path,
                peer: "192.0.2.1",
                status: 200,
            },
            String::new(),
        );
    }

    fn record(log: &AuditLog, path: &str) {
        record_as(log, Some(Role::Admin), path);
    }

    fn paths(ring: &std::sync::Mutex<super::super::Ring>) -> Vec<String> {
        let ring = ring.lock().unwrap();
        ring.entries
            .iter()
            .map(|entry| entry.path.clone())
            .collect()
    }

    fn authenticated(log: &AuditLog) -> Vec<String> {
        paths(&log.rings.authenticated)
    }

    fn saving(dir: &Path, cap: usize) -> AuditLog {
        let log = AuditLog::in_dir(dir, cap);
        log.start_saving();
        log
    }

    /// Each authenticated file, older first, as its lines run.
    fn saved(dir: &Path) -> [Vec<String>; 2] {
        let path = dir.join("audit.jsonl");
        [previous(&path), path].map(|path| {
            let mut kept = VecDeque::new();
            read(&path, usize::MAX, &mut kept);
            kept.into_iter().map(|entry| entry.path).collect()
        })
    }

    #[test]
    fn a_reopened_log_shows_the_entries_it_kept() {
        let dir = ScratchDir::new();
        let log = saving(&dir, 10);
        record(&log, "/v1/block");
        record_as(&log, None, "/v1/setup");
        record(&log, "/v1/allow");
        drop(log);

        let log = saving(&dir, 10);
        assert_eq!(authenticated(&log), ["/v1/block", "/v1/allow"]);
        assert_eq!(paths(&log.rings.unauthenticated), ["/v1/setup"]);
        let shown = log.json();
        assert!(shown.contains("\"actor\":\"operator\""), "{shown}");
        assert!(shown.contains("\"action\":\"create_or_run\""), "{shown}");
    }

    #[test]
    /// Two files of `cap` lines each hold the last `cap` entries whenever there were that many.
    fn the_files_hold_what_the_ring_shows_and_no_more() {
        let dir = ScratchDir::new();
        let log = saving(&dir, 2);
        for name in ["/v1/a", "/v1/b", "/v1/c", "/v1/d", "/v1/e"] {
            record(&log, name);
        }
        drop(log);

        let mut files: Vec<_> = std::fs::read_dir(&*dir)
            .unwrap()
            .map(|entry| entry.unwrap().file_name().into_string().unwrap())
            .collect();
        files.sort();
        assert_eq!(files, ["audit.jsonl", "audit.jsonl.1"]);
        assert_eq!(authenticated(&saving(&dir, 2)), ["/v1/d", "/v1/e"]);
    }

    #[test]
    /// A crash during a write leaves part of a line; the entries around it still load.
    fn a_torn_line_loses_only_itself() {
        let dir = ScratchDir::new();
        let log = saving(&dir, 10);
        record(&log, "/v1/block");
        drop(log);
        let mut file = std::fs::OpenOptions::new()
            .append(true)
            .open(dir.join("audit.jsonl"))
            .unwrap();
        file.write_all(b"{\"ts_ms\":1,\"actor\":\"oper").unwrap();
        drop(file);

        let log = saving(&dir, 10);
        record(&log, "/v1/allow");
        drop(log);
        assert_eq!(authenticated(&saving(&dir, 10)), ["/v1/block", "/v1/allow"]);
    }

    #[test]
    /// A handoff that fails after the new process rotated the file. Each process reads the files
    /// when it starts saving, so neither appends to a file the other moved away.
    fn whoever_starts_saving_goes_on_from_what_the_other_saved() {
        let dir = ScratchDir::new();
        let old = saving(&dir, 3);
        let new = AuditLog::in_dir(&dir, 3);
        record(&old, "/v1/a1");
        record(&old, "/v1/a2");
        old.stop_saving();
        new.start_saving();
        assert_eq!(authenticated(&new), ["/v1/a1", "/v1/a2"]);
        for name in ["/v1/b1", "/v1/b2", "/v1/b3"] {
            record(&new, name);
        }
        new.stop_saving();
        old.start_saving();
        record(&old, "/v1/a3");
        assert_eq!(authenticated(&old), ["/v1/b2", "/v1/b3", "/v1/a3"]);
        assert_eq!(
            saved(&dir),
            [
                vec!["/v1/a1", "/v1/a2", "/v1/b1"],
                vec!["/v1/b2", "/v1/b3", "/v1/a3"]
            ]
        );
    }

    #[test]
    fn a_log_that_is_not_saving_leaves_the_files_alone() {
        let dir = ScratchDir::new();
        let log = AuditLog::in_dir(&dir, 3);
        record(&log, "/v1/before");
        log.start_saving();
        record(&log, "/v1/saved");
        log.stop_saving();
        record(&log, "/v1/after");
        assert_eq!(saved(&dir), [vec![], vec!["/v1/saved"]]);
    }

    #[test]
    fn a_line_with_an_unknown_role_is_not_loaded() {
        let line = "{\"ts_ms\":1,\"actor\":\"a\",\"role\":\"owner\",\"method\":\"POST\",\
                    \"action\":\"create_or_run\",\"path\":\"/v1/block\",\"peer\":\"p\",\
                    \"detail\":\"\",\"status\":200}";
        assert!(parse(line).is_none());
        assert!(parse(&line.replace("owner", "admin")).is_some());
    }
}
