use std::path::{Path, PathBuf};
use std::sync::Arc;

use onetdns_core::Clocks;

use crate::ordered_file::{OrderedFile, StagedWrite};

/// Rewritten at twice the lines it needs, which the lines appended since have paid for.
pub(crate) struct LeaseLog {
    file: Arc<OrderedFile>,
    changes: String,
    lines: usize,
    /// The file may hold what the leases no longer say.
    stale: bool,
    clocks: Clocks,
    turn: Turn,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Turn {
    Ours,
    /// Another process may have written it since.
    Lent,
    Unread,
}

impl LeaseLog {
    pub(crate) fn new(path: PathBuf) -> Self {
        Self {
            file: OrderedFile::new(path),
            changes: String::new(),
            lines: 0,
            stale: true,
            clocks: Clocks::now(),
            turn: Turn::Ours,
        }
    }

    pub(crate) fn unread_file(path: PathBuf) -> Self {
        Self {
            turn: Turn::Unread,
            ..Self::new(path)
        }
    }

    pub(crate) fn path(&self) -> &Path {
        self.file.path()
    }

    pub(crate) fn flush(&self) -> Option<StagedWrite> {
        (!self.lent()).then(|| self.file.flush())
    }

    pub(crate) fn lend(&mut self) {
        if self.turn == Turn::Ours {
            self.turn = Turn::Lent;
        }
        self.stale = true;
    }

    pub(crate) fn lent(&self) -> bool {
        self.turn != Turn::Ours
    }

    pub(crate) fn unread(&mut self) -> bool {
        std::mem::replace(&mut self.turn, Turn::Unread) == Turn::Lent
    }

    pub(crate) fn take_back(&mut self) -> bool {
        self.stale = true;
        std::mem::replace(&mut self.turn, Turn::Ours) == Turn::Unread
    }

    pub(crate) fn note(&mut self, line: impl FnOnce(&mut String, Clocks)) {
        if !self.stale {
            line(&mut self.changes, self.clocks);
        }
    }

    /// The file goes whole when the wall clock moved, since every time in it moves too.
    pub(crate) fn stage(
        &mut self,
        live: usize,
        whole: impl FnOnce(Clocks) -> String,
    ) -> Option<StagedWrite> {
        if self.lent() {
            return None;
        }
        let clocks = Clocks::now();
        let rewrite = self.stale || self.file.broken() || clocks.wall_moved_since(self.clocks);
        if !rewrite && self.changes.is_empty() {
            return None;
        }
        let changes = std::mem::take(&mut self.changes);
        let changed = lines(&changes);
        if rewrite || self.lines + changed > 2 * live {
            self.stale = false;
            self.clocks = clocks;
            let text = whole(clocks);
            self.lines = lines(&text).saturating_sub(1);
            return Some(self.file.replace(text));
        }
        self.lines += changed;
        Some(self.file.append(changes))
    }
}

/// What follows the last newline was cut short, and its clients were not answered.
pub(crate) fn read_complete(path: &Path) -> std::io::Result<Option<Vec<u8>>> {
    let mut bytes = match onetdns_core::fs::read_regular(path) {
        Ok(bytes) => bytes,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error),
    };
    let complete = bytes
        .iter()
        .rposition(|&byte| byte == b'\n')
        .map_or(0, |end| end + 1);
    bytes.truncate(complete);
    Ok(Some(bytes))
}

pub(crate) fn corrupted(what: impl Into<String>) -> std::io::Error {
    std::io::Error::new(std::io::ErrorKind::InvalidData, what.into())
}

fn lines(text: &str) -> usize {
    text.bytes().filter(|&byte| byte == b'\n').count()
}

#[cfg(test)]
#[path = "../tests/unit/lease_log.rs"]
mod tests;
