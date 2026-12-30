//! Lease files kept as logs of changes.

use std::path::{Path, PathBuf};
use std::sync::Arc;

use onetdns_core::Clocks;

use crate::ordered_file::{OrderedFile, StagedWrite};

/// A lease file whose lines each say what one key holds now, replacing what earlier lines said.
/// A save appends a line per change, so its cost does not grow with the number of leases. Once the
/// file would hold more than twice the lines of a rewrite, it is written whole; the lines appended
/// since the last rewrite pay for that.
pub(crate) struct LeaseLog {
    file: Arc<OrderedFile>,
    /// Lines for changes not yet staged.
    changes: String,
    /// Lines the file holds after its header once what was staged is written.
    lines: usize,
    /// The file must be written whole: it may hold what the leases no longer say.
    stale: bool,
    /// The clocks the file's times were converted with.
    clocks: Clocks,
    turn: Turn,
}

/// Who writes the file.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Turn {
    Ours,
    /// Another process may have written it since; it is read before this log writes again.
    Lent,
    /// Lent, and reading it failed.
    Unread,
}

impl LeaseLog {
    /// Written whole at the first save, which drops what the file held beyond the leases read
    /// from it.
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

    /// For a file that could not be read at start: like a lent one, it is read before anything
    /// is written, as the leases in it may be in use.
    pub(crate) fn unread_file(path: PathBuf) -> Self {
        Self {
            turn: Turn::Unread,
            ..Self::new(path)
        }
    }

    pub(crate) fn path(&self) -> &Path {
        self.file.path()
    }

    /// A write that is Ok once the file holds what was staged: another thread may still be
    /// writing it, or have failed to. `None` while the file is lent.
    pub(crate) fn flush(&self) -> Option<StagedWrite> {
        (!self.lent()).then(|| self.file.flush())
    }

    /// Leaves the file to another process: nothing is staged until [`LeaseLog::take_back`].
    pub(crate) fn lend(&mut self) {
        if self.turn == Turn::Ours {
            self.turn = Turn::Lent;
        }
        self.stale = true;
    }

    /// Whether the file must be read before this log writes it.
    pub(crate) fn lent(&self) -> bool {
        self.turn != Turn::Ours
    }

    /// Reading the lent file failed. Whether it is the first failure since it was lent.
    pub(crate) fn unread(&mut self) -> bool {
        std::mem::replace(&mut self.turn, Turn::Unread) == Turn::Lent
    }

    /// The lent file was read; the next save writes it whole. Whether reading it had failed.
    pub(crate) fn take_back(&mut self) -> bool {
        self.stale = true;
        std::mem::replace(&mut self.turn, Turn::Ours) == Turn::Unread
    }

    /// Adds a change: `line` writes one line, ending in a newline, converting times with the
    /// clocks it is given.
    pub(crate) fn note(&mut self, line: impl FnOnce(&mut String, Clocks)) {
        if !self.stale {
            line(&mut self.changes, self.clocks);
        }
    }

    /// The write for the changes since the last call, if there is one; the caller writes it after
    /// releasing the lock it calls this under. `whole` writes the file for the leases as they are,
    /// converting times with the clocks it is given, and `live` is at least its lines after the
    /// header. The file is written whole when the wall clock moved, which moves every time in it.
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

/// The bytes of a log up to its last newline; `None` when the file is missing. What follows is an
/// append cut short, whose clients were not answered, and it can end inside a character.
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

/// The error for a lease file that holds no whole lease table.
pub(crate) fn corrupted(what: impl Into<String>) -> std::io::Error {
    std::io::Error::new(std::io::ErrorKind::InvalidData, what.into())
}

fn lines(text: &str) -> usize {
    text.bytes().filter(|&byte| byte == b'\n').count()
}

#[cfg(test)]
#[path = "../tests/unit/lease_log.rs"]
mod tests;
