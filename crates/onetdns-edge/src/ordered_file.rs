//! Lease and reservation files, which several threads replace whole.

use std::collections::hash_map::RandomState;
use std::hash::BuildHasher;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};

use onetdns_core::fs::atomic_write;
use onetdns_core::MutexExt;

/// A file several threads replace whole, each with contents decided under a lock that orders
/// them. A write that reaches the file after newer contents is skipped, so the file never goes
/// back.
pub(crate) struct OrderedFile {
    path: PathBuf,
    staged: AtomicU64,
    written: Mutex<Written>,
    /// Set for a file people edit too, to tell their contents from this process's.
    hand_edited: Option<RandomState>,
}

struct Written {
    seq: u64,
    /// Hash of what this process last read or wrote in a hand-edited file.
    seen: Option<u64>,
}

impl OrderedFile {
    pub(crate) fn new(path: PathBuf) -> Arc<Self> {
        Self::with(path, None)
    }

    /// For a file people edit while the server runs; see `hold`.
    pub(crate) fn hand_edited(path: PathBuf) -> Arc<Self> {
        Self::with(path, Some(RandomState::new()))
    }

    fn with(path: PathBuf, hand_edited: Option<RandomState>) -> Arc<Self> {
        Arc::new(Self {
            path,
            staged: AtomicU64::new(0),
            written: Mutex::new(Written { seq: 0, seen: None }),
            hand_edited,
        })
    }

    pub(crate) fn path(&self) -> &Path {
        &self.path
    }

    /// Call it under the lock that decided `contents`, so the order of calls is the order of
    /// the states.
    pub(crate) fn stage(self: &Arc<Self>, contents: String) -> StagedWrite {
        let seq = self.staged.fetch_add(1, Ordering::Relaxed) + 1;
        StagedWrite {
            file: self.clone(),
            seq,
            contents,
        }
    }

    /// Holds off this process's writes to a hand-edited file, so a write landing while the file is
    /// read cannot pass for an edit. `None` for a file only this process writes.
    pub(crate) fn hold(&self) -> Option<Held<'_>> {
        Some(Held {
            hasher: self.hand_edited.as_ref()?,
            written: self.written.lock_recover(),
        })
    }
}

pub(crate) struct Held<'a> {
    hasher: &'a RandomState,
    written: MutexGuard<'a, Written>,
}

/// Contents of a hand-edited file that this process did not read or write there.
pub(crate) struct Edit(u64);

impl Held<'_> {
    /// `None` when `contents` are what this process last read or wrote there.
    pub(crate) fn edit(&self, contents: &[u8]) -> Option<Edit> {
        let seen = self.hasher.hash_one(contents);
        (self.written.seen != Some(seen)).then_some(Edit(seen))
    }

    /// Takes the edit as read, so the same contents are not an edit again.
    pub(crate) fn note(&mut self, edit: Edit) {
        self.written.seen = Some(edit.0);
    }
}

pub(crate) struct StagedWrite {
    file: Arc<OrderedFile>,
    seq: u64,
    contents: String,
}

impl StagedWrite {
    pub(crate) fn path(&self) -> &Path {
        &self.file.path
    }

    /// Ok once these contents or newer ones are on disk.
    pub(crate) fn write(&self) -> std::io::Result<()> {
        let mut written = self.file.written.lock_recover();
        if written.seq >= self.seq {
            return Ok(());
        }
        atomic_write(&self.file.path, self.contents.as_bytes())?;
        written.seq = self.seq;
        if let Some(hasher) = &self.file.hand_edited {
            written.seen = Some(hasher.hash_one(self.contents.as_bytes()));
        }
        Ok(())
    }
}
