//! Lease and reservation files, which several threads replace whole.

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use onetdns_core::fs::atomic_write;
use onetdns_core::MutexExt;

/// A file several threads replace whole, each with contents decided under a lock that orders
/// them. A write that reaches the file after newer contents is skipped, so the file never goes
/// back.
pub(crate) struct OrderedFile {
    path: PathBuf,
    staged: AtomicU64,
    written: Mutex<u64>,
}

impl OrderedFile {
    pub(crate) fn new(path: PathBuf) -> Arc<Self> {
        Arc::new(Self {
            path,
            staged: AtomicU64::new(0),
            written: Mutex::new(0),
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
        if *written >= self.seq {
            return Ok(());
        }
        atomic_write(&self.file.path, self.contents.as_bytes())?;
        *written = self.seq;
        Ok(())
    }
}
