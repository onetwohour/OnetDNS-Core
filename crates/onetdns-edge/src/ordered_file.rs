use std::collections::hash_map::RandomState;
use std::hash::BuildHasher;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};

use onetdns_core::fs::atomic_write;
use onetdns_core::MutexExt;

pub(crate) struct OrderedFile {
    path: PathBuf,
    pending: Mutex<Pending>,
    written: Mutex<Written>,
    /// Lines appended after a failed write could follow a gap.
    broken: AtomicBool,
    hand_edited: Option<RandomState>,
}

#[derive(Default)]
struct Pending {
    seq: u64,
    whole: Option<String>,
    appended: String,
}

struct Written {
    seq: u64,
    seen: Option<u64>,
}

impl OrderedFile {
    pub(crate) fn new(path: PathBuf) -> Arc<Self> {
        Self::with(path, None)
    }

    pub(crate) fn hand_edited(path: PathBuf) -> Arc<Self> {
        Self::with(path, Some(RandomState::new()))
    }

    fn with(path: PathBuf, hand_edited: Option<RandomState>) -> Arc<Self> {
        Arc::new(Self {
            path,
            pending: Mutex::default(),
            written: Mutex::new(Written { seq: 0, seen: None }),
            broken: AtomicBool::new(false),
            hand_edited,
        })
    }

    pub(crate) fn path(&self) -> &Path {
        &self.path
    }

    pub(crate) fn broken(&self) -> bool {
        self.broken.load(Ordering::Relaxed)
    }

    /// Under the lock that decided `contents`, so calls come in the order of the states.
    pub(crate) fn replace(self: &Arc<Self>, contents: String) -> StagedWrite {
        let mut pending = self.pending.lock_recover();
        pending.whole = Some(contents);
        pending.appended.clear();
        self.staged(&mut pending)
    }

    pub(crate) fn append(self: &Arc<Self>, lines: String) -> StagedWrite {
        let mut pending = self.pending.lock_recover();
        if pending.appended.is_empty() {
            pending.appended = lines;
        } else {
            pending.appended.push_str(&lines);
        }
        self.staged(&mut pending)
    }

    pub(crate) fn flush(self: &Arc<Self>) -> StagedWrite {
        let seq = self.pending.lock_recover().seq;
        StagedWrite {
            file: self.clone(),
            seq,
        }
    }

    fn staged(self: &Arc<Self>, pending: &mut Pending) -> StagedWrite {
        pending.seq += 1;
        StagedWrite {
            file: self.clone(),
            seq: pending.seq,
        }
    }

    /// A write that lands while the file is read must not pass for an edit.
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

pub(crate) struct Edit(u64);

impl Held<'_> {
    pub(crate) fn edit(&self, contents: &[u8]) -> Option<Edit> {
        let seen = self.hasher.hash_one(contents);
        (self.written.seen != Some(seen)).then_some(Edit(seen))
    }

    pub(crate) fn note(&mut self, edit: Edit) {
        self.written.seen = Some(edit.0);
    }
}

pub(crate) struct StagedWrite {
    file: Arc<OrderedFile>,
    seq: u64,
}

impl StagedWrite {
    pub(crate) fn path(&self) -> &Path {
        &self.file.path
    }

    pub(crate) fn write(&self) -> std::io::Result<()> {
        let file = &self.file;
        let mut written = file.written.lock_recover();
        if written.seq >= self.seq {
            return Ok(());
        }
        let (seq, whole, appended) = {
            let mut pending = file.pending.lock_recover();
            let appended = std::mem::take(&mut pending.appended);
            (pending.seq, pending.whole.take(), appended)
        };
        let result = match whole {
            Some(mut whole) => {
                whole.push_str(&appended);
                let result = atomic_write(&file.path, whole.as_bytes());
                if let (Ok(()), Some(hasher)) = (&result, &file.hand_edited) {
                    written.seen = Some(hasher.hash_one(whole.as_bytes()));
                }
                result
            }
            None if file.broken() => Err(std::io::Error::other(
                "an earlier write failed, so the next save writes the file whole",
            )),
            None => append_synced(&file.path, appended.as_bytes()),
        };
        file.broken.store(result.is_err(), Ordering::Relaxed);
        if result.is_ok() {
            written.seq = seq;
        }
        result
    }
}

/// Fails rather than create the file, which would hold the lines without what came before.
fn append_synced(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    let mut file = std::fs::OpenOptions::new().append(true).open(path)?;
    file.write_all(bytes)?;
    file.sync_data()
}
