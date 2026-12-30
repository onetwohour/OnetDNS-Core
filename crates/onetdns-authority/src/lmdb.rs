//! Reads zones from an LMDB file by parsing the file format directly, without linking liblmdb.
//! It takes no slot in the lock file, so the writer never waits for it; `read_snapshot` checks
//! that a load did not see pages the writer reused.
//!
//! The file is not written by this server: every offset is bounds-checked, and trees whose page
//! numbers form a cycle must not trap the reader.

use std::collections::BTreeMap;
use std::io::{Read, Seek, SeekFrom};
use std::path::PathBuf;

use onetdns_core::fs::FileStamp;
use onetdns_core::memory::Share;

use crate::budget::{no_room, pay, share};
use crate::source::{HeldZones, ZoneSource};
use crate::ZoneStore;

/// A read that overlapped commits is tried this often; after that the old zones stay.
const ATTEMPTS: usize = 3;
/// The page header and `MDB_meta`, which ends with the transaction ID.
const META_END: usize = 152;
/// LMDB's own CURSOR_STACK: LMDB cannot read a tree with more levels.
const MAX_TREE_LEVELS: u32 = 32;
/// The page sizes LMDB uses, the most common first, which lowers the chance of mistaking another
/// page for the second meta page.
const PAGE_SIZES: [usize; 8] = [4096, 8192, 16384, 32768, 512, 1024, 2048, 65536];
/// Both meta pages at any of them.
const HEAD: u64 = (65_536 + META_END) as u64;

const META_MAGIC: u32 = 0xBEEF_C0DE;
const P_BRANCH: u16 = 0x01;
const P_LEAF: u16 = 0x02;
const P_OVERFLOW: u16 = 0x04;
const P_META: u16 = 0x08;
/// The node's value is on overflow pages.
const F_BIGDATA: u16 = 0x01;

/// Keys are origins, values zone text.
pub struct LmdbZoneSource {
    path: PathBuf,
    /// The file and its meta pages as they stood before the last read that succeeded.
    seen: Option<(FileStamp, Metas)>,
    held: HeldZones<String>,
}

impl LmdbZoneSource {
    pub fn new(path: impl Into<PathBuf>) -> Self {
        LmdbZoneSource {
            path: path.into(),
            seen: None,
            held: HeldZones::default(),
        }
    }

    /// Either can tell of a change alone: a writer that maps the file may leave its times as they
    /// were, and a restored copy may have the same meta pages.
    fn unchanged(&self, stamp: &FileStamp, metas: &Metas) -> bool {
        self.seen
            .as_ref()
            .is_some_and(|(earlier, seen)| stamp.unchanged_since(earlier) && metas == seen)
    }
}

impl ZoneSource for LmdbZoneSource {
    fn poll(&mut self) -> Result<Option<ZoneStore>, String> {
        let stamp = FileStamp::of(&self.path).map_err(|error| error.to_string())?;
        let mut file = std::fs::File::open(&self.path).map_err(|error| error.to_string())?;
        if self.unchanged(&stamp, &Metas::read(&mut file)?) {
            return Ok(None);
        }
        let held = &self.held;
        let (metas, read) = read_snapshot(&mut file, |read: &mut BTreeMap<_, _>, key, value| {
            let origin = std::str::from_utf8(key).map_err(|_| "A key is not valid UTF-8")?;
            let text = std::str::from_utf8(value)
                .map_err(|_| format!("The value of '{origin}' is not valid UTF-8"))?;
            held.read_row(read, origin, text)
        })?;
        self.seen = Some((stamp, metas));
        let source = self.describe();
        Ok(self.held.replace_rows(&source, read))
    }

    fn describe(&self) -> String {
        format!("lmdb({})", self.path.display())
    }
}

/// LMDB keeps the tree under a meta page whole until the next commit into the same slot.
fn read_snapshot<R: Read + Seek, T: Default>(
    src: &mut R,
    mut each: impl FnMut(&mut T, &[u8], &[u8]) -> Result<(), String>,
) -> Result<(Metas, T), String> {
    for _ in 0..ATTEMPTS {
        let metas = Metas::read(src)?;
        let newest = metas.newest();
        let mut read = T::default();
        let mut reader = Reader::new(src, metas.page_size)?;
        let walked = reader.tree(metas.slots[newest].root, &mut |key, value| {
            each(&mut read, key, value)
        });
        if Metas::read(src)?.slots[newest] == metas.slots[newest] {
            return walked.map(|()| (metas, read));
        }
    }
    Err("The database changed during every read".into())
}

/// Both meta pages, which commits write in turn.
#[derive(Clone, Copy, PartialEq, Eq)]
struct Metas {
    page_size: usize,
    slots: [Meta; 2],
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Meta {
    txnid: u64,
    /// u64::MAX is an empty tree.
    root: u64,
}

impl Metas {
    /// The file does not record its page size, so the second meta page is looked for at each one
    /// LMDB uses. An environment always has both; with one of them unread, the other could pass for
    /// the newest.
    fn read<R: Read + Seek>(src: &mut R) -> Result<Self, String> {
        let mut head = Vec::new();
        src.seek(SeekFrom::Start(0))
            .and_then(|_| src.take(HEAD).read_to_end(&mut head))
            .map_err(|error| error.to_string())?;
        let first = Meta::parse(&head).ok_or("Could not read the first LMDB meta page")?;
        let (page_size, second) = PAGE_SIZES
            .into_iter()
            .find_map(|size| Some((size, Meta::parse(head.get(size..)?)?)))
            .ok_or("Could not read the second LMDB meta page")?;
        Ok(Metas {
            page_size,
            slots: [first, second],
        })
    }

    /// The slot with the larger transaction ID.
    fn newest(&self) -> usize {
        usize::from(self.slots[1].txnid > self.slots[0].txnid)
    }
}

impl Meta {
    fn parse(page: &[u8]) -> Option<Self> {
        if u16le(page, 10)? & P_META == 0 || u32le(page, 16)? != META_MAGIC {
            return None;
        }
        Some(Meta {
            txnid: u64le(page, META_END - 8)?,
            root: u64le(page, 88 + 40)?,
        })
    }
}

type Each<'e> = dyn FnMut(&[u8], &[u8]) -> Result<(), String> + 'e;

struct Reader<'a, R> {
    src: &'a mut R,
    psize: usize,
    pages: u64,
    /// In a valid file every page has one owner, so running out means a cycle.
    unread: u64,
    value: Vec<u8>,
    share: Share,
}

impl<'a, R: Read + Seek> Reader<'a, R> {
    /// Made once the meta pages are read: a commit writes its pages before its meta page, so the
    /// file is by then long enough for the tree they lead to.
    fn new(src: &'a mut R, psize: usize) -> Result<Self, String> {
        let len = src.seek(SeekFrom::End(0)).map_err(|e| e.to_string())?;
        let pages = len / psize as u64;
        Ok(Reader {
            src,
            psize,
            pages,
            unread: pages.saturating_sub(2),
            value: Vec::new(),
            share: share(),
        })
    }

    fn claim(&mut self, first: u64, count: u64) -> Result<u64, String> {
        if first.checked_add(count).is_none_or(|end| end > self.pages) {
            return Err(format!("LMDB page {first} runs past the end of the file"));
        }
        self.unread = (self.unread.checked_sub(count))
            .ok_or_else(|| format!("An LMDB page is used more than once, such as {first}"))?;
        Ok(first * self.psize as u64)
    }

    fn tree(&mut self, root: u64, each: &mut Each<'_>) -> Result<(), String> {
        if root == u64::MAX {
            return Ok(());
        }
        self.walk(root, each, 0)
    }

    /// Recursive. A crafted file can point a page at itself to recurse forever, which claiming
    /// each page stops.
    fn walk(&mut self, pgno: u64, each: &mut Each<'_>, depth: u32) -> Result<(), String> {
        if depth >= MAX_TREE_LEVELS {
            return Err("The LMDB B+tree is deeper than LMDB itself reads".into());
        }
        let offset = self.claim(pgno, 1)?;
        pay(&self.share, self.psize)?;
        let mut page = vec![0; self.psize];
        read_at(self.src, offset, &mut page)?;
        let flags = u16le(&page, 10).ok_or("Could not read the LMDB page header")?;
        let lower = u16le(&page, 12).ok_or("lower")? as usize;
        if lower < 16 {
            return Err("LMDB page lower bound is less than 16".into());
        }
        let nnodes = (lower - 16) / 2;
        for i in 0..nnodes {
            let ptr = u16le(&page, 16 + i * 2).ok_or("ptr")? as usize;
            let lo = u16le(&page, ptr).ok_or("LMDB node start offset is invalid")? as u64;
            let hi = u16le(&page, ptr + 2).ok_or("LMDB node end offset is invalid")? as u64;
            let nflags = u16le(&page, ptr + 4).ok_or("Invalid LMDB node flags")?;
            let ksize = u16le(&page, ptr + 6).ok_or("Invalid LMDB node key length")? as usize;
            let key_start = ptr + 8;
            let key = page
                .get(key_start..key_start + ksize)
                .ok_or("LMDB key crosses the page boundary")?;

            if flags & P_LEAF != 0 {
                let dsize = (lo | (hi << 16)) as usize;
                let data_start = key_start + ksize;
                let val = if nflags & F_BIGDATA != 0 {
                    let opg =
                        u64le(&page, data_start).ok_or("Invalid LMDB overflow page number")?;
                    self.overflow(opg, dsize)?;
                    &self.value
                } else {
                    page.get(data_start..data_start + dsize)
                        .ok_or("LMDB value crosses the page boundary")?
                };
                each(key, val)?;
            } else if flags & P_BRANCH != 0 {
                let child = lo | (hi << 16) | ((nflags as u64) << 32);
                self.walk(child, each, depth + 1)?;
            } else {
                return Err("Page is neither a leaf nor a branch".into());
            }
        }
        self.share.resize(self.psize, 0);
        Ok(())
    }

    fn overflow(&mut self, pgno: u64, dsize: usize) -> Result<(), String> {
        let start = self.claim(pgno, (16 + dsize as u64).div_ceil(self.psize as u64))?;
        let mut header = [0; 16];
        read_at(self.src, start, &mut header)?;
        let flags = u16le(&header, 10).ok_or("Invalid overflow page header")?;
        if flags & P_OVERFLOW == 0 {
            return Err("Overflow page flag is missing".into());
        }
        self.value.clear();
        if !self.share.reserve(&mut self.value, dsize, usize::MAX) {
            return Err(no_room());
        }
        self.value.resize(dsize, 0);
        read_at(self.src, start + 16, &mut self.value)
    }
}

fn read_at(src: &mut (impl Read + Seek), offset: u64, buf: &mut [u8]) -> Result<(), String> {
    src.seek(SeekFrom::Start(offset))
        .and_then(|_| src.read_exact(buf))
        .map_err(|error| error.to_string())
}

fn u16le(d: &[u8], o: usize) -> Option<u16> {
    Some(u16::from_le_bytes([*d.get(o)?, *d.get(o + 1)?]))
}
fn u32le(d: &[u8], o: usize) -> Option<u32> {
    Some(u32::from_le_bytes([
        *d.get(o)?,
        *d.get(o + 1)?,
        *d.get(o + 2)?,
        *d.get(o + 3)?,
    ]))
}
fn u64le(d: &[u8], o: usize) -> Option<u64> {
    let mut v = 0u64;
    for k in 0..8 {
        v |= (*d.get(o + k)? as u64) << (8 * k);
    }
    Some(v)
}

#[cfg(test)]
#[path = "../tests/unit/lmdb.rs"]
mod tests;
