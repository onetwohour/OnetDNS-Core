//! Reads zones from an LMDB file by parsing the file format directly, without linking liblmdb.
//! It takes no slot in the lock file, so the writer never waits for it; `read_snapshot` checks
//! that a load did not see pages the writer reused.
//!
//! The file is not written by this server: every offset is bounds-checked, and trees whose page
//! numbers form a cycle must not trap the reader.

use std::collections::HashSet;
use std::io::{Read, Seek, SeekFrom};
use std::path::PathBuf;

use onetdns_core::fs::FileStamp;

use crate::budget::{SourceZones, SOURCE_BYTES, SOURCE_ZONES};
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

type Pairs = Vec<(Vec<u8>, Vec<u8>)>;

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
        let (metas, pairs) = read_snapshot(&mut file)?;
        let mut read = SourceZones::default();
        for (key, value) in pairs {
            let origin = String::from_utf8(key).map_err(|_| "A key is not valid UTF-8")?;
            let text = String::from_utf8(value)
                .map_err(|_| format!("The value of '{origin}' is not valid UTF-8"))?;
            let zone = self.held.read_row(&origin, &text)?;
            read.push(origin, zone)?;
        }
        self.seen = Some((stamp, metas));
        let source = self.describe();
        Ok(self.held.replace_rows(&source, read))
    }

    fn describe(&self) -> String {
        format!("lmdb({})", self.path.display())
    }
}

/// What the newest meta page leads to, with the meta pages the read began with.
///
/// The writer reuses a page only from the second commit after the one that freed it, and commits
/// write the two meta slots in turn. The tree under a meta page therefore stays whole until the
/// next commit into the same slot, so what a read found, an error too, counts only if that meta
/// page is unchanged once the tree has been read.
fn read_snapshot<R: Read + Seek>(src: &mut R) -> Result<(Metas, Pairs), String> {
    for _ in 0..ATTEMPTS {
        let metas = Metas::read(src)?;
        let newest = metas.newest();
        let read = Reader::new(src, metas.page_size)?.tree(metas.slots[newest].root);
        if Metas::read(src)?.slots[newest] == metas.slots[newest] {
            return read.map(|pairs| (metas, pairs));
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

/// Reads pages on demand, so memory holds the tree being walked and the values, not the file.
struct Reader<'a, R> {
    src: &'a mut R,
    len: u64,
    psize: usize,
    visited: HashSet<u64>,
}

impl<'a, R: Read + Seek> Reader<'a, R> {
    /// Made once the meta pages are read: a commit writes its pages before its meta page, so the
    /// file is by then long enough for the tree they lead to.
    fn new(src: &'a mut R, psize: usize) -> Result<Self, String> {
        let len = src.seek(SeekFrom::End(0)).map_err(|e| e.to_string())?;
        Ok(Reader {
            src,
            len,
            psize,
            visited: HashSet::new(),
        })
    }

    fn bytes(&mut self, offset: u64, len: usize) -> Result<Vec<u8>, String> {
        if offset
            .checked_add(len as u64)
            .is_none_or(|end| end > self.len)
        {
            return Err("Read past the end of the LMDB file".into());
        }
        let mut buf = vec![0; len];
        self.src
            .seek(SeekFrom::Start(offset))
            .and_then(|_| self.src.read_exact(&mut buf))
            .map_err(|e| e.to_string())?;
        Ok(buf)
    }

    fn page(&mut self, pgno: u64) -> Result<Vec<u8>, String> {
        let offset = pgno
            .checked_mul(self.psize as u64)
            .ok_or("Page is out of range")?;
        self.bytes(offset, self.psize)
            .map_err(|_| "Page is out of range".into())
    }

    fn tree(&mut self, root: u64) -> Result<Pairs, String> {
        let mut out = Vec::new();
        if root != u64::MAX {
            self.walk(root, &mut out, 0)?;
        }
        Ok(out)
    }

    /// In a valid file every page has one owner, so a page claimed twice is a cycle or a shared
    /// value. Everything copied out lies in claimed pages, so their count bounds memory as well.
    fn claim(&mut self, first: u64, count: u64) -> Result<(), String> {
        let budget = (SOURCE_BYTES / self.psize) as u64;
        if (self.visited.len() as u64).saturating_add(count) > budget {
            return Err("The LMDB data exceeds the size limit".into());
        }
        for page in first..first.saturating_add(count) {
            if !self.visited.insert(page) {
                return Err(format!("LMDB page {page} is used more than once"));
            }
        }
        Ok(())
    }

    /// Recursive. A crafted file can point a page at itself to recurse forever, which claiming
    /// each page stops.
    fn walk(&mut self, pgno: u64, out: &mut Pairs, depth: u32) -> Result<(), String> {
        if depth >= MAX_TREE_LEVELS {
            return Err("The LMDB B+tree is deeper than LMDB itself reads".into());
        }
        self.claim(pgno, 1)?;
        let page = self.page(pgno)?;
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
                .ok_or("LMDB key crosses the page boundary")?
                .to_vec();

            if flags & P_LEAF != 0 {
                let dsize = (lo | (hi << 16)) as usize;
                let data_start = key_start + ksize;
                let val = if nflags & F_BIGDATA != 0 {
                    let opg =
                        u64le(&page, data_start).ok_or("Invalid LMDB overflow page number")?;
                    self.overflow(opg, dsize)?
                } else {
                    page.get(data_start..data_start + dsize)
                        .ok_or("LMDB value crosses the page boundary")?
                        .to_vec()
                };
                if out.len() >= SOURCE_ZONES {
                    return Err(format!(
                        "LMDB has more entries than allowed ({SOURCE_ZONES})"
                    ));
                }
                out.push((key, val));
            } else if flags & P_BRANCH != 0 {
                let child = lo | (hi << 16) | ((nflags as u64) << 32);
                self.walk(child, out, depth + 1)?;
            } else {
                return Err("Page is neither a leaf nor a branch".into());
            }
        }
        Ok(())
    }

    /// Checks the target really is an overflow page; otherwise an arbitrary page number would read
    /// another part of the file as the value. The run is claimed before it is read, so its size
    /// is checked before anything is allocated.
    fn overflow(&mut self, pgno: u64, dsize: usize) -> Result<Vec<u8>, String> {
        self.claim(pgno, (16 + dsize as u64).div_ceil(self.psize as u64))?;
        let start = pgno
            .checked_mul(self.psize as u64)
            .ok_or("Overflow page number is out of range")?;
        let header = self
            .bytes(start, 16)
            .map_err(|_| "Overflow page number is out of range")?;
        let flags = u16le(&header, 10).ok_or("Invalid overflow page header")?;
        if flags & P_OVERFLOW == 0 {
            return Err("Overflow page flag is missing".into());
        }
        self.bytes(start + 16, dsize)
            .map_err(|_| "Overflow data runs past the end of the file".into())
    }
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

/// Builds minimal LMDB images by hand to pin format handling.
#[cfg(test)]
mod tests {
    use std::io::Cursor;

    use super::*;

    const PSIZE: usize = 4096;
    const LEAF: usize = 2 * PSIZE;

    /// Two meta pages and one leaf. Nodes fill from the end of the page and the pointer array grows
    /// from the front, the real layout, so the parser is tested properly.
    fn build_lmdb(entries: &[(&str, &[u8])]) -> Vec<u8> {
        let mut file = vec![0u8; PSIZE * 3];

        file[LEAF..LEAF + 8].copy_from_slice(&2u64.to_le_bytes());
        file[LEAF + 10..LEAF + 12].copy_from_slice(&P_LEAF.to_le_bytes());

        let mut upper = PSIZE;
        let mut ptrs = Vec::new();
        for (k, v) in entries {
            let node_len = 8 + k.len() + v.len();
            upper -= node_len;
            let off = upper;
            let lo = (v.len() & 0xffff) as u16;
            let hi = ((v.len() >> 16) & 0xffff) as u16;
            file[LEAF + off..LEAF + off + 2].copy_from_slice(&lo.to_le_bytes());
            file[LEAF + off + 2..LEAF + off + 4].copy_from_slice(&hi.to_le_bytes());

            file[LEAF + off + 6..LEAF + off + 8].copy_from_slice(&(k.len() as u16).to_le_bytes());
            file[LEAF + off + 8..LEAF + off + 8 + k.len()].copy_from_slice(k.as_bytes());
            file[LEAF + off + 8 + k.len()..LEAF + off + node_len].copy_from_slice(v);
            ptrs.push(off as u16);
        }
        let lower = 16 + ptrs.len() * 2;
        for (i, p) in ptrs.iter().enumerate() {
            file[LEAF + 16 + i * 2..LEAF + 16 + i * 2 + 2].copy_from_slice(&p.to_le_bytes());
        }
        file[LEAF + 12..LEAF + 14].copy_from_slice(&(lower as u16).to_le_bytes());
        file[LEAF + 14..LEAF + 16].copy_from_slice(&(upper as u16).to_le_bytes());

        for (pg, txnid) in [(0usize, 2u64), (1usize, 1u64)] {
            let m = pg * PSIZE;
            file[m..m + 8].copy_from_slice(&(pg as u64).to_le_bytes());
            file[m + 10..m + 12].copy_from_slice(&P_META.to_le_bytes());
            file[m + 16..m + 20].copy_from_slice(&META_MAGIC.to_le_bytes());
            file[m + 20..m + 24].copy_from_slice(&1u32.to_le_bytes());
            file[m + 32..m + 40].copy_from_slice(&((PSIZE * 3) as u64).to_le_bytes());

            file[m + 40 + 40..m + 40 + 48].copy_from_slice(&u64::MAX.to_le_bytes());

            file[m + 88 + 32..m + 88 + 40].copy_from_slice(&(entries.len() as u64).to_le_bytes());
            file[m + 88 + 40..m + 88 + 48].copy_from_slice(&2u64.to_le_bytes());
            file[m + 136..m + 144].copy_from_slice(&2u64.to_le_bytes());
            file[m + 144..m + 152].copy_from_slice(&txnid.to_le_bytes());
        }
        file
    }

    fn read(image: Vec<u8>) -> Result<Pairs, String> {
        read_snapshot(&mut Cursor::new(image)).map(|(_, pairs)| pairs)
    }

    /// Commits into the meta slot that was read each time the reader goes to the leaf, `commits`
    /// times. With `damage`, the leaf does not parse while one is under way.
    struct BusyWriter {
        image: Cursor<Vec<u8>>,
        commits: usize,
        damage: bool,
    }

    impl BusyWriter {
        fn new(commits: usize) -> Self {
            BusyWriter {
                image: Cursor::new(build_lmdb(&[("a.test", b"zoneA")])),
                commits,
                damage: false,
            }
        }
    }

    impl Read for BusyWriter {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            self.image.read(buf)
        }
    }

    impl Seek for BusyWriter {
        fn seek(&mut self, pos: SeekFrom) -> std::io::Result<u64> {
            if pos == SeekFrom::Start(LEAF as u64) {
                let commits = self.commits > 0;
                let image = self.image.get_mut();
                let flags = if commits && self.damage { 0 } else { P_LEAF };
                image[LEAF + 10..LEAF + 12].copy_from_slice(&flags.to_le_bytes());
                if commits {
                    self.commits -= 1;
                    let txnid = &mut image[144..152];
                    let next = u64::from_le_bytes(txnid.try_into().unwrap()) + 2;
                    txnid.copy_from_slice(&next.to_le_bytes());
                }
            }
            self.image.seek(pos)
        }
    }

    #[test]
    fn detect_and_read_leaf_entries() {
        let img = build_lmdb(&[("a.test", b"zoneA"), ("b.test", b"zoneB-longer-text")]);
        let metas = Metas::read(&mut Cursor::new(&img)).ok().unwrap();
        assert_eq!(metas.page_size, 4096);
        let pairs = read(img).unwrap();
        assert_eq!(pairs.len(), 2);
        assert_eq!(pairs[0].0, b"a.test");
        assert_eq!(pairs[0].1, b"zoneA");
        assert_eq!(pairs[1].0, b"b.test");
        assert_eq!(pairs[1].1, b"zoneB-longer-text");
    }

    /// Otherwise a half-written state would be read.
    #[test]
    fn picks_higher_txnid_meta() {
        let mut img = build_lmdb(&[("x.test", b"z")]);
        img[PSIZE + 128..PSIZE + 136].copy_from_slice(&u64::MAX.to_le_bytes());
        assert_eq!(
            read(img.clone()).unwrap().len(),
            1,
            "더 오래된 메타를 골랐다"
        );
        img[PSIZE + 144..PSIZE + 152].copy_from_slice(&3u64.to_le_bytes());
        assert!(
            read(img).unwrap().is_empty(),
            "더 새로운 메타를 고르지 않았다"
        );
    }

    #[test]
    /// The other slot alone could be the older commit.
    fn a_file_without_both_meta_pages_is_refused() {
        let img = build_lmdb(&[("x.test", b"z")]);
        for slot in [0, PSIZE] {
            let mut damaged = img.clone();
            damaged[slot + 16..slot + 20].fill(0);
            let error = read(damaged).unwrap_err();
            assert!(error.contains("meta page"), "{error}");
        }
        assert!(read(img[..PSIZE].to_vec()).is_err());
        assert!(read(vec![0u8; 4096 * 2]).is_err());
    }

    fn zone_text(origin: &str, serial: u32) -> String {
        format!("$ORIGIN {origin}.\n$TTL 300\n@ IN SOA ns1 admin {serial} 300 60 86400 60\n@ IN NS ns1\nns1 IN A 10.0.0.9\n")
    }

    #[test]
    fn a_poll_reads_again_what_changed_in_the_file_or_its_meta_pages() {
        let dir = onetdns_core::test_scratch::ScratchDir::new();
        let path = dir.join("data.mdb");
        let image = |serial: u32| build_lmdb(&[("a.test", zone_text("a.test", serial).as_bytes())]);
        let serial = |store: &ZoneStore| store.zones().next().unwrap().soa().serial;
        let mut source = LmdbZoneSource::new(&path);
        std::fs::write(&path, image(1)).unwrap();
        assert_eq!(serial(&source.poll().unwrap().unwrap()), 1);
        assert!(source.poll().unwrap().is_none());
        std::fs::write(&path, image(2)).unwrap();
        let changed = source.poll().unwrap();
        assert_eq!(
            serial(&changed.expect("메타 페이지가 같은 복원본을 놓쳤습니다")),
            2
        );

        let (_, metas) = source.seen.unwrap();
        let stamp = FileStamp::of(&dir.join("absent")).unwrap();
        source.seen = Some((stamp, metas));
        assert!(source.unchanged(&stamp, &metas));
        let mut committed = metas;
        committed.slots[1].txnid += 2;
        assert!(
            !source.unchanged(&stamp, &committed),
            "파일 시각을 바꾸지 않은 커밋을 놓쳤습니다"
        );
    }

    #[test]
    /// Characters put in the place of the bytes would be served as if the zone had them.
    fn an_entry_that_is_not_utf8_fails_the_read() {
        let dir = onetdns_core::test_scratch::ScratchDir::new();
        let path = dir.join("data.mdb");
        let mut text = zone_text("a.test", 1).into_bytes();
        text.extend_from_slice(b"txt IN TXT \"\xe9\"\n");
        std::fs::write(&path, build_lmdb(&[("a.test", &text)])).unwrap();
        let error = LmdbZoneSource::new(&path).poll().err().unwrap();
        assert!(error.contains("UTF-8"), "{error}");
    }

    #[test]
    /// What such a read found, an error too, may come of pages the writer reused.
    fn a_commit_into_the_slot_being_read_reads_again() {
        for damage in [false, true] {
            let mut writer = BusyWriter {
                damage,
                ..BusyWriter::new(1)
            };
            let (_, pairs) = read_snapshot(&mut writer).ok().unwrap();
            assert_eq!(pairs, vec![(b"a.test".to_vec(), b"zoneA".to_vec())]);
        }
    }

    #[test]
    fn a_database_that_changes_during_every_read_is_not_loaded() {
        let error = read_snapshot(&mut BusyWriter::new(ATTEMPTS)).err().unwrap();
        assert!(error.contains("changed during every read"), "{error}");
    }

    /// Grows the file by a leaf and commits it when the reader first reads.
    struct GrowingWriter {
        image: Cursor<Vec<u8>>,
        grown: bool,
    }

    impl Read for GrowingWriter {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            if !std::mem::replace(&mut self.grown, true) {
                let image = self.image.get_mut();
                image.extend_from_within(LEAF..LEAF + PSIZE);
                image[PSIZE + 128..PSIZE + 136].copy_from_slice(&3u64.to_le_bytes());
                image[PSIZE + 144..PSIZE + 152].copy_from_slice(&3u64.to_le_bytes());
            }
            self.image.read(buf)
        }
    }

    impl Seek for GrowingWriter {
        fn seek(&mut self, pos: SeekFrom) -> std::io::Result<u64> {
            self.image.seek(pos)
        }
    }

    #[test]
    fn a_commit_that_grows_the_file_as_the_read_begins_is_read() {
        let mut writer = GrowingWriter {
            image: Cursor::new(build_lmdb(&[("a.test", b"zoneA")])),
            grown: false,
        };
        let (metas, pairs) = read_snapshot(&mut writer).ok().unwrap();
        assert_eq!(metas.slots[1], Meta { txnid: 3, root: 3 });
        assert_eq!(pairs.len(), 1);
    }

    /// The size comes from the file; reading it before the check would allocate whatever it says.
    #[test]
    fn an_oversized_value_is_refused_before_it_is_read() {
        let mut img = build_lmdb(&[("big.test", &3u64.to_le_bytes())]);
        let node = LEAF + PSIZE - (8 + 8 + 8);
        img[node..node + 2].copy_from_slice(&0xffffu16.to_le_bytes());
        img[node + 2..node + 4].copy_from_slice(&0x7fffu16.to_le_bytes());
        img[node + 4..node + 6].copy_from_slice(&F_BIGDATA.to_le_bytes());
        img.resize(4 * PSIZE, 0);
        img[3 * PSIZE + 10..3 * PSIZE + 12].copy_from_slice(&P_OVERFLOW.to_le_bytes());
        let error = read(img).unwrap_err();
        assert!(error.contains("size limit"), "{error}");
    }

    /// Two nodes on one overflow run would copy the value twice.
    #[test]
    fn two_nodes_sharing_an_overflow_value_are_refused() {
        let image = |big_nodes: usize| {
            let pgno = 3u64.to_le_bytes();
            let mut img = build_lmdb(&[("a.test", &pgno), ("b.test", &pgno)]);
            let first = LEAF + PSIZE - (8 + 6 + 8);
            for node in [first, first - (8 + 6 + 8)].into_iter().take(big_nodes) {
                img[node..node + 2].copy_from_slice(&5u16.to_le_bytes());
                img[node + 4..node + 6].copy_from_slice(&F_BIGDATA.to_le_bytes());
            }
            img.resize(4 * PSIZE, 0);
            img[3 * PSIZE + 10..3 * PSIZE + 12].copy_from_slice(&P_OVERFLOW.to_le_bytes());
            img[3 * PSIZE + 16..3 * PSIZE + 21].copy_from_slice(b"zoneA");
            img
        };
        let pairs = read(image(1)).expect("overflow 값 하나를 읽지 못했습니다");
        assert_eq!(pairs[0], (b"a.test".to_vec(), b"zoneA".to_vec()));
        let error = read(image(2)).unwrap_err();
        assert!(error.contains("more than once"), "{error}");
    }

    #[test]
    fn a_tree_deeper_than_lmdb_reads_is_refused() {
        // Branch pages from page 3 down, each with one node pointing at the next; the last points
        // at the leaf on page 2.
        let read_chain = |levels: u32| {
            let mut img = build_lmdb(&[("a.test", b"zoneA")]);
            let branches = u64::from(levels - 1);
            for index in 0..branches {
                let pgno = 3 + index;
                let child = if index + 1 == branches { 2 } else { pgno + 1 };
                let mut page = vec![0u8; PSIZE];
                page[..8].copy_from_slice(&pgno.to_le_bytes());
                page[10..12].copy_from_slice(&P_BRANCH.to_le_bytes());
                page[12..14].copy_from_slice(&18u16.to_le_bytes());
                let node = PSIZE - 8;
                page[14..16].copy_from_slice(&(node as u16).to_le_bytes());
                page[16..18].copy_from_slice(&(node as u16).to_le_bytes());
                page[node..node + 2].copy_from_slice(&(child as u16).to_le_bytes());
                page[node + 2..node + 4].copy_from_slice(&((child >> 16) as u16).to_le_bytes());
                page[node + 4..node + 6].copy_from_slice(&((child >> 32) as u16).to_le_bytes());
                img.extend_from_slice(&page);
            }
            for meta in [0, PSIZE] {
                img[meta + 128..meta + 136].copy_from_slice(&3u64.to_le_bytes());
            }
            read(img)
        };
        assert_eq!(
            read_chain(MAX_TREE_LEVELS).expect("LMDB 가 읽는 깊이의 트리를 거부했습니다"),
            vec![(b"a.test".to_vec(), b"zoneA".to_vec())]
        );
        let error = read_chain(MAX_TREE_LEVELS + 1).unwrap_err();
        assert!(error.contains("deeper"), "{error}");
    }
}
