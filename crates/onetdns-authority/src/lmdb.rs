//! Reads zones from an LMDB file by parsing the file format directly, without linking liblmdb.
//! It takes no slot in the lock file, so the writer never waits for it; `read_snapshot` checks
//! that a load did not see pages the writer reused.
//!
//! The file is not written by this server: every offset is bounds-checked, and trees whose page
//! numbers form a cycle must not trap the reader.

use std::collections::HashSet;
use std::io::{Read, Seek, SeekFrom};
use std::path::PathBuf;
use std::time::SystemTime;

use crate::budget::{SourceZones, SOURCE_BYTES, SOURCE_ZONES};
use crate::source::{parse_source_zone, ZoneSource};
use crate::ZoneStore;

/// A load that overlapped commits is retried this often; after that the old zones stay.
const ATTEMPTS: usize = 3;
/// The page header and `MDB_meta`, which ends with the transaction ID.
const META_END: usize = 152;
/// LMDB's own CURSOR_STACK: LMDB cannot read a tree with more levels.
const MAX_TREE_LEVELS: u32 = 32;
/// Long enough to find the second meta page at any page size LMDB uses.
const HEAD: u64 = 65_536 + 32;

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
    pub path: PathBuf,
}

impl LmdbZoneSource {
    pub fn new(path: impl Into<PathBuf>) -> Self {
        LmdbZoneSource { path: path.into() }
    }

    fn file_mtime(&self) -> Option<SystemTime> {
        std::fs::metadata(&self.path)
            .and_then(|m| m.modified())
            .ok()
    }
}

impl ZoneSource for LmdbZoneSource {
    /// An empty key is the root.
    fn load(&self) -> Result<ZoneStore, String> {
        let pairs = std::fs::File::open(&self.path)
            .map_err(|e| e.to_string())
            .and_then(read_snapshot)
            .map_err(|e| format!("{}: {e}", self.path.display()))?;
        let mut zones = SourceZones::default();
        let mut missing_origin = 0usize;
        for (key, val) in pairs {
            let origin = String::from_utf8_lossy(&key).to_string();
            let text = String::from_utf8_lossy(&val).to_string();
            let o = if origin.is_empty() {
                missing_origin += 1;
                "."
            } else {
                origin.as_str()
            };
            let z = parse_source_zone(&text, o)
                .map_err(|e| format!("Could not parse zone {origin} in LMDB: {e}"))?;
            zones.push(z)?;
        }
        if missing_origin > 0 {
            onetdns_core::warn!(event = "authority.lmdb_origin_missing", path = %self.path.display(), entries = missing_origin, "Read an entry with an empty key as the root zone; check the database if this is unintended");
        }
        Ok(zones.into_store())
    }

    /// An unreadable time counts as changed; missing an update is worse.
    fn changed_since(&self, last: SystemTime) -> bool {
        self.file_mtime().map(|m| m > last).unwrap_or(true)
    }

    fn describe(&self) -> String {
        format!("lmdb({})", self.path.display())
    }
}

/// The writer reuses a page only from the second commit after the one that freed it, and commits
/// write the two meta slots in turn. The tree under a meta page therefore stays whole until the
/// next commit into the same slot, so a read is consistent if that meta page is unchanged once the
/// tree has been read.
fn read_snapshot<R: Read + Seek>(mut src: R) -> Result<Pairs, String> {
    for _ in 0..ATTEMPTS {
        let mut reader = Reader::new(&mut src)?;
        let meta = reader.newest_meta()?;
        let pairs = reader.tree(meta.root)?;
        if reader.bytes(meta.offset, META_END)? == meta.bytes {
            return Ok(pairs);
        }
    }
    Err("The database changed during every read; keeping the zones loaded before".into())
}

struct Meta {
    offset: u64,
    /// u64::MAX is an empty tree.
    root: u64,
    bytes: Vec<u8>,
}

/// Reads pages on demand, so memory holds the tree being walked and the values, not the file.
struct Reader<'a, R> {
    src: &'a mut R,
    len: u64,
    psize: usize,
    visited: HashSet<u64>,
}

impl<'a, R: Read + Seek> Reader<'a, R> {
    fn new(src: &'a mut R) -> Result<Self, String> {
        let len = src.seek(SeekFrom::End(0)).map_err(|e| e.to_string())?;
        let mut reader = Reader {
            src,
            len,
            psize: 0,
            visited: HashSet::new(),
        };
        let head = reader.bytes(0, len.min(HEAD) as usize)?;
        reader.psize = detect_psize(&head)?;
        Ok(reader)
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

    /// Two meta pages alternate between commits; the one with the larger transaction ID is newest.
    fn newest_meta(&mut self) -> Result<Meta, String> {
        let first = self.bytes(0, META_END)?;
        let (txnid, root) = parse_meta(&first).ok_or("Could not parse the page 0 metadata")?;
        let mut newest = Meta {
            offset: 0,
            root,
            bytes: first,
        };
        let offset = self.psize as u64;
        if let Ok(second) = self.bytes(offset, META_END) {
            if let Some((_, root)) = parse_meta(&second).filter(|(other, _)| *other > txnid) {
                newest = Meta {
                    offset,
                    root,
                    bytes: second,
                };
            }
        }
        Ok(newest)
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

/// The file does not record its page size, so candidate offsets for the second meta page are tried,
/// most common first, which lowers the chance of mistaking another page for a meta page. Falls back
/// to 4096 when none matches; a wrong guess fails the bounds checks later.
fn detect_psize(data: &[u8]) -> Result<usize, String> {
    if u32le(data, 16) != Some(META_MAGIC) {
        return Err("The first page identifier of the LMDB metadata file is invalid".into());
    }
    for &ps in &[4096usize, 8192, 16384, 32768, 512, 1024, 2048, 65536] {
        if data.len() >= ps + 32
            && u32le(data, ps + 16) == Some(META_MAGIC)
            && (u16le(data, ps + 10).unwrap_or(0) & P_META) != 0
        {
            return Ok(ps);
        }
    }

    Ok(4096)
}

/// Transaction ID and root; None unless it is a meta page with the right magic.
fn parse_meta(page: &[u8]) -> Option<(u64, u64)> {
    let flags = u16le(page, 10)?;
    if flags & P_META == 0 {
        return None;
    }
    if u32le(page, 16)? != META_MAGIC {
        return None;
    }
    Some((u64le(page, 144)?, u64le(page, 88 + 40)?))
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
        read_snapshot(Cursor::new(image))
    }

    /// Commits into the meta slot that was read each time the leaf is read, `commits` times.
    struct BusyWriter {
        image: Cursor<Vec<u8>>,
        commits: usize,
    }

    impl Read for BusyWriter {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            if self.image.position() == LEAF as u64 && self.commits > 0 {
                self.commits -= 1;
                let txnid = &mut self.image.get_mut()[144..152];
                let next = u64::from_le_bytes(txnid.try_into().unwrap()) + 2;
                txnid.copy_from_slice(&next.to_le_bytes());
            }
            self.image.read(buf)
        }
    }

    impl Seek for BusyWriter {
        fn seek(&mut self, pos: SeekFrom) -> std::io::Result<u64> {
            self.image.seek(pos)
        }
    }

    #[test]
    fn detect_and_read_leaf_entries() {
        let img = build_lmdb(&[("a.test", b"zoneA"), ("b.test", b"zoneB-longer-text")]);
        assert_eq!(detect_psize(&img).unwrap(), 4096);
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
    fn full_zone_roundtrip() {
        let zone = "$ORIGIN ex.lmdb.\n$TTL 300\n@ IN SOA ns1 admin 1 300 60 86400 60\n@ IN NS ns1\nns1 IN A 10.0.0.9\nwww IN A 10.0.0.10\n";
        let pairs = read(build_lmdb(&[("ex.lmdb", zone.as_bytes())])).unwrap();
        let z = parse_source_zone(
            &String::from_utf8_lossy(&pairs[0].1),
            &String::from_utf8_lossy(&pairs[0].0),
        )
        .unwrap();
        assert!(z.origin().to_ascii_lower().contains("ex.lmdb"));
    }

    #[test]
    fn bad_magic_rejected() {
        assert!(read(vec![0u8; 4096 * 2]).is_err());
    }

    #[test]
    fn a_commit_into_the_slot_being_read_reads_again() {
        let image = build_lmdb(&[("a.test", b"zoneA")]);
        let writer = BusyWriter {
            image: Cursor::new(image),
            commits: 1,
        };
        let pairs = read_snapshot(writer).unwrap();
        assert_eq!(pairs, vec![(b"a.test".to_vec(), b"zoneA".to_vec())]);
    }

    #[test]
    fn a_database_that_changes_during_every_read_is_not_loaded() {
        let image = build_lmdb(&[("a.test", b"zoneA")]);
        let writer = BusyWriter {
            image: Cursor::new(image),
            commits: ATTEMPTS,
        };
        let error = read_snapshot(writer).unwrap_err();
        assert!(error.contains("changed during every read"), "{error}");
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
