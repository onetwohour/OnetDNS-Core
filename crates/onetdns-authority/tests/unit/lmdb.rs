//! Builds minimal LMDB images by hand to pin format handling.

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

type Pairs = Vec<(Vec<u8>, Vec<u8>)>;

fn snapshot(src: &mut (impl Read + Seek)) -> Result<(Metas, Pairs), String> {
    read_snapshot(src, |pairs: &mut Pairs, key, value| {
        pairs.push((key.to_vec(), value.to_vec()));
        Ok(())
    })
}

fn read(image: Vec<u8>) -> Result<Pairs, String> {
    snapshot(&mut Cursor::new(image)).map(|(_, pairs)| pairs)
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
        let (_, pairs) = snapshot(&mut writer).ok().unwrap();
        assert_eq!(pairs, vec![(b"a.test".to_vec(), b"zoneA".to_vec())]);
    }
}

#[test]
fn a_database_that_changes_during_every_read_is_not_loaded() {
    let error = snapshot(&mut BusyWriter::new(ATTEMPTS)).err().unwrap();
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
    let (metas, pairs) = snapshot(&mut writer).ok().unwrap();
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
    assert!(error.contains("past the end"), "{error}");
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
