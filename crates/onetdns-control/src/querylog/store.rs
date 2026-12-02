//! The query log on disk. A directory holds segments; each is a data file of checksummed chunks of
//! records and an index file with one entry per sealed block of about 64 KiB. An entry keeps the
//! block's id and time range, which actions, transports, tags and flags occur in it, and a bloom
//! filter over its clients and name suffixes, so a search reads only the blocks that can match.
//!
//! One thread owns the files and publishes a catalog of them. Searches read through that catalog,
//! so they never wait for a write and never hold a lock across IO. Every byte read back is checked
//! again: a chunk whose checksum fails is skipped, and at startup a torn tail is cut off.

use std::fs::{self, File, OpenOptions};
use std::io::{self, BufReader, Read, Seek, SeekFrom, Write};
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use onetdns_core::fs::{open_private, PrivateOpen};
use onetdns_core::SnapshotCell;
use onetdns_security::siphash::SipHasher13;

use super::record::{self, RecordView};
use super::LogQuery;
use crate::metrics::AnonymizePrefixes;

const DATA_MAGIC: [u8; 8] = *b"ONETQLOG";
const INDEX_MAGIC: [u8; 8] = *b"ONETQIDX";
const ENTRY_MAGIC: [u8; 4] = *b"QBLK";
const VERSION: u16 = 1;
const FILE_HEADER: u64 = 64;
const CHUNK_HEADER: usize = 24;
const ENTRY_FIXED: usize = 80;
/// Appends are cut into chunks of about this size.
const CHUNK_TARGET: usize = 64 * 1024;
/// A block is sealed into the index once its chunks reach this size.
const BLOCK_TARGET: u64 = 64 * 1024;
/// Anything longer is not a chunk this store wrote.
const MAX_CHUNK: usize = 1 << 20;
const SEGMENT_MAX: u64 = 64 << 20;
/// A segment is closed after a day, so age limits delete at most a day late.
const SEGMENT_SPAN_US: u64 = 86_400 * 1_000_000;
const BLOOM_MIN: usize = 64;
const BLOOM_MAX: usize = 4096;
/// With four probes, about 1% of blocks pass a filter they do not match.
const BLOOM_BITS_PER_ITEM: usize = 10;
const BLOOM_PROBES: u32 = 4;
const ITEM_CLIENT: u8 = 1;
const ITEM_SUFFIX: u8 = 2;
/// Mask marker: every readable record is masked to at most the prefix lengths in it.
const MASKED_FILE: &str = "masked";

#[derive(Clone, Copy, Debug)]
pub(crate) struct Limits {
    pub(crate) max_bytes: u64,
    /// 0 keeps records whatever their age.
    pub(crate) retention_us: u64,
}

impl Limits {
    /// Small limits get small segments, or one segment would be most of the allowance.
    fn segment_bytes(&self) -> u64 {
        (self.max_bytes / 4).clamp(1 << 20, SEGMENT_MAX)
    }
}

/// What a block holds, for skipping it without reading it.
#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct Summary {
    pub(crate) count: u32,
    pub(crate) first_id: u64,
    /// One past the last id.
    pub(crate) end_id: u64,
    pub(crate) ts_min: u64,
    pub(crate) ts_max: u64,
    pub(crate) actions: u8,
    pub(crate) transports: u8,
    pub(crate) flags: u16,
    /// Bit `n` for tag `n` below 32.
    pub(crate) tags: u32,
}

impl Summary {
    fn add(&mut self, id: u64, record: &RecordView<'_>) {
        if self.count == 0 {
            self.first_id = id;
            self.ts_min = record.ts_us();
            self.ts_max = record.ts_us();
        }
        self.count += 1;
        self.end_id = self.end_id.max(id + 1);
        self.ts_min = self.ts_min.min(record.ts_us());
        self.ts_max = self.ts_max.max(record.ts_us());
        self.actions |= 1 << record.action().index();
        self.transports |= 1 << record.transport().index();
        self.flags |= record.flags();
        self.tags |= record.tag_mask();
    }
}

#[derive(Clone, Copy, Debug)]
pub(crate) struct BlockMeta {
    /// Range in the data file, chunk headers included.
    offset: u64,
    len: u64,
    pub(crate) summary: Summary,
    /// Where the bloom filter sits in the index file; none for the open block.
    bloom_at: u64,
    bloom_len: u32,
}

#[derive(Debug)]
pub(crate) struct SegmentMeta {
    first_id: u64,
    data: PathBuf,
    index: PathBuf,
    key: [u64; 2],
    sealed: Arc<[BlockMeta]>,
    /// Written but not yet in the index.
    open: Option<BlockMeta>,
    data_len: u64,
    index_len: u64,
}

impl SegmentMeta {
    fn blocks(&self) -> impl DoubleEndedIterator<Item = &BlockMeta> {
        self.sealed.iter().chain(self.open.iter())
    }

    fn end_id(&self) -> u64 {
        self.blocks()
            .next_back()
            .map_or(self.first_id, |block| block.summary.end_id)
    }

    fn ts_max(&self) -> u64 {
        self.blocks()
            .map(|block| block.summary.ts_max)
            .max()
            .unwrap_or(0)
    }

    fn bytes(&self) -> u64 {
        self.data_len + self.index_len
    }

    fn is_empty(&self) -> bool {
        self.data_len <= FILE_HEADER
    }

    /// The index up to the last bloom filter.
    fn bloom_end(&self) -> u64 {
        self.sealed
            .last()
            .map_or(0, |block| block.bloom_at + u64::from(block.bloom_len))
    }
}

#[derive(Debug, Default)]
pub(crate) struct Catalog {
    segments: Vec<Arc<SegmentMeta>>,
}

impl Catalog {
    pub(crate) fn cell() -> Arc<SnapshotCell<Catalog>> {
        Arc::new(SnapshotCell::from_pointee(Catalog::default()))
    }

    pub(crate) fn bytes(&self) -> u64 {
        self.segments.iter().map(|segment| segment.bytes()).sum()
    }
}

fn checksum(key: [u64; 2], parts: &[&[u8]]) -> u64 {
    let mut hasher = SipHasher13::new_with_keys(key[0], key[1]);
    for part in parts {
        hasher.write(part);
    }
    hasher.finish()
}

fn item_hash(key: [u64; 2], kind: u8, bytes: &[u8]) -> u64 {
    let mut hasher = SipHasher13::new_with_keys(key[0], key[1]);
    hasher.write(&[kind]);
    hasher.write(bytes);
    hasher.finish()
}

/// The client, then every suffix of the lower-case name down to the top label.
fn record_items(key: [u64; 2], record: &RecordView<'_>, out: &mut Vec<u64>) {
    out.push(client_item(key, record.client()));
    let wire = record.name_wire();
    let mut lower = [0u8; 255];
    let lower = &mut lower[..wire.len()];
    for (to, from) in lower.iter_mut().zip(wire) {
        *to = from.to_ascii_lowercase();
    }
    let mut at = 0;
    while at + 1 < lower.len() {
        out.push(suffix_item(key, &lower[at..]));
        at += 1 + lower[at] as usize;
    }
}

pub(crate) fn client_item(key: [u64; 2], client: IpAddr) -> u64 {
    match client {
        IpAddr::V4(ip) => item_hash(key, ITEM_CLIENT, &ip.octets()),
        IpAddr::V6(ip) => item_hash(key, ITEM_CLIENT, &ip.octets()),
    }
}

/// `wire` is a lower-case uncompressed name.
pub(crate) fn suffix_item(key: [u64; 2], wire: &[u8]) -> u64 {
    item_hash(key, ITEM_SUFFIX, wire)
}

fn probes(hash: u64, bits: usize) -> impl Iterator<Item = usize> {
    let first = hash as u32;
    let step = (hash >> 32) as u32 | 1;
    (0..BLOOM_PROBES).map(move |i| first.wrapping_add(i.wrapping_mul(step)) as usize & (bits - 1))
}

fn build_bloom(items: &mut Vec<u64>) -> Vec<u8> {
    items.sort_unstable();
    items.dedup();
    let bytes = (items.len() * BLOOM_BITS_PER_ITEM)
        .div_ceil(8)
        .next_power_of_two()
        .clamp(BLOOM_MIN, BLOOM_MAX);
    let mut bloom = vec![0u8; bytes];
    for &item in items.iter() {
        for bit in probes(item, bytes * 8) {
            bloom[bit / 8] |= 1 << (bit % 8);
        }
    }
    bloom
}

fn bloom_has(bloom: &[u8], item: u64) -> bool {
    !bloom.is_empty()
        && bloom.len().is_power_of_two()
        && probes(item, bloom.len() * 8).all(|bit| bloom[bit / 8] & (1 << (bit % 8)) != 0)
}

fn u64_at(bytes: &[u8], at: usize) -> u64 {
    u64::from_le_bytes(bytes[at..at + 8].try_into().unwrap_or_default())
}

fn u32_at(bytes: &[u8], at: usize) -> u32 {
    u32::from_le_bytes(bytes[at..at + 4].try_into().unwrap_or_default())
}

struct FileHeader {
    key: [u64; 2],
    first_id: u64,
    created_us: u64,
    /// New with every file written, so an index never passes for that of a rewritten data file.
    epoch: u64,
}

impl FileHeader {
    fn encode(&self, magic: [u8; 8]) -> [u8; FILE_HEADER as usize] {
        let mut out = [0u8; FILE_HEADER as usize];
        out[..8].copy_from_slice(&magic);
        out[8..10].copy_from_slice(&VERSION.to_le_bytes());
        out[16..24].copy_from_slice(&self.key[0].to_le_bytes());
        out[24..32].copy_from_slice(&self.key[1].to_le_bytes());
        out[32..40].copy_from_slice(&self.first_id.to_le_bytes());
        out[40..48].copy_from_slice(&self.created_us.to_le_bytes());
        out[48..56].copy_from_slice(&self.epoch.to_le_bytes());
        out
    }

    fn read(file: &mut (impl Read + Seek), magic: [u8; 8]) -> io::Result<Self> {
        let mut bytes = [0u8; FILE_HEADER as usize];
        file.seek(SeekFrom::Start(0))?;
        file.read_exact(&mut bytes)?;
        if bytes[..8] != magic || u16::from_le_bytes([bytes[8], bytes[9]]) != VERSION {
            return Err(invalid("not a query log file of this version"));
        }
        Ok(Self {
            key: [u64_at(&bytes, 16), u64_at(&bytes, 24)],
            first_id: u64_at(&bytes, 32),
            created_us: u64_at(&bytes, 40),
            epoch: u64_at(&bytes, 48),
        })
    }
}

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

fn random_u64() -> io::Result<u64> {
    Ok(u64::from_le_bytes(
        onetdns_core::rng::try_random_array::<8>()?,
    ))
}

/// The chunk at the start of `bytes` if it checks out: its length with the header, the id of its
/// first record, and its records.
fn chunk_at(key: [u64; 2], bytes: &[u8]) -> Option<(usize, u64, Vec<RecordView<'_>>)> {
    let header = bytes.get(..CHUNK_HEADER)?;
    let len = u32_at(header, 0) as usize;
    if len > MAX_CHUNK {
        return None;
    }
    let records = bytes.get(CHUNK_HEADER..CHUNK_HEADER + len)?;
    if checksum(key, &[&header[..16], records]) != u64_at(header, 16) {
        return None;
    }
    let parsed = parse_records(records, u32_at(header, 4))?;
    Some((CHUNK_HEADER + len, u64_at(header, 8), parsed))
}

/// Calls `each` with every record of the chunks in `bytes` and its id. Stops at the first chunk
/// that does not check out and returns how many bytes were good.
fn walk_chunks<'a>(
    key: [u64; 2],
    bytes: &'a [u8],
    mut each: impl FnMut(u64, RecordView<'a>),
) -> usize {
    let mut at = 0;
    while let Some((len, first_id, records)) = chunk_at(key, &bytes[at..]) {
        for (index, record) in records.into_iter().enumerate() {
            each(first_id + index as u64, record);
        }
        at += len;
    }
    at
}

/// All `count` records, filling `records` exactly, or None.
fn parse_records(records: &[u8], count: u32) -> Option<Vec<RecordView<'_>>> {
    let mut out = Vec::with_capacity((count as usize).min(records.len() / record::HEADER_LEN));
    let mut at = 0;
    while at < records.len() {
        let record = RecordView::parse(&records[at..])?;
        at += record.bytes().len();
        out.push(record);
    }
    (out.len() == count as usize).then_some(out)
}

/// Reads the next chunk into `buf`, header included. False at the end of the file or at a chunk
/// that does not check out.
fn read_chunk(file: &mut impl Read, key: [u64; 2], buf: &mut Vec<u8>) -> io::Result<bool> {
    buf.clear();
    if file.by_ref().take(CHUNK_HEADER as u64).read_to_end(buf)? < CHUNK_HEADER {
        return Ok(false);
    }
    let len = u32_at(buf, 0) as usize;
    if len > MAX_CHUNK {
        return Ok(false);
    }
    let read = file.by_ref().take(len as u64).read_to_end(buf)?;
    Ok(read == len && chunk_at(key, buf).is_some())
}

struct OpenBlock {
    offset: u64,
    len: u64,
    summary: Summary,
    items: Vec<u64>,
}

/// The files of one segment, opened for writing.
struct SegmentFiles {
    header: FileHeader,
    data_path: PathBuf,
    index_path: PathBuf,
    data: File,
    index: File,
    data_len: u64,
    index_len: u64,
    sealed: Vec<BlockMeta>,
    /// Shared with the published catalog until the next seal.
    sealed_shared: Arc<[BlockMeta]>,
    open: Option<OpenBlock>,
    unsynced: bool,
    chunk: Vec<u8>,
}

fn segment_paths(dir: &Path, first_id: u64, suffix: &str) -> (PathBuf, PathBuf) {
    (
        dir.join(format!("{first_id:016x}.qlog{suffix}")),
        dir.join(format!("{first_id:016x}.qidx{suffix}")),
    )
}

/// The first id in a segment file name, and whether it is the data file.
fn parse_segment_name(name: &str) -> Option<(u64, bool)> {
    let (id, data) = match name.strip_suffix(".qlog") {
        Some(id) => (id, true),
        None => (name.strip_suffix(".qidx")?, false),
    };
    let id = (id.len() == 16 && id.bytes().all(|b| b.is_ascii_hexdigit()))
        .then(|| u64::from_str_radix(id, 16).ok())
        .flatten()?;
    Some((id, data))
}

impl SegmentFiles {
    fn create(
        data_path: PathBuf,
        index_path: PathBuf,
        first_id: u64,
        created_us: u64,
        key: Option<[u64; 2]>,
    ) -> io::Result<Self> {
        let key = match key {
            Some(key) => key,
            None => [random_u64()?, random_u64()?],
        };
        let header = FileHeader {
            key,
            first_id,
            created_us,
            epoch: random_u64()?,
        };
        let mut data = open_private(&data_path, PrivateOpen::CreateNew)?;
        data.write_all(&header.encode(DATA_MAGIC))?;
        let mut index = open_private(&index_path, PrivateOpen::CreateNew)?;
        index.write_all(&header.encode(INDEX_MAGIC))?;
        Ok(Self {
            header,
            data_path,
            index_path,
            data,
            index,
            data_len: FILE_HEADER,
            index_len: FILE_HEADER,
            sealed: Vec::new(),
            sealed_shared: Arc::from([]),
            open: None,
            unsynced: true,
            chunk: Vec::new(),
        })
    }

    /// Reopens a segment, keeping the index entries that check out and indexing the chunks after
    /// them again. A torn tail is cut off.
    fn recover(data_path: PathBuf, index_path: PathBuf, first_id: u64) -> io::Result<Self> {
        let mut data = OpenOptions::new().read(true).write(true).open(&data_path)?;
        let header = FileHeader::read(&mut data, DATA_MAGIC)?;
        if header.first_id != first_id {
            return Err(invalid("segment name and header disagree"));
        }
        let data_len = data.metadata()?.len();

        let mut index = match OpenOptions::new().read(true).write(true).open(&index_path) {
            Ok(index) => index,
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                open_private(&index_path, PrivateOpen::CreateNew)?
            }
            Err(error) => return Err(error),
        };
        // An index that does not belong to this data is rebuilt from the data.
        let (sealed, index_len) = match read_index(&mut index, &header, data_len) {
            Some((sealed, good)) => {
                if good < index.metadata()?.len() {
                    index.set_len(good)?;
                }
                (sealed, good)
            }
            None => {
                index.set_len(0)?;
                index.seek(SeekFrom::Start(0))?;
                index.write_all(&header.encode(INDEX_MAGIC))?;
                (Vec::new(), FILE_HEADER)
            }
        };
        index.seek(SeekFrom::Start(index_len))?;

        let tail_from = sealed
            .last()
            .map_or(FILE_HEADER, |block| block.offset + block.len);
        let sealed_shared: Arc<[BlockMeta]> = sealed.as_slice().into();
        let mut files = Self {
            header,
            data_path,
            index_path,
            data,
            index,
            data_len: tail_from,
            index_len,
            sealed,
            sealed_shared,
            open: None,
            unsynced: false,
            chunk: Vec::new(),
        };
        let mut reader = BufReader::with_capacity(CHUNK_TARGET, File::open(&files.data_path)?);
        reader.seek(SeekFrom::Start(tail_from))?;
        let mut chunk = Vec::new();
        while read_chunk(&mut reader, files.header.key, &mut chunk)? {
            files.note_chunk(&chunk)?;
        }
        if files.data_len != data_len {
            files.data.set_len(files.data_len)?;
            files.unsynced = true;
        }
        files.data.seek(SeekFrom::Start(files.data_len))?;
        Ok(files)
    }

    /// Indexes a checked chunk that is already in the data file at `data_len`.
    fn note_chunk(&mut self, chunk: &[u8]) -> io::Result<()> {
        let Some((len, first_id, records)) = chunk_at(self.header.key, chunk) else {
            return Err(invalid("query log chunk does not check out"));
        };
        self.index_chunk(first_id, &records, len as u64)
    }

    fn index_chunk(
        &mut self,
        first_id: u64,
        records: &[RecordView<'_>],
        chunk_len: u64,
    ) -> io::Result<()> {
        let key = self.header.key;
        let offset = self.data_len;
        let open = self.open.get_or_insert_with(|| OpenBlock {
            offset,
            len: 0,
            summary: Summary::default(),
            items: Vec::new(),
        });
        for (index, record) in records.iter().enumerate() {
            open.summary.add(first_id + index as u64, record);
            record_items(key, record, &mut open.items);
        }
        open.len += chunk_len;
        self.data_len += chunk_len;
        if open.len >= BLOCK_TARGET {
            self.seal()?;
        }
        Ok(())
    }

    /// `bytes` are the `records`, back to back.
    fn write_chunk(
        &mut self,
        first_id: u64,
        records: &[RecordView<'_>],
        bytes: &[u8],
    ) -> io::Result<()> {
        let mut header = [0u8; CHUNK_HEADER];
        header[..4].copy_from_slice(&(bytes.len() as u32).to_le_bytes());
        header[4..8].copy_from_slice(&(records.len() as u32).to_le_bytes());
        header[8..16].copy_from_slice(&first_id.to_le_bytes());
        let sum = checksum(self.header.key, &[&header[..16], bytes]);
        header[16..24].copy_from_slice(&sum.to_le_bytes());
        self.chunk.clear();
        self.chunk.extend_from_slice(&header);
        self.chunk.extend_from_slice(bytes);
        self.data.write_all(&self.chunk)?;
        self.unsynced = true;
        self.index_chunk(first_id, records, self.chunk.len() as u64)
    }

    /// Writes the open block's index entry. The data it covers may not be on disk yet; reads check
    /// every chunk, so an entry ahead of its data costs a skipped block, not a wrong answer.
    fn seal(&mut self) -> io::Result<()> {
        let Some(open) = self.open.as_mut() else {
            return Ok(());
        };
        let bloom = build_bloom(&mut open.items);
        let summary = open.summary;
        let mut entry = Vec::with_capacity(ENTRY_FIXED + bloom.len());
        entry.extend_from_slice(&ENTRY_MAGIC);
        entry.extend_from_slice(&(bloom.len() as u32).to_le_bytes());
        entry.extend_from_slice(&open.offset.to_le_bytes());
        entry.extend_from_slice(&open.len.to_le_bytes());
        entry.extend_from_slice(&summary.count.to_le_bytes());
        entry.extend_from_slice(&[0; 4]);
        entry.extend_from_slice(&summary.first_id.to_le_bytes());
        entry.extend_from_slice(&summary.end_id.to_le_bytes());
        entry.extend_from_slice(&summary.ts_min.to_le_bytes());
        entry.extend_from_slice(&summary.ts_max.to_le_bytes());
        entry.extend_from_slice(&[summary.actions, summary.transports]);
        entry.extend_from_slice(&summary.flags.to_le_bytes());
        entry.extend_from_slice(&summary.tags.to_le_bytes());
        let sum = checksum(self.header.key, &[&entry, &bloom]);
        entry.extend_from_slice(&sum.to_le_bytes());
        entry.extend_from_slice(&bloom);
        // On failure the block stays open, so the catalog still reads it whole.
        self.index.write_all(&entry)?;
        let open = self.open.take().expect("the open block was just sealed");
        self.sealed.push(BlockMeta {
            offset: open.offset,
            len: open.len,
            summary,
            bloom_at: self.index_len + ENTRY_FIXED as u64,
            bloom_len: bloom.len() as u32,
        });
        self.index_len += entry.len() as u64;
        self.sealed_shared = self.sealed.as_slice().into();
        self.unsynced = true;
        Ok(())
    }

    fn sync(&mut self) -> io::Result<()> {
        if self.unsynced {
            self.data.sync_data()?;
            self.index.sync_data()?;
            self.unsynced = false;
        }
        Ok(())
    }

    fn meta(&self) -> SegmentMeta {
        SegmentMeta {
            first_id: self.header.first_id,
            data: self.data_path.clone(),
            index: self.index_path.clone(),
            key: self.header.key,
            sealed: self.sealed_shared.clone(),
            open: self.open.as_ref().map(|open| BlockMeta {
                offset: open.offset,
                len: open.len,
                summary: open.summary,
                bloom_at: 0,
                bloom_len: 0,
            }),
            data_len: self.data_len,
            index_len: self.index_len,
        }
    }
}

/// The index entries that check out and cover the data file in order, and where they end. None
/// when the file is not this segment's index.
fn read_index(
    index: &mut File,
    header: &FileHeader,
    data_len: u64,
) -> Option<(Vec<BlockMeta>, u64)> {
    let mut bytes = Vec::new();
    index.seek(SeekFrom::Start(0)).ok()?;
    index.read_to_end(&mut bytes).ok()?;
    let own = bytes.get(..FILE_HEADER as usize)?;
    if own != header.encode(INDEX_MAGIC) {
        return None;
    }
    let mut blocks = Vec::new();
    let mut at = FILE_HEADER as usize;
    let mut expected = FILE_HEADER;
    while let Some(entry) = bytes.get(at..at + ENTRY_FIXED) {
        let bloom_len = u32_at(entry, 4) as usize;
        if entry[..4] != ENTRY_MAGIC || bloom_len > BLOOM_MAX {
            break;
        }
        let Some(bloom) = bytes.get(at + ENTRY_FIXED..at + ENTRY_FIXED + bloom_len) else {
            break;
        };
        if checksum(header.key, &[&entry[..72], bloom]) != u64_at(entry, 72) {
            break;
        }
        let (offset, len) = (u64_at(entry, 8), u64_at(entry, 16));
        if offset != expected || len == 0 || offset.saturating_add(len) > data_len {
            break;
        }
        blocks.push(BlockMeta {
            offset,
            len,
            summary: Summary {
                count: u32_at(entry, 24),
                first_id: u64_at(entry, 32),
                end_id: u64_at(entry, 40),
                ts_min: u64_at(entry, 48),
                ts_max: u64_at(entry, 56),
                actions: entry[64],
                transports: entry[65],
                flags: u16::from_le_bytes([entry[66], entry[67]]),
                tags: u32_at(entry, 68),
            },
            bloom_at: (at + ENTRY_FIXED) as u64,
            bloom_len: bloom_len as u32,
        });
        expected = offset + len;
        at += ENTRY_FIXED + bloom_len;
    }
    Some((blocks, at as u64))
}

/// Owns the files; only the writer thread holds it.
pub(crate) struct Store {
    dir: PathBuf,
    limits: Limits,
    closed: Vec<Arc<SegmentMeta>>,
    current: Option<SegmentFiles>,
    catalog: Arc<SnapshotCell<Catalog>>,
    next_id: u64,
    masked: Option<AnonymizePrefixes>,
}

impl Store {
    /// Opens the directory, creating it private when missing, and publishes into `catalog`. A
    /// segment that cannot be read is left as it is and reported.
    pub(crate) fn open(
        dir: &Path,
        limits: Limits,
        catalog: Arc<SnapshotCell<Catalog>>,
    ) -> io::Result<(Self, Vec<String>)> {
        crate::persist::create_dir_private(dir)?;
        let mut data_ids = Vec::new();
        let mut index_ids = Vec::new();
        for entry in fs::read_dir(dir)? {
            let entry = entry?;
            let name = entry.file_name();
            let Some(name) = name.to_str() else {
                continue;
            };
            if let Some(rewrite) = name.strip_suffix(".tmp") {
                // Left by a rewrite that did not finish; the segment it was replacing is intact.
                if parse_segment_name(rewrite).is_some() {
                    remove_if_present(&entry.path())?;
                }
                continue;
            }
            match parse_segment_name(name) {
                Some((id, true)) => data_ids.push(id),
                Some((id, false)) => index_ids.push(id),
                None => {}
            }
        }
        data_ids.sort_unstable();
        for id in index_ids {
            // The data file went first when the segment was deleted.
            if data_ids.binary_search(&id).is_err() {
                remove_if_present(&segment_paths(dir, id, "").1)?;
            }
        }

        let mut problems = Vec::new();
        let mut closed = Vec::new();
        let mut current = None;
        // New segments must not take the name of one that could not be read.
        let mut unreadable_end = 0;
        let count = data_ids.len();
        for (position, first_id) in data_ids.into_iter().enumerate() {
            let (data, index) = segment_paths(dir, first_id, "");
            if fs::metadata(&data)?.len() < FILE_HEADER {
                // Created but never written to; it holds no record.
                remove_if_present(&data)?;
                remove_if_present(&index)?;
                continue;
            }
            match SegmentFiles::recover(data.clone(), index, first_id) {
                Ok(mut files) if position + 1 == count => {
                    files.sync()?;
                    current = Some(files);
                }
                Ok(mut files) => {
                    files.seal()?;
                    files.sync()?;
                    closed.push(Arc::new(files.meta()));
                }
                Err(error) => {
                    unreadable_end = first_id + 1;
                    problems.push(format!("{}: {error}", data.display()));
                }
            }
        }
        let next_id = current
            .as_ref()
            .map(|files: &SegmentFiles| files.meta().end_id())
            .or_else(|| {
                closed
                    .last()
                    .map(|segment: &Arc<SegmentMeta>| segment.end_id())
            })
            .unwrap_or(0)
            .max(unreadable_end);
        let masked = read_masked(&dir.join(MASKED_FILE));
        let store = Self {
            dir: dir.to_path_buf(),
            limits,
            closed,
            current,
            catalog,
            next_id,
            masked,
        };
        store.publish();
        Ok((store, problems))
    }

    fn holds_records(&self) -> bool {
        !self.closed.is_empty()
            || self
                .current
                .as_ref()
                .is_some_and(|files| files.data_len > FILE_HEADER)
    }

    /// Updates the mask marker before appending records masked to `prefixes` (None: unmasked).
    pub(crate) fn update_mask_marker(
        &mut self,
        prefixes: Option<AnonymizePrefixes>,
    ) -> io::Result<()> {
        if !self.holds_records() {
            return self.set_masked(prefixes);
        }
        match (self.masked, prefixes) {
            (Some(masked), Some(prefixes)) if covers(prefixes, masked) => Ok(()),
            (None, _) => Ok(()),
            (Some(_), _) => self.set_masked(None),
        }
    }

    fn set_masked(&mut self, prefixes: Option<AnonymizePrefixes>) -> io::Result<()> {
        if self.masked == prefixes {
            return Ok(());
        }
        let path = self.dir.join(MASKED_FILE);
        match prefixes {
            // A partial write parses as unmasked, which only costs an extra rewrite.
            Some(prefixes) => fs::write(&path, format!("{} {}\n", prefixes.v4, prefixes.v6))?,
            None => remove_if_present(&path)?,
        }
        self.masked = prefixes;
        Ok(())
    }

    /// The lowest id the next append may use.
    pub(crate) fn next_id(&self) -> u64 {
        self.next_id
    }

    pub(crate) fn set_limits(&mut self, limits: Limits) {
        self.limits = limits;
    }

    /// Appends `count` records, back to back in `records`, numbered from `first_id`.
    pub(crate) fn append(
        &mut self,
        first_id: u64,
        records: &[u8],
        count: u32,
        now_us: u64,
    ) -> io::Result<()> {
        if first_id < self.next_id {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "query log ids must grow",
            ));
        }
        let views = parse_records(records, count)
            .ok_or_else(|| invalid("not a list of query log records"))?;
        self.next_id = first_id + u64::from(count);
        let mut result = Ok(());
        let (mut start, mut byte_at) = (0, 0);
        while start < views.len() {
            let (mut end, mut bytes) = (start, 0);
            while end < views.len()
                && (end == start || bytes + views[end].bytes().len() <= CHUNK_TARGET)
            {
                bytes += views[end].bytes().len();
                end += 1;
            }
            let chunk = &records[byte_at..byte_at + bytes];
            result = self.write_chunk(first_id + start as u64, &views[start..end], chunk, now_us);
            if result.is_err() {
                break;
            }
            start = end;
            byte_at += bytes;
        }
        self.publish();
        result
    }

    fn write_chunk(
        &mut self,
        first_id: u64,
        records: &[RecordView<'_>],
        bytes: &[u8],
        now_us: u64,
    ) -> io::Result<()> {
        let segment_bytes = self.limits.segment_bytes();
        if self.current.as_ref().is_some_and(|files| {
            files.data_len >= segment_bytes
                || now_us.saturating_sub(files.header.created_us) >= SEGMENT_SPAN_US
        }) {
            self.rotate()?;
        }
        if self.current.is_none() {
            let (data, index) = segment_paths(&self.dir, first_id, "");
            self.current = Some(SegmentFiles::create(data, index, first_id, now_us, None)?);
        }
        let files = self
            .current
            .as_mut()
            .expect("the current segment was just opened");
        let written = files.write_chunk(first_id, records, bytes);
        if written.is_err() {
            // Appending after a partly written chunk would hide everything after it from the next
            // recovery, so the next chunk starts a new segment.
            if let Some(files) = self.current.take() {
                self.closed.push(Arc::new(files.meta()));
            }
        }
        written
    }

    /// Closes the current segment unless it is empty.
    fn rotate(&mut self) -> io::Result<()> {
        if self
            .current
            .as_ref()
            .is_none_or(|files| files.data_len <= FILE_HEADER)
        {
            return Ok(());
        }
        let mut files = self.current.take().expect("checked above");
        let result = files.seal().and_then(|()| files.sync());
        self.closed.push(Arc::new(files.meta()));
        result
    }

    /// Syncs what was written and deletes what the limits no longer allow.
    pub(crate) fn tick(&mut self, now_us: u64) -> io::Result<()> {
        let mut result = self.sync();
        let limits = self.limits;
        let cutoff = now_us.saturating_sub(limits.retention_us);
        let expired = |segment: &SegmentMeta| {
            limits.retention_us > 0 && !segment.is_empty() && segment.ts_max() < cutoff
        };
        if self
            .current
            .as_ref()
            .is_some_and(|files| expired(&files.meta()))
        {
            result = result.and(self.rotate());
        }
        let mut total = self
            .closed
            .iter()
            .map(|segment| segment.bytes())
            .sum::<u64>()
            + self
                .current
                .as_ref()
                .map_or(0, |files| files.data_len + files.index_len);
        let mut removed = 0;
        for segment in &self.closed {
            if total <= limits.max_bytes && !expired(segment) {
                break;
            }
            if let Err(error) = remove_segment(segment) {
                result = result.and(Err(error));
                break;
            }
            total -= segment.bytes();
            removed += 1;
        }
        if removed > 0 {
            self.closed.drain(..removed);
            self.publish();
        }
        result
    }

    pub(crate) fn sync(&mut self) -> io::Result<()> {
        match self.current.as_mut() {
            Some(files) => files.sync(),
            None => Ok(()),
        }
    }

    /// Deletes every segment. Ids go on from where they were.
    pub(crate) fn clear(&mut self) -> io::Result<()> {
        if let Some(files) = self.current.take() {
            self.closed.push(Arc::new(files.meta()));
        }
        let mut result = Ok(());
        let segments = std::mem::take(&mut self.closed);
        for (position, segment) in segments.iter().enumerate() {
            if let Err(error) = remove_segment(segment) {
                self.closed.extend(segments[position..].iter().cloned());
                result = Err(error);
                break;
            }
        }
        self.publish();
        result
    }

    /// Rewrites every segment with clients masked, unless the marker already covers `prefixes`.
    pub(crate) fn mask_clients(&mut self, prefixes: AnonymizePrefixes) -> io::Result<()> {
        if !self.holds_records() {
            return self.set_masked(Some(prefixes));
        }
        if self.masked.is_some_and(|masked| covers(masked, prefixes)) {
            return Ok(());
        }
        let mut result = self.rotate();
        for position in 0..self.closed.len() {
            match rewrite_masked(&self.dir, &self.closed[position], prefixes) {
                Ok(rewritten) => {
                    self.closed[position] = Arc::new(rewritten);
                    self.publish();
                }
                Err(error) => result = result.and(Err(error)),
            }
        }
        result.and_then(|()| self.set_masked(Some(prefixes)))
    }

    fn publish(&self) {
        let mut segments = self.closed.clone();
        if let Some(files) = &self.current {
            segments.push(Arc::new(files.meta()));
        }
        self.catalog.store(Arc::new(Catalog { segments }));
    }
}

/// True if masking to `masked` keeps no more bits than `prefixes`.
fn covers(masked: AnonymizePrefixes, prefixes: AnonymizePrefixes) -> bool {
    masked.v4 <= prefixes.v4 && masked.v6 <= prefixes.v6
}

fn read_masked(path: &Path) -> Option<AnonymizePrefixes> {
    let text = fs::read_to_string(path).ok()?;
    let mut parts = text.split_ascii_whitespace();
    let v4 = parts.next()?.parse().ok()?;
    let v6 = parts.next()?.parse().ok()?;
    (parts.next().is_none() && v4 <= 32 && v6 <= 128).then_some(AnonymizePrefixes { v4, v6 })
}

fn remove_if_present(path: &Path) -> io::Result<()> {
    match fs::remove_file(path) {
        Err(error) if error.kind() != io::ErrorKind::NotFound => Err(error),
        _ => Ok(()),
    }
}

/// The data file goes first, so a segment is never left with data and no way to find it.
fn remove_segment(segment: &SegmentMeta) -> io::Result<()> {
    remove_if_present(&segment.data)?;
    remove_if_present(&segment.index)
}

/// A copy of the segment with every client masked, put in its place. Ids, chunks and the key stay
/// as they were, so a search running meanwhile reads the same layout.
fn rewrite_masked(
    dir: &Path,
    segment: &SegmentMeta,
    prefixes: AnonymizePrefixes,
) -> io::Result<SegmentMeta> {
    let (data_tmp, index_tmp) = segment_paths(dir, segment.first_id, ".tmp");
    remove_if_present(&data_tmp)?;
    remove_if_present(&index_tmp)?;
    let mut source = BufReader::with_capacity(CHUNK_TARGET, File::open(&segment.data)?);
    let created_us = FileHeader::read(&mut source, DATA_MAGIC)?.created_us;
    let mut files = SegmentFiles::create(
        data_tmp.clone(),
        index_tmp.clone(),
        segment.first_id,
        created_us,
        Some(segment.key),
    )?;
    let mut chunk = Vec::new();
    while read_chunk(&mut source, segment.key, &mut chunk)? {
        let (first_id, count) = (u64_at(&chunk, 8), u32_at(&chunk, 4));
        let records = &mut chunk[CHUNK_HEADER..];
        let mut at = 0;
        while at < records.len() {
            let len = u16::from_le_bytes([records[at], records[at + 1]]) as usize;
            record::mask_client(&mut records[at..at + len], prefixes);
            at += len;
        }
        let records = &chunk[CHUNK_HEADER..];
        let views =
            parse_records(records, count).ok_or_else(|| invalid("masking broke a record"))?;
        files.write_chunk(first_id, &views, records)?;
    }
    files.seal()?;
    files.sync()?;
    let mut rewritten = files.meta();
    // Windows does not replace a file this process still holds open.
    drop((files, source));
    onetdns_core::fs::replace_file(&data_tmp, &segment.data)?;
    onetdns_core::fs::replace_file(&index_tmp, &segment.index)?;
    rewritten.data = segment.data.clone();
    rewritten.index = segment.index.clone();
    Ok(rewritten)
}

/// Matching records, newest first, in one buffer.
#[derive(Debug, Default)]
pub(crate) struct Hits {
    ids: Vec<u64>,
    ends: Vec<usize>,
    bytes: Vec<u8>,
}

impl Hits {
    pub(crate) fn push(&mut self, id: u64, record: &[u8]) {
        self.bytes.extend_from_slice(record);
        self.ids.push(id);
        self.ends.push(self.bytes.len());
    }

    pub(crate) fn len(&self) -> usize {
        self.ids.len()
    }

    pub(crate) fn iter(&self) -> impl Iterator<Item = (u64, RecordView<'_>)> {
        let starts = std::iter::once(0).chain(self.ends.iter().copied());
        self.ids
            .iter()
            .zip(starts.zip(&self.ends))
            .filter_map(|(id, (start, end))| {
                Some((*id, RecordView::parse(&self.bytes[start..*end])?))
            })
    }
}

/// Where a search stopped.
#[derive(Debug, Default, PartialEq, Eq)]
pub(crate) struct Scan {
    /// Ids below this were not searched yet; None when nothing older is left.
    pub(crate) next_before: Option<u64>,
    pub(crate) bytes_read: u64,
    /// Blocks that could not be read or did not check out, whose matches are missing.
    pub(crate) unreadable: u32,
}

/// Reads newest first, adding each match to `hits` until it holds `limit` or until `budget` bytes
/// were read. The first block is read whatever the budget, so every call makes progress.
pub(crate) fn search(
    catalog: &Catalog,
    query: &LogQuery,
    limit: usize,
    budget: u64,
    hits: &mut Hits,
) -> Scan {
    let mut scan = Scan::default();
    let limit = limit.max(1);
    let before = query.before.unwrap_or(u64::MAX);
    let over = |read: u64, more: u64| read > 0 && read.saturating_add(more) > budget;
    let mut text = Vec::new();
    let mut buf = Vec::new();
    for segment in catalog.segments.iter().rev() {
        if segment.first_id >= before {
            continue;
        }
        let items = query.bloom_items(segment.key);
        let mut blooms: Option<Vec<u8>> = None;
        let mut data: Option<File> = None;
        for block in segment.blocks().rev() {
            let summary = &block.summary;
            if summary.count == 0 || summary.first_id >= before || !query.may_match(summary) {
                continue;
            }
            let resume = Some(summary.end_id.min(before));
            if !items.is_empty() && block.bloom_len > 0 {
                if blooms.is_none() {
                    let len = segment.bloom_end();
                    if over(scan.bytes_read, len) {
                        scan.next_before = resume;
                        return scan;
                    }
                    scan.bytes_read += len;
                    blooms = Some(read_range(&segment.index, len).unwrap_or_else(|_| {
                        scan.unreadable += 1;
                        Vec::new()
                    }));
                }
                let at = block.bloom_at as usize;
                let bloom = blooms
                    .as_deref()
                    .and_then(|blooms| blooms.get(at..at + block.bloom_len as usize));
                // A filter that could not be read cannot rule the block out.
                if bloom.is_some_and(|bloom| !items.iter().all(|item| bloom_has(bloom, *item))) {
                    continue;
                }
            }
            if over(scan.bytes_read, block.len) {
                scan.next_before = resume;
                return scan;
            }
            scan.bytes_read += block.len;
            let Ok(bytes) = read_block(&mut data, &segment.data, block, &mut buf) else {
                scan.unreadable += 1;
                continue;
            };
            let mut found = Vec::new();
            let good = walk_chunks(segment.key, bytes, |id, record| {
                if id < before && query.matches(&record, &mut text) {
                    found.push((id, record));
                }
            });
            if good != bytes.len() {
                scan.unreadable += 1;
            }
            for (id, record) in found.into_iter().rev() {
                hits.push(id, record.bytes());
                if hits.len() >= limit {
                    scan.next_before = Some(id);
                    return scan;
                }
            }
        }
    }
    scan
}

fn read_range(path: &Path, len: u64) -> io::Result<Vec<u8>> {
    let mut out = Vec::new();
    File::open(path)?.take(len).read_to_end(&mut out)?;
    Ok(out)
}

fn read_block<'b>(
    file: &mut Option<File>,
    path: &Path,
    block: &BlockMeta,
    buf: &'b mut Vec<u8>,
) -> io::Result<&'b [u8]> {
    let file = match file {
        Some(file) => file,
        None => file.insert(File::open(path)?),
    };
    file.seek(SeekFrom::Start(block.offset))?;
    buf.clear();
    file.take(block.len).read_to_end(buf)?;
    Ok(buf)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::metrics::Action;
    use crate::querylog::record::{encode, Entry, EventDiag, Rcode};
    use onetdns_core::ipnet::IpNet;
    use onetdns_core::Transport;
    use onetdns_proto::{Name, RecordType};
    use std::str::FromStr;

    const T0: u64 = 1_700_000_000_000_000;
    const DAY_US: u64 = 86_400_000_000;

    struct Dir(PathBuf);

    impl Dir {
        fn new(name: &str) -> Self {
            let path =
                std::env::temp_dir().join(format!("onetdns-qlog-{}-{name}", std::process::id()));
            let _ = fs::remove_dir_all(&path);
            Self(path)
        }

        fn files(&self, suffix: &str) -> Vec<PathBuf> {
            let mut out: Vec<PathBuf> = fs::read_dir(&self.0)
                .unwrap()
                .map(|entry| entry.unwrap().path())
                .filter(|path| path.to_string_lossy().ends_with(suffix))
                .collect();
            out.sort();
            out
        }
    }

    impl Drop for Dir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn unlimited() -> Limits {
        Limits {
            max_bytes: 1 << 30,
            retention_us: 0,
        }
    }

    fn client(id: u64) -> IpAddr {
        IpAddr::from([10, (id >> 16) as u8, (id >> 8) as u8, id as u8])
    }

    /// Record `id` asks for `host{id % 50}.example`; every tenth is blocked.
    fn batch(from: u64, count: u64, ts_us: u64) -> Vec<u8> {
        let diag = EventDiag {
            rcode: Rcode::Code(0),
            upstream: "192.0.2.53:53",
            ..Default::default()
        };
        let mut out = Vec::new();
        for id in from..from + count {
            let name = Name::from_str(&format!("Host{}.Example", id % 50)).unwrap();
            encode(
                &mut out,
                &Entry {
                    ts_us: ts_us + (id - from),
                    latency_us: 10,
                    transport: Transport::Do53Udp,
                    action: if id % 10 == 0 {
                        Action::Blocked
                    } else {
                        Action::Resolved
                    },
                    client: client(id),
                    qname: Some(name.as_uncompressed_wire()),
                    qtype: Some(RecordType::A),
                    stat: true,
                    diag: &diag,
                },
            );
        }
        out
    }

    fn append_at(store: &mut Store, count: u64, now_us: u64) {
        let from = store.next_id();
        let records = batch(from, count, now_us);
        store
            .append(from, &records, count as u32, now_us)
            .expect("쓰기가 실패했다");
    }

    fn append(store: &mut Store, count: u64) {
        append_at(store, count, T0);
    }

    fn find(store: &Store, query: &LogQuery) -> Vec<u64> {
        let mut hits = Hits::default();
        let scan = search(
            &store.catalog.load(),
            query,
            usize::MAX,
            u64::MAX,
            &mut hits,
        );
        assert_eq!(scan.unreadable, 0, "읽지 못한 블록이 있다");
        hits.iter().map(|(id, _)| id).collect()
    }

    fn newest_first(range: std::ops::Range<u64>) -> Vec<u64> {
        range.rev().collect()
    }

    fn open(dir: &Dir, limits: Limits) -> Store {
        let (store, problems) =
            Store::open(&dir.0, limits, Catalog::cell()).expect("저장소를 열지 못했다");
        assert!(problems.is_empty(), "{problems:?}");
        store
    }

    #[test]
    fn records_read_back_newest_first_after_reopening() {
        let dir = Dir::new("reopen");
        let mut store = open(&dir, unlimited());
        append(&mut store, 3000);
        assert!(
            store.catalog.load().segments[0].sealed.len() >= 2,
            "블록이 둘 이상 봉인되어야 한다"
        );
        assert_eq!(find(&store, &LogQuery::default()), newest_first(0..3000));
        drop(store);

        let mut store = open(&dir, unlimited());
        assert_eq!(store.next_id(), 3000);
        assert_eq!(find(&store, &LogQuery::default()), newest_first(0..3000));
        append(&mut store, 10);
        assert_eq!(find(&store, &LogQuery::default()), newest_first(0..3010));
    }

    #[test]
    fn a_torn_tail_is_cut_off_and_writing_goes_on() {
        let dir = Dir::new("torn");
        let mut store = open(&dir, unlimited());
        append(&mut store, 100);
        drop(store);
        let data = dir.files(".qlog").remove(0);
        let good_len = fs::metadata(&data).unwrap().len();
        let mut file = OpenOptions::new().append(true).open(&data).unwrap();
        // A chunk header that promises more than was written.
        file.write_all(&[0xFF, 0x00, 0x00, 0x00, 1, 0, 0, 0, 100, 0])
            .unwrap();
        drop(file);

        let mut store = open(&dir, unlimited());
        assert_eq!(
            fs::metadata(&data).unwrap().len(),
            good_len,
            "꼬리를 잘라내지 않았다"
        );
        assert_eq!(find(&store, &LogQuery::default()), newest_first(0..100));
        append(&mut store, 5);
        drop(store);
        let store = open(&dir, unlimited());
        assert_eq!(find(&store, &LogQuery::default()), newest_first(0..105));
    }

    #[test]
    fn a_damaged_chunk_ends_the_segment_there() {
        let dir = Dir::new("damaged");
        let mut store = open(&dir, unlimited());
        append(&mut store, 100);
        append(&mut store, 100);
        drop(store);
        let data = dir.files(".qlog").remove(0);
        let mut bytes = fs::read(&data).unwrap();
        let last = bytes.len() - 1;
        bytes[last] ^= 0x01;
        fs::write(&data, &bytes).unwrap();

        let store = open(&dir, unlimited());
        assert_eq!(
            find(&store, &LogQuery::default()),
            newest_first(0..100),
            "체크섬이 틀린 청크를 읽었다"
        );
    }

    #[test]
    fn an_index_that_does_not_fit_is_rebuilt_from_the_data() {
        let dir = Dir::new("index");
        let mut store = open(&dir, unlimited());
        append(&mut store, 3000);
        drop(store);
        let index = dir.files(".qidx").remove(0);
        let whole = fs::read(&index).unwrap();
        let by_client = LogQuery {
            client: Some(IpNet::from_str("10.0.4.0/32").unwrap()),
            ..Default::default()
        };

        // Cut inside the last entry.
        fs::write(&index, &whole[..whole.len() - 10]).unwrap();
        let store = open(&dir, unlimited());
        assert_eq!(find(&store, &LogQuery::default()), newest_first(0..3000));
        assert_eq!(find(&store, &by_client), vec![1024]);
        drop(store);

        // The header of another file.
        let mut foreign = whole.clone();
        foreign[48] ^= 0xFF;
        fs::write(&index, &foreign).unwrap();
        let store = open(&dir, unlimited());
        assert_eq!(find(&store, &LogQuery::default()), newest_first(0..3000));
        assert_eq!(find(&store, &by_client), vec![1024]);
        drop(store);

        fs::remove_file(&index).unwrap();
        let store = open(&dir, unlimited());
        assert_eq!(find(&store, &by_client), vec![1024]);
        assert_eq!(
            fs::read(&index).unwrap().len(),
            whole.len(),
            "색인을 다시 만들지 않았다"
        );
    }

    #[test]
    fn filters_match_and_unmatched_blocks_are_not_read() {
        let dir = Dir::new("filters");
        let mut store = open(&dir, unlimited());
        append(&mut store, 5000);
        let total = store.catalog.load().segments[0].data_len;

        let query = LogQuery {
            client: Some(IpNet::from_str("10.0.0.5/32").unwrap()),
            ..Default::default()
        };
        let mut hits = Hits::default();
        let scan = search(&store.catalog.load(), &query, 100, u64::MAX, &mut hits);
        assert_eq!(hits.iter().map(|(id, _)| id).collect::<Vec<_>>(), vec![5]);
        assert!(
            scan.bytes_read < total / 2,
            "bloom 이 블록을 건너뛰지 못했다: {} / {total}",
            scan.bytes_read
        );

        let domain = |name: &str| LogQuery {
            domain: Some(
                Name::from_str(name)
                    .unwrap()
                    .as_uncompressed_wire()
                    .to_ascii_lowercase(),
            ),
            ..Default::default()
        };
        let host7: Vec<u64> = (0..5000).rev().filter(|id| id % 50 == 7).collect();
        assert_eq!(find(&store, &domain("HOST7.example")), host7);
        assert_eq!(find(&store, &domain("example")).len(), 5000);
        assert!(
            find(&store, &domain("xample")).is_empty(),
            "레이블 경계를 무시했다"
        );

        let blocked = LogQuery {
            actions: 1 << Action::Blocked.index(),
            ..Default::default()
        };
        let tenth: Vec<u64> = (0..5000).rev().filter(|id| id % 10 == 0).collect();
        assert_eq!(find(&store, &blocked), tenth);

        let contains = LogQuery {
            contains: Some("st49.ex".into()),
            ..Default::default()
        };
        assert_eq!(find(&store, &contains).len(), 100);

        let upstream = LogQuery {
            upstream: Some("192.0.2.53".into()),
            ..Default::default()
        };
        assert_eq!(find(&store, &upstream).len(), 5000);
        let wrong_qtype = LogQuery {
            qtype: Some(RecordType::AAAA),
            ..Default::default()
        };
        assert!(find(&store, &wrong_qtype).is_empty());
    }

    #[test]
    fn pages_follow_the_cursor_without_gaps_or_repeats() {
        let dir = Dir::new("pages");
        let mut store = open(&dir, unlimited());
        append(&mut store, 4000);
        let catalog = store.catalog.load();
        for (limit, budget) in [(37, u64::MAX), (1000, 1), (usize::MAX, 70_000)] {
            let mut query = LogQuery::default();
            let mut seen = Vec::new();
            let mut calls = 0;
            loop {
                let mut hits = Hits::default();
                let scan = search(&catalog, &query, limit, budget, &mut hits);
                seen.extend(hits.iter().map(|(id, _)| id));
                calls += 1;
                match scan.next_before {
                    Some(before) => query.before = Some(before),
                    None => break,
                }
                assert!(calls < 1000, "커서가 앞으로 가지 않는다");
            }
            assert_eq!(
                seen,
                newest_first(0..4000),
                "limit {limit}, budget {budget}"
            );
            assert!(
                calls > 1,
                "한 번에 다 읽었다: limit {limit}, budget {budget}"
            );
        }
    }

    #[test]
    fn segments_rotate_and_the_oldest_go_past_the_size_limit() {
        let dir = Dir::new("size");
        let limits = Limits {
            max_bytes: 4 << 20,
            retention_us: 0,
        };
        let mut store = open(&dir, limits);
        for _ in 0..40 {
            append(&mut store, 1000);
        }
        let segments = dir.files(".qlog").len();
        assert!(segments >= 3, "세그먼트가 {segments}개다");
        store.tick(T0).unwrap();
        assert_eq!(find(&store, &LogQuery::default()).len(), 40_000);

        let limits = Limits {
            max_bytes: 2 << 20,
            retention_us: 0,
        };
        store.set_limits(limits);
        store.tick(T0).unwrap();
        let catalog = store.catalog.load();
        assert!(
            catalog.bytes() <= limits.max_bytes,
            "{} 바이트가 남았다",
            catalog.bytes()
        );
        assert_eq!(dir.files(".qlog").len(), catalog.segments.len());
        assert_eq!(dir.files(".qidx").len(), catalog.segments.len());
        let left = find(&store, &LogQuery::default());
        assert_eq!(left.first(), Some(&39_999), "새 기록이 지워졌다");
        assert_eq!(
            left,
            newest_first(40_000 - left.len() as u64..40_000),
            "중간이 비었다"
        );
    }

    #[test]
    fn records_past_retention_are_deleted() {
        let dir = Dir::new("age");
        let limits = Limits {
            max_bytes: 1 << 30,
            retention_us: DAY_US,
        };
        let mut store = open(&dir, limits);
        append_at(&mut store, 100, T0);
        append_at(&mut store, 100, T0 + 2 * DAY_US);
        assert_eq!(
            dir.files(".qlog").len(),
            2,
            "하루가 지나도 세그먼트를 닫지 않았다"
        );
        store.tick(T0 + 2 * DAY_US).unwrap();
        assert_eq!(find(&store, &LogQuery::default()), newest_first(100..200));
        assert_eq!(dir.files(".qlog").len(), 1);

        store.tick(T0 + 4 * DAY_US).unwrap();
        assert!(
            find(&store, &LogQuery::default()).is_empty(),
            "기간이 지난 기록이 남았다"
        );
        assert!(dir.files(".qlog").is_empty());
        append_at(&mut store, 1, T0 + 4 * DAY_US);
        assert_eq!(find(&store, &LogQuery::default()), vec![200]);
    }

    #[test]
    fn clearing_deletes_every_segment_and_ids_go_on() {
        let dir = Dir::new("clear");
        let mut store = open(&dir, unlimited());
        append(&mut store, 100);
        append_at(&mut store, 100, T0 + 2 * DAY_US);
        store.clear().unwrap();
        assert!(find(&store, &LogQuery::default()).is_empty());
        assert!(dir.files(".qlog").is_empty() && dir.files(".qidx").is_empty());
        append(&mut store, 1);
        assert_eq!(find(&store, &LogQuery::default()), vec![200]);
    }

    #[test]
    fn masking_rewrites_every_client_on_disk() {
        let dir = Dir::new("mask");
        let mut store = open(&dir, unlimited());
        append(&mut store, 300);
        append_at(&mut store, 300, T0 + 2 * DAY_US);
        store
            .mask_clients(AnonymizePrefixes { v4: 16, v6: 48 })
            .unwrap();
        let net = |text: &str| LogQuery {
            client: Some(IpNet::from_str(text).unwrap()),
            ..Default::default()
        };
        assert_eq!(find(&store, &net("10.0.0.0/32")), newest_first(0..600));
        assert!(find(&store, &net("10.0.1.5/32")).is_empty());
        assert!(dir.files(".tmp").is_empty(), "임시 파일이 남았다");
        for path in dir.files(".qlog") {
            let bytes = fs::read(path).unwrap();
            assert!(
                !bytes.windows(4).any(|window| window == [10, 0, 1, 5]),
                "마스킹되지 않은 주소가 디스크에 남았다"
            );
        }
        drop(store);
        let store = open(&dir, unlimited());
        assert_eq!(find(&store, &net("10.0.0.0/32")), newest_first(0..600));
    }

    #[test]
    /// The marker skips redundant rewrites and is removed by less-masked records.
    fn the_mask_marker_tracks_appended_records() {
        let dir = Dir::new("mask-marker");
        let wide = AnonymizePrefixes { v4: 16, v6: 48 };
        let narrow = AnonymizePrefixes { v4: 24, v6: 56 };
        let host = LogQuery {
            client: Some(IpNet::from_str("10.0.0.5/32").unwrap()),
            ..Default::default()
        };
        let mut store = open(&dir, unlimited());
        store.update_mask_marker(Some(wide)).unwrap();
        assert_eq!(
            store.masked,
            Some(wide),
            "빈 저장소에 첫 레코드의 마스킹 마커를 쓰지 않았다"
        );
        // Unmasked records under the marker show that the rewrite is skipped.
        append(&mut store, 10);
        store.mask_clients(narrow).unwrap();
        assert_eq!(
            find(&store, &host),
            vec![5],
            "이미 마스킹된 저장소를 다시 썼다"
        );
        assert_eq!(store.masked, Some(wide));

        store.update_mask_marker(Some(narrow)).unwrap();
        assert_eq!(
            store.masked, None,
            "덜 마스킹된 레코드를 쓴 뒤에도 마커가 남았다"
        );
        assert!(!dir.0.join(MASKED_FILE).exists());
        store.mask_clients(wide).unwrap();
        assert!(
            find(&store, &host).is_empty(),
            "마스킹되지 않은 주소가 남았다"
        );
        drop(store);
        let store = open(&dir, unlimited());
        assert_eq!(store.masked, Some(wide), "다시 열 때 마커를 읽지 않았다");
    }

    #[test]
    fn a_segment_that_cannot_be_read_is_kept_and_its_ids_are_not_reused() {
        let dir = Dir::new("unreadable");
        fs::create_dir_all(&dir.0).unwrap();
        let foreign = dir.0.join("0000000000000064.qlog");
        fs::write(&foreign, [0x5Au8; 200]).unwrap();
        let (mut store, problems) = Store::open(&dir.0, unlimited(), Catalog::cell()).unwrap();
        assert_eq!(problems.len(), 1, "{problems:?}");
        assert_eq!(store.next_id(), 101);
        append(&mut store, 3);
        assert_eq!(find(&store, &LogQuery::default()), newest_first(101..104));
        assert_eq!(
            fs::read(&foreign).unwrap(),
            [0x5Au8; 200],
            "읽지 못한 파일을 건드렸다"
        );
    }

    #[test]
    fn leftovers_of_interrupted_work_are_removed() {
        let dir = Dir::new("leftovers");
        let mut store = open(&dir, unlimited());
        append(&mut store, 10);
        drop(store);
        let tmp = dir.0.join("0000000000000000.qlog.tmp");
        let orphan = dir.0.join("00000000000000ff.qidx");
        let empty = dir.0.join("0000000000000100.qlog");
        let unrelated = dir.0.join("notes.tmp");
        for path in [&tmp, &orphan, &unrelated] {
            fs::write(path, b"x").unwrap();
        }
        fs::write(&empty, b"").unwrap();
        let store = open(&dir, unlimited());
        assert!(!tmp.exists() && !orphan.exists() && !empty.exists());
        assert!(unrelated.exists(), "모르는 파일을 지웠다");
        assert_eq!(find(&store, &LogQuery::default()), newest_first(0..10));
    }

    #[test]
    fn ids_that_go_back_are_refused() {
        let dir = Dir::new("backwards");
        let mut store = open(&dir, unlimited());
        append(&mut store, 10);
        let records = batch(5, 1, T0);
        assert!(store.append(5, &records, 1, T0).is_err());
        assert!(
            store.append(10, &records, 2, T0).is_err(),
            "개수가 틀린 묶음을 받았다"
        );
        assert_eq!(find(&store, &LogQuery::default()), newest_first(0..10));
    }
}
