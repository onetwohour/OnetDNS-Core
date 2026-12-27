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
use onetdns_core::lock::FileLock;
use onetdns_core::SnapshotCell;
use onetdns_security::siphash::SipHasher13;

use super::record::{self, Frame, RecordView};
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
/// A block is sealed when its chunks reach this size or the next chunk would take it over. Filters
/// are capped at `BLOOM_MAX`, so a bigger block would pass more searches it cannot match.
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
/// Held while the store is open, so a second process cannot open it. Never deleted: a process that
/// created it anew would hold a lock of its own.
const LOCK_FILE: &str = "lock";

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
    /// A record this version cannot show counts only for its id and time.
    fn add(&mut self, id: u64, ts_us: u64, record: Option<&RecordView<'_>>) {
        if self.count == 0 {
            self.first_id = id;
            self.ts_min = ts_us;
            self.ts_max = ts_us;
        }
        self.count += 1;
        self.end_id = self.end_id.max(id + 1);
        self.ts_min = self.ts_min.min(ts_us);
        self.ts_max = self.ts_max.max(ts_us);
        if let Some(record) = record {
            self.actions |= 1 << record.action().index();
            self.transports |= 1 << record.transport().index();
            self.flags |= record.flags();
            self.tags |= record.tag_mask();
        }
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
fn chunk_at(key: [u64; 2], bytes: &[u8]) -> Option<(usize, u64, Vec<Frame<'_>>)> {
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

/// Calls `each` with every record of the chunks in `bytes` that this version can show, and its id.
/// Stops at the first chunk that does not check out and returns how many bytes were good.
fn walk_chunks<'a>(
    key: [u64; 2],
    bytes: &'a [u8],
    mut each: impl FnMut(u64, RecordView<'a>),
) -> usize {
    let mut at = 0;
    while let Some((len, first_id, records)) = chunk_at(key, &bytes[at..]) {
        for (index, frame) in records.into_iter().enumerate() {
            if let Some(record) = frame.view() {
                each(first_id + index as u64, record);
            }
        }
        at += len;
    }
    at
}

/// All `count` records, filling `records` exactly, or None.
fn parse_records(records: &[u8], count: u32) -> Option<Vec<Frame<'_>>> {
    let mut out = Vec::with_capacity((count as usize).min(records.len() / record::HEADER_LEN));
    let mut at = 0;
    while at < records.len() {
        let frame = Frame::parse(&records[at..])?;
        at += frame.bytes().len();
        out.push(frame);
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
    /// Creates both files, or neither when it fails.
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
        let data = create_with_header(&data_path, &header.encode(DATA_MAGIC))?;
        let index =
            create_with_header(&index_path, &header.encode(INDEX_MAGIC)).inspect_err(|_| {
                let _ = remove_if_present(&data_path);
            })?;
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
        records: &[Frame<'_>],
        chunk_len: u64,
    ) -> io::Result<()> {
        let ended = if self
            .open
            .as_ref()
            .is_some_and(|open| open.len + chunk_len > BLOCK_TARGET)
        {
            self.seal()
        } else {
            Ok(())
        };
        let key = self.header.key;
        let offset = self.data_len;
        let open = self.open.get_or_insert_with(|| OpenBlock {
            offset,
            len: 0,
            summary: Summary::default(),
            items: Vec::new(),
        });
        for (index, frame) in records.iter().enumerate() {
            let record = frame.view();
            open.summary
                .add(first_id + index as u64, frame.ts_us(), record.as_ref());
            if let Some(record) = &record {
                record_items(key, record, &mut open.items);
            }
        }
        open.len += chunk_len;
        self.data_len += chunk_len;
        // The chunk is in the data file either way, so it is indexed before a failed seal is reported.
        ended?;
        if open.len >= BLOCK_TARGET {
            self.seal()?;
        }
        Ok(())
    }

    /// `bytes` are the `records`, back to back.
    fn write_chunk(
        &mut self,
        first_id: u64,
        records: &[Frame<'_>],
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
    /// Last, so it is released after the files close.
    _lock: FileLock,
}

impl Store {
    /// Opens the directory, creating it private when missing. A segment that cannot be read is
    /// left as it is and reported. Fails while another store has the directory open, in this
    /// process or another.
    pub(crate) fn open(dir: &Path, limits: Limits) -> io::Result<(Self, Vec<String>)> {
        crate::persist::create_dir_private(dir)?;
        let lock = FileLock::try_new(&dir.join(LOCK_FILE))?.ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::ResourceBusy,
                "another process is using the query log directory",
            )
        })?;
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
            catalog: Catalog::cell(),
            next_id,
            masked,
            _lock: lock,
        };
        store.publish();
        Ok((store, problems))
    }

    /// What searches read of this store, kept current as it changes.
    pub(crate) fn catalog(&self) -> &Arc<SnapshotCell<Catalog>> {
        &self.catalog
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
        let frames = parse_records(records, count)
            .ok_or_else(|| invalid("not a list of query log records"))?;
        self.next_id = first_id + u64::from(count);
        let mut result = Ok(());
        let (mut start, mut byte_at) = (0, 0);
        while start < frames.len() {
            let (mut end, mut bytes) = (start, 0);
            while end < frames.len()
                && (end == start || bytes + frames[end].bytes().len() <= CHUNK_TARGET)
            {
                bytes += frames[end].bytes().len();
                end += 1;
            }
            let chunk = &records[byte_at..byte_at + bytes];
            result = self.write_chunk(first_id + start as u64, &frames[start..end], chunk, now_us);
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
        records: &[Frame<'_>],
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
        // An open segment heavier than a lowered limit closes too, so that it can go.
        if self.current.as_ref().is_some_and(|files| {
            let meta = files.meta();
            expired(&meta) || meta.bytes() > limits.max_bytes
        }) {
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

    /// Puts the segments in the catalog that searches read.
    pub(crate) fn publish(&self) {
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

/// A new private file holding `header`, removed again if the write fails; on a full disk every
/// retry would otherwise leave one behind.
fn create_with_header(path: &Path, header: &[u8]) -> io::Result<File> {
    let mut file = open_private(path, PrivateOpen::CreateNew)?;
    file.write_all(header).inspect_err(|_| {
        let _ = remove_if_present(path);
    })?;
    Ok(file)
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
        let frames =
            parse_records(records, count).ok_or_else(|| invalid("masking broke a record"))?;
        files.write_chunk(first_id, &frames, records)?;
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
mod tests;
