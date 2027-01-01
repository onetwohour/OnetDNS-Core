//! A chunk whose checksum fails is skipped; a torn tail is cut off at startup.

use std::collections::HashSet;
use std::fs::{self, File, OpenOptions};
use std::io::{self, BufReader, IoSlice, Read, Seek, SeekFrom, Write};
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use onetdns_core::fs::{open_private, PrivateOpen};
use onetdns_core::lock::FileLock;
use onetdns_core::{Prehashed, SnapshotCell};
use onetdns_security::siphash::SipHasher13;

use super::record::{frames, mask_records, Frame, RecordView};
use crate::anonymize::AnonymizePrefixes;

mod search;
pub(crate) use search::search;

const DATA_MAGIC: [u8; 8] = *b"ONETQLOG";
const INDEX_MAGIC: [u8; 8] = *b"ONETQIDX";
const ENTRY_MAGIC: [u8; 4] = *b"QBLK";
const VERSION: u16 = 1;
const FILE_HEADER: u64 = 64;
const CHUNK_HEADER: usize = 24;
const ENTRY_FIXED: usize = 80;
const CHUNK_TARGET: usize = 64 * 1024;
const BLOCK_TARGET: u64 = CHUNK_TARGET as u64;
/// With four probes, about 1% of blocks pass a filter they do not match.
const BLOOM_BITS_PER_ITEM: usize = 10;
const BLOOM_PROBES: u32 = 4;
const ITEM_CLIENT: u8 = 1;
const ITEM_SUFFIX: u8 = 2;
/// Every record on disk is masked to at most the prefix lengths in this file.
const MASKED_FILE: &str = "masked";
/// Never deleted: a process that created it anew would hold a lock of its own.
const LOCK_FILE: &str = "lock";

#[derive(Clone, Copy, Debug)]
pub(crate) struct Limits {
    pub(crate) max_bytes: u64,
    pub(crate) retention_us: u64,
}

impl Limits {
    /// As many as blocks in each, since a write copies one list or the other. One is still open.
    fn segments(&self) -> u64 {
        (self.max_bytes / BLOCK_TARGET).isqrt() + 1
    }

    fn fills(&self, files: &SegmentFiles, now_us: u64) -> bool {
        let age = now_us.saturating_sub(files.header.created_us);
        files.data_len >= self.max_bytes / self.segments()
            || self.retention_us > 0 && age >= self.retention_us / self.segments()
    }

    fn expired(&self, ts_us: u64, now_us: u64) -> bool {
        self.retention_us > 0 && ts_us < now_us.saturating_sub(self.retention_us)
    }
}

#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct Summary {
    pub(crate) count: u32,
    pub(crate) first_id: u64,
    pub(crate) end_id: u64,
    pub(crate) ts_min: u64,
    pub(crate) ts_max: u64,
    pub(crate) actions: u8,
    pub(crate) transports: u8,
    pub(crate) flags: u16,
    pub(crate) tags: u32,
}

impl Summary {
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
    offset: u64,
    len: u64,
    pub(crate) summary: Summary,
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
    open: Option<BlockMeta>,
    data_len: u64,
    index_len: u64,
    masked: Option<AnonymizePrefixes>,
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

    fn expired(&self, limits: Limits, now_us: u64) -> bool {
        !self.is_empty() && limits.expired(self.ts_max(), now_us)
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

fn item_hash(key: [u64; 2], kind_and_value: &[u8]) -> u64 {
    checksum(key, &[kind_and_value])
}

type Items = HashSet<u64, Prehashed>;

fn add_items(key: [u64; 2], record: &RecordView<'_>, items: &mut Items) {
    items.insert(client_item(key, record.client()));
    let mut item = [0u8; 256];
    let name = item
        .last_chunk_mut()
        .and_then(|lower| record.lower_name_wire(lower));
    let Some(end) = name.map(<[u8]>::len) else {
        return;
    };
    let mut at = 1;
    while at < end {
        let next = at + 1 + item[at] as usize;
        item[at - 1] = ITEM_SUFFIX;
        let new = items.insert(item_hash(key, &item[at - 1..=end]));
        if !new {
            return;
        }
        at = next;
    }
}

pub(crate) fn client_item(key: [u64; 2], client: IpAddr) -> u64 {
    match client {
        IpAddr::V4(ip) => {
            let [a, b, c, d] = ip.octets();
            item_hash(key, &[ITEM_CLIENT, a, b, c, d])
        }
        IpAddr::V6(ip) => {
            let mut item = [ITEM_CLIENT; 17];
            item[1..].copy_from_slice(&ip.octets());
            item_hash(key, &item)
        }
    }
}

pub(crate) fn suffix_item(key: [u64; 2], wire: &[u8]) -> u64 {
    item_hash(key, &[&[ITEM_SUFFIX], wire].concat())
}

fn probes(hash: u64, bits: usize) -> impl Iterator<Item = usize> {
    let first = hash as u32;
    let step = (hash >> 32) as u32 | 1;
    (0..BLOOM_PROBES).map(move |i| first.wrapping_add(i.wrapping_mul(step)) as usize & (bits - 1))
}

fn build_bloom(items: &Items) -> Vec<u8> {
    let bytes = (items.len() * BLOOM_BITS_PER_ITEM)
        .div_ceil(8)
        .next_power_of_two();
    let mut bloom = vec![0u8; bytes];
    for &item in items {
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
    /// New with every file, so an index never passes for that of a rewritten data file.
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

struct Chunk<'a> {
    first_id: u64,
    count: u32,
    records: &'a [u8],
}

impl Chunk<'_> {
    fn header(&self, key: [u64; 2]) -> [u8; CHUNK_HEADER] {
        let mut header = [0u8; CHUNK_HEADER];
        header[..4].copy_from_slice(&(self.records.len() as u32).to_le_bytes());
        header[4..8].copy_from_slice(&self.count.to_le_bytes());
        header[8..16].copy_from_slice(&self.first_id.to_le_bytes());
        let sum = checksum(key, &[&header[..16], self.records]);
        header[16..].copy_from_slice(&sum.to_le_bytes());
        header
    }

    fn len(&self) -> usize {
        CHUNK_HEADER + self.records.len()
    }
}

fn chunk_at(key: [u64; 2], bytes: &[u8]) -> Option<Chunk<'_>> {
    let header = bytes.get(..CHUNK_HEADER)?;
    let len = u32_at(header, 0) as usize;
    if len > CHUNK_TARGET {
        return None;
    }
    let records = bytes.get(CHUNK_HEADER..CHUNK_HEADER + len)?;
    if checksum(key, &[&header[..16], records]) != u64_at(header, 16) {
        return None;
    }
    Some(Chunk {
        first_id: u64_at(header, 8),
        count: u32_at(header, 4),
        records,
    })
}

fn walk_chunks<'a>(
    key: [u64; 2],
    bytes: &'a [u8],
    mut each: impl FnMut(u64, RecordView<'a>),
) -> usize {
    let mut at = 0;
    while let Some(chunk) = chunk_at(key, &bytes[at..]) {
        for (index, frame) in frames(chunk.records).enumerate() {
            if let Some(record) = frame.view() {
                each(chunk.first_id + index as u64, record);
            }
        }
        at += chunk.len();
    }
    at
}

fn write_both(file: &mut File, head: &[u8], body: &[u8]) -> io::Result<()> {
    let mut parts = [IoSlice::new(head), IoSlice::new(body)];
    let mut left = &mut parts[..];
    while !left.is_empty() {
        match file.write_vectored(left) {
            Ok(0) => return Err(io::ErrorKind::WriteZero.into()),
            Ok(written) => IoSlice::advance_slices(&mut left, written),
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
            Err(error) => return Err(error),
        }
    }
    Ok(())
}

fn read_chunk(file: &mut impl Read, key: [u64; 2], buf: &mut Vec<u8>) -> io::Result<bool> {
    buf.clear();
    if file.by_ref().take(CHUNK_HEADER as u64).read_to_end(buf)? < CHUNK_HEADER {
        return Ok(false);
    }
    let len = u32_at(buf, 0) as usize;
    if len > CHUNK_TARGET {
        return Ok(false);
    }
    let read = file.by_ref().take(len as u64).read_to_end(buf)?;
    Ok(read == len && chunk_at(key, buf).is_some())
}

struct OpenBlock {
    offset: u64,
    len: u64,
    summary: Summary,
}

struct SegmentFiles {
    header: FileHeader,
    data_path: PathBuf,
    index_path: PathBuf,
    data: File,
    index: File,
    data_len: u64,
    index_len: u64,
    sealed: Vec<BlockMeta>,
    sealed_shared: Arc<[BlockMeta]>,
    open: Option<OpenBlock>,
    open_items: Items,
    unsynced: bool,
    masked: Option<AnonymizePrefixes>,
}

const NO_RECORDS: Option<AnonymizePrefixes> = Some(AnonymizePrefixes { v4: 0, v6: 0 });

fn segment_paths(dir: &Path, first_id: u64, suffix: &str) -> (PathBuf, PathBuf) {
    (
        dir.join(format!("{first_id:016x}.qlog{suffix}")),
        dir.join(format!("{first_id:016x}.qidx{suffix}")),
    )
}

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

fn segment_ids(dir: &Path) -> io::Result<Vec<u64>> {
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
    Ok(data_ids)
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
            open_items: Items::default(),
            unsynced: true,
            masked: NO_RECORDS,
        })
    }

    fn recover(
        data_path: PathBuf,
        index_path: PathBuf,
        first_id: u64,
        masked: Option<AnonymizePrefixes>,
    ) -> io::Result<Self> {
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
            open_items: Items::default(),
            unsynced: false,
            masked,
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

    fn note_chunk(&mut self, bytes: &[u8]) -> io::Result<()> {
        let chunk = chunk_at(self.header.key, bytes);
        let chunk = chunk.ok_or_else(|| invalid("query log chunk does not check out"))?;
        self.index_chunk(&chunk, |frame| frame.view())
    }

    fn index_chunk(
        &mut self,
        chunk: &Chunk<'_>,
        view: impl Fn(Frame<'_>) -> Option<RecordView<'_>>,
    ) -> io::Result<()> {
        let chunk_len = chunk.len() as u64;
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
        });
        for (index, frame) in frames(chunk.records).enumerate() {
            let record = view(frame);
            let id = chunk.first_id + index as u64;
            open.summary.add(id, frame.ts_us(), record.as_ref());
            if let Some(record) = &record {
                add_items(key, record, &mut self.open_items);
            }
        }
        open.len += chunk_len;
        self.data_len += chunk_len;
        // The chunk is in the data file either way, so it is indexed before this reports.
        ended?;
        if open.len >= BLOCK_TARGET {
            self.seal()?;
        }
        Ok(())
    }

    fn next_chunk<'a>(&self, first_id: u64, records: &'a [u8]) -> Chunk<'a> {
        let size = |frame: Frame<'_>| frame.bytes().len();
        let first = frames(records).next().map_or(0, size);
        let open = self.open.as_ref().map_or(0, |open| open.len as usize);
        let whole = BLOCK_TARGET as usize - CHUNK_HEADER;
        let left = whole.saturating_sub(open);
        let room = if first <= left {
            left
        } else {
            whole.max(first)
        };
        let (mut bytes, mut count) = (0, 0);
        for size in frames(records).map(size) {
            if bytes + size > room {
                break;
            }
            bytes += size;
            count += 1;
        }
        Chunk {
            first_id,
            count,
            records: &records[..bytes],
        }
    }

    fn write_chunk(
        &mut self,
        chunk: &Chunk<'_>,
        view: impl Fn(Frame<'_>) -> Option<RecordView<'_>>,
    ) -> io::Result<()> {
        let header = chunk.header(self.header.key);
        write_both(&mut self.data, &header, chunk.records)?;
        self.unsynced = true;
        self.index_chunk(chunk, view)
    }

    /// The data may reach the disk later; reads check every chunk.
    fn seal(&mut self) -> io::Result<()> {
        let Some(open) = self.open.as_ref() else {
            return Ok(());
        };
        let bloom = build_bloom(&self.open_items);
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
        self.index.write_all(&entry)?;
        self.open_items.clear();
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
            masked: self.masked,
        }
    }
}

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
        if entry[..4] != ENTRY_MAGIC {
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

struct Unreadable {
    first_id: u64,
    bytes: u64,
    /// Stands in for its records' times.
    modified_us: u64,
    masked: Option<AnonymizePrefixes>,
}

impl Unreadable {
    fn at(
        dir: &Path,
        first_id: u64,
        data: &fs::Metadata,
        masked: Option<AnonymizePrefixes>,
    ) -> Self {
        let (_, index) = segment_paths(dir, first_id, "");
        let modified_us = data
            .modified()
            .ok()
            .and_then(|time| time.duration_since(std::time::UNIX_EPOCH).ok())
            .map_or(0, |since| {
                u64::try_from(since.as_micros()).unwrap_or(u64::MAX)
            });
        Unreadable {
            first_id,
            bytes: data.len() + fs::metadata(index).map_or(0, |index| index.len()),
            modified_us,
            masked,
        }
    }

    fn remove(&self, dir: &Path) -> io::Result<()> {
        let (data, index) = segment_paths(dir, self.first_id, "");
        remove_if_present(&data)?;
        remove_if_present(&index)
    }
}

pub(crate) struct Store {
    dir: PathBuf,
    limits: Limits,
    closed: Vec<Arc<SegmentMeta>>,
    /// First ids of closed segments that may not be on disk yet.
    unsynced: Vec<u64>,
    /// Older than every segment opened since, in order.
    unreadable: Vec<Unreadable>,
    current: Option<SegmentFiles>,
    catalog: Arc<SnapshotCell<Catalog>>,
    next_id: u64,
    masked: Option<AnonymizePrefixes>,
    mask_due: Option<(AnonymizePrefixes, u64)>,
    /// Last, so it is released after the files close.
    _lock: FileLock,
}

#[derive(Debug)]
pub(crate) struct Unsaved {
    pub(crate) records: u64,
    pub(crate) error: io::Error,
}

impl Store {
    pub(crate) fn open(dir: &Path, limits: Limits) -> io::Result<(Self, Vec<String>)> {
        onetdns_core::fs::create_dir_private(dir)?;
        let lock = FileLock::try_new(&dir.join(LOCK_FILE))?.ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::ResourceBusy,
                "another process is using the query log directory",
            )
        })?;
        let data_ids = segment_ids(dir)?;
        let masked = read_masked(&dir.join(MASKED_FILE));
        let mut problems = Vec::new();
        let mut closed = Vec::new();
        let mut unreadable = Vec::new();
        let mut current = None;
        let count = data_ids.len();
        let newest_name = data_ids.last().copied().unwrap_or(0);
        for (position, first_id) in data_ids.into_iter().enumerate() {
            let newest = position + 1 == count;
            let (data, index) = segment_paths(dir, first_id, "");
            // One with no more than a header holds no record.
            let metadata = fs::metadata(&data)?;
            let holds_none = metadata.len() <= FILE_HEADER;
            let recovered = if holds_none && !newest {
                Err(invalid("no records"))
            } else {
                SegmentFiles::recover(data.clone(), index.clone(), first_id, masked)
            };
            match recovered {
                Ok(mut files) if newest => {
                    files.sync()?;
                    current = Some(files);
                }
                Ok(mut files) => {
                    files.seal()?;
                    files.sync()?;
                    closed.push(Arc::new(files.meta()));
                }
                Err(_) if holds_none => {
                    remove_if_present(&data)?;
                    remove_if_present(&index)?;
                }
                Err(error) if newest => {
                    let newest = format!("cannot read the newest segment {}", data.display());
                    return Err(io::Error::new(error.kind(), format!("{newest}: {error}")));
                }
                Err(error) => {
                    unreadable.push(Unreadable::at(dir, first_id, &metadata, masked));
                    problems.push(format!("{}: {error}", data.display()));
                }
            }
        }
        // The newest names where the ids go on.
        let next_id = current
            .as_ref()
            .map(|files: &SegmentFiles| files.meta().end_id())
            .or_else(|| {
                closed
                    .last()
                    .map(|segment: &Arc<SegmentMeta>| segment.end_id())
            })
            .unwrap_or(0)
            .max(newest_name);
        let store = Self {
            dir: dir.to_path_buf(),
            limits,
            closed,
            unsynced: Vec::new(),
            unreadable,
            current,
            catalog: Catalog::cell(),
            next_id,
            masked,
            mask_due: None,
            _lock: lock,
        };
        store.publish();
        Ok((store, problems))
    }

    pub(crate) fn catalog(&self) -> &Arc<SnapshotCell<Catalog>> {
        &self.catalog
    }

    fn holds_records(&self) -> bool {
        !self.closed.is_empty()
            || !self.unreadable.is_empty()
            || self
                .current
                .as_ref()
                .is_some_and(|files| files.data_len > FILE_HEADER)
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

    pub(crate) fn next_id(&self) -> u64 {
        self.next_id
    }

    pub(crate) fn limits(&self) -> Limits {
        self.limits
    }

    pub(crate) fn set_limits(&mut self, limits: Limits) {
        self.limits = limits;
    }

    pub(crate) fn append(
        &mut self,
        first_id: u64,
        records: &[u8],
        masked: Option<AnonymizePrefixes>,
        now_us: u64,
    ) -> Result<(), Unsaved> {
        let unsaved = |records: &[u8], error| Unsaved {
            records: frames(records).count() as u64,
            error,
        };
        if first_id < self.next_id {
            let error = io::Error::new(io::ErrorKind::InvalidInput, "query log ids must grow");
            return Err(unsaved(records, error));
        }
        // The marker first, so that it never claims more than the files hold.
        let marker = if self.holds_records() {
            weakest(self.masked, masked)
        } else {
            masked
        };
        self.set_masked(marker)
            .map_err(|error| unsaved(records, error))?;
        self.next_id = first_id;
        let mut left = records;
        let mut result = Ok(());
        while Frame::parse(left).is_some() && result.is_ok() {
            let (written, saved) = self.write_next(left, masked, now_us);
            left = &left[written..];
            result = saved.map_err(|error| unsaved(left, error));
        }
        if let Err(unsaved) = &result {
            self.next_id += unsaved.records;
        }
        self.publish();
        result
    }

    fn write_next(
        &mut self,
        records: &[u8],
        masked: Option<AnonymizePrefixes>,
        now_us: u64,
    ) -> (usize, io::Result<()>) {
        let full = |files: &SegmentFiles| self.limits.fills(files, now_us);
        if self.current.as_ref().is_some_and(full) {
            // A closed segment that failed to sync is synced again, and reported, by each sync.
            let _ = self.rotate();
        }
        if self.current.is_none() {
            let (data, index) = segment_paths(&self.dir, self.next_id, "");
            match SegmentFiles::create(data, index, self.next_id, now_us, None) {
                Ok(files) => self.current = Some(files),
                Err(error) => return (0, Err(error)),
            }
        }
        let files = self
            .current
            .as_mut()
            .expect("the current segment was just opened");
        files.masked = weakest(files.masked, masked);
        let chunk = files.next_chunk(self.next_id, records);
        let before = files.data_len;
        let saved = files.write_chunk(&chunk, |frame| Some(frame.known()));
        let mut written = 0;
        if files.data_len > before {
            self.next_id += u64::from(chunk.count);
            written = chunk.records.len();
        }
        if saved.is_err() {
            // Appending after a torn chunk would hide what follows from the next recovery.
            let _ = self.close_current();
        }
        (written, saved)
    }

    fn rotate(&mut self) -> io::Result<()> {
        if self
            .current
            .as_ref()
            .is_none_or(|files| files.data_len <= FILE_HEADER)
        {
            return Ok(());
        }
        self.close_current()
    }

    fn close_current(&mut self) -> io::Result<()> {
        let Some(mut files) = self.current.take() else {
            return Ok(());
        };
        let result = files.seal().and_then(|()| files.sync());
        if result.is_err() {
            self.unsynced.push(files.header.first_id);
        }
        self.closed.push(Arc::new(files.meta()));
        result
    }

    pub(crate) fn tick(&mut self, now_us: u64) -> io::Result<()> {
        let mut result = self.sync();
        let limits = self.limits;
        // An open segment heavier than a lowered limit closes too, so that it can go.
        if self.current.as_ref().is_some_and(|files| {
            let meta = files.meta();
            meta.expired(limits, now_us) || meta.bytes() > limits.max_bytes
        }) {
            result = result.and(self.rotate());
        }
        result.and(self.trim(now_us))
    }

    fn trim(&mut self, now_us: u64) -> io::Result<()> {
        let limits = self.limits;
        let closed = self.closed.iter().map(|segment| segment.bytes());
        let unreadable = self.unreadable.iter().map(|segment| segment.bytes);
        let mut total = closed.chain(unreadable).sum::<u64>()
            + self
                .current
                .as_ref()
                .map_or(0, |files| files.data_len + files.index_len);
        let dir = &self.dir;
        let mut failed = None;
        self.unreadable.retain(|segment| {
            if failed.is_some() || !limits.expired(segment.modified_us, now_us) {
                return true;
            }
            match segment.remove(dir) {
                Ok(()) => {
                    total -= segment.bytes;
                    false
                }
                Err(error) => {
                    failed = Some(error);
                    true
                }
            }
        });
        if let Some(error) = failed {
            return Err(error);
        }
        let newest = self
            .closed
            .len()
            .saturating_sub(usize::from(self.current.is_none()));
        let (mut closed, mut lost) = (0, 0);
        let result = loop {
            let segment = self.closed.get(closed);
            let older = self.unreadable.get(lost).filter(|unreadable| {
                total > limits.max_bytes
                    && segment.is_none_or(|segment| unreadable.first_id < segment.first_id)
            });
            let removed = match (older, segment) {
                (Some(unreadable), _) => unreadable.remove(dir).map(|()| {
                    lost += 1;
                    unreadable.bytes
                }),
                (None, Some(segment)) => {
                    // The newest stays though empty: a restart numbers on from its name.
                    let empty = segment.is_empty() && closed < newest;
                    if total <= limits.max_bytes && !segment.expired(limits, now_us) && !empty {
                        break Ok(());
                    }
                    remove_segment(segment).map(|()| {
                        closed += 1;
                        segment.bytes()
                    })
                }
                (None, None) => break Ok(()),
            };
            match removed {
                Ok(bytes) => total -= bytes,
                Err(error) => break Err(error),
            }
        };
        self.unreadable.drain(..lost);
        if closed > 0 {
            self.closed.drain(..closed);
            self.publish();
        }
        result
    }

    pub(crate) fn sync(&mut self) -> io::Result<()> {
        let mut failed = None;
        let closed = &self.closed;
        self.unsynced.retain(|first_id| {
            let Ok(at) = closed.binary_search_by_key(first_id, |segment| segment.first_id) else {
                return false;
            };
            let Err(error) = sync_files(&closed[at]) else {
                return false;
            };
            failed.get_or_insert(error);
            true
        });
        let current = self.current.as_mut().map_or(Ok(()), SegmentFiles::sync);
        failed.map_or(current, Err)
    }

    pub(crate) fn clear(&mut self, next_id: u64, now_us: u64) -> io::Result<()> {
        self.next_id = self.next_id.max(next_id);
        let next_id = self.next_id;
        let marked = self
            .current
            .as_ref()
            .is_some_and(|files| files.data_len <= FILE_HEADER && files.header.first_id == next_id);
        if !marked {
            let (data, index) = segment_paths(&self.dir, next_id, "");
            let mut empty = SegmentFiles::create(data, index, next_id, now_us, None)?;
            // Until it is on disk, the segments it stands in for stay.
            if let Err(error) = empty.sync() {
                let leftover = empty.meta();
                drop(empty);
                // Left behind, it would keep a segment of the same name from being made.
                let _ = remove_segment(&leftover);
                return Err(error);
            }
            if let Some(files) = self.current.replace(empty) {
                self.closed.push(Arc::new(files.meta()));
            }
        }
        let mut failed = None;
        let dir = &self.dir;
        self.unreadable.retain(|segment| {
            let Err(error) = segment.remove(dir) else {
                return false;
            };
            failed.get_or_insert(error);
            true
        });
        let segments = std::mem::take(&mut self.closed);
        for (position, segment) in segments.iter().enumerate() {
            if let Err(error) = remove_segment(segment) {
                self.closed.extend(segments[position..].iter().cloned());
                failed.get_or_insert(error);
                break;
            }
        }
        self.publish();
        failed.map_or(Ok(()), Err)
    }

    pub(crate) fn mask_clients(&mut self, prefixes: AnonymizePrefixes) -> io::Result<()> {
        if !self.holds_records() {
            self.mask_due = None;
            return self.set_masked(Some(prefixes));
        }
        if self.masked.is_some_and(|masked| covers(masked, prefixes)) {
            self.mask_due = None;
            return Ok(());
        }
        // Records logged from here on are masked as they come.
        let rotated = self.rotate();
        self.mask_due = Some((prefixes, self.next_id));
        rotated.and(self.finish_mask())
    }

    pub(crate) fn finish_mask(&mut self) -> io::Result<()> {
        let Some((prefixes, below)) = self.mask_due else {
            return Ok(());
        };
        let mut failed = None;
        for position in 0..self.closed.len() {
            let segment = &self.closed[position];
            if segment.first_id >= below {
                break;
            }
            if segment
                .masked
                .is_some_and(|masked| covers(masked, prefixes))
            {
                continue;
            }
            match rewrite_masked(&self.dir, segment, prefixes) {
                Ok(rewritten) => {
                    self.closed[position] = Arc::new(rewritten);
                    self.publish();
                }
                Err(error) => {
                    failed.get_or_insert(error);
                }
            }
        }
        let dir = &self.dir;
        self.unreadable.retain(|segment| {
            if segment.masked.is_some_and(|masked| covers(masked, prefixes)) {
                return true;
            }
            if let Err(error) = segment.remove(dir) {
                failed.get_or_insert(error);
                return true;
            }
            let path = segment_paths(dir, segment.first_id, "").0;
            onetdns_core::warn!(event = "querylog.unreadable_removed", path = %path.display(), "Deleted an unreadable query log segment that could not be masked");
            false
        });
        if let Some(error) = failed {
            return Err(error);
        }
        self.mask_due = None;
        let segments = self.closed.iter().map(|segment| segment.masked);
        let current = self.current.as_ref().map(|files| files.masked);
        let marker = segments.chain(current).fold(Some(prefixes), weakest);
        self.set_masked(marker)
    }

    pub(crate) fn publish(&self) {
        let mut segments = self.closed.clone();
        if let Some(files) = &self.current {
            segments.push(Arc::new(files.meta()));
        }
        self.catalog.store(Arc::new(Catalog { segments }));
    }
}

fn covers(masked: AnonymizePrefixes, prefixes: AnonymizePrefixes) -> bool {
    masked.v4 <= prefixes.v4 && masked.v6 <= prefixes.v6
}

fn weakest(
    a: Option<AnonymizePrefixes>,
    b: Option<AnonymizePrefixes>,
) -> Option<AnonymizePrefixes> {
    let (a, b) = (a?, b?);
    Some(AnonymizePrefixes {
        v4: a.v4.max(b.v4),
        v6: a.v6.max(b.v6),
    })
}

fn read_masked(path: &Path) -> Option<AnonymizePrefixes> {
    let text = fs::read_to_string(path).ok()?;
    let mut parts = text.split_ascii_whitespace();
    let v4 = parts.next()?.parse().ok()?;
    let v6 = parts.next()?.parse().ok()?;
    (parts.next().is_none() && v4 <= 32 && v6 <= 128).then_some(AnonymizePrefixes { v4, v6 })
}

/// Removed again if the write fails, or every retry on a full disk would leave one.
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

/// Through new handles: a sync covers what any handle wrote.
fn sync_files(segment: &SegmentMeta) -> io::Result<()> {
    for path in [&segment.data, &segment.index] {
        OpenOptions::new().write(true).open(path)?.sync_data()?;
    }
    Ok(())
}

/// The data file first, so no data is ever left without a way to find it.
fn remove_segment(segment: &SegmentMeta) -> io::Result<()> {
    remove_if_present(&segment.data)?;
    remove_if_present(&segment.index)
}

/// Ids and chunks stay as they were, for the searches running meanwhile.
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
        let (header, records) = chunk.split_at_mut(CHUNK_HEADER);
        mask_records(records, prefixes);
        let masked = Chunk {
            first_id: u64_at(header, 8),
            count: u32_at(header, 4),
            records,
        };
        files.write_chunk(&masked, |frame| frame.view())?;
    }
    files.seal()?;
    files.sync()?;
    files.masked = Some(prefixes);
    let mut rewritten = files.meta();
    // Windows does not replace a file this process still holds open.
    drop((files, source));
    onetdns_core::fs::replace_file(&data_tmp, &segment.data)?;
    onetdns_core::fs::replace_file(&index_tmp, &segment.index)?;
    rewritten.data = segment.data.clone();
    rewritten.index = segment.index.clone();
    Ok(rewritten)
}

#[cfg(test)]
#[path = "../../tests/unit/querylog/store.rs"]
mod tests;
