//! Searching the store, newest first, skipping blocks by their summaries and bloom filters.

use std::fs::File;
use std::io::{self, Read, Seek, SeekFrom};
use std::path::Path;

use super::{bloom_has, walk_chunks, BlockMeta, Catalog};
use crate::querylog::record::RecordView;
use crate::querylog::LogQuery;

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
