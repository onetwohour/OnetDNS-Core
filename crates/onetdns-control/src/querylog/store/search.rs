use std::fs::File;
use std::io::{self, Read, Seek, SeekFrom};
use std::path::Path;
use std::time::Instant;

use super::{bloom_has, walk_chunks, Catalog};
use crate::querylog::record::RecordView;
use crate::querylog::LogQuery;

#[derive(Debug, Default, PartialEq, Eq)]
pub(crate) struct Scan {
    pub(crate) next_before: Option<u64>,
    pub(crate) unreadable: u32,
}

pub(crate) fn search(
    catalog: &Catalog,
    query: &LogQuery,
    until: Option<Instant>,
    mut take: impl FnMut(u64, &RecordView<'_>) -> bool,
) -> Scan {
    let mut scan = Scan::default();
    let before = query.before.unwrap_or(u64::MAX);
    let mut looked = false;
    let mut text = String::new();
    let (mut bloom, mut data) = (Vec::new(), Vec::new());
    for segment in catalog.segments.iter().rev() {
        if segment.first_id >= before {
            continue;
        }
        let items = query.bloom_items(segment.key);
        let mut index_file = Opened::new(&segment.index);
        let mut data_file = Opened::new(&segment.data);
        for block in segment.blocks().rev() {
            let summary = &block.summary;
            if summary.count == 0 || summary.first_id >= before || !query.may_match(summary) {
                continue;
            }
            if looked && until.is_some_and(|until| Instant::now() >= until) {
                scan.next_before = Some(summary.end_id.min(before));
                return scan;
            }
            looked = true;
            if !items.is_empty() && block.bloom_len > 0 {
                let len = u64::from(block.bloom_len);
                match index_file.read(block.bloom_at, len, &mut bloom) {
                    Ok(()) if !items.iter().all(|item| bloom_has(&bloom, *item)) => continue,
                    Ok(()) => {}
                    // A filter that could not be read cannot rule the block out.
                    Err(_) => scan.unreadable += 1,
                }
            }
            if data_file.read(block.offset, block.len, &mut data).is_err() {
                scan.unreadable += 1;
                continue;
            }
            let mut found = Vec::new();
            let good = walk_chunks(segment.key, &data, |id, record| {
                if id < before && query.matches(&record, &mut text) {
                    found.push((id, record));
                }
            });
            if good != data.len() {
                scan.unreadable += 1;
            }
            for (id, record) in found.iter().rev() {
                if !take(*id, record) {
                    scan.next_before = Some(*id);
                    return scan;
                }
            }
        }
    }
    scan
}

struct Opened<'p> {
    path: &'p Path,
    file: Option<File>,
}

impl<'p> Opened<'p> {
    fn new(path: &'p Path) -> Self {
        Self { path, file: None }
    }

    fn read(&mut self, at: u64, len: u64, out: &mut Vec<u8>) -> io::Result<()> {
        let file = match &mut self.file {
            Some(file) => file,
            None => self.file.insert(File::open(self.path)?),
        };
        file.seek(SeekFrom::Start(at))?;
        out.clear();
        file.take(len).read_to_end(out)?;
        Ok(())
    }
}
