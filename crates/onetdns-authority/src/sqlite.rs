//! Reads zones from an SQLite file by parsing the file format directly, without linking libsqlite:
//! find the table's root page in the schema table and walk the B-tree. A WAL file, when present,
//! takes precedence with its latest commit. The reader takes no lock and writes nothing; `try_read`
//! tells whether a writer was at work meanwhile.
//!
//! The file is not written by this server: every offset is bounds-checked, and trees whose pages
//! form a cycle must not trap the reader.

mod columns;

use std::collections::{BTreeMap, HashMap};
use std::io::{ErrorKind, Read};
use std::path::{Path, PathBuf};
use std::time::Duration;

use onetdns_core::fs::FileStamp;
use onetdns_core::memory::{map_entry_bytes, Paid, Share};

use crate::budget::{no_room, pay, share};
use crate::source::{read_zone_file, HeldZones, ZoneSource};
use crate::ZoneStore;
use columns::stored_columns;

/// SQLite's own BTCURSOR_MAX_DEPTH: SQLite declares a tree with more levels corrupt.
const MAX_BTREE_LEVELS: usize = 20;
/// The smallest usable page SQLite makes.
const MIN_USABLE: usize = 480;
/// A read that a writer got in the way of is tried this often; after that the old zones stay.
const ATTEMPTS: usize = 3;
/// Between two tries. A commit syncs a disk a few times, each of which takes one tens of
/// milliseconds at most.
const RETRY_PAUSE: Duration = Duration::from_millis(100);
const WAL_HEADER: usize = 32;
const WAL_FRAME_HEADER: usize = 24;

/// Reads the origin and zone columns.
pub struct SqliteZoneSource {
    path: PathBuf,
    table: String,
    /// The main file and the WAL as they stood before the last read that succeeded.
    stamps: Option<[FileStamp; 2]>,
    held: HeldZones<String>,
}

/// A database as one commit left it.
struct Snapshot {
    main: Paid<Vec<u8>>,
    /// Empty when there is none.
    wal: Paid<Vec<u8>>,
}

impl SqliteZoneSource {
    pub fn new(path: impl Into<PathBuf>) -> Self {
        Self::with_table(path, "zones")
    }

    pub fn with_table(path: impl Into<PathBuf>, table: impl Into<String>) -> Self {
        SqliteZoneSource {
            path: path.into(),
            table: table.into(),
            stamps: None,
            held: HeldZones::default(),
        }
    }

    /// A file SQLite keeps next to the main one.
    fn beside(&self, suffix: &str) -> PathBuf {
        let mut path = self.path.clone().into_os_string();
        path.push(suffix);
        path.into()
    }

    fn read(&self) -> Result<Snapshot, String> {
        for attempt in 0..ATTEMPTS {
            if attempt > 0 {
                std::thread::sleep(RETRY_PAUSE);
            }
            if let Some(snapshot) = self.try_read(|| ())? {
                return Ok(snapshot);
            }
        }
        Err("The database was being written during every read, or a program that stopped in the middle of a write left its rollback journal; opening the database with SQLite once rolls that write back".into())
    }

    /// Both files, or None when a write may have been under way. A commit writes the main file only
    /// under a rollback journal, or in WAL mode when a checkpoint copies the WAL into it, after
    /// which the WAL may start over with another header. So the two belong together when no journal
    /// was open and neither the main file nor the header changed since they were read. `meanwhile`
    /// runs before that is checked.
    fn try_read(&self, meanwhile: impl FnOnce()) -> Result<Option<Snapshot>, String> {
        let wal_path = self.beside("-wal");
        let main = read_zone_file(&self.path)?
            .ok_or_else(|| format!("{}: there is no such file", self.path.display()))?;
        let wal = read_zone_file(&wal_path)?.unwrap_or_else(|| Paid::new(Vec::new(), share()));
        meanwhile();
        let wal_start = &wal[..wal.len().min(WAL_HEADER)];
        let undisturbed = !self.has_open_journal()?
            && file_start(&wal_path, WAL_HEADER).map_err(of_file(&wal_path))? == wal_start
            && holds(&self.path, &main).map_err(of_file(&self.path))?;
        Ok(undisturbed.then_some(Snapshot { main, wal }))
    }

    /// Whether a transaction is writing the main file, or stopped while it was. SQLite fills in the
    /// start of the journal before it writes the main file, and clears it or the file to commit.
    fn has_open_journal(&self) -> Result<bool, String> {
        let journal = self.beside("-journal");
        let start = file_start(&journal, 1).map_err(of_file(&journal))?;
        Ok(start.iter().any(|&byte| byte != 0))
    }
}

impl ZoneSource for SqliteZoneSource {
    fn poll(&mut self) -> Result<Option<ZoneStore>, String> {
        let stamp = |path: &Path| FileStamp::of(path).map_err(of_file(path));
        // Often only the WAL changes.
        let stamps = [stamp(&self.path)?, stamp(&self.beside("-wal"))?];
        let unchanged = self.stamps.as_ref().is_some_and(|earlier| {
            let mut pairs = stamps.iter().zip(earlier);
            pairs.all(|(now, earlier)| now.unchanged_since(earlier))
        });
        if unchanged {
            return Ok(None);
        }
        let snapshot = self.read()?;
        let mut read = BTreeMap::new();
        read_table(
            &snapshot.main,
            &snapshot.wal,
            &self.table,
            |origin, text| self.held.read_row(&mut read, origin, text),
        )?;
        self.stamps = Some(stamps);
        let source = self.describe();
        Ok(self.held.replace_rows(&source, read))
    }

    fn describe(&self) -> String {
        format!("sqlite({}, table={})", self.path.display(), self.table)
    }
}

/// Names the file an error is about.
fn of_file(path: &Path) -> impl FnOnce(std::io::Error) -> String + '_ {
    move |error| format!("{}: {error}", path.display())
}

/// The first `len` bytes of the file at `path`, or all it has; empty when there is no file.
fn file_start(path: &Path, len: usize) -> std::io::Result<Vec<u8>> {
    let mut start = Vec::with_capacity(len);
    match std::fs::File::open(path) {
        Ok(file) => {
            file.take(len as u64).read_to_end(&mut start)?;
        }
        Err(error) if error.kind() == ErrorKind::NotFound => {}
        Err(error) => return Err(error),
    }
    Ok(start)
}

/// Whether the file at `path` is exactly `bytes`.
fn holds(path: &Path, bytes: &[u8]) -> std::io::Result<bool> {
    let mut file = std::fs::File::open(path)?;
    let mut chunk = vec![0; 64 * 1024];
    let mut rest = bytes;
    loop {
        let read = file.read(&mut chunk)?;
        match rest.strip_prefix(&chunk[..read]) {
            Some([]) if read == 0 => return Ok(true),
            Some(after) if read > 0 => rest = after,
            _ => return Ok(false),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq)]
enum Value<'p> {
    Text(&'p str),
    Int(i64),
    Other,
}

struct Db<'a> {
    main: &'a [u8],
    page_size: usize,
    /// Smaller than page_size by the reserved tail.
    usable: usize,
    wal: &'a [u8],
    committed: HashMap<u32, usize>,
}

fn read_table(
    main: &[u8],
    wal: &[u8],
    table: &str,
    mut each: impl FnMut(&str, &str) -> Result<(), String>,
) -> Result<(), String> {
    let share = share();
    let db = Db::open(main, wal, &share)?;

    let mut found = None;
    db.walk_table(1, &share, &mut |row| {
        let [kind, name, root, sql] = columns(row, [0, 1, 3, 4])?;
        let named = matches!(name, Value::Text(name) if name.eq_ignore_ascii_case(table));
        if let (Value::Text("table"), true, Value::Int(root)) = (kind, named, root) {
            let sql = match sql {
                Value::Text(sql) => sql,
                _ => "",
            };
            let stored = stored_columns(sql);
            let position = |column: &str| {
                let mut names = stored.iter();
                names
                    .position(|name| name.eq_ignore_ascii_case(column))
                    .ok_or_else(|| {
                        format!("The rows of {table} hold no {column} column (schema: {sql})")
                    })
            };
            found = Some((root, [position("origin")?, position("zone")?]));
        }
        Ok(())
    })?;
    let (root, wanted) = found.ok_or_else(|| format!("Table not found: {table}"))?;
    let root = u32::try_from(root)
        .ok()
        .filter(|page| *page > 0)
        .ok_or_else(|| format!("Invalid root page for {table}: {root}"))?;

    db.walk_table(root, &share, &mut |row| {
        let [origin, zone] = columns(row, wanted)?;
        let Value::Text(origin) = origin else {
            return Err(format!("A row of {table} has no text in its origin column"));
        };
        let Value::Text(zone) = zone else {
            return Err(format!(
                "The row of {table} for '{origin}' has no text in its zone column"
            ));
        };
        each(origin, zone)
    })
}

impl<'a> Db<'a> {
    fn open(main: &'a [u8], wal: &'a [u8], share: &Share) -> Result<Db<'a>, String> {
        let Some(header) = main
            .first_chunk::<100>()
            .filter(|header| header.starts_with(b"SQLite format 3\0"))
        else {
            return Err("Invalid SQLite database header".to_string());
        };
        let raw = u16::from_be_bytes([header[16], header[17]]);
        let page_size = if raw == 1 { 65536 } else { usize::from(raw) };
        if !(512..=65536).contains(&page_size) || !page_size.is_power_of_two() {
            return Err(format!("SQLite page size is out of range: {raw}"));
        }
        let reserved = usize::from(header[20]);
        let usable = page_size - reserved;
        if usable < MIN_USABLE || main.len() < page_size {
            return Err(format!(
                "Invalid usable space in SQLite pages: page_size={page_size}, reserved={reserved}"
            ));
        }
        let encoding = u32::from_be_bytes([header[56], header[57], header[58], header[59]]);
        if encoding > 1 {
            return Err(format!("This SQLite database's text encoding is not supported; use a UTF-8 database: {encoding}"));
        }
        Ok(Db {
            main,
            page_size,
            usable,
            wal,
            committed: committed_pages(wal, page_size, share)?,
        })
    }

    fn page(&self, n: u32) -> Result<&'a [u8], String> {
        let (file, start) = match self.committed.get(&n) {
            Some(&start) => (self.wal, Some(start)),
            None => {
                let index = n
                    .checked_sub(1)
                    .and_then(|index| usize::try_from(index).ok());
                (
                    self.main,
                    index.and_then(|index| index.checked_mul(self.page_size)),
                )
            }
        };
        start
            .and_then(|start| file.get(start..)?.get(..self.page_size))
            .map(|page| &page[..self.usable])
            .ok_or_else(|| format!("The SQLite file has no page {n}"))
    }

    fn walk_table(
        &self,
        root: u32,
        share: &Share,
        each: &mut dyn FnMut(&[u8]) -> Result<(), String>,
    ) -> Result<(), String> {
        let mut walk = Walk {
            db: self,
            unread: self.main.len() / self.page_size + self.committed.len(),
            spilled: Vec::new(),
            share,
        };
        let walked = walk.page(root, 0, each);
        share.resize(walk.spilled.capacity(), 0);
        walked
    }
}

struct Walk<'a> {
    db: &'a Db<'a>,
    unread: usize,
    spilled: Vec<u8>,
    share: &'a Share,
}

impl<'a> Walk<'a> {
    fn read(&mut self, n: u32) -> Result<&'a [u8], String> {
        self.unread = self.unread.checked_sub(1).ok_or_else(|| {
            format!("SQLite B-tree refers to the same page more than once, such as {n}")
        })?;
        self.db.page(n)
    }

    fn page(
        &mut self,
        n: u32,
        depth: usize,
        each: &mut dyn FnMut(&[u8]) -> Result<(), String>,
    ) -> Result<(), String> {
        if depth >= MAX_BTREE_LEVELS {
            return Err(format!(
                "SQLite B-tree has more than {MAX_BTREE_LEVELS} levels"
            ));
        }
        let page = self.read(n)?;
        let header = if n == 1 { 100 } else { 0 };
        let (leaf, cells_at) = match page[header] {
            0x0D => (true, header + 8),
            0x05 => (false, header + 12),
            kind => {
                return Err(format!(
                    "SQLite page {n} is not a table B-tree page: type={kind:#x}"
                ))
            }
        };
        let cells = usize::from(u16::from_be_bytes([page[header + 3], page[header + 4]]));
        let cells_end = cells_at + 2 * cells;
        let pointers = page.get(cells_at..cells_end).ok_or_else(|| {
            format!(
                "The cell pointer array on SQLite page {n} is outside the page: cells={cells}, usable_bytes={}",
                page.len()
            )
        })?;
        for (cell, pointer) in pointers.as_chunks().0.iter().enumerate() {
            let at = usize::from(u16::from_be_bytes(*pointer));
            if at < cells_end || at >= page.len() {
                return Err(format!(
                    "Invalid offset of cell {cell} on SQLite page {n}: offset={at}, valid_range={cells_end}..{}",
                    page.len()
                ));
            }
            if leaf {
                each(self.record(page, at)?)?;
            } else {
                self.child(n, &page[at..], depth, each)?;
            }
        }
        if !leaf {
            self.child(n, &page[header + 8..], depth, each)?;
        }
        Ok(())
    }

    fn child(
        &mut self,
        parent: u32,
        pointer: &[u8],
        depth: usize,
        each: &mut dyn FnMut(&[u8]) -> Result<(), String>,
    ) -> Result<(), String> {
        let child = pointer
            .first_chunk()
            .ok_or_else(|| format!("SQLite interior page {parent} has no child page pointer"))?;
        self.page(u32::from_be_bytes(*child), depth + 1, each)
    }

    /// How much stays in the cell is SQLite's own formula.
    fn record(&mut self, page: &'a [u8], at: usize) -> Result<&[u8], String> {
        let outside = || "SQLite cell data is outside the page".to_string();
        let mut start = at;
        let len = usize::try_from(read_varint(page, &mut start)?)
            .map_err(|_| "SQLite cell payload length is too large for this system".to_string())?;
        let _rowid = read_varint(page, &mut start)?;
        let cell = &page[start..];

        let most = page.len() - 35;
        if len <= most {
            return cell.get(..len).ok_or_else(outside);
        }
        let spill = page.len() - 4;
        let least = (page.len() - 12) * 32 / 255 - 23;
        let local = least + (len - least) % spill;
        let local = if local <= most { local } else { least };
        let (first, rest) = cell.split_at_checked(local).ok_or_else(outside)?;
        let mut next = u32::from_be_bytes(*rest.first_chunk().ok_or_else(outside)?);

        let short = || "SQLite overflow pages hold less data than the recorded length".to_string();
        if (len - local).div_ceil(spill) > self.unread {
            return Err(short());
        }
        self.spilled.clear();
        if !self.share.reserve(&mut self.spilled, len, usize::MAX) {
            return Err(no_room());
        }
        self.spilled.extend_from_slice(first);
        while self.spilled.len() < len {
            if next == 0 {
                return Err(short());
            }
            let (head, data) = self.read(next)?.split_first_chunk().ok_or_else(outside)?;
            next = u32::from_be_bytes(*head);
            let more = data.len().min(len - self.spilled.len());
            self.spilled.extend_from_slice(&data[..more]);
        }
        Ok(&self.spilled)
    }
}

/// Frame checksums form a chain; frames past the last commit mark are uncommitted.
fn committed_pages(
    wal: &[u8],
    page_size: usize,
    share: &Share,
) -> Result<HashMap<u32, usize>, String> {
    let mut pages = HashMap::new();
    let Some((header, frames)) = wal.split_first_chunk::<WAL_HEADER>() else {
        return Ok(pages);
    };
    let word = |bytes: &[u8], at: usize| {
        u32::from_be_bytes([bytes[at], bytes[at + 1], bytes[at + 2], bytes[at + 3]])
    };
    let big_endian = match word(header, 0) {
        0x377f_0682 => false,
        0x377f_0683 => true,
        _ => return Ok(pages),
    };
    let mut sum = wal_checksum(0, 0, &header[..24], big_endian);
    if word(header, 8) as usize != page_size || sum != (word(header, 24), word(header, 28)) {
        return Ok(pages);
    }

    let frame_size = WAL_FRAME_HEADER + page_size;
    let mut committed = 0;
    for (frame, count) in frames.chunks_exact(frame_size).zip(1..) {
        let (head, page) = frame.split_at(WAL_FRAME_HEADER);
        sum = wal_checksum(sum.0, sum.1, &head[..8], big_endian);
        sum = wal_checksum(sum.0, sum.1, page, big_endian);
        if head[8..16] != header[16..24] || sum != (word(head, 16), word(head, 20)) {
            break;
        }
        if word(head, 4) != 0 {
            committed = count;
        }
    }
    pay(share, committed * map_entry_bytes::<(u32, usize)>())?;
    for (index, frame) in frames.chunks_exact(frame_size).take(committed).enumerate() {
        let start = WAL_HEADER + index * frame_size + WAL_FRAME_HEADER;
        pages.insert(word(frame, 0), start);
    }
    Ok(pages)
}

/// Continues from the previous frame's value. `big_endian` comes from the header magic and depends
/// on the machine that wrote the file.
fn wal_checksum(mut s0: u32, mut s1: u32, data: &[u8], big_endian: bool) -> (u32, u32) {
    let rd = |b: &[u8]| -> u32 {
        let a = [b[0], b[1], b[2], b[3]];
        if big_endian {
            u32::from_be_bytes(a)
        } else {
            u32::from_le_bytes(a)
        }
    };
    let mut i = 0;
    while i + 8 <= data.len() {
        let w0 = rd(&data[i..i + 4]);
        let w1 = rd(&data[i + 4..i + 8]);
        s0 = s0.wrapping_add(w0).wrapping_add(s1);
        s1 = s1.wrapping_add(w1).wrapping_add(s0);
        i += 8;
    }
    (s0, s1)
}

fn columns<const N: usize>(record: &[u8], wanted: [usize; N]) -> Result<[Value<'_>; N], String> {
    let mut pos = 0;
    let header_len = read_varint(record, &mut pos)?;
    let (header, mut body) = usize::try_from(header_len)
        .ok()
        .and_then(|len| record.split_at_checked(len))
        .ok_or_else(|| {
            format!(
                "Invalid SQLite record header range: header_bytes={header_len}, record_bytes={}",
                record.len()
            )
        })?;
    let mut values = [Value::Other; N];
    let mut column = 0;
    while pos < header.len() {
        let serial = read_varint(header, &mut pos)?;
        let (value, rest) = value_len(serial)
            .and_then(|len| body.split_at_checked(len))
            .ok_or_else(|| format!("SQLite record holds no value of serial type {serial}"))?;
        body = rest;
        if let Some(at) = wanted.iter().position(|&wanted| wanted == column) {
            values[at] = decode_value(serial, value)?;
        }
        column += 1;
    }
    Ok(values)
}

fn value_len(serial: u64) -> Option<usize> {
    match serial {
        0 | 8 | 9 => Some(0),
        1..=4 => Some(serial as usize),
        5 => Some(6),
        6 | 7 => Some(8),
        10 | 11 => None,
        _ => usize::try_from((serial - 12) / 2).ok(),
    }
}

fn decode_value(serial: u64, body: &[u8]) -> Result<Value<'_>, String> {
    Ok(match serial {
        1..=6 => {
            let sign = if body.first().is_some_and(|byte| byte & 0x80 != 0) {
                -1
            } else {
                0
            };
            Value::Int(
                body.iter()
                    .fold(sign, |v, &byte| (v << 8) | i64::from(byte)),
            )
        }
        8 => Value::Int(0),
        9 => Value::Int(1),
        13.. if serial % 2 == 1 => {
            let text = std::str::from_utf8(body);
            Value::Text(text.map_err(|_| "SQLite text is not valid UTF-8")?)
        }
        _ => Value::Other,
    })
}

/// Up to 9 bytes: 7 bits from each of the first 8 and all 8 bits of the ninth. Advances `pos` past
/// what it read.
fn read_varint(buf: &[u8], pos: &mut usize) -> Result<u64, String> {
    let mut v: u64 = 0;
    for i in 0..9 {
        let b = *buf.get(*pos).ok_or("SQLite varint data ended early")?;
        *pos += 1;
        if i == 8 {
            v = (v << 8) | b as u64;
            return Ok(v);
        }
        v = (v << 7) | (b & 0x7f) as u64;
        if b & 0x80 == 0 {
            return Ok(v);
        }
    }
    Ok(v)
}

#[cfg(test)]
#[path = "../tests/unit/sqlite.rs"]
mod tests;
