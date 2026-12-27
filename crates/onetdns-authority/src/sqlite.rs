//! Reads zones from an SQLite file by parsing the file format directly, without linking libsqlite:
//! find the table's root page in the schema table and walk the B-tree. A WAL file, when present,
//! takes precedence with its latest commit. The reader takes no lock and writes nothing; `try_read`
//! tells whether a writer was at work meanwhile.
//!
//! The file is not written by this server: every offset is bounds-checked, and trees whose pages
//! form a cycle must not trap the reader.

mod columns;

use std::io::{ErrorKind, Read};
use std::path::{Path, PathBuf};
use std::time::Duration;

use onetdns_core::fs::FileStamp;

use crate::budget::{SourceZones, SOURCE_BYTES, SOURCE_ZONES};
use crate::source::{read_file_if_any, read_file_limited, HeldZones, ZoneSource};
use crate::ZoneStore;
use columns::stored_columns;

/// SQLite's own BTCURSOR_MAX_DEPTH: SQLite declares a tree with more levels corrupt.
const MAX_BTREE_LEVELS: usize = 20;
/// A read that a writer got in the way of is tried this often; after that the old zones stay.
const ATTEMPTS: usize = 3;
/// Between two tries. A commit syncs a disk a few times, each of which takes one tens of
/// milliseconds at most.
const RETRY_PAUSE: Duration = Duration::from_millis(100);
const WAL_HEADER: usize = 32;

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
    main: Vec<u8>,
    /// Empty when there is none.
    wal: Vec<u8>,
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
        // The two share one source budget.
        let main = read_file_limited(&self.path, SOURCE_BYTES as u64, "database")?;
        let left = (SOURCE_BYTES - main.len()) as u64;
        let wal = read_file_if_any(&wal_path, left, "SQLite WAL")?.unwrap_or_default();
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
        let mut read = SourceZones::default();
        for (origin, text) in read_table_wal(&snapshot.main, Some(&snapshot.wal), &self.table)? {
            let zone = self.held.read_row(&origin, &text)?;
            read.push(origin, zone)?;
        }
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

/// SQLite's five storage classes.
#[derive(Debug, Clone, PartialEq)]
enum Value {
    Null,
    Int(i64),
    Real(f64),
    Text(String),
    Blob(Vec<u8>),
}

impl Value {
    fn as_text(&self) -> Option<&str> {
        match self {
            Value::Text(s) => Some(s),
            _ => None,
        }
    }
    fn as_int(&self) -> Option<i64> {
        match self {
            Value::Int(i) => Some(*i),
            _ => None,
        }
    }
}

struct Db<'a> {
    data: &'a [u8],
    page_size: usize,

    /// Smaller than page_size by the reserved tail.
    usable: usize,

    /// Pages recovered from the WAL; they win over the main file.
    wal: std::collections::HashMap<u32, Vec<u8>>,
}

/// Without a WAL.
#[cfg(test)]
fn read_table(data: &[u8], table: &str) -> Result<Vec<(String, String)>, String> {
    read_table_wal(data, None, table)
}

/// Column order differs between files, so the CREATE statement is parsed to find origin and zone;
/// fixed positions would swap the values in databases made by other tools. A row without text in
/// one of them fails the read: leaving it out would make its zone seem to vanish.
fn read_table_wal(
    data: &[u8],
    wal: Option<&[u8]>,
    table: &str,
) -> Result<Vec<(String, String)>, String> {
    let db = Db::open(data, wal)?;

    let mut master_rows = Vec::new();
    db.walk_table(1, &mut master_rows)?;
    let mut rootpage = None;
    let mut create_sql = String::new();
    for row in &master_rows {
        let ty = row.first().and_then(Value::as_text).unwrap_or("");
        let name = row.get(1).and_then(Value::as_text).unwrap_or("");
        if ty == "table" && name.eq_ignore_ascii_case(table) {
            rootpage = row.get(3).and_then(Value::as_int);
            create_sql = row
                .get(4)
                .and_then(Value::as_text)
                .unwrap_or("")
                .to_string();
        }
    }
    let rootpage = rootpage.ok_or_else(|| format!("Table not found: {table}"))?;
    let rootpage = u32::try_from(rootpage)
        .ok()
        .filter(|page| *page > 0)
        .ok_or_else(|| format!("Invalid root page for {table}: {rootpage}"))?;

    let columns = stored_columns(&create_sql);
    let position = |column: &str| {
        columns
            .iter()
            .position(|name| name.eq_ignore_ascii_case(column))
            .ok_or_else(|| {
                format!("The rows of {table} hold no {column} column (schema: {create_sql})")
            })
    };
    let (origin, zone) = (position("origin")?, position("zone")?);

    let mut rows = Vec::new();
    db.walk_table(rootpage, &mut rows)?;
    rows.into_iter()
        .map(|mut row| {
            let origin = take_text(&mut row, origin)
                .ok_or_else(|| format!("A row of {table} has no text in its origin column"))?;
            let zone = take_text(&mut row, zone).ok_or_else(|| {
                format!("The row of {table} for '{origin}' has no text in its zone column")
            })?;
            Ok((origin, zone))
        })
        .collect()
}

fn take_text(row: &mut [Value], column: usize) -> Option<String> {
    match row.get_mut(column)? {
        Value::Text(text) => Some(std::mem::take(text)),
        _ => None,
    }
}

impl<'a> Db<'a> {
    /// Page size must be a power of two in range; reserved bytes larger than the page would make
    /// the usable space negative. Only UTF-8 encoding is accepted: reading another encoding as
    /// UTF-8 would silently corrupt zone names.
    fn open(data: &'a [u8], wal: Option<&[u8]>) -> Result<Db<'a>, String> {
        if data.len() < 100 || &data[..16] != b"SQLite format 3\0" {
            return Err("Invalid SQLite database header".to_string());
        }
        let raw = u16::from_be_bytes([data[16], data[17]]);
        let page_size = if raw == 1 { 65536 } else { raw as usize };
        if !(512..=65536).contains(&page_size) || !page_size.is_power_of_two() {
            return Err(format!("SQLite page size is out of range: {raw}"));
        }
        let reserved = data[20] as usize;
        if reserved >= page_size || data.len() < page_size {
            return Err(format!(
                "Invalid usable space in SQLite pages: page_size={page_size}, reserved={reserved}"
            ));
        }

        let enc = u32::from_be_bytes([data[56], data[57], data[58], data[59]]);
        if enc != 1 && enc != 0 {
            return Err(format!("This SQLite database's text encoding is not supported; use a UTF-8 database: {enc}"));
        }

        let wal_map = match wal {
            Some(w) if !w.is_empty() => parse_wal(w, page_size)?,
            _ => std::collections::HashMap::new(),
        };
        Ok(Db {
            data,
            page_size,
            usable: page_size - reserved,
            wal: wal_map,
        })
    }

    /// The WAL copy wins. Pages are numbered from 1; 0 is rejected explicitly.
    fn page(&self, n: u32) -> Result<&[u8], String> {
        if n == 0 {
            return Err("SQLite page number 0 is not allowed".to_string());
        }
        if let Some(p) = self.wal.get(&n) {
            if p.len() != self.page_size {
                return Err(format!("WAL page {n} size mismatch"));
            }
            return Ok(p.as_slice());
        }
        let index = usize::try_from(n - 1)
            .map_err(|_| format!("Could not convert SQLite page {n} to an internal index"))?;
        let start = index
            .checked_mul(self.page_size)
            .ok_or_else(|| format!("Page {n} offset calculation overflowed"))?;
        let end = start
            .checked_add(self.page_size)
            .ok_or_else(|| format!("Page {n} end offset calculation overflowed"))?;
        self.data
            .get(start..end)
            .ok_or_else(|| format!("The SQLite file has no page {n}"))
    }

    fn walk_table(&self, page_no: u32, out: &mut Vec<Vec<Value>>) -> Result<(), String> {
        let mut visited = std::collections::HashSet::new();
        self.walk_table_inner(page_no, out, &mut visited, 0)
    }

    /// Remembers visited pages to break cycles and caps depth beyond any real tree: a crafted file
    /// can list a page as its own child to recurse forever.
    fn walk_table_inner(
        &self,
        page_no: u32,
        out: &mut Vec<Vec<Value>>,
        visited: &mut std::collections::HashSet<u32>,
        depth: usize,
    ) -> Result<(), String> {
        if depth >= MAX_BTREE_LEVELS {
            return Err(format!(
                "SQLite B-tree has more than {MAX_BTREE_LEVELS} levels"
            ));
        }
        if !visited.insert(page_no) {
            return Err(format!(
                "SQLite B-tree refers to the same page more than once: {page_no}"
            ));
        }
        let result = (|| {
            let page = self.page(page_no)?;
            let usable = self.usable.min(page.len());
            let hdr = if page_no == 1 { 100 } else { 0 };
            let base_header = page
                .get(hdr..hdr + 8)
                .ok_or_else(|| format!("SQLite page {page_no} has no B-tree header"))?;
            let ptype = base_header[0];
            let ncells = u16::from_be_bytes([base_header[3], base_header[4]]) as usize;
            let header_len = match ptype {
                0x0D => 8,
                0x05 => 12,
                t => {
                    return Err(format!(
                        "SQLite page {page_no} is not a table B-tree page: type={t:#x}"
                    ))
                }
            };
            let cells_at = hdr.checked_add(header_len).ok_or_else(|| {
                format!("Could not compute the start of the cell pointer array on SQLite page {page_no}")
            })?;
            let ptr_bytes = ncells.checked_mul(2).ok_or_else(|| {
                format!(
                    "Could not compute the size of the cell pointer array on SQLite page {page_no}"
                )
            })?;
            let ptr_end = cells_at.checked_add(ptr_bytes).ok_or_else(|| {
                format!(
                    "Could not compute the end of the cell pointer array on SQLite page {page_no}"
                )
            })?;
            if ptr_end > usable {
                return Err(format!(
                    "The cell pointer array on SQLite page {page_no} is outside the page: cells={ncells}, usable_bytes={usable}"
                ));
            }

            for i in 0..ncells {
                let at = cells_at + i * 2;
                let pointer = page
                    .get(at..at + 2)
                    .ok_or_else(|| format!("SQLite page {page_no} has no pointer for cell {i}"))?;
                let off = u16::from_be_bytes([pointer[0], pointer[1]]) as usize;
                if off < ptr_end || off >= usable {
                    return Err(format!(
                        "Invalid offset of cell {i} on SQLite page {page_no}: offset={off}, valid_range={ptr_end}..{usable}"
                    ));
                }
                match ptype {
                    0x0D => {
                        if out.len() >= SOURCE_ZONES {
                            return Err(format!(
                                "SQLite table has more rows than allowed ({SOURCE_ZONES})"
                            ));
                        }
                        let payload = self.leaf_cell_payload(page, off, visited)?;
                        out.push(parse_record(&payload)?);
                    }
                    0x05 => {
                        let child_bytes = page.get(off..off + 4).ok_or_else(|| {
                            format!("SQLite interior page {page_no} has no child page pointer")
                        })?;
                        let child = u32::from_be_bytes(child_bytes.try_into().map_err(|_| {
                            format!("Malformed child page pointer on SQLite page {page_no}")
                        })?);
                        self.walk_table_inner(child, out, visited, depth + 1)?;
                    }
                    _ => unreachable!(),
                }
            }

            if ptype == 0x05 {
                let right_bytes = page.get(hdr + 8..hdr + 12).ok_or_else(|| {
                    format!("SQLite interior page {page_no} has no rightmost child pointer")
                })?;
                let right = u32::from_be_bytes(right_bytes.try_into().map_err(|_| {
                    format!("Malformed rightmost child pointer on SQLite page {page_no}")
                })?);
                self.walk_table_inner(right, out, visited, depth + 1)?;
            }
            Ok(())
        })();

        result
    }

    /// Follows the overflow chain for long payloads. How much stays in the cell is SQLite's own
    /// formula; following it exactly is what lets files from other implementations read. Every
    /// intermediate step checks for overflow.
    ///
    /// Overflow pages join the walk's visited pages: in a valid file every page has one owner, so a
    /// chain that cycles or that two cells share is refused, and the walk reads no page twice. A
    /// collected length that differs from the recorded one is an error; passing a short payload on
    /// would make the record parser read garbage.
    fn leaf_cell_payload(
        &self,
        page: &[u8],
        off: usize,
        visited: &mut std::collections::HashSet<u32>,
    ) -> Result<Vec<u8>, String> {
        let mut pos = off;
        let payload_len = usize::try_from(read_varint(page, &mut pos)?)
            .map_err(|_| "SQLite cell payload length is too large for this system".to_string())?;
        let _rowid = read_varint(page, &mut pos)?;

        let u = self.usable.min(page.len());
        if u < 480 || off >= u {
            return Err("SQLite cell starts outside the usable area of the page".to_string());
        }
        let x = u
            .checked_sub(35)
            .ok_or("SQLite usable page area is too small for data")?;
        if payload_len <= x {
            let end = pos
                .checked_add(payload_len)
                .ok_or_else(|| "Cell payload end offset calculation overflowed".to_string())?;
            return page
                .get(pos..end)
                .map(|s| s.to_vec())
                .ok_or_else(|| "SQLite cell data is outside the page".to_string());
        }

        let m = u
            .checked_sub(12)
            .and_then(|value| value.checked_mul(32))
            .map(|value| value / 255)
            .and_then(|value| value.checked_sub(23))
            .ok_or("Could not compute the local payload size of a SQLite cell")?;
        let remainder = u
            .checked_sub(4)
            .ok_or("SQLite page size is too small to compute overflow data")?;
        let k = if payload_len >= m {
            m.checked_add((payload_len - m) % remainder)
                .ok_or("Could not compute the local payload length of a SQLite cell")?
        } else {
            payload_len
        };
        let inline = if k <= x { k } else { m };
        let inline_end = pos
            .checked_add(inline)
            .ok_or_else(|| "Cell inline end offset calculation overflowed".to_string())?;
        let mut out = page
            .get(pos..inline_end)
            .map(|s| s.to_vec())
            .ok_or_else(|| "SQLite local cell data is outside the page".to_string())?;
        let op = pos
            .checked_add(inline)
            .ok_or("Could not compute the location of the SQLite overflow page pointer")?;
        let next_bytes = page
            .get(
                op..op
                    .checked_add(4)
                    .ok_or("Could not compute the end of the SQLite overflow page pointer")?,
            )
            .ok_or("The SQLite overflow page pointer is missing")?;
        let mut next = u32::from_be_bytes(
            next_bytes
                .try_into()
                .map_err(|_| "Malformed SQLite overflow page pointer")?,
        );
        while next != 0 && out.len() < payload_len {
            if !visited.insert(next) {
                return Err(format!(
                    "SQLite overflow chain refers to the same page more than once: {next}"
                ));
            }
            let opage = self.page(next)?;
            let header = opage
                .get(..4)
                .ok_or("SQLite overflow page has no next page pointer")?;
            next = u32::from_be_bytes(
                header
                    .try_into()
                    .map_err(|_| "Malformed next page pointer on a SQLite overflow page")?,
            );
            let want = (payload_len - out.len()).min(u - 4);
            let chunk = opage
                .get(
                    4..4usize
                        .checked_add(want)
                        .ok_or("Could not compute the end of SQLite overflow data")?,
                )
                .ok_or("SQLite overflow data is outside the page")?;
            out.extend_from_slice(chunk);
        }
        if out.len() != payload_len {
            return Err(
                "SQLite overflow pages hold less data than the recorded length".to_string(),
            );
        }
        Ok(out)
    }
}

/// Picks the committed pages from the WAL. Frame checksums form a chain, so the first mismatch
/// stops it, as does a frame with a different salt, which belongs to an earlier generation. Only
/// frames up to the last commit mark count; later ones are uncommitted.
///
/// A malformed WAL or one with a different page size yields an empty map: not an error, but a
/// decision to ignore the WAL and use the main file.
fn parse_wal(
    wal: &[u8],
    db_page_size: usize,
) -> Result<std::collections::HashMap<u32, Vec<u8>>, String> {
    use std::collections::HashMap;
    if wal.len() < 32 {
        return Ok(HashMap::new());
    }
    let magic = u32::from_be_bytes([wal[0], wal[1], wal[2], wal[3]]);

    let big_endian = match magic {
        0x377f_0682 => false,
        0x377f_0683 => true,
        _ => return Ok(HashMap::new()),
    };
    let page_size = u32::from_be_bytes([wal[8], wal[9], wal[10], wal[11]]) as usize;
    if page_size != db_page_size {
        return Ok(HashMap::new());
    }
    let salt = &wal[16..24];

    let (mut s0, mut s1) = wal_checksum(0, 0, &wal[0..24], big_endian);
    let hdr_c1 = u32::from_be_bytes([wal[24], wal[25], wal[26], wal[27]]);
    let hdr_c2 = u32::from_be_bytes([wal[28], wal[29], wal[30], wal[31]]);
    if (s0, s1) != (hdr_c1, hdr_c2) {
        return Ok(HashMap::new());
    }

    let frame_size = 24 + page_size;
    let mut frames: Vec<(u32, usize)> = Vec::new();
    let mut commit_upto: Option<usize> = None;
    let mut pos = 32;
    while pos + frame_size <= wal.len() {
        let fh = &wal[pos..pos + 24];
        let page_no = u32::from_be_bytes([fh[0], fh[1], fh[2], fh[3]]);
        let commit = u32::from_be_bytes([fh[4], fh[5], fh[6], fh[7]]);

        if &fh[8..16] != salt {
            break;
        }
        let page_data = &wal[pos + 24..pos + frame_size];
        let (n0, n1) = wal_checksum(s0, s1, &fh[0..8], big_endian);
        let (n0, n1) = wal_checksum(n0, n1, page_data, big_endian);
        let fc1 = u32::from_be_bytes([fh[16], fh[17], fh[18], fh[19]]);
        let fc2 = u32::from_be_bytes([fh[20], fh[21], fh[22], fh[23]]);
        if (n0, n1) != (fc1, fc2) {
            break;
        }
        s0 = n0;
        s1 = n1;
        frames.push((page_no, pos + 24));
        if commit != 0 {
            commit_upto = Some(frames.len() - 1);
        }
        pos += frame_size;
    }

    let mut map = HashMap::new();
    if let Some(upto) = commit_upto {
        for &(page_no, off) in &frames[..=upto] {
            map.insert(page_no, wal[off..off + page_size].to_vec());
        }
    }
    Ok(map)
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

/// The header lists each column's serial type, then the body follows. Reading past the header while
/// reading serial types is rejected; otherwise body bytes would be read as types.
fn parse_record(payload: &[u8]) -> Result<Vec<Value>, String> {
    let mut pos = 0usize;
    let hdr_len = usize::try_from(read_varint(payload, &mut pos)?)
        .map_err(|_| "SQLite record header length is too large for this system".to_string())?;
    if hdr_len < pos || hdr_len > payload.len() {
        return Err(format!(
            "Invalid SQLite record header range: header_bytes={hdr_len}, parsed_bytes={pos}, record_bytes={}",
            payload.len()
        ));
    }
    let mut serials = Vec::new();
    while pos < hdr_len {
        serials.push(read_varint(payload, &mut pos)?);
        if pos > hdr_len {
            return Err("SQLite record serial types extend past the header".to_string());
        }
    }
    let mut body = hdr_len;
    let mut out = Vec::with_capacity(serials.len());
    for st in serials {
        let (v, n) = decode_value(payload, body, st)?;
        out.push(v);
        body = body.checked_add(n).ok_or_else(|| {
            "Could not compute where to read the next value in the SQLite record body".to_string()
        })?;
    }
    Ok(out)
}

/// Integers take 1, 2, 3, 4, 6, or 8 bytes, sign-extended from the top bit. Types 8 and 9 take no
/// body and mean 0 and 1. Odd types from 13 are text and even ones from 12 are blobs, with the
/// length in the type number. Returns the value and the body bytes consumed.
fn decode_value(buf: &[u8], at: usize, serial: u64) -> Result<(Value, usize), String> {
    let slice = |len: usize, label: &str| -> Result<&[u8], String> {
        let end = at
            .checked_add(len)
            .ok_or_else(|| format!("Could not compute the end of the {label} data"))?;
        buf.get(at..end)
            .ok_or_else(|| format!("{label} data extends past the record"))
    };
    let int_be = |n: usize| -> Result<i64, String> {
        let s = slice(n, "record integer body")?;
        let mut v: i64 = if s.first().is_some_and(|byte| byte & 0x80 != 0) {
            -1
        } else {
            0
        };
        for &b in s {
            v = (v << 8) | b as i64;
        }
        Ok(v)
    };
    Ok(match serial {
        0 => (Value::Null, 0),
        1 => (Value::Int(int_be(1)?), 1),
        2 => (Value::Int(int_be(2)?), 2),
        3 => (Value::Int(int_be(3)?), 3),
        4 => (Value::Int(int_be(4)?), 4),
        5 => (Value::Int(int_be(6)?), 6),
        6 => (Value::Int(int_be(8)?), 8),
        7 => {
            let s = slice(8, "real")?;
            let bytes: [u8; 8] = s
                .try_into()
                .map_err(|_| "Real value byte length mismatch".to_string())?;
            (Value::Real(f64::from_be_bytes(bytes)), 8)
        }
        8 => (Value::Int(0), 0),
        9 => (Value::Int(1), 0),
        n if n >= 13 && n % 2 == 1 => {
            let len = usize::try_from((n - 13) / 2)
                .map_err(|_| "SQLite text length is too large for this system".to_string())?;
            let s = slice(len, "text")?;
            (
                Value::Text(
                    String::from_utf8(s.to_vec()).map_err(|_| "SQLite text is not valid UTF-8")?,
                ),
                len,
            )
        }
        n if n >= 12 => {
            let len = usize::try_from((n - 12) / 2)
                .map_err(|_| "SQLite blob length is too large for this system".to_string())?;
            let s = slice(len, "blob")?;
            (Value::Blob(s.to_vec()), len)
        }
        n => return Err(format!("Unsupported SQLite serial type: {n}")),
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

/// Builds minimal SQLite images by hand to pin format handling and rejection. Files from real
/// sqlite3 would test the parser only narrowly; hand-built ones can carry crafted shapes such as
/// out-of-bounds pointers and cycles.
#[cfg(test)]
mod tests;
