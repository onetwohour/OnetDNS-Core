//! Builds minimal SQLite images by hand to pin format handling and rejection. Files from real
//! sqlite3 would test the parser only narrowly; hand-built ones can carry crafted shapes such as
//! out-of-bounds pointers and cycles.

use super::*;
use onetdns_core::test_scratch::ScratchDir;

type Rows = Vec<(String, String)>;

fn read_with_wal(main: &[u8], wal: &[u8], table: &str) -> Result<Rows, String> {
    let mut rows = Vec::new();
    super::read_table(main, wal, table, |origin, zone| {
        rows.push((origin.to_string(), zone.to_string()));
        Ok(())
    })?;
    Ok(rows)
}

/// Without a WAL.
fn read_table(main: &[u8], table: &str) -> Result<Rows, String> {
    read_with_wal(main, &[], table)
}

const PAGE: usize = 512;

/// Counterpart of read_varint.
fn put_varint(out: &mut Vec<u8>, mut v: u64) {
    let mut bytes = Vec::new();
    loop {
        bytes.push((v & 0x7f) as u8);
        v >>= 7;
        if v == 0 {
            break;
        }
    }
    bytes.reverse();
    let n = bytes.len();
    for (i, b) in bytes.iter().enumerate() {
        out.push(if i + 1 < n { b | 0x80 } else { *b });
    }
}

/// The header length field counts itself, so it is recomputed when its width grows.
fn record(values: &[Value]) -> Vec<u8> {
    let mut serials = Vec::new();
    let mut body = Vec::new();
    for v in values {
        match v {
            Value::Text(s) => {
                serials.push(13 + 2 * s.len() as u64);
                body.extend_from_slice(s.as_bytes());
            }
            Value::Int(i) if (0..=127).contains(i) => {
                serials.push(1);
                body.push(*i as u8);
            }
            _ => panic!("테스트용 기록기가 지원하지 않는 값"),
        }
    }

    let mut hdr = Vec::new();
    for s in &serials {
        put_varint(&mut hdr, *s);
    }
    let mut hl = hdr.len() + 1;
    let mut hl_v = Vec::new();
    put_varint(&mut hl_v, hl as u64);
    if hl_v.len() > 1 {
        hl = hdr.len() + hl_v.len();
        hl_v.clear();
        put_varint(&mut hl_v, hl as u64);
    }
    let mut out = hl_v;
    out.extend_from_slice(&hdr);
    out.extend_from_slice(&body);
    out
}

/// Spills long payloads into an overflow chain. Cells grow from the end of the page and the
/// pointer array from the front, matching what the parser expects. `first_page` starts after
/// the 100-byte file header.
fn leaf_page(
    records: &[(u64, Vec<u8>)],
    next_overflow_page: &mut u32,
    overflows: &mut Vec<Vec<u8>>,
    first_page: bool,
) -> Vec<u8> {
    let hdr_at = if first_page { 100 } else { 0 };
    let mut page = vec![0u8; PAGE];
    let u = PAGE;
    let x = u - 35;
    let mut cells: Vec<Vec<u8>> = Vec::new();
    for (rowid, payload) in records {
        let mut cell = Vec::new();
        put_varint(&mut cell, payload.len() as u64);
        put_varint(&mut cell, *rowid);
        if payload.len() <= x {
            cell.extend_from_slice(payload);
        } else {
            let m = (u - 12) * 32 / 255 - 23;
            let k = m + (payload.len() - m) % (u - 4);
            let inline = if k <= x { k } else { m };
            cell.extend_from_slice(&payload[..inline]);

            let mut rest = &payload[inline..];
            cell.extend_from_slice(&next_overflow_page.to_be_bytes());
            while !rest.is_empty() {
                let take = rest.len().min(u - 4);
                let mut op = vec![0u8; PAGE];
                let next = if take < rest.len() {
                    *next_overflow_page + 1
                } else {
                    0
                };
                op[..4].copy_from_slice(&next.to_be_bytes());
                op[4..4 + take].copy_from_slice(&rest[..take]);
                overflows.push(op);
                *next_overflow_page += 1;
                rest = &rest[take..];
            }
        }
        cells.push(cell);
    }

    let mut content_end = PAGE;
    let mut ptrs = Vec::new();
    for cell in &cells {
        content_end -= cell.len();
        page[content_end..content_end + cell.len()].copy_from_slice(cell);
        ptrs.push(content_end as u16);
    }
    page[hdr_at] = 0x0D;
    page[hdr_at + 3..hdr_at + 5].copy_from_slice(&(cells.len() as u16).to_be_bytes());
    page[hdr_at + 5..hdr_at + 7].copy_from_slice(&(content_end as u16).to_be_bytes());
    let cells_at = hdr_at + 8;
    for (i, p) in ptrs.iter().enumerate() {
        page[cells_at + i * 2..cells_at + i * 2 + 2].copy_from_slice(&p.to_be_bytes());
    }
    page
}

/// The last child goes in the header, not a cell.
fn interior_page(children: &[(u32, u64)], rightmost: u32) -> Vec<u8> {
    let mut page = vec![0u8; PAGE];
    let mut content_end = PAGE;
    let mut ptrs = Vec::new();
    for (child, key) in children {
        let mut cell = Vec::new();
        cell.extend_from_slice(&child.to_be_bytes());
        put_varint(&mut cell, *key);
        content_end -= cell.len();
        page[content_end..content_end + cell.len()].copy_from_slice(&cell);
        ptrs.push(content_end as u16);
    }
    page[0] = 0x05;
    page[3..5].copy_from_slice(&(children.len() as u16).to_be_bytes());
    page[5..7].copy_from_slice(&(content_end as u16).to_be_bytes());
    page[8..12].copy_from_slice(&rightmost.to_be_bytes());
    let cells_at = 12;
    for (i, p) in ptrs.iter().enumerate() {
        page[cells_at + i * 2..cells_at + i * 2 + 2].copy_from_slice(&p.to_be_bytes());
    }
    page
}

/// A schema table row; the parser finds the root page and column names here.
fn master_record(table: &str, rootpage: i64, sql: &str) -> Vec<u8> {
    record(&[
        Value::Text("table"),
        Value::Text(table),
        Value::Text(table),
        Value::Int(rootpage),
        Value::Text(sql),
    ])
}

fn file_header(npages: u32) -> Vec<u8> {
    let mut h = vec![0u8; 100];
    h[..16].copy_from_slice(b"SQLite format 3\0");
    h[16..18].copy_from_slice(&(PAGE as u16).to_be_bytes());
    h[18] = 1;
    h[19] = 1;
    h[21] = 64;
    h[22] = 32;
    h[23] = 32;
    h[28..32].copy_from_slice(&npages.to_be_bytes());
    h[56..60].copy_from_slice(&1u32.to_be_bytes());
    h
}

/// Length grows with the host count, to push values onto overflow pages.
fn zone_text(origin: &str, extra_hosts: usize) -> String {
    let mut t = format!(
        "$ORIGIN {origin}.\n$TTL 300\n@ IN SOA ns1 admin 7 300 60 86400 60\n@ IN NS ns1\nns1 IN A 10.0.0.1\n"
    );
    for i in 0..extra_hosts {
        t.push_str(&format!("host-{i:04} IN A 10.9.{}.{}\n", i / 256, i % 256));
    }
    t
}

fn build_db(pages: Vec<Vec<u8>>) -> Vec<u8> {
    let mut data = Vec::with_capacity(pages.len() * PAGE);
    for (i, mut p) in pages.into_iter().enumerate() {
        assert_eq!(p.len(), PAGE);
        if i == 0 {
            p[..100].copy_from_slice(&file_header(1));
        }
        data.extend_from_slice(&p);
    }
    data
}

#[test]
fn reads_simple_zones_table() {
    let dir = ScratchDir::new();
    let sql = "CREATE TABLE zones (origin TEXT, zone TEXT)";
    let mut ovf = 3u32;
    let mut ovf_pages = Vec::new();
    let p1 = leaf_page(
        &[(1, master_record("zones", 2, sql))],
        &mut ovf,
        &mut ovf_pages,
        true,
    );
    let za = zone_text("alpha.db", 0);
    let zb = zone_text("beta.db", 0);
    let p2 = leaf_page(
        &[
            (1, record(&[Value::Text("alpha.db"), Value::Text(&za)])),
            (2, record(&[Value::Text("beta.db"), Value::Text(&zb)])),
        ],
        &mut ovf,
        &mut ovf_pages,
        false,
    );
    assert!(ovf_pages.is_empty(), "소형 행은 인라인");
    let data = build_db(vec![p1, p2]);

    let rows = read_table(&data, "zones").expect("읽기");
    assert_eq!(rows.len(), 2);
    assert_eq!(rows[0].0, "alpha.db");

    let tmp = dir.join("sql.db");
    std::fs::write(&tmp, &data).unwrap();
    let mut src = SqliteZoneSource::new(&tmp);
    let store = src.poll().expect("로드").unwrap();
    assert_eq!(store.len(), 2);
    assert!(store
        .zones()
        .any(|z| z.origin().to_ascii_lower() == "alpha.db"));
    assert!(
        src.poll().expect("로드").is_none(),
        "같은 행을 다시 읽은 영역을 바뀐 것으로 봤다"
    );
}

/// A database of one row, which the leaf on page 2 holds.
fn one_row_db(sql: &str, row: &[Value]) -> Vec<u8> {
    let mut ovf = 3u32;
    let mut overflow = Vec::new();
    let schema = leaf_page(
        &[(1, master_record("zones", 2, sql))],
        &mut ovf,
        &mut overflow,
        true,
    );
    let leaf = leaf_page(&[(1, record(row))], &mut ovf, &mut overflow, false);
    build_db([vec![schema, leaf], overflow].concat())
}

fn one_zone_db(origin: &str) -> Vec<u8> {
    one_row_db(
        "CREATE TABLE zones (origin TEXT, zone TEXT)",
        &[Value::Text(origin), Value::Text(&zone_text(origin, 0))],
    )
}

fn origins(store: &ZoneStore) -> Vec<String> {
    store
        .zones()
        .map(|zone| zone.origin().to_ascii_lower())
        .collect()
}

#[test]
/// A row left out would make its zone seem to have been deleted.
fn a_row_without_the_text_of_its_zone_fails_the_read() {
    let zone = zone_text("a.db", 0);
    let (text, name) = (Value::Text(&zone), Value::Text("a.db"));
    let priced = "CREATE TABLE zones (origin TEXT, price DECIMAL(10,2), zone TEXT)";
    let rows = read_table(&one_row_db(priced, &[name, Value::Int(1), text]), "zones").unwrap();
    assert_eq!(rows, [("a.db".to_string(), zone_text("a.db", 0))]);

    let plain = "CREATE TABLE zones (origin TEXT, zone TEXT)";
    for row in [&[name, Value::Int(1)][..], &[name], &[Value::Int(1), text]] {
        let error = read_table(&one_row_db(plain, row), "zones").unwrap_err();
        assert!(error.contains("has no text"), "{error}");
    }
}

#[test]
fn a_poll_reads_again_what_changed_in_either_file() {
    let dir = ScratchDir::new();
    let path = dir.join("zones.db");
    let wal_path = dir.join("zones.db-wal");
    let mut source = SqliteZoneSource::new(&path);
    assert!(source.poll().is_err(), "없는 파일을 읽었다고 했습니다");

    std::fs::write(&path, one_zone_db("base.db")).unwrap();
    assert_eq!(origins(&source.poll().unwrap().unwrap()), ["base.db"]);
    assert!(source.poll().unwrap().is_none());

    let leaf = leaf_for("wal.db", &zone_text("wal.db", 0));
    std::fs::write(&wal_path, build_wal(1, 2, &[(2, true, leaf)])).unwrap();
    assert_eq!(origins(&source.poll().unwrap().unwrap()), ["wal.db"]);

    std::fs::write(&path, "not a database").unwrap();
    assert!(source.poll().is_err());
    std::fs::remove_file(&wal_path).unwrap();
    std::fs::write(&path, one_zone_db("wal.db")).unwrap();
    assert!(
        source.poll().unwrap().is_none(),
        "체크포인트로 본체에 옮긴 같은 영역을 바뀐 것으로 봤습니다"
    );
}

#[test]
/// The main file read before a checkpoint and the WAL read after it lack what the WAL held, and a
/// WAL that started over may still end in pages of its previous run.
fn a_read_that_a_writer_got_in_the_way_of_is_not_taken() {
    let dir = ScratchDir::new();
    let path = dir.join("zones.db");
    let wal_path = dir.join("zones.db-wal");
    let source = SqliteZoneSource::new(&path);
    let wal = |salt: u32, origin: &str| {
        build_wal(
            salt,
            salt,
            &[(2, true, leaf_for(origin, &zone_text(origin, 0)))],
        )
    };
    let read_during = |change: &dyn Fn()| source.try_read(change).unwrap();

    std::fs::write(&path, one_zone_db("base.db")).unwrap();
    let untouched = read_during(&|| ()).expect("아무도 쓰지 않는 파일을 읽지 못했습니다");
    assert_eq!(*untouched.main, one_zone_db("base.db"));
    assert!(untouched.wal.is_empty());

    for (what, change) in [
        (
            "체크포인트가 본체를 고쳤는데",
            &(|| std::fs::write(&path, one_zone_db("next.db")).unwrap()) as &dyn Fn(),
        ),
        ("WAL 이 생겼는데", &|| {
            std::fs::write(&wal_path, wal(1, "next.db")).unwrap()
        }),
        ("WAL 이 새로 시작했는데", &|| {
            std::fs::write(&wal_path, wal(2, "next.db")).unwrap()
        }),
        ("WAL 이 사라졌는데", &|| {
            std::fs::remove_file(&wal_path).unwrap()
        }),
    ] {
        assert!(read_during(change).is_none(), "{what} 읽은 것을 썼습니다");
        assert!(read_during(&|| ()).is_some(), "{what} 다시 읽지 못했습니다");
    }
}

#[test]
/// The main file can hold part of a transaction while its rollback journal is open. A journal kept
/// for the next transaction starts with zeros.
fn a_database_with_an_open_journal_is_not_read() {
    let dir = ScratchDir::new();
    let path = dir.join("zones.db");
    let journal = dir.join("zones.db-journal");
    std::fs::write(&path, one_zone_db("base.db")).unwrap();
    let mut source = SqliteZoneSource::new(&path);

    std::fs::write(&journal, [0xd9, 0xd5, 0x05, 0xf9]).unwrap();
    let error = source.poll().err().expect("쓰는 중인 파일을 읽었습니다");
    assert!(error.contains("rollback journal"), "{error}");
    for idle in [&[0u8; 28][..], &[]] {
        std::fs::write(&journal, idle).unwrap();
        assert!(source.try_read(|| ()).unwrap().is_some());
    }
    assert!(source.poll().unwrap().is_some());
}

#[test]
fn reads_large_zone_via_overflow_chain() {
    let big = zone_text("big.db", 400);
    assert!(big.len() > 4 * PAGE, "overflow 보장");
    let data = one_row_db(
        "CREATE TABLE zones (origin TEXT, zone TEXT)",
        &[Value::Text("big.db"), Value::Text(&big)],
    );

    let rows = read_table(&data, "zones").expect("overflow 포함 읽기");
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].1, big, "overflow 체인을 건너 전체 텍스트 복원");

    let z = crate::parse_zone(&rows[0].1, &rows[0].0).unwrap();
    assert_eq!(z.axfr_records().len(), 400 + 2 + 2);
}

#[test]
fn a_value_is_read_whole_wherever_its_page_cuts_it() {
    for len in PAGE - 64..2 * PAGE + 64 {
        let text = "z".repeat(len);
        let data = one_row_db(
            "CREATE TABLE zones (origin TEXT, zone TEXT)",
            &[Value::Text("cut.db"), Value::Text(&text)],
        );
        let rows = read_table(&data, "zones").unwrap_or_else(|error| panic!("{len}: {error}"));
        assert!(rows == [("cut.db".to_string(), text)], "{len}바이트 값");
    }
}

#[test]
fn walks_interior_pages() {
    let sql = "CREATE TABLE zones (origin TEXT, zone TEXT)";
    let mut ovf = 10u32;
    let mut ovf_pages = Vec::new();
    let p1 = leaf_page(
        &[(1, master_record("zones", 2, sql))],
        &mut ovf,
        &mut ovf_pages,
        true,
    );
    let p2 = interior_page(&[(3, 1)], 4);
    let p3 = leaf_page(
        &[(
            1,
            record(&[Value::Text("one.db"), Value::Text(&zone_text("one.db", 0))]),
        )],
        &mut ovf,
        &mut ovf_pages,
        false,
    );
    let p4 = leaf_page(
        &[(
            2,
            record(&[Value::Text("two.db"), Value::Text(&zone_text("two.db", 0))]),
        )],
        &mut ovf,
        &mut ovf_pages,
        false,
    );
    let data = build_db(vec![p1, p2, p3, p4]);
    let rows = read_table(&data, "zones").expect("내부 페이지 워크");
    assert_eq!(rows.len(), 2);
    assert_eq!(rows[0].0, "one.db");
    assert_eq!(rows[1].0, "two.db");
}

#[test]
fn rejects_cell_pointer_array_out_of_bounds() {
    let mut page = vec![0u8; PAGE];
    page[..100].copy_from_slice(&file_header(1));
    page[100] = 0x0D;
    page[103..105].copy_from_slice(&u16::MAX.to_be_bytes());
    let error = read_table(&page, "zones").unwrap_err();
    assert!(error.contains("is outside the page"), "{error}");
}

#[test]
fn rejects_cell_pointer_into_header() {
    let mut page = vec![0u8; PAGE];
    page[..100].copy_from_slice(&file_header(1));
    page[100] = 0x0D;
    page[103..105].copy_from_slice(&1u16.to_be_bytes());
    page[105..107].copy_from_slice(&200u16.to_be_bytes());
    page[108..110].copy_from_slice(&100u16.to_be_bytes());
    let error = read_table(&page, "zones").unwrap_err();
    assert!(error.contains("Invalid offset of cell 0"), "{error}");
}

#[test]
fn rejects_btree_page_cycle() {
    let sql = "CREATE TABLE zones (origin TEXT, zone TEXT)";
    let mut ovf = 3u32;
    let mut overflow = Vec::new();
    let p1 = leaf_page(
        &[(1, master_record("zones", 2, sql))],
        &mut ovf,
        &mut overflow,
        true,
    );
    let p2 = interior_page(&[], 2);
    let data = build_db(vec![p1, p2]);
    let error = read_table(&data, "zones").unwrap_err();
    assert!(error.contains("same page more than once"), "{error}");
}

/// Thousands of cells on one chain would turn a small file into cells times chain bytes.
#[test]
fn two_cells_sharing_an_overflow_chain_are_refused() {
    let sql = "CREATE TABLE zones (origin TEXT, zone TEXT)";
    let mut ovf = 3u32;
    let mut overflow = Vec::new();
    let p1 = leaf_page(
        &[(1, master_record("zones", 2, sql))],
        &mut ovf,
        &mut overflow,
        true,
    );
    let row = record(&[
        Value::Text("big.db"),
        Value::Text(&zone_text("big.db", 400)),
    ]);
    let mut p2 = leaf_page(&[(1, row)], &mut ovf, &mut overflow, false);
    assert!(!overflow.is_empty(), "overflow 페이지가 생기지 않았습니다");
    p2[3..5].copy_from_slice(&2u16.to_be_bytes());
    let pointer = [p2[8], p2[9]];
    p2[10..12].copy_from_slice(&pointer);
    let mut pages = vec![p1, p2];
    pages.extend(overflow);
    let error = read_table(&build_db(pages), "zones").unwrap_err();
    assert!(error.contains("less data than"), "{error}");
}

#[test]
fn a_tree_deeper_than_sqlite_allows_is_refused() {
    let read_chain = |levels: u32| {
        let sql = "CREATE TABLE zones (origin TEXT, zone TEXT)";
        let mut ovf = 0u32;
        let mut overflow = Vec::new();
        let mut pages = vec![leaf_page(
            &[(1, master_record("zones", 2, sql))],
            &mut ovf,
            &mut overflow,
            true,
        )];
        for page in 2..=levels {
            pages.push(interior_page(&[], page + 1));
        }
        let row = record(&[Value::Text("a.db"), Value::Text(&zone_text("a.db", 0))]);
        pages.push(leaf_page(&[(1, row)], &mut ovf, &mut overflow, false));
        read_table(&build_db(pages), "zones")
    };
    let levels = MAX_BTREE_LEVELS as u32;
    assert_eq!(
        read_chain(levels)
            .expect("SQLite 가 허용하는 깊이의 트리를 거부했습니다")
            .len(),
        1
    );
    let error = read_chain(levels + 1).unwrap_err();
    assert!(error.contains("levels"), "{error}");
}

#[test]
fn a_value_that_runs_past_its_record_is_refused() {
    for (serial, bytes) in [
        (1, 0),
        (6, 7),
        (15, 0),
        (13 + 2 * 5, 4),
        (1 << 40, 8),
        (10, 8),
    ] {
        let mut header = Vec::new();
        put_varint(&mut header, serial);
        let mut record = vec![header.len() as u8 + 1];
        record.extend(header);
        record.extend(vec![b'a'; bytes]);
        for wanted in [0, 1] {
            assert!(
                columns(&record, [wanted]).is_err(),
                "본문 {bytes}바이트에서 유형 {serial} 의 값을 읽었습니다"
            );
        }
    }
}

#[test]
fn columns_are_read_by_position_whatever_lies_between_them() {
    let row = record(&[Value::Text("a"), Value::Int(5), Value::Text("zone")]);
    assert_eq!(
        columns(&row, [2, 0, 7]).unwrap(),
        [Value::Text("zone"), Value::Text("a"), Value::Other]
    );
    let mut negative = vec![3, 1, 2];
    negative.extend([0xff, 0x80, 0x01]);
    assert_eq!(
        columns(&negative, [0, 1]).unwrap(),
        [Value::Int(-1), Value::Int(-32767)]
    );
}

#[test]
fn rejects_non_sqlite_and_missing_table() {
    assert!(read_table(b"not a database", "zones").is_err());
    let sql = "CREATE TABLE other (origin TEXT, zone TEXT)";
    let mut ovf = 2u32;
    let mut o = Vec::new();
    let p1 = leaf_page(
        &[(1, master_record("other", 2, sql))],
        &mut ovf,
        &mut o,
        true,
    );
    let p2 = leaf_page(&[], &mut ovf, &mut o, false);
    let data = build_db(vec![p1, p2]);
    let err = read_table(&data, "zones").unwrap_err();
    assert!(err.contains("Table not found"), "{err}");
}

fn build_wal(salt1: u32, salt2: u32, frames: &[(u32, bool, Vec<u8>)]) -> Vec<u8> {
    let mut wal = vec![0u8; 32];
    wal[0..4].copy_from_slice(&0x377f_0683u32.to_be_bytes());
    wal[4..8].copy_from_slice(&3_007_000u32.to_be_bytes());
    wal[8..12].copy_from_slice(&(PAGE as u32).to_be_bytes());
    wal[12..16].copy_from_slice(&1u32.to_be_bytes());
    wal[16..20].copy_from_slice(&salt1.to_be_bytes());
    wal[20..24].copy_from_slice(&salt2.to_be_bytes());
    let (h0, h1) = wal_checksum(0, 0, &wal[0..24], true);
    wal[24..28].copy_from_slice(&h0.to_be_bytes());
    wal[28..32].copy_from_slice(&h1.to_be_bytes());
    let (mut s0, mut s1) = (h0, h1);
    for (page_no, is_commit, page_bytes) in frames {
        assert_eq!(page_bytes.len(), PAGE);
        let mut fh = vec![0u8; 24];
        fh[0..4].copy_from_slice(&page_no.to_be_bytes());

        fh[4..8].copy_from_slice(&(if *is_commit { 2u32 } else { 0 }).to_be_bytes());
        fh[8..12].copy_from_slice(&salt1.to_be_bytes());
        fh[12..16].copy_from_slice(&salt2.to_be_bytes());
        let (n0, n1) = wal_checksum(s0, s1, &fh[0..8], true);
        let (n0, n1) = wal_checksum(n0, n1, page_bytes, true);
        fh[16..20].copy_from_slice(&n0.to_be_bytes());
        fh[20..24].copy_from_slice(&n1.to_be_bytes());
        s0 = n0;
        s1 = n1;
        wal.extend_from_slice(&fh);
        wal.extend_from_slice(page_bytes);
    }
    wal
}

fn leaf_for(origin: &str, zone: &str) -> Vec<u8> {
    let mut ovf = 99u32;
    let mut o = Vec::new();
    leaf_page(
        &[(1, record(&[Value::Text(origin), Value::Text(zone)]))],
        &mut ovf,
        &mut o,
        false,
    )
}

#[test]
fn wal_overrides_main_db_page() {
    let sql = "CREATE TABLE zones (origin TEXT, zone TEXT)";
    let mut ovf = 3u32;
    let mut o = Vec::new();
    let p1 = leaf_page(
        &[(1, master_record("zones", 2, sql))],
        &mut ovf,
        &mut o,
        true,
    );
    let p2 = leaf_for("base.db", &zone_text("base.db", 0));
    let data = build_db(vec![p1, p2]);

    let rows = read_table(&data, "zones").unwrap();
    assert_eq!(rows[0].0, "base.db");

    let new_leaf = leaf_for("wal-new.db", &zone_text("wal-new.db", 0));
    let wal = build_wal(0x1111_1111, 0x2222_2222, &[(2, true, new_leaf)]);
    let rows = read_with_wal(&data, &wal, "zones").unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!(
        rows[0].0, "wal-new.db",
        "WAL 프레임이 메인 DB 페이지를 오버라이드"
    );

    let z = crate::parse_zone(&rows[0].1, &rows[0].0).unwrap();
    assert_eq!(z.origin().to_ascii_lower(), "wal-new.db");
}

#[test]
fn wal_uncommitted_frame_ignored() {
    let sql = "CREATE TABLE zones (origin TEXT, zone TEXT)";
    let mut ovf = 3u32;
    let mut o = Vec::new();
    let p1 = leaf_page(
        &[(1, master_record("zones", 2, sql))],
        &mut ovf,
        &mut o,
        true,
    );
    let p2 = leaf_for("base.db", &zone_text("base.db", 0));
    let data = build_db(vec![p1, p2]);

    let new_leaf = leaf_for("uncommitted.db", &zone_text("uncommitted.db", 0));
    let wal = build_wal(0x1111_1111, 0x2222_2222, &[(2, false, new_leaf)]);
    let rows = read_with_wal(&data, &wal, "zones").unwrap();
    assert_eq!(rows[0].0, "base.db", "미커밋 프레임은 무시");
}

#[test]
fn wal_latest_commit_wins_over_earlier() {
    let sql = "CREATE TABLE zones (origin TEXT, zone TEXT)";
    let mut ovf = 3u32;
    let mut o = Vec::new();
    let p1 = leaf_page(
        &[(1, master_record("zones", 2, sql))],
        &mut ovf,
        &mut o,
        true,
    );
    let p2 = leaf_for("base.db", &zone_text("base.db", 0));
    let data = build_db(vec![p1, p2]);

    let v1 = leaf_for("first.db", &zone_text("first.db", 0));
    let v2 = leaf_for("second.db", &zone_text("second.db", 0));
    let wal = build_wal(0x1111_1111, 0x2222_2222, &[(2, true, v1), (2, true, v2)]);
    let rows = read_with_wal(&data, &wal, "zones").unwrap();
    assert_eq!(rows[0].0, "second.db", "나중 커밋 프레임이 우선");
}

#[test]
fn wal_corrupt_checksum_falls_back_to_main() {
    let sql = "CREATE TABLE zones (origin TEXT, zone TEXT)";
    let mut ovf = 3u32;
    let mut o = Vec::new();
    let p1 = leaf_page(
        &[(1, master_record("zones", 2, sql))],
        &mut ovf,
        &mut o,
        true,
    );
    let p2 = leaf_for("base.db", &zone_text("base.db", 0));
    let data = build_db(vec![p1, p2]);

    let new_leaf = leaf_for("corrupt.db", &zone_text("corrupt.db", 0));
    let mut wal = build_wal(0x1111_1111, 0x2222_2222, &[(2, true, new_leaf)]);

    let frame_data_at = 32 + 24;
    wal[frame_data_at + 10] ^= 0xFF;
    let rows = read_with_wal(&data, &wal, "zones").unwrap();
    assert_eq!(
        rows[0].0, "base.db",
        "체크섬 실패 프레임은 무시(메인 DB 폴백)"
    );
}
