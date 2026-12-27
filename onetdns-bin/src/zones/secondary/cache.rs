//! The copy of a secondary zone saved by its last transfer, and when it was last known current.

use std::fs::File;
use std::io::{BufReader, BufWriter, ErrorKind, Read, Write};
use std::path::Path;
use std::sync::Arc;

use onetdns_authority::budget::ZoneFootprint;
use onetdns_authority::Zone;
use onetdns_config::Config;
use onetdns_core::fs::read_text_limited;
use onetdns_core::unix_now;
use onetdns_proto::{Reader, Record, Writer};

use crate::atomic_file::{atomic_write, atomic_write_with};
use crate::zones::{zonemd_ok, ZonemdPolicy};

/// What a saved copy starts with, before its serial and when it was last known current. A file
/// that does not is not read, and the zone waits for its transfer.
const MAGIC: &[u8] = b"OnetDNS secondary zone 2\n";

/// Reads the copy saved by the last transfer, served as transferred, so the zone is served before
/// the first transfer succeeds. None when the copy is older than it may be served, belongs to
/// another origin, or fails ZONEMD.
pub(crate) fn load_secondary_cache(
    config: &onetdns_config::SecondaryZone,
    global: &Config,
    origin: &onetdns_proto::Name,
) -> Option<Zone> {
    let path = config.file.as_ref()?;
    let zone = read_saved(path).ok()?;
    let age = unix_now().checked_sub(last_checked(path, zone.soa().serial)?)?;
    if !zone.origin().eq_ignore_case(origin)
        || age > super::served_for(zone.soa())
        || !zonemd_ok(&zone, ZonemdPolicy::of(global))
    {
        return None;
    }
    Some(zone.with_source_name(Arc::from(super::SECONDARY_SOURCE)))
}

/// Saves `zone` for `load_secondary_cache`, as current at the wall-clock second `checked`: each
/// record in wire form after its length, and a zero length at the end. A record is encoded alone,
/// so a compressed name points only into its own record.
pub(super) fn save_secondary_cache(path: &Path, zone: &Zone, checked: u64) -> std::io::Result<()> {
    atomic_write_with(path, false, |file| {
        let mut out = BufWriter::new(file);
        out.write_all(MAGIC)?;
        out.write_all(&zone.soa().serial.to_be_bytes())?;
        out.write_all(&checked.to_be_bytes())?;
        let mut wire = Writer::new();
        for record in zone.all_records() {
            wire.clear();
            record.encode(&mut wire);
            if let Some(error) = wire.error() {
                return Err(std::io::Error::new(
                    ErrorKind::InvalidData,
                    error.to_string(),
                ));
            }
            let len = u16::try_from(wire.buf.len())
                .map_err(|_| std::io::Error::from(ErrorKind::InvalidData))?;
            out.write_all(&len.to_be_bytes())?;
            out.write_all(&wire.buf)?;
        }
        out.write_all(&[0, 0])?;
        out.flush()
    })
}

/// Read record by record, so whatever the file holds, the zone budget bounds what reading it takes.
/// A file cut short or followed by more bytes is refused rather than served as a smaller zone.
fn read_saved(path: &Path) -> std::io::Result<Zone> {
    let invalid = |error: String| std::io::Error::new(ErrorKind::InvalidData, error);
    let mut file = BufReader::new(File::open(path)?);
    let (serial, _) = read_head(&mut file)?;
    let (mut records, mut footprint, mut frame) = (Vec::new(), ZoneFootprint::default(), vec![]);
    loop {
        let mut len = [0; 2];
        file.read_exact(&mut len)?;
        let len = usize::from(u16::from_be_bytes(len));
        if len == 0 {
            break;
        }
        frame.resize(len, 0);
        file.read_exact(&mut frame)?;
        let mut reader = Reader::new(&frame);
        let record = Record::parse(&mut reader).map_err(|error| invalid(error.to_string()))?;
        if reader.pos != len {
            return Err(invalid("A saved record has bytes after it".into()));
        }
        footprint.add(&record).map_err(invalid)?;
        records.push(record);
    }
    if file.read(&mut [0])? != 0 {
        return Err(invalid("The saved zone has bytes after its end".into()));
    }
    let zone = Zone::from_records(records).map_err(invalid)?;
    if zone.soa().serial != serial {
        return Err(invalid(
            "The saved zone has another serial than its header".into(),
        ));
    }
    Ok(zone)
}

/// The serial of a saved copy and the wall-clock second it was known current.
fn read_head(file: &mut impl Read) -> std::io::Result<(u32, u64)> {
    let (mut magic, mut serial, mut checked) = ([0; MAGIC.len()], [0; 4], [0; 8]);
    file.read_exact(&mut magic)?;
    if magic != MAGIC {
        return Err(std::io::Error::new(
            ErrorKind::InvalidData,
            "Not a saved secondary zone",
        ));
    }
    file.read_exact(&mut serial)?;
    file.read_exact(&mut checked)?;
    Ok((u32::from_be_bytes(serial), u64::from_be_bytes(checked)))
}

fn secondary_refresh_state_path(path: &std::path::Path) -> std::path::PathBuf {
    let mut value = path.as_os_str().to_os_string();
    value.push(".state");
    std::path::PathBuf::from(value)
}

/// The last wall-clock second the copy at `serial` was known current: the later of the one saved
/// with the copy at `path` and the one its `.state` file records, each only for that serial. A
/// second still to come is not believed.
pub(super) fn last_checked(path: &Path, serial: u32) -> Option<u64> {
    let saved = File::open(path)
        .and_then(|mut file| read_head(&mut file))
        .ok()
        .filter(|&(of, _)| of == serial)
        .map(|(_, at)| at);
    let now = unix_now();
    [saved, state_checked(path, serial)]
        .into_iter()
        .flatten()
        .filter(|&at| at <= now)
        .max()
}

/// When the copy at `serial` was last known current, by the `.state` file beside `path`.
fn state_checked(path: &Path, serial: u32) -> Option<u64> {
    let text = read_text_limited(&secondary_refresh_state_path(path), 64).ok()?;
    let (at, of) = text.trim().split_once(' ')?;
    if of.parse::<u32>().ok()? != serial {
        return None;
    }
    at.parse().ok()
}

/// Records that the copy at `serial` was known current at the wall-clock second `timestamp`.
pub(super) fn mark_secondary_refresh(
    path: &Path,
    timestamp: u64,
    serial: u32,
) -> std::io::Result<()> {
    atomic_write(
        &secondary_refresh_state_path(path),
        format!("{timestamp} {serial}").as_bytes(),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use onetdns_core::test_scratch::ScratchDir;

    #[test]
    /// A copy is as old as its last check of that serial, whether the transfer that saved it or a
    /// later check recorded it.
    fn a_saved_copy_is_as_old_as_its_last_check_of_that_serial() {
        let dir = ScratchDir::new();
        let path = dir.join("secondary-cache.zone");
        let zone = onetdns_authority::parse_zone(
            "$ORIGIN cached-secondary.test.\n@ IN SOA ns admin 7 300 60 120 60\n@ IN NS ns\nns IN A 192.0.2.1\n",
            "cached-secondary.test",
        )
        .unwrap();
        let config = onetdns_config::SecondaryZone {
            origin: "cached-secondary.test".into(),
            file: Some(path.clone()),
            primary: Some("192.0.2.53".parse().unwrap()),
            primary_port: Some(53),
            tsig_key: None,
        };
        let origin = onetdns_proto::Name::from_str("cached-secondary.test").unwrap();
        let load = || {
            load_secondary_cache(&config, &Config::default(), &origin).map(|zone| zone.soa().serial)
        };
        save_secondary_cache(&path, &zone, unix_now() - 30).unwrap();
        mark_secondary_refresh(&path, unix_now() - 400, 6).unwrap();
        assert_eq!(
            load(),
            Some(7),
            "새 사본은 상태 파일을 쓰기 전에 멈춰도 저장한 시각만큼 오래됐습니다"
        );
        assert_eq!(
            last_checked(&path, 8),
            None,
            "다른 serial 의 사본을 저장한 시각은 이 serial 의 나이가 아닙니다"
        );

        save_secondary_cache(&path, &zone, unix_now() - 361).unwrap();
        assert_eq!(load(), None);
        mark_secondary_refresh(&path, unix_now() - 200, 7).unwrap();
        assert_eq!(
            load(),
            Some(7),
            "SOA expire 가 refresh 와 retry 를 더한 것보다 짧으면, 일정처럼 그 합까지 사본을 씁니다"
        );
        mark_secondary_refresh(&path, unix_now() - 30, 8).unwrap();
        assert_eq!(
            load(),
            None,
            "다른 serial 을 확인한 시각은 이 사본의 나이가 아닙니다"
        );
        mark_secondary_refresh(&path, unix_now() + 3_600, 7).unwrap();
        assert_eq!(load(), None, "앞으로 올 시각은 믿지 않습니다");
    }

    #[test]
    /// Whatever the text form of a zone, the saved copy holds its records as transferred, and
    /// nothing cut from it or added to it passes as the zone.
    fn a_saved_copy_reads_back_as_the_zone_and_nothing_else() {
        let dir = ScratchDir::new();
        let path = dir.join("secondary-saved.zone");
        let mut text =
            "$ORIGIN saved.test.\n@ IN SOA ns admin 7 300 60 86400 60\n@ IN NS ns\n".to_string();
        text.push_str("ns IN A 192.0.2.1\nmail IN MX 10 ns\nrp IN TYPE17 \\# 4 016D0000\n");
        text.push_str("aaaa IN AAAA 2001:db8::1\nalias IN CNAME ns\nd IN DNAME ns\np IN PTR ns\n");
        text.push_str("caa IN CAA 0 issue \"ca.example\"\n_s._tcp IN SRV 1 2 3 ns\n");
        text.push_str("tlsa IN TLSA 3 1 1 0011223344\nssh IN SSHFP 4 2 0011223344\n");
        text.push_str(
            "n IN NAPTR 1 2 \"u\" \"E2U+sip\" \"\" ns\nu IN URI 10 1 \"https://u.test/\"\n",
        );
        text.push_str("svc IN SVCB 1 ns alpn=h2\nweb IN HTTPS 1 . alpn=h2\n");
        text.push_str(&format!("t IN TXT {}\n", vec!["\"\""; 500].join(" ")));
        let zone = onetdns_authority::parse_zone(&text, "saved.test").unwrap();
        save_secondary_cache(&path, &zone, unix_now()).unwrap();
        let saved = std::fs::read(&path).unwrap();
        assert!(
            saved.len() <= zone.footprint(),
            "저장한 사본({})이 영역이 메모리에서 차지하는 크기({})보다 큽니다",
            saved.len(),
            zone.footprint()
        );
        let (given, read) = (
            zone.axfr_records(),
            read_saved(&path).unwrap().axfr_records(),
        );
        assert!(
            given.len() == read.len() && given.iter().all(|record| read.contains(record)),
            "저장한 사본이 다른 영역으로 읽혔습니다: {read:?}"
        );

        for (case, bytes) in [
            (
                "다른 형식 표시를 단 사본",
                [&b"OnetDNS secondary zone 1\n"[..], &saved[MAGIC.len()..]].concat(),
            ),
            (
                "머리에 다른 serial 을 적은 사본",
                [
                    &saved[..MAGIC.len()],
                    &8u32.to_be_bytes(),
                    &saved[MAGIC.len() + 4..],
                ]
                .concat(),
            ),
            ("끝 표시가 없는 사본", saved[..saved.len() - 2].to_vec()),
            (
                "레코드 중간에서 끊긴 사본",
                saved[..saved.len() - 5].to_vec(),
            ),
            ("끝 뒤에 바이트가 더 있는 사본", [&saved[..], &[0]].concat()),
            ("텍스트로 저장한 사본", zone.to_master_file().into_bytes()),
        ] {
            std::fs::write(&path, bytes).unwrap();
            assert!(read_saved(&path).is_err(), "{case}을 영역으로 읽었습니다");
        }
    }

    #[test]
    /// The copy is served as transferred, so a rebuild keeps it instead of reading the file again.
    fn a_rebuild_keeps_the_restored_copy_without_reading_its_file_again() {
        let dir = ScratchDir::new();
        let path = dir.join("secondary-restored.zone");
        let zone = onetdns_authority::parse_zone(
            "$ORIGIN restored.test.\n@ IN SOA ns admin 7 300 60 86400 60\n@ IN NS ns\nns IN A 192.0.2.1\n",
            "restored.test",
        )
        .unwrap();
        save_secondary_cache(&path, &zone, unix_now()).unwrap();
        let config = Config {
            secondary: vec![onetdns_config::SecondaryZone {
                origin: "restored.test".into(),
                file: Some(path.clone()),
                primary: Some("192.0.2.53".parse().unwrap()),
                primary_port: Some(53),
                tsig_key: None,
            }],
            ..Config::default()
        };
        let zones = crate::zones::testing::started(&config);
        let served = || {
            let origin = onetdns_proto::Name::from_str("restored.test").unwrap();
            let store = zones.store.load();
            store.zone_exact(&origin).map(|zone| zone.soa().serial)
        };
        assert_eq!(served(), Some(7));
        std::fs::remove_file(&path).unwrap();
        crate::zones::testing::applied(&zones, &config).unwrap();
        assert_eq!(
            served(),
            Some(7),
            "재구성이 내놓던 사본을 버리고 파일을 다시 읽었습니다"
        );
    }
}
