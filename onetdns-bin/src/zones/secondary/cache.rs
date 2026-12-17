//! The copy of a secondary zone saved by its last transfer, and when that transfer happened.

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

/// What a saved copy starts with. A file that does not is not read, and the zone waits for its
/// transfer.
const MAGIC: &[u8] = b"OnetDNS secondary zone 1\n";

/// Reads the copy saved by the last transfer, served as transferred, so the zone is served before
/// the first transfer succeeds. None when the copy is older than it may be served, belongs to
/// another origin, or fails ZONEMD.
pub(crate) fn load_secondary_cache(
    config: &onetdns_config::SecondaryZone,
    global: &Config,
    origin: &onetdns_proto::Name,
) -> Option<Zone> {
    let path = config.file.as_ref()?;
    let last_ok = secondary_last_refresh(path)?;
    let age = unix_now().checked_sub(last_ok)?;
    let zone = read_saved(path).ok()?;
    if !zone.origin().eq_ignore_case(origin)
        || age > super::served_for(zone.soa())
        || !zonemd_ok(&zone, ZonemdPolicy::of(global))
    {
        return None;
    }
    Some(zone.with_source_name(Arc::from(super::SECONDARY_SOURCE)))
}

/// Saves `zone` for `load_secondary_cache`: each record in wire form after its length, and a zero
/// length at the end. A record is encoded alone, so a compressed name points only into its own
/// record.
pub(super) fn save_secondary_cache(path: &Path, zone: &Zone) -> std::io::Result<()> {
    atomic_write_with(path, false, |file| {
        let mut out = BufWriter::new(file);
        out.write_all(MAGIC)?;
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
    let mut file = BufReader::new(std::fs::File::open(path)?);
    let mut magic = [0; MAGIC.len()];
    file.read_exact(&mut magic)?;
    if magic != MAGIC {
        return Err(invalid("Not a saved secondary zone".into()));
    }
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
    Zone::from_records(records).map_err(invalid)
}

fn secondary_refresh_state_path(path: &std::path::Path) -> std::path::PathBuf {
    let mut value = path.as_os_str().to_os_string();
    value.push(".state");
    std::path::PathBuf::from(value)
}

pub(super) fn secondary_last_refresh(path: &std::path::Path) -> Option<u64> {
    let now = unix_now();
    let text = read_text_limited(&secondary_refresh_state_path(path), 64).ok()?;
    let timestamp = text.trim().parse::<u64>().ok()?;
    (timestamp <= now).then_some(timestamp)
}

pub(super) fn mark_secondary_refresh(
    path: &std::path::Path,
    timestamp: u64,
) -> std::io::Result<()> {
    atomic_write(
        &secondary_refresh_state_path(path),
        timestamp.to_string().as_bytes(),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn secondary_cache_restores_only_with_unexpired_refresh_state() {
        let path = std::env::temp_dir().join(format!(
            "onetdns-secondary-cache-{}-{}.zone",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let zone = onetdns_authority::parse_zone(
            "$ORIGIN cached-secondary.test.\n@ IN SOA ns admin 7 300 60 120 60\n@ IN NS ns\nns IN A 192.0.2.1\n",
            "cached-secondary.test",
        )
        .unwrap();
        save_secondary_cache(&path, &zone).unwrap();
        mark_secondary_refresh(&path, unix_now().saturating_sub(30)).unwrap();
        let config = onetdns_config::SecondaryZone {
            origin: "cached-secondary.test".into(),
            file: Some(path.clone()),
            primary: Some("192.0.2.53".parse().unwrap()),
            primary_port: Some(53),
            tsig_key: None,
        };
        let origin = onetdns_proto::Name::from_str("cached-secondary.test").unwrap();
        assert_eq!(
            load_secondary_cache(&config, &Config::default(), &origin)
                .unwrap()
                .soa()
                .serial,
            7
        );

        std::fs::remove_file(secondary_refresh_state_path(&path)).unwrap();
        assert!(load_secondary_cache(&config, &Config::default(), &origin).is_none());
        mark_secondary_refresh(&path, unix_now().saturating_sub(200)).unwrap();
        assert!(
            load_secondary_cache(&config, &Config::default(), &origin).is_some(),
            "SOA expire 가 refresh 와 retry 를 더한 것보다 짧으면, 일정처럼 그 합까지 사본을 씁니다"
        );
        mark_secondary_refresh(&path, unix_now().saturating_sub(361)).unwrap();
        assert!(load_secondary_cache(&config, &Config::default(), &origin).is_none());
        let _ = std::fs::remove_file(&path);
        let _ = std::fs::remove_file(secondary_refresh_state_path(&path));
    }

    #[test]
    /// Whatever the text form of a zone, the saved copy holds its records as transferred, and
    /// nothing cut from it or added to it passes as the zone.
    fn a_saved_copy_reads_back_as_the_zone_and_nothing_else() {
        let path = std::env::temp_dir().join(format!(
            "onetdns-secondary-saved-{}.zone",
            std::process::id()
        ));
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
        save_secondary_cache(&path, &zone).unwrap();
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
                [&b"OnetDNS secondary zone 2\n"[..], &saved[MAGIC.len()..]].concat(),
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
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    /// The copy is served as transferred, so a rebuild keeps it instead of reading the file again.
    fn a_rebuild_keeps_the_restored_copy_without_reading_its_file_again() {
        let path = std::env::temp_dir().join(format!(
            "onetdns-secondary-restored-{}.zone",
            std::process::id()
        ));
        let zone = onetdns_authority::parse_zone(
            "$ORIGIN restored.test.\n@ IN SOA ns admin 7 300 60 86400 60\n@ IN NS ns\nns IN A 192.0.2.1\n",
            "restored.test",
        )
        .unwrap();
        save_secondary_cache(&path, &zone).unwrap();
        mark_secondary_refresh(&path, unix_now()).unwrap();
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
        let serials = crate::zones::CatalogSerials::beside(None);
        let build = |current: Option<&onetdns_authority::ZoneStore>| {
            let current = current.map(|store| crate::zones::Served {
                store,
                signers: &[],
            });
            crate::zones::build_zone_store(&config, &Default::default(), &[], current, &serials)
                .and_then(crate::zones::ZoneBuild::into_served)
                .unwrap()
                .0
        };
        let restored = build(None);
        std::fs::remove_file(&path).unwrap();
        std::fs::remove_file(secondary_refresh_state_path(&path)).unwrap();
        let origin = onetdns_proto::Name::from_str("restored.test").unwrap();
        assert_eq!(
            build(Some(&restored))
                .zone_exact(&origin)
                .map(|zone| zone.soa().serial),
            Some(7),
            "재구성이 내놓던 사본을 버리고 파일을 다시 읽었습니다"
        );
    }
}
