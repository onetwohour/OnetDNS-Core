//! The copy of a secondary zone saved by its last transfer, and when that transfer happened.

use std::sync::Arc;

use onetdns_config::Config;
use onetdns_core::fs::read_text_limited;
use onetdns_core::unix_now;

use super::xfr::MAX_AXFR_WIRE_BYTES;
use crate::atomic_file::atomic_write;
use crate::zones::{zonemd_ok, ZonemdPolicy};

/// Reads the copy saved by the last transfer, served as transferred, so the zone is served before
/// the first transfer succeeds. None when the copy is older than it may be served, belongs to
/// another origin, or fails ZONEMD.
pub(crate) fn load_secondary_cache(
    config: &onetdns_config::SecondaryZone,
    global: &Config,
    origin: &onetdns_proto::Name,
) -> Option<onetdns_authority::Zone> {
    let path = config.file.as_ref()?;
    let last_ok = secondary_last_refresh(path)?;
    let age = unix_now().checked_sub(last_ok)?;
    let text = read_text_limited(path, MAX_AXFR_WIRE_BYTES as u64).ok()?;
    let zone = onetdns_authority::parse_zone(&text, &config.origin).ok()?;
    if !zone.origin().eq_ignore_case(origin)
        || age > super::served_for(zone.soa())
        || !zonemd_ok(&zone, ZonemdPolicy::of(global))
    {
        return None;
    }
    Some(zone.with_source_name(Arc::from(super::SECONDARY_SOURCE)))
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
        atomic_write(&path, zone.to_master_file().as_bytes()).unwrap();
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
        atomic_write(&path, zone.to_master_file().as_bytes()).unwrap();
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
