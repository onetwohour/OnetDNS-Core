//! Watches the zone files the config names and reloads the zones whose files changed.

use std::path::PathBuf;
use std::sync::Arc;

use onetdns_config::Config;

use super::StoreReload;
use crate::threads::sleep_or_shutdown;

/// For zone files named directly in the config; same as the directory watch.
const ZONE_FILE_WATCH_SECS: u64 = 10;

/// Zone files named directly in the config are edited like those in zones_dir. Unwatched, this
/// server would keep answering the old zone after a serial bump, and secondaries would never get
/// the change. `reload` rebuilds the edited zones from the whole config.
pub(crate) fn spawn_zone_file_watch(
    runtime_cfg: Arc<onetdns_core::SnapshotCell<Config>>,
    reload: StoreReload,
    shutdown: Arc<std::sync::atomic::AtomicBool>,
) -> std::io::Result<std::thread::JoinHandle<()>> {
    std::thread::Builder::new()
        .name("zones-file-watch".into())
        .spawn(move || {
            let mut seen: std::collections::HashMap<PathBuf, std::time::SystemTime> =
                zone_file_mtimes(&runtime_cfg.load());
            loop {
                if sleep_or_shutdown(ZONE_FILE_WATCH_SECS, &shutdown) {
                    break;
                }
                let cfg = runtime_cfg.load();
                let now = zone_file_mtimes(&cfg);
                let origins = zones_with_edited_files(&cfg, &seen, &now);
                if origins.is_empty() {
                    seen = now;
                    continue;
                }
                match reload() {
                    Ok(()) => {
                        seen = now;
                        onetdns_core::info!(
                            event = "authority.zones_reloaded_file",
                            zones = origins.len(),
                            "Reloaded changed zone files and replaced the running zones"
                        );
                    }
                    // Keeping the old mtime retries next period, so a half-written file being
                    // edited recovers by itself.
                    Err(error) => onetdns_core::warn!(
                        event = "authority.zone_file_reload_failed",
                        %error,
                        "Could not read the changed zone file; still answering from the previous zone"
                    ),
                }
            }
        })
}

/// The file each configured zone is read from and saved to, by the zone's canonical name. Fails
/// when a zone has no file.
pub(crate) fn configured_zone_files(
    cfg: &Config,
) -> Result<std::collections::HashMap<Vec<u8>, PathBuf>, String> {
    cfg.zones
        .iter()
        .map(|zone| {
            let file = zone
                .file
                .clone()
                .ok_or_else(|| format!("DNS zone '{}' has no file setting", zone.origin))?;
            let origin = if zone.origin.is_empty() {
                "."
            } else {
                zone.origin.as_str()
            };
            let origin = onetdns_proto::Name::from_str(origin)
                .map_err(|_| format!("Invalid DNS zone name: {}", zone.origin))?;
            Ok((origin.canonical_key(), file))
        })
        .collect()
}

/// Zones whose file mtime changed, or whose file appears for the first time: a new file means the
/// config just added that zone, so it is read once. Only files named in the config count.
fn zones_with_edited_files(
    cfg: &Config,
    previous: &std::collections::HashMap<PathBuf, std::time::SystemTime>,
    current: &std::collections::HashMap<PathBuf, std::time::SystemTime>,
) -> Vec<onetdns_proto::Name> {
    cfg.zones
        .iter()
        .filter(|zone| {
            zone.file.as_ref().is_some_and(|file| {
                current
                    .get(file)
                    .is_some_and(|stamp| previous.get(file) != Some(stamp))
            })
        })
        .filter_map(|zone| onetdns_proto::Name::from_str(&zone.origin).ok())
        .collect()
}

/// Unreadable files are left out.
fn zone_file_mtimes(cfg: &Config) -> std::collections::HashMap<PathBuf, std::time::SystemTime> {
    cfg.zones
        .iter()
        .filter_map(|zone| zone.file.clone())
        .filter_map(|path| {
            let stamp = std::fs::metadata(&path)
                .and_then(|meta| meta.modified())
                .ok()?;
            Some((path, stamp))
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    /// If this server answers the old zone after a serial bump, secondaries never get the change;
    /// announcing untouched zones wakes secondaries that need no transfer.
    fn only_the_edited_zone_file_is_reloaded() {
        let dir = std::env::temp_dir().join(format!(
            "onetdns-zone-watch-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).expect("시험용 디렉터리");
        let first = dir.join("one.test.zone");
        let second = dir.join("two.test.zone");
        std::fs::write(
            &first,
            "@ IN SOA ns admin 1 7200 3600 1209600 3600
    ",
        )
        .expect("영역 하나");
        std::fs::write(
            &second,
            "@ IN SOA ns admin 1 7200 3600 1209600 3600
    ",
        )
        .expect("영역 둘");
        let cfg = Config {
            zones: vec![
                onetdns_config::ZoneConfig {
                    origin: "one.test".to_string(),
                    file: Some(first.clone()),
                    ..Default::default()
                },
                onetdns_config::ZoneConfig {
                    origin: "two.test".to_string(),
                    file: Some(second.clone()),
                    ..Default::default()
                },
            ],
            ..Config::default()
        };

        let empty = std::collections::HashMap::new();
        let start = zone_file_mtimes(&cfg);
        assert_eq!(start.len(), 2, "설정에 적힌 영역 파일을 모두 봐야 합니다");
        assert_eq!(
            zones_with_edited_files(&cfg, &empty, &start).len(),
            2,
            "처음 보는 파일은 한 번 읽어야 합니다"
        );
        assert!(
            zones_with_edited_files(&cfg, &start, &start).is_empty(),
            "손대지 않은 영역까지 다시 읽었습니다"
        );

        // The mtime is moved explicitly, to show a rewrite within the same second is noticed.
        let handle = std::fs::OpenOptions::new()
            .write(true)
            .open(&second)
            .expect("영역 둘 열기");
        handle
            .set_times(
                std::fs::FileTimes::new()
                    .set_modified(std::time::SystemTime::now() + std::time::Duration::from_secs(5)),
            )
            .expect("수정 시각 변경");
        let after = zone_file_mtimes(&cfg);
        let edited = zones_with_edited_files(&cfg, &start, &after);
        assert_eq!(edited.len(), 1, "편집한 영역 하나만 대상이어야 합니다");
        assert!(
            edited[0].eq_ignore_case(&onetdns_proto::Name::from_str("two.test").unwrap()),
            "편집하지 않은 영역을 다시 읽었습니다"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }
}
