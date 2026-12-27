//! Watches what the zones were read from, the zone files the config names and the zone sources, and
//! serves what changed there.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use onetdns_authority::source::{read_zone_file, SourceDigest};
use onetdns_authority::ZoneStore;
use onetdns_config::Config;
use onetdns_core::fs::FileStamp;
use onetdns_core::{MutexExt, SnapshotCell};

use super::build::configured_origin;
use super::{Keeper, StoreReload, ZoneState};
use crate::config::config_write_lock;
use crate::threads::sleep_or_shutdown;

const WATCH_SECS: u64 = 10;

/// Zone files and sources are edited outside this server. Unwatched, it would keep answering the
/// old zone after a serial bump, and secondaries would never get the change. `reload` builds the
/// store again from the running config.
pub(crate) fn spawn_zone_watch(
    zones: ZoneState,
    runtime_cfg: Arc<SnapshotCell<Config>>,
    reload: StoreReload,
    shutdown: Arc<AtomicBool>,
) -> std::io::Result<std::thread::JoinHandle<()>> {
    std::thread::Builder::new()
        .name("zone-watch".into())
        .spawn(move || {
            let mut files = FileWatch::default();
            while !sleep_or_shutdown(WATCH_SECS, &shutdown) {
                files.refresh(&zones, &runtime_cfg.load(), &reload, &shutdown);
                let sources = zones.ledger.lock_recover().running();
                for source in sources {
                    if shutdown.load(Ordering::SeqCst) {
                        break;
                    }
                    source.refresh(&zones);
                }
            }
        })
}

/// Whether to log a failure that came after `failures - 1` others in a row: the first one, then
/// one about every ten minutes.
pub(super) fn worth_logging(failures: u64) -> bool {
    failures % 60 == 1
}

/// The digests of the zone files the config names, each read again only when its file changed.
#[derive(Default)]
struct FileWatch {
    read: HashMap<PathBuf, (FileStamp, SourceDigest)>,
    failures: u64,
}

impl FileWatch {
    fn refresh(
        &mut self,
        zones: &ZoneState,
        cfg: &Config,
        reload: &StoreReload,
        stop: &AtomicBool,
    ) {
        let edited = self.edited(cfg, &zones.store.load());
        if edited == 0 {
            self.failures = 0;
            return;
        }
        let Some(held) = config_write_lock().lock_unless(stop) else {
            return;
        };
        match reload(&held) {
            Ok(()) => {
                self.failures = 0;
                onetdns_core::info!(
                    event = "authority.zones_reloaded_file",
                    zones = edited,
                    "Reloaded changed zone files and replaced the running zones"
                );
            }
            // Tried again at every look, so a file caught half written recovers by itself.
            Err(error) => {
                self.failures = self.failures.saturating_add(1);
                if worth_logging(self.failures) {
                    onetdns_core::warn!(
                        event = "authority.zone_file_reload_failed",
                        %error,
                        failures = self.failures,
                        "Could not read the changed zone file; still answering from the previous zone"
                    );
                }
            }
        }
    }

    /// How many zones are served from another text than the file the config names for them holds
    /// now. A file that is missing or cannot be read is not counted: an editor may be replacing it.
    fn edited(&mut self, cfg: &Config, served: &ZoneStore) -> usize {
        let mut seen = std::mem::take(&mut self.read);
        let mut edited = 0;
        for config in &cfg.zones {
            let Some(path) = &config.file else {
                continue;
            };
            let Some((stamp, digest)) = look(path, seen.remove(path)) else {
                continue;
            };
            self.read.insert(path.clone(), (stamp, digest));
            let zone = configured_origin(config)
                .ok()
                .and_then(|origin| served.zone_exact(&origin))
                .filter(|zone| Keeper::of(zone) == Keeper::Config);
            if zone.is_some_and(|zone| zone.source_digest() != Some(digest)) {
                edited += 1;
            }
        }
        edited
    }
}

/// The stamp and the digest of the file at `path`, which stood as `seen` at the last look.
fn look(path: &Path, seen: Option<(FileStamp, SourceDigest)>) -> Option<(FileStamp, SourceDigest)> {
    let stamp = FileStamp::of(path).ok()?;
    let digest = match seen {
        Some((earlier, digest)) if stamp.unchanged_since(&earlier) => digest,
        _ => SourceDigest::of(&read_zone_file(path).ok()??),
    };
    Some((stamp, digest))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::zones::testing::{started, tiny_zone_text};
    use onetdns_core::test_scratch::ScratchDir;
    use onetdns_proto::Name;
    use std::sync::Mutex;

    /// Serves `origins` from one file each in a directory of their own.
    fn served_files(origins: &[&str]) -> (ScratchDir, Config, ZoneState) {
        let dir = ScratchDir::new();
        let zones = origins
            .iter()
            .map(|origin| {
                let file = dir.join(format!("{origin}.zone"));
                std::fs::write(&file, tiny_zone_text(origin, 1)).unwrap();
                onetdns_config::ZoneConfig {
                    origin: (*origin).into(),
                    file: Some(file),
                    ..Default::default()
                }
            })
            .collect();
        let cfg = Config {
            zones,
            ..Config::default()
        };
        let zones = started(&cfg);
        (dir, cfg, zones)
    }

    fn serial(zones: &ZoneState, origin: &str) -> u32 {
        let store = zones.store.load();
        let zone = store.zone_exact(&Name::from_str(origin).unwrap()).unwrap();
        zone.soa().serial
    }

    /// The next look of the watch, which calls the reload only for an edited file.
    fn look_again(files: &mut FileWatch, zones: &ZoneState, cfg: &Config) -> bool {
        let reload = {
            let running = Arc::new(SnapshotCell::from_pointee(cfg.clone()));
            zones.reload_from_config(&running, &Arc::new(Mutex::new(None)))
        };
        let called = Arc::new(AtomicBool::new(false));
        let reload: StoreReload = {
            let called = called.clone();
            Arc::new(move |held| {
                called.store(true, Ordering::SeqCst);
                reload(held)
            })
        };
        files.refresh(zones, cfg, &reload, &AtomicBool::new(false));
        called.load(Ordering::SeqCst)
    }

    #[test]
    /// The store was built before the watch first looks, so it starts from the zones served and not
    /// from the files it finds.
    fn only_the_edited_zone_file_is_reloaded() {
        let (dir, cfg, zones) = served_files(&["one.test", "two.test"]);
        let two = dir.join("two.test.zone");
        std::fs::write(&two, tiny_zone_text("two.test", 2)).unwrap();
        let mut files = FileWatch::default();
        assert_eq!(
            files.edited(&cfg, &zones.store.load()),
            1,
            "구성한 뒤 감시를 시작하기 전에 편집한 영역 하나만 세야 합니다"
        );
        assert!(look_again(&mut files, &zones, &cfg));
        assert_eq!(
            (serial(&zones, "one.test"), serial(&zones, "two.test")),
            (1, 2)
        );
        assert!(
            !look_again(&mut files, &zones, &cfg),
            "손대지 않은 파일을 다시 적재했습니다"
        );

        // A restore or a copy can put the modification time back.
        let modified = std::fs::metadata(&two).unwrap().modified().unwrap();
        std::fs::write(&two, tiny_zone_text("two.test", 3)).unwrap();
        let handle = std::fs::OpenOptions::new().write(true).open(&two).unwrap();
        handle
            .set_times(std::fs::FileTimes::new().set_modified(modified))
            .unwrap();
        drop(handle);
        assert!(
            look_again(&mut files, &zones, &cfg),
            "수정 시각이 그대로인 편집을 놓쳤습니다"
        );
        assert_eq!(serial(&zones, "two.test"), 3);
    }

    #[test]
    fn a_half_written_zone_file_is_read_again_until_it_loads() {
        let (dir, cfg, zones) = served_files(&["torn.test"]);
        let file = dir.join("torn.test.zone");
        let edited = tiny_zone_text("torn.test", 2);
        let mut files = FileWatch::default();

        std::fs::write(&file, &edited[..edited.len() / 2]).unwrap();
        for tries in 1..=2 {
            assert!(look_again(&mut files, &zones, &cfg));
            assert_eq!(files.failures, tries);
        }
        assert_eq!(serial(&zones, "torn.test"), 1);
        std::fs::remove_file(&file).unwrap();
        assert!(
            !look_again(&mut files, &zones, &cfg),
            "편집기가 바꿔 끼우는 중이라 없는 파일로 영역을 다시 구성했습니다"
        );
        std::fs::write(&file, &edited).unwrap();
        assert!(look_again(&mut files, &zones, &cfg));
        assert_eq!((serial(&zones, "torn.test"), files.failures), (2, 0));
    }

    #[test]
    fn repeated_failures_are_logged_now_and_then() {
        let logged: Vec<u64> = (1..=130)
            .filter(|&failures| worth_logging(failures))
            .collect();
        assert_eq!(logged, [1, 61, 121]);
    }
}
