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
#[path = "../../tests/unit/zones/watch.rs"]
mod tests;
