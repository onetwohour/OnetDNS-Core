use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use onetdns_authority::source::SourceDigest;
use onetdns_authority::{Zone, ZoneStore};
use onetdns_config::write_lock::config_write_lock;
use onetdns_config::Config;
use onetdns_core::fs::FileStamp;
use onetdns_core::signal::Signal;
use onetdns_core::{MutexExt, SnapshotCell};
use onetdns_proto::Name;

use super::build::configured_origin;
use super::{Keeper, StoreReload, ZoneState};
use crate::ledger::{replace_zones, ZoneLedger};
use crate::sources::{file_holds, RunningSource};
use crate::zonemd::zonemd_ok;

const WATCH: Duration = Duration::from_secs(10);

/// Zone files and sources are edited outside this server.
pub fn spawn_zone_watch(
    zones: ZoneState,
    runtime_cfg: Arc<SnapshotCell<Config>>,
    reload: StoreReload,
    shutdown: Arc<Signal>,
) -> std::io::Result<std::thread::JoinHandle<()>> {
    std::thread::Builder::new()
        .name("zone-watch".into())
        .spawn(move || {
            let mut files = FileWatch::default();
            while !shutdown.sleep(WATCH) {
                files.refresh(&zones, &runtime_cfg.load(), &reload, &shutdown);
                let sources = zones.ledger.lock_recover().running();
                for source in sources {
                    if shutdown.is_raised() {
                        break;
                    }
                    source.refresh(&zones);
                }
            }
        })
}

/// The first failure in a row, then one about every ten minutes.
pub(super) fn worth_logging(failures: u64) -> bool {
    failures % 60 == 1
}

/// Each is read again only when its file changed.
#[derive(Default)]
struct FileWatch {
    read: HashMap<PathBuf, (FileStamp, SourceDigest)>,
    failures: u64,
}

impl FileWatch {
    fn refresh(&mut self, zones: &ZoneState, cfg: &Config, reload: &StoreReload, stop: &Signal) {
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

    /// A missing file is not counted: an editor may be replacing it.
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

impl RunningSource {
    pub(super) fn refresh(self: &Arc<Self>, zones: &ZoneState) {
        let mut watch = self.watch.lock_recover();
        match watch.source.poll() {
            Ok(read) => {
                if watch.failures > 0 {
                    onetdns_core::info!(event = "authority.source_recovered", source = %self.name, failures = watch.failures, "DNS zone source is readable again");
                    watch.failures = 0;
                }
                let Some(read) = read else {
                    return;
                };
                let (gone, changed) = zones.take_read(self, &read);
                for origin in gone {
                    onetdns_core::info!(event = "authority.zone_removed_source", origin = %origin.to_ascii_lower(), source = %self.name, "Removed DNS zone that its source no longer has");
                }
                if changed > 0 {
                    onetdns_core::info!(event = "authority.zones_reloaded_source", source = %self.name, zones = read.len(), changed, "Replaced running DNS zones with the source's current contents");
                }
            }
            Err(_) if zones.shutdown.is_raised() => {}
            Err(error) => {
                watch.failures = watch.failures.saturating_add(1);
                if worth_logging(watch.failures) {
                    onetdns_core::warn!(event = "authority.source_reload_failed", source = %self.name, %error, failures = watch.failures, "Could not reread DNS zones; keeping the existing zones");
                }
            }
        }
    }
}

impl ZoneLedger {
    fn news<'r>(
        &self,
        store: &ZoneStore,
        source: &Arc<RunningSource>,
        read: &'r ZoneStore,
    ) -> Vec<&'r Zone> {
        let Some(place) = self.place_of(source) else {
            return Vec::new();
        };
        let is_new = |zone: &&Zone| {
            self.given_at(store, place, zone.origin())
                .is_none_or(|held| !held.same_content(zone) && !file_holds(held))
        };
        read.zones().filter(is_new).collect()
    }
}

impl ZoneState {
    /// A source the config meanwhile dropped changes nothing.
    fn take_read(&self, source: &Arc<RunningSource>, read: &ZoneStore) -> (Vec<Name>, usize) {
        // A digest covers a whole zone, so other changes do not wait for one.
        let mut verdicts: HashMap<Name, bool> = HashMap::new();
        let (mut ledger, store, news) = loop {
            let ledger = self.ledger.lock_recover();
            let store = self.store.load();
            let news = ledger.news(&store, source, read);
            let unchecked =
                |zone: &&&Zone| source.zonemd.check && !verdicts.contains_key(zone.origin());
            let unchecked: Vec<&Zone> = news.iter().filter(unchecked).copied().collect();
            if unchecked.is_empty() {
                break (ledger, store, news);
            }
            drop(ledger);
            let check = |zone: &Zone| (zone.origin().clone(), zonemd_ok(zone, source.zonemd));
            verdicts.extend(unchecked.into_iter().map(check));
        };
        let Some(place) = ledger.place_of(source) else {
            return (Vec::new(), 0);
        };
        let gone: Vec<Name> = ledger
            .given_by(&store, place)
            .filter(|held| read.zone_exact(held.origin()).is_none() && !file_holds(held))
            .map(|held| held.origin().clone())
            .collect();
        let given: Vec<Zone> = news
            .into_iter()
            .filter(|zone| verdicts.get(zone.origin()) != Some(&false))
            .map(|zone| zone.clone().with_source_name(source.name.clone()))
            .collect();
        let changed = gone.len() + given.len();
        let (freed, served) = ledger.give(&store, place, &gone, given);
        replace_zones(&self.store, &mut ledger, &self.notify, &freed, served);
        (gone, changed)
    }
}

fn look(path: &Path, seen: Option<(FileStamp, SourceDigest)>) -> Option<(FileStamp, SourceDigest)> {
    let stamp = FileStamp::of(path).ok()?;
    let digest = match seen {
        Some((earlier, digest)) if stamp.unchanged_since(&earlier) => digest,
        _ => SourceDigest::of_file(path).ok()??,
    };
    Some((stamp, digest))
}

#[cfg(test)]
#[path = "../tests/unit/watch.rs"]
mod tests;
