mod api;
mod build;
mod catalog;
mod edit;
mod journal;
mod keeper;
mod ledger;
pub mod notify;
mod resign;
pub mod secondary;
mod settings;
pub mod signing;
mod sources;
#[cfg(any(test, feature = "testing"))]
#[path = "../tests/unit/testing.rs"]
pub mod testing;
pub mod tsig;
pub mod update_policy;
mod watch;
mod window;
mod zonemd;

pub use api::write_zone_record;
pub use build::{check_zone_files, ZoneBuild};
pub use edit::{change_zone, ZoneApplyResult};
pub use keeper::Keeper;
pub use ledger::{Basis, ZoneLedger};
pub use resign::spawn_resign_timer;
pub use secondary::NotifyKick;
pub use settings::AuthoritySettings;
pub use sources::{check_sources, read_sources, source_keys, Lookup, SourceRead};
pub use watch::spawn_zone_watch;
pub use zonemd::ZonemdPolicy;

use std::sync::Arc;

use build::{build_zone_store, Served};
use catalog::{keep_catalog_current, served_catalog};
use notify::{start_notify_dispatcher, NotifySender};
use onetdns_config::restart::{StagedRestart, Start};
use onetdns_config::write_lock::ConfigWriteGuard;
use onetdns_config::Config;
use onetdns_core::error::{BoxResult, Context};
use onetdns_core::jobs::{JobGroup, ReadyThread, ServiceCleanup};
use onetdns_core::signal::Signal;
use onetdns_core::{anyhow, MutexExt};
use secondary::{ParkedRefresh, StagedRefresh};

pub(crate) use build::SavedZones;
pub(crate) use catalog::{catalog_members, CatalogSerials};
pub(crate) use journal::ZoneJournal;
pub(crate) use ledger::{remove_zones, SharedLedger};
pub(crate) use zonemd::zonemd_ok;

/// RFC 1982: serials wrap, so a plain comparison is wrong.
pub fn serial_gt(a: u32, b: u32) -> bool {
    a != b && a.wrapping_sub(b) < 0x8000_0000
}

/// Every path that changes a zone must read, compute and swap under this lock.
pub fn swap_zone(
    store: &onetdns_core::SnapshotCell<onetdns_authority::ZoneStore>,
    _held: &mut ZoneJournalMap,
    zone: onetdns_authority::Zone,
) {
    store.update(|current| current.with_changes(&[], vec![zone]));
}

/// Keyed by the zone name's wire form.
pub(crate) type ZoneJournalMap = std::collections::HashMap<Vec<u8>, ZoneJournal>;

/// A journal is dropped when it would end at content no longer served.
fn replace_zone_store(
    store: &onetdns_core::SnapshotCell<onetdns_authority::ZoneStore>,
    journals: &mut ZoneJournalMap,
    next: Arc<onetdns_authority::ZoneStore>,
) -> Vec<(onetdns_proto::Name, u32)> {
    let current = store.load();
    journals.retain(|key, _| {
        current
            .zone_exact_key(key)
            .zip(next.zone_exact_key(key))
            .is_some_and(|(old, new)| {
                old.soa().serial == new.soa().serial
                    && old.source_digest() == new.source_digest()
                    && old.home().origin == new.home().origin
            })
    });
    let moved = moved_zones(&current, next.zones());
    store.store(next);
    moved
}

fn moved_zones<'z>(
    current: &onetdns_authority::ZoneStore,
    next: impl Iterator<Item = &'z onetdns_authority::Zone>,
) -> Vec<(onetdns_proto::Name, u32)> {
    let mut moved = Vec::new();
    for zone in next {
        let old = current.zone_exact(zone.origin());
        if let Some(old) = old {
            warn_on_stale_serial(old, zone);
        }
        if old.is_none_or(|old| old.soa().serial != zone.soa().serial) {
            moved.push((zone.origin().clone(), zone.soa().serial));
        }
    }
    moved
}

/// Secondaries take a zone only under a higher serial.
fn warn_on_stale_serial(old: &onetdns_authority::Zone, new: &onetdns_authority::Zone) {
    let (was, now) = (old.soa().serial, new.soa().serial);
    let zone = new.origin().to_ascii_lower();
    if serial_gt(was, now) {
        onetdns_core::warn!(
            event = "authority.zone_serial_lowered",
            %zone,
            serial = now,
            previous_serial = was,
            "DNS zone came back with a lower SOA serial; secondaries keep the previous content until the serial passes the previous one"
        );
    } else if was == now
        && old.source_digest().is_some()
        && new.source_digest().is_some()
        && !old.same_content(new)
    {
        onetdns_core::warn!(
            event = "authority.zone_serial_unchanged",
            %zone,
            serial = now,
            "DNS zone changed without a new SOA serial; secondaries keep the previous content until the serial goes up"
        );
    }
}

/// Runs under the config write lock, so it and a config apply take turns.
pub(crate) type StoreReload =
    Arc<dyn Fn(&ConfigWriteGuard<'_>) -> Result<(), String> + Send + Sync>;

/// Every field is a shared handle, so clones point at the same state.
#[derive(Clone, Default)]
pub struct ZoneState {
    pub store: Arc<onetdns_core::SnapshotCell<onetdns_authority::ZoneStore>>,
    pub settings: Arc<onetdns_core::SnapshotCell<AuthoritySettings>>,
    pub ledger: SharedLedger,
    pub notify: NotifySender,
    pub kick: Arc<NotifyKick>,
    pub(crate) catalog_serials: Arc<CatalogSerials>,
    pub(crate) parked_refresh: Arc<ParkedRefresh>,
    pub shutdown: Arc<Signal>,
}

impl ZoneState {
    /// Queues NOTIFY for every zone, as secondaries may have missed changes while it was down.
    pub fn start(
        cfg: &Config,
        config_path: Option<&std::path::Path>,
        lookup: Lookup,
        shutdown: &Arc<Signal>,
        service_cleanup: &ServiceCleanup,
    ) -> BoxResult<Self> {
        let settings = AuthoritySettings::new(cfg).map_err(|error| anyhow!(error))?;
        let (notify, notify_thread) =
            start_notify_dispatcher(&cfg.notify, &settings.tsig_keys, shutdown.clone())
                .with_context(|| "Could not start the DNS NOTIFY sender task")?;
        service_cleanup.track(notify_thread);
        let state = Self {
            notify,
            catalog_serials: Arc::new(CatalogSerials::beside(config_path)),
            shutdown: shutdown.clone(),
            ..Self::default()
        };
        read_sources(cfg, &[], shutdown, lookup)
            .and_then(|sources| {
                let mut ledger = state.ledger.lock_recover();
                state.rebuild(&mut ledger, cfg, settings, &sources)
            })
            .map_err(|error| anyhow!(error))?;
        Ok(state)
    }

    /// Does not read the zone sources: the zone watch does that.
    pub fn reload_from_config(
        &self,
        runtime_cfg: &Arc<onetdns_core::SnapshotCell<Config>>,
    ) -> StoreReload {
        let runtime = runtime_cfg.clone();
        let zones = self.clone();
        Arc::new(move |_held: &ConfigWriteGuard<'_>| -> Result<(), String> {
            let cfg = runtime.load();
            let settings = AuthoritySettings::new(&cfg)?;
            let mut ledger = zones.ledger.lock_recover();
            let sources: Vec<SourceRead> =
                ledger.running().into_iter().map(SourceRead::same).collect();
            zones.rebuild(&mut ledger, &cfg, settings, &sources)
        })
    }

    pub fn basis(&self, ledger: &ZoneLedger) -> Basis {
        let signers = self.settings.load().zone_signers.clone();
        ledger.basis(self.store.load_full(), signers)
    }

    /// Served only while the zones are as in `basis`, or changes meanwhile would be lost.
    pub fn build(
        &self,
        basis: &Basis,
        cfg: &Config,
        settings: &AuthoritySettings,
        sources: &[SourceRead],
    ) -> Result<ZoneBuild, String> {
        let given = sources
            .iter()
            .map(|source| {
                (
                    source.running().clone(),
                    source.zones(basis.given_by(source.running())),
                )
            })
            .collect();
        build_zone_store(
            cfg,
            &settings.tsig_keys,
            &settings.zone_signers,
            Served {
                store: &basis.store,
                signers: &basis.signers,
            },
            given,
            &self.catalog_serials,
        )
    }

    /// Under one lock, so an update never signs a zone with another config's keys.
    pub fn install(
        &self,
        ledger: &mut ZoneLedger,
        saved: SavedZones,
        settings: AuthoritySettings,
    ) -> Vec<(onetdns_proto::Name, u32)> {
        if let Some((origin, issued)) = saved.catalog {
            self.catalog_serials.record(issued, &origin, &saved.store);
        }
        self.settings.store(Arc::new(settings));
        ledger.run(saved.sources);
        replace_zone_store(&self.store, &mut ledger.journals, Arc::new(saved.store))
    }

    /// Nothing changes when it fails.
    fn rebuild(
        &self,
        ledger: &mut ZoneLedger,
        cfg: &Config,
        settings: AuthoritySettings,
        sources: &[SourceRead],
    ) -> Result<(), String> {
        let basis = self.basis(ledger);
        let saved = self.build(&basis, cfg, &settings, sources)?.save()?;
        for (origin, serial) in self.install(ledger, saved, settings) {
            self.notify.enqueue(&origin, serial);
        }
        Ok(())
    }

    /// The start first stops the running tasks, waiting for a transfer in progress.
    pub fn transfer_restart(&self, jobs: Arc<JobGroup>) -> StagedRestart {
        let zones = self.clone();
        Arc::new(move |next: &Config| -> Result<Start, String> {
            let refresh = StagedRefresh::new(next, tsig::keys(next)?).map_err(|error| {
                format!("Could not start the secondary zone refresh task: {error}")
            })?;
            let publisher = match served_catalog(next) {
                Some(origin) => {
                    let thread = ReadyThread::spawn("catalog-publish").map_err(|error| {
                        format!("Could not start the catalog publishing task: {error}")
                    })?;
                    Some((origin, thread))
                }
                None => None,
            };
            let (zones, jobs) = (zones.clone(), jobs.clone());
            Ok(Box::new(move || {
                let stop = jobs.restart();
                if let Some(thread) = refresh.start(&zones, stop.clone()) {
                    jobs.keep("secondary-refresh", thread);
                }
                if let Some((origin, thread)) = publisher {
                    let thread = thread.start(move || keep_catalog_current(zones, origin, &stop));
                    jobs.keep("catalog-publish", thread);
                }
            }))
        })
    }
}

#[cfg(test)]
#[path = "../tests/unit/root.rs"]
mod tests;
