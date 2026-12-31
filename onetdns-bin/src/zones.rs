mod api;
mod build;
mod catalog;
mod edit;
mod keeper;
mod ledger;
pub(crate) mod notify;
pub(crate) mod secondary;
pub(crate) mod signing;
mod sources;
#[cfg(test)]
#[path = "../tests/unit/zones/testing.rs"]
pub(crate) mod testing;
pub(crate) mod tsig;
mod watch;
mod window;
mod zonemd;

pub(crate) use api::zone_record_json;
pub(crate) use build::{check_zone_files, SavedZones, ZoneBuild};
pub(crate) use catalog::{catalog_members, CatalogSerials};
pub(crate) use edit::{
    change_zone, has_apex_dnskey, zone_records_without_closing_soa, Replaced, ZoneApplyResult,
};
pub(crate) use keeper::Keeper;
pub(crate) use ledger::{remove_zones, Basis, SharedLedger, ZoneLedger};
pub(crate) use sources::{check_sources, read_sources, source_keys, SourceRead};
pub(crate) use watch::spawn_zone_watch;
pub(crate) use zonemd::{zonemd_ok, ZonemdPolicy};

use std::sync::{Arc, Mutex};

use onetdns_config::Config;
use onetdns_core::signal::Signal;
use onetdns_core::MutexExt;

use crate::config::{ConfigWriteGuard, StagedRestart, Start};
use crate::error::{BoxResult, Context};
use crate::native;
use crate::native::config::{build_authority_settings, NativeHotState};
use crate::threads::{JobGroup, ReadyThread, ServiceCleanup};
use build::{build_zone_store, Served};
use catalog::{keep_catalog_current, served_catalog};
use notify::{start_notify_dispatcher, NotifySender};
use secondary::{ParkedRefresh, StagedRefresh};
use signing::{load_zone_signer, SharedZoneSigners, ZoneSigningCtx};

/// RFC 1982: serials wrap, so a plain comparison is wrong.
pub(crate) fn serial_gt(a: u32, b: u32) -> bool {
    a != b && a.wrapping_sub(b) < 0x8000_0000
}

/// Every path that changes a zone must read, compute and swap under this lock.
pub(crate) fn swap_zone(
    store: &onetdns_core::SnapshotCell<onetdns_authority::ZoneStore>,
    _held: &mut ZoneJournalMap,
    zone: onetdns_authority::Zone,
) {
    store.update(|current| current.with_changes(&[], vec![zone]));
}

/// Keyed by the zone name's wire form.
pub(crate) type ZoneJournalMap = std::collections::HashMap<Vec<u8>, native::ZoneJournal>;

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
#[derive(Clone)]
pub(crate) struct ZoneState {
    pub(crate) store: Arc<onetdns_core::SnapshotCell<onetdns_authority::ZoneStore>>,
    pub(crate) signers: SharedZoneSigners,
    pub(crate) ledger: SharedLedger,
    pub(crate) notify: NotifySender,
    pub(crate) catalog_serials: Arc<CatalogSerials>,
    pub(crate) parked_refresh: Arc<ParkedRefresh>,
    pub(crate) shutdown: Arc<Signal>,
}

impl ZoneState {
    /// Queues NOTIFY for every zone, as secondaries may have missed changes while it was down.
    pub(crate) fn start(
        cfg: &Config,
        config_path: Option<&std::path::Path>,
        tsig_keys: &tsig::TsigKeys,
        shutdown: &Arc<Signal>,
        service_cleanup: &ServiceCleanup,
    ) -> BoxResult<Self> {
        let signers = cfg
            .zones
            .iter()
            .filter(|zone| zone.dnssec_sign)
            .map(|zone| {
                let origin = onetdns_proto::Name::from_str(&zone.origin)
                    .map_err(|_| format!("Invalid DNS zone name: {}", zone.origin))?;
                Ok((origin, load_zone_signer(zone)?))
            })
            .collect::<Result<Vec<_>, String>>()
            .map_err(|error| crate::anyhow!(error))?;
        let (notify, notify_thread) =
            start_notify_dispatcher(&cfg.notify, tsig_keys, shutdown.clone())
                .with_context(|| "Could not start the DNS NOTIFY sender task")?;
        service_cleanup.track(notify_thread);
        let state = Self {
            store: Arc::new(onetdns_core::SnapshotCell::from_pointee(Default::default())),
            signers: Arc::new(onetdns_core::SnapshotCell::from_pointee(Vec::new())),
            ledger: Arc::default(),
            notify,
            catalog_serials: Arc::new(CatalogSerials::beside(config_path)),
            parked_refresh: Arc::default(),
            shutdown: shutdown.clone(),
        };
        read_sources(cfg, &[], shutdown)
            .and_then(|sources| {
                let mut ledger = state.ledger.lock_recover();
                state.rebuild(&mut ledger, cfg, tsig_keys, Arc::new(signers), &sources)
            })
            .map_err(|error| crate::anyhow!(error))?;
        Ok(state)
    }

    /// Does not read the zone sources: the zone watch does that.
    pub(crate) fn reload_from_config(
        &self,
        runtime_cfg: &Arc<onetdns_core::SnapshotCell<Config>>,
        native_hot_state: &Arc<Mutex<Option<NativeHotState>>>,
    ) -> StoreReload {
        let runtime = runtime_cfg.clone();
        let zones = self.clone();
        let hot_state = native_hot_state.clone();
        Arc::new(move |_held: &ConfigWriteGuard<'_>| -> Result<(), String> {
            let cfg = runtime.load();
            let settings = build_authority_settings(&cfg)?;
            let native = hot_state.lock_recover().clone();
            let mut ledger = zones.ledger.lock_recover();
            let sources: Vec<SourceRead> =
                ledger.running().into_iter().map(SourceRead::same).collect();
            zones.rebuild(
                &mut ledger,
                &cfg,
                &settings.tsig_keys,
                Arc::new(settings.zone_signers.clone()),
                &sources,
            )?;
            if let Some(state) = native.as_ref() {
                state.authority.store(Arc::new(settings));
            }
            Ok(())
        })
    }

    /// The ledger stays locked until the build is served, or changes meanwhile would be lost.
    pub(crate) fn build(
        &self,
        ledger: &ZoneLedger,
        cfg: &Config,
        tsig_keys: &tsig::TsigKeys,
        signers: &[(onetdns_proto::Name, ZoneSigningCtx)],
        sources: &[SourceRead],
    ) -> Result<ZoneBuild, String> {
        let store = self.store.load();
        let given = sources
            .iter()
            .map(|source| (source.running().clone(), source.zones(ledger, &store)))
            .collect();
        build_zone_store(
            cfg,
            tsig_keys,
            signers,
            Served {
                store: &store,
                signers: &self.signers.load(),
            },
            given,
            &self.catalog_serials,
        )
    }

    pub(crate) fn install(
        &self,
        ledger: &mut ZoneLedger,
        saved: SavedZones,
        signers: Arc<Vec<(onetdns_proto::Name, ZoneSigningCtx)>>,
    ) -> Vec<(onetdns_proto::Name, u32)> {
        if let Some((origin, issued)) = saved.catalog {
            self.catalog_serials.record(issued, &origin, &saved.store);
        }
        self.signers.store(signers);
        ledger.run(saved.sources);
        replace_zone_store(&self.store, &mut ledger.journals, Arc::new(saved.store))
    }

    /// Nothing changes when it fails.
    fn rebuild(
        &self,
        ledger: &mut ZoneLedger,
        cfg: &Config,
        tsig_keys: &tsig::TsigKeys,
        signers: Arc<Vec<(onetdns_proto::Name, ZoneSigningCtx)>>,
        sources: &[SourceRead],
    ) -> Result<(), String> {
        let saved = self
            .build(ledger, cfg, tsig_keys, &signers, sources)?
            .save()?;
        for (origin, serial) in self.install(ledger, saved, signers) {
            self.notify.enqueue(&origin, serial);
        }
        Ok(())
    }

    /// The start first stops the running tasks, waiting for a transfer in progress.
    pub(crate) fn transfer_restart(
        &self,
        jobs: Arc<JobGroup>,
        kick: Arc<native::NotifyKick>,
    ) -> StagedRestart {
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
            let (zones, jobs, kick) = (zones.clone(), jobs.clone(), kick.clone());
            Ok(Box::new(move || {
                let stop = jobs.restart();
                if let Some(thread) = refresh.start(&zones, kick, stop.clone()) {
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
#[path = "../tests/unit/zones.rs"]
mod tests;
