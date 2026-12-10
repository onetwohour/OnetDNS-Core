//! Authoritative zone store: builds it, watches zone sources and swaps changed zones, and applies
//! zone edits from the management API.

mod api;
mod build;
mod catalog;
mod edit;
mod file_watch;
/// NOTIFY to secondaries.
pub(crate) mod notify;
/// Secondary zone transfers and refresh.
pub(crate) mod secondary;
/// Zone signing keys and ZSK rollover.
pub(crate) mod signing;
mod sources;
#[cfg(test)]
mod testing;
/// TSIG keys from the config.
pub(crate) mod tsig;
mod zonemd;

pub(crate) use api::{resolve_zone_name, zone_api_target, zone_record_json, zone_record_value};
pub(crate) use build::{build_zone_store, ZoneBuild};
pub(crate) use catalog::{catalog_members, CatalogSerials};
pub(crate) use edit::{
    apply_zone_mutation, apply_zone_mutation_locked, ensure_zone_file_unchanged, install_zone,
    rebuild_zone, zone_records_without_closing_soa, Replaced,
};
pub(crate) use file_watch::{configured_zone_files, spawn_zone_file_watch};
pub(crate) use sources::zone_source_specs;
pub(crate) use zonemd::{zonemd_ok, ZonemdPolicy};

use std::sync::{Arc, Mutex};

use onetdns_config::Config;
use onetdns_core::MutexExt;

use crate::config::config_write_lock;
use crate::error::{BoxResult, Context};
use crate::native;
use crate::native::config::{build_authority_settings, NativeHotState};
use crate::threads::ServiceCleanup;
use notify::{start_notify_dispatcher, NotifySender};
use signing::{load_zone_signer, SharedZoneSigners, ZoneKeyReload};
use sources::ZoneWatchers;

/// RFC 1982 serial arithmetic: serials wrap, so a plain comparison is wrong.
pub(crate) fn serial_gt(a: u32, b: u32) -> bool {
    a != b && a.wrapping_sub(b) < 0x8000_0000
}

/// `_held` is the locked ZoneJournals, taken only as proof. Every path that changes a zone must
/// read, compute, and swap under this lock; swapping outside it would let a dynamic update
/// overwrite a change that arrived between its read and its swap.
pub(crate) fn swap_zone(
    store: &onetdns_core::SnapshotCell<onetdns_authority::ZoneStore>,
    _held: &mut ZoneJournalMap,
    zone: onetdns_authority::Zone,
) {
    store.update(|current| current.with_changes(&[], vec![zone]));
}

/// Also drops the zones' IXFR journals. One store rebuild covers them all, since each rebuild copies
/// every zone. `journals` is the locked ZoneJournals, under the same rule as `swap_zone`.
pub(crate) fn remove_zones(
    store: &onetdns_core::SnapshotCell<onetdns_authority::ZoneStore>,
    journals: &mut ZoneJournalMap,
    origins: &[onetdns_proto::Name],
) {
    for origin in origins {
        journals.remove(&origin.canonical_key());
    }
    store.update(|current| current.with_changes(origins, Vec::new()));
}

/// Keyed by the zone name's wire form.
pub(crate) type ZoneJournalMap = std::collections::HashMap<Vec<u8>, native::ZoneJournal>;

/// The IXFR journals and the zone change lock. This Mutex is the only lock for changing the zone
/// store: dynamic update, the management API, source watchers, secondary transfers, and config
/// rebuilds all take it.
///
/// It may be taken while holding an outer lock such as the config lock. While holding it, take only
/// locks that never come back for it, such as the NOTIFY queue.
pub(crate) type ZoneJournals = Arc<Mutex<ZoneJournalMap>>;

/// The new store is reread from the sources, so old IXFR journals of changed zones do not lead to
/// the new serials; journals of zones whose serial changed or that disappeared are dropped.
///
/// `journals` must stay locked while the new store is built: a dynamic update arriving meanwhile is
/// lost unless saved before the sources are reread.
pub(crate) fn replace_zone_store(
    store: &onetdns_core::SnapshotCell<onetdns_authority::ZoneStore>,
    journals: &mut ZoneJournalMap,
    next: Arc<onetdns_authority::ZoneStore>,
) {
    let current = store.load();
    journals.retain(|key, _| {
        let serial = |zones: &onetdns_authority::ZoneStore| {
            zones.zone_exact_key(key).map(|zone| zone.soa().serial)
        };
        serial(&current).is_some_and(|serial_now| serial(&next) == Some(serial_now))
    });
    store.store(next);
}

/// Authoritative zone state for one generation. Hot apply, the management API, re-signing, and file
/// watchers change the same store and signing keys. Every field is a shared handle, so clones point
/// at the same state.
#[derive(Clone)]
pub(crate) struct ZoneState {
    pub(crate) store: Arc<onetdns_core::SnapshotCell<onetdns_authority::ZoneStore>>,
    pub(crate) signers: SharedZoneSigners,
    pub(crate) journal: ZoneJournals,
    pub(crate) notify: NotifySender,
    pub(crate) watchers: Arc<ZoneWatchers>,
    pub(crate) catalog_serials: Arc<CatalogSerials>,
}

impl ZoneState {
    /// Reads the signing keys, builds the store, then starts NOTIFY and the source watchers. Every
    /// zone loaded at start is queued for NOTIFY, so secondaries do not miss changes made while the
    /// server was down.
    pub(crate) fn start(
        cfg: &Config,
        config_path: Option<&std::path::Path>,
        tsig_keys: &[onetdns_dnssec::tsig::TsigKey],
        shutdown: &Arc<std::sync::atomic::AtomicBool>,
        service_cleanup: &ServiceCleanup,
    ) -> BoxResult<Self> {
        let signers: SharedZoneSigners = Arc::new(onetdns_core::SnapshotCell::new(Arc::new(
            cfg.zones
                .iter()
                .filter(|z| z.dnssec_sign)
                .map(|zone| {
                    let origin = onetdns_proto::Name::from_str(&zone.origin)
                        .map_err(|_| format!("Invalid DNS zone name: {}", zone.origin))?;
                    Ok((origin, load_zone_signer(zone)?))
                })
                .collect::<Result<Vec<_>, String>>()
                .map_err(|error| crate::anyhow!(error))?,
        )));
        let catalog_serials = Arc::new(CatalogSerials::beside(config_path));
        let build = build_zone_store(cfg, tsig_keys, &signers.load(), None, &catalog_serials)
            .map_err(|error| crate::anyhow!(error))?;
        let store = Arc::new(onetdns_core::SnapshotCell::new(Arc::new(build.store)));

        let (notify, notify_thread) =
            start_notify_dispatcher(&cfg.notify, tsig_keys, shutdown.clone())
                .with_context(|| "Could not start the DNS NOTIFY sender task")?;
        if let Some(thread) = notify_thread {
            service_cleanup.track(thread);
        }
        {
            let loaded = store.load();
            for zone in loaded.zones() {
                notify.enqueue_zone(zone);
            }
        }

        let state = Self {
            store,
            signers,
            journal: Arc::new(Mutex::new(std::collections::HashMap::new())),
            notify,
            watchers: Arc::default(),
            catalog_serials,
        };
        state
            .reconcile_watchers(cfg, build.sources, shutdown, &service_cleanup.tracker())
            .map_err(std::io::Error::other)?;
        Ok(state)
    }

    /// Returns a function that rebuilds the signing keys and store from the whole config and swaps
    /// them. Not one source alone, because signing, TSIG, and ZONEMD policy exist only on the
    /// config build path. Zones it gets are queued for NOTIFY with their new serial.
    ///
    /// `native_hot_state` also swaps the query handler's authority settings; before the handler
    /// exists, only the store is swapped.
    pub(crate) fn reload_from_config(
        &self,
        runtime_cfg: &Arc<onetdns_core::SnapshotCell<Config>>,
        native_hot_state: &Arc<Mutex<Option<NativeHotState>>>,
    ) -> ZoneKeyReload {
        let runtime = runtime_cfg.clone();
        let signers = self.signers.clone();
        let store_slot = self.store.clone();
        let journal = self.journal.clone();
        let hot_state = native_hot_state.clone();
        let notify = self.notify.clone();
        let catalog_serials = self.catalog_serials.clone();
        Arc::new(
            move |rolled: &[onetdns_proto::Name]| -> Result<(), String> {
                let _write_guard = config_write_lock().lock_recover();
                let cfg = runtime.load();
                let settings = build_authority_settings(&cfg)?;
                let native = hot_state.lock_recover().clone();
                // The zone change lock is held while the sources are reread: a dynamic update
                // arriving after the read is not in the new store and would be lost by the swap.
                let mut journals = journal.lock_recover();
                let store = build_zone_store(
                    &cfg,
                    &settings.tsig_keys,
                    &settings.zone_signers,
                    Some(&*store_slot.load()),
                    &catalog_serials,
                )?
                .store;
                signers.store(Arc::new(settings.zone_signers.clone()));
                if let Some(state) = native.as_ref() {
                    state.authority.store(Arc::new(settings));
                }
                for origin in rolled {
                    if let Some(zone) = store.zone_exact(origin) {
                        notify.enqueue(origin, zone.soa().serial);
                    }
                }
                replace_zone_store(&store_slot, &mut journals, Arc::new(store));
                Ok(())
            },
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::zones::testing::tiny_zone;

    #[test]
    fn serial_gt_rfc1982() {
        assert!(serial_gt(2, 1));
        assert!(!serial_gt(1, 2));
        assert!(!serial_gt(5, 5));
        assert!(serial_gt(0, u32::MAX), "랩어라운드: 0 > MAX");
    }

    #[test]
    fn replacing_the_store_keeps_journals_only_for_unchanged_zones() {
        let mut zones = onetdns_authority::ZoneStore::new();
        for (origin, serial) in [("same.test", 1), ("bumped.test", 1), ("gone.test", 1)] {
            zones.add(tiny_zone(origin, serial));
        }
        let store = onetdns_core::SnapshotCell::new(Arc::new(zones));
        let key = |origin: &str| {
            onetdns_proto::Name::from_str(origin)
                .unwrap()
                .canonical_key()
        };
        let mut journals = ZoneJournalMap::new();
        for origin in ["same.test", "bumped.test", "gone.test"] {
            journals.insert(key(origin), native::ZoneJournal::default());
        }

        let mut next = onetdns_authority::ZoneStore::new();
        next.add(tiny_zone("same.test", 1));
        next.add(tiny_zone("bumped.test", 2));
        replace_zone_store(&store, &mut journals, Arc::new(next));

        assert!(journals.contains_key(&key("same.test")));
        assert!(!journals.contains_key(&key("bumped.test")));
        assert!(!journals.contains_key(&key("gone.test")));
        assert_eq!(store.load().zones().len(), 2);
    }
}
