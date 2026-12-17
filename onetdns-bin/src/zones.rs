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
mod window;
mod zonemd;

pub(crate) use api::{resolve_zone_name, zone_api_target, zone_record_json, zone_record_value};
pub(crate) use build::{build_zone_store, Served, ZoneBuild};
pub(crate) use catalog::{catalog_members, CatalogSerials};
pub(crate) use edit::{
    apply_zone_mutation, apply_zone_mutation_locked, ensure_zone_file_unchanged, has_apex_dnskey,
    install_zone, rebuild_zone, zone_records_without_closing_soa, Replaced,
};
pub(crate) use file_watch::{configured_zone_files, spawn_zone_file_watch};
pub(crate) use sources::zone_source_specs;
pub(crate) use zonemd::{zonemd_ok, ZonemdPolicy};

use std::sync::{Arc, Mutex};

use onetdns_config::Config;
use onetdns_core::MutexExt;

use crate::config::{config_write_lock, RestartHook};
use crate::error::{BoxResult, Context};
use crate::native;
use crate::native::config::{build_authority_settings, NativeHotState};
use crate::threads::{JobGroup, ServiceCleanup};
use catalog::{served_catalog, spawn_catalog_publisher};
use notify::{start_notify_dispatcher, NotifySender};
use secondary::{spawn_secondary_refresh, ParkedRefresh};
use signing::{load_zone_signer, SharedZoneSigners};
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

/// Also drops the zones' IXFR journals, and removes them all in one store change. `journals` is the
/// locked ZoneJournals, under the same rule as `swap_zone`.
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

/// The new store is reread from the sources. A zone keeps its IXFR journal only if it keeps its
/// serial and was read from the same text; otherwise the journal ends at content no longer served.
/// Returns the zones that are new or whose serial changed, with that serial, for NOTIFY once the
/// new store stands.
///
/// `journals` must stay locked while the new store is built: a dynamic update arriving meanwhile is
/// lost unless saved before the sources are reread.
pub(crate) fn replace_zone_store(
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
                old.soa().serial == new.soa().serial && old.source_digest() == new.source_digest()
            })
    });
    let mut changed = Vec::new();
    for zone in next.zones() {
        let old = current.zone_exact(zone.origin());
        if let Some(old) = old {
            warn_on_stale_serial(old, zone);
        }
        if old.is_none_or(|old| old.soa().serial != zone.soa().serial) {
            changed.push((zone.origin().clone(), zone.soa().serial));
        }
    }
    store.store(next);
    changed
}

/// `new` replaces `old`. Secondaries take a zone only under a higher serial, so they never take a
/// change made without one, nor anything under a serial lower than `old`'s.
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
        && old
            .source_digest()
            .zip(new.source_digest())
            .is_some_and(|(old, new)| old != new)
    {
        onetdns_core::warn!(
            event = "authority.zone_serial_unchanged",
            %zone,
            serial = now,
            "DNS zone changed without a new SOA serial; secondaries keep the previous content until the serial goes up"
        );
    }
}

/// Rebuilds the zone store from the config: after a key roll, or after a zone file the config names
/// changed.
pub(crate) type StoreReload = Arc<dyn Fn() -> Result<(), String> + Send + Sync>;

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
    pub(crate) parked_refresh: Arc<ParkedRefresh>,
}

impl ZoneState {
    /// Reads the signing keys, builds the store, then starts NOTIFY and the source watchers. Every
    /// zone loaded at start is queued for NOTIFY, so secondaries do not miss changes made while the
    /// server was down.
    pub(crate) fn start(
        cfg: &Config,
        config_path: Option<&std::path::Path>,
        tsig_keys: &tsig::TsigKeys,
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
        let (store, sources) =
            build_zone_store(cfg, tsig_keys, &signers.load(), None, &catalog_serials)
                .and_then(ZoneBuild::into_served)
                .map_err(|error| crate::anyhow!(error))?;
        let store = Arc::new(onetdns_core::SnapshotCell::new(Arc::new(store)));

        let (notify, notify_thread) =
            start_notify_dispatcher(&cfg.notify, tsig_keys, shutdown.clone())
                .with_context(|| "Could not start the DNS NOTIFY sender task")?;
        service_cleanup.track(notify_thread);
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
            parked_refresh: Arc::default(),
        };
        state
            .reconcile_watchers(cfg, sources, shutdown, &service_cleanup.tracker())
            .map_err(std::io::Error::other)?;
        Ok(state)
    }

    /// Returns a function that rebuilds the signing keys and store from the whole config and swaps
    /// them. Not one source alone, because signing, TSIG, and ZONEMD policy exist only on the
    /// config build path. Zones signed again under a new serial are saved first, and zones that are
    /// new or whose serial changed are queued for NOTIFY.
    ///
    /// `native_hot_state` also swaps the query handler's authority settings; before the handler
    /// exists, only the store is swapped.
    pub(crate) fn reload_from_config(
        &self,
        runtime_cfg: &Arc<onetdns_core::SnapshotCell<Config>>,
        native_hot_state: &Arc<Mutex<Option<NativeHotState>>>,
    ) -> StoreReload {
        let runtime = runtime_cfg.clone();
        let zones = self.clone();
        let hot_state = native_hot_state.clone();
        Arc::new(move || -> Result<(), String> {
            let _write_guard = config_write_lock().lock();
            let cfg = runtime.load();
            let settings = build_authority_settings(&cfg)?;
            let native = hot_state.lock_recover().clone();
            let mut journals = zones.journal.lock_recover();
            zones.rebuild(
                &mut journals,
                &cfg,
                &settings.tsig_keys,
                Arc::new(settings.zone_signers.clone()),
            )?;
            if let Some(state) = native.as_ref() {
                state.authority.store(Arc::new(settings));
            }
            Ok(())
        })
    }

    /// Builds `cfg` over the zones served now and serves the result, with `signers` as the keys
    /// `cfg` signs with. Zones signed again under a new serial are saved first, and zones that are
    /// new or whose serial changed are queued for NOTIFY. Nothing changes when the build fails.
    ///
    /// `journals` stays locked from the read of the sources to the swap: a dynamic update arriving
    /// after the read is not in the new store and would be lost by the swap.
    pub(crate) fn rebuild(
        &self,
        journals: &mut ZoneJournalMap,
        cfg: &Config,
        tsig_keys: &tsig::TsigKeys,
        signers: Arc<Vec<(onetdns_proto::Name, signing::ZoneSigningCtx)>>,
    ) -> Result<(), String> {
        let (store, _) = build_zone_store(
            cfg,
            tsig_keys,
            &signers,
            Some(Served {
                store: &self.store.load(),
                signers: &self.signers.load(),
            }),
            &self.catalog_serials,
        )?
        .into_served()?;
        self.signers.store(signers);
        for (origin, serial) in replace_zone_store(&self.store, journals, Arc::new(store)) {
            self.notify.enqueue(&origin, serial);
        }
        Ok(())
    }

    /// Serves `cfg` again after an apply served zones built from another config and then failed.
    /// Secondaries may have taken those zones, so `cfg` is built over them: a zone signed again
    /// moves past the serial they hold. When that build fails, `before` is served as it was.
    pub(crate) fn revert(
        &self,
        journals: &mut ZoneJournalMap,
        cfg: &Config,
        signers: Arc<Vec<(onetdns_proto::Name, signing::ZoneSigningCtx)>>,
        before: Arc<onetdns_authority::ZoneStore>,
    ) -> Result<(), String> {
        tsig::keys(cfg)
            .and_then(|tsig_keys| self.rebuild(journals, cfg, &tsig_keys, signers.clone()))
            .map_err(|error| {
                self.signers.store(signers);
                replace_zone_store(&self.store, journals, before);
                format!("Could not build the DNS zones of the previous configuration again, so they went back to the serials served before the change: {error}")
            })
    }

    /// Returns the task that restarts zone exchange with other servers on a new config: secondary
    /// refresh, which also follows catalogs, and upkeep of the catalog this server publishes. Each
    /// restart first stops the running tasks, waiting for a transfer in progress. The new refresh
    /// keeps the times of the zones the stopped one tracked, and stops serving the transferred zones
    /// the new config no longer keeps.
    pub(crate) fn transfer_restart(
        &self,
        jobs: Arc<JobGroup>,
        kick: Arc<native::NotifyKick>,
    ) -> RestartHook {
        let zones = self.clone();
        Arc::new(move |next: &Config| -> Result<(), String> {
            let stop = jobs.restart();
            let refresh = spawn_secondary_refresh(
                next,
                tsig::keys(next)?,
                &zones,
                kick.clone(),
                stop.clone(),
            )
            .map_err(|error| format!("Could not start the secondary zone refresh task: {error}"))?;
            if let Some(thread) = refresh {
                jobs.keep("secondary-refresh", thread);
            }
            if let Some(origin) = served_catalog(next) {
                let thread =
                    spawn_catalog_publisher(zones.clone(), origin, stop).map_err(|error| {
                        format!("Could not start the catalog publishing task: {error}")
                    })?;
                jobs.keep("catalog-publish", thread);
            }
            Ok(())
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::zones::testing::{serving, tiny_zone, tiny_zone_text};

    #[test]
    fn serial_gt_rfc1982() {
        assert!(serial_gt(2, 1));
        assert!(!serial_gt(1, 2));
        assert!(!serial_gt(5, 5));
        assert!(serial_gt(0, u32::MAX), "랩어라운드: 0 > MAX");
    }

    #[test]
    /// A secondary behind the served serial asks for the journal, and must end at what is served: a
    /// file edited without a serial change leaves a journal that ends at the old content.
    fn replacing_the_store_keeps_journals_only_for_unchanged_zones() {
        let read = |origin: &str, text: &str| {
            onetdns_authority::parse_zone(text, origin)
                .unwrap()
                .with_source_digest(onetdns_authority::source::SourceDigest::of(text.as_bytes()))
        };
        let reread = tiny_zone_text("reread.test", 1);
        let edited = tiny_zone_text("edited.test", 1);
        let zones = ["same.test", "bumped.test", "gone.test"]
            .into_iter()
            .map(|origin| tiny_zone(origin, 1))
            .chain([read("reread.test", &reread), read("edited.test", &edited)])
            .collect();
        let store = onetdns_core::SnapshotCell::new(Arc::new(zones));
        let key = |origin: &str| {
            onetdns_proto::Name::from_str(origin)
                .unwrap()
                .canonical_key()
        };
        let origins = [
            "same.test",
            "reread.test",
            "edited.test",
            "bumped.test",
            "gone.test",
        ];
        let mut journals = ZoneJournalMap::new();
        for origin in origins {
            journals.insert(key(origin), native::ZoneJournal::default());
        }

        let next = onetdns_authority::ZoneStore::from_iter([
            tiny_zone("same.test", 1),
            read("reread.test", &reread),
            read("edited.test", &format!("{edited}www IN A 192.0.2.2\n")),
            tiny_zone("bumped.test", 2),
        ]);
        replace_zone_store(&store, &mut journals, Arc::new(next));

        let kept: Vec<&str> = origins
            .into_iter()
            .filter(|origin| journals.contains_key(&key(origin)))
            .collect();
        assert_eq!(
            kept,
            ["same.test", "reread.test"],
            "serial 과 읽은 내용이 그대로인 영역만 저널을 남겨야 합니다"
        );
        assert_eq!(store.load().len(), 4);
    }

    #[test]
    /// Secondaries hear of a rebuilt zone only through NOTIFY or their refresh timer, and an
    /// unchanged serial gives them nothing to transfer.
    fn replacing_the_store_announces_new_zones_and_new_serials() {
        let zones = ["same.test", "bumped.test", "gone.test"]
            .into_iter()
            .map(|origin| tiny_zone(origin, 1))
            .collect();
        let store = onetdns_core::SnapshotCell::new(Arc::new(zones));
        let next = onetdns_authority::ZoneStore::from_iter([
            tiny_zone("same.test", 1),
            tiny_zone("bumped.test", 2),
            tiny_zone("new.test", 7),
        ]);
        let mut announced: Vec<(String, u32)> =
            replace_zone_store(&store, &mut ZoneJournalMap::new(), Arc::new(next))
                .into_iter()
                .map(|(origin, serial)| (origin.to_ascii_lower(), serial))
                .collect();
        announced.sort();
        assert_eq!(
            announced,
            [("bumped.test".to_string(), 2), ("new.test".to_string(), 7)],
            "새 영역과 serial 이 바뀐 영역만 알려야 합니다"
        );
    }

    #[test]
    /// A zone file edit or a key roll rebuilds the whole store, and only the zones whose serial
    /// changed are worth a transfer.
    fn a_store_reload_notifies_the_zones_whose_serial_changed() {
        let dir = std::env::temp_dir().join(format!("onetdns-store-reload-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let file = |origin: &str| dir.join(format!("{origin}.zone"));
        for origin in ["edited.test", "kept.test"] {
            std::fs::write(file(origin), tiny_zone_text(origin, 1)).unwrap();
        }
        let cfg = Config {
            zones: ["edited.test", "kept.test"]
                .map(|origin| onetdns_config::ZoneConfig {
                    origin: origin.to_string(),
                    file: Some(file(origin)),
                    ..Default::default()
                })
                .into(),
            ..Config::default()
        };
        let serials = CatalogSerials::beside(None);
        let (store, _) = build_zone_store(&cfg, &Default::default(), &[], None, &serials)
            .and_then(ZoneBuild::into_served)
            .unwrap();
        // What a catalog transfer gave: kept, and not announced again.
        let member =
            tiny_zone("member.test", 1).with_source_name(Arc::from("member of catalog.test"));
        assert!(secondary::is_transferred(&member));
        let zones = serving(store.with_changes(&[], vec![member]), serials);
        let reload = zones.reload_from_config(
            &Arc::new(onetdns_core::SnapshotCell::new(Arc::new(cfg))),
            &Arc::new(Mutex::new(None)),
        );

        std::fs::write(file("edited.test"), tiny_zone_text("edited.test", 2)).unwrap();
        reload().unwrap();
        assert_eq!(
            zones.notify.queued(),
            [("edited.test".to_string(), 2)],
            "serial 이 바뀐 영역만 알려야 합니다"
        );
        assert!(
            zones
                .store
                .load()
                .zone_exact(&onetdns_proto::Name::from_str("member.test").unwrap())
                .is_some(),
            "재적재가 전송받은 영역을 버렸습니다"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    /// A ZSK rollover step reaches the zones through this reload, which must sign them under a new
    /// serial that the file keeps; a reload with nothing changed leaves them alone.
    fn a_store_reload_signs_a_zone_again_under_a_new_serial_only_when_its_keys_changed() {
        let dir = std::env::temp_dir().join(format!("onetdns-key-reload-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join("signed.test.zone");
        std::fs::write(&file, tiny_zone_text("signed.test", 1)).unwrap();
        let cfg = Config {
            zones: vec![onetdns_config::ZoneConfig {
                origin: "signed.test".to_string(),
                file: Some(file.clone()),
                dnssec_sign: true,
                ..Default::default()
            }],
            ..Config::default()
        };
        let zones = serving(
            onetdns_authority::ZoneStore::default(),
            CatalogSerials::beside(None),
        );
        let reload = zones.reload_from_config(
            &Arc::new(onetdns_core::SnapshotCell::new(Arc::new(cfg))),
            &Arc::new(Mutex::new(None)),
        );
        let origin = onetdns_proto::Name::from_str("signed.test").unwrap();
        let served = || {
            zones
                .store
                .load()
                .zone_exact(&origin)
                .map(|zone| zone.soa().serial)
        };
        let saved = || {
            let text = std::fs::read_to_string(&file).unwrap();
            onetdns_authority::parse_zone(&text, "signed.test")
                .unwrap()
                .soa()
                .serial
        };

        reload().unwrap();
        assert_eq!(
            (served(), saved()),
            (Some(2), 2),
            "이 서버가 저장한 적 없는 파일의 serial 을 넘어 저장하지 않았습니다"
        );
        reload().unwrap();
        assert_eq!(served(), Some(2), "키가 그대로인데 serial 을 올렸습니다");

        // What a rollover step does to the key file.
        let key = onetdns_dnssec::sign::ZoneSigner::generate(origin.clone(), [7; 32])
            .to_pkcs8_pem()
            .unwrap();
        std::fs::write(dir.join("signed.test.zone.key"), key.as_bytes()).unwrap();
        reload().unwrap();
        assert_eq!(
            served(),
            Some(3),
            "키를 바꾸고도 serial 을 올리지 않았습니다"
        );
        assert_eq!(saved(), 3, "올린 serial 을 파일에 적지 않았습니다");
        assert_eq!(zones.notify.queued(), [("signed.test".to_string(), 3)]);
        reload().unwrap();
        assert_eq!(served(), Some(3), "저장한 영역을 다시 서명했습니다");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    /// A failed apply served the zone signed with its new keys before it was undone, and a
    /// secondary may have taken it. Going back to the serial before would leave that secondary
    /// ahead, and the old keys under the served serial would give it signatures this server lacks.
    fn reverting_signs_a_zone_again_past_the_serial_just_served() {
        let dir = std::env::temp_dir().join(format!("onetdns-revert-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join("signed.test.zone");
        std::fs::write(&file, tiny_zone_text("signed.test", 1)).unwrap();
        let cfg = Config {
            zones: vec![onetdns_config::ZoneConfig {
                origin: "signed.test".to_string(),
                file: Some(file.clone()),
                dnssec_sign: true,
                ..Default::default()
            }],
            ..Config::default()
        };
        let origin = onetdns_proto::Name::from_str("signed.test").unwrap();
        let keys = |seed: u8| {
            let signer = onetdns_dnssec::sign::ZoneSigner::generate(origin.clone(), [seed; 32]);
            Arc::new(vec![(
                origin.clone(),
                signing::ZoneSigningCtx::nsec(signer),
            )])
        };
        let (old_keys, new_keys) = (keys(1), keys(2));
        let serials = CatalogSerials::beside(None);
        let (store, _) = build_zone_store(&cfg, &Default::default(), &old_keys, None, &serials)
            .and_then(ZoneBuild::into_served)
            .unwrap();
        let zones = serving(store, serials);
        zones.signers.store(old_keys.clone());
        let before = zones.store.load_full();
        let mut journals = zones.journal.lock_recover();
        zones
            .rebuild(&mut journals, &cfg, &Default::default(), new_keys)
            .unwrap();
        let served = || zones.store.load().zone_exact(&origin).unwrap().clone();
        assert_eq!(served().soa().serial, 3);

        zones
            .revert(&mut journals, &cfg, old_keys.clone(), before)
            .unwrap();
        assert_eq!(
            served().soa().serial,
            4,
            "되돌린 영역이 방금 답한 serial 을 넘지 않았습니다"
        );
        assert_eq!(
            served().records_of_type(onetdns_proto::RecordType(48)),
            old_keys[0]
                .1
                .signer
                .dnskey_records(onetdns_dnssec::sign::DNSKEY_TTL),
            "이전 설정의 키로 서명하지 않았습니다"
        );
        let saved = std::fs::read_to_string(&file).unwrap();
        assert_eq!(
            onetdns_authority::parse_zone(&saved, "signed.test")
                .unwrap()
                .soa()
                .serial,
            4,
            "되돌린 영역을 파일에 적지 않았습니다"
        );
        assert!(Arc::ptr_eq(zones.signers.load().as_arc(), &old_keys));
        assert_eq!(zones.notify.queued(), [("signed.test".to_string(), 4)]);
        drop(journals);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    /// Going back must leave a store to serve even when the previous config no longer builds.
    fn reverting_serves_the_store_from_before_when_the_config_cannot_be_built() {
        let zones = serving(
            onetdns_authority::ZoneStore::from_iter([tiny_zone("kept.test", 2)]),
            CatalogSerials::beside(None),
        );
        let before = Arc::new(onetdns_authority::ZoneStore::from_iter([tiny_zone(
            "kept.test",
            1,
        )]));
        let cfg = Config {
            zones: vec![onetdns_config::ZoneConfig {
                origin: "kept.test".to_string(),
                file: Some(std::env::temp_dir().join("onetdns-revert-missing.zone")),
                ..Default::default()
            }],
            ..Config::default()
        };
        let reverted = zones.revert(
            &mut zones.journal.lock_recover(),
            &cfg,
            Arc::new(Vec::new()),
            before.clone(),
        );
        assert!(
            reverted.is_err(),
            "다시 구성하지 못한 것을 알리지 않았습니다"
        );
        assert!(
            Arc::ptr_eq(zones.store.load().as_arc(), &before),
            "적용 전의 저장소로 돌아가지 않았습니다"
        );
    }

    #[test]
    /// The refresh restarts even on a config that transfers nothing, so what an old one transferred
    /// is not served on.
    fn a_transfer_restart_drops_what_the_new_config_does_not_transfer() {
        let member =
            tiny_zone("member.test", 1).with_source_name(Arc::from("member of catalog.test"));
        assert!(secondary::is_transferred(&member));
        let zones = serving(
            onetdns_authority::ZoneStore::from_iter([tiny_zone("configured.test", 1), member]),
            CatalogSerials::beside(None),
        );
        let jobs = Arc::new(JobGroup::default());
        let restart = zones.transfer_restart(jobs.clone(), Arc::new(native::NotifyKick::default()));
        restart(&Config::default()).unwrap();
        jobs.retire_all();
        let store = zones.store.load();
        let name = |origin: &str| onetdns_proto::Name::from_str(origin).unwrap();
        assert!(
            store.zone_exact(&name("member.test")).is_none(),
            "설정에 없는 카탈로그의 구성원을 계속 내놓았습니다"
        );
        assert!(store.zone_exact(&name("configured.test")).is_some());
    }

    #[test]
    /// The restart hook is what starts catalog upkeep; without it a zone that arrives while serving
    /// stays out of the catalog until the next config change.
    fn the_transfer_restart_keeps_the_published_catalog_current() {
        let origin = onetdns_proto::Name::from_str("catalog.test").unwrap();
        let serials = CatalogSerials::beside(None);
        let only_a = onetdns_authority::ZoneStore::from_iter([tiny_zone("a.test", 1)]);
        let stale = catalog::catalog_zone(&only_a, &origin, &serials, 1_700_000_000).unwrap();
        let stale_serial = stale.soa().serial;
        let zones = serving(
            only_a.with_changes(&[], vec![tiny_zone("b.test", 1), stale]),
            serials,
        );
        let jobs = Arc::new(JobGroup::default());
        let restart = zones.transfer_restart(jobs.clone(), Arc::new(native::NotifyKick::default()));
        restart(&Config {
            catalog_serve: Some("catalog.test".to_string()),
            ..Config::default()
        })
        .unwrap();

        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
        while zones.store.load().zone_exact(&origin).unwrap().soa().serial == stale_serial {
            assert!(
                std::time::Instant::now() < deadline,
                "재시작 훅이 카탈로그 게시 작업을 띄우지 않았습니다"
            );
            std::thread::sleep(std::time::Duration::from_millis(50));
        }
        jobs.retire_all();
    }
}
