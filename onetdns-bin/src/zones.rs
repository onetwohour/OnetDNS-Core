//! Authoritative zone store: builds it, watches what it was built from and swaps changed zones, and
//! applies zone edits from the management API.

mod api;
mod build;
mod catalog;
mod edit;
mod keeper;
mod ledger;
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

/// RFC 1982 serial arithmetic: serials wrap, so a plain comparison is wrong.
pub(crate) fn serial_gt(a: u32, b: u32) -> bool {
    a != b && a.wrapping_sub(b) < 0x8000_0000
}

/// `_held` is from the locked [`ZoneLedger`], taken only as proof. Every path that changes a zone
/// must read, compute, and swap under this lock; swapping outside it would let a dynamic update
/// overwrite a change that arrived between its read and its swap.
pub(crate) fn swap_zone(
    store: &onetdns_core::SnapshotCell<onetdns_authority::ZoneStore>,
    _held: &mut ZoneJournalMap,
    zone: onetdns_authority::Zone,
) {
    store.update(|current| current.with_changes(&[], vec![zone]));
}

/// The IXFR journals, keyed by the zone name's wire form.
pub(crate) type ZoneJournalMap = std::collections::HashMap<Vec<u8>, native::ZoneJournal>;

/// Serves `next`, built over what is served now. A zone keeps its IXFR journal only if it keeps its
/// serial and was read from the same text under the same default origin; otherwise the journal ends
/// at content no longer served. Returns what [`moved_zones`] does.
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

/// The zones of `next` that `current` lacks or holds under another serial, with their serial: those
/// a NOTIFY is worth sending for. Warns of the ones secondaries will not take.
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

/// Rebuilds the zone store from the config: after a key roll, or after a zone file the config names
/// changed. It runs under the config write lock, so it and a config apply replace the store in turn.
pub(crate) type StoreReload =
    Arc<dyn Fn(&ConfigWriteGuard<'_>) -> Result<(), String> + Send + Sync>;

/// Authoritative zone state for one generation. Hot apply, the management API, re-signing, and the
/// zone watch change the same store and signing keys. Every field is a shared handle, so clones
/// point at the same state.
#[derive(Clone)]
pub(crate) struct ZoneState {
    pub(crate) store: Arc<onetdns_core::SnapshotCell<onetdns_authority::ZoneStore>>,
    pub(crate) signers: SharedZoneSigners,
    pub(crate) ledger: SharedLedger,
    pub(crate) notify: NotifySender,
    pub(crate) catalog_serials: Arc<CatalogSerials>,
    pub(crate) parked_refresh: Arc<ParkedRefresh>,
}

impl ZoneState {
    /// Reads the signing keys and the zone sources and builds the store. Every zone is queued for
    /// NOTIFY, so secondaries do not miss changes made while the server was down.
    pub(crate) fn start(
        cfg: &Config,
        config_path: Option<&std::path::Path>,
        tsig_keys: &tsig::TsigKeys,
        shutdown: &Arc<std::sync::atomic::AtomicBool>,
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
        };
        read_sources(cfg, &[])
            .and_then(|sources| {
                let mut ledger = state.ledger.lock_recover();
                state.rebuild(&mut ledger, cfg, tsig_keys, Arc::new(signers), &sources)
            })
            .map_err(|error| crate::anyhow!(error))?;
        Ok(state)
    }

    /// Returns a function that rebuilds the signing keys and store from the whole config and swaps
    /// them, since signing, TSIG, and ZONEMD policy exist only on the config build path. The zone
    /// sources are not read: the zone watch does that.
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

    /// Builds `cfg`, with `signers` as the keys it signs with, over the zones served now.
    ///
    /// The ledger stays locked from here until the build is served: what changed a zone meanwhile
    /// is not in the build and would be lost. A caller that let go of it builds again unless the
    /// [`Basis`] is still the same.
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

    /// Serves `saved`, with `signers` as the keys that signed it, and runs the sources it was built
    /// from. Returns what [`moved_zones`] does.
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

    /// Builds `cfg` over the zones served now, saves the zone files that changes, serves the result
    /// and queues NOTIFY. Nothing changes when it fails.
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

    /// Returns the task that restarts zone exchange with other servers on a new config: secondary
    /// refresh, which also follows catalogs, and upkeep of the catalog this server publishes. The
    /// start first stops the running tasks, waiting for a transfer in progress. The new refresh
    /// keeps the times of the zones the stopped one tracked, and stops serving the transferred zones
    /// the new config no longer keeps.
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
mod tests {
    use super::*;
    use crate::config::config_write_lock;
    use crate::zones::testing::{serving, started, tiny_zone, tiny_zone_text};
    use onetdns_core::test_scratch::ScratchDir;

    #[test]
    /// A config apply makes both restarts ready before the steps that may still fail.
    fn a_restart_stops_the_running_jobs_only_when_it_starts() {
        use std::sync::atomic::Ordering;

        let zones = serving(Default::default(), CatalogSerials::beside(None));
        let reload: StoreReload = Arc::new(|_: &ConfigWriteGuard<'_>| Ok(()));
        let (transfers, rollover) = (Arc::<JobGroup>::default(), Arc::<JobGroup>::default());
        let restarts = [
            zones.transfer_restart(transfers.clone(), Arc::default()),
            signing::rollover_restart(rollover.clone(), zones.store.clone(), reload),
        ];
        for (jobs, restart) in [transfers, rollover].into_iter().zip(restarts) {
            let running = jobs.restart();
            let start = restart(&Config::default()).unwrap();
            assert!(
                !running.load(Ordering::SeqCst),
                "아직 실패할 수 있는 적용이 돌던 작업을 멈췄습니다"
            );
            start();
            assert!(running.load(Ordering::SeqCst));
            jobs.retire_all();
        }
    }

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
        let dir = ScratchDir::new();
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
        let zones = started(&cfg);
        assert_eq!(
            zones.notify.queued(),
            [("edited.test".to_string(), 1), ("kept.test".to_string(), 1)],
            "시작할 때는 멈춘 사이의 변경을 놓치지 않게 모든 영역을 알려야 합니다"
        );
        // What a catalog transfer gave: kept, and not announced again.
        let member =
            tiny_zone("member.test", 1).with_source_name(Arc::from("member of catalog.test"));
        assert!(secondary::is_transferred(&member));
        swap_zone(
            &zones.store,
            &mut zones.ledger.lock_recover().journals,
            member,
        );
        let zones = ZoneState {
            notify: NotifySender::queue_only(),
            ..zones
        };
        let reload = zones.reload_from_config(
            &Arc::new(onetdns_core::SnapshotCell::new(Arc::new(cfg))),
            &Arc::new(Mutex::new(None)),
        );

        std::fs::write(file("edited.test"), tiny_zone_text("edited.test", 2)).unwrap();
        reload(&config_write_lock().lock()).unwrap();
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
    }

    #[test]
    /// A ZSK rollover step reaches the zones through this reload, which must sign them under a new
    /// serial that the file keeps; a reload with nothing changed leaves them alone.
    fn a_store_reload_signs_a_zone_again_under_a_new_serial_only_when_its_keys_changed() {
        let dir = ScratchDir::new();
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

        reload(&config_write_lock().lock()).unwrap();
        assert_eq!(
            (served(), saved()),
            (Some(2), 2),
            "이 서버가 저장한 적 없는 파일의 serial 을 넘어 저장하지 않았습니다"
        );
        reload(&config_write_lock().lock()).unwrap();
        assert_eq!(served(), Some(2), "키가 그대로인데 serial 을 올렸습니다");

        // What a rollover step does to the key file.
        let key = onetdns_dnssec::sign::ZoneSigner::generate(origin.clone(), [7; 32])
            .to_pkcs8_pem()
            .unwrap();
        std::fs::write(dir.join("signed.test.zone.key"), key.as_bytes()).unwrap();
        reload(&config_write_lock().lock()).unwrap();
        assert_eq!(
            served(),
            Some(3),
            "키를 바꾸고도 serial 을 올리지 않았습니다"
        );
        assert_eq!(saved(), 3, "올린 serial 을 파일에 적지 않았습니다");
        assert_eq!(zones.notify.queued(), [("signed.test".to_string(), 3)]);
        reload(&config_write_lock().lock()).unwrap();
        assert_eq!(served(), Some(3), "저장한 영역을 다시 서명했습니다");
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
        let name = |origin: &str| onetdns_proto::Name::from_str(origin).unwrap();
        let start = restart(&Config::default()).unwrap();
        assert!(
            zones
                .store
                .load()
                .zone_exact(&name("member.test"))
                .is_some(),
            "아직 실패할 수 있는 적용이 전송받은 영역을 버렸습니다"
        );
        start();
        jobs.retire_all();
        let store = zones.store.load();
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
        .unwrap()();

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
