//! Zone sources besides the config's zone files, such as a zone directory or a database, and the
//! watchers that reread them.

use std::net::IpAddr;
use std::sync::{Arc, Mutex};

use onetdns_config::Config;
use onetdns_core::fs::read_regular;
use onetdns_core::MutexExt;

use super::notify::NotifySender;
use super::zonemd::{zonemd_ok, ZonemdPolicy};
use super::{warn_on_stale_serial, ZoneJournals, ZoneState};
use crate::native::config::private_resource_id;
use crate::resolver::host::bootstrap_host_resolver;
use crate::threads::{sleep_or_retire, track_service_thread};

/// Reading the source finishes outside the lock; only comparing and swapping take the zone change
/// lock. Zones this source gave unchanged stay as they are, and the rest change in one store update.
/// The IXFR journal of each zone replaced is dropped even when its serial stayed, since it ends at
/// the content replaced.
///
/// Zones the store holds under `name` that `read` lacks are removed. Returns those, and how many
/// zones were replaced or removed.
fn apply_source_reload(
    store: &onetdns_core::SnapshotCell<onetdns_authority::ZoneStore>,
    journal: &ZoneJournals,
    notify: &NotifySender,
    zonemd: ZonemdPolicy,
    name: &Arc<str>,
    read: &onetdns_authority::ZoneStore,
) -> (Vec<onetdns_proto::Name>, usize) {
    let ours = |zone: &onetdns_authority::Zone| zone.source_name() == Some(&**name);
    let mut journals = journal.lock_recover();
    let current = store.load();
    let gone: Vec<onetdns_proto::Name> = current
        .zones()
        .filter(|zone| ours(zone) && read.zone_exact(zone.origin()).is_none())
        .map(|zone| zone.origin().clone())
        .collect();
    let mut replaced = Vec::new();
    let mut new_serials = Vec::new();
    for zone in read.zones() {
        let old = current.zone_exact(zone.origin());
        if old.is_some_and(|old| ours(old) && old.same_content(zone)) || !zonemd_ok(zone, zonemd) {
            continue;
        }
        journals.remove(&zone.origin().canonical_key());
        if let Some(old) = old {
            warn_on_stale_serial(old, zone);
        }
        if old.is_none_or(|old| old.soa().serial != zone.soa().serial) {
            new_serials.push(zone);
        }
        replaced.push(zone.clone().with_source_name(name.clone()));
    }
    for origin in &gone {
        journals.remove(&origin.canonical_key());
    }
    let changed = replaced.len() + gone.len();
    if changed > 0 {
        store.update(|current| current.with_changes(&gone, replaced));
    }
    for zone in new_serials {
        notify.enqueue_zone(zone);
    }
    (gone, changed)
}

/// Running zone source watchers, each with its own stop signal, so a source removed from the config
/// stops and a new one starts without restarting the server.
#[derive(Default)]
pub(crate) struct ZoneWatchers {
    running: Mutex<Vec<(String, Arc<std::sync::atomic::AtomicBool>)>>,
}

/// A configured zone source. The same name is the same source: a changed name stops the old watcher
/// and starts a new one. Zones read from it carry the name.
pub(crate) struct ZoneSourceSpec {
    pub(crate) name: Arc<str>,
    /// None when it cannot be built, such as for an invalid address.
    pub(crate) source: Option<Arc<dyn onetdns_authority::ZoneSource>>,
    /// When the read that built the store began; None until a read succeeds.
    pub(super) read_at: Option<std::time::SystemTime>,
}

/// The name of the source that reads the zone files in `dir`.
pub(super) fn dir_source_name(dir: &std::path::Path) -> String {
    format!("dir:{}", dir.display())
}

pub(crate) fn zone_source_specs(cfg: &Config) -> Vec<ZoneSourceSpec> {
    let mut specs: Vec<(String, Option<Arc<dyn onetdns_authority::ZoneSource>>)> = Vec::new();
    if let Some(dir) = &cfg.zones_dir {
        specs.push((
            dir_source_name(dir),
            Some(Arc::new(onetdns_authority::DirZoneSource::new(dir.clone()))),
        ));
    }
    if let Some(db) = &cfg.zones_db {
        specs.push((
            format!("sqlite:{}:{}", db.display(), cfg.zones_db_table),
            Some(Arc::new(onetdns_authority::SqliteZoneSource::with_table(
                db.clone(),
                cfg.zones_db_table.clone(),
            ))),
        ));
    }
    if let Some(endpoint) = &cfg.zones_etcd {
        let credentials = format!(
            "{}\n{}",
            cfg.zones_etcd_password
                .as_ref()
                .map(|password| password.as_str())
                .unwrap_or(""),
            cfg.zones_etcd_ca
                .as_ref()
                .map(|path| path.display().to_string())
                .unwrap_or_default()
        );
        let key = format!(
            "etcd:{endpoint}:{}:{}:{}",
            cfg.zones_etcd_prefix,
            cfg.zones_etcd_user.as_deref().unwrap_or(""),
            private_resource_id("etcd-source", &credentials)
        );
        specs.push((
            key,
            build_etcd_source(cfg)
                .map(|src| Arc::new(src) as Arc<dyn onetdns_authority::ZoneSource>),
        ));
    }
    if let Some(url) = &cfg.zones_postgres {
        let redacted = onetdns_config::redact_url_credentials(url.as_str());
        let identity = private_resource_id("postgres-source", url.as_str());
        specs.push((
            format!("postgres:{redacted}:{identity}:{}", cfg.zones_sql_table),
            onetdns_authority::PostgresZoneSource::from_url(url, &cfg.zones_sql_table)
                .map(|src| Arc::new(src) as Arc<dyn onetdns_authority::ZoneSource>),
        ));
    }
    if let Some(url) = &cfg.zones_mysql {
        let redacted = onetdns_config::redact_url_credentials(url.as_str());
        let identity = private_resource_id("mysql-source", url.as_str());
        specs.push((
            format!("mysql:{redacted}:{identity}:{}", cfg.zones_sql_table),
            onetdns_authority::MysqlZoneSource::from_url(url, &cfg.zones_sql_table)
                .map(|src| Arc::new(src) as Arc<dyn onetdns_authority::ZoneSource>),
        ));
    }
    if let Some(path) = &cfg.zones_lmdb {
        specs.push((
            format!("lmdb:{}", path.display()),
            Some(Arc::new(onetdns_authority::LmdbZoneSource::new(
                path.clone(),
            ))),
        ));
    }
    specs
        .into_iter()
        .map(|(name, source)| ZoneSourceSpec {
            name: name.into(),
            source,
            read_at: None,
        })
        .collect()
}

fn build_etcd_source(cfg: &Config) -> Option<onetdns_authority::EtcdZoneSource> {
    let ep = cfg.zones_etcd.as_ref()?;
    let mut src = onetdns_authority::EtcdZoneSource::new(ep.clone(), cfg.zones_etcd_prefix.clone());
    let host = match src.endpoint_host() {
        Ok(host) => host,
        Err(error) => {
            onetdns_core::error!(event = "authority.etcd_addr_invalid", endpoint = %ep, %error, "Invalid etcd server address");
            return None;
        }
    };
    let named = !host.eq_ignore_ascii_case("localhost") && host.parse::<IpAddr>().is_err();
    if named && cfg.bootstrap.is_empty() {
        onetdns_core::error!(event = "authority.etcd_bootstrap_missing", endpoint = %ep, %host, "Could not resolve the etcd server name; a bootstrap setting is needed");
        return None;
    }
    // Resolved at each read, so a name that does not resolve fails that read, which keeps the zones
    // etcd gave before and is retried.
    src = src.with_resolver(bootstrap_host_resolver(cfg));
    if let Some(ca) = &cfg.zones_etcd_ca {
        match read_regular(ca) {
            Ok(pem) => {
                let store = match onetdns_tls::TrustStore::try_from_pem(&pem) {
                    Ok(store) => store,
                    Err(error) => {
                        onetdns_core::error!(event = "authority.etcd_ca_invalid", ca = %ca.display(), %error, "etcd TLS CA file contains a corrupted or unsupported certificate");
                        return None;
                    }
                };
                src = src.with_tls(store);
            }
            Err(e) => {
                onetdns_core::error!(event = "authority.etcd_ca_read_failed", ca = %ca.display(), error = %e, "Could not read the etcd TLS CA file");
                return None;
            }
        }
    }
    if let (Some(user), Some(pass)) = (&cfg.zones_etcd_user, &cfg.zones_etcd_password) {
        src = src.with_auth(user.clone(), pass.clone());
    }
    Some(src)
}

impl ZoneSourceSpec {
    /// Reads the source into the zones of a store being built and records when the read began, so
    /// its watcher continues from there. A source that cannot be read keeps the zones it gave
    /// `current`.
    pub(super) fn load_into(
        &mut self,
        zones: &mut Vec<onetdns_authority::Zone>,
        zonemd: ZonemdPolicy,
        current: Option<&onetdns_authority::ZoneStore>,
    ) {
        let Some(source) = &self.source else {
            return;
        };
        let read_at = std::time::SystemTime::now();
        match source.load() {
            Ok(read) => {
                self.read_at = Some(read_at);
                for zone in read.zones().filter(|zone| zonemd_ok(zone, zonemd)) {
                    onetdns_core::info!(event = "authority.zones_loaded_source", origin = %zone.origin().to_ascii_lower(), source = %source.describe(), "Loaded authoritative DNS zone");
                    zones.push(zone.clone().with_source_name(self.name.clone()));
                }
            }
            Err(error) => {
                onetdns_core::error!(event = "authority.source_read_failed", source = %source.describe(), %error, "Could not read DNS zones; keeping the zones this source gave before and retrying");
                let kept = current
                    .into_iter()
                    .flat_map(|current| current.zones())
                    .filter(|zone| zone.source_name() == Some(&*self.name));
                zones.extend(kept.filter(|zone| zonemd_ok(zone, zonemd)).cloned());
            }
        }
    }
}

/// Rereads one source when it changes and applies the difference to the store.
struct SourceWatch {
    name: Arc<str>,
    source: Arc<dyn onetdns_authority::ZoneSource>,
    /// When the last successful read began; None until one succeeds, so a failed read is retried.
    read_at: Option<std::time::SystemTime>,
    failures: u64,
}

impl SourceWatch {
    fn refresh(
        &mut self,
        store: &onetdns_core::SnapshotCell<onetdns_authority::ZoneStore>,
        journal: &ZoneJournals,
        notify: &NotifySender,
        zonemd: ZonemdPolicy,
    ) {
        if self
            .read_at
            .is_some_and(|at| !self.source.changed_since(at))
        {
            return;
        }
        let started = std::time::SystemTime::now();
        match self.source.load() {
            Ok(read) => {
                if self.failures > 0 {
                    onetdns_core::info!(event = "authority.source_recovered", source = %self.source.describe(), failures = self.failures, "DNS zone source is readable again");
                    self.failures = 0;
                }
                self.read_at = Some(started);
                let (removed, changed) =
                    apply_source_reload(store, journal, notify, zonemd, &self.name, &read);
                for origin in removed {
                    onetdns_core::info!(event = "authority.zone_removed_source", origin = %origin.to_ascii_lower(), source = %self.source.describe(), "Removed DNS zone that its source no longer has");
                }
                if changed > 0 {
                    onetdns_core::info!(event = "authority.zones_reloaded_source", source = %self.source.describe(), zones = read.len(), changed, "Replaced running DNS zones with the source's current contents");
                }
            }
            Err(error) => {
                self.failures = self.failures.saturating_add(1);
                if self.failures == 1 || self.failures % 60 == 0 {
                    onetdns_core::warn!(event = "authority.source_reload_failed", source = %self.source.describe(), %error, failures = self.failures, "Could not reread DNS zones; keeping the existing zones");
                }
            }
        }
    }
}

fn spawn_zone_source_watcher(
    mut watch: SourceWatch,
    store: Arc<onetdns_core::SnapshotCell<onetdns_authority::ZoneStore>>,
    journal: ZoneJournals,
    notify: NotifySender,
    zonemd: ZonemdPolicy,
    shutdown: Arc<std::sync::atomic::AtomicBool>,
    retire: Arc<std::sync::atomic::AtomicBool>,
) -> std::io::Result<std::thread::JoinHandle<()>> {
    std::thread::Builder::new()
        .name("zone-source-watch".into())
        .spawn(move || {
            while !sleep_or_retire(10, &shutdown, &retire) {
                watch.refresh(&store, &journal, &notify, zonemd);
            }
        })
}

impl ZoneState {
    /// Startup and config swaps both go through this alone; starting watchers in two places would
    /// leave one watching the old source after a swap and bring deleted zones back. Fails when a
    /// source address is wrong; watchers already running stay.
    pub(crate) fn reconcile_watchers(
        &self,
        cfg: &Config,
        sources: Vec<ZoneSourceSpec>,
        shutdown: &Arc<std::sync::atomic::AtomicBool>,
        tracker: &Arc<std::sync::Mutex<Vec<std::thread::JoinHandle<()>>>>,
    ) -> Result<(), String> {
        use std::sync::atomic::AtomicBool;

        let zonemd = ZonemdPolicy::of(cfg);
        let zonemd_tag = format!("#zonemd={}{}", zonemd.check, zonemd.reject_absence);
        let keys: Vec<String> = sources
            .iter()
            .map(|spec| format!("{}{zonemd_tag}", spec.name))
            .collect();

        let mut running = self.watchers.running.lock_recover();
        running.retain(|(key, retire)| {
            let keep = keys.contains(key);
            if !keep {
                crate::threads::raise(retire);
                onetdns_core::info!(
                    event = "authority.source_watch_retired",
                    source = %key,
                    "Stopped watching DNS zone sources removed from the configuration"
                );
            }
            keep
        });

        for (spec, key) in sources.into_iter().zip(keys) {
            if running.iter().any(|(have, _)| *have == key) {
                continue;
            }
            let Some(source) = spec.source else {
                return Err(format!(
                    "DNS zone source '{}' has an invalid address",
                    spec.name
                ));
            };
            let watch = SourceWatch {
                name: spec.name,
                source,
                read_at: spec.read_at,
                failures: 0,
            };
            let retire = Arc::new(AtomicBool::new(false));
            let thread = spawn_zone_source_watcher(
                watch,
                self.store.clone(),
                self.journal.clone(),
                self.notify.clone(),
                zonemd,
                shutdown.clone(),
                retire.clone(),
            )
            .map_err(|error| format!("Could not start the DNS zone watch task: {error}"))?;
            track_service_thread(tracker, thread);
            onetdns_core::info!(
                event = "authority.source_watch_started",
                source = %key,
                "Started watching DNS zone sources"
            );
            running.push((key, retire));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::config_changed_keys;
    use crate::zones::testing::{tiny_zone, tiny_zone_text};
    use crate::zones::{build_zone_store, swap_zone, CatalogSerials, ZoneBuild};
    use onetdns_core::test_scratch::ScratchDir;

    #[test]
    /// A name resolved when the source is made turns a lookup that fails once into a source with no
    /// address: the rebuild drops the zones etcd gave, and no watcher starts.
    fn an_etcd_source_named_by_host_is_made_without_resolving_the_name() {
        let cfg = Config {
            zones_etcd: Some("https://etcd.test:2379".into()),
            bootstrap: vec!["192.0.2.1".parse().unwrap()],
            ..Config::default()
        };
        let specs = zone_source_specs(&cfg);
        assert!(
            specs[0].source.is_some(),
            "이름으로 적은 etcd 원본을 이름을 풀어야 만들었습니다"
        );
    }

    #[test]
    /// A change to the SQL URL password alone replaces the watcher, while the identity key holds no
    /// plaintext.
    fn sql_source_credentials_are_redacted_and_change_source_identity() {
        let mut applied = Config {
            zones_postgres: Some("postgres://dns:old-postgres-secret@127.0.0.1/zones".into()),
            zones_mysql: Some("mysql://dns:old-mysql-secret@127.0.0.1/zones".into()),
            ..Config::default()
        };
        let old_keys: Vec<String> = zone_source_specs(&applied)
            .into_iter()
            .map(|spec| spec.name.to_string())
            .collect();
        for key in &old_keys {
            assert!(!key.contains("old-postgres-secret"));
            assert!(!key.contains("old-mysql-secret"));
        }

        let mut desired = applied.clone();
        desired.zones_postgres = Some("postgres://dns:new-postgres-secret@127.0.0.1/zones".into());
        desired.zones_mysql = Some("mysql://dns:new-mysql-secret@127.0.0.1/zones".into());
        let new_keys: Vec<String> = zone_source_specs(&desired)
            .into_iter()
            .map(|spec| spec.name.to_string())
            .collect();
        assert_ne!(old_keys, new_keys, "자격증명 변경은 감시자를 교체한다");
        assert_eq!(
            config_changed_keys(&applied, &desired),
            vec!["zones_mysql".to_string(), "zones_postgres".to_string()]
        );

        applied.zones_postgres = desired.zones_postgres.clone();
        applied.zones_mysql = desired.zones_mysql.clone();
        assert!(config_changed_keys(&applied, &desired).is_empty());
    }

    #[test]
    /// Dynamic update reads, computes, and swaps under the zone change lock. A watcher swapping the
    /// zone in between would have its change overwritten by the update's result, built from the
    /// older zone.
    fn source_reload_waits_for_an_in_flight_zone_mutation() {
        let zones = onetdns_authority::ZoneStore::from_iter([tiny_zone("race.test", 1)]);
        let store = Arc::new(onetdns_core::SnapshotCell::new(Arc::new(zones)));
        let journal: ZoneJournals = Arc::default();

        let mut held = journal.lock_recover();
        let reloader = {
            let store = store.clone();
            let journal = journal.clone();
            std::thread::spawn(move || {
                let source = onetdns_authority::ZoneStore::from_iter([tiny_zone("race.test", 20)]);
                apply_source_reload(
                    &store,
                    &journal,
                    &NotifySender::disabled(),
                    ZonemdPolicy::of(&Config::default()),
                    &Arc::from("test"),
                    &source,
                );
            })
        };
        std::thread::sleep(std::time::Duration::from_millis(200));
        assert_eq!(
            store.load().zones().next().unwrap().soa().serial,
            1,
            "감시가 진행 중인 변경 사이에 영역을 바꿨다"
        );
        swap_zone(&store, &mut held, tiny_zone("race.test", 2));
        drop(held);
        reloader.join().unwrap();
        assert_eq!(store.load().zones().next().unwrap().soa().serial, 20);
    }

    #[test]
    /// The store tells which zones a source gave: one the build read is removed once the source drops
    /// it, though the watcher never read it, and another source's zones stay. A zone the source
    /// changed under the same serial loses its journal, which ends at the old content.
    fn a_source_reload_replaces_only_what_the_source_changed() {
        let source_name: Arc<str> = Arc::from("sqlite:zones.db:zones");
        let ours = |zone: onetdns_authority::Zone| zone.with_source_name(source_name.clone());
        let unchanged = tiny_zone("kept.test", 1);
        let zones = onetdns_authority::ZoneStore::from_iter([
            ours(unchanged.clone()),
            ours(tiny_zone("bumped.test", 1)),
            ours(tiny_zone("edited.test", 1)),
            ours(tiny_zone("gone.test", 1)),
            tiny_zone("other.test", 1).with_source_name(Arc::from("dir:zones")),
        ]);
        let store = onetdns_core::SnapshotCell::new(Arc::new(zones));
        let name = |origin: &str| onetdns_proto::Name::from_str(origin).unwrap();
        let journaled = ["kept.test", "bumped.test", "edited.test", "gone.test"];
        let journal: ZoneJournals = Arc::default();
        for origin in journaled {
            journal
                .lock_recover()
                .insert(name(origin).canonical_key(), Default::default());
        }
        let notify = NotifySender::queue_only();
        let source = onetdns_authority::ZoneStore::from_iter([
            unchanged.clone(),
            tiny_zone("bumped.test", 2),
            onetdns_authority::parse_zone(
                &format!("{}www IN A 192.0.2.2\n", tiny_zone_text("edited.test", 1)),
                "edited.test",
            )
            .unwrap(),
        ]);
        let reload = || {
            apply_source_reload(
                &store,
                &journal,
                &notify,
                ZonemdPolicy::of(&Config::default()),
                &source_name,
                &source,
            )
        };

        let (removed, changed) = reload();
        assert_eq!(removed, [name("gone.test")]);
        assert_eq!(changed, 3);
        let kept: Vec<&str> = journaled
            .into_iter()
            .filter(|origin| {
                journal
                    .lock_recover()
                    .contains_key(&name(origin).canonical_key())
            })
            .collect();
        assert_eq!(kept, ["kept.test"], "원본이 바꾼 영역의 저널을 남겼습니다");
        assert_eq!(
            notify.queued(),
            [("bumped.test".to_string(), 2)],
            "serial 이 그대로인 영역은 세컨더리가 받아 갈 것이 없습니다"
        );
        let now = store.load();
        assert!(
            now.zone_exact(&name("kept.test"))
                .unwrap()
                .same_content(&unchanged),
            "원본이 그대로 준 영역을 갈아 끼웠다"
        );
        let bumped = now.zone_exact(&name("bumped.test")).unwrap();
        assert_eq!(bumped.soa().serial, 2);
        assert_eq!(bumped.source_name(), Some(&*source_name));
        assert!(
            now.zone_exact(&name("other.test")).is_some(),
            "다른 원본의 영역을 지웠다"
        );

        let (_, changed) = reload();
        assert_eq!(changed, 0, "같은 원본을 다시 읽었는데 영역을 바꿨다");
    }

    #[test]
    /// The zone directory is a source like the others: its watcher removes the first zone file
    /// deleted after startup, and rereading unchanged files leaves the store as it is.
    fn a_zone_dir_watcher_continues_from_the_store_build() {
        let dir = ScratchDir::new();
        for origin in ["kept.test", "gone.test"] {
            std::fs::write(
                dir.join(format!("{origin}.zone")),
                tiny_zone_text(origin, 1),
            )
            .unwrap();
        }
        let config = Config {
            zones_dir: Some(dir.to_path_buf()),
            ..Config::default()
        };
        let (store, sources) = build_zone_store(
            &config,
            &Default::default(),
            &[],
            None,
            &CatalogSerials::beside(None),
        )
        .and_then(ZoneBuild::into_served)
        .unwrap();
        for origin in ["kept.test", "gone.test"] {
            let zone = store.zone_exact(&onetdns_proto::Name::from_str(origin).unwrap());
            assert_eq!(
                zone.and_then(|zone| zone.source_name()),
                Some(&*sources[0].name),
                "빌드가 디렉터리에서 읽은 {origin} 영역을 싣지 않았다"
            );
        }
        let store = onetdns_core::SnapshotCell::new(Arc::new(store));
        let spec = sources.into_iter().next().unwrap();
        assert!(spec.read_at.is_some());
        let mut watch = SourceWatch {
            name: spec.name,
            source: spec.source.unwrap(),
            read_at: None,
            failures: 0,
        };
        let journal: ZoneJournals = Arc::default();
        let refresh = |watch: &mut SourceWatch| {
            watch.refresh(
                &store,
                &journal,
                &NotifySender::disabled(),
                ZonemdPolicy::of(&config),
            )
        };
        let name = |origin: &str| onetdns_proto::Name::from_str(origin).unwrap();

        std::fs::remove_file(dir.join("gone.test.zone")).unwrap();
        refresh(&mut watch);
        let after = store.load_full();
        assert!(
            after.zone_exact(&name("gone.test")).is_none(),
            "지운 영역 파일의 영역이 남았다"
        );
        assert!(after.zone_exact(&name("kept.test")).is_some());

        watch.read_at = None;
        refresh(&mut watch);
        assert!(
            Arc::ptr_eq(&store.load_full(), &after),
            "바뀌지 않은 파일을 다시 읽고 영역을 바꿨다"
        );
    }
}
