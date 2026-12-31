use std::collections::{HashMap, HashSet};
use std::net::IpAddr;
use std::path::Path;
use std::sync::{Arc, Mutex};

use onetdns_authority::{
    DirZoneSource, EtcdZoneSource, LmdbZoneSource, MysqlZoneSource, PostgresZoneSource,
    SqliteZoneSource, Zone, ZoneSource, ZoneStore,
};
use onetdns_config::{redact_url_credentials, Config};
use onetdns_core::fs::read_regular;
use onetdns_core::signal::Signal;
use onetdns_core::MutexExt;
use onetdns_proto::Name;
use zeroize::Zeroizing;

use super::edit::ensure_zone_file_unchanged;
use super::ledger::{replace_zones, ZoneLedger};
use super::watch::worth_logging;
use super::zonemd::{zonemd_ok, ZonemdPolicy};
use super::ZoneState;
use crate::native::config::private_resource_id;
use crate::resolver::host::bootstrap_host_resolver;

type Opened = Result<Box<dyn ZoneSource>, String>;

struct SourceSpec<'c> {
    setting: &'static str,
    /// Without credentials. Its zones carry this name.
    name: Arc<str>,
    /// Differs when the name, how the source is reached, or what it may give does.
    key: String,
    open: Box<Open<'c>>,
}

type Open<'c> = dyn Fn(&Arc<Signal>) -> Opened + 'c;

impl<'c> SourceSpec<'c> {
    /// `access` is what the name leaves out of how the source is reached.
    fn new(
        cfg: &'c Config,
        setting: &'static str,
        name: String,
        access: &str,
        open: impl Fn(&Arc<Signal>) -> Opened + 'c,
    ) -> Self {
        let zonemd = ZonemdPolicy::of(cfg);
        let identity = Zeroizing::new(format!(
            "{name}\n{} {}\n{access}",
            zonemd.check, zonemd.reject_absence
        ));
        Self {
            setting,
            name: name.into(),
            key: private_resource_id(setting, &identity),
            open: Box::new(open),
        }
    }

    fn open(&self, stop: &Arc<Signal>) -> Opened {
        (self.open)(stop).map_err(|error| format!("{}: {error}", self.setting))
    }
}

pub(super) fn dir_source_name(dir: &Path) -> String {
    format!("dir:{}", dir.display())
}

/// Of zones of one name, the one of the last source is served.
fn source_specs(cfg: &Config) -> Vec<SourceSpec<'_>> {
    let mut specs = Vec::new();
    if let Some(dir) = &cfg.zones_dir {
        specs.push(SourceSpec::new(
            cfg,
            "zones_dir",
            dir_source_name(dir),
            "",
            move |_| Ok(Box::new(DirZoneSource::new(dir))),
        ));
    }
    if let Some(db) = &cfg.zones_db {
        let table = &cfg.zones_db_table;
        specs.push(SourceSpec::new(
            cfg,
            "zones_db",
            format!("sqlite:{}:{table}", db.display()),
            "",
            move |_| Ok(Box::new(SqliteZoneSource::with_table(db, table))),
        ));
    }
    if let Some(endpoint) = &cfg.zones_etcd {
        let access = Zeroizing::new(format!(
            "{:?}\n{:?}\n{:?}\n{:?}",
            cfg.zones_etcd_user,
            cfg.zones_etcd_password.as_deref(),
            cfg.zones_etcd_ca,
            cfg.bootstrap,
        ));
        specs.push(SourceSpec::new(
            cfg,
            "zones_etcd",
            format!("etcd:{endpoint}:{}", cfg.zones_etcd_prefix),
            &access,
            move |stop| etcd_source(cfg, endpoint, stop),
        ));
    }
    let table = &cfg.zones_sql_table;
    if let Some(url) = &cfg.zones_postgres {
        specs.push(SourceSpec::new(
            cfg,
            "zones_postgres",
            format!("postgres:{}:{table}", redact_url_credentials(url)),
            url,
            move |stop| match PostgresZoneSource::from_url(url, table) {
                Some(source) => Ok(Box::new(source.stop_on(stop.clone()))),
                None => Err(NOT_A_DATABASE_URL.into()),
            },
        ));
    }
    if let Some(url) = &cfg.zones_mysql {
        specs.push(SourceSpec::new(
            cfg,
            "zones_mysql",
            format!("mysql:{}:{table}", redact_url_credentials(url)),
            url,
            move |stop| match MysqlZoneSource::from_url(url, table) {
                Some(source) => Ok(Box::new(source.stop_on(stop.clone()))),
                None => Err(NOT_A_DATABASE_URL.into()),
            },
        ));
    }
    if let Some(path) = &cfg.zones_lmdb {
        specs.push(SourceSpec::new(
            cfg,
            "zones_lmdb",
            format!("lmdb:{}", path.display()),
            "",
            move |_| Ok(Box::new(LmdbZoneSource::new(path))),
        ));
    }
    specs
}

const NOT_A_DATABASE_URL: &str = "Could not parse the connection string";

fn etcd_source(cfg: &Config, endpoint: &str, stop: &Arc<Signal>) -> Opened {
    let mut source =
        EtcdZoneSource::new(endpoint, cfg.zones_etcd_prefix.clone()).stop_on(stop.clone());
    let host = source.endpoint_host()?;
    let named = !host.eq_ignore_ascii_case("localhost") && host.parse::<IpAddr>().is_err();
    if named && cfg.bootstrap.is_empty() {
        return Err(format!(
            "The server name '{host}' can be resolved only with a bootstrap setting"
        ));
    }
    // Resolved at each read, so a failure keeps the zones given before and is retried.
    source = source.with_resolver(bootstrap_host_resolver(cfg));
    if let Some(ca) = &cfg.zones_etcd_ca {
        let roots = read_regular(ca)
            .map_err(|error| error.to_string())
            .and_then(|pem| {
                onetdns_tls::TrustStore::try_from_pem(&pem).map_err(|error| error.to_string())
            })
            .map_err(|error| format!("Could not load the CA file '{}': {error}", ca.display()))?;
        source = source.with_tls(roots);
    }
    if let (Some(user), Some(password)) = (&cfg.zones_etcd_user, &cfg.zones_etcd_password) {
        source = source.with_auth(user.clone(), password.clone());
    }
    Ok(Box::new(source))
}

pub(crate) fn source_keys(cfg: &Config) -> Vec<String> {
    source_specs(cfg).into_iter().map(|spec| spec.key).collect()
}

/// Told without reaching them.
pub(crate) fn check_sources(cfg: &Config) -> Result<(), String> {
    for spec in source_specs(cfg) {
        spec.open(&Arc::default())?
            .check()
            .map_err(|error| format!("{}: {error}", spec.setting))?;
    }
    Ok(())
}

pub(crate) struct RunningSource {
    name: Arc<str>,
    key: String,
    zonemd: ZonemdPolicy,
    watch: Mutex<SourceWatch>,
}

struct SourceWatch {
    source: Box<dyn ZoneSource>,
    failures: u64,
}

pub(crate) struct SourceRead {
    running: Arc<RunningSource>,
    given: Given,
}

enum Given {
    /// It runs already, so whatever it gave last.
    Same,
    /// It was opened but could not be read.
    Unread,
    Read {
        accepted: ZoneStore,
        /// The names, as `Name::canonical_key`, of the zones that failed ZONEMD.
        refused: HashSet<Vec<u8>>,
    },
}

/// Can take as long as a server's timeout, so do not hold the zone change lock.
pub(crate) fn read_sources(
    cfg: &Config,
    running: &[Arc<RunningSource>],
    stop: &Arc<Signal>,
) -> Result<Vec<SourceRead>, String> {
    read_specs(source_specs(cfg), ZonemdPolicy::of(cfg), running, stop)
}

fn read_specs(
    specs: Vec<SourceSpec<'_>>,
    zonemd: ZonemdPolicy,
    running: &[Arc<RunningSource>],
    stop: &Arc<Signal>,
) -> Result<Vec<SourceRead>, String> {
    let read = |spec: SourceSpec<'_>| {
        if let Some(running) = running.iter().find(|running| running.key == spec.key) {
            return Ok(SourceRead::same(running.clone()));
        }
        let mut source = spec.open(stop)?;
        let given = match source.poll() {
            Ok(read) => Given::checked(&read.unwrap_or_default(), &spec.name, zonemd),
            Err(error) => {
                onetdns_core::error!(event = "authority.source_read_failed", source = %spec.name, %error, "Could not read DNS zones; keeping the zones this source gave before and retrying");
                Given::Unread
            }
        };
        let running = RunningSource {
            name: spec.name,
            key: spec.key,
            zonemd,
            watch: Mutex::new(SourceWatch {
                source,
                failures: 0,
            }),
        };
        Ok(SourceRead {
            running: Arc::new(running),
            given,
        })
    };
    specs.into_iter().map(read).collect()
}

impl Given {
    fn checked(read: &ZoneStore, name: &Arc<str>, zonemd: ZonemdPolicy) -> Self {
        let (accepted, refused): (Vec<&Zone>, Vec<&Zone>) =
            read.zones().partition(|zone| zonemd_ok(zone, zonemd));
        for zone in &accepted {
            onetdns_core::info!(event = "authority.zones_loaded_source", origin = %zone.origin().to_ascii_lower(), source = %name, "Loaded authoritative DNS zone");
        }
        Self::Read {
            accepted: accepted
                .into_iter()
                .map(|zone| zone.clone().with_source_name(name.clone()))
                .collect(),
            refused: refused
                .into_iter()
                .map(|zone| zone.origin().canonical_key())
                .collect(),
        }
    }
}

impl SourceRead {
    pub(super) fn same(running: Arc<RunningSource>) -> Self {
        Self {
            running,
            given: Given::Same,
        }
    }

    pub(super) fn running(&self) -> &Arc<RunningSource> {
        &self.running
    }

    /// A copy in `store` stands in where this read failed or is older.
    pub(super) fn zones(&self, ledger: &ZoneLedger, store: &ZoneStore) -> Vec<Zone> {
        let held = ledger
            .place_named(&self.running.name)
            .into_iter()
            .flat_map(|place| ledger.given_by(store, place));
        let passes = |held: &&Zone| zonemd_ok(held, self.running.zonemd);
        match &self.given {
            Given::Same => held.cloned().collect(),
            Given::Unread => held.filter(passes).cloned().collect(),
            Given::Read { accepted, refused } => {
                let stands = |held: &&Zone| match accepted.zone_exact(held.origin()) {
                    Some(zone) => !held.same_content(zone) && file_holds(held),
                    None => refused.contains(&held.origin().canonical_key()) || file_holds(held),
                };
                let held: Vec<Zone> = held.filter(stands).filter(passes).cloned().collect();
                accepted.with_changes(&[], held).zones().cloned().collect()
            }
        }
    }
}

/// A read that gave something else is older.
fn file_holds(zone: &Zone) -> bool {
    zone.home()
        .file
        .as_deref()
        .is_some_and(|file| ensure_zone_file_unchanged(file, Some(zone)).is_ok())
}

impl RunningSource {
    pub(super) fn name(&self) -> &str {
        &self.name
    }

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

#[cfg(test)]
#[path = "../../tests/unit/zones/sources.rs"]
mod tests;
