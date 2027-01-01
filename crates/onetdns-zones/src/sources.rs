use std::collections::HashSet;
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
use onetdns_core::to_hex;
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use super::edit::ensure_zone_file_unchanged;
use super::zonemd::{zonemd_ok, ZonemdPolicy};

type Opened = Result<Box<dyn ZoneSource>, String>;

pub struct SourceSpec<'c> {
    setting: &'static str,
    /// Without credentials. Its zones carry this name.
    name: Arc<str>,
    /// Differs when the name, how the source is reached, or what it may give does.
    key: String,
    open: Box<Open<'c>>,
}

type Open<'c> = dyn Fn(&Arc<Signal>, Lookup) -> Opened + 'c;

pub type Lookup = fn(&Config) -> onetdns_http::HostResolver;

impl<'c> SourceSpec<'c> {
    /// `access` is what the name leaves out of how the source is reached.
    fn new(
        cfg: &'c Config,
        setting: &'static str,
        name: String,
        access: &str,
        open: impl Fn(&Arc<Signal>, Lookup) -> Opened + 'c,
    ) -> Self {
        let zonemd = ZonemdPolicy::of(cfg);
        let identity = Zeroizing::new(format!(
            "{name}\n{} {}\n{access}",
            zonemd.check, zonemd.reject_absence
        ));
        Self {
            setting,
            name: name.into(),
            key: secret_key(setting, &identity),
            open: Box::new(open),
        }
    }

    fn open(&self, stop: &Arc<Signal>, lookup: Lookup) -> Opened {
        (self.open)(stop, lookup).map_err(|error| format!("{}: {error}", self.setting))
    }
}

/// Tells secrets apart without logging them.
fn secret_key(namespace: &str, value: &str) -> String {
    /// Per process, so no dictionary attack matches weak passwords against it.
    static KEY: std::sync::OnceLock<[u8; 32]> = std::sync::OnceLock::new();
    let mut digest = Sha256::new();
    digest.update(KEY.get_or_init(onetdns_core::random_array::<32>));
    digest.update((namespace.len() as u64).to_le_bytes());
    digest.update(namespace.as_bytes());
    digest.update((value.len() as u64).to_le_bytes());
    digest.update(value.as_bytes());
    let digest = digest.finalize();
    format!("{namespace}-{}", to_hex(&digest[..12]))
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
            move |_, _| Ok(Box::new(DirZoneSource::new(dir))),
        ));
    }
    if let Some(db) = &cfg.zones_db {
        let table = &cfg.zones_db_table;
        specs.push(SourceSpec::new(
            cfg,
            "zones_db",
            format!("sqlite:{}:{table}", db.display()),
            "",
            move |_, _| Ok(Box::new(SqliteZoneSource::with_table(db, table))),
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
            move |stop, lookup| etcd_source(cfg, endpoint, stop, lookup),
        ));
    }
    let table = &cfg.zones_sql_table;
    if let Some(url) = &cfg.zones_postgres {
        specs.push(SourceSpec::new(
            cfg,
            "zones_postgres",
            format!("postgres:{}:{table}", redact_url_credentials(url)),
            url,
            move |stop, _| match PostgresZoneSource::from_url(url, table) {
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
            move |stop, _| match MysqlZoneSource::from_url(url, table) {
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
            move |_, _| Ok(Box::new(LmdbZoneSource::new(path))),
        ));
    }
    specs
}

const NOT_A_DATABASE_URL: &str = "Could not parse the connection string";

fn etcd_source(cfg: &Config, endpoint: &str, stop: &Arc<Signal>, lookup: Lookup) -> Opened {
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
    source = source.with_resolver(lookup(cfg));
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

pub fn source_keys(cfg: &Config) -> Vec<String> {
    source_specs(cfg).into_iter().map(|spec| spec.key).collect()
}

/// Told without reaching them.
pub fn check_sources(cfg: &Config, lookup: Lookup) -> Result<(), String> {
    for spec in source_specs(cfg) {
        spec.open(&Arc::default(), lookup)?
            .check()
            .map_err(|error| format!("{}: {error}", spec.setting))?;
    }
    Ok(())
}

pub struct RunningSource {
    pub(super) name: Arc<str>,
    key: String,
    pub(super) zonemd: ZonemdPolicy,
    pub(super) watch: Mutex<SourceWatch>,
}

pub(super) struct SourceWatch {
    pub(super) source: Box<dyn ZoneSource>,
    pub(super) failures: u64,
}

pub struct SourceRead {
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
pub fn read_sources(
    cfg: &Config,
    running: &[Arc<RunningSource>],
    stop: &Arc<Signal>,
    lookup: Lookup,
) -> Result<Vec<SourceRead>, String> {
    let zonemd = ZonemdPolicy::of(cfg);
    read_specs(source_specs(cfg), zonemd, running, stop, lookup)
}

pub(crate) fn read_specs(
    specs: Vec<SourceSpec<'_>>,
    zonemd: ZonemdPolicy,
    running: &[Arc<RunningSource>],
    stop: &Arc<Signal>,
    lookup: Lookup,
) -> Result<Vec<SourceRead>, String> {
    let read = |spec: SourceSpec<'_>| {
        if let Some(running) = running.iter().find(|running| running.key == spec.key) {
            return Ok(SourceRead::same(running.clone()));
        }
        let mut source = spec.open(stop, lookup)?;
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

    /// A zone of `held` stands in where this read failed or is older.
    pub(super) fn zones<'a>(&self, held: impl Iterator<Item = &'a Zone>) -> Vec<Zone> {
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
pub(super) fn file_holds(zone: &Zone) -> bool {
    zone.home()
        .file
        .as_deref()
        .is_some_and(|file| ensure_zone_file_unchanged(file, Some(zone)).is_ok())
}

impl RunningSource {
    pub(super) fn name(&self) -> &str {
        &self.name
    }
}

#[cfg(test)]
#[path = "../tests/unit/sources/testing.rs"]
pub(crate) mod testing;

#[cfg(test)]
#[path = "../tests/unit/sources.rs"]
mod tests;
