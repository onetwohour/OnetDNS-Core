use std::collections::HashSet;
use std::path::Path;
use std::sync::Arc;

use onetdns_authority::budget::Records;
use onetdns_authority::source::{SourceDigest, ZoneHome};
use onetdns_authority::{Zone, ZoneStore};
use onetdns_config::{Config, ZoneConfig};
use onetdns_core::memory::{Paid, Share};
use onetdns_dnssec::sign::{made_by_signing, Batch, Plan};
use onetdns_proto::Name;

use super::catalog::{build_catalog, served_catalog, CatalogSerials, Issued};
use super::edit::{bump_soa_serial_if_needed, save_zones, ZoneSave};
use super::keeper::{config_names, Keeper};
use super::ledger::SourceEntry;
use super::secondary::{is_member, is_transferred, load_secondary_cache};
use super::signing::{ds_record_text, ZoneSigners, ZoneSigningCtx};
use super::sources::RunningSource;
use super::tsig::TsigKeys;
use super::zonemd::{zonemd_ok, ZonemdPolicy};

/// Nothing outside it changed yet.
pub(crate) struct ZoneBuild {
    store: ZoneStore,
    sources: Vec<SourceEntry>,
    catalog: Option<(Name, Issued)>,
    unsaved: Vec<Unsaved>,
}

/// Its zone files hold what it serves.
pub(crate) struct SavedZones {
    pub(super) store: ZoneStore,
    pub(super) sources: Vec<SourceEntry>,
    pub(super) catalog: Option<(Name, Issued)>,
}

/// A configured zone its file does not hold as it is served.
#[derive(Debug, PartialEq)]
struct Unsaved {
    origin: Name,
    signed: bool,
}

impl ZoneBuild {
    /// On failure, the files saved before the one that failed are put back.
    pub(crate) fn save(self) -> Result<SavedZones, String> {
        let unsaved: Vec<ZoneSave> = self
            .unsaved
            .iter()
            .filter_map(|unsaved| {
                let zone = self.store.zone_exact(&unsaved.origin)?;
                Some(ZoneSave {
                    zone,
                    path: zone.home().file.as_deref()?,
                    base: Some(zone),
                    signed: unsaved.signed,
                })
            })
            .collect();
        let saved = save_zones(&unsaved).map_err(|error| error.to_string())?;
        let store = if saved.is_empty() {
            self.store
        } else {
            self.store.with_changes(&[], saved)
        };
        Ok(SavedZones {
            store,
            sources: self.sources,
            catalog: self.catalog,
        })
    }
}

#[derive(Clone, Copy)]
pub(crate) struct Served<'a> {
    pub(crate) store: &'a ZoneStore,
    pub(crate) signers: &'a ZoneSigners,
}

impl<'a> Served<'a> {
    /// None for a zone a source, a transfer or the catalog gave.
    fn configured(&self, origin: &Name) -> Option<(&'a Zone, Option<&'a ZoneSigningCtx>)> {
        let zone = self
            .store
            .zone_exact(origin)
            .filter(|zone| zone.source_name().is_none())?;
        Some((zone, self.signers.of(origin)))
    }
}

pub(crate) fn build_zone_store(
    cfg: &Config,
    tsig_keys: &TsigKeys,
    zone_signers: &ZoneSigners,
    current: Served<'_>,
    sources: Vec<(Arc<RunningSource>, Vec<Zone>)>,
    catalog_serials: &CatalogSerials,
) -> Result<ZoneBuild, String> {
    let named: HashSet<Vec<u8>> = config_names(cfg).map(|name| name.canonical_key()).collect();
    let (transferred, found): (Vec<&Zone>, Vec<&Zone>) = current
        .store
        .zones()
        .filter(|zone| match Keeper::of(zone) {
            Keeper::Primary => true,
            Keeper::Memory => !named.contains(&zone.origin().canonical_key()),
            _ => false,
        })
        .partition(|zone| is_transferred(zone) && !is_member(zone));
    // Of the zones of one name the last is served, as in `ZoneLedger::keeps_name`.
    let mut zones: Vec<Zone> = found.into_iter().cloned().collect();
    zones.extend(sources.iter().flat_map(|(_, given)| given).cloned());
    zones.extend(transferred.into_iter().cloned());
    let mut configured = ConfiguredZones::new(zone_signers, current, ZonemdPolicy::of(cfg));
    for config in &cfg.zones {
        configured.add(config)?;
    }
    configured.sign()?;
    zones.extend(configured.zones);
    for secondary in &cfg.secondary {
        if let Some(zone) = saved_secondary_zone(secondary, cfg, tsig_keys, current.store) {
            zones.push(zone);
        }
    }
    let mut store = ZoneStore::from_iter(zones);
    // The catalog lists every zone added above, so it comes last.
    let mut catalog = None;
    if let Some(origin) = served_catalog(cfg) {
        let now = onetdns_core::unix_now();
        if let Some((zone, issued)) = build_catalog(&store, &origin, catalog_serials, now) {
            store = store.with_changes(&[], vec![zone]);
            catalog = Some((origin, issued));
        }
    }
    let sources = sources
        .into_iter()
        .map(|(running, given)| {
            let served = |zone: &Zone| store.zone_exact(zone.origin()).and_then(Zone::source_name);
            let waiting = given
                .into_iter()
                .filter(|zone| served(zone) != Some(running.name()))
                .collect();
            SourceEntry {
                running,
                waiting: Arc::new(waiting),
            }
        })
        .collect();
    Ok(ZoneBuild {
        store,
        sources,
        catalog,
        unsaved: configured.unsaved,
    })
}

pub(crate) fn check_zone_files(cfg: &Config) -> Result<(), String> {
    let zonemd = ZonemdPolicy::of(cfg);
    for config in &cfg.zones {
        ZoneFile::read(config)?.parse(zonemd)?;
    }
    Ok(())
}

/// An empty name is the root.
pub(super) fn configured_origin(config: &ZoneConfig) -> Result<Name, String> {
    Name::from_str(origin_text(config))
        .map_err(|_| format!("Invalid DNS zone name: {}", config.origin))
}

fn origin_text(config: &ZoneConfig) -> &str {
    if config.origin.is_empty() {
        "."
    } else {
        &config.origin
    }
}

struct ZoneFile<'c> {
    config: &'c ZoneConfig,
    path: &'c Path,
    origin: Name,
    text: Paid<String>,
    digest: SourceDigest,
    /// This server signed the zone in it and saved it.
    marked: bool,
}

impl<'c> ZoneFile<'c> {
    fn read(config: &'c ZoneConfig) -> Result<Self, String> {
        let path = config
            .file
            .as_deref()
            .ok_or_else(|| format!("DNS zone '{}' has no file setting", config.origin))?;
        let text = onetdns_authority::source::read_zone_text(path).map_err(|error| {
            format!("Could not read DNS zone file '{}': {error}", path.display())
        })?;
        let (digest, marked) = SourceDigest::of_marked(&text);
        Ok(Self {
            config,
            path,
            origin: configured_origin(config)?,
            text,
            digest,
            marked,
        })
    }

    fn parse(&self, zonemd: ZonemdPolicy) -> Result<Zone, String> {
        let path = self.path.display();
        let zone = onetdns_authority::parse_zone(&self.text, origin_text(self.config))
            .map_err(|error| format!("Could not parse DNS zone file '{path}': {error}"))?;
        if !zone.origin().eq_ignore_case(&self.origin) {
            return Err(format!(
                "DNS zone file '{path}' is configured for zone '{}' but holds zone '{}'",
                self.config.origin,
                zone.origin().to_ascii_lower()
            ));
        }
        self.check(&zone, zonemd)?;
        Ok(zone)
    }

    fn check(&self, zone: &Zone, zonemd: ZonemdPolicy) -> Result<(), String> {
        zonemd_ok(zone, zonemd).then_some(()).ok_or_else(|| {
            format!(
                "ZONEMD verification failed for DNS zone '{}'",
                self.config.origin
            )
        })
    }

    fn home(&self) -> ZoneHome {
        ZoneHome {
            source: None,
            file: Some(self.path.into()),
            origin: Some(self.origin.to_ascii_lower().into()),
        }
    }
}

fn configured_signer<'a>(
    config: &ZoneConfig,
    origin: &Name,
    signers: &'a ZoneSigners,
) -> Result<Option<&'a ZoneSigningCtx>, String> {
    if !config.dnssec_sign {
        return Ok(None);
    }
    signers.of(origin).map(Some).ok_or_else(|| {
        format!(
            "Could not prepare the signing keys for DNS zone '{}'",
            config.origin
        )
    })
}

struct ConfiguredZones<'a> {
    signers: &'a ZoneSigners,
    current: Served<'a>,
    zonemd: ZonemdPolicy,
    zones: Vec<Zone>,
    unsaved: Vec<Unsaved>,
    batch: Batch<'a>,
    signing: Vec<Signing<'a>>,
}

struct Signing<'a> {
    ctx: &'a ZoneSigningCtx,
    digest: SourceDigest,
    home: ZoneHome,
    share: Share,
}

impl<'a> ConfiguredZones<'a> {
    fn new(signers: &'a ZoneSigners, current: Served<'a>, zonemd: ZonemdPolicy) -> Self {
        Self {
            signers,
            current,
            zonemd,
            zones: Vec::new(),
            unsaved: Vec::new(),
            batch: Batch::default(),
            signing: Vec::new(),
        }
    }

    fn add(&mut self, config: &ZoneConfig) -> Result<(), String> {
        let file = ZoneFile::read(config)?;
        let signer = configured_signer(config, &file.origin, self.signers)?;
        let held = self.current.configured(&file.origin);
        let unchanged = held.filter(|(zone, signed_with)| {
            zone.source_digest() == Some(file.digest)
                && match (signed_with, signer) {
                    (None, None) => true,
                    (Some(before), Some(now)) => before.signs_like(now),
                    _ => false,
                }
        });
        if let Some((zone, _)) = unchanged {
            file.check(zone, self.zonemd)?;
            self.zones.push(zone.clone().with_home(file.home()));
            return Ok(());
        }
        // Before signing computes the digest again.
        let zone = file.parse(self.zonemd)?;
        let (zone, unsaved) = match signer {
            Some(ctx) => match plan_configured(&zone, ctx, held, file.marked)
                .map_err(|error| signing_failed(&file.origin, &error))?
            {
                Some((plan, share)) => {
                    self.batch.add(plan);
                    self.signing.push(Signing {
                        ctx,
                        digest: file.digest,
                        home: file.home(),
                        share,
                    });
                    return if self.batch.is_full() {
                        self.sign()
                    } else {
                        Ok(())
                    };
                }
                None => {
                    ctx.log_signed();
                    (zone, false)
                }
            },
            // Any other file may hold a zone signed elsewhere, which is served as written.
            None if file.marked => {
                let served = held.map(|(held, _)| held.soa().serial);
                let zone = unsign_configured(zone, served).map_err(|error| {
                    format!(
                        "Could not remove the DNSSEC records from DNS zone '{}': {error}",
                        config.origin
                    )
                })?;
                (zone, true)
            }
            None => (zone, false),
        };
        if unsaved {
            self.unsaved.push(Unsaved {
                origin: zone.origin().clone(),
                signed: false,
            });
        }
        self.keep(zone, file.digest, file.home());
        Ok(())
    }

    fn sign(&mut self) -> Result<(), String> {
        let signed = self.batch.sign();
        for (records, signing) in signed.zip(std::mem::take(&mut self.signing)) {
            let Signing {
                ctx,
                digest,
                home,
                share,
            } = signing;
            let origin = &ctx.signer.owner;
            let zone = Records::from_parts(records, share)
                .and_then(Zone::build)
                .map_err(|error| signing_failed(origin, &error))?;
            ctx.log_signed();
            self.unsaved.push(Unsaved {
                origin: origin.clone(),
                signed: true,
            });
            self.keep(zone, digest, home);
        }
        Ok(())
    }

    fn keep(&mut self, zone: Zone, digest: SourceDigest, home: ZoneHome) {
        onetdns_core::info!(event = "authority.zones_loaded_config", origin = %zone.origin().to_ascii_lower(), "Loaded authoritative DNS zone from the configuration file");
        self.zones
            .push(zone.with_source_digest(digest).with_home(home));
    }
}

fn signing_failed(origin: &Name, error: &str) -> String {
    let origin = origin.to_ascii_lower();
    format!("Could not sign DNS zone '{origin}': {error}")
}

fn plan_configured<'a>(
    zone: &Zone,
    ctx: &'a ZoneSigningCtx,
    held: Option<(&Zone, Option<&ZoneSigningCtx>)>,
    marked: bool,
) -> Result<Option<(Plan<'a>, Share)>, String> {
    let previous = match held {
        Some((held, signer)) => signer.map(|_| held),
        None => marked.then_some(zone),
    };
    if held.is_none() && marked && ctx.is_up_to_date(zone)? {
        return Ok(None);
    }
    // Secondaries hold the served serial, or the file's when no zone is served.
    let served = held.map_or(zone, |(held, _)| held).soa().serial;
    let (mut records, share) = zone.unpack(made_by_signing)?.into_parts();
    bump_soa_serial_if_needed(&mut records, Some(served));
    Ok(Some((ctx.plan(records, previous), share)))
}

/// Validating resolvers reject the zone while the parent still publishes the DS.
fn unsign_configured(zone: Zone, served: Option<u32>) -> Result<Zone, String> {
    let at_apex: Vec<_> = zone.records_at(zone.origin()).collect();
    let records = zone.unpack(made_by_signing)?.map(|mut records| {
        bump_soa_serial_if_needed(&mut records, Some(served.unwrap_or(zone.soa().serial)));
        onetdns_dnssec::refresh_zonemd(&mut records);
        records
    })?;
    onetdns_core::warn!(
        event = "dnssec.zone_unsigned",
        zone = %zone.origin().to_ascii_lower(),
        ds = %requested_ds(&at_apex, zone.origin()).join(", "),
        "Removed the DNSSEC records this server added to a zone it no longer signs; validating resolvers reject the zone while the parent zone publishes the DS record shown here"
    );
    Zone::build(records)
}

fn requested_ds(records: &[onetdns_proto::Record], origin: &Name) -> Vec<String> {
    let zone = origin.to_ascii_lower();
    records
        .iter()
        .filter(|record| record.rtype.0 == 59 && record.name.eq_ignore_case(origin))
        .filter_map(onetdns_dnssec::Ds::from_record)
        .map(|ds| ds_record_text(&zone, &ds))
        .collect()
}

/// Served until its refresh replaces it.
fn saved_secondary_zone(
    secondary: &onetdns_config::SecondaryZone,
    cfg: &Config,
    tsig_keys: &TsigKeys,
    current: &ZoneStore,
) -> Option<Zone> {
    let Some(primary) = secondary.primary else {
        onetdns_core::warn!(event = "authority.secondary_no_primary", origin = %secondary.origin, "Skipped a secondary zone that has no primary server");
        return None;
    };
    let Ok(origin) = Name::from_str(&secondary.origin) else {
        onetdns_core::error!(event = "authority.secondary_name_invalid", origin = %secondary.origin, "Invalid secondary DNS zone name");
        return None;
    };
    let key = tsig_keys.find(secondary.tsig_key.as_deref());
    if secondary.tsig_key.is_some() && key.is_none() {
        onetdns_core::error!(event = "authority.secondary_tsig_missing", origin = %secondary.origin, "Skipped a secondary zone whose TSIG key was not found");
        return None;
    }
    if let Some(held) = current
        .zone_exact(&origin)
        .filter(|zone| is_transferred(zone))
    {
        return Some(held.clone());
    }
    let saved = load_secondary_cache(secondary, cfg, &origin);
    if let (Some(zone), Some(file)) = (saved, &secondary.file) {
        onetdns_core::info!(event = "authority.secondary_cache_restored", origin = %secondary.origin, file = %file.display(), "Restored saved secondary DNS zone and scheduled its refresh");
        return Some(zone);
    }
    onetdns_core::info!(event = "authority.secondary_initial_transfer_scheduled", origin = %secondary.origin, %primary, "Scheduled the first transfer of secondary DNS zone in the background");
    None
}

#[cfg(test)]
#[path = "../../tests/unit/zones/build.rs"]
mod tests;
