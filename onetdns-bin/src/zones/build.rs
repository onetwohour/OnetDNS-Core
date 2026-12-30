//! Builds the zone store from the config: zone files, what the zone sources give, saved secondary
//! zones and the catalog zone, beside the zones transfers gave.

use std::path::Path;
use std::sync::Arc;

use onetdns_authority::source::{SourceDigest, ZoneHome};
use onetdns_authority::{Zone, ZoneStore};
use onetdns_config::{Config, ZoneConfig};
use onetdns_core::memory::Paid;
use onetdns_proto::Name;

use super::catalog::{build_catalog, served_catalog, CatalogSerials, Issued};
use super::edit::{
    bump_soa_serial_if_needed, ensure_zone_file_unchanged, persist_zone,
    zone_records_without_closing_soa,
};
use super::keeper::{named_in_config, Keeper};
use super::ledger::SourceEntry;
use super::secondary::{is_member, is_transferred, load_secondary_cache};
use super::signing::{ds_record_text, ZoneSigningCtx};
use super::sources::RunningSource;
use super::tsig::TsigKeys;
use super::zonemd::{zonemd_ok, ZonemdPolicy};
use crate::atomic_file::change_together;

/// A store built from the config. Nothing outside it changed yet.
pub(crate) struct ZoneBuild {
    store: ZoneStore,
    sources: Vec<SourceEntry>,
    catalog: Option<(Name, Issued)>,
    unsaved: Vec<Unsaved>,
}

/// A build whose zone files hold what it serves.
/// [`ZoneState::install`](super::ZoneState::install) serves it.
pub(crate) struct SavedZones {
    pub(super) store: ZoneStore,
    pub(super) sources: Vec<SourceEntry>,
    /// The catalog this server publishes, and the serial it was built under.
    pub(super) catalog: Option<(Name, Issued)>,
}

/// A configured zone its file does not hold as it is served: signed, or with the signing removed
/// that the file still has.
#[derive(Debug, PartialEq)]
struct Unsaved {
    origin: Name,
    signed: bool,
}

impl ZoneBuild {
    /// Saves the zones signed anew and the zones whose signing was removed, so a restart does not
    /// go back to the old ones. Runs under the zone change lock. A failure leaves the files as they
    /// were: the files saved before the one that failed are put back.
    pub(crate) fn save(self) -> Result<SavedZones, String> {
        let unsaved: Vec<(&Zone, &Path, bool)> = self
            .unsaved
            .iter()
            .filter_map(|unsaved| {
                let zone = self.store.zone_exact(&unsaved.origin)?;
                Some((zone, zone.home().file.as_deref()?, unsaved.signed))
            })
            .collect();
        // Checked first, so a file edited outside stops the save before any file changes.
        for &(zone, path, signed) in &unsaved {
            ensure_zone_file_unchanged(path, Some(zone))
                .map_err(|error| not_saved(zone, signed, &error))?;
        }
        let saved = change_together(
            &unsaved,
            |&(_, path, _)| path,
            |&(zone, _, signed)| {
                persist_zone(Some(zone), zone.clone(), signed)
                    .map_err(|error| not_saved(zone, signed, &error))
            },
            |path, saved| ensure_zone_file_unchanged(path, Some(saved)).is_ok(),
        )?;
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

fn not_saved(zone: &Zone, signed: bool, error: &onetdns_control::ChangeError) -> String {
    format!(
        "Could not save DNS zone '{}' {}: {error}",
        zone.origin().to_ascii_lower(),
        if signed {
            "signed again"
        } else {
            "without its DNSSEC records"
        }
    )
}

/// What the server serves while a new store is built: the store, and the keys that signed its
/// signed zones.
#[derive(Clone, Copy)]
pub(crate) struct Served<'a> {
    pub(crate) store: &'a ZoneStore,
    pub(crate) signers: &'a [(Name, ZoneSigningCtx)],
}

impl<'a> Served<'a> {
    /// The zone served at `origin` from a configured zone file, with the keys that signed it. A zone
    /// a source, a transfer or the catalog gave carries a source name, so it is not one.
    fn configured(&self, origin: &Name) -> Option<(&'a Zone, Option<&'a ZoneSigningCtx>)> {
        let zone = self
            .store
            .zone_exact(origin)
            .filter(|zone| zone.source_name().is_none())?;
        let signer = self
            .signers
            .iter()
            .find(|(signed, _)| signed.eq_ignore_case(origin))
            .map(|(_, ctx)| ctx);
        Some((zone, signer))
    }
}

/// `sources` are the zone sources of `cfg` with the zones they give. `current` is what the server
/// serves now: a configured zone whose file and keys did not change stays as it is, what transfers
/// gave is kept until the refresh task drops it, and so is a zone the management API holds in
/// memory unless the config now uses its name.
pub(crate) fn build_zone_store(
    cfg: &Config,
    tsig_keys: &TsigKeys,
    zone_signers: &[(Name, ZoneSigningCtx)],
    current: Served<'_>,
    sources: Vec<(Arc<RunningSource>, Vec<Zone>)>,
    catalog_serials: &CatalogSerials,
) -> Result<ZoneBuild, String> {
    let zonemd = ZonemdPolicy::of(cfg);
    let (transferred, found): (Vec<&Zone>, Vec<&Zone>) = current
        .store
        .zones()
        .filter(|zone| match Keeper::of(zone) {
            Keeper::Primary => true,
            Keeper::Memory => !named_in_config(cfg, zone.origin()),
            _ => false,
        })
        .partition(|zone| is_transferred(zone) && !is_member(zone));
    // Of the zones of one name the last is served. `ZoneLedger::keeps_name` goes by the same order.
    let mut zones: Vec<Zone> = found.into_iter().cloned().collect();
    zones.extend(sources.iter().flat_map(|(_, given)| given).cloned());
    zones.extend(transferred.into_iter().cloned());
    let mut unsaved = Vec::new();
    for config in &cfg.zones {
        let (zone, saved) = configured_zone(config, zone_signers, zonemd, current)?;
        if !saved {
            unsaved.push(Unsaved {
                origin: zone.origin().clone(),
                signed: config.dnssec_sign,
            });
        }
        zones.push(zone);
    }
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
        unsaved,
    })
}

/// Whether every zone file the config names loads, as a start from `cfg` requires.
pub(crate) fn check_zone_files(cfg: &Config) -> Result<(), String> {
    let zonemd = ZonemdPolicy::of(cfg);
    for config in &cfg.zones {
        ZoneFile::read(config)?.parse(zonemd)?;
    }
    Ok(())
}

/// The name `config` gives its zone; an empty one is the root.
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

/// A zone file the config names, as it is on disk.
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

/// The keys `config` has `origin` signed with; None for a zone it does not sign.
fn configured_signer<'s>(
    config: &ZoneConfig,
    origin: &Name,
    zone_signers: &'s [(Name, ZoneSigningCtx)],
) -> Result<Option<&'s ZoneSigningCtx>, String> {
    if !config.dnssec_sign {
        return Ok(None);
    }
    zone_signers
        .iter()
        .find(|(signed, _)| signed.eq_ignore_case(origin))
        .map(|(_, signer)| Some(signer))
        .ok_or_else(|| {
            format!(
                "Could not prepare the signing keys for DNS zone '{}'",
                config.origin
            )
        })
}

/// A zone file the config names, signed when the config asks for it. Unlike a zone source, a file
/// that cannot be loaded fails the build, so a configured zone never disappears silently. The zone
/// `current` serves from it stays as it is while the file and the keys that signed it are
/// unchanged. Comes with false when the file does not hold it as it is returned ([`Unsaved`]).
fn configured_zone(
    config: &ZoneConfig,
    zone_signers: &[(Name, ZoneSigningCtx)],
    zonemd: ZonemdPolicy,
    current: Served<'_>,
) -> Result<(Zone, bool), String> {
    let file = ZoneFile::read(config)?;
    let signer = configured_signer(config, &file.origin, zone_signers)?;
    let held = current.configured(&file.origin);
    let unchanged = held.filter(|(zone, signed_with)| {
        zone.source_digest() == Some(file.digest)
            && match (signed_with, signer) {
                (None, None) => true,
                (Some(before), Some(now)) => before.signs_like(now),
                _ => false,
            }
    });
    if let Some((zone, _)) = unchanged {
        file.check(zone, zonemd)?;
        return Ok((zone.clone().with_home(file.home()), true));
    }
    // Checks the ZONEMD digest before signing computes it again.
    let zone = file.parse(zonemd)?;
    let (zone, saved) = match signer {
        Some(ctx) => {
            let signed = sign_configured(zone, ctx, held, file.marked)
                .map_err(|error| format!("Could not sign DNS zone '{}': {error}", config.origin))?;
            ctx.log_signed();
            signed
        }
        // Any other file may hold a zone signed elsewhere, which is served as written.
        None if file.marked => {
            let served = held.map(|(held, _)| held.soa().serial);
            let zone = unsign_configured(zone, served).map_err(|error| {
                format!(
                    "Could not remove the DNSSEC records from DNS zone '{}': {error}",
                    config.origin
                )
            })?;
            (zone, false)
        }
        None => (zone, true),
    };
    onetdns_core::info!(event = "authority.zones_loaded_config", origin = %zone.origin().to_ascii_lower(), "Loaded authoritative DNS zone from the configuration file");
    let home = file.home();
    Ok((zone.with_source_digest(file.digest).with_home(home), saved))
}

/// Signs `zone`, keeping signatures from the zone `held` serves from its file, or else from the
/// file itself when it is `marked` as a signed zone this server saved. A result that differs from
/// what was served moves past its serial unless the file already did. Comes with false unless the
/// file already holds the result.
fn sign_configured(
    zone: Zone,
    ctx: &ZoneSigningCtx,
    held: Option<(&Zone, Option<&ZoneSigningCtx>)>,
    marked: bool,
) -> Result<(Zone, bool), String> {
    let file_serial = zone.soa().serial;
    let mut records = zone_records_without_closing_soa(&zone);
    // Secondaries hold the served serial, so new keys or signatures move past it when the file did
    // not. With no zone served, they may hold the file's.
    let previous = match held {
        Some((held, signed_with)) => {
            bump_soa_serial_if_needed(&mut records, Some(held.soa().serial));
            match signed_with {
                Some(_) => zone_records_without_closing_soa(held),
                None => Vec::new(),
            }
        }
        None if marked => {
            let kept = ctx.sign_reusing(&records, &records);
            // Every signature came from the file and nothing in it was dropped, so the file is
            // the signed zone.
            if kept.new_signatures == 0 && kept.records.len() == records.len() {
                return Ok((zone, true));
            }
            bump_soa_serial_if_needed(&mut records, Some(file_serial));
            kept.records
        }
        None => {
            bump_soa_serial_if_needed(&mut records, Some(file_serial));
            Vec::new()
        }
    };
    let zone = Zone::from_records(ctx.sign_reusing(&records, &previous).records)?;
    Ok((zone, false))
}

/// `zone`, which this server signed, without what signing added, under a serial past the one
/// secondaries may hold: `served`, else the file's. Validating resolvers reject the zone while the
/// parent zone publishes the DS this server asked for, so the warning names it.
fn unsign_configured(zone: Zone, served: Option<u32>) -> Result<Zone, String> {
    let (signing, mut records): (Vec<_>, Vec<_>) = zone_records_without_closing_soa(&zone)
        .into_iter()
        .partition(|record| onetdns_dnssec::sign::made_by_signing(record.rtype));
    bump_soa_serial_if_needed(&mut records, Some(served.unwrap_or(zone.soa().serial)));
    onetdns_dnssec::refresh_zonemd(&mut records);
    onetdns_core::warn!(
        event = "dnssec.zone_unsigned",
        zone = %zone.origin().to_ascii_lower(),
        ds = %requested_ds(&signing, zone.origin()).join(", "),
        "Removed the DNSSEC records this server added to a zone it no longer signs; validating resolvers reject the zone while the parent zone publishes the DS record shown here"
    );
    Zone::from_records(records)
}

/// The DS records the CDS records among `records` ask the parent of `origin` to publish.
fn requested_ds(records: &[onetdns_proto::Record], origin: &Name) -> Vec<String> {
    let zone = origin.to_ascii_lower();
    records
        .iter()
        .filter(|record| record.rtype.0 == 59 && record.name.eq_ignore_case(origin))
        .filter_map(onetdns_dnssec::Ds::from_record)
        .map(|ds| ds_record_text(&zone, &ds))
        .collect()
}

/// The copy of a secondary zone served until its refresh replaces it: the one a transfer gave
/// `current`, else the one the last transfer saved. None when there is neither, or when a setting
/// rules the zone out.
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
