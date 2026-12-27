//! Builds the zone store from the config: zone files, zone sources, saved secondary zones and the
//! catalog zone, beside the zones transfers gave.

use onetdns_authority::source::{SourceDigest, ZoneHome};
use onetdns_config::Config;

use super::catalog::{catalog_zone, log_published, served_catalog, CatalogSerials};
use super::edit::{
    bump_soa_serial_if_needed, ensure_zone_file_unchanged, persist_zone,
    zone_records_without_closing_soa,
};
use super::keeper::{named_in_config, Keeper};
use super::secondary::{is_transferred, load_secondary_cache};
use super::signing::{ds_record_text, ZoneSigningCtx};
use super::sources::{zone_source_specs, ZoneSourceSpec};
use super::tsig::TsigKeys;
use super::zonemd::{zonemd_ok, ZonemdPolicy};
use crate::atomic_file::change_together;

/// A store built from the config, served only through [`ZoneBuild::into_served`].
pub(crate) struct ZoneBuild {
    store: onetdns_authority::ZoneStore,
    /// For [`ZoneState::reconcile_watchers`](super::ZoneState::reconcile_watchers), so a new watcher
    /// continues from this read instead of reading again.
    sources: Vec<ZoneSourceSpec>,
    unsaved: Vec<Unsaved>,
}

/// A configured zone its file does not hold as it is served: signed under a serial the file lacks,
/// or with the signing removed that the file still has.
#[derive(Debug, PartialEq)]
struct Unsaved {
    origin: onetdns_proto::Name,
    signed: bool,
}

impl ZoneBuild {
    /// Saves the zones signed under a serial their files lack and the zones whose signing was
    /// removed, so a restart does not go back to the old ones, then gives the store to serve with
    /// the sources it read. Runs under the zone change lock. A failed save gives no store and
    /// leaves the files as they were: the files saved before the one that failed are put back.
    pub(crate) fn into_served(
        self,
    ) -> Result<(onetdns_authority::ZoneStore, Vec<ZoneSourceSpec>), String> {
        // A zone a source gave under the same name is served in its place and has its own file.
        let unsaved: Vec<(&onetdns_authority::Zone, &std::path::Path, bool)> = self
            .unsaved
            .iter()
            .filter_map(|unsaved| Some((self.store.zone_exact(&unsaved.origin)?, unsaved.signed)))
            .filter(|(zone, _)| Keeper::of(zone) == Keeper::Config)
            .filter_map(|(zone, signed)| Some((zone, zone.home().file.as_deref()?, signed)))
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
        Ok((store, self.sources))
    }
}

fn not_saved(
    zone: &onetdns_authority::Zone,
    signed: bool,
    error: &onetdns_control::ChangeError,
) -> String {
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
    pub(crate) store: &'a onetdns_authority::ZoneStore,
    pub(crate) signers: &'a [(onetdns_proto::Name, ZoneSigningCtx)],
}

impl<'a> Served<'a> {
    /// The zone served at `origin` from a configured zone file, with the keys that signed it. A zone
    /// a source, a transfer or the catalog gave carries a source name, so it is not one.
    fn configured(
        &self,
        origin: &onetdns_proto::Name,
    ) -> Option<(&'a onetdns_authority::Zone, Option<&'a ZoneSigningCtx>)> {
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

/// `current` is what the server serves now. A configured zone whose file and keys did not change
/// stays as it is. A source that cannot be read keeps the zones it gave there. What transfers gave
/// there is kept: a secondary's copy as its saved copy would be, the rest only where the config
/// serves nothing of the same name. So is a zone the management API holds in memory, unless the
/// config now uses its name.
pub(crate) fn build_zone_store(
    cfg: &Config,
    tsig_keys: &TsigKeys,
    zone_signers: &[(onetdns_proto::Name, ZoneSigningCtx)],
    current: Option<Served<'_>>,
    catalog_serials: &CatalogSerials,
) -> Result<ZoneBuild, String> {
    let zonemd = ZonemdPolicy::of(cfg);
    let mut zones = Vec::with_capacity(cfg.zones.len() + cfg.secondary.len());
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
    let current = current.map(|current| current.store);
    let mut sources = zone_source_specs(cfg);
    for spec in &mut sources {
        spec.load_into(&mut zones, zonemd, current);
    }
    for secondary in &cfg.secondary {
        if let Some(zone) = saved_secondary_zone(secondary, cfg, tsig_keys, current) {
            zones.push(zone);
        }
    }
    let mut store = onetdns_authority::ZoneStore::from_iter(zones);
    // Among the transferred ones are catalog members, and what an old config transferred: the
    // refresh task drops what it no longer keeps.
    let kept: Vec<onetdns_authority::Zone> = current
        .into_iter()
        .flat_map(onetdns_authority::ZoneStore::zones)
        .filter(|zone| match Keeper::of(zone) {
            Keeper::Primary => true,
            Keeper::Memory => !named_in_config(cfg, zone.origin()),
            _ => false,
        })
        .filter(|zone| store.zone_exact(zone.origin()).is_none())
        .cloned()
        .collect();
    if !kept.is_empty() {
        store = store.with_changes(&[], kept);
    }
    // The catalog lists every zone added above, so it comes last.
    if let Some(catalog) = served_catalog(cfg)
        .and_then(|origin| catalog_zone(&store, &origin, catalog_serials, onetdns_core::unix_now()))
    {
        log_published(&store, &catalog);
        store = store.with_changes(&[], vec![catalog]);
    }
    Ok(ZoneBuild {
        store,
        sources,
        unsaved,
    })
}

/// The keys `config` has `origin` signed with; None for a zone it does not sign.
fn configured_signer<'s>(
    config: &onetdns_config::ZoneConfig,
    origin: &onetdns_proto::Name,
    zone_signers: &'s [(onetdns_proto::Name, ZoneSigningCtx)],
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
    config: &onetdns_config::ZoneConfig,
    zone_signers: &[(onetdns_proto::Name, ZoneSigningCtx)],
    zonemd: ZonemdPolicy,
    current: Option<Served<'_>>,
) -> Result<(onetdns_authority::Zone, bool), String> {
    let path = config
        .file
        .as_ref()
        .ok_or_else(|| format!("DNS zone '{}' has no file setting", config.origin))?;
    let text = onetdns_authority::source::read_zone_text(path)
        .map_err(|error| format!("Could not read DNS zone file '{}': {error}", path.display()))?;
    let (digest, marked) = SourceDigest::of_marked(&text);
    let origin_text = if config.origin.is_empty() {
        "."
    } else {
        &config.origin
    };
    let origin = onetdns_proto::Name::from_str(origin_text)
        .map_err(|_| format!("Invalid DNS zone name: {}", config.origin))?;
    let home = ZoneHome {
        source: None,
        file: Some(path.as_path().into()),
        origin: Some(origin.to_ascii_lower().into()),
    };
    let check = |zone: &onetdns_authority::Zone| {
        zonemd_ok(zone, zonemd).then_some(()).ok_or_else(|| {
            format!(
                "ZONEMD verification failed for DNS zone '{}'",
                config.origin
            )
        })
    };
    let signer = configured_signer(config, &origin, zone_signers)?;
    let held = current.and_then(|current| current.configured(&origin));
    let unchanged = held.filter(|(zone, signed_with)| {
        zone.source_digest() == Some(digest)
            && match (signed_with, signer) {
                (None, None) => true,
                (Some(before), Some(now)) => before.signs_like(now),
                _ => false,
            }
    });
    if let Some((zone, _)) = unchanged {
        check(zone)?;
        return Ok((zone.clone().with_home(home), true));
    }
    let zone = onetdns_authority::parse_zone(&text, origin_text).map_err(|error| {
        format!(
            "Could not parse DNS zone file '{}': {error}",
            path.display()
        )
    })?;
    if !zone.origin().eq_ignore_case(&origin) {
        return Err(format!(
            "DNS zone file '{}' is configured for zone '{}' but holds zone '{}'",
            path.display(),
            config.origin,
            zone.origin().to_ascii_lower()
        ));
    }
    // Before signing, which computes the digest again.
    check(&zone)?;
    let (zone, saved) = match signer {
        Some(ctx) => {
            let signed = sign_configured(zone, ctx, held, marked)
                .map_err(|error| format!("Could not sign DNS zone '{}': {error}", config.origin))?;
            ctx.log_signed();
            signed
        }
        // Any other file may hold a zone signed elsewhere, which is served as written.
        None if marked => {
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
    Ok((zone.with_source_digest(digest).with_home(home), saved))
}

/// Signs `zone`, keeping signatures from the zone `held` serves from its file, or else from the
/// file itself when it is `marked` as a signed zone this server saved. A result that differs from
/// what was served moves past its serial unless the file already did, and comes with false: it
/// must be saved before it is served.
fn sign_configured(
    zone: onetdns_authority::Zone,
    ctx: &ZoneSigningCtx,
    held: Option<(&onetdns_authority::Zone, Option<&ZoneSigningCtx>)>,
    marked: bool,
) -> Result<(onetdns_authority::Zone, bool), String> {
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
    let zone =
        onetdns_authority::Zone::from_records(ctx.sign_reusing(&records, &previous).records)?;
    let saved = zone.soa().serial == file_serial;
    Ok((zone, saved))
}

/// `zone`, which this server signed, without what signing added, under a serial past the one
/// secondaries may hold: `served`, else the file's. Validating resolvers reject the zone while the
/// parent zone publishes the DS this server asked for, so the warning names it.
fn unsign_configured(
    zone: onetdns_authority::Zone,
    served: Option<u32>,
) -> Result<onetdns_authority::Zone, String> {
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
    onetdns_authority::Zone::from_records(records)
}

/// The DS records the CDS records among `records` ask the parent of `origin` to publish.
fn requested_ds(records: &[onetdns_proto::Record], origin: &onetdns_proto::Name) -> Vec<String> {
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
    current: Option<&onetdns_authority::ZoneStore>,
) -> Option<onetdns_authority::Zone> {
    let Some(primary) = secondary.primary else {
        onetdns_core::warn!(event = "authority.secondary_no_primary", origin = %secondary.origin, "Skipped a secondary zone that has no primary server");
        return None;
    };
    let Ok(origin) = onetdns_proto::Name::from_str(&secondary.origin) else {
        onetdns_core::error!(event = "authority.secondary_name_invalid", origin = %secondary.origin, "Invalid secondary DNS zone name");
        return None;
    };
    let key = tsig_keys.find(secondary.tsig_key.as_deref());
    if secondary.tsig_key.is_some() && key.is_none() {
        onetdns_core::error!(event = "authority.secondary_tsig_missing", origin = %secondary.origin, "Skipped a secondary zone whose TSIG key was not found");
        return None;
    }
    if let Some(held) = current
        .and_then(|current| current.zone_exact(&origin))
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
mod tests;
