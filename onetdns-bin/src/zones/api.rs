//! Zone edits through the management API: what it may change, where a zone is kept once changed,
//! and how records are shown and named.

use onetdns_authority::source::ZoneHome;
use onetdns_authority::{Zone, ZoneStore};
use onetdns_config::Config;
use onetdns_control::ChangeError;
use onetdns_core::{MutexExt, SnapshotCell};
use onetdns_dnssec::sign::made_by_signing;
use onetdns_proto::{Name, RData, Record, RecordType};

use super::edit::ensure_zone_file_unchanged;
use super::keeper::{named_in_config, Keeper};
use super::sources::dir_source_name;
use super::zonemd::{zonemd_ok, ZonemdPolicy};
use super::{
    remove_zones, serial_gt, zone_records_without_closing_soa, ZoneApplyResult, ZoneLedger,
    ZoneState,
};
use crate::config::config_write_lock;

/// Presentation format.
pub(crate) fn zone_record_value(record: &Record) -> String {
    onetdns_authority::rdata_text(&record.rdata)
}

/// Names are absolute, with the trailing dot. The record delete API reads a name without the dot as
/// relative to the zone, so a listed name sent back without the dot would get the zone name
/// appended twice and never match.
pub(crate) fn zone_record_json(record: &Record) -> String {
    format!(
        "{{\"name\":{},\"type\":{},\"ttl\":{},\"value\":{}}}",
        onetdns_core::json::escape(&format!("{}.", record.name.to_ascii_lower())),
        onetdns_core::json::escape(&record.rtype.text()),
        record.ttl,
        onetdns_core::json::escape(&zone_record_value(record))
    )
}

/// Usable as a file name; rejects names that escape the directory.
fn safe_zone_key(origin: &str) -> Result<String, String> {
    let key = origin.trim_end_matches('.').to_ascii_lowercase();
    if key.is_empty() {
        return Err("The zone origin is empty".to_string());
    }
    let valid = key.split('.').all(|label| {
        !label.is_empty()
            && label.len() <= 63
            && label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    });
    if !valid {
        return Err(format!(
            "Invalid DNS zone name (path or disallowed characters): {origin}"
        ));
    }
    Ok(key)
}

fn zone_name(origin: &str) -> Result<Name, ChangeError> {
    Name::from_str(origin)
        .map_err(|_| ChangeError::Invalid(format!("Invalid DNS zone name: {origin}")))
}

/// A mnemonic, the RFC 3597 `TYPE` form or a plain number.
fn record_type(text: &str) -> Option<RecordType> {
    let text = text.trim();
    RecordType::from_name(text).or_else(|| text.parse().ok().map(RecordType))
}

fn refused(why: &str, what: &str) -> ChangeError {
    ChangeError::Refused(format!("{why}: {what}"))
}

/// The zone served at `origin`, unless something other than this API keeps its content: an edit
/// here would be undone by the next transfer, publication or read.
fn editable<'s>(store: &'s ZoneStore, origin: &Name) -> Result<Option<&'s Zone>, ChangeError> {
    let Some(zone) = store.zone_exact(origin) else {
        return Ok(None);
    };
    let why = match Keeper::of(zone) {
        Keeper::Config | Keeper::Directory | Keeper::Memory => return Ok(Some(zone)),
        Keeper::Primary => {
            "This DNS zone is transferred from its primary, so it can be changed only there"
        }
        Keeper::Publisher => "This server publishes this catalog DNS zone and keeps it itself",
        Keeper::External => {
            "This DNS zone comes from an external store (database, etcd or LMDB), so it can be changed only there"
        }
    };
    Err(refused(why, &origin.to_ascii_lower()))
}

fn served<'s>(store: &'s ZoneStore, origin: &Name) -> Result<&'s Zone, ChangeError> {
    editable(store, origin)?.ok_or_else(|| {
        ChangeError::Missing(format!("DNS zone not found: {}", origin.to_ascii_lower()))
    })
}

/// Where the zone at `origin` is kept once changed: the file `served` came from, or a new one in
/// `zones_dir` for a zone no file holds yet. Without `zones_dir` that one stays in memory.
fn home_for(cfg: &Config, origin: &Name, served: Option<&Zone>) -> Result<ZoneHome, ChangeError> {
    if let Some(home) = served.map(Zone::home).filter(|home| home.file.is_some()) {
        return Ok(home.clone());
    }
    let key = safe_zone_key(&origin.to_ascii_lower())?;
    if named_in_config(cfg, origin) {
        return Err(refused(
            "The configuration already uses this DNS zone name",
            &key,
        ));
    }
    Ok(match &cfg.zones_dir {
        Some(dir) => ZoneHome {
            source: Some(dir_source_name(dir).into()),
            file: Some(dir.join(format!("{key}.zone")).into()),
            origin: Some(key.into()),
        },
        None => ZoneHome::default(),
    })
}

/// Whether serving `given` in the place of `served` would change nothing: it is kept in the same
/// place, holds the same records and gives no later serial. In a zone this server signs, what
/// signing adds is not part of what was given.
fn changes_nothing(served: &Zone, given: &Zone, signed_here: bool) -> bool {
    let soa = |zone: &Zone| {
        let mut record = zone.soa_record();
        if let RData::Soa(soa) = &mut record.rdata {
            soa.serial = 0;
        }
        (record.ttl, record.rdata.canonical())
    };
    served.home() == given.home()
        && !serial_gt(given.soa().serial, served.soa().serial)
        && soa(served) == soa(given)
        && served.same_records(given, |rtype| {
            rtype != RecordType::SOA && !(signed_here && made_by_signing(rtype))
        })
}

impl ZoneState {
    /// Runs `change` under the config write lock, so the config it sees is the one the zones were
    /// built from, and under the zone change lock.
    fn edit<T>(
        &self,
        runtime_cfg: &SnapshotCell<Config>,
        change: impl FnOnce(&Config, &mut ZoneLedger, &ZoneStore) -> Result<T, ChangeError>,
    ) -> Result<T, ChangeError> {
        let _held = config_write_lock().lock();
        let cfg = runtime_cfg.load();
        let mut ledger = self.ledger.lock_recover();
        change(&cfg, &mut ledger, &self.store.load())
    }

    /// Serves `given` in the place of `served` unless that changes nothing.
    fn replace(
        &self,
        ledger: &mut ZoneLedger,
        served: Option<&Zone>,
        given: &Zone,
        change: &str,
    ) -> Result<ZoneApplyResult, ChangeError> {
        let signed = self.signer_of(given).is_some();
        match served.filter(|served| changes_nothing(served, given, signed)) {
            Some(served) => Ok(ZoneApplyResult {
                origin: served.origin().to_ascii_lower(),
                serial: served.soa().serial,
                records: zone_records_without_closing_soa(served)
                    .len()
                    .saturating_sub(1),
                changed: false,
                persisted: served.home().file.is_some(),
                signed,
            }),
            None => self.apply(&mut ledger.journals, given, change),
        }
    }

    /// Replaces the zone at `origin` with the one `text` holds, or creates it; with `only_new`, only
    /// creates it.
    pub(crate) fn put(
        &self,
        runtime_cfg: &SnapshotCell<Config>,
        origin: &str,
        text: &str,
        only_new: bool,
    ) -> Result<ZoneApplyResult, ChangeError> {
        let name = zone_name(origin)?;
        let given = onetdns_authority::parse_zone(text, origin)
            .map_err(|error| ChangeError::Invalid(format!("Invalid DNS zone data: {error}")))?;
        if !given.origin().eq_ignore_case(&name) {
            return Err(ChangeError::Invalid(format!(
                "The SOA record is for another DNS zone: {}",
                given.origin().to_ascii_lower()
            )));
        }
        self.edit(runtime_cfg, |cfg, ledger, store| {
            let served = editable(store, &name)?;
            if only_new && served.is_some() {
                return Err(ChangeError::Exists(format!(
                    "The DNS zone already exists: {}",
                    name.to_ascii_lower()
                )));
            }
            let given = given.with_home(home_for(cfg, &name, served)?);
            if !zonemd_ok(&given, ZonemdPolicy::of(cfg)) {
                return Err(ChangeError::Invalid(format!(
                    "The DNS zone has no ZONEMD record that matches it: {}",
                    name.to_ascii_lower()
                )));
            }
            self.replace(ledger, served, &given, "zone save")
        })
    }

    /// Stops serving the zone and deletes its file, if any; returns whether there was one. Every
    /// load reads the files `[[zones]]` names, so deleting one would stop the next load.
    pub(crate) fn delete(
        &self,
        runtime_cfg: &SnapshotCell<Config>,
        origin: &str,
    ) -> Result<bool, ChangeError> {
        let name = zone_name(origin)?;
        let file_removed = self.edit(runtime_cfg, |_, ledger, store| {
            let zone = served(store, &name)?;
            if Keeper::of(zone) == Keeper::Config {
                return Err(refused(
                    "This DNS zone is listed in [[zones]]; remove it from the configuration first",
                    &name.to_ascii_lower(),
                ));
            }
            if let Some(file) = &zone.home().file {
                ensure_zone_file_unchanged(file, Some(zone))?;
                // A zone read from a file has the digest just compared, so the file is there.
                std::fs::remove_file(file).map_err(|error| {
                    ChangeError::Failed(format!(
                        "Could not delete the DNS zone file: {}: {error}",
                        file.display()
                    ))
                })?;
            }
            remove_zones(
                &self.store,
                ledger,
                &self.notify,
                std::slice::from_ref(&name),
            );
            Ok(zone.home().file.is_some())
        })?;
        onetdns_core::info!(event = "authority.zone_deleted", origin = %name.to_ascii_lower(), file_removed, "Deleted DNS zone");
        Ok(file_removed)
    }

    /// Adds the records `text` holds, written as in a zone file. One without a TTL takes that of
    /// the RRset it joins.
    pub(crate) fn add_records(
        &self,
        runtime_cfg: &SnapshotCell<Config>,
        origin: &str,
        text: &str,
    ) -> Result<ZoneApplyResult, ChangeError> {
        let name = zone_name(origin)?;
        let invalid = |error: String| ChangeError::Invalid(format!("Invalid DNS record: {error}"));
        self.edit(runtime_cfg, |cfg, ledger, store| {
            let served = served(store, &name)?;
            let added = onetdns_authority::parse_added_records(text, served).map_err(invalid)?;
            if added.is_empty() {
                return Err("DNS record text is empty".into());
            }
            if added.iter().any(|record| record.rtype == RecordType::SOA) {
                return Err("A DNS zone has one SOA record, so another cannot be added".into());
            }
            for record in added.iter() {
                self.refuse_signing_type(served, record.rtype)?;
            }
            let mut records = zone_records_without_closing_soa(served);
            records.extend(added.into_records());
            let given = Zone::from_records(records)
                .map_err(invalid)?
                .with_home(home_for(cfg, &name, Some(served))?);
            self.replace(ledger, Some(served), &given, "record add")
        })
    }

    /// Deletes the records of type `rtype` at `owner`, or with `value` those of that data, however
    /// it is written. Returns how many there were beside what the zone became.
    pub(crate) fn delete_records(
        &self,
        runtime_cfg: &SnapshotCell<Config>,
        origin: &str,
        owner: &str,
        rtype: &str,
        value: Option<&str>,
    ) -> Result<(usize, ZoneApplyResult), ChangeError> {
        let name = zone_name(origin)?;
        let wanted =
            record_type(rtype).ok_or_else(|| format!("Unsupported DNS record type: {rtype}"))?;
        if wanted == RecordType::SOA {
            return Err(ChangeError::Refused(
                "The SOA record cannot be deleted".to_string(),
            ));
        }
        let at = onetdns_authority::parse_name(owner, &name)
            .map_err(|_| format!("Invalid DNS name: {owner}"))?;
        let data = value
            .map(|value| onetdns_authority::parse_rdata_text(&wanted.text(), value, &name))
            .transpose()
            .map_err(|error| format!("Invalid DNS record: {error}"))?
            .map(|rdata| rdata.canonical());
        self.edit(runtime_cfg, |cfg, ledger, store| {
            let served = served(store, &name)?;
            self.refuse_signing_type(served, wanted)?;
            let mut records = zone_records_without_closing_soa(served);
            let held = records.len();
            records.retain(|record| {
                record.rtype != wanted
                    || !record.name.eq_ignore_case(&at)
                    || data
                        .as_ref()
                        .is_some_and(|data| record.rdata.canonical() != *data)
            });
            let deleted = held - records.len();
            if deleted == 0 {
                return Err(ChangeError::Missing(format!(
                    "No matching DNS record: {owner} {rtype}"
                )));
            }
            if ZonemdPolicy::of(cfg).misses_digest(&records, &name) {
                return Err(refused(
                    "The configuration requires a ZONEMD record, so a DNS zone cannot be left without one",
                    &name.to_ascii_lower(),
                ));
            }
            let given = Zone::from_records(records)
                .map_err(|error| {
                    ChangeError::Invalid(format!("Could not rebuild the DNS zone: {error}"))
                })?
                .with_home(home_for(cfg, &name, Some(served))?);
            let applied = self.apply(&mut ledger.journals, &given, "record delete")?;
            Ok((deleted, applied))
        })
    }

    /// In a zone this server signs, signing drops the records of these types and makes its own, so
    /// an edit of one would be acknowledged and then lost.
    fn refuse_signing_type(&self, zone: &Zone, rtype: RecordType) -> Result<(), ChangeError> {
        if made_by_signing(rtype) && self.signer_of(zone).is_some() {
            return Err(refused(
                "This server makes these records itself when it signs the DNS zone",
                &rtype.text(),
            ));
        }
        Ok(())
    }
}

#[cfg(test)]
#[path = "../../tests/unit/zones/api.rs"]
mod tests;
