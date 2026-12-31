use std::fmt::{self, Write};

use onetdns_authority::budget::Records;
use onetdns_authority::source::ZoneHome;
use onetdns_authority::{Zone, ZoneStore};
use onetdns_config::Config;
use onetdns_control::ChangeError;
use onetdns_core::{MutexExt, SnapshotCell};
use onetdns_dnssec::sign::made_by_signing;
use onetdns_proto::walk::WireRecord;
use onetdns_proto::{Labels, Name, RData, Record, RecordType};

use super::edit::ensure_zone_file_unchanged;
use super::keeper::{config_names, Keeper};
use super::sources::dir_source_name;
use super::zonemd::{zonemd_ok, ZonemdPolicy};
use super::{remove_zones, serial_gt, ZoneApplyResult, ZoneLedger, ZoneState};
use crate::config::config_write_lock;

/// The name is absolute, as the record delete API reads one without the dot as relative.
pub(crate) fn write_zone_record(record: &WireRecord, out: &mut dyn Write) -> fmt::Result {
    let mut name = String::new();
    if let Some(labels) = Labels::from_uncompressed_wire(record.owner) {
        let _ = labels.write_text(&mut name);
    }
    write!(
        out,
        "{{\"name\":{},\"type\":{},\"ttl\":{},\"value\":{}}}",
        onetdns_core::json::escape(name),
        onetdns_core::json::escape(record.rtype.text()),
        record.ttl,
        onetdns_core::json::escape(onetdns_authority::rdata_text(record))
    )
}

/// Rejects names that escape the directory.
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

/// None when something else keeps the zone, as it would undo an edit made here.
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

/// Without `zones_dir` a new zone stays in memory.
fn home_for(cfg: &Config, origin: &Name, served: Option<&Zone>) -> Result<ZoneHome, ChangeError> {
    if let Some(home) = served.map(Zone::home).filter(|home| home.file.is_some()) {
        return Ok(home.clone());
    }
    let key = safe_zone_key(&origin.to_ascii_lower())?;
    if config_names(cfg).any(|name| name.eq_ignore_case(origin)) {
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

/// What signing adds is not part of what was given.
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
    /// Under the config write lock, so the zones were built from the config it sees.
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

    fn replace(
        &self,
        ledger: &mut ZoneLedger,
        served: Option<&Zone>,
        given: &Zone,
        change: &str,
    ) -> Result<ZoneApplyResult, ChangeError> {
        let signed = served.is_some_and(|served| self.signer_of(served).is_some());
        match served.filter(|served| changes_nothing(served, given, signed)) {
            Some(served) => Ok(ZoneApplyResult {
                origin: served.origin().clone(),
                serial: served.soa().serial,
                records: served.record_count() - 1,
                changed: false,
                persisted: served.home().file.is_some(),
                signed,
            }),
            None => {
                let given = (given.unpack(|_| false)?, given.home().clone());
                self.apply(&mut ledger.journals, given, served, change)
            }
        }
    }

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

    /// Refuses files `[[zones]]` names, as deleting one would stop the next load.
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

    /// One without a TTL takes that of the RRset it joins.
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
            let mut records = self.unpack(served)?;
            records.extend(added.into_records())?;
            let given = Zone::build(records).map_err(invalid)?.with_home(home_for(
                cfg,
                &name,
                Some(served),
            )?);
            self.replace(ledger, Some(served), &given, "record add")
        })
    }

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
            .map(|value| onetdns_authority::parse_rdata_text(wanted, value, &name))
            .transpose()
            .map_err(|error| format!("Invalid DNS record: {error}"))?
            .map(|rdata| rdata.canonical());
        self.edit(runtime_cfg, |cfg, ledger, store| {
            let served = served(store, &name)?;
            self.refuse_signing_type(served, wanted)?;
            let kept = |record: &Record| {
                record.rtype != wanted
                    || !record.name.eq_ignore_case(&at)
                    || data
                        .as_ref()
                        .is_some_and(|data| record.rdata.canonical() != *data)
            };
            let records = self.unpack(served)?;
            let held = records.len();
            let records = records.map(|mut records| {
                records.retain(kept);
                records
            })?;
            let deleted = held - records.len();
            if deleted == 0 {
                return Err(ChangeError::Missing(format!(
                    "No matching DNS record: {owner} {rtype}"
                )));
            }
            if ZonemdPolicy::of(cfg).misses_digest(records.iter(), &name) {
                return Err(refused(
                    "The configuration requires a ZONEMD record, so a DNS zone cannot be left without one",
                    &name.to_ascii_lower(),
                ));
            }
            let given = (records, home_for(cfg, &name, Some(served))?);
            let applied =
                self.apply(&mut ledger.journals, given, Some(served), "record delete")?;
            Ok((deleted, applied))
        })
    }

    fn unpack(&self, served: &Zone) -> Result<Records, String> {
        match self.signer_of(served) {
            Some(_) => served.unpack(made_by_signing),
            None => served.unpack(|_| false),
        }
    }

    /// Signing drops these and makes its own, so an edit would be acknowledged and lost.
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
