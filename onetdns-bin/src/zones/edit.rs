//! Changing one zone while serving: signing the change, saving the zone file, swapping the zone in
//! and recording the IXFR difference.

use onetdns_authority::source::{read_zone_file, SourceDigest, ZoneHome};
use onetdns_authority::{budget, Zone, ZoneStore};
use onetdns_control::ChangeError;
use onetdns_core::memory::{Paid, Share};
use onetdns_core::SnapshotCell;
use onetdns_proto::{RData, Record, RecordType};

use crate::atomic_file::write_over;

use super::keeper::Keeper;
use super::signing::ZoneSigningCtx;
use super::{serial_gt, swap_zone, ZoneJournalMap, ZoneState};

pub(crate) struct ZoneApplyResult {
    pub(crate) origin: String,
    pub(crate) serial: u32,
    /// Other than the SOA.
    pub(crate) records: usize,
    /// False when the zone already was as asked, which leaves it as it is.
    pub(crate) changed: bool,
    /// Kept in a file, so it outlives a restart.
    pub(crate) persisted: bool,
    /// Signed by this server.
    pub(crate) signed: bool,
}

pub(crate) fn zone_records_without_closing_soa(zone: &Zone) -> Vec<Record> {
    let mut recs = zone.axfr_records();
    recs.pop();
    recs
}

/// Moves the serial past `old_serial` when the edit did not; otherwise secondaries would not notice
/// the change.
pub(super) fn bump_soa_serial_if_needed(recs: &mut [Record], old_serial: Option<u32>) {
    let Some(old) = old_serial else { return };
    for r in recs.iter_mut() {
        if r.rtype == RecordType::SOA {
            if let RData::Soa(soa) = &mut r.rdata {
                if !serial_gt(soa.serial, old) {
                    soa.serial = old.wrapping_add(1);
                }
            }
            break;
        }
    }
}

/// Whether the file is as this server last saw it. `base` is the zone in memory: if it came from
/// the file, the file's digest must still match; if not, the file must not exist. Otherwise someone
/// edited the file outside; writing or deleting would lose that edit, and the watcher would later
/// read an already overwritten file.
///
/// Does not stop an outside write that lands between this check and the write.
pub(super) fn ensure_zone_file_unchanged(
    path: &std::path::Path,
    base: Option<&Zone>,
) -> Result<(), ChangeError> {
    read_unchanged(path, base).map(drop)
}

/// The file's bytes, None for no file, when [`ensure_zone_file_unchanged`] passes.
fn read_unchanged(
    path: &std::path::Path,
    base: Option<&Zone>,
) -> Result<Option<Paid<Vec<u8>>>, ChangeError> {
    let bytes = read_zone_file(path).map_err(ChangeError::Failed)?;
    let digest = bytes.as_ref().map(|bytes| SourceDigest::of(bytes));
    if digest == base.and_then(Zone::source_digest) {
        return Ok(bytes);
    }
    Err(ChangeError::Refused(format!(
        "The DNS zone file was changed outside this server after it was last loaded, so the change was not saved. The file is reloaded shortly; retry after that: {}",
        path.display()
    )))
}

pub(super) fn persist_zone(
    base: Option<&Zone>,
    zone: Zone,
    signed: bool,
) -> Result<Zone, ChangeError> {
    let Some(path) = zone.home().file.clone() else {
        return Ok(zone);
    };
    let previous = read_unchanged(&path, base)?;
    let previous = previous.as_ref().map(|previous| previous.as_slice());
    let digest = write_over(&path, previous, |file| {
        write_zone_text(&zone, signed, file, &budget::share())
    })
    .map_err(|error| {
        ChangeError::Failed(format!(
            "Could not save the DNS zone file: {}: {error}",
            path.display()
        ))
    })?;
    Ok(zone.with_source_digest(digest))
}

fn write_zone_text(
    zone: &Zone,
    signed: bool,
    file: &mut std::fs::File,
    share: &Share,
) -> std::io::Result<SourceDigest> {
    let digest = zone.write_master_file(signed, &mut *file)?;
    let text = usize::try_from(file.metadata()?.len()).unwrap_or(usize::MAX);
    budget::pay(share, text).map_err(std::io::Error::other)?;
    Ok(digest)
}

/// The zone a change replaces, with its records minus the closing SOA.
#[derive(Clone, Copy)]
pub(crate) struct Replaced<'a> {
    pub(crate) zone: &'a Zone,
    pub(crate) records: &'a [Record],
}

/// `recs` as the zone that follows `replaced`. Only changed RRsets and new denial proofs are signed;
/// the rest reuse the signatures this server made for `replaced`. A zone signed elsewhere is taken
/// as given, so its serial must already be past the replaced one: moving it here would leave the
/// SOA under a signature over the old serial.
fn rebuild_zone(
    mut recs: Vec<Record>,
    replaced: Option<Replaced<'_>>,
    signer: Option<&ZoneSigningCtx>,
) -> Result<Zone, ChangeError> {
    let old_serial = replaced.map(|old| old.zone.soa().serial);
    if let Some(ctx) = signer {
        bump_soa_serial_if_needed(&mut recs, old_serial);
        recs = ctx
            .sign_reusing(&recs, replaced.map(|old| old.records).unwrap_or_default())
            .records;
    } else if has_apex_dnskey(&recs) {
        if let (Some(new), Some(old)) = (soa_serial(&recs), old_serial) {
            if !serial_gt(new, old) {
                return Err(ChangeError::Refused(format!("This DNS zone is signed outside this server, which cannot sign a change to it. Sign the changed zone again and replace it whole, with an SOA serial past {old}")));
            }
        }
    } else {
        bump_soa_serial_if_needed(&mut recs, old_serial);
        onetdns_dnssec::refresh_zonemd(&mut recs);
    }
    Zone::from_records(recs)
        .map_err(|e| ChangeError::Invalid(format!("Could not rebuild the DNS zone: {e}")))
}

/// Whether `recs` hold DNSKEY at their apex. Validators then check every RRset in the zone against
/// a signature, so a zone this server does not sign can be changed only by whoever holds its keys.
pub(crate) fn has_apex_dnskey(recs: &[Record]) -> bool {
    let Some(apex) = recs
        .iter()
        .find(|record| record.rtype == RecordType::SOA)
        .map(|soa| &soa.name)
    else {
        return false;
    };
    recs.iter()
        .any(|record| record.rtype == RecordType::DNSKEY && record.name.eq_ignore_case(apex))
}

fn soa_serial(recs: &[Record]) -> Option<u32> {
    recs.iter().find_map(|record| match &record.rdata {
        RData::Soa(soa) if record.rtype == RecordType::SOA => Some(soa.serial),
        _ => None,
    })
}

/// Serves `records` as the zone that follows `replaced`, saved first where `home` says and then
/// installed as `swap_zone_journaled` does. Nothing changes when it fails.
pub(crate) fn change_zone(
    store: &SnapshotCell<ZoneStore>,
    journals: &mut ZoneJournalMap,
    records: Vec<Record>,
    home: ZoneHome,
    replaced: Option<Replaced<'_>>,
    signer: Option<&ZoneSigningCtx>,
) -> Result<ZoneApplyResult, ChangeError> {
    let zone = rebuild_zone(records, replaced, signer)?.with_home(home);
    let zone = persist_zone(replaced.map(|old| old.zone), zone, signer.is_some())?;
    let (origin, serial) = (zone.origin().to_ascii_lower(), zone.soa().serial);
    let persisted = zone.home().file.is_some();
    let records = swap_zone_journaled(store, journals, zone, replaced);
    Ok(ZoneApplyResult {
        origin,
        serial,
        records,
        changed: true,
        persisted,
        signed: signer.is_some(),
    })
}

/// Serves `zone` and journals the change from `replaced`. Returns how many records other than the
/// SOA it holds.
pub(super) fn swap_zone_journaled(
    store: &SnapshotCell<ZoneStore>,
    journals: &mut ZoneJournalMap,
    zone: Zone,
    replaced: Option<Replaced<'_>>,
) -> usize {
    let new_recs = zone_records_without_closing_soa(&zone);
    let key = zone.origin().canonical_key();
    swap_zone(store, journals, zone);
    if let Some(old) = replaced {
        journals
            .entry(key)
            .or_default()
            .record(old.records, &new_recs);
    }
    new_recs.len().saturating_sub(1)
}

impl ZoneState {
    /// The keys this server signs `zone` with. They are those of a `[[zones]]` entry, so a zone of
    /// the same name from anywhere else is not signed with them.
    pub(crate) fn signer_of(&self, zone: &Zone) -> Option<ZoneSigningCtx> {
        if Keeper::of(zone) != Keeper::Config {
            return None;
        }
        self.signers
            .load()
            .iter()
            .find(|(origin, _)| origin.eq_ignore_case(zone.origin()))
            .map(|(_, ctx)| ctx.clone())
    }

    /// Serves `zone` in the place of the one at its origin, kept where its home says, and tells the
    /// secondaries. `change` names the change in the log.
    pub(super) fn apply(
        &self,
        journals: &mut ZoneJournalMap,
        zone: &Zone,
        change: &str,
    ) -> Result<ZoneApplyResult, ChangeError> {
        let store = self.store.load();
        let old = store.zone_exact(zone.origin());
        let old_records = old.map(zone_records_without_closing_soa);
        let replaced = old
            .zip(old_records.as_deref())
            .map(|(zone, records)| Replaced { zone, records });
        let applied = change_zone(
            &self.store,
            journals,
            zone_records_without_closing_soa(zone),
            zone.home().clone(),
            replaced,
            self.signer_of(zone).as_ref(),
        )?;
        self.notify.enqueue(zone.origin(), applied.serial);
        onetdns_core::info!(event = "authority.zone_hooks_applied", origin = %applied.origin, serial = applied.serial, source = %change, signed = applied.signed, persisted = applied.persisted, "Applied DNS zone change");
        Ok(applied)
    }
}

#[cfg(test)]
#[path = "../../tests/unit/zones/edit.rs"]
mod tests;
