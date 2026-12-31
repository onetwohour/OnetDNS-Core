use std::path::Path;

use onetdns_authority::budget::{self, Records};
use onetdns_authority::source::{SourceDigest, ZoneHome};
use onetdns_authority::{Zone, ZoneStore};
use onetdns_control::ChangeError;
use onetdns_core::fs::Staged;
use onetdns_core::memory::Share;
use onetdns_core::SnapshotCell;
use onetdns_proto::{Name, RData, Record, RecordType};

use crate::atomic_file::{change_together, failed_at};

use super::keeper::Keeper;
use super::signing::ZoneSigningCtx;
use super::{serial_gt, swap_zone, ZoneJournalMap, ZoneState};

pub(crate) struct ZoneApplyResult {
    pub(crate) origin: Name,
    pub(crate) serial: u32,
    /// Other than the SOA.
    pub(crate) records: usize,
    pub(crate) changed: bool,
    pub(crate) persisted: bool,
    pub(crate) signed: bool,
}

/// Otherwise secondaries would not notice the change.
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

/// Does not stop an outside write that lands between this check and the write.
pub(super) fn ensure_zone_file_unchanged(
    path: &Path,
    base: Option<&Zone>,
) -> Result<(), ChangeError> {
    let digest = SourceDigest::of_file(path).map_err(ChangeError::Failed)?;
    if digest == base.and_then(Zone::source_digest) {
        return Ok(());
    }
    Err(ChangeError::Refused(format!(
        "The DNS zone file was changed outside this server after it was last loaded, so the change was not saved. The file is reloaded shortly; retry after that: {}",
        path.display()
    )))
}

pub(super) struct ZoneSave<'a> {
    pub(super) zone: &'a Zone,
    pub(super) path: &'a Path,
    pub(super) base: Option<&'a Zone>,
    pub(super) signed: bool,
}

pub(super) fn save_zones(saves: &[ZoneSave]) -> Result<Vec<Zone>, ChangeError> {
    let saved = change_together(
        saves,
        |save| {
            let write =
                |file: &mut _| write_zone_text(save.zone, save.signed, file, &budget::share());
            let (staged, digest) = Staged::write(save.path, false, write)
                .map_err(|error| failed_at(save.path, &error))?;
            Ok((staged, save.zone.clone().with_source_digest(digest)))
        },
        |save| ensure_zone_file_unchanged(save.path, save.base),
        |path, saved| ensure_zone_file_unchanged(path, Some(saved)).is_ok(),
    );
    saved.map_err(|error| match error {
        ChangeError::Failed(error) => {
            ChangeError::Failed(format!("Could not save the DNS zone file: {error}"))
        }
        refused => refused,
    })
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

/// A zone signed elsewhere is taken as given: moving its serial would break its signature.
fn rebuild_zone(
    recs: Records,
    replaced: Option<&Zone>,
    signer: Option<&ZoneSigningCtx>,
) -> Result<Zone, ChangeError> {
    let old_serial = replaced.map(|old| old.soa().serial);
    let signed_elsewhere = signer.is_none() && has_apex_dnskey(&recs);
    if signed_elsewhere {
        if let (Some(new), Some(old)) = (soa_serial(&recs), old_serial) {
            if !serial_gt(new, old) {
                return Err(ChangeError::Refused(format!("This DNS zone is signed outside this server, which cannot sign a change to it. Sign the changed zone again and replace it whole, with an SOA serial past {old}")));
            }
        }
    }
    let finished = recs.map(|mut recs| {
        if signed_elsewhere {
            return recs;
        }
        bump_soa_serial_if_needed(&mut recs, old_serial);
        if let Some(ctx) = signer {
            return ctx.plan(recs, replaced).sign();
        }
        onetdns_dnssec::refresh_zonemd(&mut recs);
        recs
    });
    finished
        .and_then(Zone::build)
        .map_err(|e| ChangeError::Invalid(format!("Could not rebuild the DNS zone: {e}")))
}

/// Then only whoever holds the zone's keys can change it.
pub(super) fn has_apex_dnskey(recs: &[Record]) -> bool {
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

/// Nothing changes when it fails.
pub(crate) fn change_zone(
    store: &SnapshotCell<ZoneStore>,
    journals: &mut ZoneJournalMap,
    records: Records,
    home: ZoneHome,
    replaced: Option<&Zone>,
    signer: Option<&ZoneSigningCtx>,
) -> Result<ZoneApplyResult, ChangeError> {
    let mut zone = rebuild_zone(records, replaced, signer)?.with_home(home);
    if let Some(path) = zone.home().file.clone() {
        let save = ZoneSave {
            zone: &zone,
            path: &path,
            base: replaced,
            signed: signer.is_some(),
        };
        if let Some(saved) = save_zones(&[save])?.pop() {
            zone = saved;
        }
    }
    let (origin, serial) = (zone.origin().clone(), zone.soa().serial);
    let persisted = zone.home().file.is_some();
    let records = zone.record_count() - 1;
    swap_zone_journaled(store, journals, zone, replaced);
    Ok(ZoneApplyResult {
        origin,
        serial,
        records,
        changed: true,
        persisted,
        signed: signer.is_some(),
    })
}

pub(super) fn swap_zone_journaled(
    store: &SnapshotCell<ZoneStore>,
    journals: &mut ZoneJournalMap,
    zone: Zone,
    replaced: Option<&Zone>,
) {
    swap_zone(store, journals, zone.clone());
    if let Some(old) = replaced {
        let journal = journals.entry(zone.origin().canonical_key()).or_default();
        journal.record(old, &zone);
    }
}

impl ZoneState {
    /// Only for a `[[zones]]` entry, not a zone of the same name from anywhere else.
    pub(crate) fn signer_of(&self, zone: &Zone) -> Option<ZoneSigningCtx> {
        if Keeper::of(zone) != Keeper::Config {
            return None;
        }
        self.signers.load().of(zone.origin()).cloned()
    }

    pub(super) fn apply(
        &self,
        journals: &mut ZoneJournalMap,
        (records, home): (Records, ZoneHome),
        replaced: Option<&Zone>,
        change: &str,
    ) -> Result<ZoneApplyResult, ChangeError> {
        let signer = replaced.and_then(|zone| self.signer_of(zone));
        let store = &self.store;
        let applied = change_zone(store, journals, records, home, replaced, signer.as_ref())?;
        self.notify.enqueue(&applied.origin, applied.serial);
        onetdns_core::info!(event = "authority.zone_hooks_applied", origin = %applied.origin.to_ascii_lower(), serial = applied.serial, source = %change, signed = applied.signed, persisted = applied.persisted, "Applied DNS zone change");
        Ok(applied)
    }
}

#[cfg(test)]
#[path = "../../tests/unit/zones/edit.rs"]
mod tests;
