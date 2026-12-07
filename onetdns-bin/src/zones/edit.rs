//! Changing one zone while serving: signing the change, saving the zone file, swapping the zone in
//! and recording the IXFR difference.

use std::sync::{Arc, Mutex};

use onetdns_authority::source::SourceDigest;

use super::{serial_gt, swap_zone};
use crate::native;
use crate::notify::NotifySender;
use crate::zone_signing::ZoneSigningCtx;

pub(crate) struct ZoneApplyResult {
    pub(crate) origin: String,
    pub(crate) serial: u32,
    pub(crate) records: usize,
    /// Written to the zone file.
    pub(crate) persisted: bool,
    pub(crate) signed: bool,
}

pub(crate) fn zone_records_without_closing_soa(
    zone: &onetdns_authority::Zone,
) -> Vec<onetdns_proto::Record> {
    let mut recs = zone.axfr_records();
    recs.pop();
    recs
}

/// Moves the serial past `old_serial` when the edit did not; otherwise secondaries would not notice
/// the change.
fn bump_soa_serial_if_needed(recs: &mut [onetdns_proto::Record], old_serial: Option<u32>) {
    let Some(old) = old_serial else { return };
    for r in recs.iter_mut() {
        if r.rtype == onetdns_proto::RecordType::SOA {
            if let onetdns_proto::RData::Soa(soa) = &mut r.rdata {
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
pub(crate) fn ensure_zone_file_unchanged(
    path: &std::path::Path,
    base: Option<&onetdns_authority::Zone>,
) -> Result<(), String> {
    if SourceDigest::of_file(path)? == base.and_then(onetdns_authority::Zone::source_digest) {
        return Ok(());
    }
    Err(format!(
        "DNS zone file '{}' was changed outside this server after it was last loaded, so the change was not saved. The file is reloaded shortly; retry after that",
        path.display()
    ))
}

/// Writes only when the file is as this server last saw it. `base` is the zone in memory, None for
/// a new zone. Returns the zone with the written content's digest attached.
pub(crate) fn persist_zone(
    path: &std::path::Path,
    base: Option<&onetdns_authority::Zone>,
    zone: onetdns_authority::Zone,
) -> Result<onetdns_authority::Zone, String> {
    ensure_zone_file_unchanged(path, base)?;
    let text = zone.to_master_file();
    crate::atomic_file::atomic_write(path, text.as_bytes())
        .map_err(|e| format!("Could not save to the file ({}): {e}", path.display()))?;
    Ok(zone.with_source_digest(SourceDigest::of(text.as_bytes())))
}

pub(crate) fn apply_zone_mutation(
    store: &onetdns_core::SnapshotCell<onetdns_authority::ZoneStore>,
    zone: onetdns_authority::Zone,
    signers: &[(onetdns_proto::Name, ZoneSigningCtx)],
    journal: &Arc<Mutex<std::collections::HashMap<Vec<u8>, native::ZoneJournal>>>,
    persist_path: Option<&std::path::Path>,
    notify: &NotifySender,
    source: &str,
) -> Result<ZoneApplyResult, String> {
    let mut journals = journal.lock().unwrap_or_else(|e| e.into_inner());
    apply_zone_mutation_locked(
        store,
        zone,
        signers,
        &mut journals,
        persist_path,
        notify,
        source,
    )
}

/// Reverts the store and the journal when saving fails; otherwise the file and memory would
/// disagree.
pub(crate) fn apply_zone_mutation_locked(
    store: &onetdns_core::SnapshotCell<onetdns_authority::ZoneStore>,
    zone: onetdns_authority::Zone,
    signers: &[(onetdns_proto::Name, ZoneSigningCtx)],
    journals: &mut std::collections::HashMap<Vec<u8>, native::ZoneJournal>,
    persist_path: Option<&std::path::Path>,
    notify: &NotifySender,
    source: &str,
) -> Result<ZoneApplyResult, String> {
    let origin_name = zone.origin().clone();
    let origin = origin_name.to_ascii_lower();
    let origin_key = origin_name.canonical_key();
    let cur = store.load();
    let old_zone = cur
        .zones()
        .iter()
        .find(|z| z.origin().eq_ignore_case(&origin_name))
        .cloned();
    let old_serial = old_zone.as_ref().map(|z| z.soa().serial);
    let old_recs = old_zone
        .as_ref()
        .map(zone_records_without_closing_soa)
        .unwrap_or_default();

    let mut recs = zone_records_without_closing_soa(&zone);
    bump_soa_serial_if_needed(&mut recs, old_serial);
    let mut signed = false;
    if let Some((_, ctx)) = signers.iter().find(|(o, _)| o.eq_ignore_case(&origin_name)) {
        // The previous signatures were made by this server and kept in the store. Only changed
        // RRsets and new denial proofs are signed, so editing one record does not cost in
        // proportion to zone size.
        recs = ctx.sign_reusing(&recs, &old_recs);
        signed = true;
    }
    let new_zone = onetdns_authority::Zone::from_records(recs)
        .map_err(|e| format!("Could not rebuild the DNS zone: {e}"))?;
    let new_recs = zone_records_without_closing_soa(&new_zone);
    let serial = new_zone.soa().serial;
    let records = new_zone.axfr_records().len().saturating_sub(2);

    let (new_zone, persisted) = match persist_path {
        Some(path) => (persist_zone(path, old_zone.as_ref(), new_zone)?, true),
        None => (new_zone, false),
    };

    swap_zone(store, journals, new_zone.clone());
    if let Some(old) = old_serial {
        journals
            .entry(origin_key)
            .or_default()
            .record(old, serial, &old_recs, &new_recs);
    }
    notify.enqueue_zone(&new_zone);
    onetdns_core::info!(event = "authority.zone_hooks_applied", origin = %origin, serial, source = %source, signed, persisted, "Applied DNS zone change");
    Ok(ZoneApplyResult {
        origin,
        serial,
        records,
        persisted,
        signed,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use onetdns_core::{unix_now, MutexExt};

    use crate::zones::testing::tiny_zone;
    use crate::zones::ZoneJournals;

    #[test]
    /// Otherwise the file and memory would disagree.
    fn failed_zone_persistence_keeps_store_and_ixfr_journal_unchanged() {
        let old = onetdns_authority::parse_zone(
            "$ORIGIN atomic.test.\n@ IN SOA ns admin 1 300 60 86400 60\n@ IN NS ns\nns IN A 192.0.2.1\n",
            "atomic.test",
        )
        .unwrap();
        let replacement = onetdns_authority::parse_zone(
            "$ORIGIN atomic.test.\n@ IN SOA ns admin 2 300 60 86400 60\n@ IN NS ns\nns IN A 192.0.2.1\nnew IN A 192.0.2.2\n",
            "atomic.test",
        )
        .unwrap();
        let mut zones = onetdns_authority::ZoneStore::new();
        zones.add(old);
        let store = onetdns_core::SnapshotCell::new(Arc::new(zones));
        let journal = Arc::new(Mutex::new(std::collections::HashMap::new()));
        let missing_parent = std::env::temp_dir().join(format!(
            "onetdns-no-parent-{}-{}",
            std::process::id(),
            unix_now()
        ));
        let path = missing_parent.join("atomic.test.zone");

        let result = apply_zone_mutation(
            &store,
            replacement,
            &[],
            &journal,
            Some(&path),
            &NotifySender::disabled(),
            "test",
        );
        assert!(result.is_err());
        assert_eq!(store.load().zones()[0].soa().serial, 1);
        assert!(journal.lock_recover().is_empty());
    }

    #[test]
    /// Also covers the management API and re-signing. When creating a zone not in memory, an
    /// existing file of the same name is not overwritten either: the watcher may not have read it
    /// yet.
    fn zone_mutation_refuses_to_overwrite_an_externally_edited_file() {
        let dir = std::env::temp_dir().join(format!(
            "onetdns-zone-digest-{}-{}",
            std::process::id(),
            unix_now()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("edit.test.zone");
        std::fs::write(
            &path,
            "$ORIGIN edit.test.\n@ IN SOA ns admin 1 300 60 86400 60\n@ IN NS ns\nns IN A 192.0.2.1\n",
        )
        .unwrap();
        let mut zones = onetdns_authority::ZoneStore::new();
        zones.add(onetdns_authority::source::load_zone_file(&path, "edit.test").unwrap());
        let store = onetdns_core::SnapshotCell::new(Arc::new(zones));
        let journal: ZoneJournals = Arc::default();
        let mutate = |serial| {
            apply_zone_mutation(
                &store,
                tiny_zone("edit.test", serial),
                &[],
                &journal,
                Some(&path),
                &NotifySender::disabled(),
                "test",
            )
        };

        assert_eq!(mutate(2).unwrap().serial, 2);
        assert_eq!(mutate(3).unwrap().serial, 3);

        let edited = "$ORIGIN edit.test.\n@ IN SOA ns admin 9 300 60 86400 60\n@ IN NS ns\nns IN A 192.0.2.9\n";
        std::fs::write(&path, edited).unwrap();
        assert!(mutate(4).is_err_and(|error| error.contains("changed outside this server")));
        assert_eq!(std::fs::read_to_string(&path).unwrap(), edited);
        assert_eq!(store.load().zones()[0].soa().serial, 3);

        let unseen = dir.join("new.test.zone");
        std::fs::write(&unseen, "not yet loaded\n").unwrap();
        let created = apply_zone_mutation(
            &store,
            tiny_zone("new.test", 1),
            &[],
            &journal,
            Some(&unseen),
            &NotifySender::disabled(),
            "test",
        );
        assert!(created.is_err());
        assert_eq!(
            std::fs::read_to_string(&unseen).unwrap(),
            "not yet loaded\n"
        );

        std::fs::remove_dir_all(dir).unwrap();
    }
}
