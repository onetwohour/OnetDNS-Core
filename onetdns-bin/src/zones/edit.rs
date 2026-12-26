//! Changing one zone while serving: signing the change, saving the zone file, swapping the zone in
//! and recording the IXFR difference.

use onetdns_authority::source::SourceDigest;
use onetdns_core::MutexExt;

use crate::atomic_file::write_over;

use super::notify::NotifySender;
use super::signing::ZoneSigningCtx;
use super::{serial_gt, swap_zone, ZoneJournalMap, ZoneJournals};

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
pub(super) fn bump_soa_serial_if_needed(
    recs: &mut [onetdns_proto::Record],
    old_serial: Option<u32>,
) {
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
    read_unchanged(path, base).map(drop)
}

/// The file's bytes, None for no file, when [`ensure_zone_file_unchanged`] passes.
fn read_unchanged(
    path: &std::path::Path,
    base: Option<&onetdns_authority::Zone>,
) -> Result<Option<Vec<u8>>, String> {
    let bytes = onetdns_authority::source::read_zone_file(path)?;
    if bytes.as_deref().map(SourceDigest::of)
        == base.and_then(onetdns_authority::Zone::source_digest)
    {
        return Ok(bytes);
    }
    Err(format!(
        "DNS zone file '{}' was changed outside this server after it was last loaded, so the change was not saved. The file is reloaded shortly; retry after that",
        path.display()
    ))
}

/// Writes only when the file is as this server last saw it. `base` is the zone in memory, None for
/// a new zone. When this server signed `zone`, `signed` marks the file so a start can reuse its
/// signatures (`mark_signed`). Returns the zone with the saved text's digest attached. A failed
/// save leaves the file as it was ([`write_over`]).
pub(super) fn persist_zone(
    path: &std::path::Path,
    base: Option<&onetdns_authority::Zone>,
    zone: onetdns_authority::Zone,
    signed: bool,
) -> Result<onetdns_authority::Zone, String> {
    let previous = read_unchanged(path, base)?;
    let mut text = zone.to_master_file();
    let digest = if signed {
        onetdns_authority::source::mark_signed(&mut text)
    } else {
        SourceDigest::of(text.as_bytes())
    };
    onetdns_authority::source::fits_zone_text(&text)
        .map_err(|e| format!("Could not save to the file ({}): {e}", path.display()))?;
    write_over(path, text.as_bytes(), previous.as_deref())
        .map_err(|e| format!("Could not save to the file ({}): {e}", path.display()))?;
    Ok(zone.with_source_digest(digest))
}

/// The zone a change replaces, with its records minus the closing SOA.
#[derive(Clone, Copy)]
pub(crate) struct Replaced<'a> {
    pub(crate) zone: &'a onetdns_authority::Zone,
    pub(crate) records: &'a [onetdns_proto::Record],
}

/// `recs` as the zone that follows `replaced`. Only changed RRsets and new denial proofs are signed;
/// the rest reuse the signatures this server made for `replaced`. A zone signed elsewhere is taken
/// as given, so its serial must already be past the replaced one: moving it here would leave the
/// SOA under a signature over the old serial.
pub(crate) fn rebuild_zone(
    mut recs: Vec<onetdns_proto::Record>,
    replaced: Option<Replaced<'_>>,
    signer: Option<&ZoneSigningCtx>,
) -> Result<onetdns_authority::Zone, String> {
    let old_serial = replaced.map(|old| old.zone.soa().serial);
    if let Some(ctx) = signer {
        bump_soa_serial_if_needed(&mut recs, old_serial);
        recs = ctx
            .sign_reusing(&recs, replaced.map(|old| old.records).unwrap_or_default())
            .records;
    } else if has_apex_dnskey(&recs) {
        if let (Some(new), Some(old)) = (soa_serial(&recs), old_serial) {
            if !serial_gt(new, old) {
                return Err(format!("This DNS zone is signed outside this server, which cannot sign a change to it. Sign the changed zone again with an SOA serial past {old} and replace the whole zone"));
            }
        }
    } else {
        bump_soa_serial_if_needed(&mut recs, old_serial);
    }
    onetdns_authority::Zone::from_records(recs)
        .map_err(|e| format!("Could not rebuild the DNS zone: {e}"))
}

/// Whether `recs` hold DNSKEY at their apex. Validators then check every RRset in the zone against
/// a signature, so a zone this server does not sign can be changed only by whoever holds its keys.
pub(crate) fn has_apex_dnskey(recs: &[onetdns_proto::Record]) -> bool {
    let Some(apex) = recs
        .iter()
        .find(|record| record.rtype == onetdns_proto::RecordType::SOA)
        .map(|soa| &soa.name)
    else {
        return false;
    };
    recs.iter().any(|record| {
        record.rtype == onetdns_proto::RecordType::DNSKEY && record.name.eq_ignore_case(apex)
    })
}

fn soa_serial(recs: &[onetdns_proto::Record]) -> Option<u32> {
    recs.iter().find_map(|record| match &record.rdata {
        onetdns_proto::RData::Soa(soa) if record.rtype == onetdns_proto::RecordType::SOA => {
            Some(soa.serial)
        }
        _ => None,
    })
}

/// Saves `zone` to `path` when given, then installs it as `swap_zone_journaled` does. Nothing
/// changes when saving fails. `signed` says this server signed `zone`.
pub(crate) fn install_zone(
    store: &onetdns_core::SnapshotCell<onetdns_authority::ZoneStore>,
    journals: &mut ZoneJournalMap,
    zone: onetdns_authority::Zone,
    replaced: Option<Replaced<'_>>,
    path: Option<&std::path::Path>,
    signed: bool,
) -> Result<usize, String> {
    let zone = match path {
        Some(path) => persist_zone(path, replaced.map(|old| old.zone), zone, signed)?,
        None => zone,
    };
    Ok(swap_zone_journaled(store, journals, zone, replaced))
}

/// Serves `zone` and journals the change from `replaced`. Returns how many records other than the
/// SOA it holds.
pub(crate) fn swap_zone_journaled(
    store: &onetdns_core::SnapshotCell<onetdns_authority::ZoneStore>,
    journals: &mut ZoneJournalMap,
    zone: onetdns_authority::Zone,
    replaced: Option<Replaced<'_>>,
) -> usize {
    let new_recs = zone_records_without_closing_soa(&zone);
    let serial = zone.soa().serial;
    let key = zone.origin().canonical_key();
    swap_zone(store, journals, zone);
    if let Some(old) = replaced {
        journals.entry(key).or_default().record(
            old.zone.soa().serial,
            serial,
            old.records,
            &new_recs,
        );
    }
    new_recs.len().saturating_sub(1)
}

pub(crate) fn apply_zone_mutation(
    store: &onetdns_core::SnapshotCell<onetdns_authority::ZoneStore>,
    zone: onetdns_authority::Zone,
    signers: &[(onetdns_proto::Name, ZoneSigningCtx)],
    journal: &ZoneJournals,
    persist_path: Option<&std::path::Path>,
    notify: &NotifySender,
    source: &str,
) -> Result<ZoneApplyResult, String> {
    let mut journals = journal.lock_recover();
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

/// `apply_zone_mutation` for a caller that already holds the journal lock.
pub(crate) fn apply_zone_mutation_locked(
    store: &onetdns_core::SnapshotCell<onetdns_authority::ZoneStore>,
    zone: onetdns_authority::Zone,
    signers: &[(onetdns_proto::Name, ZoneSigningCtx)],
    journals: &mut ZoneJournalMap,
    persist_path: Option<&std::path::Path>,
    notify: &NotifySender,
    source: &str,
) -> Result<ZoneApplyResult, String> {
    let origin = zone.origin().clone();
    let current = store.load();
    let old_zone = current.zone_exact(&origin);
    let old_recs = old_zone.map(zone_records_without_closing_soa);
    let replaced = old_zone
        .zip(old_recs.as_deref())
        .map(|(zone, records)| Replaced { zone, records });
    let signer = signers
        .iter()
        .find(|(o, _)| o.eq_ignore_case(&origin))
        .map(|(_, ctx)| ctx);

    let new_zone = rebuild_zone(zone_records_without_closing_soa(&zone), replaced, signer)?;
    let serial = new_zone.soa().serial;
    let records = install_zone(
        store,
        journals,
        new_zone,
        replaced,
        persist_path,
        signer.is_some(),
    )?;
    notify.enqueue(&origin, serial);
    let origin = origin.to_ascii_lower();
    let (signed, persisted) = (signer.is_some(), persist_path.is_some());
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
    use onetdns_core::test_scratch::ScratchDir;
    use std::sync::{Arc, Mutex};

    use onetdns_core::unix_now;

    use crate::zones::testing::tiny_zone;

    #[test]
    /// Otherwise the file and memory would disagree.
    fn failed_zone_persistence_keeps_store_and_ixfr_journal_unchanged() {
        let dir = ScratchDir::new();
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
        let zones = onetdns_authority::ZoneStore::from_iter([old]);
        let store = onetdns_core::SnapshotCell::new(Arc::new(zones));
        let journal = Arc::new(Mutex::new(std::collections::HashMap::new()));
        let missing_parent = dir.join("no-parent");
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
        assert_eq!(store.load().zones().next().unwrap().soa().serial, 1);
        assert!(journal.lock_recover().is_empty());
    }

    #[test]
    fn a_change_is_not_saved_to_a_file_its_source_could_not_read_back() {
        let dir = ScratchDir::new();
        use onetdns_proto::{Name, RData, Record};

        let mut records = onetdns_authority::parse_records(
            "$ORIGIN big.test.\n@ IN SOA ns admin 1 300 60 86400 60\n@ IN NS ns\nns IN A 192.0.2.1\n",
            "big.test",
        )
        .unwrap();
        // The text writes each of these bytes as a four-character escape.
        let strings = vec![vec![0u8; 255]; 255];
        let owners = onetdns_authority::budget::ZONE_BYTES / (4 * 255 * 255) + 1;
        for owner in 0..owners {
            let name = Name::from_str(&format!("t{owner}.big.test")).unwrap();
            records.push(Record::new(name, 60, RData::Txt(strings.clone())));
        }
        let zone = onetdns_authority::Zone::from_records(records).unwrap();
        let path = dir.join("too-big.zone");
        let error = persist_zone(&path, None, zone, false).err();
        assert!(
            error
                .as_deref()
                .is_some_and(|error| error.contains("size limit")),
            "원본이 다시 읽지 못할 크기의 영역을 저장했습니다: {error:?}"
        );
        assert!(!path.exists(), "다시 읽지 못할 파일을 남겼습니다");
    }

    #[cfg(unix)]
    #[test]
    /// A restart or the watcher would otherwise read the change reported as not saved.
    fn a_zone_save_that_fails_after_the_rename_leaves_the_file_as_it_was() {
        let dir = ScratchDir::new();
        let path = dir.join("sync.test.zone");
        let text = "$ORIGIN sync.test.\n@ IN SOA ns admin 1 300 60 86400 60\n@ IN NS ns\nns IN A 192.0.2.1\n";
        std::fs::write(&path, text).unwrap();
        let zone = onetdns_authority::source::load_zone_file(&path, "sync.test").unwrap();
        let store =
            onetdns_core::SnapshotCell::new(Arc::new(onetdns_authority::ZoneStore::from_iter([
                zone,
            ])));
        let journal: ZoneJournals = Arc::default();

        onetdns_core::fs::FAIL_DIRECTORY_SYNC.with(|fail| fail.set(true));
        let result = apply_zone_mutation(
            &store,
            tiny_zone("sync.test", 2),
            &[],
            &journal,
            Some(&path),
            &NotifySender::disabled(),
            "test",
        );
        onetdns_core::fs::FAIL_DIRECTORY_SYNC.with(|fail| fail.set(false));

        assert!(result.is_err());
        assert_eq!(
            std::fs::read_to_string(&path).unwrap(),
            text,
            "저장하지 못했다고 알린 변경이 파일에 남았습니다"
        );
        assert_eq!(store.load().zones().next().unwrap().soa().serial, 1);
    }

    #[test]
    /// Also covers the management API and re-signing. When creating a zone not in memory, an
    /// existing file of the same name is not overwritten either: the watcher may not have read it
    /// yet.
    fn zone_mutation_refuses_to_overwrite_an_externally_edited_file() {
        let dir = ScratchDir::new();
        let path = dir.join("edit.test.zone");
        std::fs::write(
            &path,
            "$ORIGIN edit.test.\n@ IN SOA ns admin 1 300 60 86400 60\n@ IN NS ns\nns IN A 192.0.2.1\n",
        )
        .unwrap();
        let zones =
            onetdns_authority::ZoneStore::from_iter([onetdns_authority::source::load_zone_file(
                &path,
                "edit.test",
            )
            .unwrap()]);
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

        let applied = mutate(2).unwrap();
        assert_eq!(applied.serial, 2);
        assert_eq!(applied.records, 2, "SOA 를 뺀 NS 와 A 두 개입니다");
        assert_eq!(mutate(3).unwrap().serial, 3);

        let edited = "$ORIGIN edit.test.\n@ IN SOA ns admin 9 300 60 86400 60\n@ IN NS ns\nns IN A 192.0.2.9\n";
        std::fs::write(&path, edited).unwrap();
        assert!(mutate(4).is_err_and(|error| error.contains("changed outside this server")));
        assert_eq!(std::fs::read_to_string(&path).unwrap(), edited);
        assert_eq!(store.load().zones().next().unwrap().soa().serial, 3);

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
    }

    #[test]
    /// A mark on a zone this server did not sign would vouch for signatures it never made.
    fn a_zone_change_marks_only_a_zone_this_server_signed() {
        let dir = ScratchDir::new();
        let journal: ZoneJournals = Arc::default();
        for (origin, signed) in [("plain.test", false), ("signed.test", true)] {
            let name = onetdns_proto::Name::from_str(origin).unwrap();
            let signers: Vec<_> = signed
                .then(|| {
                    let signer = onetdns_dnssec::sign::ZoneSigner::generate(name.clone(), [3; 32]);
                    (name.clone(), ZoneSigningCtx::nsec(signer))
                })
                .into_iter()
                .collect();
            let path = dir.join(format!("{origin}.zone"));
            let store =
                onetdns_core::SnapshotCell::new(Arc::new(onetdns_authority::ZoneStore::default()));
            apply_zone_mutation(
                &store,
                tiny_zone(origin, 1),
                &signers,
                &journal,
                Some(&path),
                &NotifySender::disabled(),
                "test",
            )
            .unwrap();
            let saved = std::fs::read_to_string(&path).unwrap();
            assert_eq!(SourceDigest::of_marked(&saved).1, signed, "{origin}");
        }
    }

    #[test]
    /// Moving the serial of a zone signed elsewhere would leave its SOA under a signature over the
    /// old serial. So a record edit fails, and only the zone given whole, signed again under a later
    /// serial, replaces it, exactly as given.
    fn a_zone_signed_elsewhere_changes_only_whole_and_as_given() {
        let signed = |serial: u32, extra: &str| {
            let unsigned = onetdns_authority::parse_zone(
                &format!("$ORIGIN ext.test.\n@ IN SOA ns admin {serial} 300 60 86400 60\n@ IN NS ns\nns IN A 192.0.2.1\n{extra}"),
                "ext.test",
            )
            .unwrap();
            let signer =
                onetdns_dnssec::sign::ZoneSigner::generate(unsigned.origin().clone(), [4; 32]);
            onetdns_authority::Zone::from_records(onetdns_dnssec::sign::sign_zone_with(
                &zone_records_without_closing_soa(&unsigned),
                &signer,
                unix_now(),
                &onetdns_dnssec::sign::DenialMode::Nsec,
            ))
            .unwrap()
        };
        let store =
            onetdns_core::SnapshotCell::new(Arc::new(onetdns_authority::ZoneStore::from_iter([
                signed(10, ""),
            ])));
        let journal: ZoneJournals = Arc::default();
        let mutate = |zone| {
            apply_zone_mutation(
                &store,
                zone,
                &[],
                &journal,
                None,
                &NotifySender::disabled(),
                "test",
            )
        };

        // As the management API adds a record: the zone's text and one more line.
        let text = store.load().zones().next().unwrap().to_master_file();
        let added =
            onetdns_authority::parse_zone(&format!("{text}new IN A 192.0.2.2\n"), "ext.test")
                .unwrap();
        assert!(mutate(added).is_err_and(|error| error.contains("signed outside this server")));
        assert!(
            mutate(signed(10, "new IN A 192.0.2.2\n")).is_err(),
            "다시 서명했어도 serial 이 앞서지 않으면 받지 않아야 합니다"
        );
        assert_eq!(store.load().zones().next().unwrap().soa().serial, 10);

        let resigned = signed(11, "new IN A 192.0.2.2\n");
        let given = resigned.axfr_records();
        assert_eq!(mutate(resigned).unwrap().serial, 11);
        let served = store.load().zones().next().unwrap().axfr_records();
        assert!(
            served.len() == given.len() && given.iter().all(|record| served.contains(record)),
            "다시 서명해 통째로 준 영역은 준 그대로 답해야 합니다"
        );
    }
}
