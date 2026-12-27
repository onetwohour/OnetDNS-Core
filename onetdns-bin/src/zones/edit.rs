//! Changing one zone while serving: signing the change, saving the zone file, swapping the zone in
//! and recording the IXFR difference.

use onetdns_authority::source::{SourceDigest, ZoneHome};
use onetdns_authority::{Zone, ZoneStore};
use onetdns_control::ChangeError;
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
) -> Result<Option<Vec<u8>>, ChangeError> {
    let bytes = onetdns_authority::source::read_zone_file(path).map_err(ChangeError::Failed)?;
    if bytes.as_deref().map(SourceDigest::of) == base.and_then(Zone::source_digest) {
        return Ok(bytes);
    }
    Err(ChangeError::Refused(format!(
        "The DNS zone file was changed outside this server after it was last loaded, so the change was not saved. The file is reloaded shortly; retry after that: {}",
        path.display()
    )))
}

/// Saves `zone` to the file its home names and returns it with the digest of the saved text; a zone
/// kept in memory only comes back as it is. Writes only when the file is as this server last saw
/// it: `base` is the zone in memory, None for a new zone. When this server signed `zone`, `signed`
/// marks the file so a start can reuse its signatures (`mark_signed`). A failed save leaves the
/// file as it was ([`write_over`]).
pub(super) fn persist_zone(
    base: Option<&Zone>,
    zone: Zone,
    signed: bool,
) -> Result<Zone, ChangeError> {
    let Some(path) = zone.home().file.clone() else {
        return Ok(zone);
    };
    let previous = read_unchanged(&path, base)?;
    let mut text = zone.to_master_file();
    let digest = if signed {
        onetdns_authority::source::mark_signed(&mut text)
    } else {
        SourceDigest::of(text.as_bytes())
    };
    let not_saved = |error: String| {
        format!(
            "Could not save the DNS zone file: {}: {error}",
            path.display()
        )
    };
    onetdns_authority::source::fits_zone_text(&text)
        .map_err(|error| ChangeError::Invalid(not_saved(error)))?;
    write_over(&path, text.as_bytes(), previous.as_deref())
        .map_err(|error| ChangeError::Failed(not_saved(error)))?;
    Ok(zone.with_source_digest(digest))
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
mod tests {
    use super::*;
    use onetdns_core::test_scratch::ScratchDir;
    use onetdns_core::{unix_now, MutexExt};
    use std::sync::Arc;

    use crate::zones::testing::{kept_in, serving, tiny_zone};
    use crate::zones::CatalogSerials;

    fn served_from(zones: impl IntoIterator<Item = Zone>) -> ZoneState {
        serving(ZoneStore::from_iter(zones), CatalogSerials::beside(None))
    }

    fn apply(zones: &ZoneState, zone: &Zone) -> Result<ZoneApplyResult, ChangeError> {
        zones.apply(&mut zones.ledger.lock_recover().journals, zone, "test")
    }

    #[test]
    /// Otherwise the file and memory would disagree.
    fn failed_zone_persistence_keeps_store_and_ixfr_journal_unchanged() {
        let dir = ScratchDir::new();
        let path = dir.join("no-parent").join("atomic.test.zone");
        let zones = served_from([kept_in(tiny_zone("atomic.test", 1), &path)]);

        let result = apply(&zones, &kept_in(tiny_zone("atomic.test", 2), &path));
        assert!(matches!(result, Err(ChangeError::Failed(_))));
        assert_eq!(zones.store.load().zones().next().unwrap().soa().serial, 1);
        assert!(zones.ledger.lock_recover().journals.is_empty());
        assert!(
            zones.notify.queued().is_empty(),
            "저장하지 못한 변경을 세컨더리에 알렸습니다"
        );
    }

    #[test]
    fn a_change_is_not_saved_to_a_file_its_source_could_not_read_back() {
        let dir = ScratchDir::new();
        use onetdns_proto::Name;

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
        let path = dir.join("too-big.zone");
        let zone = kept_in(Zone::from_records(records).unwrap(), &path);
        let error = persist_zone(None, zone, false).err();
        assert!(
            matches!(&error, Some(ChangeError::Invalid(error)) if error.contains("size limit")),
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
        let zones =
            served_from([onetdns_authority::source::load_zone_file(&path, "sync.test").unwrap()]);

        onetdns_core::fs::FAIL_DIRECTORY_SYNC.with(|fail| fail.set(true));
        let result = apply(&zones, &kept_in(tiny_zone("sync.test", 2), &path));
        onetdns_core::fs::FAIL_DIRECTORY_SYNC.with(|fail| fail.set(false));

        assert!(matches!(result, Err(ChangeError::Failed(_))));
        assert_eq!(
            std::fs::read_to_string(&path).unwrap(),
            text,
            "저장하지 못했다고 알린 변경이 파일에 남았습니다"
        );
        assert_eq!(zones.store.load().zones().next().unwrap().soa().serial, 1);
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
            served_from([onetdns_authority::source::load_zone_file(&path, "edit.test").unwrap()]);
        let mutate = |serial| apply(&zones, &kept_in(tiny_zone("edit.test", serial), &path));

        let applied = mutate(2).unwrap();
        assert_eq!(applied.serial, 2);
        assert_eq!(applied.records, 2, "SOA 를 뺀 NS 와 A 두 개입니다");
        assert_eq!(mutate(3).unwrap().serial, 3);

        let edited = "$ORIGIN edit.test.\n@ IN SOA ns admin 9 300 60 86400 60\n@ IN NS ns\nns IN A 192.0.2.9\n";
        std::fs::write(&path, edited).unwrap();
        assert!(matches!(mutate(4), Err(ChangeError::Refused(_))));
        assert_eq!(std::fs::read_to_string(&path).unwrap(), edited);
        assert_eq!(zones.store.load().zones().next().unwrap().soa().serial, 3);

        let unseen = dir.join("new.test.zone");
        std::fs::write(&unseen, "not yet loaded\n").unwrap();
        let created = apply(&zones, &kept_in(tiny_zone("new.test", 1), &unseen));
        assert!(matches!(created, Err(ChangeError::Refused(_))));
        assert_eq!(
            std::fs::read_to_string(&unseen).unwrap(),
            "not yet loaded\n"
        );
    }

    #[test]
    /// A mark on a zone this server did not sign would vouch for signatures it never made. The keys
    /// are those of the zone the config names, so a zone of that name from a source stays unsigned.
    fn a_zone_change_marks_only_a_zone_this_server_signed() {
        let dir = ScratchDir::new();
        let name = onetdns_proto::Name::from_str("signed.test").unwrap();
        let signer = ZoneSigningCtx::nsec(onetdns_dnssec::sign::ZoneSigner::generate(
            name.clone(),
            [3; 32],
        ));
        for (origin, source, signed) in [
            ("plain.test", None, false),
            ("signed.test", None, true),
            ("signed.test", Some("dir:zones"), false),
        ] {
            let zones = served_from([]);
            zones
                .signers
                .store(Arc::new(vec![(name.clone(), signer.clone())]));
            let path = dir.join(format!("{origin}-{signed}.zone"));
            let mut zone = kept_in(tiny_zone(origin, 1), &path);
            if let Some(source) = source {
                zone = zone.with_source_name(source.into());
            }
            assert_eq!(apply(&zones, &zone).unwrap().signed, signed);
            let saved = std::fs::read_to_string(&path).unwrap();
            assert_eq!(
                SourceDigest::of_marked(&saved).1,
                signed,
                "{origin} {source:?}"
            );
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
            Zone::from_records(onetdns_dnssec::sign::sign_zone_with(
                &zone_records_without_closing_soa(&unsigned),
                &signer,
                unix_now(),
                &onetdns_dnssec::sign::DenialMode::Nsec,
            ))
            .unwrap()
        };
        let zones = served_from([signed(10, "")]);
        let served = || zones.store.load().zones().next().unwrap().clone();

        let mut added = zone_records_without_closing_soa(&served());
        added.extend(onetdns_authority::parse_records("new IN A 192.0.2.2\n", "ext.test").unwrap());
        assert!(matches!(
            apply(&zones, &Zone::from_records(added).unwrap()),
            Err(ChangeError::Refused(_))
        ));
        assert!(
            apply(&zones, &signed(10, "new IN A 192.0.2.2\n")).is_err(),
            "다시 서명했어도 serial 이 앞서지 않으면 받지 않아야 합니다"
        );
        assert_eq!(served().soa().serial, 10);

        let resigned = signed(11, "new IN A 192.0.2.2\n");
        let given = resigned.axfr_records();
        assert_eq!(apply(&zones, &resigned).unwrap().serial, 11);
        let served = served().axfr_records();
        assert!(
            served.len() == given.len() && given.iter().all(|record| served.contains(record)),
            "다시 서명해 통째로 준 영역은 준 그대로 답해야 합니다"
        );
    }
}
